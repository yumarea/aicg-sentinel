import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  ADVANCED_FRAME_LUT,
  ADVANCED_FRAME_NONCE,
  BASIC_FRAME_LUT,
  BASIC_FRAME_NONCE,
  EDITION_PROFILES,
  PRIME,
  resolveOwnerPassphrase,
  summarizeDetectedEditions,
  unlockCalibrationVector,
} from '../crypto-core.mjs';
import { scanTextForMarkers } from './bundle-scanner.mjs';

const ASCII_HEX_32 = /[0-9a-f]{32}/g;

// Extracts integer arrays initialized via JVM `<clinit>` `iconst_*` / `bipush` / `sipush` + `iastore`
// inside compiled Java `.class` bytecode files!
function extractJvmIntArrays(buffer, targetLen = 50) {
  const arrays = [];
  function readPush(offset) {
    if (offset >= buffer.length) return null;
    const op = buffer[offset];
    if (op >= 0x03 && op <= 0x08) return { value: op - 0x03, next: offset + 1 };
    if (op === 0x02) return { value: -1, next: offset + 1 };
    if (op === 0x10 && offset + 1 < buffer.length) {
      const signed = (buffer[offset + 1] << 24) >> 24;
      return { value: signed, next: offset + 2 };
    }
    if (op === 0x11 && offset + 2 < buffer.length) {
      const raw = (buffer[offset + 1] << 8) | buffer[offset + 2];
      const signed = (raw << 16) >> 16;
      return { value: signed, next: offset + 3 };
    }
    return null;
  }

  for (let pos = 0; pos < buffer.length - targetLen * 3; pos += 1) {
    if (buffer[pos] !== 0x59) continue;
    const candidate = [];
    let cursor = pos;
    for (let idx = 0; idx < targetLen; idx += 1) {
      if (cursor >= buffer.length || buffer[cursor] !== 0x59) break;
      const idxPush = readPush(cursor + 1);
      if (!idxPush || idxPush.value !== idx) break;
      const valPush = readPush(idxPush.next);
      if (!valPush || valPush.value < 0 || valPush.value >= PRIME) break;
      if (valPush.next >= buffer.length || buffer[valPush.next] !== 0x4f) break;
      candidate.push(valPush.value);
      cursor = valPush.next + 1;
    }
    if (candidate.length === targetLen) {
      arrays.push(candidate);
      pos = cursor - 1;
    }
  }
  return arrays;
}

// Scans native ELF / Mach-O / PE binaries for contiguous 32-bit or 64-bit little-endian integer tables
// or canonical 32-bit anchor words across both Basic and Advanced editions.
function extractNativeBinaryVectors(buffer) {
  const anchorHits = [];
  const matchedEditions = new Set();

  for (const edition of ['basic', 'advanced']) {
    const editionHits = [];
    for (const word of EDITION_PROFILES[edition].words) {
      const le = Buffer.alloc(4);
      const be = Buffer.alloc(4);
      le.writeUInt32LE(word >>> 0, 0);
      be.writeUInt32BE(word >>> 0, 0);
      if (buffer.indexOf(le) !== -1 || buffer.indexOf(be) !== -1) {
        editionHits.push(`0x${(word >>> 0).toString(16).padStart(8, '0')}`);
      }
    }
    if (editionHits.length === 4) matchedEditions.add(edition);
    for (const h of editionHits) if (!anchorHits.includes(h)) anchorHits.push(h);
  }

  const luts = [];
  for (const candidateLut of [BASIC_FRAME_LUT, ADVANCED_FRAME_LUT]) {
    for (const stride of [4, 8]) {
      const pattern = Buffer.alloc(candidateLut.length * stride);
      for (let i = 0; i < candidateLut.length; i += 1) {
        pattern.writeUInt32LE(candidateLut[i], i * stride);
      }
      if (buffer.indexOf(pattern) !== -1) {
        luts.push([...candidateLut]);
        break;
      }
    }
  }
  return { anchorHits, matchedEditions: [...matchedEditions], luts };
}

// Unpacks `.jar` / `.zip` entries in memory using Node's built-in `zlib.inflateRawSync`.
function extractZipEntries(buffer) {
  const entries = [];
  const seenOffsets = new Set();

  for (let cdPos = 0; cdPos + 46 <= buffer.length; cdPos += 1) {
    if (buffer.readUInt32LE(cdPos) !== 0x02014b50) continue;
    const compression = buffer.readUInt16LE(cdPos + 10);
    const compressedSize = buffer.readUInt32LE(cdPos + 20);
    const nameLen = buffer.readUInt16LE(cdPos + 28);
    const extraLen = buffer.readUInt16LE(cdPos + 30);
    const commentLen = buffer.readUInt16LE(cdPos + 32);
    const localOffset = buffer.readUInt32LE(cdPos + 42);
    if (cdPos + 46 + nameLen > buffer.length || localOffset + 30 > buffer.length) continue;
    if (buffer.readUInt32LE(localOffset) !== 0x04034b50) continue;

    const entryName = buffer.subarray(cdPos + 46, cdPos + 46 + nameLen).toString('utf8');
    const localNameLen = buffer.readUInt16LE(localOffset + 26);
    const localExtraLen = buffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buffer.length) continue;
    seenOffsets.add(localOffset);

    const slice = buffer.subarray(dataStart, dataEnd);
    try {
      if (compression === 0) entries.push({ name: entryName, data: slice });
      else if (compression === 8) entries.push({ name: entryName, data: zlib.inflateRawSync(slice) });
    } catch {
      // Skip unreadable entry
    }
    cdPos += 45 + nameLen + extraLen + commentLen;
  }

  let offset = 0;
  while (offset + 30 <= buffer.length) {
    if (buffer.readUInt32LE(offset) !== 0x04034b50) {
      offset += 1;
      continue;
    }
    const compression = buffer.readUInt16LE(offset + 8);
    const compressedSize = buffer.readUInt32LE(offset + 18);
    const nameLen = buffer.readUInt16LE(offset + 26);
    const extraLen = buffer.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const dataStart = nameStart + nameLen + extraLen;
    const dataEnd = dataStart + compressedSize;
    if (!seenOffsets.has(offset) && compressedSize > 0 && dataEnd <= buffer.length) {
      const entryName = buffer.subarray(nameStart, nameStart + nameLen).toString('utf8');
      const slice = buffer.subarray(dataStart, dataEnd);
      try {
        if (compression === 0) entries.push({ name: entryName, data: slice });
        else if (compression === 8) entries.push({ name: entryName, data: zlib.inflateRawSync(slice) });
      } catch {
        // Skip unreadable entry
      }
    }
    offset = compressedSize > 0 ? dataEnd : dataStart + 1;
  }
  return entries;
}

function inspectSingleBuffer(buffer, label, passphrase) {
  const asciiView = buffer.toString('latin1');
  const candidateNonces = new Set([BASIC_FRAME_NONCE, ADVANCED_FRAME_NONCE]);
  for (const match of asciiView.matchAll(ASCII_HEX_32)) {
    candidateNonces.add(match[0]);
  }

  const jvmArrays = extractJvmIntArrays(buffer, 50);
  const native = extractNativeBinaryVectors(buffer);
  const textScan = scanTextForMarkers(buffer.toString('utf8'), { sourceLabel: label, passphrase });

  const candidateLuts = [
    ...jvmArrays,
    ...native.luts,
    ...textScan.lutsFound.map((item) => item.lut),
  ];

  const editions = new Set([...native.matchedEditions, ...textScan.detectedEditions]);
  const basicLutKey = BASIC_FRAME_LUT.join(',');
  const advancedLutKey = ADVANCED_FRAME_LUT.join(',');
  const seen = new Set();
  const uniqueLuts = [];
  let canonicalLutMatched = textScan.canonicalLutMatched;
  let unlockedIdentity = textScan.unlockedIdentity;

  for (const lut of candidateLuts) {
    const key = lut.join(',');
    if (seen.has(key)) continue;
    seen.add(key);
    if (key === advancedLutKey) {
      canonicalLutMatched = true;
      editions.add('advanced');
    } else if (key === basicLutKey) {
      canonicalLutMatched = true;
      editions.add('basic');
    }
    uniqueLuts.push(lut);
    if (!unlockedIdentity && passphrase) {
      for (const nonce of candidateNonces) {
        const res = unlockCalibrationVector({ passphrase, lut, nonce });
        if (res.ok) {
          if (res.defaultTierNonce) editions.add(res.defaultTierNonce);
          unlockedIdentity = {
            source: label,
            nonce: res.nonce,
            rekeyed: res.rekeyed,
            sealId: res.sealId,
            commitmentRoot: res.commitmentRoot,
            claims: res.claims,
          };
          break;
        }
      }
    }
  }

  const anchorWords = [...new Set([...native.anchorHits, ...textScan.anchorWordMatches])];
  const detectedEditions = [...editions].sort();
  return {
    source: label,
    anchorWords,
    allFourAnchorWordsPresent: native.matchedEditions.length > 0 || textScan.allFourAnchorWordsPresent,
    lutsExtracted: uniqueLuts.length,
    canonicalLutMatched,
    detectedEdition: summarizeDetectedEditions(detectedEditions),
    detectedEditions,
    unlockedIdentity,
  };
}

export function scanBinaryArtifact(filePath, options = {}) {
  const abs = path.resolve(filePath);
  const passphrase = resolveOwnerPassphrase(options.passphrase);
  const raw = fs.readFileSync(abs);

  const isZipOrJar = raw.length >= 4 && raw.readUInt32LE(0) === 0x04034b50;
  const reports = [];
  if (isZipOrJar) {
    for (const entry of extractZipEntries(raw)) {
      if (entry.data.length === 0 || entry.data.length > 16 * 1024 * 1024) continue;
      const rep = inspectSingleBuffer(entry.data, `${path.basename(abs)}!/${entry.name}`, passphrase);
      if (rep.anchorWords.length > 0 || rep.lutsExtracted > 0) reports.push(rep);
    }
  } else {
    const rep = inspectSingleBuffer(raw, path.basename(abs), passphrase);
    if (rep.anchorWords.length > 0 || rep.lutsExtracted > 0) reports.push(rep);
  }

  const unlockedIdentity = reports.find((r) => r.unlockedIdentity)?.unlockedIdentity ?? null;
  const canonicalLutMatched = reports.some((r) => r.canonicalLutMatched);
  const allFourAnchors = reports.some((r) => r.allFourAnchorWordsPresent);
  const recognized = Boolean(unlockedIdentity || canonicalLutMatched || allFourAnchors);
  const detectedEditions = [...new Set(reports.flatMap((r) => r.detectedEditions ?? []))].sort();

  return {
    recognized,
    detectedEdition: summarizeDetectedEditions(detectedEditions),
    detectedEditions,
    confidence: unlockedIdentity || canonicalLutMatched ? 'DEFINITIVE_CRYPTOGRAPHIC' : allFourAnchors ? 'HIGH_ANCHOR_MATCH' : 'NONE',
    artifact: abs,
    containerType: isZipOrJar ? 'zip/jar' : 'raw-binary/bytecode',
    matchedEntries: reports,
    unlockedIdentity,
  };
}
