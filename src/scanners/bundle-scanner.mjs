import fs from 'node:fs';
import path from 'node:path';
import {
  ADVANCED_FRAME_LUT,
  ADVANCED_FRAME_NONCE,
  BASIC_FRAME_LUT,
  BASIC_FRAME_NONCE,
  EDITION_PROFILES,
  PRIME,
  computeExpectedFrameChecksum,
  computeExpectedRequestTag,
  resolveOwnerPassphrase,
  summarizeDetectedEditions,
  unlockCalibrationVector,
} from '../crypto-core.mjs';

function buildAnchorPatterns(words) {
  return words.map((word) => {
    const unsigned = word >>> 0;
    const signed = word | 0;
    const hex = unsigned.toString(16).padStart(8, '0');
    return {
      hex,
      regex: new RegExp(`(?:0x${hex}|\\b${unsigned}\\b|(?<!\\d)${signed}\\b)`, 'i'),
    };
  });
}

const ANCHOR_PATTERNS_BY_EDITION = {
  basic: buildAnchorPatterns(EDITION_PROFILES.basic.words),
  advanced: buildAnchorPatterns(EDITION_PROFILES.advanced.words),
};

const CANONICAL_DOM_FRAMES = {
  basic: computeExpectedFrameChecksum(EDITION_PROFILES.basic.words, BASIC_FRAME_LUT),
  advanced: computeExpectedFrameChecksum(EDITION_PROFILES.advanced.words, ADVANCED_FRAME_LUT),
};

const ARRAY_50_REGEX = /(?:\[|\{|\()\s*(\d{1,3}(?:\s*,\s*\d{1,3}){49})\s*,?\s*(?:\]|\}|\))/g;
const HEX_32_REGEX = /\b([0-9a-f]{32})\b/g;
const DATA_FRAME_REGEX = /data-ui-frame=["']([0-9a-f]{8})["']/gi;

export function scanTextForMarkers(text, {
  sourceLabel = '<memory>',
  passphrase = null,
} = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return {
      source: sourceLabel,
      anchorWordMatches: [],
      allFourAnchorWordsPresent: false,
      domFrameTags: [],
      lutsFound: [],
      canonicalLutMatched: false,
      detectedEditions: [],
      detectedEdition: null,
      unlockedIdentity: null,
    };
  }

  const basicAnchors = ANCHOR_PATTERNS_BY_EDITION.basic
    .filter((entry) => entry.regex.test(text))
    .map((entry) => `0x${entry.hex}`);
  const advancedAnchors = ANCHOR_PATTERNS_BY_EDITION.advanced
    .filter((entry) => entry.regex.test(text))
    .map((entry) => `0x${entry.hex}`);

  const editions = new Set();
  if (basicAnchors.length === 4) editions.add('basic');
  if (advancedAnchors.length === 4) editions.add('advanced');
  const anchorWordMatches = [...new Set([...basicAnchors, ...advancedAnchors])];

  const domFrameTags = [];
  for (const match of text.matchAll(DATA_FRAME_REGEX)) {
    const tag = match[1].toLowerCase();
    const editionMatch = tag === CANONICAL_DOM_FRAMES.advanced
      ? 'advanced'
      : (tag === CANONICAL_DOM_FRAMES.basic ? 'basic' : null);
    if (editionMatch) editions.add(editionMatch);
    domFrameTags.push({
      tag,
      matchesCanonical: Boolean(editionMatch),
      ...(editionMatch ? { edition: editionMatch } : {}),
    });
  }

  const candidateNonces = new Set([BASIC_FRAME_NONCE, ADVANCED_FRAME_NONCE]);
  for (const match of text.matchAll(HEX_32_REGEX)) {
    candidateNonces.add(match[1]);
  }

  const lutsFound = [];
  const seenLuts = new Set();
  const basicLutKey = BASIC_FRAME_LUT.join(',');
  const advancedLutKey = ADVANCED_FRAME_LUT.join(',');
  let canonicalLutMatched = false;
  let unlockedIdentity = null;

  for (const match of text.matchAll(ARRAY_50_REGEX)) {
    const nums = match[1].split(',').map((item) => Number(item.trim()));
    if (nums.length !== 50 || nums.some((n) => !Number.isInteger(n) || n < 0 || n >= PRIME)) continue;
    const key = nums.join(',');
    if (seenLuts.has(key)) continue;
    seenLuts.add(key);

    const matchedCanonicalEdition = key === advancedLutKey
      ? 'advanced'
      : (key === basicLutKey ? 'basic' : null);
    if (matchedCanonicalEdition) {
      canonicalLutMatched = true;
      editions.add(matchedCanonicalEdition);
    }

    let unlocked = null;
    if (passphrase) {
      for (const nonce of candidateNonces) {
        const attempt = unlockCalibrationVector({ passphrase, lut: nums, nonce });
        if (attempt.ok) {
          unlocked = attempt;
          if (attempt.defaultTierNonce) editions.add(attempt.defaultTierNonce);
          if (!unlockedIdentity) unlockedIdentity = attempt;
          break;
        }
      }
    }

    const checksumEdition = matchedCanonicalEdition
      ?? unlocked?.defaultTierNonce
      ?? (advancedAnchors.length === 4 && basicAnchors.length < 4 ? 'advanced' : (basicAnchors.length === 4 ? 'basic' : 'basic'));
    const checksumWords = (EDITION_PROFILES[checksumEdition] ?? EDITION_PROFILES.basic).words;

    lutsFound.push({
      source: sourceLabel,
      isCanonicalDefault: Boolean(matchedCanonicalEdition),
      ...(matchedCanonicalEdition ? { edition: matchedCanonicalEdition } : {}),
      checksum: computeExpectedFrameChecksum(checksumWords, nums),
      unlocked: unlocked ? {
        nonce: unlocked.nonce,
        rekeyed: unlocked.rekeyed,
        sealId: unlocked.sealId,
        commitmentRoot: unlocked.commitmentRoot,
        claims: unlocked.claims,
      } : null,
      lut: nums,
    });
  }

  const detectedEditions = [...editions].sort();
  return {
    source: sourceLabel,
    anchorWordMatches,
    allFourAnchorWordsPresent: basicAnchors.length === 4 || advancedAnchors.length === 4,
    domFrameTags,
    lutsFound,
    canonicalLutMatched,
    detectedEditions,
    detectedEdition: summarizeDetectedEditions(detectedEditions),
    unlockedIdentity: unlockedIdentity ? {
      source: sourceLabel,
      nonce: unlockedIdentity.nonce,
      rekeyed: unlockedIdentity.rekeyed,
      sealId: unlockedIdentity.sealId,
      commitmentRoot: unlockedIdentity.commitmentRoot,
      claims: unlockedIdentity.claims,
    } : null,
  };
}

export function scanBundleTarget(targetPath, options = {}) {
  const passphrase = resolveOwnerPassphrase(options.passphrase);
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files = [];

  if (stat.isFile()) {
    files.push(abs);
  } else if (stat.isDirectory()) {
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) {
          if (['.git', 'node_modules'].includes(entry.name)) continue;
          walk(path.join(dir, entry.name));
        } else if (entry.isFile() && /\.(?:m?js|cjs|ts|tsx|jsx|html?|css|json)$/i.test(entry.name)) {
          files.push(path.join(dir, entry.name));
        }
      }
    };
    walk(abs);
  }

  const hits = [];
  const editions = new Set();
  let unlockedIdentity = null;
  let canonicalLutMatched = false;
  let anchorWordsDetected = false;
  let domFrameMatched = false;

  for (const file of files) {
    const buf = fs.readFileSync(file);
    if (buf.length > 8 * 1024 * 1024 || buf.includes(0)) continue;
    const rel = stat.isDirectory() ? path.relative(abs, file).split(path.sep).join('/') : path.basename(file);
    const report = scanTextForMarkers(buf.toString('utf8'), { sourceLabel: rel, passphrase });
    for (const ed of report.detectedEditions) editions.add(ed);
    if (
      report.anchorWordMatches.length > 0
      || report.lutsFound.length > 0
      || report.domFrameTags.some((d) => d.matchesCanonical)
    ) {
      hits.push({
        file: rel,
        anchorWordMatches: report.anchorWordMatches,
        domFrameTags: report.domFrameTags,
        lutCount: report.lutsFound.length,
        canonicalLutMatched: report.canonicalLutMatched,
        detectedEdition: report.detectedEdition,
        unlockedIdentity: report.unlockedIdentity,
      });
    }
    if (report.allFourAnchorWordsPresent) anchorWordsDetected = true;
    if (report.canonicalLutMatched) canonicalLutMatched = true;
    if (report.domFrameTags.some((d) => d.matchesCanonical)) domFrameMatched = true;
    if (!unlockedIdentity && report.unlockedIdentity) unlockedIdentity = report.unlockedIdentity;
  }

  const recognized = Boolean(unlockedIdentity || canonicalLutMatched || anchorWordsDetected || domFrameMatched);
  const detectedEditions = [...editions].sort();
  return {
    recognized,
    detectedEdition: summarizeDetectedEditions(detectedEditions),
    detectedEditions,
    confidence: unlockedIdentity || canonicalLutMatched ? 'DEFINITIVE_CRYPTOGRAPHIC' : anchorWordsDetected ? 'HIGH_ANCHOR_MATCH' : domFrameMatched ? 'MEDIUM_DOM_FRAME' : 'NONE',
    target: abs,
    filesScanned: files.length,
    evidence: {
      anchorWordsDetected,
      canonicalLutMatched,
      domFrameMatched,
      hits,
    },
    unlockedIdentity,
  };
}

export async function probeLiveWebsite(targetUrl, options = {}) {
  const passphrase = resolveOwnerPassphrase(options.passphrase);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const seed = 'webProbe01';
  const pageRes = await fetchImpl(targetUrl, {
    headers: { 'x-request-id': seed },
  });
  const html = await pageRes.text();

  const reqHeader = pageRes.headers.get('x-request-id') ?? '';
  const timingHeader = pageRes.headers.get('server-timing') ?? '';
  const editions = new Set();
  let headerCorrelated = false;
  for (const edition of ['basic', 'advanced']) {
    const { anchorPart8, fullTag12 } = computeExpectedRequestTag(seed, { edition });
    const matched = reqHeader === `${seed}-${fullTag12}`
      || (/^[A-Za-z0-9._]{4,32}-[0-9a-f]{12}$/.test(reqHeader) && reqHeader.startsWith(`${seed}-${anchorPart8}`))
      || timingHeader.includes(`desc="${anchorPart8}"`);
    if (matched) {
      headerCorrelated = true;
      editions.add(edition);
    }
  }

  const htmlScan = scanTextForMarkers(html, { sourceLabel: targetUrl, passphrase });
  for (const ed of htmlScan.detectedEditions) editions.add(ed);
  const scriptUrls = new Set();
  for (const match of html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi)) {
    try {
      scriptUrls.add(new URL(match[1], targetUrl).href);
    } catch {
      // Ignore malformed script URLs
    }
  }
  // Also follow relative ES module imports inside entry scripts (1 hop, up to 16 scripts)
  const visitedScripts = new Set();
  const queue = [...scriptUrls].slice(0, 12);
  const scriptReports = [];
  let unlockedIdentity = htmlScan.unlockedIdentity;
  let canonicalLutMatched = htmlScan.canonicalLutMatched;
  let anchorWordsDetected = htmlScan.allFourAnchorWordsPresent;

  while (queue.length > 0 && visitedScripts.size < 16) {
    const scriptUrl = queue.shift();
    if (visitedScripts.has(scriptUrl)) continue;
    visitedScripts.add(scriptUrl);
    try {
      const res = await fetchImpl(scriptUrl);
      if (!res.ok) continue;
      const jsText = await res.text();
      const scan = scanTextForMarkers(jsText, { sourceLabel: scriptUrl, passphrase });
      for (const ed of scan.detectedEditions) editions.add(ed);
      if (scan.anchorWordMatches.length > 0 || scan.lutsFound.length > 0) {
        scriptReports.push({
          url: scriptUrl,
          anchorWordMatches: scan.anchorWordMatches,
          canonicalLutMatched: scan.canonicalLutMatched,
          detectedEdition: scan.detectedEdition,
          unlockedIdentity: scan.unlockedIdentity,
        });
      }
      if (scan.allFourAnchorWordsPresent) anchorWordsDetected = true;
      if (scan.canonicalLutMatched) canonicalLutMatched = true;
      if (!unlockedIdentity && scan.unlockedIdentity) unlockedIdentity = scan.unlockedIdentity;

      for (const imp of jsText.matchAll(/\bfrom\s+["'](\.[^"']+\.m?js)["']/g)) {
        const nextUrl = new URL(imp[1], scriptUrl).href;
        if (!visitedScripts.has(nextUrl)) queue.push(nextUrl);
      }
    } catch {
      // Ignore unreachable external scripts
    }
  }

  const domFrameMatched = htmlScan.domFrameTags.some((d) => d.matchesCanonical);
  const recognized = Boolean(unlockedIdentity || canonicalLutMatched || anchorWordsDetected || headerCorrelated || domFrameMatched);
  const detectedEditions = [...editions].sort();
  return {
    recognized,
    detectedEdition: summarizeDetectedEditions(detectedEditions),
    detectedEditions,
    confidence: unlockedIdentity || canonicalLutMatched || headerCorrelated ? 'DEFINITIVE_CRYPTOGRAPHIC' : anchorWordsDetected ? 'HIGH_ANCHOR_MATCH' : domFrameMatched ? 'MEDIUM_DOM_FRAME' : 'NONE',
    url: targetUrl,
    httpCorrelation: {
      probeSeed: seed,
      responseRequestId: reqHeader || null,
      responseServerTiming: timingHeader || null,
      matchedAnchorEquation: headerCorrelated,
    },
    domFrameTags: htmlScan.domFrameTags,
    scriptsInspected: visitedScripts.size,
    scriptHits: scriptReports,
    unlockedIdentity,
  };
}
