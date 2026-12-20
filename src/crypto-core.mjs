import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const PRIME = 257;
export const DEFAULT_KDF_ITERATIONS = 120000;

export const CANONICAL_SEAL_ID = 'aicg-seal-d5495bd0f31b597d';
export const CANONICAL_COMMITMENT_ROOT = 'd5495bd0f31b597d48a29c56787c3ba5a98e9e071ec5fe3e594cd4d6001fdf94';
export const CANONICAL_ANCHOR_WORDS = Object.freeze([
  0xd5495bd0,
  0xf31b597d,
  0x48a29c56,
  0x787c3ba5,
]);
export const CANONICAL_ANCHOR_HEX = 'd5495bd0f31b597d48a29c56787c3ba5';
export const DEFAULT_FRAME_NONCE = '9008c0caef6de88932624a21f6b7c454';
export const DEFAULT_FRAME_LUT = Object.freeze([
  8, 227, 118, 84, 148, 221, 212, 150, 3, 31,
  200, 48, 65, 7, 226, 204, 114, 19, 61, 136,
  145, 226, 220, 135, 137, 101, 145, 73, 44, 242,
  151, 200, 215, 153, 83, 51, 113, 232, 218, 15,
  19, 241, 5, 43, 217, 116, 122, 174, 221, 138,
]);

export const BASIC_ANCHOR_WORDS = CANONICAL_ANCHOR_WORDS;
export const BASIC_ANCHOR_HEX = CANONICAL_ANCHOR_HEX;
export const BASIC_FRAME_NONCE = DEFAULT_FRAME_NONCE;
export const BASIC_FRAME_LUT = DEFAULT_FRAME_LUT;

export const ADVANCED_ANCHOR_WORDS = Object.freeze([
  0x1055ec1c,
  0xd32f5a7b,
  0x15ed28d1,
  0x8debc1aa,
]);
export const ADVANCED_ANCHOR_HEX = '1055ec1cd32f5a7b15ed28d18debc1aa';
export const ADVANCED_FRAME_NONCE = 'a74251c071bba5de3c478a13009b84ec';
export const ADVANCED_FRAME_LUT = Object.freeze([
  179, 187, 139, 104, 99, 256, 183, 58, 12, 204,
  74, 123, 165, 226, 214, 254, 67, 101, 138, 144,
  195, 116, 250, 239, 71, 30, 105, 184, 172, 33,
  202, 164, 130, 192, 184, 61, 63, 179, 161, 37,
  147, 53, 196, 202, 129, 4, 77, 157, 242, 37,
]);

export const EDITION_PROFILES = Object.freeze({
  basic: Object.freeze({
    edition: 'basic',
    words: BASIC_ANCHOR_WORDS,
    anchorHex: BASIC_ANCHOR_HEX,
    nonce: BASIC_FRAME_NONCE,
    lut: BASIC_FRAME_LUT,
  }),
  advanced: Object.freeze({
    edition: 'advanced',
    words: ADVANCED_ANCHOR_WORDS,
    anchorHex: ADVANCED_ANCHOR_HEX,
    nonce: ADVANCED_FRAME_NONCE,
    lut: ADVANCED_FRAME_LUT,
  }),
});

export function summarizeDetectedEditions(editions) {
  const unique = [...new Set([...(editions ?? [])].filter((e) => e === 'basic' || e === 'advanced'))].sort();
  if (unique.length === 0) return null;
  if (unique.length === 1) return unique[0];
  return 'mixed';
}

export const CANONICAL_POSITIONAL_COMMITMENTS = Object.freeze([
  '909243d7ff94a59ad82ae6c2553fdf2a88ff2dbcafe60bb990644d3b48b10360',
  '0baee7d96e8c821c786ad2c703c06fc91141273fe864e7e372b72725f0f3d553',
  '010eeaee31bf467e84df0c523b30bc23743bc7810571e5029704fd5444a1641e',
  '0e71a9b4ab16beefb7fa4e820d3dd8dbc1f38ec38e4132fef475b34c3b0c5d92',
  '8c9fee1ee9f91a30acec7b250cad2544180fbae2c83892835766c5e60cd70376',
]);

export const CANONICAL_MEMBER_COMMITMENTS = Object.freeze([
  '189b478f123fcc2020a708de5bf6ca16ee8783ff3ef50288bd5d6fdf93f097f3',
  '49a694ed330446c7cd6978e569f42498b76e77c285cae754963ed0f49bebf0f3',
  '6b242ade77b3863d4506ba88b33580cb2ea1feffd86a46d1deec68787f876c41',
  '8d08c134296df664ccaaccf83d3ef6036882282c23ef6ddd101a1ea559b767ed',
  'ed2b3609b6226ff43c73cef58ece8d12b29408979c29b85ee80a5304732922b7',
]);

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function normalizeClaim(value) {
  return String(value ?? '').trim().replace(/\s+/g, ' ');
}

export function computeExpectedFrameChecksum(words = CANONICAL_ANCHOR_WORDS, lut = DEFAULT_FRAME_LUT) {
  let acc = (words[0] ^ words[1] ^ words[2] ^ words[3]) >>> 0;
  for (let index = 0; index < lut.length; index += 1) {
    acc = (((acc << 5) | (acc >>> 27)) ^ ((lut[index] + index * 17) & 0xffff)) >>> 0;
  }
  return acc.toString(16).padStart(8, '0');
}

export function computeExpectedRequestTag(seed, {
  edition = 'basic',
  anchorHex = null,
  lut = null,
} = {}) {
  const profile = EDITION_PROFILES[edition] ?? EDITION_PROFILES.basic;
  const resolvedAnchor = anchorHex ?? profile.anchorHex;
  const resolvedLut = lut ?? profile.lut;
  const lutDigest16 = sha256Hex(resolvedLut.join(',')).slice(0, 16);
  const anchorPart8 = sha256Hex(`rt-req-v1:${resolvedAnchor}:${seed}`).slice(0, 8);
  const lutPart4 = sha256Hex(`rt-lut-v1:${resolvedAnchor}:${lutDigest16}:${seed}`).slice(0, 4);
  return {
    anchorPart8,
    lutPart4,
    fullTag12: `${anchorPart8}${lutPart4}`,
  };
}

export function computeExpectedRevisionTag(scope, subject, {
  edition = 'basic',
  anchorHex = null,
  lut = null,
} = {}) {
  if (scope === 'req') {
    return computeExpectedRequestTag(subject, { edition, anchorHex, lut }).fullTag12;
  }
  const profile = EDITION_PROFILES[edition] ?? EDITION_PROFILES.basic;
  const resolvedAnchor = anchorHex ?? profile.anchorHex;
  const resolvedLut = lut ?? profile.lut;
  const lutDigest16 = sha256Hex(resolvedLut.join(',')).slice(0, 16);
  return sha256Hex(`rt-rev-v1:${resolvedAnchor}:${lutDigest16}:${scope}:${subject}`).slice(0, 12);
}

export function matchRevisionTagEdition(actualTag, scope, subject) {
  if (typeof actualTag !== 'string' || !/^[0-9a-f]{12}$/.test(actualTag)) return null;
  for (const edition of ['basic', 'advanced']) {
    if (computeExpectedRevisionTag(scope, subject, { edition }) === actualTag) return edition;
  }
  return null;
}

function modPow(base, exponent, modulus) {
  let result = 1;
  let current = ((base % modulus) + modulus) % modulus;
  let power = exponent;
  while (power > 0) {
    if ((power & 1) === 1) result = (result * current) % modulus;
    current = (current * current) % modulus;
    power >>= 1;
  }
  return result;
}

function decodeClaimsFrame(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 2) return null;
  const count = bytes[0];
  if (count < 1 || count > 32) return null;
  const decoder = new TextDecoder('utf8', { fatal: true });
  const claims = [];
  let offset = 1;
  try {
    for (let i = 0; i < count; i += 1) {
      if (offset >= bytes.length) return null;
      const len = bytes[offset];
      offset += 1;
      if (len < 1 || offset + len > bytes.length) return null;
      const text = decoder.decode(bytes.subarray(offset, offset + len));
      if (!text.trim()) return null;
      claims.push(text);
      offset += len;
    }
  } catch {
    return null;
  }
  if (offset !== bytes.length) return null;
  return claims;
}

// Mode 2: Keyless commitment verification against canonical salt or custom salt+commitments.
export function verifyClaimsKeyless(candidateClaims, {
  salt = DEFAULT_FRAME_NONCE,
  positionalCommitments = CANONICAL_POSITIONAL_COMMITMENTS,
  memberCommitments = CANONICAL_MEMBER_COMMITMENTS,
  commitmentRoot = CANONICAL_COMMITMENT_ROOT,
} = {}) {
  if (!Array.isArray(candidateClaims) || candidateClaims.length === 0) {
    throw new Error('candidateClaims must be a non-empty array of strings.');
  }
  const memberSet = new Set(memberCommitments);
  const matches = candidateClaims.map((claim, index) => {
    const norm = normalizeClaim(claim);
    const memberDigest = sha256Hex(`aicg-provenance-v1:member:${salt}:${norm}`);
    const matched = Boolean(norm) && memberSet.has(memberDigest);
    const positionalMatch = index < positionalCommitments.length
      && sha256Hex(`aicg-provenance-v1:claim:${salt}:${index}:${norm}`) === positionalCommitments[index];
    return { index, claim: norm, matched, positionalMatch };
  });
  const matchedCount = matches.filter((m) => m.matched).length;
  let fullTupleVerified = false;
  if (candidateClaims.length === positionalCommitments.length) {
    const pos = candidateClaims.map((c, idx) => sha256Hex(`aicg-provenance-v1:claim:${salt}:${idx}:${normalizeClaim(c)}`));
    fullTupleVerified = sha256Hex(`aicg-provenance-v1:root:${salt}:${pos.join(':')}`) === commitmentRoot;
  }
  return {
    ok: true,
    mode: 'commitment-keyless',
    verified: matchedCount === candidateClaims.length && matchedCount > 0,
    fullTupleVerified,
    matchedCount,
    totalClaims: positionalCommitments.length,
    matches,
  };
}

// Mode 1: Secret-keyed GF(257) + PBKDF2-HMAC-SHA256 algebraic reconstruction.
// Works identically on canonical DEFAULT_FRAME_LUT and per-project `--rekey` LUTs!
export function unlockCalibrationVector({
  passphrase,
  lut = DEFAULT_FRAME_LUT,
  nonce = DEFAULT_FRAME_NONCE,
  iterations = DEFAULT_KDF_ITERATIONS,
  verifyCanonicalIdentity = true,
} = {}) {
  if (typeof passphrase !== 'string' || !passphrase.trim()) {
    return { ok: false, code: 'MISSING_PASSPHRASE' };
  }
  if (!Array.isArray(lut) || lut.length < 3 || lut.some((v) => !Number.isInteger(v) || v < 0 || v >= PRIME)) {
    return { ok: false, code: 'INVALID_LUT' };
  }
  if (typeof nonce !== 'string' || !/^[0-9a-f]{32}$/.test(nonce)) {
    return { ok: false, code: 'INVALID_NONCE' };
  }
  const derived = crypto.pbkdf2Sync(
    Buffer.from(passphrase, 'utf8'),
    Buffer.from(`aicg-provenance-v1:kdf:${nonce}`, 'utf8'),
    iterations,
    64,
    'sha256',
  );
  const encKey = derived.subarray(0, 32);
  const needed = lut.length * 2;
  const blocks = [];
  let produced = 0;
  let counter = 0;
  while (produced < needed) {
    const blk = crypto.createHmac('sha256', encKey)
      .update(`aicg-provenance-v1:stream:${nonce}:${counter}`, 'utf8')
      .digest();
    blocks.push(blk);
    produced += blk.length;
    counter += 1;
  }
  const stream = Buffer.concat(blocks).subarray(0, needed);
  const frame = new Uint8Array(lut.length);
  for (let i = 0; i < lut.length; i += 1) {
    const a = (stream[i * 2] % 256) + 1;
    const d = stream[i * 2 + 1];
    const inv = modPow(a, PRIME - 2, PRIME);
    const diff = ((lut[i] - d) % PRIME + PRIME) % PRIME;
    const x = (diff * inv) % PRIME;
    if (x < 1 || x > 256) return { ok: false, code: 'INVALID_PASSPHRASE_OR_LUT' };
    frame[i] = x - 1;
  }
  const claims = decodeClaimsFrame(frame);
  if (!claims) {
    return { ok: false, code: 'INVALID_PASSPHRASE' };
  }
  if (verifyCanonicalIdentity) {
    // Recompute canonical commitments using canonical salt so even a per-project `--rekey` LUT
    // is mathematically verified against the owner's canonical commitment root!
    const check = verifyClaimsKeyless(claims);
    if (!check.fullTupleVerified) {
      return { ok: false, code: 'IDENTITY_COMMITMENT_MISMATCH' };
    }
  }
  const defaultTierNonce = nonce === ADVANCED_FRAME_NONCE
    ? 'advanced'
    : (nonce === BASIC_FRAME_NONCE ? 'basic' : null);
  return {
    ok: true,
    mode: 'keyed-gf257-unlock',
    verified: true,
    nonce,
    defaultTierNonce,
    rekeyed: defaultTierNonce === null,
    sealId: CANONICAL_SEAL_ID,
    commitmentRoot: CANONICAL_COMMITMENT_ROOT,
    claims,
  };
}

export function resolveOwnerPassphrase(explicitKey = null, repoRoot = path.resolve(import.meta.dirname, '..')) {
  if (typeof explicitKey === 'string' && explicitKey.trim()) return explicitKey.trim();
  if (typeof process.env.AICG_SENTINEL_KEY === 'string' && process.env.AICG_SENTINEL_KEY.trim()) {
    return process.env.AICG_SENTINEL_KEY.trim();
  }
  const localKeyPath = path.join(repoRoot, 'local', 'owner-key.json');
  try {
    const parsed = JSON.parse(fs.readFileSync(localKeyPath, 'utf8'));
    if (typeof parsed?.passphrase === 'string' && parsed.passphrase.trim()) {
      return parsed.passphrase.trim();
    }
  } catch {
    // Keyfile is optional; Mode 2 & anchor detection still run keyless.
  }
  return null;
}
