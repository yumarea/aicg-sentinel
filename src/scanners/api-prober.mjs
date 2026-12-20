import crypto from 'node:crypto';
import { DEFAULT_FRAME_LUT, computeExpectedRequestTag } from '../crypto-core.mjs';

function extractJsonTraceCandidates(value, out = []) {
  if (!value || typeof value !== 'object') return out;
  if (Array.isArray(value)) {
    for (const item of value) extractJsonTraceCandidates(item, out);
    return out;
  }
  for (const [k, v] of Object.entries(value)) {
    if (typeof v === 'string' && /^(?:trace_?id|request_?id|correlation_?id)$/i.test(k)) {
      out.push({ field: k, value: v });
    } else if (v && typeof v === 'object') {
      extractJsonTraceCandidates(v, out);
    }
  }
  return out;
}

// Black-box HTTP Backend API Prober.
// Sends randomized `X-Request-Id` seeds and checks response headers (`X-Request-Id`, `Server-Timing`)
// AND JSON body fields (`traceId`, `requestId`, `correlationId`) — surviving Nginx/CDN header stripping
// and never sending the owner's secret key over the network.
export async function probeBackendApi(targetUrl, {
  rounds = 3,
  method = 'GET',
  lut = DEFAULT_FRAME_LUT,
  extraHeaders = {},
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof fetchImpl !== 'function') throw new Error('fetch implementation is required.');
  const trials = [];
  let headerRequestIdMatches = 0;
  let serverTimingMatches = 0;
  let jsonBodyTraceMatches = 0;

  for (let round = 0; round < rounds; round += 1) {
    const seed = `prb${crypto.randomBytes(4).toString('hex')}`;
    const { anchorPart8, fullTag12 } = computeExpectedRequestTag(seed, { lut });
    const expectedFull = `${seed}-${fullTag12}`;
    const expectedAnchorPrefix = `${seed}-${anchorPart8}`;
    const expectedTimingPrefix = anchorPart8;

    const response = await fetchImpl(targetUrl, {
      method,
      headers: {
        'x-request-id': seed,
        accept: 'application/json, text/plain, */*',
        ...extraHeaders,
      },
    });

    const respReqId = response.headers.get('x-request-id') ?? null;
    const respTiming = response.headers.get('server-timing') ?? null;
    const rawBody = await response.text();

    let bodyTraces = [];
    try {
      bodyTraces = extractJsonTraceCandidates(JSON.parse(rawBody));
    } catch {
      // Non-JSON response is fine; header channels still work.
    }

    const matchesTrace = (val) => typeof val === 'string'
      && (val === expectedFull || (/^[A-Za-z0-9._]{4,32}-[0-9a-f]{12}$/.test(val) && val.startsWith(expectedAnchorPrefix)));
    const exactLutMatch = respReqId === expectedFull || bodyTraces.some((entry) => entry.value === expectedFull);
    const reqHeaderMatched = matchesTrace(respReqId);
    const timingMatched = typeof respTiming === 'string' && respTiming.includes(expectedTimingPrefix);
    const bodyMatched = bodyTraces.some((entry) => matchesTrace(entry.value));

    if (reqHeaderMatched) headerRequestIdMatches += 1;
    if (timingMatched) serverTimingMatches += 1;
    if (bodyMatched) jsonBodyTraceMatches += 1;

    trials.push({
      round: round + 1,
      httpStatus: response.status,
      sentSeed: seed,
      expectedTraceId: expectedFull,
      observedHeaderRequestId: respReqId,
      observedServerTiming: respTiming,
      observedBodyTraces: bodyTraces,
      matchedChannels: [
        ...(reqHeaderMatched ? ['http-header:x-request-id'] : []),
        ...(timingMatched ? ['http-header:server-timing'] : []),
        ...(bodyMatched ? ['json-body:traceId'] : []),
      ],
      lutBinding: exactLutMatch ? 'canonical-or-supplied-lut' : (reqHeaderMatched || timingMatched || bodyMatched ? 'rekeyed-custom-lut' : 'none'),
    });
  }

  const matchedRounds = trials.filter((t) => t.matchedChannels.length > 0).length;
  const allExactLut = trials.length > 0 && trials.every((t) => t.lutBinding === 'canonical-or-supplied-lut');
  const recognized = matchedRounds === rounds && rounds > 0;
  return {
    recognized,
    confidence: recognized && rounds >= 3
      ? 'DEFINITIVE_CHALLENGE_RESPONSE'
      : matchedRounds > 0
        ? 'PARTIAL_CORRELATION'
        : 'NONE',
    falsePositiveBound: recognized ? `2^-${rounds * (allExactLut ? 48 : 32)}` : null,
    url: targetUrl,
    rounds,
    matchedRounds,
    channels: {
      headerRequestIdMatches,
      serverTimingMatches,
      jsonBodyTraceMatches,
    },
    trials,
  };
}
