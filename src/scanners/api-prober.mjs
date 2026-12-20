import crypto from 'node:crypto';
import {
  computeExpectedRequestTag,
  summarizeDetectedEditions,
} from '../crypto-core.mjs';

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

function matchTrialAgainstCandidates(seed, candidates, respReqId, respTiming, bodyTraces) {
  const tracePattern = /^[A-Za-z0-9._]{4,32}-[0-9a-f]{12}$/;
  for (const cand of candidates) {
    const expectedFull = `${seed}-${cand.fullTag12}`;
    const expectedAnchorPrefix = `${seed}-${cand.anchorPart8}`;
    const matchesTrace = (val) => typeof val === 'string'
      && (val === expectedFull || (tracePattern.test(val) && val.startsWith(expectedAnchorPrefix)));
    const reqHeaderMatched = matchesTrace(respReqId);
    const timingMatched = typeof respTiming === 'string' && respTiming.includes(cand.anchorPart8);
    const bodyMatched = bodyTraces.some((entry) => matchesTrace(entry.value));
    if (reqHeaderMatched || timingMatched || bodyMatched) {
      const exactLutMatch = respReqId === expectedFull || bodyTraces.some((entry) => entry.value === expectedFull);
      return {
        edition: cand.edition,
        expectedFull,
        reqHeaderMatched,
        timingMatched,
        bodyMatched,
        exactLutMatch,
      };
    }
  }
  return null;
}

// Black-box HTTP Backend API Prober.
// Sends randomized `X-Request-Id` seeds and checks response headers (`X-Request-Id`, `Server-Timing`)
// AND JSON body fields (`traceId`, `requestId`, `correlationId`) — surviving Nginx/CDN header stripping,
// recognizing both Basic and Advanced editions black-box without sending the owner's secret key.
export async function probeBackendApi(targetUrl, {
  rounds = 3,
  method = 'GET',
  lut = null,
  extraHeaders = {},
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof fetchImpl !== 'function') throw new Error('fetch implementation is required.');
  const trials = [];
  const editions = new Set();
  let headerRequestIdMatches = 0;
  let serverTimingMatches = 0;
  let jsonBodyTraceMatches = 0;

  for (let round = 0; round < rounds; round += 1) {
    const seed = `prb${crypto.randomBytes(4).toString('hex')}`;
    const candidates = ['basic', 'advanced'].map((edition) => ({
      edition,
      ...computeExpectedRequestTag(seed, { edition, ...(lut ? { lut } : {}) }),
    }));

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

    const hit = matchTrialAgainstCandidates(seed, candidates, respReqId, respTiming, bodyTraces);
    const reqHeaderMatched = Boolean(hit?.reqHeaderMatched);
    const timingMatched = Boolean(hit?.timingMatched);
    const bodyMatched = Boolean(hit?.bodyMatched);
    if (hit) editions.add(hit.edition);

    if (reqHeaderMatched) headerRequestIdMatches += 1;
    if (timingMatched) serverTimingMatches += 1;
    if (bodyMatched) jsonBodyTraceMatches += 1;

    trials.push({
      round: round + 1,
      httpStatus: response.status,
      sentSeed: seed,
      expectedTraceId: hit?.expectedFull ?? `${seed}-${candidates[0].fullTag12}`,
      observedHeaderRequestId: respReqId,
      observedServerTiming: respTiming,
      observedBodyTraces: bodyTraces,
      matchedChannels: [
        ...(reqHeaderMatched ? ['http-header:x-request-id'] : []),
        ...(timingMatched ? ['http-header:server-timing'] : []),
        ...(bodyMatched ? ['json-body:traceId'] : []),
      ],
      detectedEdition: hit?.edition ?? null,
      lutBinding: hit?.exactLutMatch ? 'canonical-or-supplied-lut' : (hit ? 'rekeyed-custom-lut' : 'none'),
    });
  }

  const matchedRounds = trials.filter((t) => t.matchedChannels.length > 0).length;
  const allExactLut = trials.length > 0 && trials.every((t) => t.lutBinding === 'canonical-or-supplied-lut');
  const recognized = matchedRounds === rounds && rounds > 0;
  const detectedEditions = [...editions].sort();
  return {
    recognized,
    detectedEdition: summarizeDetectedEditions(detectedEditions),
    detectedEditions,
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
