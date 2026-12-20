#!/usr/bin/env node
import {
  probeBackendApi,
  probeLiveWebsite,
  resolveOwnerPassphrase,
  scanBinaryArtifact,
  scanBundleTarget,
  scanRepository,
  unlockCalibrationVector,
  verifyClaimsKeyless,
} from '../src/index.mjs';

function printHelp() {
  console.log(`aicg-sentinel — Isolated multi-layer AICG recognition & forensics CLI

Commands:
  aicg-sentinel scan-repo <repo-dir> [--key <passphrase>]
      Detect AICG usage across 5 anti-counterfeiting layers (survives deleting .ai-governance & global "aicg" renaming) and unlock embedded LUTs.

  aicg-sentinel scan-bundle <file-or-dir> [--key <passphrase>]
      Inspect downloaded/minified browser JS/HTML bundles for 128-bit anchor words, DOM frame tags, and 50-point GF(257) calibration LUTs.

  aicg-sentinel probe-web <https://site-url> [--key <passphrase>]
      Fetch live website HTML + linked JS bundles + HTTP headers and perform multi-layer recognition & GF(257) identity decryption.

  aicg-sentinel probe-api <https://api-url> [--rounds 3] [--method GET]
      Gateway-proof black-box Backend API prober using randomized X-Request-Id seeds across X-Request-Id, Server-Timing, and JSON traceId.

  aicg-sentinel scan-binary <compiled.class|app.jar|binary> [--key <passphrase>]
      Extract GF(257) calibration arrays & anchor words from compiled JVM .class/.jar bytecode or native binaries and unlock identity claims.

  aicg-sentinel unlock [--key <passphrase>] [--nonce <32-hex>] [--lut-json <50-int-json>]
      Run Mode 1 GF(257) + PBKDF2-HMAC-SHA256 algebraic reconstruction directly.

  aicg-sentinel verify-claims --claims-json '<json-array>'
      Run Mode 2 keyless commitment verification against canonical SHA-256 commitments.

Key resolution order:
  1. --key <passphrase>
  2. AICG_SENTINEL_KEY environment variable
  3. Git-ignored local/owner-key.json
`);
}

function parseCli(argv) {
  const args = [...argv];
  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    return { command: 'help', target: null, options: {} };
  }
  const command = args.shift();
  let target = null;
  const options = {};
  while (args.length > 0) {
    const token = args.shift();
    if (!token.startsWith('-')) {
      if (target !== null) throw new Error(`Unexpected positional argument: ${token}`);
      target = token;
      continue;
    }
    const eq = token.indexOf('=');
    const flag = eq === -1 ? token : token.slice(0, eq);
    const nextVal = () => {
      if (eq !== -1) return token.slice(eq + 1);
      const val = args.shift();
      if (!val) throw new Error(`Option ${flag} requires a value.`);
      return val;
    };
    if (flag === '--help' || flag === '-h') return { command: 'help', target, options };
    if (flag === '--json') options.json = true;
    else if (flag === '--key' || flag === '--passphrase') options.passphrase = nextVal();
    else if (flag === '--rounds') options.rounds = Number(nextVal());
    else if (flag === '--method') options.method = nextVal();
    else if (flag === '--nonce') options.nonce = nextVal();
    else if (flag === '--lut-json') options.lut = JSON.parse(nextVal());
    else if (flag === '--claims-json') options.claims = JSON.parse(nextVal());
    else throw new Error(`Unknown option: ${flag}`);
  }
  return { command, target, options };
}

try {
  const { command, target, options } = parseCli(process.argv.slice(2));
  if (command === 'help') {
    printHelp();
    process.exit(0);
  }
  let result;
  if (command === 'scan-repo') {
    result = scanRepository(target ?? '.', options);
  } else if (command === 'scan-bundle') {
    if (!target) throw new Error('scan-bundle requires <file-or-dir>.');
    result = scanBundleTarget(target, options);
  } else if (command === 'probe-web') {
    if (!target) throw new Error('probe-web requires <url>.');
    result = await probeLiveWebsite(target, options);
  } else if (command === 'probe-api') {
    if (!target) throw new Error('probe-api requires <url>.');
    result = await probeBackendApi(target, options);
  } else if (command === 'scan-binary') {
    if (!target) throw new Error('scan-binary requires <file>.');
    result = scanBinaryArtifact(target, options);
  } else if (command === 'unlock') {
    const passphrase = resolveOwnerPassphrase(options.passphrase);
    result = unlockCalibrationVector({
      passphrase,
      ...(options.nonce ? { nonce: options.nonce } : {}),
      ...(options.lut ? { lut: options.lut } : {}),
    });
  } else if (command === 'verify-claims') {
    result = verifyClaimsKeyless(options.claims);
  } else {
    throw new Error(`Unknown command "${command}". Run aicg-sentinel --help.`);
  }

  console.log(JSON.stringify(result, null, 2));
  const ok = result?.recognized === true || result?.verified === true || result?.ok === true;
  if (!ok) process.exitCode = 1;
} catch (error) {
  console.error(JSON.stringify({ ok: false, error: error?.message ?? String(error) }, null, 2));
  process.exitCode = 1;
}
