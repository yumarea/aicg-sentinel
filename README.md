# AICG Sentinel

Check whether a repository you maintain contains verifiable traces of AI Code Governance (AICG). Sentinel reads project files and reports the evidence it found, including governance files, Skill documents and client instructions. It can also inspect local build artifacts.

## Check a repository

Use Node.js 22 or later. Install Sentinel in your project and run it from the repository root. It works independently of the AICG CLI.

```sh
npm install --save-dev aicg-sentinel
npx aicg-sentinel scan-repo .
```

Read `recognized` for the result and `verifiedLayers` for the supporting checks. For example, a new repository with no AICG files returns `recognized: false`, an empty list of verified layers and exit code 1. A recognized project returns exit code 0. The result describes the evidence in the scanned files. It cannot establish authorship on its own.

Run `npx aicg-sentinel --help` to see the available commands. Use only on your own projects and systems you have permission to inspect. Keep keys outside the package directory.

## What Sentinel checks

Each check looks for different evidence. Which checks can succeed depends on the files and other inputs available.

1. **Layer 1A — Governance State Cryptographic Anchors (`manifest.json`, `technical-standards.json`, `stack-profile.json`)**:
   Verifies 12-hex HMAC/SHA-256 revision tags (`baselineRevision`, `snapshotRevision`, `profileRevision`) bound to the 128-bit anchor words. Survives editing `generatedBy` or changing version strings.
2. **Layer 1B/1C — Tamper-Resistant Skill & Client Adapter Pairs (`source_revision`, `adapter_revision`)**:
   Verifies `SKILL.md` frontmatter `source_revision` against `docs/development/**/*.md` SHA-256 digests and client adapter `adapter_revision` tags across `.agents/skills`, `.claude/skills`, `.dsh/skills`, and `.github/skills`. **Survives deleting `.ai-governance/` completely and globally replacing `"aicg"` across the repository.**
3. **Layer 2 — Gateway-Proof Backend API Request Correlation (`probe-api`)**:
   Sends randomized standard `X-Request-Id` seeds to any live HTTP endpoint (including `400`/`403`/`404` responses behind Nginx/CDN that strip custom `x-*` headers) and checks `X-Request-Id`, `Server-Timing`, and JSON `traceId` against the 128-bit anchor equation ($2^{-144}$ false-positive probability over 3 rounds), **without ever transmitting the secret key over the network**.
4. **Layer 3 — Minified Browser Bundle & DOM Forensics (`scan-bundle`, `probe-web`)**:
   Scans live websites or downloaded/minified Webpack/Vite/Terser `.js` and `.html` bundles for `data-ui-frame`, 32-bit anchor constants (hex, unsigned decimal, signed int32), and 50-element $\mathbb{F}_{257}$ calibration tables (`FRAME_LUT`), supporting both canonical and per-project `--rekey` vectors.
5. **Layer 4 — Compiled Bytecode & Binary Extraction (`scan-binary`)**:
   Parses JVM `.class` `<clinit>` `iastore` bytecode instructions, `.jar` archives (via built-in `node:zlib`), and native little-endian/big-endian binary data sections to extract `FRAME_LUT` and reconstruct the 5 canonical identity claims offline.

## Key Hygiene

Never commit the Mode 1 passphrase to Git. Store it locally in `local/owner-key.json` (git-ignored) or pass `AICG_SENTINEL_KEY` / `--key`:

```json
{
  "passphrase": "<owner-secret-passphrase>"
}
```

## CLI Usage

```bash
# 1. Scan any local repository or git clone (even if .ai-governance was deleted or renamed)
node bin/aicg-sentinel.mjs scan-repo /path/to/suspect-repo

# 2. Scan a downloaded or minified browser JS/HTML bundle
node bin/aicg-sentinel.mjs scan-bundle /path/to/app.min.js

# 3. Probe a live website URL (HTML + HTTP headers + linked JS bundles)
node bin/aicg-sentinel.mjs probe-web https://example.com

# 4. Black-box probe any live Backend API endpoint (survives Nginx custom-header stripping)
node bin/aicg-sentinel.mjs probe-api https://api.example.com/v1/orders

# 5. Extract and decrypt identity claims from compiled Java .class / .jar or native binary
node bin/aicg-sentinel.mjs scan-binary /path/to/service.jar
```
