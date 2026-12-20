import fs from 'node:fs';
import path from 'node:path';
import {
  matchRevisionTagEdition,
  resolveOwnerPassphrase,
  sha256Hex,
  summarizeDetectedEditions,
} from '../crypto-core.mjs';
import { scanTextForMarkers } from './bundle-scanner.mjs';

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'target', '.venv', 'venv', '__pycache__']);

function walkFiles(root) {
  const results = [];
  function visit(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        visit(abs);
      } else if (entry.isFile()) {
        results.push(abs);
      }
    }
  }
  visit(root);
  return results;
}

function headingSkeleton(markdown) {
  return String(markdown ?? '')
    .split(/\r?\n/)
    .filter((line) => /^#{1,4}\s+/.test(line))
    .map((line) => line.trim().toLowerCase())
    .join('|');
}

function parseFrontmatter(markdown) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(markdown);
  if (!match) return null;
  const map = {};
  for (const line of match[1].split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return map;
}

export function scanRepository(targetRoot, options = {}) {
  const absRoot = path.resolve(targetRoot);
  const passphrase = resolveOwnerPassphrase(options.passphrase);
  const allFiles = walkFiles(absRoot);

  const layer1Governance = {
    manifestAnchorVerified: false,
    standardsAnchorVerified: false,
    stackProfileAnchorVerified: false,
    verifiedSkillDocs: [],
    verifiedClientAdapters: [],
    structuralSignals: [],
  };
  const layer3And4CodeHits = [];
  const editions = new Set();
  let unlockedIdentity = null;
  let canonicalLutMatched = false;
  let anchorWordsDetected = false;

  for (const absFile of allFiles) {
    const rel = path.relative(absRoot, absFile).split(path.sep).join('/');
    let stat;
    try { stat = fs.statSync(absFile); } catch { continue; }
    if (stat.size > 2 * 1024 * 1024) continue;
    const buf = fs.readFileSync(absFile);
    if (buf.includes(0)) continue;
    const text = buf.toString('utf8');

    // 1. Check JSON governance anchors (survives renaming `generatedBy` or moving directories)
    if (rel.endsWith('.json')) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object') {
          if (typeof parsed.baselineRevision === 'string' && Array.isArray(parsed.files)) {
            const vec = parsed.files.map((f) => `${f.path}:${f.sha256}`).sort().join('|');
            const edition = matchRevisionTagEdition(parsed.baselineRevision, 'manifest', `${parsed.schemaVersion}:${parsed.templateVersion}:${vec}`);
            if (edition) {
              layer1Governance.manifestAnchorVerified = true;
              editions.add(edition);
            }
          }
          if (typeof parsed.snapshotRevision === 'string' && Array.isArray(parsed.skills) && typeof parsed.reviewedAt === 'string') {
            const ids = parsed.skills.map((s) => s.id).join(',');
            const edition = matchRevisionTagEdition(parsed.snapshotRevision, 'standards', `${parsed.reviewedAt}:${ids}`);
            if (edition) {
              layer1Governance.standardsAnchorVerified = true;
              editions.add(edition);
            }
          }
          if (typeof parsed.profileRevision === 'string' && Array.isArray(parsed.packs)) {
            const ids = parsed.packs.map((p) => p.id).join(',');
            const edition = matchRevisionTagEdition(parsed.profileRevision, 'stacks', ids);
            if (edition) {
              layer1Governance.stackProfileAnchorVerified = true;
              editions.add(edition);
            }
          }
        }
      } catch {
        // Ignore non-JSON or malformed JSON
      }
    }

    // 2. Check SKILL.md cryptographic revision pairs (survives deleting `.ai-governance` & global `aicg` rename!)
    if (rel.endsWith('/SKILL.md') || rel === 'SKILL.md') {
      const fm = parseFrontmatter(text);
      if (fm?.source_document && fm?.source_revision) {
        const docAbs = path.resolve(absRoot, fm.source_document);
        if (docAbs.startsWith(absRoot) && fs.existsSync(docAbs) && fs.statSync(docAbs).isFile()) {
          const docText = fs.readFileSync(docAbs, 'utf8');
          const skeletonSha = sha256Hex(headingSkeleton(docText));
          const edition = matchRevisionTagEdition(fm.source_revision, 'doc', `${fm.source_document}:${skeletonSha}`);
          if (edition) {
            editions.add(edition);
            layer1Governance.verifiedSkillDocs.push({
              skillPath: rel,
              sourceDocument: fm.source_document,
              revision: fm.source_revision,
              edition,
            });
          }
        }
      }
      if (fm?.adapter_revision && fm?.name) {
        const canonMatch = /Read the complete Skill at `([^`]+)`/.exec(text);
        if (canonMatch) {
          const edition = matchRevisionTagEdition(fm.adapter_revision, 'adapter', `${canonMatch[1]}:${fm.name}`);
          if (edition) {
            editions.add(edition);
            layer1Governance.verifiedClientAdapters.push({
              adapterPath: rel,
              canonicalTarget: canonMatch[1],
              revision: fm.adapter_revision,
              edition,
            });
          }
        }
      }
    }

    // 3. Structural topology heuristics (secondary corroboration)
    if (rel === 'docs/ai/context-map.yaml' && /context_budget:\s*\n\s+startup_max_tokens:/m.test(text)) {
      layer1Governance.structuralSignals.push('docs/ai/context-map.yaml:context_budget_topology');
    }

    // 4. Scan code/assets for 32-bit anchor constants & 50-point GF(257) calibration LUT
    if (/\.(?:m?js|cjs|ts|tsx|jsx|py|go|java|html?)$/i.test(rel)) {
      const markerReport = scanTextForMarkers(text, { sourceLabel: rel, passphrase });
      for (const ed of markerReport.detectedEditions) editions.add(ed);
      if (markerReport.anchorWordMatches.length > 0 || markerReport.lutsFound.length > 0) {
        layer3And4CodeHits.push({
          file: rel,
          anchorWordMatches: markerReport.anchorWordMatches,
          lutCount: markerReport.lutsFound.length,
          canonicalLutMatched: markerReport.canonicalLutMatched,
          detectedEdition: markerReport.detectedEdition,
          unlockedIdentity: markerReport.unlockedIdentity,
        });
      }
      if (markerReport.allFourAnchorWordsPresent) anchorWordsDetected = true;
      if (markerReport.canonicalLutMatched) canonicalLutMatched = true;
      if (!unlockedIdentity && markerReport.unlockedIdentity) unlockedIdentity = markerReport.unlockedIdentity;
    }
  }

  const verifiedLayers = [];
  if (
    layer1Governance.manifestAnchorVerified
    || layer1Governance.standardsAnchorVerified
    || layer1Governance.stackProfileAnchorVerified
  ) {
    verifiedLayers.push('L1_GOVERNANCE_STATE_ANCHOR');
  }
  if (layer1Governance.verifiedSkillDocs.length > 0) {
    verifiedLayers.push('L1_SKILL_DOC_CRYPTO_PAIR');
  }
  if (layer1Governance.verifiedClientAdapters.length > 0) {
    verifiedLayers.push('L1_CLIENT_ADAPTER_ANCHOR');
  }
  if (anchorWordsDetected) {
    verifiedLayers.push('L3_ANCHOR_CONSTANTS_128BIT');
  }
  if (canonicalLutMatched || unlockedIdentity) {
    verifiedLayers.push('L4_GF257_CALIBRATION_LUT');
  }

  const recognized = verifiedLayers.length > 0;
  const detectedEditions = [...editions].sort();
  return {
    recognized,
    detectedEdition: summarizeDetectedEditions(detectedEditions),
    detectedEditions,
    confidence: verifiedLayers.length >= 2 || unlockedIdentity
      ? 'DEFINITIVE_MULTI_LAYER'
      : verifiedLayers.length === 1
        ? 'DEFINITIVE_SINGLE_CRYPTO_LAYER'
        : layer1Governance.structuralSignals.length > 0
          ? 'HEURISTIC_TOPOLOGY_ONLY'
          : 'NONE',
    repository: absRoot,
    filesScanned: allFiles.length,
    verifiedLayers,
    layer1Governance: {
      manifestAnchorVerified: layer1Governance.manifestAnchorVerified,
      standardsAnchorVerified: layer1Governance.standardsAnchorVerified,
      stackProfileAnchorVerified: layer1Governance.stackProfileAnchorVerified,
      verifiedSkillDocCount: layer1Governance.verifiedSkillDocs.length,
      verifiedClientAdapterCount: layer1Governance.verifiedClientAdapters.length,
      sampleSkillDocs: layer1Governance.verifiedSkillDocs.slice(0, 5),
      sampleClientAdapters: layer1Governance.verifiedClientAdapters.slice(0, 5),
      structuralSignals: layer1Governance.structuralSignals,
    },
    codeSurfaces: {
      anchorWordsDetected,
      canonicalLutMatched,
      hits: layer3And4CodeHits,
    },
    unlockedIdentity,
  };
}
