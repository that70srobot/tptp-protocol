#!/usr/bin/env node
'use strict';

import fs from 'node:fs';
import { verifyBundleOffline } from '../src/protocol.mjs';

function printUsage() {
  console.error('Usage: tptp-verify <bundle.tptp.json | -> [--artifact <file>] [--trusted-keys <keys.json>] [--json]');
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const args = process.argv.slice(2);
  let inputPath = '';
  let artifactPath = '';
  let trustedKeysPath = '';
  let jsonMode = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') jsonMode = true;
    else if (a === '--artifact') artifactPath = args[++i] || '';
    else if (a === '--trusted-keys') trustedKeysPath = args[++i] || '';
    else if (a === '-h' || a === '--help') { printUsage(); process.exit(0); }
    else if (!inputPath) inputPath = a;
  }

  if (!inputPath) {
    printUsage();
    process.exit(1);
  }

  const rawText = inputPath === '-' ? await readStdin() : fs.readFileSync(inputPath, 'utf8');
  let bundle;
  try {
    bundle = JSON.parse(rawText);
  } catch (err) {
    const out = { ok: false, status: 'QUARANTINED', errors: [`Invalid JSON: ${err.message}`] };
    console.log(jsonMode ? JSON.stringify(out, null, 2) : `FAIL [QUARANTINED] — ${out.errors[0]}`);
    process.exit(1);
  }

  const rawArtifactBytes = artifactPath ? fs.readFileSync(artifactPath) : null;
  let trustedKeys = null;
  if (trustedKeysPath) {
    trustedKeys = JSON.parse(fs.readFileSync(trustedKeysPath, 'utf8'));
  }
  const result = verifyBundleOffline(bundle, { rawArtifactBytes, trustedKeys });

  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(result.summary);
    for (const [k, v] of Object.entries(result.checks)) {
      if (v === null) continue;
      console.log(`  ${v ? '✓' : '✗'} ${k}`);
    }
    if (result.errors.length) {
      for (const e of result.errors) console.error(`  ! ${e}`);
    }
  }
  process.exit(result.ok ? 0 : 1);
}

main().catch((err) => {
  console.error(`FAIL [QUARANTINED] — ${err.message}`);
  process.exit(1);
});
