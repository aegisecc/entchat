#!/usr/bin/env node
'use strict';
/**
 * Offline tool: open a released escrow bundle (JSON from POST /admin/escrow/requests/:id/release).
 *   node scripts/escrow-open.js escrow-private.key escrow-public.b64 release.json
 */
const fs = require('node:fs');
const sodium = require('../src/crypto/sodium');

(async () => {
  const [privFile, pubFile, releaseFile] = process.argv.slice(2);
  if (!releaseFile) { console.error('usage: escrow-open.js <private.key> <public.b64> <release.json>'); process.exit(2); }
  const s = await sodium.ready();
  const sk = sodium.b64.dec(fs.readFileSync(privFile, 'utf8').trim());
  const pk = sodium.b64.dec(fs.readFileSync(pubFile, 'utf8').trim());
  const rel = JSON.parse(fs.readFileSync(releaseFile, 'utf8'));
  const open = (b) => s.crypto_box_seal_open(sodium.b64.dec(b), pk, sk);
  for (const k of rel.keys) console.log(JSON.stringify({ kind: k.kind, keyId: k.key_id, privateKey: sodium.b64.enc(open(k.sealed)) }));
  for (const j of rel.journal) console.log(JSON.stringify({ id: j.id, ...JSON.parse(new TextDecoder().decode(open(j.sealed))) }));
})();
