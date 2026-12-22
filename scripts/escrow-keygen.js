#!/usr/bin/env node
'use strict';
/**
 * Generate the organisation's escrow keypair. RUN ON AN OFFLINE / AIR-GAPPED MACHINE.
 * The public key goes into ESCROW_PUBLIC_KEY on the server. The private key must be split
 * (e.g. Shamir 3-of-5 on hardware tokens) or stored in an HSM - never on the chat server.
 */
const fs = require('node:fs');
const sodium = require('../src/crypto/sodium');

(async () => {
  const s = await sodium.ready();
  const kp = s.crypto_box_keypair();
  const out = process.argv[2] || 'escrow-private.key';
  fs.writeFileSync(out, sodium.b64.enc(kp.privateKey), { mode: 0o600, flag: 'wx' });
  console.log(`ESCROW_PUBLIC_KEY=${sodium.b64.enc(kp.publicKey)}`);
  console.log(`private key written to ${out} (move it offline NOW)`);
})();
