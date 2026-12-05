// RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
// X-Wing differential, @noble/post-quantum 0.7.1 side (ml_kem768_x25519 from hybrid.js, the X-Wing combiner).
// Reads the JSON lines from xwing_gen.go on stdin and recomputes keygen, deterministic encapsulation and
// every decapsulation. Prints one line per disagreement and a summary.
import { ml_kem768_x25519 as X } from '@noble/post-quantum/hybrid.js';
import { readFileSync } from 'node:fs';
const hex = (u) => Buffer.from(u).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
let n = 0, diff = 0;
const say = (m) => { diff++; console.log('DISAGREE', m); };
for (const line of readFileSync(0, 'utf8').split('\n').filter(Boolean)) {
  const k = JSON.parse(line);
  const { publicKey, secretKey } = X.keygen(unhex(k.seed));
  n++; if (hex(publicKey) !== k.pk) say('keygen pk');
  const e = X.encapsulate(publicKey, unhex(k.eseed));
  n++; if (hex(e.cipherText) !== k.ct || hex(e.sharedSecret) !== k.ss) say('deterministic encapsulation');
  for (const c of k.cases) {
    n++;
    let ss = null, err = null;
    try { ss = hex(X.decapsulate(unhex(c.ct), secretKey)); } catch (x) { err = String(x.message || x); }
    if (c.err || err) {
      if (!(c.err && err)) say(`${c.kind}: circl ${c.err ? 'error: ' + c.err : 'ok'} / noble ${err ? 'throws: ' + err : 'ok'}`);
    } else if (ss !== c.ss) say(`${c.kind}: shared secret differs`);
  }
}
console.log(`cases=${n} disagreements=${diff}`);
