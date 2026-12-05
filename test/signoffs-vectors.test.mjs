// Named sign-offs (SPEC 11.13, a draft): the vectors file is what its generator makes, and the
// generator's signatures check with node:crypto on their own. No implementation in this package
// offers sign-offs yet; the VeilCore web application runs the vectors.
// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const here = (p) => new URL(p, import.meta.url);
const committed = readFileSync(here('../conformance/signoffs-v1.json'), 'utf8');
const V = JSON.parse(committed);

test('the generator makes the committed file, byte for byte', () => {
  const dir = mkdtempSync(join(tmpdir(), 'signoffs-'));
  try {
    const out = join(dir, 'signoffs-v1.json');
    execFileSync(process.execPath, [here('../conformance/signoffs-vectors.mjs').pathname], { env: { ...process.env, SIGNOFFS_OUT: out } });
    assert.equal(readFileSync(out, 'utf8'), committed);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// eddsa-jcs-2022 checked again here with a second, smaller JCS and base58 decoder.
const jcs = (v) =>
  v === null || typeof v !== 'object'
    ? JSON.stringify(v)
    : Array.isArray(v)
      ? `[${v.map(jcs).join(',')}]`
      : `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const unb58 = (s) => {
  let n = 0n;
  for (const c of s) n = n * 58n + BigInt(B58.indexOf(c));
  let h = n.toString(16);
  if (h.length % 2) h = `0${h}`;
  const lead = s.match(/^1*/)[0].length;
  return Buffer.concat([Buffer.alloc(lead), Buffer.from(n === 0n ? '' : h, 'hex')]);
};
const sha = (s) => createHash('sha256').update(s, 'utf8').digest();
const proofsVerify = (obj) =>
  obj.proof.every((p) => {
    const { proof, ...doc } = obj;
    const { proofValue, ...options } = p;
    const did = p.verificationMethod.split('#')[0];
    const raw = unb58(did.slice('did:key:z'.length)).subarray(2);
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' });
    return verify(null, Buffer.concat([sha(jcs(options)), sha(jcs(doc))]), key, unb58(proofValue.slice(1)));
  });

test('every object of correct form has the id and proofs the text says', () => {
  for (const { object, id } of V.objects) {
    assert.equal(createHash('sha256').update(jcs(object), 'utf8').digest('hex'), id);
    assert.ok(proofsVerify(object));
  }
});

test('in the histories, only the sign-offs the report calls bad-signature fail to verify (objects set aside for their form aside)', () => {
  let bad = 0;
  for (const h of V.histories) {
    const badIds = new Set(h.expect.signoffs.filter((s) => s.findings.includes('bad-signature')).map((s) => s.id));
    const outOfForm = new Set(h.expect.setAside.filter((x) => x.why === 'form').map((x) => x.id));
    for (const o of h.input.objects) {
      const id = createHash('sha256').update(jcs(o), 'utf8').digest('hex');
      if (outOfForm.has(id)) continue;
      assert.equal(proofsVerify(o), !badIds.has(id), `${h.name}: ${o.type[1]} ${id}`);
      if (badIds.has(id)) bad += 1;
    }
  }
  assert.equal(bad, 1);
});

test('the file holds no lone surrogate; the one refusal that needs one names a marker to replace', () => {
  const text = readFileSync(new URL('../conformance/signoffs-v1.json', import.meta.url), 'utf8');
  assert.ok(!/\\ud[89ab][0-9a-f]{2}(?!\\ud[c-f])|(?<!\\ud[89ab][0-9a-f]{2})\\ud[c-f][0-9a-f]{2}/i.test(text));
  const marked = V.refusals.filter((r) => r.loneSurrogate !== undefined);
  assert.equal(marked.length, 1);
  assert.equal(marked[0].loneSurrogate, '<U+D800>');
  assert.equal(JSON.stringify(marked[0].object).split('<U+D800>').length, 2);
});

test('the counts SPEC 11.13 states', () => {
  assert.equal(V.nameCommits.length, 6);
  assert.equal(V.objects.length, 5);
  assert.equal(V.refusals.length, 74);
  assert.equal(V.histories.length, 140);
});

test('the two cap refusals break their own rule: 65 proofs by 65 keys that each verify; the deep one adds no member', () => {
  const proofs = V.refusals.find((r) => r.rule === 'proofs').object;
  const vms = proofs.proof.map((p) => p.verificationMethod);
  assert.equal(vms.length, 65);
  assert.deepEqual(vms, [...new Set(vms)].sort());
  assert.ok(proofsVerify(proofs));
  const deep = V.refusals.find((r) => r.rule === 'depth').object;
  assert.deepEqual(Object.keys(deep.credentialSubject).sort(), Object.keys(V.objects.find((o) => o.kind === 'signoff').object.credentialSubject).sort());
  assert.equal(deep.proof.length, 1);
});
