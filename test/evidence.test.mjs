// Evidence packages: built by the SDK, checked by the bundled verify.py with nothing but
// Python's standard library, and by the TypeScript checker. Tampering with any file fails.
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { computeCommitment, buildBatch, buildEvidencePackage, verifyEvidencePackage, COMMITMENT_ALGORITHM } from '../dist/index.js';

const record = async (id) => {
  const r = {
    formatVersion: '0.1', recordId: id, subjectType: 'plant-variety', profile: 'veilcore/profile/plant-variety/v1',
    commitment: '', commitmentAlgorithm: COMMITMENT_ALGORITHM,
    anchor: { chain: 'midnight', network: 'preprod' }, sealedAt: '2026-10-03T12:00:00Z',
    holder: { id: 'vc_hld_test' }, parents: [], attestations: [],
    profileData: { denomination: 'Harbour Mist', nonce: createHash('sha256').update(id).digest('hex') },
  };
  r.commitment = await computeCommitment(r);
  return r;
};

const write = (files) => {
  const dir = mkdtempSync(join(tmpdir(), 'vc-evidence-'));
  for (const [n, b] of Object.entries(files)) writeFileSync(join(dir, n), b);
  return dir;
};
const runPy = (dir) => spawnSync('python3', [join(dir, 'verify.py')], { encoding: 'utf8' });

const setup = async () => {
  const recs = await Promise.all(['a', 'b', 'c'].map((x) => record(`vc_rec_ev_${x}`)));
  const batch = await buildBatch(recs.map((r) => r.commitment), 'B-TEST', '2026-10-03T12:05:00Z');
  const proof = { ...batch.proofs[recs[1].commitment], anchor: { chain: 'midnight', network: 'preprod', txHash: 'ab'.repeat(32), blockHeight: 2808047 } };
  const rootBin = Buffer.from(batch.root, 'hex');
  const header = Buffer.concat([Buffer.from('\x00OpenTimestamps\x00\x00Proof\x00', 'latin1'), Buffer.from([0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94])]);
  const ots = Buffer.concat([header, Buffer.from([0x01, 0x08]), createHash('sha256').update(rootBin).digest(), Buffer.from([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 0x00])]);
  return { rec: recs[1], proof, rootBin, ots };
};

test('a package passes its own verify.py with plain Python, and the TypeScript checker', async () => {
  const { rec, proof, rootBin, ots } = await setup();
  const files = await buildEvidencePackage({ record: rec, proof, opentimestamps: { rootBin, ots }, generatedAt: '2026-10-03T13:00:00Z' });
  assert.deepEqual(Object.keys(files).sort(), ['DECLARATION-TEMPLATE.txt', 'MANIFEST.json', 'README.txt', 'inclusion-proof.json', 'record.json', 'root.bin', 'root.bin.ots', 'verify.py']);
  const dir = write(files);
  const r = runPy(dir);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /the record is exactly as it was when sealed/);
  assert.match(r.stdout, /root\.bin\.ots is an OpenTimestamps proof for root\.bin/);
  assert.match(r.stdout, /confirm transaction abab/);
  assert.match(r.stdout, /every offline check passed/);
  const ts = await verifyEvidencePackage(files);
  assert.equal(ts.ok, true, JSON.stringify(ts.checks));
  assert.match(new TextDecoder().decode(files['README.txt']), /does not establish/i);
  assert.match(new TextDecoder().decode(files['README.txt']), /TEST NETWORK: the ledger anchor is on midnight preprod/);
});

test('changing any byte of the record is caught by both checkers', async () => {
  const { rec, proof } = await setup();
  const files = await buildEvidencePackage({ record: rec, proof });
  const tampered = JSON.parse(new TextDecoder().decode(files['record.json']));
  tampered.profileData.denomination = 'Harbour Mist 2';
  files['record.json'] = new TextEncoder().encode(JSON.stringify(tampered, null, 2) + '\n');
  const dir = write(files);
  const r = runPy(dir);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /record\.json has changed/);
  assert.match(r.stdout, /SOME CHECKS FAILED/);
  assert.equal((await verifyEvidencePackage(files)).ok, false);
});

test('a forged manifest does not save a tampered record: the commitment still fails', async () => {
  const { rec, proof } = await setup();
  const files = await buildEvidencePackage({ record: rec, proof });
  const tampered = JSON.parse(new TextDecoder().decode(files['record.json']));
  tampered.sealedAt = '2020-01-01T00:00:00Z'; // backdating
  files['record.json'] = new TextEncoder().encode(JSON.stringify(tampered, null, 2) + '\n');
  const m = JSON.parse(new TextDecoder().decode(files['MANIFEST.json']));
  m.files['record.json'] = createHash('sha256').update(files['record.json']).digest('hex');
  files['MANIFEST.json'] = new TextEncoder().encode(JSON.stringify(m));
  const r = runPy(write(files));
  assert.equal(r.status, 1);
  assert.match(r.stdout, /but the record states/);
});

test('a package is refused for a record that does not match itself or its proof', async () => {
  const { rec, proof } = await setup();
  await assert.rejects(buildEvidencePackage({ record: { ...rec, commitment: '00'.repeat(32) } }), /does not match its own commitment/);
  const other = await record('vc_rec_ev_other');
  await assert.rejects(buildEvidencePackage({ record: other, proof }), /different record/);
});

test('a package is refused for an anchor whose contract address is not 64 lowercase hex (SPEC 9.4)', async () => {
  const { rec, proof } = await setup();
  const good = 'a04de0a2684f3713276325649540c7278ffd07cba8b014e7489844f319a02347';
  for (const bad of [good.toUpperCase(), `0x${good}`, good.slice(1), ` ${good}`, '', 42, null]) {
    const anchor = { chain: 'midnight', network: 'mainnet', txHash: 'ab'.repeat(32), contractAddress: bad };
    await assert.rejects(buildEvidencePackage({ record: rec, proof: { ...proof, anchor } }), /the inclusion proof's anchor names contract address .* not 64 lowercase hex characters/, String(bad));
    // On the record itself: the anchor is not in the commitment, so the record still matches it.
    for (const recordAnchor of [anchor, [{ chain: 'midnight', network: 'preprod' }, anchor]]) {
      await assert.rejects(buildEvidencePackage({ record: { ...rec, anchor: recordAnchor } }), /the record's anchor names contract address .* not 64 lowercase hex characters/, String(bad));
    }
  }
  // 64 lowercase hex, or no address at all, builds.
  await buildEvidencePackage({ record: rec, proof: { ...proof, anchor: { chain: 'midnight', network: 'mainnet', txHash: 'ab'.repeat(32), contractAddress: good } } });
  await buildEvidencePackage({ record: { ...rec, anchor: { chain: 'midnight', network: 'mainnet', contractAddress: good } } });
  await buildEvidencePackage({ record: rec, proof });
});

test('verify.py is the conformance-tested implementation, unchanged', () => {
  const impl = readFileSync(new URL('../conformance/impl.py', import.meta.url), 'utf8');
  const bundled = readFileSync(new URL('../src/evidence-verifier.generated.ts', import.meta.url), 'utf8');
  const py = JSON.parse(bundled.slice(bundled.indexOf('= ') + 2, bundled.lastIndexOf(';')));
  const body = impl.replace(/\nif __name__ == "__main__":\n    main\(\)\n?$/, '\n');
  assert.ok(py.startsWith(body), 'verify.py starts with conformance/impl.py exactly');
  void execFileSync;
});

// ── RFC 3161 tokens in a package (fixtures from test/fixtures/rfc3161, TEST-ONLY keys)

const fx = (p) => new URL(`./fixtures/rfc3161/${p}`, import.meta.url);
const hasOpenssl = spawnSync('openssl', ['ts', '-help'], { encoding: 'utf8' }).status === 0;
const tsaPackage = async (recordToken) => {
  const rec = JSON.parse(readFileSync(fx('record.json'), 'utf8'));
  rec.anchor = [
    { chain: 'midnight', network: 'undeployed' },
    { kind: 'rfc3161', chain: 'n/a', network: 'n/a', tsa: 'TEST TSA tsa-p256', token: readFileSync(fx(recordToken)).toString('base64') },
  ];
  const proof = JSON.parse(readFileSync(fx('proof.json'), 'utf8'));
  proof.anchor = { kind: 'rfc3161', chain: 'n/a', network: 'n/a', token: readFileSync(fx('tokens/batch-p256.tst')).toString('base64') };
  return buildEvidencePackage({ record: rec, proof, generatedAt: '2026-10-03T13:00:00Z' });
};

test('RFC 3161 tokens are carried, checked by TypeScript, and handed to openssl by verify.py', async () => {
  // The record's token is given as a full TimeStampResp; the package carries the token alone.
  const files = await tsaPackage('tokens/rsa-sha256.tsr');
  assert.deepEqual(files['rfc3161-record-1.tst'], new Uint8Array(readFileSync(fx('tokens/rsa-sha256.tst'))));
  assert.ok(files['rfc3161-batch.tst'] && files['commitment.bin'] && files['root.bin']);
  const ts = await verifyEvidencePackage(files);
  assert.equal(ts.ok, true, JSON.stringify(ts.checks.filter((c) => !c.ok)));
  assert.ok(ts.checks.some((c) => c.ok && /^rfc3161-record-1\.tst: the imprint is the SHA-256/.test(c.what)));
  assert.ok(ts.checks.some((c) => c.ok && /^rfc3161-batch\.tst: the TSA states 20/.test(c.what)));
  assert.ok(ts.notChecked.includes('rfc3161-record-1.tst: certificate chain to a trusted root'));

  const dir = write(files);
  const r = runPy(dir);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /rfc3161-record-1\.tst is the RFC 3161 token the record states, over commitment\.bin/);
  assert.match(r.stdout, /rfc3161-batch\.tst is the RFC 3161 token the inclusion proof states, over root\.bin/);
  const commands = [...r.stdout.matchAll(/openssl ts -verify .*$/gm)].map((m) => m[0]);
  assert.deepEqual(commands, [
    'openssl ts -verify -data commitment.bin -in rfc3161-record-1.tst -token_in -CAfile TSA-ROOT.pem',
    'openssl ts -verify -data root.bin -in rfc3161-batch.tst -token_in -CAfile TSA-ROOT.pem',
  ]);
  if (hasOpenssl) {
    // The printed commands work, given the (test) TSA root.
    writeFileSync(join(dir, 'TSA-ROOT.pem'), readFileSync(fx('certs/ca.pem')));
    for (const c of commands) {
      const o = spawnSync('sh', ['-c', c], { cwd: dir, encoding: 'utf8' });
      assert.equal(o.status, 0, c + '\n' + o.stdout + o.stderr);
      assert.match(o.stdout, /Verification: OK/);
    }
  }
});

test('a token over the wrong bytes fails the TypeScript check, and the openssl command verify.py prints', async () => {
  // The batch token stated as if it stamped the record.
  const files = await tsaPackage('tokens/batch-p256.tst');
  const ts = await verifyEvidencePackage(files);
  assert.equal(ts.ok, false);
  assert.ok(ts.checks.some((c) => !c.ok && /^rfc3161-record-1\.tst: the imprint/.test(c.what)));
  const dir = write(files);
  const r = runPy(dir);
  assert.match(r.stdout, /to do\] verify its signature and imprint/, 'Python lists it as to do, and cannot catch it');
  if (hasOpenssl) {
    writeFileSync(join(dir, 'TSA-ROOT.pem'), readFileSync(fx('certs/ca.pem')));
    const o = spawnSync('sh', ['-c', 'openssl ts -verify -data commitment.bin -in rfc3161-record-1.tst -token_in -CAfile TSA-ROOT.pem'], { cwd: dir, encoding: 'utf8' });
    assert.notEqual(o.status, 0);
  }
});

// ── Several contracts (SPEC 9.2.1 and 9.4): verify.py names the contract a ledger anchor's
// transaction must have called, from the pinned list it carries, and dates nothing on any other.

const pinnedInVerifyPy = (py) => {
  const dir = write({ 'verify.py': py });
  const out = execFileSync('python3', ['-I', '-c', 'import json,runpy,sys; print(json.dumps(runpy.run_path(sys.argv[1], run_name="pinned")["_PINNED_CONTRACTS"]))', join(dir, 'verify.py')], { encoding: 'utf8' });
  return JSON.parse(out);
};
const bundledPy = () => {
  const bundled = readFileSync(new URL('../src/evidence-verifier.generated.ts', import.meta.url), 'utf8');
  return JSON.parse(bundled.slice(bundled.indexOf('= ') + 2, bundled.lastIndexOf(';')));
};
const V1_MAIN = 'a04de0a2684f3713276325649540c7278ffd07cba8b014e7489844f319a02347';
const V1_CLAIMS = 'ef763eb4ad1846b716dbfa90c00560a9a943ffb4d1fc638b0707df5adefd070d';
// Version 2 on mainnet (25 November 2026): deployed for testing by VeilCore, not yet independently
// reviewed. Copied from deployments/mainnet.json in the VeilCore repository.
const V2_MAIN = '2f3392b65bec383d7b33e9883233e8f7e9c9fd696ba4e135e9cb86cf5abf7406';
const V2_CLAIMS = 'f5bc670dcd8a759a4c0476bc1b7e4183a3f7e3727ee3af7fb54e955fa607f1dc';
const V2_STATUS = /deployed on mainnet for testing by VeilCore\. It is not yet independently reviewed and not for your records\./;
// As of 0.19.1, in the site's words; verify.py reads no chain state, so it says so.
const V2_KEYS = /\n {8}Who can change that contract, as of this release: one key, not yet handed to the committee\. This file does not read the contract's state, so check it on chain\.\n/;

test("verify.py's mainnet main contracts are SPEC 9.2.1's rows, and its list is well formed", () => {
  const pinned = pinnedInVerifyPy(bundledPy());
  const spec = readFileSync(new URL('../SPEC.md', import.meta.url), 'utf8');
  const section = spec.slice(spec.indexOf('### 9.2.1'), spec.indexOf('### 9.3'));
  const rows = [...section.matchAll(/^\| v(\d+) \| Midnight mainnet[^|]*\| `([0-9a-f]{64})` \|/gm)].map((m) => ({ address: m[2], version: Number(m[1]) }));
  assert.ok(rows.length >= 1, 'SPEC 9.2.1 lists at least version 1');
  const main = pinned.mainnet.filter((c) => c.kind === 'main').map((c) => ({ address: c.address, version: c.version }));
  const byAddress = (a, b) => a.address.localeCompare(b.address);
  assert.deepEqual(main.sort(byAddress), rows.sort(byAddress));
  assert.deepEqual(Object.keys(pinned).sort(), ['mainnet', 'preprod']);
  for (const list of Object.values(pinned)) {
    assert.ok(list.some((c) => c.kind === 'main'));
    for (const c of list) {
      assert.match(c.address, /^[0-9a-f]{64}$/);
      assert.ok(c.kind === 'main' || c.kind === 'claims');
      assert.ok(Number.isSafeInteger(c.version) && c.version >= 1);
    }
    assert.equal(new Set(list.map((c) => c.address)).size, list.length);
  }
});

/** Rewrite one file of a built package and its manifest line, as someone editing it by hand would. */
const rewrite = (files, name, bytes) => {
  files[name] = bytes;
  const m = JSON.parse(new TextDecoder().decode(files['MANIFEST.json']));
  m.files[name] = createHash('sha256').update(bytes).digest('hex');
  files['MANIFEST.json'] = new TextEncoder().encode(JSON.stringify(m, null, 2) + '\n');
};

/**
 * A package whose inclusion proof's anchor is `anchor`, checked by its verify.py (or by `py`).
 * The SDK refuses to build one whose contract address is not 64 lowercase hex, so such an address
 * is written into inclusion-proof.json after building, as a hand-edited package would carry it.
 */
const anchoredOn = async (anchor, py) => {
  const { rec, proof } = await setup();
  const full = { ...proof, anchor: { chain: 'midnight', txHash: 'ab'.repeat(32), ...anchor } };
  const wellFormed = anchor.contractAddress === undefined || /^[0-9a-f]{64}$/.test(String(anchor.contractAddress));
  const { contractAddress, ...rest } = full.anchor;
  const files = await buildEvidencePackage({ record: rec, proof: wellFormed ? full : { ...full, anchor: rest } });
  if (!wellFormed) rewrite(files, 'inclusion-proof.json', new TextEncoder().encode(JSON.stringify(full, null, 2) + '\n'));
  if (py !== undefined) {
    // A copy with another pinned list: its manifest line is rewritten to match, as a release would.
    files['verify.py'] = new TextEncoder().encode(py);
    const m = JSON.parse(new TextDecoder().decode(files['MANIFEST.json']));
    m.files['verify.py'] = createHash('sha256').update(files['verify.py']).digest('hex');
    files['MANIFEST.json'] = new TextEncoder().encode(JSON.stringify(m, null, 2) + '\n');
  }
  return runPy(write(files));
};

test('verify.py: on mainnet, the pinned version 1 contract is named with the whole list', async () => {
  const r = await anchoredOn({ network: 'mainnet', contractAddress: V1_MAIN });
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, new RegExp(`called VeilCore contract version 1 \\(${V1_MAIN}\\) and no other VeilCore contract`));
  assert.match(r.stdout, new RegExp(`${V1_CLAIMS} \\(version 1, claims\\)`));
  // Version 2 is on the list, so it is named as a contract the transaction must not also have
  // called, but a version 1 anchor carries no version 2 status line.
  assert.match(r.stdout, new RegExp(`${V2_MAIN} \\(version 2\\)`));
  assert.doesNotMatch(r.stdout, /called VeilCore contract version 2/);
  assert.doesNotMatch(r.stdout, /for testing by VeilCore/);
  assert.doesNotMatch(r.stdout, /\[note\]|handed to the committee/);
  assert.match(r.stdout, /\nRESULT: every offline check passed\n$/);
});

test('verify.py carries both mainnet version 2 contracts, and an anchor on version 2 always says it is not yet reviewed', async () => {
  const pinned = pinnedInVerifyPy(bundledPy());
  assert.deepEqual(
    pinned.mainnet.filter((c) => c.version === 2),
    [
      { address: V2_MAIN, kind: 'main', version: 2 },
      { address: V2_CLAIMS, kind: 'claims', version: 2 },
    ],
  );
  // Preprod's list is its own: version 2 is not pinned there.
  assert.ok(pinned.preprod.every((c) => c.version === 1));
  // Named: the transaction must have called version 2, and the status is printed with it.
  const r = await anchoredOn({ network: 'mainnet', contractAddress: V2_MAIN });
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, new RegExp(`called VeilCore contract version 2 \\(${V2_MAIN}\\) and no other VeilCore contract`));
  // Marked so it can't be missed on a printout, with its key state, and in the RESULT line.
  assert.match(r.stdout, /\n {2}\[note\] VeilCore contract version 2 is deployed on mainnet for testing by VeilCore\. It is not yet independently reviewed and not for your records\.\n/);
  assert.match(r.stdout, V2_KEYS);
  assert.match(r.stdout, /\nRESULT: every offline check passed \(contract version 2: for testing, not for your records\)\n$/);
  // No contract named: version 2 is a candidate, and the status says so.
  const none = await anchoredOn({ network: 'mainnet' });
  assert.equal(none.status, 0, none.stdout);
  assert.match(none.stdout, /\n {2}\[note\] If it called version 2: VeilCore contract version 2 is deployed on mainnet for testing by VeilCore/);
  assert.match(none.stdout, V2_KEYS);
  assert.match(none.stdout, /\nRESULT: every offline check passed \(if contract version 2: for testing, not for your records\)\n$/);
  // Version 2's claims contract publishes no batch root, so an anchor naming it dates nothing.
  const claims = await anchoredOn({ network: 'mainnet', contractAddress: V2_CLAIMS });
  assert.equal(claims.status, 1, claims.stdout);
  assert.match(claims.stdout, /\[FAIL\] transaction abab.*dates nothing/);
  assert.match(claims.stdout, /\nRESULT: SOME CHECKS FAILED\n$/);
  // On preprod, version 2's mainnet address is not pinned.
  const pre = await anchoredOn({ network: 'preprod', contractAddress: V2_MAIN });
  assert.equal(pre.status, 1, pre.stdout);
  assert.doesNotMatch(pre.stdout, /\[note\]/);
});

test('verify.py: a failed check on a version 2 anchor still says version 2 in the RESULT line', async () => {
  const { rec, proof } = await setup();
  const files = await buildEvidencePackage({ record: rec, proof: { ...proof, anchor: { ...proof.anchor, network: 'mainnet', contractAddress: V2_MAIN } } });
  const original = JSON.parse(new TextDecoder().decode(files['record.json']));
  const changed = { ...original, profileData: { ...original.profileData, denomination: 'Harbour Mist 2' } };
  rewrite(files, 'record.json', new TextEncoder().encode(JSON.stringify(changed, null, 2) + '\n'));
  const r = runPy(write(files));
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stdout, /\nRESULT: SOME CHECKS FAILED \(contract version 2: for testing, not for your records\)\n$/);
});

test('verify.py: a contract not on the list, the claims contract, or an address not in lowercase hex dates nothing', async () => {
  for (const contractAddress of ['cd'.repeat(32), V1_CLAIMS, V1_MAIN.toUpperCase(), `0x${V1_MAIN}`, 42]) {
    const r = await anchoredOn({ network: 'mainnet', contractAddress });
    assert.equal(r.status, 1, `${contractAddress}: ${r.stdout}`);
    assert.match(r.stdout, /\[FAIL\] transaction abab.*dates nothing/);
    assert.doesNotMatch(r.stdout, /confirm transaction/);
  }
  // Preprod is judged by preprod's own list.
  const pre = await anchoredOn({ network: 'preprod', contractAddress: V1_MAIN });
  assert.equal(pre.status, 1);
  const ok = await anchoredOn({ network: 'preprod', contractAddress: '72fe33436d424fcf247919c8e2f0de224175cc55061739be0ebffb2d650f2f73' });
  assert.equal(ok.status, 0, ok.stdout);
});

test('verify.py: no contract named, every pinned main contract is a candidate; a network with no list reads as before', async () => {
  const r = await anchoredOn({ network: 'mainnet' });
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, /called one of VeilCore's main contracts and no other VeilCore contract/);
  const local = await anchoredOn({ network: 'undeployed', contractAddress: 'cd'.repeat(32) });
  assert.equal(local.status, 0, local.stdout);
  assert.match(local.stdout, /confirm transaction abab\S* on midnight \(undeployed\) published the batch root/);
});

test('verify.py with a later version pinned (a copy of its list with a made-up v3 added): named by its entry, without version 2\'s status', async () => {
  const V3 = 'f3'.repeat(32);
  const py = bundledPy().replace(
    `        {"address": "${V2_CLAIMS}", "kind": "claims", "version": 2},\n`,
    `        {"address": "${V2_CLAIMS}", "kind": "claims", "version": 2},\n        {"address": "${V3}", "kind": "main", "version": 3},\n`,
  );
  assert.notEqual(py, bundledPy());
  assert.equal(pinnedInVerifyPy(py).mainnet.length, 5);
  const r = await anchoredOn({ network: 'mainnet', contractAddress: V3 }, py);
  assert.equal(r.status, 0, r.stdout);
  assert.match(r.stdout, new RegExp(`called VeilCore contract version 3 \\(${V3}\\) and no other VeilCore contract`));
  assert.doesNotMatch(r.stdout, /for testing by VeilCore|\[note\]/);
  assert.match(r.stdout, /\nRESULT: every offline check passed\n$/);
  // Versions 1 and 2 are unchanged, with version 3 on the list they must not also have called.
  const v1 = await anchoredOn({ network: 'mainnet', contractAddress: V1_MAIN }, py);
  assert.equal(v1.status, 0, v1.stdout);
  assert.match(v1.stdout, new RegExp(`${V3} \\(version 3\\)`));
  const v2 = await anchoredOn({ network: 'mainnet', contractAddress: V2_MAIN }, py);
  assert.equal(v2.status, 0, v2.stdout);
  assert.match(v2.stdout, V2_STATUS);
  assert.match(v2.stdout, V2_KEYS);
});
