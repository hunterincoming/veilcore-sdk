// Vectors for named sign-offs (SPEC 11.13, a draft): signoffs-v1.json, next to this file.
//
// Made from the specification's text alone, with node:crypto and nothing else: no
// implementation's sign-off code, and not this package's canonicaliser (section 4.4 is a
// different canonical form from the RFC 8785 serialisation section 11.13 uses). The keys are
// fixed (SHA-256 of a label), and Ed25519 signatures are deterministic, so the file comes out
// the same on every run.
//
// What a verifier must report for each history is written out by hand below, from the text,
// not computed: the point is that an implementation is checked against values it did not make.
//
//   node conformance/signoffs-vectors.mjs      (SIGNOFFS_OUT=<file> writes elsewhere)
// SPDX-License-Identifier: Apache-2.0

import { createHash, createPrivateKey, createPublicKey, sign as edSign } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const sha = (b) => createHash('sha256').update(b).digest();
const hex = (b) => Buffer.from(b).toString('hex');
const utf8 = (s) => Buffer.from(s, 'utf8');

// ---- RFC 8785 (JCS), for the values this section uses --------------------------------------
const jcs = (v) => {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('not finite');
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(jcs).join(',')}]`;
  const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(',')}}`;
};

// ---- base58-btc ----------------------------------------------------------------------------
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const b58 = (bytes) => {
  let n = BigInt(`0x${hex(bytes) || '0'}`);
  let out = '';
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
};

// ---- keys ----------------------------------------------------------------------------------
const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const keyOf = (label) => {
  const seed = sha(utf8(`veilcore signoff vectors v1 key ${label}`));
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: 'der', type: 'pkcs8' });
  const pub = Buffer.from(createPublicKey(priv).export({ format: 'jwk' }).x, 'base64url');
  const did = `did:key:z${b58(Buffer.concat([Buffer.from([0xed, 0x01]), pub]))}`;
  return { label, priv, did, vm: `${did}#${did.slice('did:key:'.length)}` };
};
const K = {};
for (const l of ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'R', 'O', 'Sadm', 'jane', 'jane2', 'ken', 'ken2', 'sam', 'lee', 'Astaff', 'mal', 'Rx', 'Ry'])
  K[l] = keyOf(l);

// Person ids and the organisation's id: fixed 16-byte values.
const P = {
  A: '0a'.repeat(16), B: '0b'.repeat(16), C: '0c'.repeat(16), D: '0d'.repeat(16), E: '0e'.repeat(16),
  F: '0f'.repeat(16), jane: '1a'.repeat(16), ken: '2b'.repeat(16), sam: '3c'.repeat(16), lee: '4d'.repeat(16),
};
const CTX = ['https://www.w3.org/ns/credentials/v2'];
const R = (n) => n.toString(16).padStart(2, '0').repeat(32); // record proof codes

// ---- signing (eddsa-jcs-2022, a proof set) -------------------------------------------------
const TYPES = {
  charter: ['VeilCoreCharter', 'veilcore/charter/v1'],
  enrolment: ['VeilCoreStaffEnrolment', 'veilcore/staff-enrolment/v1'],
  keyChange: ['VeilCoreKeyChange', 'veilcore/key-change/v1'],
  signoff: ['VeilCoreSignoff', 'veilcore/signoff/v1'],
  checkpoint: ['VeilCoreCheckpoint', 'veilcore/checkpoint/v1'],
};
const unsecured = (kind, subject, org) => ({
  '@context': CTX,
  type: ['VerifiableCredential', TYPES[kind][0]],
  issuer: `urn:veilcore:org:${org}`,
  credentialSubject: { format: TYPES[kind][1], ...subject },
});
const proofBy = (doc, key) => {
  const options = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    verificationMethod: key.vm,
    proofPurpose: 'assertionMethod',
    '@context': doc['@context'],
  };
  const data = Buffer.concat([sha(utf8(jcs(options))), sha(utf8(jcs(doc)))]);
  return { ...options, proofValue: `z${b58(edSign(null, data, key.priv))}` };
};
const signWith = (doc, keys) => ({
  ...doc,
  proof: keys.map((k) => proofBy(doc, k)).sort((a, b) => (a.verificationMethod < b.verificationMethod ? -1 : a.verificationMethod > b.verificationMethod ? 1 : 0)),
});
const idOf = (obj) => hex(sha(utf8(jcs(obj))));

// ---- times ---------------------------------------------------------------------------------
const T0 = Date.UTC(2027, 2, 2, 9, 0, 0) / 1000; // 2027-03-02T09:00:00Z
const H = 3600;
const D = 86400;
const z = (s) => new Date(s * 1000).toISOString().replace('.000Z', 'Z');
const off = (s, minutes) => {
  const d = new Date((s + minutes * 60) * 1000).toISOString().slice(0, 19);
  const sign = minutes < 0 ? '-' : '+';
  const m = Math.abs(minutes);
  return `${d}${sign}${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
};
const local = (s) => off(s, 60); // the devices are in Berlin, UTC+01:00 in March
const TZ = 'Europe/Berlin';

// ---- name commitments ----------------------------------------------------------------------
const nameCommit = (saltHex, fullName, staffId) =>
  hex(sha(Buffer.concat([utf8('veilcore:staff-name:v1'), Buffer.from([0]), Buffer.from(saltHex, 'hex'), utf8(jcs([fullName, staffId]))])));
const SALT = (n) => hex(sha(utf8(`veilcore signoff vectors v1 salt ${n}`)));
const NAMES = {
  jane: ['Jane Doe', 'Q-014'],
  ken: ['Ken Ito', 'QA-002'],
  sam: ['Sam Okafor', '1'],
  lee: ['Lee Park', 'G-031'],
  Astaff: ['Ana Ruiz', 'ADM-1'],
};
const nc = (who) => nameCommit(SALT(who), ...NAMES[who]);

const nameCommits = [
  { name: 'plain Latin name', salt: SALT('jane'), fullName: 'Jane Doe', staffId: 'Q-014', nameCommit: nameCommit(SALT('jane'), 'Jane Doe', 'Q-014') },
  { name: 'Japanese name', salt: SALT('ja'), fullName: '伊藤 健', staffId: 'QA-002', nameCommit: nameCommit(SALT('ja'), '伊藤 健', 'QA-002') },
  { name: 'Spanish name with accents (NFC)', salt: SALT('es'), fullName: 'María José Núñez', staffId: '0042', nameCommit: nameCommit(SALT('es'), 'María José Núñez', '0042') },
  { name: 'a quote in the name is escaped by JCS', salt: SALT('q'), fullName: 'Dana "DJ" O\'Neil', staffId: 'X/7', nameCommit: nameCommit(SALT('q'), 'Dana "DJ" O\'Neil', 'X/7') },
  { name: 'not NFC: refused', salt: SALT('nfd'), fullName: 'María', staffId: '1', refused: true },
  { name: 'a salt of 31 bytes: refused', salt: SALT('short').slice(0, 62), fullName: 'Jane Doe', staffId: 'Q-014', refused: true },
];

// ---- building blocks -----------------------------------------------------------------------
const charterSubject = (o) => ({
  version: 1,
  admins: [],
  threshold: 1,
  soleOperator: false,
  unlock: 'standard',
  idleMinutes: 15,
  gapLimitSeconds: 3600,
  approvalLimitDays: 7,
  reviewBeforeApproval: false,
  ...o,
});
const admins = (...pairs) =>
  pairs
    .map(([person, key]) => ({ personId: P[person], key: K[key].did }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
// SPEC 11.13.3: a version-1 charter's org is the first 16 bytes of SHA-256 over
// "veilcore:org:v1" || 0x00 || JCS(its credentialSubject without org). Later versions and
// restarts carry their predecessor's. `forgedOrg` makes a charter that claims another's id.
const genesisOrg = (subjectWithoutOrg) =>
  hex(sha(Buffer.concat([utf8('veilcore:org:v1'), Buffer.from([0]), utf8(jcs(subjectWithoutOrg))]))).slice(0, 32);
const orgOfObj = (obj) => obj.credentialSubject.org ?? obj.issuer.slice('urn:veilcore:org:'.length);
const charter = (o, keys, base, forgedOrg) => {
  const subject = { format: TYPES.charter[1], ...charterSubject(o) };
  const org = forgedOrg ?? (base ? orgOfObj(base) : genesisOrg(subject));
  const { format, ...rest } = subject;
  return signWith(unsecured('charter', { ...rest, org }, org), keys.map((k) => K[k]));
};
const pin = (t) => ({ rfc3161: z(t), pinned: true });
const ROLES = ['acknowledged', 'access-reviewed', 'approved', 'history-reviewed', 'made', 'rejected', 'reviewed'];
const enrol = (charterObj, person, key, roles, validFrom, signers, who = person) =>
  signWith(
    unsecured('enrolment', {
      charter: idOf(charterObj),
      personId: P[person],
      staffKey: K[key].did,
      roles: [...roles].sort(),
      validFrom: z(validFrom),
      nameCommit: nc(who in NAMES ? who : 'jane'),
      identityCheck: 'passport seen',
    }, orgOfObj(charterObj)),
    signers.map((k) => K[k]),
  );
const keyChange = (charterObj, person, key, change, extra, at, signers) =>
  signWith(
    unsecured('keyChange', {
      charter: idOf(charterObj),
      personId: P[person],
      staffKey: K[key].did,
      change,
      ...extra,
      signedAt: local(at),
      timeZone: TZ,
    }, orgOfObj(charterObj)),
    signers.map((k) => K[k]),
  );

// A history: objects added in order, each with its dated time.
const history = () => {
  const objects = [];
  const dates = {};
  const labels = {};
  const chains = {};
  const add = (label, obj, dated) => {
    objects.push(obj);
    labels[label] = idOf(obj);
    if (dated !== undefined) dates[labels[label]] = dated;
    return obj;
  };
  // A sign-off: device time `signedAt`, dated by a token at `rfc3161` (or by a batch, or not).
  const signoff = (label, charterObj, person, key, meaning, subject, o) => {
    const chain = (chains[key] ??= { seq: 0, last: undefined });
    const seq = o.seq ?? chain.seq + 1;
    const prev = 'prev' in o ? o.prev : seq > 1 ? chain.last : undefined;
    const doc = unsecured('signoff', {
      charter: idOf(charterObj),
      personId: P[person],
      subject,
      meaning,
      ...(o.reason !== undefined ? { reason: o.reason } : {}),
      ...(o.head !== undefined ? { head: o.head } : {}),
      signedAt: local(o.signedAt),
      timeZone: TZ,
      seq,
      ...(prev !== undefined ? { prev } : {}),
    }, orgOfObj(charterObj));
    let obj = signWith(doc, [K[key]]);
    if (o.tamper) obj = { ...obj, credentialSubject: { ...obj.credentialSubject, ...o.tamper } };
    chain.seq = seq;
    chain.last = idOf(obj);
    const dated = 'dates' in o ? o.dates : (
      o.rfc3161 === undefined && o.batch === undefined
        ? undefined
        : {
            ...(o.rfc3161 !== undefined ? { rfc3161: z(o.rfc3161), ...(o.unpinned ? {} : { pinned: true }) } : {}),
            ...(o.batch !== undefined ? { batch: z(o.batch) } : {}),
          });
    return add(label, obj, dated);
  };
  return { objects, dates, labels, add, signoff };
};

// The usual organisation: three admins, any two; Jane makes, Ken reviews and approves.
const C1 = (o = {}) => charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, ...o }, ['A', 'B']);
const usual = (h, o = {}, roles = {}) => {
  const c = h.add('C1', C1(o), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', roles.jane ?? ['made'], T0 - 9 * D, ['jane', 'A', 'B']), pin(T0 - 9 * D));
  h.add('enrolKen', enrol(c, 'ken', 'ken', roles.ken ?? ['approved', 'rejected', 'reviewed'], T0 - 9 * D, ['ken', 'A', 'C']), pin(T0 - 9 * D));
  return c;
};
const at = (t, gap = 5) => ({ signedAt: t - gap, rfc3161: t });
// SPEC 11.13.7: a pinned token's time, else the batch time; of several sealings, the earliest.
const datedOf = (d) => {
  if (d === undefined) return undefined;
  const times = (Array.isArray(d) ? d : [d])
    .map((e) => (e.rfc3161 !== undefined && e.pinned === true ? e.rfc3161 : e.batch))
    .filter((x) => x !== undefined)
    .map((x) => Date.parse(x));
  return times.length ? Math.min(...times) : undefined;
};

const histories = [];
const push = (name, h, expect, extra = {}) => {
  const L = (x) => (typeof x === 'string' && x in h.labels ? h.labels[x] : x);
  const byLabel = (list) => (list ?? []).map((e) => ({ ...e, id: L(e.id) }));
  histories.push({
    name,
    input: { org: extra.org ?? orgOfObj(h.objects[0]), objects: h.objects, dates: h.dates, ...(extra.records ? { records: extra.records } : {}), ...(extra.keptHeads ? { keptHeads: extra.keptHeads.map(L) } : {}) },
    expect: {
      charters: byLabel(expect.charters).sort((a, b) => (a.id < b.id ? -1 : 1)),
      enrolments: byLabel(expect.enrolments).sort((a, b) => (a.id < b.id ? -1 : 1)),
      keyChanges: byLabel(expect.keyChanges).sort((a, b) => (a.id < b.id ? -1 : 1)),
      // Report order (11.13.9): by dated time, not yet dated last, then by id.
      signoffs: byLabel(expect.signoffs).sort((a, b) => {
        const t = (id) => datedOf(h.dates[id]) ?? Infinity;
        return t(a.id) - t(b.id) || (a.id < b.id ? -1 : 1);
      }),
      keys: (expect.keys ?? []).map((k) => ({ missing: [], forks: [], breaks: [], ...k, key: K[k.key].did })).sort((a, b) => (a.key < b.key ? -1 : 1)),
      checkpoints: {
        list: byLabel(expect.checkpoints?.list).sort((a, b) => (a.id < b.id ? -1 : 1)),
        heads: (expect.checkpoints?.heads ?? []).map(L).sort(),
        holes: (expect.checkpoints?.holes ?? []).map(L).sort(),
        mismatches: (expect.checkpoints?.mismatches ?? []).map((m) => ({ checkpoint: L(m.checkpoint), key: K[m.key].did })),
      },
      continues: (expect.continues ?? []).map((c) => ({ head: L(c.head), continues: c.continues, ...(c.why ? { why: c.why } : {}) })),
      setAside: byLabel(expect.setAside).sort((a, b) => (a.id < b.id ? -1 : 1)),
    },
  });
};
const ok = (...ids) => ids.map((id) => ({ id, valid: true, findings: [] }));
const counts = (id, ...findings) => ({ id, counts: true, findings: findings.sort() });
const refused = (id, ...findings) => ({ id, counts: false, findings: findings.sort() });

// 1 ---------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('reviewed', c, 'ken', 'ken', 'reviewed', R(1), at(T0 + 2 * H));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + 3 * H));
  push('made, reviewed and approved by two people', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('made'), counts('reviewed'), counts('approved')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 2 ---------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('enrolJane2', enrol(c, 'jane', 'jane2', ['approved'], T0 - 9 * D, ['jane2', 'B', 'C']), pin(T0 - 8 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'jane', 'jane2', 'approved', R(1), at(T0 + H));
  push('the same person approves their own record from a second key: refused', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen', 'enrolJane2'),
    signoffs: [counts('made'), refused('approved', 'self-approval')],
    keys: [{ key: 'jane' }, { key: 'jane2' }],
  });
}

// 3, 4 ------------------------------------------------------------------------------------
const soleCharter = (o = {}) => charter({ admins: admins(['sam', 'Sadm']), threshold: 1, soleOperator: true, recovery: K.Rx.did, ...o }, ['Sadm']);
{
  const h = history();
  const c = h.add('S1', soleCharter(), pin(T0 - 10 * D));
  h.add('enrolSam', enrol(c, 'sam', 'sam', ['approved', 'made'], T0 - 9 * D, ['sam', 'Sadm']), pin(T0 - 9 * D));
  h.signoff('made', c, 'sam', 'sam', 'made', R(1), at(T0));
  h.signoff('approved', c, 'sam', 'sam', 'approved', R(1), at(T0 + H));
  push('a sole operator makes and approves: counts, and says so', h, {
    charters: [{ id: 'S1', valid: true, findings: ['single-admin'] }],
    enrolments: ok('enrolSam'),
    signoffs: [counts('made', 'one-admin-history'), counts('approved', 'one-admin-history', 'sole-operator')],
    keys: [{ key: 'sam' }],
  });
}
{
  const h = history();
  const c = h.add('S1', soleCharter(), pin(T0 - 10 * D));
  h.add('enrolSam', enrol(c, 'sam', 'sam', ['approved', 'made'], T0 - 9 * D, ['sam', 'Sadm']), pin(T0 - 9 * D));
  h.add('enrolLee', enrol(c, 'lee', 'lee', ['made'], T0 - D, ['lee', 'Sadm']), pin(T0 - D));
  h.signoff('made', c, 'sam', 'sam', 'made', R(1), at(T0));
  h.signoff('approved', c, 'sam', 'sam', 'approved', R(1), at(T0 + H));
  push('a sole-operator charter, but a second person is enrolled: self-approval refused', h, {
    charters: [{ id: 'S1', valid: true, findings: ['single-admin'] }],
    enrolments: ok('enrolSam', 'enrolLee'),
    signoffs: [counts('made', 'one-admin-history'), refused('approved', 'one-admin-history', 'self-approval')],
    keys: [{ key: 'sam' }],
  });
}

// 5 ---------------------------------------------------------------------------------------
{
  const h = history();
  const n1 = h.add('N1', charter({ admins: admins(['sam', 'Sadm']), threshold: 1, recovery: K.Rx.did }, ['Sadm']), pin(T0 - 10 * D));
  h.add('enrolSam', enrol(n1, 'sam', 'sam', ['approved', 'made'], T0 - 9 * D, ['sam', 'Sadm']), pin(T0 - 9 * D));
  h.signoff('made1', n1, 'sam', 'sam', 'made', R(1), at(T0));
  h.signoff('approved1', n1, 'sam', 'sam', 'approved', R(1), at(T0 + H));
  const n2 = h.add('N2', charter({ admins: admins(['sam', 'Sadm']), threshold: 1, soleOperator: true, recovery: K.Rx.did, version: 2, previous: idOf(n1) }, ['Sadm'], n1), pin(T0 + 2 * H));
  h.signoff('made2', n2, 'sam', 'sam', 'made', R(2), at(T0 + 3 * H));
  h.signoff('approved2', n2, 'sam', 'sam', 'approved', R(2), at(T0 + 4 * H));
  // Signed after the change, but naming the old charter: the charter in force decides.
  h.signoff('approved1again', n1, 'sam', 'sam', 'approved', R(1), at(T0 + 5 * H));
  push('turning sole operation on is not retroactive; the charter in force at the dated time decides', h, {
    charters: [
      { id: 'N1', valid: true, findings: ['single-admin'] },
      { id: 'N2', valid: true, findings: ['one-admin-history', 'single-admin'] },
    ],
    enrolments: ok('enrolSam'),
    signoffs: [
      counts('made1', 'one-admin-history'),
      refused('approved1', 'one-admin-history', 'self-approval'),
      counts('made2', 'one-admin-history'),
      counts('approved2', 'one-admin-history', 'sole-operator'),
      counts('approved1again', 'one-admin-history', 'sole-operator'),
    ],
    keys: [{ key: 'sam' }],
  });
}

// 6 ---------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('made2', c, 'jane', 'jane', 'made', R(2), at(T0 + 60));
  h.signoff('reviewed', c, 'ken', 'ken', 'reviewed', R(1), { signedAt: T0 + 30 * 60 - 3601, rfc3161: T0 + 30 * 60 });
  h.signoff('reviewedAtLimit', c, 'ken', 'ken', 'reviewed', R(2), { signedAt: T0 + 40 * 60 - 3600, rfc3161: T0 + 40 * 60 });
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), { signedAt: T0 + H, rfc3161: T0 + 10 * D });
  h.signoff('approvedOnTime', c, 'ken', 'ken', 'approved', R(2), at(T0 + 7 * D));
  push('a device clock set back, and an approval long after its record: both shown', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [
      counts('made'),
      counts('made2'),
      counts('reviewed', 'gap'),
      counts('reviewedAtLimit'),
      counts('approvedOnTime'),
      counts('approved', 'gap', 'late-approval'),
    ],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  }, { records: { [R(1)]: { dated: z(T0) }, [R(2)]: { dated: z(T0) } } });
}

// 7, 8 ------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('ahead', c, 'jane', 'jane', 'made', R(1), { signedAt: T0 + 301, rfc3161: T0 });
  h.signoff('skew', c, 'jane', 'jane', 'made', R(2), { signedAt: T0 + H + 300, rfc3161: T0 + H });
  push('a device clock more than 300 seconds ahead of the dated time: does not count', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [refused('ahead', 'device-after-dated'), counts('skew')],
    keys: [{ key: 'jane' }],
  });
}
{
  const h = history();
  const c = usual(h);
  h.signoff('batch', c, 'jane', 'jane', 'made', R(1), { signedAt: T0 - 20 * 60, batch: T0 });
  h.signoff('batchLate', c, 'jane', 'jane', 'made', R(2), { signedAt: T0, batch: T0 + 2 * H });
  h.signoff('undated', c, 'jane', 'jane', 'made', R(3), { signedAt: T0 + 3 * H });
  h.signoff('token', c, 'jane', 'jane', 'made', R(4), at(T0 + H));
  h.signoff('both', c, 'jane', 'jane', 'made', R(5), { ...at(T0 + 30 * 60), batch: T0 + 3 * H });
  push('a batch time when there is no token, a token that leads its batch, and a sign-off not yet dated', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('batch', 'batch-time'), counts('both'), counts('token'), counts('batchLate', 'batch-time', 'gap'), refused('undated', 'undated')],
    keys: [{ key: 'jane' }],
  });
}

// 9 ---------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('before', c, 'ken', 'ken', 'approved', R(1), at(T0 + 4 * H));
  h.add('suspend', keyChange(c, 'ken', 'ken', 'suspend', { reason: 'left the company' }, T0 + 5 * H - 5, ['A']), pin(T0 + 5 * H));
  h.signoff('tie', c, 'ken', 'ken', 'reviewed', R(2), at(T0 + 5 * H));
  h.signoff('after', c, 'ken', 'ken', 'approved', R(2), at(T0 + 6 * H));
  push('one admin suspends a key; a sign-off in the same second counts as after', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'suspend', valid: true, findings: ['pause'] }],
    signoffs: [counts('made'), counts('before'), refused('tie', 'after-suspension'), refused('after', 'after-suspension')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 10 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('enrolKen2', enrol(c, 'ken', 'ken2', ['approved'], T0 - 9 * D, ['ken2', 'B', 'C']), pin(T0 - 9 * D));
  h.signoff('made1', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('made2', c, 'jane', 'jane', 'made', R(2), at(T0 + 60));
  h.signoff('made3', c, 'jane', 'jane', 'made', R(3), at(T0 + 120));
  h.signoff('early', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  h.signoff('suspect', c, 'ken', 'ken', 'approved', R(2), at(T0 + 3 * H));
  h.signoff('otherKey', c, 'ken', 'ken2', 'approved', R(3), at(T0 + 3 * H));
  h.add(
    'suspend',
    keyChange(c, 'ken', 'ken', 'suspend', { compromisedFrom: z(T0 + 2 * H), reason: 'phone stolen' }, T0 + 5 * H - 5, ['ken2']),
    pin(T0 + 5 * H),
  );
  push('a person pausing their own stolen key from another key, from a past date: a pause, so the window is marked and nothing is taken back', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen', 'enrolKen2'),
    keyChanges: [{ id: 'suspend', valid: true, findings: ['pause', 'retroactive'] }],
    signoffs: [counts('made1'), counts('made2'), counts('made3'), counts('early'), counts('suspect', 'marked-suspect-by-pause'), counts('otherKey')],
    keys: [{ key: 'jane' }, { key: 'ken' }, { key: 'ken2' }],
  });
}

// 11 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('suspend', keyChange(c, 'ken', 'ken', 'suspend', { reason: 'on leave' }, T0 + 2 * H - 5, ['A']), pin(T0 + 2 * H));
  h.add('sameSecond', keyChange(c, 'ken', 'ken', 'reinstate', { lifts: h.labels.suspend, reason: 'too soon' }, T0 + 2 * H - 5, ['A', 'B']), pin(T0 + 2 * H));
  h.add('reinstateOne', keyChange(c, 'ken', 'ken', 'reinstate', { lifts: h.labels.suspend, reason: 'back' }, T0 + 3 * H - 5, ['A']), pin(T0 + 3 * H));
  h.signoff('during', c, 'ken', 'ken', 'reviewed', R(1), at(T0 + 3 * H + 30 * 60));
  h.add('reinstate', keyChange(c, 'ken', 'ken', 'reinstate', { lifts: h.labels.suspend, reason: 'back from leave' }, T0 + 4 * H - 5, ['A', 'B']), pin(T0 + 4 * H));
  h.signoff('tie', c, 'ken', 'ken', 'reviewed', R(2), at(T0 + 4 * H));
  h.signoff('after', c, 'ken', 'ken', 'reviewed', R(3), at(T0 + 5 * H));
  push('reinstating takes the threshold and a suspension from an earlier second; a sign-off in the same second as the reinstatement counts as before it', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'suspend', valid: true, findings: ['pause'] },
      ...ok('reinstate'),
      { id: 'reinstateOne', valid: false, findings: ['too-few-admins'] },
      { id: 'sameSecond', valid: false, findings: ['unknown-suspension'] },
    ],
    signoffs: [refused('during', 'after-suspension'), refused('tie', 'after-suspension'), counts('after')],
    keys: [{ key: 'ken' }],
  });
}

// 12 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = h.add('C1R', C1({ recovery: K.R.did }), pin(T0 - 10 * D));
  h.add('leeOneAdmin', enrol(c, 'lee', 'lee', ['made'], T0 - 9 * D, ['lee', 'A']), pin(T0 - 9 * D));
  h.add('adminOwnKey', enrol(c, 'A', 'Astaff', ['made'], T0 - 9 * D, ['Astaff', 'A', 'B'], 'Astaff'), pin(T0 - 9 * D));
  h.add('janeDidNotSign', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['A', 'B']), pin(T0 - 9 * D));
  h.add('kenRecovery', enrol(c, 'ken', 'ken', ['approved'], T0 - 9 * D, ['ken', 'A', 'R']), pin(T0 - 9 * D));
  h.add('recoveryAsStaff', enrol(c, 'lee', 'R', ['made'], T0 - 9 * D, ['R', 'A', 'B'], 'lee'), pin(T0 - 9 * D));
  h.signoff('lee', c, 'lee', 'lee', 'made', R(1), at(T0));
  h.signoff('ana', c, 'A', 'Astaff', 'made', R(2), at(T0));
  h.signoff('jane', c, 'jane', 'jane', 'made', R(3), at(T0));
  h.signoff('ken', c, 'ken', 'ken', 'approved', R(3), at(T0 + H));
  push('enrolments that do not hold: one admin, an admin vouching for themself, no proof from the person, the recovery key', h, {
    charters: ok('C1R'),
    enrolments: [
      { id: 'leeOneAdmin', valid: false, findings: ['too-few-admins'] },
      { id: 'adminOwnKey', valid: false, findings: ['too-few-admins'] },
      { id: 'janeDidNotSign', valid: false, findings: ['staff-key-did-not-sign'] },
      { id: 'kenRecovery', valid: false, findings: ['unknown-signer'] },
      { id: 'recoveryAsStaff', valid: false, findings: ['recovery-key'] },
    ],
    signoffs: [refused('ana', 'not-enrolled'), refused('jane', 'not-enrolled'), refused('lee', 'not-enrolled'), refused('ken', 'not-enrolled')],
    keys: [{ key: 'Astaff' }, { key: 'jane' }, { key: 'ken' }, { key: 'lee' }],
  });
}

// 13 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = h.add('C1', C1(), pin(T0 - 10 * D));
  h.add('enrolKen', enrol(c, 'ken', 'ken', ['reviewed'], T0 + 2 * H, ['ken', 'A', 'C']), pin(T0 + H));
  h.signoff('beforeEnrolled', c, 'ken', 'ken', 'reviewed', R(1), at(T0 + 30 * 60));
  h.signoff('beforeValidFrom', c, 'ken', 'ken', 'reviewed', R(2), at(T0 + 90 * 60));
  h.signoff('noRole', c, 'ken', 'ken', 'approved', R(3), at(T0 + 3 * H));
  h.signoff('fine', c, 'ken', 'ken', 'reviewed', R(3), at(T0 + 3 * H + 60));
  push('signed before the person was enrolled, before validFrom, and without the role', h, {
    charters: ok('C1'),
    enrolments: ok('enrolKen'),
    signoffs: [
      refused('beforeEnrolled', 'before-enrolment'),
      refused('beforeValidFrom', 'before-valid-from'),
      refused('noRole', 'role-not-held'),
      counts('fine'),
    ],
    keys: [{ key: 'ken' }],
  });
}

// 14 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  h.signoff('reviewed', c, 'ken', 'ken', 'reviewed', R(2), at(T0 + H + 60));
  h.signoff('withdraw', c, 'ken', 'ken', 'withdrawn', h.labels.approved, { ...at(T0 + 2 * H), reason: 'approved the wrong batch' });
  h.signoff('notOwn', c, 'jane', 'jane', 'withdrawn', h.labels.reviewed, { ...at(T0 + 3 * H), reason: 'not mine to withdraw' });
  h.signoff('unknown', c, 'ken', 'ken', 'withdrawn', R(0xee), { ...at(T0 + 4 * H), reason: 'a sign-off not held' });
  h.signoff('ofWithdrawal', c, 'ken', 'ken', 'withdrawn', h.labels.withdraw, { ...at(T0 + 5 * H), reason: 'changed my mind' });
  push('withdrawing: only the signer, only a sign-off the verifier holds, never a withdrawal', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [
      counts('made'),
      refused('approved', 'withdrawn'),
      counts('reviewed'),
      counts('withdraw'),
      refused('notOwn', 'bad-withdrawal'),
      refused('unknown', 'bad-withdrawal'),
      refused('ofWithdrawal', 'bad-withdrawal'),
    ],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 15 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h, { reviewBeforeApproval: true });
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approvedFirst', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  h.signoff('made2', c, 'jane', 'jane', 'made', R(2), at(T0 + 60));
  h.signoff('made3', c, 'jane', 'jane', 'made', R(3), at(T0 + 120));
  h.signoff('reviewedLater', c, 'ken', 'ken', 'reviewed', R(1), at(T0 + 2 * H));
  h.signoff('reviewedTie', c, 'ken', 'ken', 'reviewed', R(2), at(T0 + 3 * H));
  h.signoff('approvedTie', c, 'ken', 'ken', 'approved', R(2), at(T0 + 3 * H));
  h.signoff('reviewedThen', c, 'ken', 'ken', 'reviewed', R(3), at(T0 + 4 * H));
  h.signoff('approvedThen', c, 'ken', 'ken', 'approved', R(3), at(T0 + 5 * H));
  push('a charter that wants review first: an approval with no review strictly before it is flagged', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('made'), counts('made2'), counts('made3'), counts('approvedFirst', 'approved-before-review'), counts('reviewedLater'), counts('reviewedTie'), counts('approvedTie', 'approved-before-review'), counts('reviewedThen'), counts('approvedThen')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 16 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0 + 60));
  h.signoff('onSuperseded', c, 'ken', 'ken', 'approved', R(1), at(T0 + 2 * H));
  h.signoff('voided', c, 'ken', 'ken', 'voided', R(2), { ...at(T0 + 3 * H), reason: 'sealed twice by mistake' });
  h.signoff('onVoided', c, 'ken', 'ken', 'reviewed', R(2), at(T0 + 4 * H));
  h.signoff('beforeVoid', c, 'ken', 'ken', 'reviewed', R(3), at(T0 + 4 * H));
  push('a review or approval of a record already superseded or voided is flagged', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [
      counts('made'),
      counts('onSuperseded', 'on-superseded'),
      counts('voided'),
      counts('onVoided', 'on-superseded'),
      counts('beforeVoid'),
    ],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  }, { records: { [R(1)]: { dated: z(T0), superseded: z(T0 + H) }, [R(3)]: { superseded: z(T0 + 5 * H) } } });
}

// 17 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('s1', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('s2', c, 'jane', 'jane', 'made', R(2), at(T0 + H));
  h.signoff('s4', c, 'jane', 'jane', 'made', R(4), { ...at(T0 + 2 * H), seq: 4 });
  const s4 = h.labels.s4;
  h.signoff('s5a', c, 'jane', 'jane', 'made', R(5), { ...at(T0 + 3 * H), seq: 5, prev: s4 });
  h.signoff('s5b', c, 'jane', 'jane', 'made', R(6), { ...at(T0 + 4 * H), seq: 5, prev: s4 });
  h.signoff('s6', c, 'jane', 'jane', 'made', R(7), { ...at(T0 + 5 * H), seq: 6, prev: R(0xdd) });
  push("a key's counter: a missing number, a number used twice, a prev that names the wrong sign-off", h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('s1'), counts('s2'), counts('s4'), counts('s5a'), counts('s5b'), counts('s6')],
    keys: [{ key: 'jane', missing: [[3, 3]], forks: [5], breaks: [6] }],
  });
}

// 18 --------------------------------------------------------------------------------------
{
  const h = history();
  const c1 = h.add('C1R', C1({ recovery: K.R.did }), pin(T0 - 10 * D));
  const prev = idOf(c1);
  h.add('C2', charter({ version: 2, previous: prev, admins: admins(['A', 'A'], ['B', 'B'], ['D', 'D']), threshold: 2 }, ['A', 'B'], c1), pin(T0 - 9 * D));
  h.add('C2recovery', charter({ version: 2, previous: prev, admins: admins(['A', 'A'], ['D', 'D']), threshold: 2, recovery: K.Rx.did }, ['A', 'D', 'R'], c1), pin(T0 - 9 * D));
  h.add('C2oneOld', charter({ version: 2, previous: prev, admins: admins(['A', 'A'], ['B', 'B']), threshold: 1 }, ['A'], c1), pin(T0 - 9 * D));
  h.add('C2newDidNotSign', charter({ version: 2, previous: prev, admins: admins(['D', 'D'], ['E', 'E']), threshold: 2, recovery: K.Rx.did }, ['A', 'B', 'D'], c1), pin(T0 - 9 * D));
  h.add('C3skips', charter({ version: 3, previous: prev, admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.Rx.did }, ['A', 'B'], c1), pin(T0 - 9 * D));
  h.add('V1stranger', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, approvalLimitDays: 8 }, ['A', 'G']), pin(T0 - 9 * D));
  h.add('C2threshold1', charter({ version: 2, previous: prev, admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 1 }, ['A', 'B'], c1), pin(T0 - 9 * D));
  push('charters: changed under the old admins and the new, with the recovery key (which waits), a fork in one second, threshold 1 of several; another organisation\'s first charter is set aside', h, {
    charters: [
      { id: 'C1R', valid: true, findings: [] },
      { id: 'C2', valid: true, findings: ['fork'] },
      { id: 'C2recovery', valid: false, findings: ['charter-not-in-force'] },
      { id: 'C2threshold1', valid: true, findings: ['fork', 'threshold-one'] },
      { id: 'C2oneOld', valid: false, findings: ['too-few-admins'] },
      { id: 'C2newDidNotSign', valid: false, findings: ['too-few-admins'] },
      { id: 'C3skips', valid: false, findings: ['wrong-version'] },
    ],
    setAside: [{ id: 'V1stranger', why: 'other-organisation' }],
  });
}

// 19 --------------------------------------------------------------------------------------
{
  const h = history();
  const o1 = h.add('O1', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, outwardKey: K.O.did, recovery: K.Rx.did }, ['A', 'B']), pin(T0 - 10 * D));
  h.add('restartAlone', charter({ version: 2, restartOf: idOf(o1), admins: admins(['F', 'F']), threshold: 1, gapLimitSeconds: 7200, recovery: K.Rx.did }, ['F'], o1), pin(T0 - 5 * D));
  h.add('restartOutward', charter({ version: 2, restartOf: idOf(o1), admins: admins(['F', 'F']), threshold: 1, recovery: K.Rx.did }, ['F', 'O'], o1), pin(T0 - 5 * D));
  h.add('restartRecovery', charter({ version: 2, restartOf: idOf(o1), admins: admins(['F', 'F']), threshold: 1, recovery: K.R.did }, ['F', 'Rx'], o1), pin(T0 - 5 * D));
  push('an outward key cannot restart a charter: it is likely to be online; the recovery key can, after the wait', h, {
    charters: [
      { id: 'O1', valid: true, findings: [] },
      { id: 'restartAlone', valid: false, findings: ['restart-unsigned'] },
      { id: 'restartOutward', valid: false, findings: ['unknown-signer'] },
      { id: 'restartRecovery', valid: true, findings: ['recovery-pending', 'restarted', 'single-admin'], takesEffectOn: z(T0 + 2 * D) },
    ],
  });
}

// 20 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h, {}, { ken: ['approved', 'history-reviewed', 'reviewed'] });
  h.signoff('j1', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('j2', c, 'jane', 'jane', 'made', R(2), at(T0 + 10 * 60));
  h.signoff('k1', c, 'ken', 'ken', 'reviewed', R(1), at(T0 + 20 * 60));
  const cp = (label, key, keys, previous, t) =>
    h.add(
      label,
      signWith(
        unsecured('checkpoint', {
          charter: idOf(c),
          keys: keys.map(([k, seq, last]) => ({ key: K[k].did, seq, last })).sort((a, b) => (a.key < b.key ? -1 : 1)),
          previous: [...previous].sort(),
          signedAt: local(t - 5),
          timeZone: TZ,
        }, orgOfObj(c)),
        [K[key]],
      ),
      pin(t),
    );
  cp('CP1', 'A', [['jane', 2, h.labels.j2], ['ken', 1, h.labels.k1]], [], T0 + H);
  h.signoff('j3', c, 'jane', 'jane', 'made', R(3), at(T0 + D));
  h.signoff('k2', c, 'ken', 'ken', 'approved', R(1), at(T0 + D + 60));
  cp('CP2a', 'A', [['jane', 3, h.labels.j3]], [h.labels.CP1], T0 + D + H);
  cp('CP2b', 'B', [['ken', 2, R(0xdd)]], [h.labels.CP1], T0 + D + H);
  cp('CPstaff', 'jane', [['jane', 3, h.labels.j3]], [h.labels.CP1], T0 + D + H);
  cp('CP3', 'A', [['jane', 4, R(0xee)]], [h.labels.CP2a, h.labels.CP2b, R(0xff)], T0 + 2 * D);
  h.signoff('review', c, 'ken', 'ken', 'history-reviewed', R(0x77), { ...at(T0 + 2 * D + H), head: [h.labels.CP3] });
  push('checkpoints: a fork merged, a hole, a mismatch, a missing tail, and the head an auditor kept', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('j1'), counts('j2'), counts('k1'), counts('j3'), counts('k2'), counts('review')],
    keys: [{ key: 'jane', missing: [[4, 4]] }, { key: 'ken' }],
    checkpoints: {
      list: [...ok('CP1', 'CP2a', 'CP2b', 'CP3'), { id: 'CPstaff', valid: false, findings: ['not-allowed'] }],
      heads: ['CP3'],
      holes: [R(0xff)],
      mismatches: [{ checkpoint: 'CP2b', key: 'ken' }],
    },
    continues: [
      { head: 'CP1', continues: true },
      { head: 'CP3', continues: true },
      { head: 'CPstaff', continues: false, why: 'not-allowed' },
      { head: R(0x99), continues: false, why: 'not-held' },
    ],
  }, { keptHeads: ['CP1', 'CP3', 'CPstaff', R(0x99)] });
}

// 21 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('tampered', c, 'ken', 'ken', 'rejected', R(1), { ...at(T0 + H), reason: 'label missing', tamper: { reason: 'label present' } });
  h.signoff('unknownCharter', { proof: [], credentialSubject: { org: orgOfObj(c) } }, 'jane', 'jane', 'made', R(2), at(T0 + 2 * H));
  h.signoff('beforeCharter', c, 'jane', 'jane', 'made', R(3), at(T0 - 11 * D));
  h.signoff('wrongPerson', c, 'ken', 'jane', 'made', R(4), at(T0 + 3 * H));
  const bad = h.objects[h.objects.length - 1];
  h.add('badForm', { ...bad, credentialSubject: { ...bad.credentialSubject, seq: 0 } }, pin(T0 + 4 * H));
  push('not what it claims: an edited reason, a charter not held, before any charter, another person\'s id, an object out of form (listed, not dropped)', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [refused('beforeCharter', 'unknown-charter'), refused('tampered', 'bad-signature'), refused('unknownCharter', 'unknown-charter'), refused('wrongPerson', 'not-enrolled')],
    keys: [{ key: 'jane' }],
    setAside: [{ id: 'badForm', why: 'form' }],
  });
}

// 22 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  const rogue = h.add('rogue', charter({ admins: admins(['F', 'G']), threshold: 1, recovery: K.Rx.did }, ['G'], undefined, orgOfObj(c)), pin(T0 - 5 * D));
  h.add('enrolLee', enrol(rogue, 'lee', 'lee', ['approved'], T0 - 4 * D, ['lee', 'G']), pin(T0 - 4 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', rogue, 'lee', 'lee', 'approved', R(1), at(T0 + H));
  push("a second version-1 charter that claims the organisation's id counts for nothing", h, {
    charters: [...ok('C1'), { id: 'rogue', valid: false, findings: ['org-not-genesis'] }],
    enrolments: [...ok('enrolJane', 'enrolKen'), { id: 'enrolLee', valid: false, findings: ['unknown-charter'] }],
    signoffs: [counts('made'), refused('approved', 'unknown-charter')],
    keys: [{ key: 'jane' }, { key: 'lee' }],
  });
}

// 23 --------------------------------------------------------------------------------------
{
  const h = history();
  const c1 = h.add('C1R', C1({ recovery: K.R.did }), pin(T0 - 20 * D));
  h.add('enrolJane', enrol(c1, 'jane', 'jane', ['made'], T0 - 19 * D, ['jane', 'A', 'B']), pin(T0 - 19 * D));
  h.add('takeover', charter({ version: 2, restartOf: idOf(c1), admins: admins(['F', 'G']), threshold: 1, recovery: K.Rx.did }, ['G'], c1), pin(T0 - 16 * D));
  h.add('enrolByTakeover', enrol(h.objects[2], 'lee', 'lee', ['made'], T0 - 6 * D, ['lee', 'G']), pin(T0 - 6 * D + H));
  // Dated T0-15d, it comes into force a week later (11.13.5, the recovery wait).
  const r = h.add('recovered', charter({ version: 2, restartOf: idOf(c1), admins: admins(['F', 'F']), threshold: 1, idleMinutes: 20, recovery: K.Rx.did }, ['F', 'R'], c1), pin(T0 - 15 * D));
  h.add('enrolSam', enrol(r, 'sam', 'sam', ['made'], T0 - 4 * D, ['sam', 'F']), pin(T0 - 4 * D));
  h.signoff('lee', h.objects[2], 'lee', 'lee', 'made', R(1), at(T0));
  h.signoff('sam', r, 'sam', 'sam', 'made', R(2), at(T0));
  h.signoff('jane', c1, 'jane', 'jane', 'made', R(3), at(T0));
  push('a restart needs the recovery key or the outward key; every sign-off under a restart says so', h, {
    charters: [
      { id: 'C1R', valid: true, findings: [] },
      { id: 'takeover', valid: false, findings: ['restart-unsigned'] },
      { id: 'recovered', valid: true, findings: ['restarted', 'single-admin'] },
    ],
    enrolments: [...ok('enrolJane', 'enrolSam'), { id: 'enrolByTakeover', valid: false, findings: ['unknown-charter'] }],
    signoffs: [refused('lee', 'unknown-charter'), counts('sam', 'after-restart', 'one-admin-history'), counts('jane', 'after-restart', 'one-admin-history')],
    keys: [{ key: 'jane' }, { key: 'lee' }, { key: 'sam' }],
  });
}

// 24 --------------------------------------------------------------------------------------
{
  const h = history();
  const c1 = usual(h);
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B'], ['D', 'D']), threshold: 2 }, ['A', 'B'], c1), pin(T0 - 5 * D));
  h.add('staleCharter', enrol(c1, 'lee', 'lee', ['made'], T0 - 4 * D, ['lee', 'A', 'C']), pin(T0 - 4 * D));
  h.add('removedAdmin', enrol(c2, 'lee', 'lee', ['made'], T0 - 4 * D, ['lee', 'A', 'C']), pin(T0 - 4 * D + 60));
  h.add('newAdmins', enrol(c2, 'lee', 'lee', ['made'], T0 - 4 * D, ['lee', 'A', 'D']), pin(T0 - 4 * D + 120));
  h.add('staleSuspend', keyChange(c1, 'ken', 'ken', 'suspend', { reason: 'revenge' }, T0 - 3 * D, ['C']), pin(T0 - 3 * D));
  h.add('removedSuspend', keyChange(c2, 'ken', 'ken', 'suspend', { reason: 'revenge' }, T0 - 3 * D + 60, ['C']), pin(T0 - 3 * D + 60));
  const cp = (label, ch, key, t) =>
    h.add(label, signWith(unsecured('checkpoint', { charter: idOf(ch), keys: [], previous: [], signedAt: local(t - 5), timeZone: TZ }, orgOfObj(ch)), [K[key]]), pin(t));
  cp('cpRemoved', c2, 'C', T0 - 2 * D);
  cp('cpStale', c1, 'A', T0 - 2 * D + 60);
  h.signoff('made', c1, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c2, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  h.signoff('lee', c2, 'lee', 'lee', 'made', R(2), at(T0 + 2 * H));
  push('an admin removed by a charter change can no longer enrol, suspend or checkpoint; nor can anyone under the old charter', h, {
    charters: ok('C1', 'C2'),
    enrolments: [
      ...ok('enrolJane', 'enrolKen', 'newAdmins'),
      { id: 'staleCharter', valid: false, findings: ['charter-not-in-force'] },
      { id: 'removedAdmin', valid: false, findings: ['unknown-signer'] },
    ],
    keyChanges: [
      { id: 'staleSuspend', valid: false, findings: ['charter-not-in-force'] },
      { id: 'removedSuspend', valid: false, findings: ['not-allowed'] },
    ],
    signoffs: [counts('made'), counts('approved'), counts('lee')],
    keys: [{ key: 'jane' }, { key: 'ken' }, { key: 'lee' }],
    checkpoints: {
      list: [
        { id: 'cpRemoved', valid: false, findings: ['not-allowed'] },
        { id: 'cpStale', valid: false, findings: ['charter-not-in-force'] },
      ],
    },
  });
}

// 25 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('enrolJane2', enrol(c, 'jane', 'jane2', ['approved'], T0 - 9 * D, ['jane2', 'B', 'C']), pin(T0 - 8 * D));
  h.signoff('madeAhead', c, 'jane', 'jane', 'made', R(1), { signedAt: T0 + 400, rfc3161: T0 });
  h.signoff('approveAhead', c, 'jane', 'jane2', 'approved', R(1), at(T0 + H));
  h.signoff('corrected', c, 'jane', 'jane', 'corrected', R(2), { ...at(T0 + 2 * H), reason: 'batch size typed as 400, was 40' });
  h.signoff('approveCorrected', c, 'jane', 'jane2', 'approved', R(2), at(T0 + 3 * H));
  h.signoff('madeUndated', c, 'jane', 'jane', 'made', R(3), { signedAt: T0 + 4 * H });
  h.signoff('approveUndatedMade', c, 'jane', 'jane2', 'approved', R(3), at(T0 + 5 * H));
  h.signoff('noMaker', c, 'ken', 'ken', 'approved', R(4), at(T0 + 6 * H));
  push('self-approval is refused whatever the made sign-off\'s own findings, and for a correction too; an approval with no maker does not count', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen', 'enrolJane2'),
    signoffs: [
      refused('madeAhead', 'device-after-dated'),
      refused('approveAhead', 'self-approval'),
      counts('corrected'),
      refused('approveCorrected', 'self-approval'),
      refused('approveUndatedMade', 'self-approval'),
      refused('noMaker', 'maker-unknown'),
      refused('madeUndated', 'undated'),
    ],
    keys: [{ key: 'jane' }, { key: 'jane2' }, { key: 'ken' }],
  });
}

// 26 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h, { reviewBeforeApproval: true }, { jane: ['made', 'reviewed'] });
  h.signoff('made5', c, 'jane', 'jane', 'made', R(5), at(T0));
  h.signoff('ownReview', c, 'jane', 'jane', 'reviewed', R(5), at(T0 + H));
  h.signoff('approved5', c, 'ken', 'ken', 'approved', R(5), at(T0 + 2 * H));
  h.signoff('made6', c, 'jane', 'jane', 'made', R(6), at(T0 + 3 * H));
  h.signoff('review6', c, 'ken', 'ken', 'reviewed', R(6), at(T0 + 4 * H));
  h.signoff('approved6', c, 'ken', 'ken', 'approved', R(6), at(T0 + 5 * H));
  push("the maker's own review does not meet review-before-approval", h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('made5'), counts('ownReview'), counts('approved5', 'approved-before-review'), counts('made6'), counts('review6'), counts('approved6')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 27 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  const x = h.add('X1', charter({ admins: admins(['E', 'E']), threshold: 1, recovery: K.Rx.did }, ['E']), pin(T0 - 10 * D));
  h.add('enrolLeeElsewhere', enrol(x, 'lee', 'lee', ['made'], T0 - 9 * D, ['lee', 'E']), pin(T0 - 9 * D));
  h.signoff('lee', c, 'lee', 'lee', 'made', R(1), at(T0));
  push('an enrolment in another organisation does not count in this one', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    setAside: [{ id: 'X1', why: 'other-organisation' }, { id: 'enrolLeeElsewhere', why: 'other-organisation' }],
    signoffs: [refused('lee', 'not-enrolled')],
    keys: [{ key: 'lee' }],
  });
}

// 28 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('unpinnedWithBatch', c, 'jane', 'jane', 'made', R(1), { signedAt: T0 - 5, rfc3161: T0, unpinned: true, batch: T0 + 20 * 60 });
  h.signoff('unpinnedOnly', c, 'jane', 'jane', 'made', R(2), { signedAt: T0 - 5, rfc3161: T0, unpinned: true });
  h.signoff('pinned', c, 'jane', 'jane', 'made', R(3), at(T0 + H));
  push('a token from a timestamp authority that is not pinned is set aside: the batch time is used, and the report says so', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('unpinnedWithBatch', 'batch-time', 'token-not-pinned'), counts('pinned'), refused('unpinnedOnly', 'token-not-pinned', 'undated')],
    keys: [{ key: 'jane' }],
  });
}

// 29 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0 - H));
  h.signoff('sealedTwice', c, 'ken', 'ken', 'approved', R(1), { signedAt: T0 + H - 5, dates: [pin(T0 + 6 * H), pin(T0 + H)] });
  h.add('s1', keyChange(c, 'ken', 'ken', 'suspend', { reason: 'on leave' }, T0 + 2 * H - 5, ['A']), pin(T0 + 2 * H));
  h.add('r1', keyChange(c, 'ken', 'ken', 'reinstate', { lifts: h.labels.s1, reason: 'back' }, T0 + 3 * H - 5, ['A', 'B']), pin(T0 + 3 * H));
  h.signoff('between', c, 'ken', 'ken', 'reviewed', R(3), at(T0 + 3 * H + 30 * 60));
  h.add('s2', keyChange(c, 'ken', 'ken', 'suspend', { reason: 'left the company' }, T0 + 4 * H - 5, ['A']), pin(T0 + 4 * H));
  h.add('r1again', keyChange(c, 'ken', 'ken', 'reinstate', { lifts: h.labels.s1, reason: 'back again' }, T0 + 5 * H - 5, ['A', 'B']), pin(T0 + 5 * H));
  h.add('liftsNothing', keyChange(c, 'ken', 'ken', 'reinstate', { lifts: R(0x42), reason: 'back' }, T0 + 5 * H + 55, ['A', 'B']), pin(T0 + 5 * H + 60));
  h.signoff('afterS2', c, 'ken', 'ken', 'reviewed', R(2), at(T0 + 6 * H));
  push('the earliest sealing of an object counts, and a reinstatement lifts only the suspension it names', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 's1', valid: true, findings: ['pause'] }, { id: 's2', valid: true, findings: ['pause'] }, ...ok('r1', 'r1again'), { id: 'liftsNothing', valid: false, findings: ['unknown-suspension'] }],
    signoffs: [counts('made'), counts('sealedTwice'), counts('between'), refused('afterS2', 'after-suspension')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 30 --------------------------------------------------------------------------------------
{
  const h = history();
  const c = h.add('C1', C1(), pin(T0 - 10 * D));
  h.add('beforeCompromise', enrol(c, 'jane', 'jane', ['made'], T0 - 5 * D, ['jane', 'A', 'C']), pin(T0 - 5 * D));
  h.add('suspendAdminC', keyChange(c, 'C', 'C', 'suspend', { compromisedFrom: z(T0 - 3 * D), reason: 'admin laptop stolen' }, T0 - D - 5, ['A', 'B']), pin(T0 - D));
  h.add('leeAC', enrol(c, 'lee', 'lee', ['made'], T0 - 2 * D, ['lee', 'A', 'C']), pin(T0 - 2 * D));
  h.add('samABC', enrol(c, 'sam', 'sam', ['made'], T0 - 2 * D, ['sam', 'A', 'B', 'C']), pin(T0 - 2 * D + 60));
  h.signoff('jane', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('lee', c, 'lee', 'lee', 'made', R(2), at(T0));
  h.signoff('sam', c, 'sam', 'sam', 'made', R(3), at(T0));
  push("a compromised admin key is suspended from a past date: its signature stops counting on enrolments from then", h, {
    charters: ok('C1'),
    enrolments: [
      ...ok('beforeCompromise'),
      { id: 'leeAC', valid: false, findings: ['taken-back'], takenBackOn: z(T0 - D) },
      { id: 'samABC', valid: true, findings: ['admin-key-suspended'] },
    ],
    keyChanges: [{ id: 'suspendAdminC', valid: true, findings: ['retroactive'] }],
    signoffs: [counts('jane'), { ...refused('lee', 'enrolment-taken-back'), takenBackOn: z(T0 - D) }, counts('sam')],
    keys: [{ key: 'jane' }, { key: 'lee' }, { key: 'sam' }],
  });
}

// 31 (second review, A1) -------------------------------------------------------------------
{
  const h = history();
  const c1 = h.add('C1R', C1({ recovery: K.R.did }), pin(T0 - 20 * D));
  h.add('enrolJane', enrol(c1, 'jane', 'jane', ['made'], T0 - 19 * D, ['jane', 'A', 'B']), pin(T0 - 19 * D));
  // C2 removes C and moves the recovery key to O: R is retired.
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.O.did }, ['A', 'B'], c1), pin(T0 - 18 * D));
  const f2 = h.add('fork2', charter({ version: 2, previous: idOf(c1), admins: admins(['C', 'C'], ['F', 'F']), threshold: 2, recovery: K.Rx.did }, ['C', 'R', 'F'], c1), pin(T0 - 8 * D));
  const f3 = h.add('fork3', charter({ version: 3, previous: idOf(f2), admins: admins(['C', 'C'], ['F', 'F']), threshold: 2, recovery: K.Rx.did }, ['C', 'F'], c1), pin(T0 - 7 * D));
  h.add('enrolLee', enrol(f3, 'lee', 'lee', ['approved'], T0 - 6 * D, ['lee', 'C', 'F']), pin(T0 - 6 * D));
  h.add('legitEnrol', enrol(c2, 'ken', 'ken', ['approved'], T0 - 5 * D, ['ken', 'A', 'B']), pin(T0 - 5 * D));
  h.signoff('made', c1, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('leeApproves', f3, 'lee', 'lee', 'approved', R(1), at(T0 + H));
  push('a removed admin and a retired recovery key cannot fork a replaced charter and extend the fork', h, {
    charters: [
      ...ok('C1R', 'C2'),
      { id: 'fork2', valid: false, findings: ['charter-not-in-force'] },
      { id: 'fork3', valid: false, findings: ['unknown-previous'] },
    ],
    enrolments: [...ok('enrolJane', 'legitEnrol'), { id: 'enrolLee', valid: false, findings: ['unknown-charter'] }],
    signoffs: [counts('made'), refused('leeApproves', 'unknown-charter')],
    keys: [{ key: 'jane' }, { key: 'lee' }],
  });
}

// 32 (A2) ----------------------------------------------------------------------------------
{
  const h = history();
  const c1 = h.add('C1R', C1({ recovery: K.R.did }), pin(T0 - 20 * D));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.O.did }, ['A', 'B'], c1), pin(T0 - 18 * D));
  const r = h.add('restartOld', charter({ version: 99, restartOf: idOf(c1), admins: admins(['F', 'F']), threshold: 1, recovery: K.Rx.did }, ['F', 'R'], c1), pin(T0 - 8 * D));
  h.add('restartOld2', charter({ version: 3, restartOf: idOf(c1), admins: admins(['E', 'G']), threshold: 1, recovery: K.Rx.did }, ['G', 'R'], c1), pin(T0 - 7 * D));
  h.add('restartWrongVersion', charter({ version: 7, restartOf: idOf(c2), admins: admins(['E', 'G']), threshold: 1, recovery: K.Rx.did }, ['G', 'O'], c1), pin(T0 - 7 * D + 60));
  h.add('restartOfRestart', charter({ version: 100, restartOf: idOf(r), admins: admins(['E', 'G']), threshold: 1, recovery: K.Rx.did }, ['G'], c1), pin(T0 - 6 * D));
  h.add('legitEnrol', enrol(c2, 'ken', 'ken', ['approved'], T0 - 5 * D, ['ken', 'A', 'B']), pin(T0 - 5 * D));
  h.add('enrolLee', enrol(r, 'lee', 'lee', ['approved', 'made'], T0 - 5 * D, ['lee', 'F']), pin(T0 - 5 * D + 60));
  h.signoff('leeMade', r, 'lee', 'lee', 'made', R(1), at(T0));
  push('a retired recovery key cannot restart a replaced charter, at any version; a restart is one version on from the charter in force', h, {
    charters: [
      ...ok('C1R', 'C2'),
      { id: 'restartOld', valid: false, findings: ['charter-not-in-force'] },
      { id: 'restartOld2', valid: false, findings: ['charter-not-in-force'] },
      { id: 'restartWrongVersion', valid: false, findings: ['wrong-version'] },
      { id: 'restartOfRestart', valid: false, findings: ['unknown-previous'] },
    ],
    enrolments: [...ok('legitEnrol'), { id: 'enrolLee', valid: false, findings: ['unknown-charter'] }],
    signoffs: [refused('leeMade', 'unknown-charter')],
    keys: [{ key: 'lee' }],
  });
}

// 33 (A3) ----------------------------------------------------------------------------------
{
  const h = history();
  const c1 = h.add('C1', C1(), pin(T0 - 20 * D));
  h.add('suspendC', keyChange(c1, 'C', 'C', 'suspend', { compromisedFrom: z(T0 - 19 * D), reason: 'admin laptop stolen' }, T0 - 15 * D - 5, ['A', 'B']), pin(T0 - 15 * D));
  h.add('C2byStolen', charter({ version: 2, previous: idOf(c1), admins: admins(['B', 'B'], ['C', 'C'], ['E', 'G']), threshold: 2 }, ['B', 'C', 'G'], c1), pin(T0 - 10 * D));
  push('an admin key under a confirmed suspension does not count on a charter change', h, {
    charters: [...ok('C1'), { id: 'C2byStolen', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [{ id: 'suspendC', valid: true, findings: ['retroactive'] }],
  });
}
{
  const h = history();
  const c1 = h.add('C1', C1(), pin(T0 - 20 * D));
  h.add('suspendC', keyChange(c1, 'C', 'C', 'suspend', { compromisedFrom: z(T0 - 19 * D), reason: 'admin laptop stolen' }, T0 - 15 * D - 5, ['A', 'B']), pin(T0 - 15 * D));
  const c2 = h.add('C2removesC', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.Rx.did }, ['A', 'B'], c1), pin(T0 - 12 * D));
  const c3 = h.add('C3readdsC', charter({ version: 3, previous: idOf(c2), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.Rx.did }, ['A', 'B', 'C'], c1), pin(T0 - 11 * D));
  h.add('enrolByC', enrol(c3, 'lee', 'lee', ['made'], T0 - 7 * D, ['lee', 'A', 'C']), pin(T0 - 7 * D));
  push('an admin removed and listed again with the same suspended key (confirmed) still does not count', h, {
    charters: [...ok('C1', 'C2removesC'), { id: 'C3readdsC', valid: true, findings: ['admin-key-suspended'] }],
    keyChanges: [{ id: 'suspendC', valid: true, findings: ['retroactive'] }],
    enrolments: [{ id: 'enrolByC', valid: false, findings: ['too-few-admins'] }],
  });
}

// 35 (A4) ----------------------------------------------------------------------------------
{
  const h = history();
  const t1 = h.add('T1', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 1 }, ['A']), pin(T0 - 20 * D));
  const t2 = h.add('T2', charter({ version: 2, previous: idOf(t1), admins: admins(['A', 'A'], ['F', 'F']), threshold: 2, recovery: K.Rx.did }, ['A', 'F'], t1), pin(T0 - 19 * D));
  h.add('enrolJane', enrol(t2, 'jane', 'jane', ['made'], T0 - 18 * D, ['jane', 'A', 'F']), pin(T0 - 18 * D));
  h.add('enrolKen', enrol(t2, 'ken', 'ken', ['approved'], T0 - 18 * D, ['ken', 'A', 'F']), pin(T0 - 18 * D));
  h.signoff('made', t2, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', t2, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  push('threshold 1 once is shown on every later charter and sign-off: one admin could have added "two people" alone', h, {
    charters: [
      { id: 'T1', valid: true, findings: ['threshold-one'] },
      { id: 'T2', valid: true, findings: ['one-admin-history'] },
    ],
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('made', 'one-admin-history'), counts('approved', 'one-admin-history')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 36 (A6) ----------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('enrolJane2', enrol(c, 'jane', 'jane2', ['approved'], T0 - 9 * D, ['jane2', 'B', 'C']), pin(T0 - 8 * D));
  h.add('janeKeyToLee', enrol(c, 'lee', 'jane', ['made', 'approved'], T0 - 7 * D, ['jane', 'A', 'B']), pin(T0 - 7 * D));
  h.add('adminKeyToLee', enrol(c, 'lee', 'A', ['made'], T0 - 7 * D, ['A', 'B', 'C'], 'lee'), pin(T0 - 7 * D + 60));
  h.signoff('madeAsKen', c, 'ken', 'jane', 'made', R(1), at(T0));
  h.signoff('selfApprove', c, 'jane', 'jane2', 'approved', R(1), at(T0 + H));
  h.signoff('kenApprovesFirst', c, 'ken', 'ken', 'approved', R(2), at(T0 + 2 * H));
  h.signoff('madeAfter', c, 'jane', 'jane', 'made', R(2), at(T0 + 3 * H));
  h.signoff('approveBeforeMadeSelf', c, 'jane', 'jane2', 'approved', R(3), at(T0 + 4 * H));
  h.signoff('madeAfterSelf', c, 'jane', 'jane', 'made', R(3), at(T0 + 5 * H));
  push("the maker is the person the signing key is enrolled to, not the id it claims; an approval before the made is flagged; a key is one person's", h, {
    charters: ok('C1'),
    enrolments: [
      ...ok('enrolJane', 'enrolKen', 'enrolJane2'),
      { id: 'janeKeyToLee', valid: false, findings: ['key-other-person'] },
      { id: 'adminKeyToLee', valid: false, findings: ['key-other-person'] },
    ],
    signoffs: [
      refused('madeAsKen', 'not-enrolled'),
      refused('selfApprove', 'self-approval'),
      counts('kenApprovesFirst', 'approved-before-made'),
      counts('madeAfter'),
      refused('approveBeforeMadeSelf', 'approved-before-made', 'self-approval'),
      counts('madeAfterSelf'),
    ],
    keys: [{ key: 'jane' }, { key: 'jane2' }, { key: 'ken' }],
  });
}

// 37 (A8) ----------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h, { reviewBeforeApproval: true });
  const x = h.add('X1', charter({ admins: admins(['E', 'E']), threshold: 1, soleOperator: true, recovery: K.Rx.did }, ['E']), pin(T0 - 10 * D));
  h.add('enrolLeeX', enrol(x, 'lee', 'lee', ['reviewed', 'approved'], T0 - 9 * D, ['lee', 'E']), pin(T0 - 9 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('foreignReview', x, 'lee', 'lee', 'reviewed', R(1), at(T0 + H));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + 2 * H));
  h.signoff('foreignVoid', x, 'lee', 'lee', 'voided', R(2), { ...at(T0 + 3 * H), reason: 'x' });
  h.signoff('made2', c, 'jane', 'jane', 'made', R(2), at(T0 + 3 * H + 60));
  h.add('cpX', signWith(unsecured('checkpoint', { charter: idOf(x), keys: [], previous: [], signedAt: local(T0 + 4 * H - 5), timeZone: TZ }, orgOfObj(x)), [K.E]), pin(T0 + 4 * H));
  push("another organisation's review, voiding and checkpoint are set aside, never mixed in", h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('made'), counts('approved', 'approved-before-review'), counts('made2')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
    setAside: ['X1', 'enrolLeeX', 'foreignReview', 'foreignVoid', 'cpX'].map((id) => ({ id, why: 'other-organisation' })),
  });
}

// 38 ---------------------------------------------------------------------------------------
{
  const h = history();
  h.add('V1stranger', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, approvalLimitDays: 8 }, ['A', 'G']), pin(T0 - 9 * D));
  push('a first charter signed by a key that is not its admin', h, {
    charters: [{ id: 'V1stranger', valid: false, findings: ['unknown-signer'] }],
  });
}

// 39 ---------------------------------------------------------------------------------------
{
  const h = history();
  const c = h.add('C1', C1(), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'A', 'C']), pin(T0 - 9 * D));
  h.add('enrolJane2', enrol(c, 'jane', 'jane2', ['approved'], T0 - 8 * D, ['jane2', 'A', 'B']), pin(T0 - 8 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.add('suspendAdminC', keyChange(c, 'C', 'C', 'suspend', { compromisedFrom: z(T0 - 10 * D), reason: 'admin laptop stolen' }, T0 + H - 5, ['A', 'B']), pin(T0 + H));
  h.signoff('approved', c, 'jane', 'jane2', 'approved', R(1), at(T0 + 2 * H));
  push("a confirmed suspension that takes back the maker's enrolment: the make and any approval of it do not count, and both say it was taken back, with the date", h, {
    charters: ok('C1'),
    enrolments: [{ id: 'enrolJane', valid: false, findings: ['taken-back'], takenBackOn: z(T0 + H) }, ...ok('enrolJane2')],
    keyChanges: [{ id: 'suspendAdminC', valid: true, findings: ['retroactive'] }],
    signoffs: [
      { ...refused('made', 'enrolment-taken-back'), takenBackOn: z(T0 + H) },
      { ...refused('approved', 'maker-enrolment-taken-back'), takenBackOn: z(T0 + H) },
    ],
    keys: [{ key: 'jane' }, { key: 'jane2' }],
  });
}

// ---- third review ----------------------------------------------------------------------------
const C2of = (prev, o, keys) =>
  charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, version: (prev.credentialSubject.version ?? 1) + 1, previous: idOf(prev), ...o }, keys, prev);

// 40 (N1) ----------------------------------------------------------------------------------
{
  const h = history();
  const c1 = usual(h);
  const c2 = h.add('C2', C2of(c1, { idleMinutes: 10 }, ['A', 'B']), { batch: z(T0 + D) });
  h.add('C3', C2of(c2, { idleMinutes: 5 }, ['A', 'B']), { batch: z(T0 + D) });
  push('two charter changes in the same second cannot follow one another: the second is charter-not-in-force', h, {
    charters: [...ok('C1', 'C2'), { id: 'C3', valid: false, findings: ['charter-not-in-force'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
  });
}

// 41 (N2) ----------------------------------------------------------------------------------
{
  const h = history();
  const c1 = usual(h);
  const t = T0 + D;
  const a = C2of(c1, { idleMinutes: 10 }, ['A', 'B']);
  const b = C2of(c1, { idleMinutes: 11, admins: admins(['A', 'A'], ['B', 'B']), recovery: K.Rx.did }, ['A', 'B']);
  const [win, lose] = idOf(a) < idOf(b) ? [a, b] : [b, a];
  h.add('C2win', win, pin(t));
  h.add('C2lose', lose, pin(t));
  h.add('enrolLeeWin', enrol(win, 'lee', 'lee', ['reviewed'], t, ['lee', 'A', 'B']), pin(t));
  h.add('enrolLeeLose', enrol(lose, 'lee', 'lee', ['approved'], t, ['lee', 'A', 'B']), pin(t + 1));
  h.add('C3onLoser', C2of(lose, {}, ['A', 'B']), pin(t + 10));
  h.signoff('jmade', c1, 'jane', 'jane', 'made', R(1), at(t));
  push('a fork in one second: the lower id is in force; an enrolment or extension naming the other is charter-not-in-force', h, {
    charters: [...ok('C1'), { id: 'C2win', valid: true, findings: ['fork'] }, { id: 'C2lose', valid: true, findings: ['fork'] }, { id: 'C3onLoser', valid: false, findings: ['charter-not-in-force'] }],
    enrolments: [...ok('enrolJane', 'enrolKen', 'enrolLeeWin'), { id: 'enrolLeeLose', valid: false, findings: ['charter-not-in-force'] }],
    signoffs: [counts('jmade')],
    keys: [{ key: 'jane' }],
  });
}

// 42, 43 (N3) ------------------------------------------------------------------------------
for (const names of ['C1', 'C2']) {
  const h = history();
  const c1 = usual(h);
  const t = T0 + D;
  const c2 = C2of(c1, { idleMinutes: 10 }, ['A', 'C']);
  h.add('suspC', keyChange(names === 'C1' ? c1 : c2, 'C', 'C', 'suspend', { reason: 'phone lost' }, t, ['A', 'B']), pin(t));
  h.add('C2', c2, pin(t));
  push(
    names === 'C1'
      ? 'a confirmed suspension of an admin in the same second as a charter change that admin signs: the suspension is read first, and the signer does not count'
      : 'a key change cannot name a charter dated in its own second',
    h,
    names === 'C1'
      ? {
          charters: [...ok('C1'), { id: 'C2', valid: false, findings: ['too-few-admins'] }],
          enrolments: ok('enrolJane', 'enrolKen'),
          keyChanges: ok('suspC'),
        }
      : {
          charters: ok('C1', 'C2'),
          enrolments: ok('enrolJane', 'enrolKen'),
          keyChanges: [{ id: 'suspC', valid: false, findings: ['charter-not-in-force'] }],
        },
  );
}

// 44 (N4) ----------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('skew300', c, 'jane', 'jane', 'made', R(1), { signedAt: T0 + 300, rfc3161: T0 });
  h.signoff('skew301', c, 'jane', 'jane', 'made', R(2), { signedAt: T0 + 301, rfc3161: T0 });
  h.signoff('gap3600', c, 'jane', 'jane', 'made', R(3), { signedAt: T0 - 3600, rfc3161: T0 });
  h.signoff('gap3601', c, 'jane', 'jane', 'made', R(4), { signedAt: T0 - 3601, rfc3161: T0 });
  h.signoff('ap7d', c, 'ken', 'ken', 'approved', R(3), at(T0 + 7 * D));
  h.signoff('ap7d1', c, 'ken', 'ken', 'approved', R(4), at(T0 + 7 * D + 1));
  push('limits at the second: skew 300 s counts, 301 does not; a gap of 3600 s is not flagged, 3601 is; an approval exactly 7 days on is not late, a second more is', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('skew300'), refused('skew301', 'device-after-dated'), counts('gap3600'), counts('gap3601', 'gap'), counts('ap7d'), counts('ap7d1', 'late-approval')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 45 (N4b) ---------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  const so = (label, subj, minutes, seq, prev) =>
    h.add(
      label,
      signWith(
        unsecured('signoff', { charter: idOf(c), personId: P.jane, subject: subj, meaning: 'made', signedAt: off(T0 - 5, minutes), timeZone: 'Pacific/Kiritimati', seq, ...(prev ? { prev } : {}) }, orgOfObj(c)),
        [K.jane],
      ),
      pin(T0),
    );
  so('plus14', R(1), 14 * 60, 1);
  so('minus12', R(2), -12 * 60, 2, h.labels.plus14);
  push('device times at +14:00 and -12:00 are the same instant', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('plus14'), counts('minus12')],
    keys: [{ key: 'jane' }],
  });
}

// 46, 47 (N5) ------------------------------------------------------------------------------
{
  const build = () => {
    const h = history();
    const cx = h.add('CX', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.Rx.did }, ['A', 'B']), pin(T0 - 10 * D));
    h.add('enrolJaneX', enrol(cx, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'A', 'B']), pin(T0 - 9 * D));
    const cy = h.add('CY', charter({ admins: admins(['D', 'D'], ['E', 'E']), threshold: 2, idleMinutes: 9, recovery: K.Rx.did }, ['D', 'E']), pin(T0 - 10 * D));
    h.add('enrolAasKenY', enrol(cy, 'ken', 'A', ['approved'], T0 - 9 * D, ['A', 'D', 'E'], 'ken'), pin(T0 - 9 * D));
    h.signoff('madeX', cx, 'jane', 'jane', 'made', R(1), at(T0));
    h.signoff('approvedY', cy, 'ken', 'A', 'approved', R(1), at(T0 + H));
    return { h, cx, cy };
  };
  const x = build();
  push("one key in two organisations, read as X: Y's objects are set aside", x.h, {
    charters: ok('CX'),
    enrolments: ok('enrolJaneX'),
    signoffs: [counts('madeX')],
    keys: [{ key: 'jane' }],
    setAside: ['CY', 'enrolAasKenY', 'approvedY'].map((id) => ({ id, why: 'other-organisation' })),
  }, { org: orgOfObj(x.cx) });
  const y = build();
  push("the same, read as Y: X's make is not Y's, so Y's approval has no maker and does not count", y.h, {
    charters: ok('CY'),
    enrolments: ok('enrolAasKenY'),
    signoffs: [refused('approvedY', 'maker-unknown')],
    keys: [{ key: 'A' }],
    setAside: ['CX', 'enrolJaneX', 'madeX'].map((id) => ({ id, why: 'other-organisation' })),
  }, { org: orgOfObj(y.cy) });
}

// 48, 49 (N6) ------------------------------------------------------------------------------
{
  const build = () => {
    const h = history();
    const cx = h.add('CX', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.R.did }, ['A', 'B']), pin(T0 - 10 * D));
    const cy = h.add('CY', charter({ admins: admins(['D', 'D'], ['E', 'E']), threshold: 2, recovery: K.O.did }, ['D', 'E']), pin(T0 - 10 * D));
    h.add('YrestartsX', charter({ admins: admins(['D', 'D'], ['E', 'E']), threshold: 2, version: 2, restartOf: idOf(cx), recovery: K.Rx.did }, ['D', 'E', 'R'], cy), pin(T0));
    const ry = h.add('Yrestart', charter({ admins: admins(['F', 'F'], ['lee', 'G']), threshold: 2, version: 2, restartOf: idOf(cy), recovery: K.mal.did }, ['F', 'G', 'O'], cy), pin(T0 + H));
    h.add('XrestartOfY', charter({ admins: admins(['F', 'F'], ['lee', 'G']), threshold: 2, version: 3, restartOf: idOf(ry), recovery: K.Rx.did }, ['F', 'G', 'mal'], cx), pin(T0 + 2 * H));
    return { h, cx, cy };
  };
  const x = build();
  push('restarts that cross organisations, read as X', x.h, {
    charters: [...ok('CX'), { id: 'XrestartOfY', valid: false, findings: ['unknown-previous'] }],
    setAside: ['CY', 'YrestartsX', 'Yrestart'].map((id) => ({ id, why: 'other-organisation' })),
  }, { org: orgOfObj(x.cx) });
  const y = build();
  push('the same, read as Y', y.h, {
    charters: [...ok('CY'), { id: 'YrestartsX', valid: false, findings: ['unknown-previous'] }, { id: 'Yrestart', valid: true, findings: ['recovery-pending', 'restarted'], takesEffectOn: z(T0 + H + 7 * D) }],
    setAside: ['CX', 'XrestartOfY'].map((id) => ({ id, why: 'other-organisation' })),
  }, { org: orgOfObj(y.cy) });
}

// 50 (N7) ----------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('suspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'phone lost' }, T0 - 9.8 * D, ['B']), pin(T0 - 9.8 * D));
  h.add('enrolJaneAsLee', enrol(c, 'lee', 'jane', ['made'], T0 - 9.5 * D, ['jane', 'A', 'B'], 'lee'), pin(T0 - 9.5 * D));
  h.add('enrolJaneAsJane', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'B', 'C']), pin(T0 - 8.9 * D));
  h.add('enrolJane2', enrol(c, 'jane', 'jane2', ['approved', 'reviewed'], T0 - 9 * D, ['jane2', 'B', 'C']), pin(T0 - 8.8 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'jane', 'jane2', 'approved', R(1), at(T0 + H));
  push("an invalid enrolment of the maker's key to someone else does not hide the real maker", h, {
    charters: ok('C1'),
    enrolments: [
      { id: 'enrolJane', valid: false, findings: ['too-few-admins'] },
      { id: 'enrolKen', valid: false, findings: ['too-few-admins'] },
      { id: 'enrolJaneAsLee', valid: false, findings: ['too-few-admins'] },
      ...ok('enrolJaneAsJane', 'enrolJane2'),
    ],
    keyChanges: [{ id: 'suspA', valid: true, findings: ['pause'] }],
    signoffs: [counts('made'), refused('approved', 'self-approval')],
    keys: [{ key: 'jane' }, { key: 'jane2' }],
  });
}

// 51 (N7b) ---------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('enrolJane2', enrol(c, 'jane', 'jane2', ['approved'], T0 - 9 * D, ['jane2', 'B', 'C']), pin(T0 - 8 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'jane', 'jane2', 'approved', R(1), at(T0 + H));
  h.signoff('approvedAsKen', c, 'ken', 'jane2', 'approved', R(1), at(T0 + 2 * H));
  push('one person, two keys, approves their own make with the second; claiming another id does not help', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen', 'enrolJane2'),
    signoffs: [counts('made'), refused('approved', 'self-approval'), refused('approvedAsKen', 'not-enrolled')],
    keys: [{ key: 'jane' }, { key: 'jane2' }],
  });
}

// 52, 53 (N8) ------------------------------------------------------------------------------
for (const retro of [false, true]) {
  const h = history();
  const c = usual(h);
  const cp = (label, prev, key, t) =>
    h.add(label, signWith(unsecured('checkpoint', { charter: idOf(c), keys: [], previous: prev.map((l) => h.labels[l]).sort(), signedAt: local(t - 5), timeZone: TZ }, orgOfObj(c)), [K[key]]), pin(t));
  cp('cp0', [], 'A', T0);
  cp('cpA', ['cp0'], 'A', T0 + D);
  cp('cpB', ['cp0'], 'B', T0 + D + 60);
  cp('cpC', ['cpB'], 'B', T0 + 2 * D);
  if (retro) h.add('suspAretro', keyChange(c, 'A', 'A', 'suspend', { reason: 'compromised', compromisedFrom: z(T0 + 12 * H) }, T0 + 3 * D, ['B', 'C']), pin(T0 + 3 * D));
  push(
    retro
      ? "a kept head taken back by a suspension from a past date: it no longer continues, and the report says why"
      : 'a fork of checkpoints where a later one names only one side: both heads, and the kept head continues',
    h,
    {
      charters: ok('C1'),
      enrolments: ok('enrolJane', 'enrolKen'),
      ...(retro ? { keyChanges: [{ id: 'suspAretro', valid: true, findings: ['retroactive'] }] } : {}),
      checkpoints: retro
        ? { list: [...ok('cp0', 'cpB', 'cpC'), { id: 'cpA', valid: false, findings: ['signer-suspended'] }], heads: ['cpC'] }
        : { list: ok('cp0', 'cpA', 'cpB', 'cpC'), heads: ['cpA', 'cpC'] },
      continues: [retro ? { head: 'cpA', continues: false, why: 'signer-suspended' } : { head: 'cpA', continues: true }],
    },
    { keptHeads: ['cpA'] },
  );
}

// 54 (N9) ----------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.add('enrolAstaff', enrol(c, 'A', 'Astaff', ['reviewed'], T0 - 9 * D, ['Astaff', 'B', 'C'], 'Astaff'), pin(T0 - 9 * D));
  h.add('suspAbyOwnStaffKey', keyChange(c, 'A', 'A', 'suspend', { reason: 'admin phone lost' }, T0, ['Astaff']), pin(T0));
  push('a person may pause their own admin key from their own staff key', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen', 'enrolAstaff'),
    keyChanges: [{ id: 'suspAbyOwnStaffKey', valid: true, findings: ['pause'] }],
  });
}

// 55 (N10) ---------------------------------------------------------------------------------
{
  const h = history();
  const c1 = usual(h);
  const c2 = h.add('C2', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'jane']), threshold: 2, version: 2, previous: idOf(c1) }, ['A', 'B', 'jane'], c1), pin(T0 - 5 * D));
  h.add('enrolLee', enrol(c2, 'lee', 'lee', ['reviewed'], T0 - 4 * D, ['lee', 'jane', 'A']), pin(T0 - 4 * D));
  push("a charter that lists Jane's staff key as another person's admin key is reported, and that key does not count as an admin", h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: [...ok('enrolJane', 'enrolKen'), { id: 'enrolLee', valid: false, findings: ['too-few-admins'] }],
  });
}

// 56 (N11) ---------------------------------------------------------------------------------
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 3, outwardKey: K.A.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('restartByA', charter({ admins: admins(['A', 'mal']), threshold: 1, version: 2, restartOf: idOf(c1), recovery: K.Rx.did }, ['A', 'mal'], c1), pin(T0));
  push('an outward key that is also an admin key is refused, so one admin of three cannot restart alone', h, {
    charters: [{ id: 'restartByA', valid: false, findings: ['unknown-previous'] }],
    setAside: [{ id: 'C1', why: 'form' }],
  });
}

// 57 ---------------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('huge', c, 'jane', 'jane', 'made', R(1), { ...at(T0), seq: 2 ** 32, prev: R(2) });
  h.add('cpHuge', signWith(unsecured('checkpoint', { charter: idOf(c), keys: [{ key: K.mal.did, seq: 2 ** 32, last: R(3) }], previous: [], signedAt: local(T0 + H - 5), timeZone: TZ }, orgOfObj(c)), [K.A]), pin(T0 + H));
  push('a counter at 2^32: the missing numbers are one range, never listed one by one', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('huge')],
    keys: [{ key: 'jane', missing: [[1, 2 ** 32 - 1]] }, { key: 'mal', missing: [[1, 2 ** 32]] }],
    checkpoints: { list: ok('cpHuge'), heads: ['cpHuge'] },
  });
}

// ---- fourth review ---------------------------------------------------------------------------
// 58, 59 (A1, A1b) ---------------------------------------------------------------------------
for (const sameSecond of [false, true]) {
  const h = history();
  const c1 = usual(h);
  const ts = sameSecond ? T0 - 4 * D : T0 - 5 * D;
  h.add('suspJane', keyChange(c1, 'jane', 'jane', 'suspend', { reason: 'phone stolen' }, ts, ['A', 'B']), pin(ts));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['jane', 'jane']), threshold: 2, recovery: K.Rx.did }, ['A', 'B', 'jane'], c1), pin(T0 - 4 * D));
  if (!sameSecond) h.add('enrolLee', enrol(c2, 'lee', 'lee', ['made'], T0 - 3 * D, ['lee', 'A', 'jane']), pin(T0 - 3 * D));
  push(
    sameSecond
      ? 'a staff key under a confirmed suspension, listed as an admin key, does not count on a charter change in the same second'
      : 'a staff key under a confirmed suspension, listed as an admin key, does not count on a later charter change',
    h,
    {
      charters: [...ok('C1'), { id: 'C2', valid: false, findings: ['too-few-admins'] }],
      enrolments: [...ok('enrolJane', 'enrolKen'), ...(sameSecond ? [] : [{ id: 'enrolLee', valid: false, findings: ['unknown-charter'] }])],
      keyChanges: ok('suspJane'),
    },
  );
}

// 60 (A2) ----------------------------------------------------------------------------------
{
  const h = history();
  const c1 = usual(h);
  const c2 = h.add('C2', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'jane']), threshold: 2, version: 2, previous: idOf(c1) }, ['A', 'B', 'jane'], c1), pin(T0 - 5 * D));
  h.add('C3', charter({ admins: admins(['A', 'A'], ['D', 'jane']), threshold: 2, version: 3, previous: idOf(c2), recovery: K.Rx.did }, ['A', 'jane'], c1), pin(T0 - 3 * D));
  push("another person's staff key does not count as an admin on a charter change either", h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }, { id: 'C3', valid: false, findings: ['too-few-admins'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
  });
}

// 61 (A3) ----------------------------------------------------------------------------------
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.objects.push(h.objects[h.objects.length - 1]);
  h.objects.push(h.objects[0]);
  push('an object given twice is read once: no second charter, no counter fork', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('made')],
    keys: [{ key: 'jane' }],
  });
}

// 62 (A4) ----------------------------------------------------------------------------------
{
  const h = history();
  const c = h.add('S1', charter({ admins: admins(['sam', 'Sadm']), threshold: 1, soleOperator: true, recovery: K.Rx.did }, ['Sadm']), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['approved', 'made'], T0 - 9 * D, ['jane', 'Sadm']), pin(T0 - 9 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'jane', 'jane', 'approved', R(1), at(T0 + H));
  push('the sole-operator exception is for the sole admin only: someone the sole operator enrols cannot approve their own record', h, {
    charters: [{ id: 'S1', valid: true, findings: ['single-admin'] }],
    enrolments: ok('enrolJane'),
    signoffs: [counts('made', 'one-admin-history'), refused('approved', 'one-admin-history', 'self-approval')],
    keys: [{ key: 'jane' }],
  });
}

// 63 ---------------------------------------------------------------------------------------
{
  const h = history();
  const c1 = usual(h);
  const t = T0 + D;
  const c2 = h.add('C2', C2of(c1, { idleMinutes: 10 }, ['A', 'B']), pin(t));
  h.add('enrolLee', enrol(c2, 'lee', 'lee', ['made'], t, ['lee', 'A', 'B']), pin(t));
  h.add('leeSuspendsOwn', keyChange(c2, 'lee', 'lee', 'suspend', { reason: 'phone lost' }, t + 60, ['lee']), pin(t + 60));
  push('an enrolment in the same second as the charter it names is read after that charter', h, {
    charters: ok('C1', 'C2'),
    enrolments: ok('enrolJane', 'enrolKen', 'enrolLee'),
    keyChanges: [{ id: 'leeSuspendsOwn', valid: true, findings: ['pause'] }],
  });
}

// ---- fifth review ----------------------------------------------------------------------------
// 64, 65 (R1): a reinstatement co-signed by an admin whom a later suspension marks from before it.
for (const confirmed of [false, true]) {
  const h = history();
  const c = usual(h);
  h.add('suspJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'phone stolen' }, T0, ['A']), pin(T0));
  h.add('reinstJane', keyChange(c, 'jane', 'jane', 'reinstate', { lifts: h.labels.suspJane, reason: 'found it' }, T0 + 2 * H, ['B', 'C']), pin(T0 + 2 * H));
  h.signoff('madeByThief', c, 'jane', 'jane', 'made', R(7), at(T0 + 3 * H));
  h.add('suspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'admin laptop compromised', compromisedFrom: z(T0 + H) }, T0 + 5 * H, confirmed ? ['A', 'C'] : ['A']), pin(T0 + 5 * H));
  push(
    confirmed
      ? 'a confirmed suspension dated later takes an admin out from before a reinstatement they signed: it falls, and the key is suspended again'
      : 'one admin alone marking another from before a reinstatement takes nothing back: it is shown, with the date',
    h,
    {
      charters: ok('C1'),
      enrolments: ok('enrolJane', 'enrolKen'),
      keyChanges: confirmed
        ? [{ id: 'suspJane', valid: true, findings: ['pause'] }, { id: 'reinstJane', valid: false, findings: ['too-few-admins'] }, { id: 'suspB', valid: true, findings: ['retroactive'] }]
        : [
            { id: 'suspJane', valid: true, findings: ['pause'] },
            { id: 'reinstJane', valid: true, findings: ['marked-suspect-by-pause'] },
            { id: 'suspB', valid: true, findings: ['pause', 'retroactive'] },
          ],
      signoffs: [confirmed ? refused('madeByThief', 'after-suspension') : counts('madeByThief')],
      keys: [{ key: 'jane' }],
    },
  );
}

// 66, 67 (R2): the suspension in the same second as the reinstatement, both id orders.
for (const suspensionFirst of [false, true]) {
  const h = history();
  const c = usual(h);
  const t = T0 + 2 * H;
  h.add('suspJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'phone stolen' }, T0, ['A']), pin(T0));
  let re;
  let sb;
  for (let i = 0; ; i++) {
    re = keyChange(c, 'jane', 'jane', 'reinstate', { lifts: h.labels.suspJane, reason: `found it ${i}` }, t, ['B', 'C']);
    sb = keyChange(c, 'B', 'B', 'suspend', { reason: 'admin laptop compromised' }, t, ['A', 'C']);
    if ((idOf(sb) < idOf(re)) === suspensionFirst) break;
  }
  h.add('reinstJane', re, pin(t));
  h.add('suspB', sb, pin(t));
  h.signoff('madeByThief', c, 'jane', 'jane', 'made', R(7), at(T0 + 3 * H));
  push(
    `a confirmed suspension in the same second as a reinstatement it affects always applies first (${suspensionFirst ? 'its id sorts first' : 'the reinstatement\'s id sorts first'})`,
    h,
    {
      charters: ok('C1'),
      enrolments: ok('enrolJane', 'enrolKen'),
      keyChanges: [
        { id: 'suspJane', valid: true, findings: ['pause'] },
        { id: 'reinstJane', valid: false, findings: ['too-few-admins'] },
        { id: 'suspB', valid: true, findings: [] },
      ],
      signoffs: [refused('madeByThief', 'after-suspension')],
      keys: [{ key: 'jane' }],
    },
  );
}

// 68: a chain, read to a fixed point.
{
  const h = history();
  const c = h.add('C4', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 2 }, ['A', 'B']), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'A', 'B']), pin(T0 - 9 * D));
  h.add('sC', keyChange(c, 'C', 'C', 'suspend', { reason: 'laptop lost' }, T0, ['A', 'D']), pin(T0));
  h.add('rC', keyChange(c, 'C', 'C', 'reinstate', { lifts: h.labels.sC, reason: 'found' }, T0 + 2 * H, ['A', 'B']), pin(T0 + 2 * H));
  h.add('sJ', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'on leave' }, T0 + 2 * H + 60, ['A']), pin(T0 + 2 * H + 60));
  h.add('rJ', keyChange(c, 'jane', 'jane', 'reinstate', { lifts: h.labels.sJ, reason: 'back' }, T0 + 3 * H, ['C', 'D']), pin(T0 + 3 * H));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0 + 4 * H));
  h.add('sB', keyChange(c, 'B', 'B', 'suspend', { reason: 'compromised', compromisedFrom: z(T0 + H) }, T0 + 5 * H, ['A', 'D']), pin(T0 + 5 * H));
  push('reinstatements fall in a chain, to a fixed point: B is out, so C stays suspended, so Jane does', h, {
    charters: ok('C4'),
    enrolments: ok('enrolJane'),
    keyChanges: [
      ...ok('sC'),
      { id: 'rC', valid: false, findings: ['too-few-admins'] },
      { id: 'sJ', valid: true, findings: ['pause'] },
      { id: 'rJ', valid: false, findings: ['too-few-admins'] },
      { id: 'sB', valid: true, findings: ['retroactive'] },
    ],
    signoffs: [refused('made', 'after-suspension')],
    keys: [{ key: 'jane' }],
  });
}

// 69 (R3): one admin backdates a suspension of another; nothing is taken back.
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  h.add('cSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'B disowned', compromisedFrom: z(T0 - 20 * D) }, T0 + D, ['C']), pin(T0 + D));
  push("one admin alone cannot take back what another admin co-signed: Jane's enrolment stands, marked", h, {
    charters: ok('C1'),
    enrolments: [{ id: 'enrolJane', valid: true, findings: ['marked-suspect-by-pause'] }, ...ok('enrolKen')],
    keyChanges: [{ id: 'cSuspB', valid: true, findings: ['pause', 'retroactive'] }],
    signoffs: [counts('made'), counts('approved')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 70 (R4): one admin pauses both others; their votes still count.
{
  const h = history();
  const c = usual(h);
  h.add('aSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, T0, ['A']), pin(T0));
  h.add('aSuspC', keyChange(c, 'C', 'C', 'suspend', { reason: 'x' }, T0 + 60, ['A']), pin(T0 + 60));
  h.add('bSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'y' }, T0 + 120, ['B']), pin(T0 + 120));
  h.add('reinstB', keyChange(c, 'B', 'B', 'reinstate', { lifts: h.labels.aSuspB, reason: 'y' }, T0 + H, ['B', 'C']), pin(T0 + H));
  h.add('reinstC', keyChange(c, 'C', 'C', 'reinstate', { lifts: h.labels.aSuspC, reason: 'y' }, T0 + H + 60, ['B', 'C']), pin(T0 + H + 60));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.Rx.did }, ['B', 'C'], c), pin(T0 + 2 * H));
  push('one admin of three pauses both others: a paused admin cannot pause back, but their votes still count, so they reinstate each other and change the charter', h, {
    charters: ok('C1', 'C2'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'aSuspB', valid: true, findings: ['pause'] },
      { id: 'aSuspC', valid: true, findings: ['pause'] },
      { id: 'bSuspA', valid: false, findings: ['signer-suspended'] },
      ...ok('reinstB', 'reinstC'),
    ],
  });
}

// 71 (R5): a checkpoint by another person's staff key listed as an admin key.
{
  const h = history();
  const c1 = usual(h);
  const c2 = h.add('C2', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'jane']), threshold: 2, version: 2, previous: idOf(c1) }, ['A', 'B'], c1), pin(T0 - 5 * D));
  h.add('cpByJane', signWith(unsecured('checkpoint', { charter: idOf(c2), keys: [], previous: [], signedAt: z(T0), timeZone: 'UTC' }, orgOfObj(c1)), [K.jane]), pin(T0));
  push("another person's staff key listed as an admin key cannot sign a checkpoint", h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
    checkpoints: { list: [{ id: 'cpByJane', valid: false, findings: ['not-allowed'] }] },
  });
}

// 72: an enrolment that names a key it was not signed by does not make anyone a maker.
{
  const h = history();
  const c = usual(h);
  h.add('junk', enrol(c, 'ken', 'jane', ['made'], T0 - 8 * D, ['A', 'B'], 'ken'), pin(T0 - 8 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  push("an enrolment of Jane's key to Ken that Jane's key did not sign does not make Ken a maker of Jane's records", h, {
    charters: ok('C1'),
    enrolments: [...ok('enrolJane', 'enrolKen'), { id: 'junk', valid: false, findings: ['staff-key-did-not-sign'] }],
    signoffs: [counts('made'), counts('approved')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 73: the recovery key confirms a suspension on its own, and can take back.
{
  const h = history();
  const c = h.add('C1R', C1({ recovery: K.R.did }), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'A', 'B']), pin(T0 - 9 * D));
  h.add('enrolKen', enrol(c, 'ken', 'ken', ['approved'], T0 - 9 * D, ['ken', 'A', 'C']), pin(T0 - 9 * D));
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  h.add('recoverySuspendsB', keyChange(c, 'B', 'B', 'suspend', { reason: 'B compromised', compromisedFrom: z(T0 - 20 * D) }, T0 + D, ['R']), pin(T0 + D));
  h.signoff('madeLater', c, 'jane', 'jane', 'made', R(2), at(T0 + 9 * D));
  push('the recovery key alone suspends an admin: it waits seven days and never reaches back before its own date, so what B co-signed before is only marked', h, {
    charters: ok('C1R'),
    enrolments: [{ id: 'enrolJane', valid: true, findings: ['marked-suspect-by-recovery'] }, ...ok('enrolKen')],
    keyChanges: [{ id: 'recoverySuspendsB', valid: true, findings: ['recovery', 'retroactive'] }],
    signoffs: [counts('made'), counts('approved'), counts('madeLater')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 74: one admin backdating a staff key's suspension marks the sign-offs it covers, and keeps them.
{
  const h = history();
  const c = usual(h);
  h.signoff('inWindow', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.add('aSuspJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'phone lost', compromisedFrom: z(T0 - H) }, T0 + H, ['A']), pin(T0 + H));
  h.signoff('after', c, 'jane', 'jane', 'made', R(2), at(T0 + 2 * H));
  push("one admin's backdated pause of a staff key marks the sign-offs in its window and does not take them back", h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'aSuspJane', valid: true, findings: ['pause', 'retroactive'] }],
    signoffs: [counts('inWindow', 'marked-suspect-by-pause'), refused('after', 'after-suspension')],
    keys: [{ key: 'jane' }],
  });
}

// ---- sixth review: anyone can hit pause; only the group can change the past or the rules ----
const cpBy = (h, label, c, key, t) =>
  h.add(label, signWith(unsecured('checkpoint', { charter: idOf(c), keys: [], previous: [], signedAt: local(t - 5), timeZone: TZ }, orgOfObj(c)), [K[key]]), pin(t));
const X = T0 + H; // the theft of B's admin key
const N = T0 + 10 * H; // A notices

// 75 (S1): the honest path. A pauses B at once; A and C confirm the next day, from the theft.
{
  const h = history();
  const c = usual(h);
  h.signoff('janeMadeInWindow', c, 'jane', 'jane', 'made', R(1), at(X + 30));
  cpBy(h, 'thiefCp', c, 'B', X + 60);
  h.add('thiefSuspJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'x' }, X + 120, ['B']), pin(X + 120));
  h.signoff('janeMadeAfter', c, 'jane', 'jane', 'made', R(2), at(X + 2 * H));
  h.add('aSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen', compromisedFrom: z(X) }, N, ['A']), pin(N));
  h.add('acConfirmB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen, confirmed', compromisedFrom: z(X) }, N + D, ['A', 'C']), pin(N + D));
  h.signoff('kenApproves', c, 'ken', 'ken', 'approved', R(2), at(N + D + H));
  push("one admin pauses a stolen admin key at once; two confirm it from the theft, which takes back the thief's checkpoint and the thief's pause of Jane's key", h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'thiefSuspJane', valid: false, findings: ['signer-suspended'] },
      { id: 'aSuspB', valid: true, findings: ['pause', 'retroactive'] },
      { id: 'acConfirmB', valid: true, findings: ['retroactive'] },
    ],
    signoffs: [counts('janeMadeInWindow'), counts('janeMadeAfter'), counts('kenApproves')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
    checkpoints: { list: [{ id: 'thiefCp', valid: false, findings: ['signer-suspended'] }] },
  });
}

// 76 (S2): the thief moves first and pauses A; A still votes.
{
  const h = history();
  const c = usual(h);
  h.add('thiefSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X + 60, ['B']), pin(X + 60));
  h.add('aSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen', compromisedFrom: z(X) }, N, ['A']), pin(N));
  h.add('acConfirmB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen', compromisedFrom: z(X) }, N + 60, ['A', 'C']), pin(N + 60));
  h.add('reinstA', keyChange(c, 'A', 'A', 'reinstate', { lifts: h.labels.thiefSuspA, reason: 'not stolen' }, N + 120, ['A', 'C']), pin(N + 120));
  h.add('C2dropB', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['C', 'C']), threshold: 2, recovery: K.Rx.did }, ['A', 'C'], c), pin(N + H));
  push('a thief with one admin key pauses another admin first: that admin still votes, two admins confirm the theft, and the thief\'s pause is taken back', h, {
    charters: ok('C1', 'C2dropB'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'thiefSuspA', valid: false, findings: ['signer-suspended'] },
      { id: 'aSuspB', valid: true, findings: ['pause', 'retroactive'] },
      { id: 'acConfirmB', valid: true, findings: ['retroactive'] },
      ...ok('reinstA'),
    ],
  });
}

// 77 (S3): one admin pauses their own admin key from 20 days back: it takes nothing back.
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  cpBy(h, 'cpA', c, 'A', T0 + 2 * H);
  h.add('aSelfSusp', keyChange(c, 'A', 'A', 'suspend', { reason: 'my key', compromisedFrom: z(T0 - 20 * D) }, T0 + D, ['A']), pin(T0 + D));
  push('an admin pausing their own key from 20 days back takes nothing back: what it co-signed stands, marked', h, {
    charters: ok('C1'),
    enrolments: [
      { id: 'enrolJane', valid: true, findings: ['marked-suspect-by-pause'] },
      { id: 'enrolKen', valid: true, findings: ['marked-suspect-by-pause'] },
    ],
    keyChanges: [{ id: 'aSelfSusp', valid: true, findings: ['pause', 'retroactive'] }],
    signoffs: [counts('made'), counts('approved')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
    checkpoints: { list: [{ id: 'cpA', valid: true, findings: ['marked-suspect-by-pause'] }], heads: ['cpA'] },
  });
}

// 78 (S4): the thief pauses A, then their own key; A and C still act.
{
  const h = history();
  const c = usual(h);
  h.add('thiefSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X + 60, ['B']), pin(X + 60));
  h.add('thiefSelfSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X + 120, ['B']), pin(X + 120));
  h.add('reinstAbyC', keyChange(c, 'A', 'A', 'reinstate', { lifts: h.labels.thiefSuspA, reason: 'y' }, N, ['C']), pin(N));
  h.add('reinstA', keyChange(c, 'A', 'A', 'reinstate', { lifts: h.labels.thiefSuspA, reason: 'z' }, N + 60, ['A', 'C']), pin(N + 60));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['C', 'C']), threshold: 2, recovery: K.Rx.did }, ['A', 'C'], c), pin(N + H));
  h.add('enrolLee', enrol(c2, 'lee', 'lee', ['made'], N + 2 * H, ['lee', 'A', 'C']), pin(N + 2 * H));
  push('a thief pauses another admin and then their own key: the others still vote, so they reinstate and change the charter', h, {
    charters: ok('C1', 'C2'),
    enrolments: ok('enrolJane', 'enrolKen', 'enrolLee'),
    keyChanges: [
      { id: 'thiefSuspA', valid: true, findings: ['pause'] },
      { id: 'thiefSelfSuspB', valid: true, findings: ['pause'] },
      { id: 'reinstAbyC', valid: false, findings: ['too-few-admins'] },
      ...ok('reinstA'),
    ],
  });
}

// 79 (S5): a paused key cannot pause after its own pause; pauses in one second do not affect each other.
{
  const h = history();
  const c = usual(h);
  h.add('aSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen' }, T0, ['A']), pin(T0));
  h.add('cSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'mistake' }, T0, ['C']), pin(T0));
  h.add('bSuspJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'x' }, T0 + H, ['B']), pin(T0 + H));
  h.add('bSuspKen', keyChange(c, 'ken', 'ken', 'suspend', { reason: 'x', compromisedFrom: z(T0 - 5 * D) }, T0 + H, ['B']), pin(T0 + H));
  h.signoff('janeMade', c, 'jane', 'jane', 'made', R(1), at(T0 + 2 * H));
  cpBy(h, 'cpB', c, 'B', T0 + 2 * H);
  push('a paused admin key cannot pause anyone or seal a checkpoint after its own pause; two pauses in the same second both stand', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'aSuspB', valid: true, findings: ['pause'] },
      { id: 'cSuspA', valid: true, findings: ['pause'] },
      { id: 'bSuspJane', valid: false, findings: ['signer-suspended'] },
      { id: 'bSuspKen', valid: false, findings: ['signer-suspended'] },
    ],
    signoffs: [counts('janeMade')],
    keys: [{ key: 'jane' }],
    checkpoints: { list: [{ id: 'cpB', valid: false, findings: ['signer-suspended'] }] },
  });
}

// 80 (S6): a junk enrolment signed by a staff key alone names no maker; a key with no valid
// enrolment makes nothing, so there is nothing to approve.
{
  const h = history();
  const c = usual(h);
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  h.add('suspJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'stolen' }, T0 + 2 * D, ['A', 'B']), pin(T0 + 2 * D));
  h.add('junkUndated', enrol(c, 'ken', 'jane', ['made'], T0, ['jane'], 'ken'));
  h.add('junkDated', enrol(c, 'ken', 'jane', ['made'], T0 + 3 * D, ['jane'], 'ken'), pin(T0 + 3 * D));
  h.add('malEnrol', enrol(c, 'lee', 'mal', ['made'], T0 - D, ['mal'], 'lee'), pin(T0 - D));
  h.signoff('malMade', c, 'lee', 'mal', 'made', R(2), at(T0));
  h.signoff('kenApprovesMal', c, 'ken', 'ken', 'approved', R(2), at(T0 + 2 * H));
  push("an enrolment signed only by the staff key names no maker; a make by a key with no valid enrolment leaves nothing to approve", h, {
    charters: ok('C1'),
    enrolments: [
      ...ok('enrolJane', 'enrolKen'),
      { id: 'junkUndated', valid: false, findings: ['undated'] },
      { id: 'junkDated', valid: false, findings: ['too-few-admins'] },
      { id: 'malEnrol', valid: false, findings: ['too-few-admins'] },
    ],
    keyChanges: ok('suspJane'),
    signoffs: [counts('made'), counts('approved'), refused('malMade', 'not-enrolled'), refused('kenApprovesMal', 'maker-unknown')],
    keys: [{ key: 'jane' }, { key: 'ken' }, { key: 'mal' }],
  });
}

// 81 (S9): four admins, any two. A pauses the other three; two of them confirm A's key was
// stolen, and every pause A signed is taken back.
{
  const h = history();
  const c = h.add('C4', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 2 }, ['A', 'B']), pin(T0 - 10 * D));
  const t1 = T0;
  const t2 = T0 + H;
  h.add('aSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, t1, ['A']), pin(t1));
  h.add('cdReinstB', keyChange(c, 'B', 'B', 'reinstate', { lifts: h.labels.aSuspB, reason: 'y' }, t2, ['C', 'D']), pin(t2));
  h.add('aSuspC', keyChange(c, 'C', 'C', 'suspend', { reason: 'x' }, T0 + 2 * H, ['A']), pin(T0 + 2 * H));
  h.add('aSuspD', keyChange(c, 'D', 'D', 'suspend', { reason: 'x' }, T0 + 3 * H, ['A']), pin(T0 + 3 * H));
  h.add('dSelfBack', keyChange(c, 'D', 'D', 'suspend', { reason: 'z', compromisedFrom: z(t2 - 60) }, T0 + 4 * H, ['D']), pin(T0 + 4 * H));
  h.add('bcConfirmA', keyChange(c, 'A', 'A', 'suspend', { reason: 'stolen', compromisedFrom: z(t1 - 60) }, T0 + 5 * H, ['B', 'C']), pin(T0 + 5 * H));
  push("four admins, any two: one pauses the other three; two of them confirm that admin's key was stolen, and every pause it signed is taken back", h, {
    charters: ok('C4'),
    keyChanges: [
      { id: 'aSuspB', valid: false, findings: ['signer-suspended'] },
      { id: 'cdReinstB', valid: true, findings: ['marked-suspect-by-pause'] },
      { id: 'aSuspC', valid: false, findings: ['signer-suspended'] },
      { id: 'aSuspD', valid: false, findings: ['signer-suspended'] },
      { id: 'dSelfBack', valid: true, findings: ['pause', 'retroactive'] },
      { id: 'bcConfirmA', valid: true, findings: ['retroactive'] },
    ],
  });
}

// 82: two confirmations in the same second are read together: neither takes a vote from the other.
{
  const h = history();
  const c = usual(h);
  h.add('bcConfirmA', keyChange(c, 'A', 'A', 'suspend', { reason: 'A stolen' }, T0, ['B', 'C']), pin(T0));
  h.add('acConfirmB', keyChange(c, 'B', 'B', 'suspend', { reason: 'B stolen' }, T0, ['A', 'C']), pin(T0));
  h.add('abConfirmJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'too late' }, T0 + 60, ['A', 'B']), pin(T0 + 60));
  push('two confirmed suspensions in the same second are read together, so neither takes a vote from the other; both keys are out afterwards', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [...ok('bcConfirmA', 'acConfirmB'), { id: 'abConfirmJane', valid: false, findings: ['signer-suspended'] }],
  });
}

// 83: a confirmed suspension stands once read, even when a later one, from an earlier date, takes
// a vote it had. What it took back stays taken back.
{
  const h = history();
  const c = usual(h);
  h.signoff('janeBefore', c, 'jane', 'jane', 'made', R(1), at(T0 + 2 * H));
  h.add('bcConfirmJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'phone stolen', compromisedFrom: z(T0 + H) }, T0 + 3 * H, ['B', 'C']), pin(T0 + 3 * H));
  h.add('acConfirmB', keyChange(c, 'B', 'B', 'suspend', { reason: 'B stolen', compromisedFrom: z(T0) }, T0 + D, ['A', 'C']), pin(T0 + D));
  push('a confirmed suspension stands once read, even when a later one takes back a vote it had; what it took back stays taken back', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'bcConfirmJane', valid: true, findings: ['retroactive'] },
      { id: 'acConfirmB', valid: true, findings: ['retroactive'] },
    ],
    signoffs: [refused('janeBefore', 'marked-suspect')],
    keys: [{ key: 'jane' }],
  });
}

// 84: one key enrolled to two people in the same second: read by id, the lower stands.
{
  const h = history();
  const c = usual(h);
  const t = T0 - 5 * D;
  const a = enrol(c, 'lee', 'lee', ['made'], t, ['lee', 'A', 'B']);
  const b = enrol(c, 'sam', 'lee', ['made'], t, ['lee', 'A', 'B'], 'sam');
  const [first, second] = idOf(a) < idOf(b) ? [a, b] : [b, a];
  h.add('second', second, pin(t));
  h.add('first', first, pin(t));
  push('one key enrolled to two people in the same second: read by id, the lower id stands and the other is key-other-person', h, {
    charters: ok('C1'),
    enrolments: [...ok('enrolJane', 'enrolKen', 'first'), { id: 'second', valid: false, findings: ['key-other-person'] }],
  });
}

// ---- seventh review: no way back is refused; the recovery key waits -------------------------
const W = 7 * D; // the recovery wait (11.13.5)
const cancel = (charterObj, cancels, at, signers) =>
  signWith(
    unsecured('keyChange', { charter: idOf(charterObj), change: 'cancel', cancels, reason: 'not us', signedAt: local(at), timeZone: TZ }, orgOfObj(charterObj)),
    signers.map((k) => K[k]),
  );

// 85 (F1): two founders on two-of-two with no recovery key: refused for its form, so nothing
// under it counts.
{
  const h = history();
  const c = h.add('C2of2', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2 }, ['A', 'B']), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'A', 'B']), pin(T0 - 9 * D));
  h.add('thiefPauseA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['B']), pin(X));
  h.signoff('janeMade', c, 'jane', 'jane', 'made', R(1), at(X + 5 * H));
  push('two of two with no recovery key is refused for its form: one lost or stolen key would stop it for good', h, {
    enrolments: [{ id: 'enrolJane', valid: false, findings: ['unknown-charter'] }],
    keyChanges: [{ id: 'thiefPauseA', valid: false, findings: ['unknown-charter'] }],
    signoffs: [refused('janeMade', 'unknown-charter')],
    keys: [{ key: 'jane' }],
    setAside: [{ id: 'C2of2', why: 'form' }],
  });
}

// 86 (F1, with a recovery key): the thief pauses the other founder and Jane. The recovery key
// suspends the thief's key, and the honest founder and the recovery key replace the charter;
// both wait seven days (recovery is for emergencies). The thief's own activity in the wait does
// not count, because the recovery act on its key has taken effect from its own date by then.
{
  const h = history();
  const c = h.add('C2of2R', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.R.did }, ['A', 'B']), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'A', 'B']), pin(T0 - 9 * D));
  h.add('thiefPauseA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['B']), pin(X));
  h.add('thiefPauseJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'x' }, X, ['B']), pin(X));
  h.add('recB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen' }, X + H, ['R']), pin(X + H));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['C', 'C']), threshold: 2, recovery: K.Rx.did }, ['A', 'C', 'R'], c), pin(X + 2 * H));
  h.add('thiefPauseInWait', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'y' }, X + D, ['B']), pin(X + D));
  const after = X + 2 * H + W + H;
  h.add('reinstA', keyChange(c2, 'A', 'A', 'reinstate', { lifts: h.labels.thiefPauseA, reason: 'not stolen' }, after, ['A', 'C']), pin(after));
  h.add('reinstJane', keyChange(c2, 'jane', 'jane', 'reinstate', { lifts: h.labels.thiefPauseJane, reason: 'not stolen' }, after + 60, ['A', 'C']), pin(after + 60));
  h.add('thiefPausesAgain', keyChange(c2, 'jane', 'jane', 'suspend', { reason: 'x' }, after + H, ['B']), pin(after + H));
  h.signoff('janeMade', c2, 'jane', 'jane', 'made', R(1), at(after + 2 * H));
  push('two of two with a recovery key: a thief pauses the other founder and Jane; the recovery key suspends the thief, and that founder and the recovery key replace the charter, each after seven days', h, {
    charters: ok('C2of2R', 'C2'),
    enrolments: ok('enrolJane'),
    keyChanges: [
      { id: 'thiefPauseA', valid: true, findings: ['pause'] },
      { id: 'thiefPauseJane', valid: true, findings: ['pause'] },
      { id: 'recB', valid: true, findings: ['recovery'] },
      { id: 'thiefPauseInWait', valid: false, findings: ['signer-suspended'] },
      ...ok('reinstA', 'reinstJane'),
      { id: 'thiefPausesAgain', valid: false, findings: ['not-allowed'] },
    ],
    signoffs: [counts('janeMade')],
    keys: [{ key: 'jane' }],
  });
}

// 87 (F2): a stolen recovery key suspends all three admins from 30 days back; the admins, still
// voting, cancel all three within the wait, and nothing changes.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.signoff('made', c, 'jane', 'jane', 'made', R(1), at(T0));
  h.signoff('approved', c, 'ken', 'ken', 'approved', R(1), at(T0 + H));
  const E = z(T0 - 30 * D);
  h.add('recA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x', compromisedFrom: E }, T0 + D, ['R']), pin(T0 + D));
  h.add('recB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x', compromisedFrom: E }, T0 + D, ['R']), pin(T0 + D));
  h.add('recC', keyChange(c, 'C', 'C', 'suspend', { reason: 'x', compromisedFrom: E }, T0 + D, ['R']), pin(T0 + D));
  h.add('cancelA', cancel(c, h.labels.recA, T0 + 2 * D, ['A', 'B', 'C']), pin(T0 + 2 * D));
  h.add('cancelB', cancel(c, h.labels.recB, T0 + 2 * D + 60, ['A', 'C']), pin(T0 + 2 * D + 60));
  h.add('cancelC', cancel(c, h.labels.recC, T0 + 2 * D + 120, ['B', 'C']), pin(T0 + 2 * D + 120));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.Rx.did }, ['A', 'B', 'C'], c), pin(T0 + 3 * D));
  h.signoff('madeLater', c, 'jane', 'jane', 'made', R(2), at(T0 + 9 * D));
  push('a stolen recovery key suspends every admin from a month back: the admins cancel within the wait, still voting, and nothing changes', h, {
    charters: ok('C1', 'C2'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'recA', valid: false, findings: ['cancelled'] },
      { id: 'recB', valid: false, findings: ['cancelled'] },
      { id: 'recC', valid: false, findings: ['cancelled'] },
      ...ok('cancelA', 'cancelB', 'cancelC'),
    ],
    signoffs: [counts('made'), counts('approved'), counts('madeLater')],
    keys: [{ key: 'jane' }, { key: 'ken' }],
  });
}

// 88: the cancel comes late; the recovery act stands from its own dated time, and the admins
// lift it afterwards with a reinstatement.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  cpBy(h, 'cpBefore', c, 'B', T0);
  h.add('recB', keyChange(c, 'B', 'B', 'suspend', { reason: 'B lost', compromisedFrom: z(T0 - 5 * D) }, T0 + D, ['R']), pin(T0 + D));
  cpBy(h, 'cpWaiting', c, 'B', T0 + 2 * D);
  h.add('lateCancel', cancel(c, h.labels.recB, T0 + D + W, ['A', 'C']), pin(T0 + D + W));
  h.add('reinstB', keyChange(c, 'B', 'B', 'reinstate', { lifts: h.labels.recB, reason: 'found it' }, T0 + 9 * D, ['A', 'C']), pin(T0 + 9 * D));
  cpBy(h, 'cpTie', c, 'B', T0 + 9 * D);
  cpBy(h, 'cpAfter', c, 'B', T0 + 10 * D);
  push('a cancel dated the full wait after a recovery act is too late: the act stands from its own date, not before, and a reinstatement lifts it later', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'recB', valid: true, findings: ['recovery', 'retroactive'] }, { id: 'lateCancel', valid: false, findings: ['too-late'] }, ...ok('reinstB')],
    checkpoints: {
      list: [
        { id: 'cpBefore', valid: true, findings: ['marked-suspect-by-recovery'] },
        { id: 'cpWaiting', valid: false, findings: ['signer-suspended'] },
        { id: 'cpTie', valid: false, findings: ['signer-suspended'] },
        ...ok('cpAfter'),
      ],
      heads: ['cpAfter', 'cpBefore'],
    },
  });
}

// 89: all the admins are lost. The recovery key restarts the charter; it comes into force a
// week later, and nobody cancels.
{
  const h = history();
  const c = h.add('C1R', C1({ recovery: K.R.did }), pin(T0 - 20 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['made'], T0 - 19 * D, ['jane', 'A', 'B']), pin(T0 - 19 * D));
  const r = h.add('restart', charter({ version: 2, restartOf: idOf(c), admins: admins(['F', 'F'], ['E', 'E']), threshold: 1, recovery: K.Rx.did }, ['F', 'R'], c), pin(T0));
  h.add('enrolLeeWaiting', enrol(r, 'lee', 'lee', ['made'], T0 + 3 * D, ['lee', 'F']), pin(T0 + 3 * D));
  h.add('enrolLee', enrol(r, 'lee', 'lee', ['made'], T0 + W + H, ['lee', 'F']), pin(T0 + W + H));
  h.signoff('janeWaiting', c, 'jane', 'jane', 'made', R(1), at(T0 + 4 * D));
  h.signoff('leeMade', r, 'lee', 'lee', 'made', R(2), at(T0 + W + 2 * H));
  push('every admin is lost: the recovery key restarts the charter, which comes into force a week later when nobody cancels it', h, {
    charters: [...ok('C1R'), { id: 'restart', valid: true, findings: ['restarted', 'threshold-one'] }],
    enrolments: [...ok('enrolJane', 'enrolLee'), { id: 'enrolLeeWaiting', valid: false, findings: ['charter-not-in-force'] }],
    signoffs: [counts('janeWaiting'), counts('leeMade', 'after-restart', 'one-admin-history')],
    keys: [{ key: 'jane' }, { key: 'lee' }],
  });
}

// 90: the recovery key is stolen and restarts the charter; the admins cancel in time. A cancel
// naming a pause, or naming an act of its own second, cancels nothing.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  const r = h.add('thiefRestart', charter({ version: 2, restartOf: idOf(c), admins: admins(['F', 'mal']), threshold: 1, recovery: K.Rx.did }, ['mal', 'R'], c), pin(T0));
  h.add('cancelRestart', cancel(c, idOf(r), T0 + D, ['A', 'B']), pin(T0 + D));
  h.add('aPausesKen', keyChange(c, 'ken', 'ken', 'suspend', { reason: 'x' }, T0 + 2 * D, ['A']), pin(T0 + 2 * D));
  h.add('cancelPause', cancel(c, h.labels.aPausesKen, T0 + 3 * D, ['B', 'C']), pin(T0 + 3 * D));
  h.add('recJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'y' }, T0 + 4 * D, ['R']), pin(T0 + 4 * D));
  h.add('cancelSameSecond', cancel(c, h.labels.recJane, T0 + 4 * D, ['B', 'C']), pin(T0 + 4 * D));
  h.add('cancelByOne', cancel(c, h.labels.recJane, T0 + 5 * D, ['B']), pin(T0 + 5 * D));
  h.add('cancelJane', cancel(c, h.labels.recJane, T0 + 5 * D + 60, ['B', 'C']), pin(T0 + 5 * D + 60));
  h.signoff('janeMade', c, 'jane', 'jane', 'made', R(1), at(T0 + 12 * D));
  push('a stolen recovery key restarts the charter: the admins cancel it in the wait; a cancel needs the threshold and a recovery act from an earlier second', h, {
    charters: [...ok('C1'), { id: 'thiefRestart', valid: false, findings: ['cancelled'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      ...ok('cancelRestart', 'cancelJane'),
      { id: 'aPausesKen', valid: true, findings: ['pause'] },
      { id: 'cancelPause', valid: false, findings: ['unknown-recovery-act'] },
      { id: 'recJane', valid: false, findings: ['cancelled'] },
      { id: 'cancelSameSecond', valid: false, findings: ['unknown-recovery-act'] },
      { id: 'cancelByOne', valid: false, findings: ['too-few-admins'] },
    ],
    signoffs: [counts('janeMade')],
    keys: [{ key: 'jane' }],
  });
}

// 91 (F6): a reinstatement falls in the fixed point; the confirmation it made possible stands.
{
  const h = history();
  const c = usual(h);
  h.add('bcConfirmA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, T0, ['B', 'C']), pin(T0));
  h.add('bcReinstA', keyChange(c, 'A', 'A', 'reinstate', { lifts: h.labels.bcConfirmA, reason: 'y' }, T0 + H, ['B', 'C']), pin(T0 + H));
  h.add('acConfirmB', keyChange(c, 'B', 'B', 'suspend', { reason: 'z', compromisedFrom: z(T0 - 60) }, T0 + 2 * H, ['A', 'C']), pin(T0 + 2 * H));
  h.signoff('janeMade', c, 'jane', 'jane', 'made', R(1), at(T0 + 3 * H));
  push('a reinstatement that falls in the fixed point does not undo the confirmation its vote made possible', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      ...ok('bcConfirmA'),
      { id: 'bcReinstA', valid: false, findings: ['too-few-admins'] },
      { id: 'acConfirmB', valid: true, findings: ['retroactive'] },
    ],
    signoffs: [counts('janeMade')],
    keys: [{ key: 'jane' }],
  });
}

// 92 (prov7, revised in the thirteenth review): a charter change is decided once, on the history
// as it stands when it is read. Lee's enrolment fails when first read (A is paused), but B is then
// confirmed stolen from before the pause, so the pause, signed by B alone, fails, and Lee's
// enrolment holds. That is known before C2 is read: Lee's key is Lee's staff key, not D's admin
// vote, and C2 has too few admins. (Until round 13 the checker judged C2 on the enrolments as
// first read, and this vector said C2 stood.)
{
  const h = history();
  const c = usual(h);
  h.add('thiefPauseA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, T0, ['B']), pin(T0));
  h.add('enrolLee', enrol(c, 'lee', 'lee', ['made'], T0 + H, ['lee', 'A', 'C']), pin(T0 + H));
  h.add('acConfirmB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen', compromisedFrom: z(T0 - 60) }, T0 + 90 * 60, ['A', 'C']), pin(T0 + 90 * 60));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['D', 'lee']), threshold: 2, recovery: K.Rx.did }, ['A', 'C', 'lee'], c), pin(T0 + 2 * H));
  push('a charter change is decided on the history as it stands when read: a confirmation read before it that revives an enrolment counts', h, {
    charters: [...ok('C1'), { id: 'C2', valid: false, findings: ['too-few-admins'] }],
    enrolments: ok('enrolJane', 'enrolKen', 'enrolLee'),
    keyChanges: [{ id: 'thiefPauseA', valid: false, findings: ['signer-suspended'] }, { id: 'acConfirmB', valid: true, findings: ['retroactive'] }],
  });
}

// 93: a pause co-signed by a paused admin key and by one that is not holds, and says so. Four
// admins, any three, so two signatures are a pause, not a confirmation.
{
  const h = history();
  const c = h.add('C4of3', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 3 }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('enrolKen', enrol(c, 'ken', 'ken', ['approved'], T0 - 9 * D, ['ken', 'A', 'B', 'C']), pin(T0 - 9 * D));
  h.add('cPausesA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, T0, ['C']), pin(T0));
  h.add('acPauseKen', keyChange(c, 'ken', 'ken', 'suspend', { reason: 'y' }, T0 + H, ['A', 'C']), pin(T0 + H));
  push('a pause co-signed by a paused admin key and by one that is not holds, and says the paused proof was left out', h, {
    charters: ok('C4of3'),
    enrolments: ok('enrolKen'),
    keyChanges: [{ id: 'cPausesA', valid: true, findings: ['pause'] }, { id: 'acPauseKen', valid: true, findings: ['admin-key-suspended', 'pause'] }],
  });
}

// 94 (odd7): datings that are not in form set the object aside for its form, never a crash.
{
  const h = history();
  const c = usual(h);
  h.signoff('nullDating', c, 'jane', 'jane', 'made', R(1), { signedAt: T0, dates: null });
  h.signoff('listOfNull', c, 'jane', 'jane', 'made', R(2), { signedAt: T0, dates: [null] });
  h.signoff('notATime', c, 'jane', 'jane', 'made', R(3), { signedAt: T0, dates: { rfc3161: 5, pinned: 'yes' } });
  h.signoff('fine', c, 'jane', 'jane', 'made', R(4), at(T0 + H));
  push('datings that are not in form (null, a list holding null, a time that is not a time) set the object aside for its form', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('fine')],
    keys: [{ key: 'jane', missing: [[1, 3]] }],
    setAside: ['nullDating', 'listOfNull', 'notATime'].map((id) => ({ id, why: 'form' })),
  });
}

// 95: the old recovery key counts as one more admin on a charter change, never as the only one:
// under a threshold of 1 it could otherwise replace the charter alone, at once.
{
  const h = history();
  const c = h.add('C1t1', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 1, recovery: K.R.did }, ['A']), pin(T0 - 10 * D));
  h.add('recoveryAlone', charter({ version: 2, previous: idOf(c), admins: admins(['F', 'F']), threshold: 1, recovery: K.Rx.did }, ['F', 'R'], c), pin(T0));
  push('the recovery key counts as one more admin on a charter change, never as the only one', h, {
    charters: [{ id: 'C1t1', valid: true, findings: ['threshold-one'] }, { id: 'recoveryAlone', valid: false, findings: ['too-few-admins'] }],
  });
}

// 96: after the last reading, a staff key is another person's only if an enrolment that still
// holds gives it to them. Lee's enrolment held when first read and was taken back; C2 lists Lee's
// key as D's admin key, so it is not reported, and D's checkpoint with that key stands.
{
  const h = history();
  const c = usual(h);
  h.add('enrolLee', enrol(c, 'lee', 'lee', ['made'], T0, ['lee', 'A', 'B']), pin(T0));
  h.add('acConfirmB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen', compromisedFrom: z(T0 - 60) }, T0 + H, ['A', 'C']), pin(T0 + H));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['C', 'C'], ['D', 'lee']), threshold: 2, recovery: K.Rx.did }, ['A', 'C'], c), pin(T0 + 2 * H));
  cpBy(h, 'cpD', c2, 'lee', T0 + 3 * H);
  push("a staff key whose enrolment was taken back is no one's staff key: the charter listing it as an admin key is not flagged, and that admin's checkpoint stands", h, {
    charters: ok('C1', 'C2'),
    enrolments: [...ok('enrolJane', 'enrolKen'), { id: 'enrolLee', valid: false, findings: ['taken-back'], takenBackOn: z(T0 + H) }],
    keyChanges: [{ id: 'acConfirmB', valid: true, findings: ['retroactive'] }],
    checkpoints: { list: ok('cpD'), heads: ['cpD'] },
  });
}

// ---- eighth review: the recovery key never acts at once, and never while the admins are around
const W8 = 7 * D;

// 97 (G1): 2-of-2 with a recovery key. A thief with founder A's key and the recovery key replaces
// the charter: a recovery act. Founder B's ordinary checkpoint in the wait voids it.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.R.did }, ['A', 'B']), pin(T0 - 10 * D));
  h.add('enrolJane', enrol(c, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'A', 'B']), pin(T0 - 9 * D));
  const c2 = h.add('thiefC2', charter({ version: 2, previous: idOf(c), admins: admins(['D', 'mal']), threshold: 1, recovery: K.Rx.did }, ['A', 'R', 'mal'], c), pin(X));
  h.add('enrolMal', enrol(c2, 'lee', 'lee', ['made'], X + W8 + H, ['lee', 'mal']), pin(X + W8 + H));
  cpBy(h, 'cpB', c, 'B', X + D);
  push("a stolen founder key and the stolen recovery key replace the charter: it waits seven days, and the other founder's ordinary checkpoint in that week voids it", h, {
    charters: [...ok('C1'), { id: 'thiefC2', valid: false, findings: ['admins-active'] }],
    enrolments: [...ok('enrolJane'), { id: 'enrolMal', valid: false, findings: ['unknown-charter'] }],
    checkpoints: { list: ok('cpB'), heads: ['cpB'] },
  });
}

// 98 (G1b): 2-of-3 with a recovery key. A + R suspend B and replace the charter: both are
// recovery acts, and C's checkpoint in the wait voids both.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('arSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X, ['A', 'R']), pin(X));
  h.add('arCharter', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['D', 'mal']), threshold: 1, recovery: K.Rx.did }, ['A', 'R', 'mal'], c), pin(X + H));
  cpBy(h, 'cpC', c, 'C', X + 2 * D);
  push('one admin and the recovery key: a suspension and a charter change both wait, and another admin\'s checkpoint voids both', h, {
    charters: [...ok('C1'), { id: 'arCharter', valid: false, findings: ['admins-active'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'arSuspB', valid: false, findings: ['admins-active'] }],
    checkpoints: { list: ok('cpC'), heads: ['cpC'] },
  });
}

// 99 (G2): two recovery acts; the admins cancel one, and that cancel is itself activity that
// voids the other. A cancel of a cancel cancels nothing.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('recA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['R']), pin(X));
  h.add('recB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X + 60, ['R']), pin(X + 60));
  h.add('cancelB', cancel(c, h.labels.recB, X + D, ['A', 'B']), pin(X + D));
  h.add('cancelOfCancel', cancel(c, h.labels.cancelB, X + 2 * D, ['B', 'C']), pin(X + 2 * D));
  cpBy(h, 'cpA', c, 'A', X + W8 + H);
  push('two recovery acts: a cancel of one is admin activity that voids the other; a cancel of a cancel names no recovery act', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'recA', valid: false, findings: ['admins-active'] },
      { id: 'recB', valid: false, findings: ['cancelled'] },
      ...ok('cancelB'),
      { id: 'cancelOfCancel', valid: false, findings: ['unknown-recovery-act'] },
    ],
    checkpoints: { list: ok('cpA'), heads: ['cpA'] },
  });
}

// 100 (G3): a recovery act signed with one admin, against another; those two replace the
// recovery key, and the third admin is quiet. The dropped key's act is void.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('arSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X, ['A', 'R']), pin(X));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.Rx.did }, ['A', 'B'], c), pin(X + H));
  h.signoff('janeLater', c, 'jane', 'jane', 'made', R(1), at(X + W8 + H));
  push('a recovery act is void once the charter in force no longer has the recovery key that signed it', h, {
    charters: ok('C1', 'C2'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'arSuspB', valid: false, findings: ['recovery-dropped'] }],
    signoffs: [counts('janeLater')],
    keys: [{ key: 'jane' }],
  });
}

// 101 (G4): a recovery act lifted within its wait is voided and takes nothing back.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('recJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'x' }, X, ['R']), pin(X));
  h.signoff('janeInWindow', c, 'jane', 'jane', 'made', R(1), at(X + H));
  h.add('reinstJane', keyChange(c, 'jane', 'jane', 'reinstate', { lifts: h.labels.recJane, reason: 'ok' }, X + D, ['A', 'B']), pin(X + D));
  h.signoff('janeAfterLift', c, 'jane', 'jane', 'made', R(2), at(X + 2 * D));
  h.signoff('janeAfterWait', c, 'jane', 'jane', 'made', R(3), at(X + W8 + H));
  push('a recovery act lifted within its wait is void: it takes nothing back, not even from before the lift', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'recJane', valid: false, findings: ['cancelled'] }, ...ok('reinstJane')],
    signoffs: [counts('janeInWindow'), counts('janeAfterLift'), counts('janeAfterWait')],
    keys: [{ key: 'jane' }],
  });
}

// 102 (G5): a stolen recovery key quietly suspends all three admins and later restarts; the
// admins never look, but their ordinary work voids every act.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('recA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X + 1, ['R']), pin(X + 1));
  h.add('recB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X + 2, ['R']), pin(X + 2));
  h.add('recC', keyChange(c, 'C', 'C', 'suspend', { reason: 'x' }, X + 3, ['R']), pin(X + 3));
  h.add('enrolLee', enrol(c, 'lee', 'lee', ['made'], X + D, ['lee', 'A', 'B']), pin(X + D));
  cpBy(h, 'cpC', c, 'C', X + 2 * D);
  h.add('thiefRestart', charter({ version: 2, restartOf: idOf(c), admins: admins(['D', 'mal']), threshold: 1, recovery: K.Rx.did }, ['R', 'mal'], c), pin(X + W8 + H));
  cpBy(h, 'cpA', c, 'A', X + W8 + 2 * H);
  h.signoff('janeLater', c, 'jane', 'jane', 'made', R(4), at(X + 3 * W8));
  push("a stolen recovery key quietly suspends every admin, then restarts: nobody cancels, but the admins' ordinary work voids every act", h, {
    charters: [...ok('C1'), { id: 'thiefRestart', valid: false, findings: ['admins-active'] }],
    enrolments: ok('enrolJane', 'enrolKen', 'enrolLee'),
    keyChanges: ['recA', 'recB', 'recC'].map((id) => ({ id, valid: false, findings: ['admins-active'] })),
    signoffs: [counts('janeLater')],
    keys: [{ key: 'jane' }],
    checkpoints: { list: ok('cpA', 'cpC'), heads: ['cpA', 'cpC'] },
  });
}

// 103 (G6): an outward key alone cannot restart.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did, outwardKey: K.O.did });
  h.add('outRestart', charter({ version: 2, restartOf: idOf(c), admins: admins(['D', 'mal']), threshold: 1, recovery: K.Rx.did }, ['O', 'mal'], c), pin(X));
  h.signoff('janeAfter', c, 'jane', 'jane', 'made', R(5), at(X + W8 + H));
  push('an outward key alone cannot restart a charter', h, {
    charters: [...ok('C1'), { id: 'outRestart', valid: false, findings: ['unknown-signer'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
    signoffs: [counts('janeAfter')],
    keys: [{ key: 'jane' }],
  });
}

// 104 (G7a, G7b): no way back is judged on the admins who count; the recovery key is no one's
// staff key.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('C2otherStaff', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['B', 'B'], ['D', 'jane']), threshold: 2 }, ['A', 'B', 'jane'], c), pin(X));
  h.add('C2recIsStaff', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.ken.did }, ['A', 'B', 'C'], c), pin(X + H));
  push("no way back counts only the admins who count: another person's staff key listed as an admin is not one; and a recovery key may not be anyone's staff key", h, {
    charters: [
      ...ok('C1'),
      { id: 'C2otherStaff', valid: false, findings: ['no-way-back'] },
      { id: 'C2recIsStaff', valid: false, findings: ['recovery-key-in-use'] },
    ],
    enrolments: ok('enrolJane', 'enrolKen'),
  });
}

// 105 (G8): Jane's key is re-enrolled to someone else after her enrolment is taken back; her
// approval of her own make holds on paper, and says how.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.signoff('janeMade', c, 'jane', 'jane', 'made', R(9), at(X));
  h.add('enrolJane2', enrol(c, 'jane', 'jane2', ['approved'], X + H, ['jane2', 'B', 'C']), pin(X + H));
  h.add('bcConfirmA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x', compromisedFrom: z(T0 - 9 * D - 60) }, X + 2 * H, ['B', 'C']), pin(X + 2 * H));
  h.add('enrolKeyToLee', enrol(c, 'lee', 'jane', ['made'], X + 3 * H, ['jane', 'B', 'C'], 'lee'), pin(X + 3 * H));
  h.signoff('janeApproves', c, 'jane', 'jane2', 'approved', R(9), at(X + 4 * H));
  push("a key re-enrolled to someone else after its first enrolment is taken back: its first owner's approval of a make by it is flagged", h, {
    charters: ok('C1'),
    enrolments: [
      { id: 'enrolJane', valid: false, findings: ['taken-back'], takenBackOn: z(X + 2 * H) },
      { id: 'enrolKen', valid: false, findings: ['taken-back'], takenBackOn: z(X + 2 * H) },
      ...ok('enrolJane2', 'enrolKeyToLee'),
    ],
    keyChanges: [{ id: 'bcConfirmA', valid: true, findings: ['retroactive'] }],
    signoffs: [{ ...refused('janeMade', 'enrolment-taken-back'), takenBackOn: z(X + 2 * H) }, counts('janeApproves', 'key-re-enrolled')],
    keys: [{ key: 'jane' }, { key: 'jane2' }],
  });
}

// 106 (G9, G9b): the last second of the wait. Activity in that very second voids the act.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('recB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X, ['R']), pin(X));
  h.add('recC', keyChange(c, 'C', 'C', 'suspend', { reason: 'x' }, X + 1, ['R']), pin(X + 1));
  h.add('cancelBlast', cancel(c, h.labels.recB, X + W8 - 1, ['A', 'B']), pin(X + W8 - 1));
  h.add('cancelClate', cancel(c, h.labels.recC, X + 1 + W8, ['A', 'B']), pin(X + 1 + W8));
  const r = h.add('restart', charter({ version: 2, restartOf: idOf(c), admins: admins(['D', 'mal']), threshold: 1, recovery: K.Rx.did }, ['R', 'mal'], c), pin(X + 2 * W8));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.Ry.did }, ['A', 'B', 'C'], c), pin(X + 3 * W8));
  void r;
  push('the last second of the wait: a cancel one second before its end holds, one at its end is too late, and admin activity in the very second a wait ends voids the act', h, {
    charters: [...ok('C1', 'C2'), { id: 'restart', valid: false, findings: ['admins-active'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [
      { id: 'recB', valid: false, findings: ['cancelled'] },
      ...ok('cancelBlast'),
      { id: 'recC', valid: false, findings: ['admins-active'] },
      { id: 'cancelClate', valid: false, findings: ['too-late'] },
    ],
  });
}

// 107 (G10, should-fix 5): a recovery act signed with one admin against another takes effect
// when the third is quiet: from its own date, it takes back an enrolment the suspended admin
// co-signed, said with when it took effect; and it marks the window before.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('crSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'A lost', compromisedFrom: z(X - D) }, X, ['C', 'R']), pin(X));
  h.add('enrolLee', enrol(c, 'lee', 'lee', ['made'], X + D, ['lee', 'A', 'C']), pin(X + D));
  h.signoff('leeMade', c, 'lee', 'lee', 'made', R(12), at(X + 2 * D));
  h.signoff('janeLater', c, 'jane', 'jane', 'made', R(13), at(X + W8 + H));
  push('a recovery act that takes effect takes back from its own date an enrolment the suspended admin co-signed in the wait, with the time it took effect', h, {
    charters: ok('C1'),
    enrolments: [
      { id: 'enrolJane', valid: true, findings: [] },
      { id: 'enrolKen', valid: true, findings: [] },
      { id: 'enrolLee', valid: false, findings: ['taken-back'], takenBackOn: z(X + W8) },
    ],
    keyChanges: [{ id: 'crSuspA', valid: true, findings: ['recovery', 'retroactive'] }],
    signoffs: [{ ...refused('leeMade', 'enrolment-taken-back'), takenBackOn: z(X + W8) }, counts('janeLater')],
    keys: [{ key: 'jane' }, { key: 'lee' }],
  });
}

// 108 (pending8): a history that ends inside the wait: the act is pending, says when it would
// take effect, and changes nothing.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('recJane', keyChange(c, 'jane', 'jane', 'suspend', { reason: 'x' }, T0, ['R']), pin(T0));
  h.signoff('janeNextHour', c, 'jane', 'jane', 'made', R(1), at(T0 + H));
  push('a history that ends inside the wait: the recovery act is pending, says when it would take effect, and changes nothing', h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'recJane', valid: true, findings: ['recovery', 'recovery-pending'], takesEffectOn: z(T0 + W8) }],
    signoffs: [counts('janeNextHour')],
    keys: [{ key: 'jane' }],
  });
}

// ---- ninth review: what the recovery key can do, said plainly -------------------------------
const daily = (h, c, key, from, n, tag) => {
  for (let i = 1; i <= n; i++) cpBy(h, `cp${tag}${i}`, c, key, from + i * D - 600);
};
const cpList = (tag, n, why) => Array.from({ length: n }, (_, i) => ({ id: `cp${tag}${i + 1}`, valid: false, findings: [why(i + 1)] }));

// 109 (H1): two founders and a stolen recovery key. Founder A works every day; B is away. The
// thief suspends A first (only B, who is quiet, could void that), then B, then restarts: A's work
// is taken back from the first act's date and voids nothing.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.R.did }, ['A', 'B']), pin(T0 - 10 * D));
  h.add('rSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['R']), pin(X));
  h.add('rSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X + 60, ['R']), pin(X + 60));
  h.add('restart', charter({ version: 2, restartOf: idOf(c), admins: admins(['D', 'mal']), threshold: 1, recovery: K.Ry.did }, ['R', 'mal'], c), pin(X + 120));
  daily(h, c, 'A', X, 9, 'A');
  push('a stolen recovery key alone takes a two-person organisation when one admin is away: it suspends the one who works first, and that work then voids nothing', h, {
    charters: [...ok('C1'), { id: 'restart', valid: true, findings: ['restarted', 'single-admin'] }],
    keyChanges: [{ id: 'rSuspA', valid: true, findings: ['recovery'] }, { id: 'rSuspB', valid: true, findings: ['recovery'] }],
    checkpoints: { list: cpList('A', 9, (i) => (i <= 7 ? 'signer-suspended' : 'charter-not-in-force')) },
  });
}

// 110, 111 (H2): one admin and the recovery key. The admin's work never voids an act that
// suspends them; only their cancel does.
for (const cancels of [false, true]) {
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A']), threshold: 1, soleOperator: true, recovery: K.R.did }, ['A']), pin(T0 - 10 * D));
  h.add('rSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['R']), pin(X));
  h.add('restart', charter({ version: 2, restartOf: idOf(c), admins: admins(['D', 'mal']), threshold: 1, soleOperator: true, recovery: K.Ry.did }, ['R', 'mal'], c), pin(X + 60));
  if (cancels) h.add('aCancels', cancel(c, h.labels.rSuspA, X + D, ['A']), pin(X + D));
  daily(h, c, 'A', X, 9, 'A');
  push(
    cancels
      ? 'in a one-person organisation the admin cancels the recovery act alone; that cancel is work that voids the restart too'
      : "in a one-person organisation a stolen recovery key needs nobody to be quiet: the admin's daily work voids nothing, and only a cancel would stop it",
    h,
    cancels
      ? {
          charters: [{ id: 'C1', valid: true, findings: ['single-admin'] }, { id: 'restart', valid: false, findings: ['admins-active'] }],
          keyChanges: [{ id: 'rSuspA', valid: false, findings: ['cancelled'] }, ...ok('aCancels')],
          checkpoints: { list: Array.from({ length: 9 }, (_, i) => ({ id: `cpA${i + 1}`, valid: true, findings: [] })), heads: Array.from({ length: 9 }, (_, i) => `cpA${i + 1}`) },
        }
      : {
          charters: [{ id: 'C1', valid: true, findings: ['single-admin'] }, { id: 'restart', valid: true, findings: ['one-admin-history', 'restarted', 'single-admin'] }],
          keyChanges: [{ id: 'rSuspA', valid: true, findings: ['recovery'] }],
          checkpoints: { list: cpList('A', 9, (i) => (i <= 7 ? 'signer-suspended' : 'charter-not-in-force')) },
        },
  );
}

// 112, 113 (H3, H3b): two of three. A thief holds admin A's key and the recovery key; B works
// every day, C is away. Spread over three seconds, the thief suspends B (only quiet C could void
// it), then C (B's work is taken back by then), then replaces the charter. In one second the
// three acts are read together, and B's work voids the two that do not name B.
for (const oneSecond of [false, true]) {
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('arSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X, ['A', 'R']), pin(X));
  h.add('arSuspC', keyChange(c, 'C', 'C', 'suspend', { reason: 'x' }, oneSecond ? X : X + 60, ['A', 'R']), pin(oneSecond ? X : X + 60));
  h.add('arC2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['D', 'mal']), threshold: 1, recovery: K.Ry.did }, ['A', 'R', 'mal'], c), pin(oneSecond ? X : X + 120));
  daily(h, c, 'B', X, 9, 'B');
  push(
    oneSecond
      ? 'the same three acts in one second are read together: the working admin\'s work voids the two that do not name them'
      : 'the recovery key with one admin key needs every admin but two to be quiet: in two of three, one; it suspends the working admin first',
    h,
    oneSecond
      ? {
          charters: [...ok('C1'), { id: 'arC2', valid: false, findings: ['admins-active'] }],
          enrolments: ok('enrolJane', 'enrolKen'),
          keyChanges: [{ id: 'arSuspB', valid: true, findings: ['recovery'] }, { id: 'arSuspC', valid: false, findings: ['admins-active'] }],
          checkpoints: { list: cpList('B', 9, () => 'signer-suspended') },
        }
      : {
          charters: [...ok('C1'), { id: 'arC2', valid: true, findings: ['threshold-one'] }],
          enrolments: ok('enrolJane', 'enrolKen'),
          keyChanges: [{ id: 'arSuspB', valid: true, findings: ['recovery'] }, { id: 'arSuspC', valid: true, findings: ['recovery'] }],
          checkpoints: { list: cpList('B', 9, (i) => (i <= 7 ? 'signer-suspended' : 'charter-not-in-force')) },
        },
  );
}

// 114 (H4b): the honest path in the wrong order. The charter change comes first, and the stolen
// key's checkpoint in its wait voids it; the suspension a minute later takes effect. A week lost.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('arC2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['D', 'D']), threshold: 1, recovery: K.Ry.did }, ['A', 'D', 'R'], c), pin(X));
  cpBy(h, 'thiefCp', c, 'B', X + 30);
  h.add('arSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen' }, X + 60, ['A', 'R']), pin(X + 60));
  h.signoff('soAfter', c, 'jane', 'jane', 'made', R(1), at(X + W8 + H));
  push('the wrong order loses a week: a charter change before the stolen key is suspended is voided by that key\'s work', h, {
    charters: [...ok('C1'), { id: 'arC2', valid: false, findings: ['admins-active'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'arSuspB', valid: true, findings: ['recovery'] }],
    signoffs: [counts('soAfter')],
    keys: [{ key: 'jane' }],
    checkpoints: { list: ok('thiefCp'), heads: ['thiefCp'] },
  });
}

// 115, 116 (H5, H5b): the thief also holds the stolen person's staff key. Suspending only the
// admin key is not enough: the staff key's sign-offs void the charter change. Pause the staff
// key too, and the charter change takes effect.
for (const pauseStaff of [false, true]) {
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  h.add('enrolBstaff', enrol(c, 'B', 'sam', ['made'], T0 - 8 * D, ['sam', 'A', 'C'], 'sam'), pin(T0 - 8 * D));
  h.add('arSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen' }, X, ['A', 'R']), pin(X));
  if (pauseStaff) h.add('aPauseStaff', keyChange(c, 'B', 'sam', 'suspend', { reason: 'stolen' }, X + 30, ['A']), pin(X + 30));
  h.add('arC2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['D', 'D']), threshold: 1, recovery: K.Ry.did }, ['A', 'D', 'R'], c), pin(X + 60));
  for (let i = 1; i <= 8; i++) h.signoff(`so${i}`, c, 'B', 'sam', 'made', R(10 + i), at(X + i * D - 900));
  const sos = Array.from({ length: 8 }, (_, i) => `so${i + 1}`);
  push(
    pauseStaff
      ? '...and with the staff key paused too, the charter change takes effect: suspend every key of the stolen person first'
      : "suspending only the stolen person's admin key is not enough: their staff key's sign-offs void the charter change",
    h,
    pauseStaff
      ? {
          charters: [...ok('C1'), { id: 'arC2', valid: true, findings: ['threshold-one'] }],
          enrolments: ok('enrolJane', 'enrolKen', 'enrolBstaff'),
          keyChanges: [{ id: 'arSuspB', valid: true, findings: ['recovery'] }, { id: 'aPauseStaff', valid: true, findings: ['pause'] }],
          signoffs: sos.map((id, i) => (i < 7 ? refused(id, 'after-suspension') : refused(id, 'after-suspension', 'one-admin-history'))),
          keys: [{ key: 'sam' }],
        }
      : {
          charters: [...ok('C1'), { id: 'arC2', valid: false, findings: ['admins-active'] }],
          enrolments: ok('enrolJane', 'enrolKen', 'enrolBstaff'),
          keyChanges: [{ id: 'arSuspB', valid: true, findings: ['recovery'] }],
          signoffs: sos.map((id) => counts(id)),
          keys: [{ key: 'sam' }],
        },
  );
}

// 117 (h12): only a proof that counts is work. A charter lists Jane's staff key as admin D's key;
// D's "pause" signed with it is a pause, but it is not D at work, and voids nothing.
{
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['B', 'B'], ['D', 'jane']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'jane'], c), pin(T0 - 5 * D));
  h.add('rSuspA', keyChange(c2, 'A', 'A', 'suspend', { reason: 'x' }, X, ['R']), pin(X));
  h.add('janePausesKen', keyChange(c2, 'ken', 'ken', 'suspend', { reason: 'x' }, X + D, ['jane']), pin(X + D));
  h.signoff('late', c2, 'ken', 'ken', 'reviewed', R(1), at(X + W8 + H));
  push("another person's staff key listed as an admin key is not that admin at work: it does not void a recovery act", h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'rSuspA', valid: true, findings: ['recovery'] }, { id: 'janePausesKen', valid: true, findings: ['pause'] }],
    signoffs: [refused('late', 'after-suspension')],
    keys: [{ key: 'ken' }],
  });
}

// 118 (H3b, both id orders): recovery acts whose waits end in one second are read together,
// whatever their ids: an attacker cannot tune ids so that one act's effect hides the work that
// voids another.
for (const bFirst of [false, true]) {
  const h = history();
  const c = usual(h, { recovery: K.R.did });
  let sb;
  let sc;
  for (let i = 0; ; i++) {
    sb = keyChange(c, 'B', 'B', 'suspend', { reason: `x${i}` }, X, ['A', 'R']);
    sc = keyChange(c, 'C', 'C', 'suspend', { reason: 'y' }, X, ['A', 'R']);
    if ((idOf(sb) < idOf(sc)) === bFirst) break;
  }
  h.add('arSuspB', sb, pin(X));
  h.add('arSuspC', sc, pin(X));
  daily(h, c, 'B', X, 9, 'B');
  push(`recovery acts whose waits end in one second are read together (${bFirst ? 'the act on the working admin sorts first' : 'it sorts last'})`, h, {
    charters: ok('C1'),
    enrolments: ok('enrolJane', 'enrolKen'),
    keyChanges: [{ id: 'arSuspB', valid: true, findings: ['recovery'] }, { id: 'arSuspC', valid: false, findings: ['admins-active'] }],
    checkpoints: { list: cpList('B', 9, () => 'signer-suspended') },
  });
}

// ---- tenth review: only a proof that counts as a vote exempts its owner ---------------------
const validCps = (tag, n) => Array.from({ length: n }, (_, i) => ({ id: `cp${tag}${i + 1}`, valid: true, findings: [] }));
const heads = (tag, n) => Array.from({ length: n }, (_, i) => `cp${tag}${i + 1}`);

// 120 (N1): two of three with a recovery key. B's second admin key E was stolen, and the
// admins confirmed its suspension. The thief signs recovery acts with the recovery key and E;
// E's proof is no vote, so it does not exempt B, and the work of A and B voids every act.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['B', 'E'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('confirmSuspE', keyChange(c, 'B', 'E', 'suspend', { reason: 'stolen' }, X - D, ['A', 'C']), pin(X - D));
  h.add('reSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['E', 'R']), pin(X));
  h.add('reSuspB', keyChange(c, 'B', 'B', 'suspend', { reason: 'x' }, X + 60, ['E', 'R']), pin(X + 60));
  h.add('restart', charter({ version: 2, restartOf: idOf(c), admins: admins(['D', 'mal']), threshold: 1, recovery: K.Ry.did }, ['R', 'mal'], c), pin(X + 120));
  daily(h, c, 'A', X, 9, 'A');
  daily(h, c, 'B', X, 9, 'B');
  push("a recovery act co-signed with a key under a confirmed suspension does not exempt that key's owner: the owner's work voids it", h, {
    charters: [...ok('C1'), { id: 'restart', valid: false, findings: ['admins-active'] }],
    keyChanges: [
      ...ok('confirmSuspE'),
      { id: 'reSuspA', valid: false, findings: ['admins-active'] },
      { id: 'reSuspB', valid: false, findings: ['admins-active'] },
    ],
    checkpoints: { list: [...validCps('A', 9), ...validCps('B', 9)], heads: [...heads('A', 9), ...heads('B', 9)] },
  });
}

// 121 (N1b): the same with another person's staff key wrongly listed as B's admin key: its proof
// is no vote either, and B's work voids the act.
{
  const h = history();
  const c0 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('enrolSam', enrol(c0, 'D', 'sam', ['made'], T0 - 9 * D, ['sam', 'A', 'B'], 'sam'), pin(T0 - 9 * D));
  const c = h.add('C2', charter({ version: 2, previous: idOf(c0), admins: admins(['A', 'A'], ['B', 'B'], ['B', 'sam'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C'], c0), pin(T0 - 8 * D));
  h.add('rsSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['R', 'sam']), pin(X));
  daily(h, c, 'B', X, 9, 'B');
  push("a recovery act co-signed with another person's staff key listed as an admin key does not exempt the admin it is listed for", h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: ok('enrolSam'),
    keyChanges: [{ id: 'rsSuspA', valid: false, findings: ['admins-active'] }],
    checkpoints: { list: validCps('B', 9), heads: heads('B', 9) },
  });
}

// 122 (N7): a key that is only paused still counts as a vote, so it still exempts its owner:
// B's work does not void an act B's paused key co-signed. Confirm a stolen key; do not only pause it.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['B', 'E'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('pauseE', keyChange(c, 'B', 'E', 'suspend', { reason: 'lost' }, X - D, ['B']), pin(X - D));
  h.add('reSuspA', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['E', 'R']), pin(X));
  daily(h, c, 'B', X, 9, 'B');
  push('a paused key still counts as a vote, so it still exempts its owner: only a confirmed suspension stops a stolen admin key from doing so', h, {
    charters: ok('C1'),
    keyChanges: [{ id: 'pauseE', valid: true, findings: ['pause'] }, { id: 'reSuspA', valid: true, findings: ['recovery'] }],
    checkpoints: { list: validCps('B', 9), heads: heads('B', 9) },
  });
}

// ---- eleventh review: a reinstatement the report shows as fallen decides nothing ------------
const C3E = (h) => h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['B', 'E'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
const FEB20 = Date.UTC(2027, 1, 20) / 1000;

// 123 (M1): E (B's second key) is confirmed suspended, reinstated, and the reinstatement falls when
// A's vote on it is taken back. The thief signs a recovery act with E and the recovery key: E has
// no vote, so B is not exempt, and B's work voids the act.
{
  const h = history();
  const c = C3E(h);
  h.add('confE', keyChange(c, 'B', 'E', 'suspend', { reason: 'stolen' }, X - 3 * D, ['A', 'C']), pin(X - 3 * D));
  h.add('reinE', keyChange(c, 'B', 'E', 'reinstate', { lifts: h.labels.confE, reason: 'r' }, X - 2 * D, ['A', 'C']), pin(X - 2 * D));
  h.add('confA', keyChange(c, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(FEB20) }, X - D, ['B', 'C']), pin(X - D));
  h.add('act', keyChange(c, 'C', 'C', 'suspend', { reason: 'x' }, X, ['E', 'R']), pin(X));
  daily(h, c, 'B', X, 9, 'B');
  push('a reinstatement that falls is never the reason a dead key exempts its owner: it falls when the suspension that takes its vote is read', h, {
    charters: ok('C1'),
    keyChanges: [
      ...ok('confE'),
      { id: 'reinE', valid: false, findings: ['too-few-admins'] },
      { id: 'confA', valid: true, findings: ['retroactive'] },
      { id: 'act', valid: false, findings: ['admins-active'] },
    ],
    checkpoints: { list: validCps('B', 9), heads: heads('B', 9) },
  });
}

// 124 (M2): the same with B's own admin key: its reinstatement falls, so B's key is suspended
// throughout the wait, and its checkpoints are not work. The honest recovery act takes effect.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('confB', keyChange(c, 'B', 'B', 'suspend', { reason: 'stolen' }, X - 3 * D, ['A', 'C']), pin(X - 3 * D));
  h.add('reinB', keyChange(c, 'B', 'B', 'reinstate', { lifts: h.labels.confB, reason: 'r' }, X - 2 * D, ['A', 'C']), pin(X - 2 * D));
  h.add('confA', keyChange(c, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(FEB20) }, X - D, ['B', 'C']), pin(X - D));
  h.add('act', keyChange(c, 'C', 'C', 'suspend', { reason: 'x' }, X, ['R']), pin(X));
  for (let i = 2; i <= 6; i++) cpBy(h, `cpB${i}`, c, 'B', X + i * D);
  cpBy(h, 'cpEnd', c, 'C', X + W8 + 2 * D);
  push("a dead key's work, kept alive only by a reinstatement that falls, does not void a recovery act", h, {
    charters: ok('C1'),
    keyChanges: [
      ...ok('confB'),
      { id: 'reinB', valid: false, findings: ['too-few-admins'] },
      { id: 'confA', valid: true, findings: ['retroactive'] },
      { id: 'act', valid: true, findings: ['recovery'] },
    ],
    checkpoints: {
      list: [2, 3, 4, 5, 6].map((i) => ({ id: `cpB${i}`, valid: false, findings: ['signer-suspended'] })).concat([{ id: 'cpEnd', valid: false, findings: ['signer-suspended'] }]),
    },
  });
}

// 125, 126, 127 (S1, S2, S3): whether a signer's key still has its vote is judged at the act's
// second, with every confirmed suspension known when the wait ends. Confirmed in the act's own
// second (S1), or later but from before the act (S2): no vote, B's work voids the act. Confirmed
// later and not backdated (S3): E was a vote then, so B is exempt, and quiet C does not void it.
for (const [name, at_, signers, from, expectAct, expectConf] of [
  ['S1', X, ['A', 'C'], undefined, ['admins-active'], []],
  ['S2', X + D, ['B', 'C'], Date.UTC(2027, 2, 1) / 1000, ['admins-active'], ['retroactive']],
  ['S3', X + D, ['A', 'B'], undefined, ['recovery'], []],
]) {
  const h = history();
  const c = C3E(h);
  h.add('act', keyChange(c, 'A', 'A', 'suspend', { reason: 'x' }, X, ['E', 'R']), pin(X));
  h.add('confE', keyChange(c, 'B', 'E', 'suspend', { reason: 'stolen', ...(from ? { compromisedFrom: z(from) } : {}) }, at_, signers), pin(at_));
  daily(h, c, 'B', X, 9, 'B');
  push(
    name === 'S1'
      ? "a key's vote is judged at the act's second with every confirmed suspension known when the wait ends: confirmed in that very second, it has no vote"
      : name === 'S2'
        ? 'confirmed during the wait from a time before the act, the key had no vote on it'
        : 'confirmed during the wait but not backdated, the key was a vote on the act and its owner is exempt: confirm from when the key was stolen',
    h,
    {
      charters: ok('C1'),
      keyChanges: [
        { id: 'act', valid: expectAct[0] === 'recovery', findings: expectAct },
        { id: 'confE', valid: true, findings: expectConf },
      ],
      checkpoints: { list: validCps('B', 9), heads: heads('B', 9) },
    },
  );
}

// 128 (M3): a reinstatement falls as soon as a confirmed suspension takes back one of its votes,
// not only when a recovery wait ends. C's key is confirmed suspended and reinstated by A and B;
// B's key is then confirmed stolen from before that, so the reinstatement falls when that is read,
// and a charter change dated after it cannot count C's vote.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'D']), pin(T0 - 10 * D));
  h.add('confC', keyChange(c, 'C', 'C', 'suspend', { reason: 'lost' }, X - 3 * D, ['A', 'D']), pin(X - 3 * D));
  h.add('reinC', keyChange(c, 'C', 'C', 'reinstate', { lifts: h.labels.confC, reason: 'found' }, X - 2 * D, ['A', 'B']), pin(X - 2 * D));
  h.add('confB', keyChange(c, 'B', 'B', 'suspend', { reason: 'B stolen', compromisedFrom: z(FEB20) }, X - D, ['A', 'D']), pin(X - D));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['C', 'C'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['C', 'D'], c), pin(X));
  push('a reinstatement falls when the suspension that takes back its vote is read: a later charter change cannot count the key it had lifted', h, {
    charters: [...ok('C1'), { id: 'C2', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [...ok('confC'), { id: 'reinC', valid: false, findings: ['too-few-admins'] }, { id: 'confB', valid: true, findings: ['retroactive'] }],
  });
}

// 129 (M4): the same when a recovery suspension takes effect. A and the recovery key suspend B; in
// the wait, A and B reinstate C's key. When the act takes effect B is stopped from the act's own
// date, so that reinstatement falls, and a charter change after the wait cannot count C's vote.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('confC', keyChange(c, 'C', 'C', 'suspend', { reason: 'lost' }, X - D, ['A', 'B']), pin(X - D));
  h.add('act', keyChange(c, 'B', 'B', 'suspend', { reason: 'B stolen' }, X, ['A', 'R']), pin(X));
  h.add('reinC', keyChange(c, 'C', 'C', 'reinstate', { lifts: h.labels.confC, reason: 'found' }, X + D, ['A', 'B']), pin(X + D));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'C'], c), pin(X + W8 + D));
  push('a reinstatement falls when a recovery suspension of one of its signers takes effect', h, {
    charters: [...ok('C1'), { id: 'C2', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [...ok('confC'), { id: 'act', valid: true, findings: ['recovery'] }, { id: 'reinC', valid: false, findings: ['too-few-admins'] }],
  });
}

// 130 (M5): one fallen reinstatement can make another fall, and both fall when the suspension is
// read. B's vote on C's reinstatement is taken back; C is stopped again from C's suspension, so C's
// vote on D's reinstatement goes too; a charter change after that cannot count D.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'D']), pin(T0 - 10 * D));
  h.add('confC', keyChange(c, 'C', 'C', 'suspend', { reason: 'lost' }, X - 6 * D, ['A', 'D']), pin(X - 6 * D));
  h.add('reinC', keyChange(c, 'C', 'C', 'reinstate', { lifts: h.labels.confC, reason: 'found' }, X - 5 * D, ['A', 'B']), pin(X - 5 * D));
  h.add('confD', keyChange(c, 'D', 'D', 'suspend', { reason: 'lost' }, X - 4 * D, ['A', 'B']), pin(X - 4 * D));
  h.add('reinD', keyChange(c, 'D', 'D', 'reinstate', { lifts: h.labels.confD, reason: 'found' }, X - 3 * D, ['A', 'C']), pin(X - 3 * D));
  h.add('confB', keyChange(c, 'B', 'B', 'suspend', { reason: 'B stolen', compromisedFrom: z(FEB20) }, X - 2 * D, ['A', 'D']), pin(X - 2 * D));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['A', 'A'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['A', 'D'], c), pin(X));
  push('one fallen reinstatement makes another fall, both when the suspension is read: a later charter change cannot count the key the second had lifted', h, {
    charters: [...ok('C1'), { id: 'C2', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [
      ...ok('confC'),
      { id: 'reinC', valid: false, findings: ['too-few-admins'] },
      ...ok('confD'),
      { id: 'reinD', valid: false, findings: ['too-few-admins'] },
      { id: 'confB', valid: true, findings: ['retroactive'] },
    ],
  });
}

// 131 (M6, twelfth review): a reinstatement is checked again with whose staff key each key is as
// the last reading finds it. mal is enrolled to C (E1), so a later enrolment of mal to D (E2) is
// refused when first read, and C2 lists mal as C's admin key. A's key is then confirmed stolen from
// before E1, so E1 is taken back and E2 holds: mal is D's staff key from E2's time. The
// reinstatement Rn, which counted mal as C's vote, falls, and jane's key stays suspended.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('E1', enrol(c1, 'C', 'mal', ['made'], T0 - 9 * D, ['mal', 'A', 'B']), pin(T0 - 9 * D));
  h.add('Ej', enrol(c1, 'jane', 'jane', ['made'], T0 - 9 * D, ['jane', 'B', 'C']), pin(T0 - 9 * D));
  h.add('E2', enrol(c1, 'D', 'mal', ['made'], T0 - 8 * D, ['mal', 'B', 'C']), pin(T0 - 8 * D));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['C', 'mal']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C'], c1), pin(T0 - 7 * D));
  h.add('S', keyChange(c2, 'jane', 'jane', 'suspend', { reason: 'lost' }, T0 - 6 * D, ['B', 'C']), pin(T0 - 6 * D));
  h.add('Rn', keyChange(c2, 'jane', 'jane', 'reinstate', { lifts: h.labels.S, reason: 'found' }, T0 - 5 * D, ['mal', 'B']), pin(T0 - 5 * D));
  h.add('confA', keyChange(c2, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(T0 - 9 * D - 60) }, T0 - 4 * D, ['B', 'C']), pin(T0 - 4 * D));
  push("a reinstatement is checked again with whose staff key each key is as the last reading finds it: a vote by another person's staff key falls", h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: [{ id: 'E1', valid: false, findings: ['taken-back'], takenBackOn: z(T0 - 4 * D) }, ...ok('Ej', 'E2')],
    keyChanges: [...ok('S'), { id: 'Rn', valid: false, findings: ['too-few-admins'] }, { id: 'confA', valid: true, findings: ['retroactive'] }],
  });
}

// 132 (M7): when a reinstatement falls after the last reading, that reading is done again. As in
// M6, mal turns out to be D's staff key, so Rn (B's reinstatement, by mal and A) falls. B's key
// is then suspended from S again, so B's signature on ken's enrolment, which Rn had let count,
// does not count: the enrolment, read again, has too few admins.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['F', 'F']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'F']), pin(T0 - 10 * D));
  h.add('E1', enrol(c1, 'C', 'mal', ['made'], T0 - 9 * D, ['mal', 'A', 'F']), pin(T0 - 9 * D));
  h.add('E2', enrol(c1, 'D', 'mal', ['made'], T0 - 8 * D, ['mal', 'A', 'B']), pin(T0 - 8 * D));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['C', 'mal'], ['F', 'F']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'F'], c1), pin(T0 - 7 * D));
  h.add('S', keyChange(c2, 'B', 'B', 'suspend', { reason: 'lost' }, T0 - 6 * D, ['A', 'C']), pin(T0 - 6 * D));
  h.add('Rn', keyChange(c2, 'B', 'B', 'reinstate', { lifts: h.labels.S, reason: 'found' }, T0 - 5 * D, ['mal', 'A']), pin(T0 - 5 * D));
  h.add('Ek', enrol(c2, 'ken', 'ken', ['made'], T0 - 4 * D, ['ken', 'A', 'B']), pin(T0 - 4 * D));
  h.add('confF', keyChange(c2, 'F', 'F', 'suspend', { reason: 'F stolen', compromisedFrom: z(T0 - 9 * D - 60) }, T0 - 3 * D, ['A', 'C']), pin(T0 - 3 * D));
  push('a reinstatement that falls after the last reading makes that reading be done again: an enrolment it had let count no longer counts', h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: [{ id: 'E1', valid: false, findings: ['taken-back'], takenBackOn: z(T0 - 3 * D) }, ...ok('E2'), { id: 'Ek', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [...ok('S'), { id: 'Rn', valid: false, findings: ['too-few-admins'] }, { id: 'confF', valid: true, findings: ['retroactive'] }],
  });
}

// 133 (M8): whether a suspension is confirmed is decided when it is first read. P, signed by mal
// and B, is a pause: mal is D's staff key then, so it is not C's vote. A backdated confirmation
// later takes back the enrolment that gave mal to D, so in the last reading mal would count as C's
// key; P stays a pause all the same.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['F', 'F']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'F']), pin(T0 - 10 * D));
  h.add('E2', enrol(c1, 'D', 'mal', ['made'], T0 - 9 * D, ['mal', 'A', 'F']), pin(T0 - 9 * D));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['C', 'mal'], ['F', 'F']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'F'], c1), pin(T0 - 7 * D));
  h.add('P', keyChange(c2, 'C', 'C', 'suspend', { reason: 'lost' }, T0 - 6 * D, ['mal', 'B']), pin(T0 - 6 * D));
  h.add('confF', keyChange(c2, 'F', 'F', 'suspend', { reason: 'F stolen', compromisedFrom: z(T0 - 9 * D - 60) }, T0 - 3 * D, ['A', 'B']), pin(T0 - 3 * D));
  push('a suspension is confirmed only as first read: one that was a pause stays a pause when the last reading would give it more votes', h, {
    charters: ok('C1', 'C2'),
    enrolments: [{ id: 'E2', valid: false, findings: ['taken-back'], takenBackOn: z(T0 - 3 * D) }],
    keyChanges: [{ id: 'P', valid: true, findings: ['pause'] }, { id: 'confF', valid: true, findings: ['retroactive'] }],
  });
}

// 134 (M9): an earlier suspension that was lifted does not make a later one change nothing. A's
// key is suspended and reinstated; with A's vote, D's key is reinstated (R). A's key is then
// confirmed stolen from before R, so R falls when that is read, and a charter change after it
// cannot count D.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'D']), pin(T0 - 10 * D));
  h.add('S1', keyChange(c, 'A', 'A', 'suspend', { reason: 'lost' }, T0 - 9 * D, ['B', 'C']), pin(T0 - 9 * D));
  h.add('L', keyChange(c, 'A', 'A', 'reinstate', { lifts: h.labels.S1, reason: 'found' }, T0 - 8 * D, ['B', 'C']), pin(T0 - 8 * D));
  h.add('Sx', keyChange(c, 'D', 'D', 'suspend', { reason: 'lost' }, T0 - 7 * D, ['B', 'C']), pin(T0 - 7 * D));
  h.add('R', keyChange(c, 'D', 'D', 'reinstate', { lifts: h.labels.Sx, reason: 'found' }, T0 - 6 * D, ['A', 'B']), pin(T0 - 6 * D));
  h.add('S2', keyChange(c, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(T0 - 7 * D) }, T0 - 5 * D, ['B', 'C']), pin(T0 - 5 * D));
  h.add('C2', charter({ version: 2, previous: idOf(c), admins: admins(['B', 'B'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['B', 'D'], c), pin(T0 - 4 * D));
  push('a suspension that was lifted does not stand in for a new one: the reinstatement the new one takes a vote from falls when it is read', h, {
    charters: [...ok('C1'), { id: 'C2', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [...ok('S1', 'L', 'Sx'), { id: 'R', valid: false, findings: ['too-few-admins'] }, { id: 'S2', valid: true, findings: ['retroactive'] }],
  });
}

// ---- thirteenth review: one reading; a decision is made on the history as it stands --------

// 135 (seam13a): a recovery act's wait-end check does not count an enrolment that a confirmation
// read before the wait ends takes back. The recovery key alone suspends C. A and B enrol Jane in
// the wait; then A's key is confirmed stolen from just before the act, so A's signature on the
// enrolment is taken back and it is not work. Nobody else works: the act takes effect.
{
  const h = history();
  const c = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('RA', keyChange(c, 'C', 'C', 'suspend', { reason: 'rec' }, T0, ['R']), pin(T0));
  h.add('Ew', enrol(c, 'jane', 'jane', ['made'], T0 + D, ['jane', 'A', 'B']), pin(T0 + D));
  h.add('SA', keyChange(c, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(T0 - 60) }, T0 + 2 * D, ['A', 'C']), pin(T0 + 2 * D));
  h.add('Eken', enrol(c, 'ken', 'ken', ['made'], T0 + 9 * D, ['ken', 'A', 'B']), pin(T0 + 9 * D));
  push('a recovery act is decided on the history as it stands when its wait ends: an enrolment taken back before then is not work', h, {
    charters: ok('C1'),
    enrolments: [{ id: 'Ew', valid: false, findings: ['taken-back'], takenBackOn: z(T0 + 2 * D) }, { id: 'Eken', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [{ id: 'RA', valid: true, findings: ['recovery'] }, { id: 'SA', valid: true, findings: ['retroactive'] }],
  });
}

// 136 (seam13b): the mirror of 137. mal is C's staff key (E1), and C2 lists it as C's admin key.
// A's key is confirmed stolen from before E1, so E1 is taken back, E2 holds, and mal is D's staff
// key: mal's checkpoint in the wait is not C's work, the act suspends B, and B's and mal's
// signatures on the late enrolment do not count.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('E1', enrol(c1, 'C', 'mal', ['made'], T0 - 9 * D, ['mal', 'A', 'B']), pin(T0 - 9 * D));
  h.add('E2', enrol(c1, 'D', 'mal', ['made'], T0 - 8 * D, ['mal', 'B', 'C']), pin(T0 - 8 * D));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['C', 'mal']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C'], c1), pin(T0 - 7 * D));
  h.add('RA', keyChange(c2, 'B', 'B', 'suspend', { reason: 'rec' }, T0, ['R']), pin(T0));
  cpBy(h, 'cpMal', c2, 'mal', T0 + D);
  h.add('SA', keyChange(c2, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(T0 - 9 * D - 60) }, T0 + 2 * D, ['A', 'B']), pin(T0 + 2 * D));
  h.add('late', enrol(c2, 'ken', 'ken', ['made'], T0 + 9 * D, ['ken', 'B', 'mal']), pin(T0 + 9 * D));
  push("a recovery act is not voided by a checkpoint of a key the history, as it stands when the wait ends, gives to another person", h, {
    charters: [...ok('C1'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: [{ id: 'E1', valid: false, findings: ['taken-back'], takenBackOn: z(T0 + 2 * D) }, ...ok('E2'), { id: 'late', valid: false, findings: ['too-few-admins'] }],
    keyChanges: [{ id: 'RA', valid: true, findings: ['recovery'] }, { id: 'SA', valid: true, findings: ['retroactive'] }],
    checkpoints: { list: [{ id: 'cpMal', valid: false, findings: ['not-allowed'] }] },
  });
}

// 137 (seam13c): the unsafe direction, now closed. mal is D's staff key when first read (E1), so
// C2's listing of mal as C's admin key does not count; A's key is then confirmed stolen from
// before E1, E1 is taken back, E2 holds, and mal is C's staff key. That is known before the wait
// ends: mal's checkpoint in the wait is C's work, and the recovery act is void.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['F', 'F']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C']), pin(T0 - 10 * D));
  h.add('E1', enrol(c1, 'D', 'mal', ['made'], T0 - 9 * D, ['mal', 'A', 'B']), pin(T0 - 9 * D));
  h.add('E2', enrol(c1, 'C', 'mal', ['made'], T0 - 8 * D, ['mal', 'B', 'F']), pin(T0 - 8 * D));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['F', 'F'], ['C', 'mal']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C'], c1), pin(T0 - 7 * D));
  h.add('RA', keyChange(c2, 'B', 'B', 'suspend', { reason: 'rec' }, T0, ['R']), pin(T0));
  cpBy(h, 'cpMal', c2, 'mal', T0 + D);
  h.add('SA', keyChange(c2, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(T0 - 9 * D - 60) }, T0 + 2 * D, ['A', 'B']), pin(T0 + 2 * D));
  h.add('late', enrol(c2, 'ken', 'ken', ['made'], T0 + 9 * D, ['ken', 'B', 'F']), pin(T0 + 9 * D));
  push('a recovery act is void when, as the history stands at the end of its wait, an admin it does not name worked in it: a key the history then gives to that admin counts', h, {
    charters: ok('C1', 'C2'),
    enrolments: [{ id: 'E1', valid: false, findings: ['taken-back'], takenBackOn: z(T0 + 2 * D) }, ...ok('E2', 'late')],
    keyChanges: [{ id: 'RA', valid: false, findings: ['admins-active'] }, { id: 'SA', valid: true, findings: ['retroactive'] }],
    checkpoints: { list: ok('cpMal'), heads: ['cpMal'] },
  });
}

// 138 (stale13): a reinstatement is a status, judged with every decision, not only allowed to
// fall. The backdated suspension of E's key takes back both enrolments that gave mal and mal2 to
// C. mal2 then holds as Jane's staff key, so R1 (by A and mal2) falls and B's key stays paused;
// B's signature on mal's enrolment to D then does not count, so mal is no one's staff key, and R2
// (by A and mal, C's admin key in C3) stands on two votes.
{
  const h = history();
  const base = [['A', 'A'], ['B', 'ken2'], ['D', 'D'], ['E', 'Rx']];
  const c1 = h.add('C1', charter({ admins: admins(...base), threshold: 2, recovery: K.R.did }, ['A', 'D']), pin(T0 - 10 * D));
  h.add('E_C', enrol(c1, 'C', 'mal', ['made'], T0 - 9 * D, ['mal', 'Rx', 'A']), pin(T0 - 9 * D));
  h.add('E_C2', enrol(c1, 'C', 'jane2', ['made'], T0 - 9 * D + 1, ['jane2', 'Rx', 'A']), pin(T0 - 9 * D + 1));
  h.add('E_J2', enrol(c1, 'jane', 'jane2', ['made'], T0 - 8 * D, ['jane2', 'A', 'D']), pin(T0 - 8 * D));
  const c2 = h.add('C2', charter({ version: 2, previous: idOf(c1), admins: admins(...base, ['C', 'jane2']), threshold: 2, recovery: K.R.did }, ['A', 'D'], c1), pin(T0 - 7 * D));
  h.add('P0', keyChange(c2, 'B', 'ken2', 'suspend', { reason: 'p' }, T0 - 6 * D, ['A']), pin(T0 - 6 * D));
  h.add('R1', keyChange(c2, 'B', 'ken2', 'reinstate', { reason: 'r', lifts: h.labels.P0 }, T0 - 5 * D, ['A', 'jane2']), pin(T0 - 5 * D));
  h.add('E_D', enrol(c2, 'D', 'mal', ['made'], T0 - 4 * D, ['mal', 'A', 'ken2']), pin(T0 - 4 * D));
  const c3 = h.add('C3', charter({ version: 3, previous: idOf(c2), admins: admins(...base, ['C', 'mal']), threshold: 2, recovery: K.R.did }, ['A', 'D'], c1), pin(T0 - 3 * D));
  h.add('P2', keyChange(c3, 'D', 'D', 'suspend', { reason: 'p' }, T0 - 2 * D, ['A']), pin(T0 - 2 * D));
  h.add('R2', keyChange(c3, 'D', 'D', 'reinstate', { reason: 'r', lifts: h.labels.P2 }, T0 - D, ['A', 'mal']), pin(T0 - D));
  h.add('SX', keyChange(c3, 'E', 'Rx', 'suspend', { reason: 'x', compromisedFrom: z(T0 - 9 * D - 60) }, T0, ['A', 'D']), pin(T0));
  push('a reinstatement is judged with every decision: losing one can give another its vote back', h, {
    charters: [...ok('C1', 'C3'), { id: 'C2', valid: true, findings: ['key-other-person'] }],
    enrolments: [
      { id: 'E_C', valid: false, findings: ['taken-back'], takenBackOn: z(T0) },
      { id: 'E_C2', valid: false, findings: ['taken-back'], takenBackOn: z(T0) },
      ...ok('E_J2'),
      { id: 'E_D', valid: false, findings: ['too-few-admins'] },
    ],
    keyChanges: [
      { id: 'P0', valid: true, findings: ['pause'] },
      { id: 'R1', valid: false, findings: ['too-few-admins'] },
      { id: 'P2', valid: true, findings: ['pause'] },
      ...ok('R2'),
      { id: 'SX', valid: true, findings: ['retroactive'] },
    ],
  });
}

// 139 (chain13, depth 2): one backdated suspension read last reaches back through a chain, which
// one reading in time order settles. At each step i, B's key y_i is paused, and reinstated by A
// with m_i, listed as C's admin key; m_(i+1) is enrolled to C (with y_i's signature) and to Jane.
// The suspension of E's key takes back F0, so G0 holds: m0 is Jane's staff key, R0 falls, y0 stays
// paused, F1 lacks y0's signature, G1 holds, and so on down the chain.
{
  const h = history();
  const m = ['sam', 'lee', 'Astaff'];
  const y = ['G', 'O', 'Ry'];
  const base = [['A', 'A'], ['B', 'B'], ['D', 'D'], ['E', 'Rx']];
  const cg = h.add('Cg', charter({ admins: admins(...base), threshold: 2, recovery: K.R.did }, ['A', 'B', 'D']), pin(T0 - 10 * D));
  h.add('F0', enrol(cg, 'C', m[0], ['made'], T0 - 9 * D, [m[0], 'Rx', 'B']), pin(T0 - 9 * D));
  h.add('G0', enrol(cg, 'jane', m[0], ['made'], T0 - 9 * D + H, [m[0], 'A', 'D']), pin(T0 - 9 * D + H));
  let prev = cg;
  const step = 5 * H;
  for (let i = 0; i <= 2; i++) {
    const b = T0 + i * step;
    const c = h.add(`C${i}`, charter({ version: i + 2, previous: idOf(prev), admins: admins(['A', 'A'], ['D', 'D'], ['E', 'Rx'], ['B', y[i]], ['C', m[i]]), threshold: 2, recovery: K.R.did }, ['A', 'D'], cg), pin(b));
    h.add(`PB${i}`, keyChange(c, 'B', y[i], 'suspend', { reason: 'p' }, b + H, ['A']), pin(b + H));
    h.add(`R${i}`, keyChange(c, 'B', y[i], 'reinstate', { reason: 'r', lifts: h.labels[`PB${i}`] }, b + 2 * H, ['A', m[i]]), pin(b + 2 * H));
    if (i < 2) {
      h.add(`F${i + 1}`, enrol(c, 'C', m[i + 1], ['made'], b + 3 * H, [m[i + 1], 'A', y[i]]), pin(b + 3 * H));
      h.add(`G${i + 1}`, enrol(c, 'jane', m[i + 1], ['made'], b + 4 * H, [m[i + 1], 'A', 'D']), pin(b + 4 * H));
    }
    prev = c;
  }
  const tEnd = T0 + 4 * step;
  h.add('SX', keyChange(prev, 'E', 'Rx', 'suspend', { reason: 'x', compromisedFrom: z(T0 - 9 * D - 60) }, tEnd, ['A', 'D']), pin(tEnd));
  push('one suspension read last reaches back through a chain of reinstatements and enrolments, settled in one reading in time order', h, {
    charters: [...ok('Cg'), ...[0, 1, 2].map((i) => ({ id: `C${i}`, valid: true, findings: ['key-other-person'] }))],
    enrolments: [
      { id: 'F0', valid: false, findings: ['taken-back'], takenBackOn: z(tEnd) },
      ...ok('G0', 'G1', 'G2'),
      { id: 'F1', valid: false, findings: ['too-few-admins'] },
      { id: 'F2', valid: false, findings: ['too-few-admins'] },
    ],
    keyChanges: [
      ...[0, 1, 2].map((i) => ({ id: `PB${i}`, valid: true, findings: ['pause'] })),
      ...[0, 1, 2].map((i) => ({ id: `R${i}`, valid: false, findings: ['too-few-admins'] })),
      { id: 'SX', valid: true, findings: ['retroactive'] },
    ],
  });
}

// 140: a charter that takes effect when its wait ends is in force for everything dated in that
// second, as one read at its own time is; and a charter not yet decided is, as the history stands,
// no charter. A is paused before the recovery key restarts the charter. In the wait, F and G sign a
// cancel naming the restart, not yet decided: refused, unknown charter, and decided once. In the
// very second the wait ends, Jane and the paused A enrol Jane under the old charter: not work, so
// the restart takes effect, and the enrolment names a charter no longer in force.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B']), threshold: 2, recovery: K.R.did }, ['A', 'B']), pin(T0 - 10 * D));
  h.add('pauseA', keyChange(c1, 'A', 'A', 'suspend', { reason: 'p' }, T0 - D, ['B']), pin(T0 - D));
  const rs = h.add('RS', charter({ version: 2, restartOf: idOf(c1), admins: admins(['F', 'F'], ['D', 'G']), threshold: 2, recovery: K.Rx.did }, ['R', 'F', 'G'], c1), pin(T0));
  h.add('cancelRS', cancel(rs, idOf(rs), T0 + D, ['F', 'G']), pin(T0 + D));
  h.add('Ej', enrol(c1, 'jane', 'jane', ['made'], T0 + 7 * D, ['jane', 'A']), pin(T0 + 7 * D));
  push('a charter that takes effect when its wait ends is in force for that whole second; one not yet decided is no charter', h, {
    charters: [...ok('C1'), { id: 'RS', valid: true, findings: ['restarted'] }],
    enrolments: [{ id: 'Ej', valid: false, findings: ['charter-not-in-force'] }],
    keyChanges: [{ id: 'pauseA', valid: true, findings: ['pause'] }, { id: 'cancelRS', valid: false, findings: ['unknown-charter'] }],
  });
}

// 141 (a14a, fourteenth review): a confirmation read after a recovery act's wait has ended does not
// revive work the act was decided without. A thief with A's key and the recovery key pauses C, the
// one admin at work, then suspends D. C's checkpoint in the wait is a paused key's when the wait
// ends, so the act takes effect. B and C later confirm A's key stolen from before the pause: the
// pause is refused and C's checkpoint is valid, but the act stands; B and C can reinstate D.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'D']), pin(T0 - 10 * D));
  h.add('pauseC', keyChange(c1, 'C', 'C', 'suspend', { reason: 'pause C' }, T0, ['A']), pin(T0));
  h.add('RA', keyChange(c1, 'D', 'D', 'suspend', { reason: 'rec' }, T0 + H, ['R']), pin(T0 + H));
  cpBy(h, 'cpC', c1, 'C', T0 + D);
  h.add('confA', keyChange(c1, 'A', 'A', 'suspend', { reason: 'A stolen', compromisedFrom: z(T0 - 60) }, T0 + H + 8 * D, ['B', 'C']), pin(T0 + H + 8 * D));
  push('a confirmation read after the wait has ended does not revive work the recovery act was decided without', h, {
    charters: ok('C1'),
    keyChanges: [
      { id: 'pauseC', valid: false, findings: ['signer-suspended'] },
      { id: 'RA', valid: true, findings: ['recovery'] },
      { id: 'confA', valid: true, findings: ['retroactive'] },
    ],
    checkpoints: { list: ok('cpC'), heads: ['cpC'] },
  });
}

// 142: a paused admin's signature on a pause in a recovery act's wait is not that admin's work.
// A pauses C; the recovery key, with B, suspends D. In the wait, Ken and C pause Ken's key: the
// pause holds (Ken is not paused), but C was paused before it, so it does not show C at work,
// and no other admin the act does not name works: the act takes effect.
{
  const h = history();
  const c1 = h.add('C1', charter({ admins: admins(['A', 'A'], ['B', 'B'], ['C', 'C'], ['D', 'D']), threshold: 2, recovery: K.R.did }, ['A', 'B', 'C', 'D']), pin(T0 - 10 * D));
  h.add('enrolKen', enrol(c1, 'ken', 'ken', ['made'], T0 - 9 * D, ['ken', 'A', 'B']), pin(T0 - 9 * D));
  h.add('pauseC', keyChange(c1, 'C', 'C', 'suspend', { reason: 'pause C' }, T0, ['A']), pin(T0));
  h.add('RA', keyChange(c1, 'D', 'D', 'suspend', { reason: 'rec' }, T0 + H, ['R', 'B']), pin(T0 + H));
  h.add('pauseKen', keyChange(c1, 'ken', 'ken', 'suspend', { reason: 'lost phone' }, T0 + D, ['ken', 'C']), pin(T0 + D));
  cpBy(h, 'cpB', c1, 'B', T0 + H + 8 * D);
  push("a paused admin's signature on a pause in a recovery act's wait is not that admin's work", h, {
    charters: ok('C1'),
    enrolments: ok('enrolKen'),
    keyChanges: [
      { id: 'pauseC', valid: true, findings: ['pause'] },
      { id: 'RA', valid: true, findings: ['recovery'] },
      { id: 'pauseKen', valid: true, findings: ['admin-key-suspended', 'pause'] },
    ],
    checkpoints: { list: ok('cpB'), heads: ['cpB'] },
  });
}

// ---- objects of correct form, with their ids, and objects to refuse ------------------------
const h0 = history();
const base = {};
{
  const c = usual(h0);
  base.charter = c;
  base.enrolment = h0.objects[1];
  base.keyChange = keyChange(c, 'ken', 'ken', 'suspend', { validUntil: z(T0), reason: 'left the company' }, T0, ['A']);
  base.signoff = h0.signoff('x', c, 'ken', 'ken', 'rejected', R(1), { ...at(T0), reason: 'batch size typed as 400, was 40' });
  base.checkpoint = signWith(
    unsecured('checkpoint', { charter: idOf(c), keys: [{ key: K.ken.did, seq: 1, last: idOf(base.signoff) }], previous: [], signedAt: local(T0), timeZone: TZ }, orgOfObj(c)),
    [K.A],
  );
}
const objects = Object.entries(base).map(([kind, object]) => ({ kind, object, id: idOf(object) }));

// Refusals. Each is re-signed after it is changed, so only its form is wrong.
const resign = (obj, keys) => {
  const { proof, ...doc } = obj;
  return signWith(doc, keys);
};
const withSubject = (obj, change, keys = ['ken']) => {
  const cs = { ...obj.credentialSubject, ...change };
  for (const [k, v] of Object.entries(change)) if (v === undefined) delete cs[k];
  return resign({ ...obj, credentialSubject: cs }, keys.map((k) => K[k]));
};
const so = base.signoff;
const ch = base.charter;
const en = base.enrolment;
const kc = base.keyChange;
const cpb = base.checkpoint;
const CH = ['A', 'B'];
const EN = ['jane', 'A', 'B'];
const refusals = [
  ['@context is not exactly the VC 2.0 context', resign({ ...so, '@context': [...CTX, 'https://example.org/x'] }, [K.ken])],
  ['type names no VeilCore object', resign({ ...so, type: ['VerifiableCredential', 'VeilCoreThing'] }, [K.ken])],
  ['type and format disagree', withSubject(so, { format: 'veilcore/checkpoint/v1' })],
  ['issuer is not urn:veilcore:org:', resign({ ...so, issuer: `did:web:example.org` }, [K.ken])],
  ['issuer org in capitals', resign({ ...so, issuer: `urn:veilcore:org:${orgOfObj(so).toUpperCase()}` }, [K.ken])],
  ['an extra top-level member', resign({ ...so, validFrom: z(T0) }, [K.ken])],
  ['an extra member in the sign-off', withSubject(so, { note: 'hello' })],
  ['no meaning', withSubject(so, { meaning: undefined })],
  ['a meaning not in the table', withSubject(so, { meaning: 'verified' })],
  ['rejected without a reason', withSubject(so, { reason: undefined })],
  ['withdrawn without a reason', withSubject(so, { meaning: 'withdrawn', reason: undefined })],
  ['a reason with a space at the end', withSubject(so, { reason: 'too late ' })],
  ['a reason not in NFC', withSubject(so, { reason: 'café' })],
  ['a reason with a control character', withSubject(so, { reason: 'line one\nline two' })],
  ['a reason with a format character', withSubject(so, { reason: 'zero​width' })],
  ['a reason of 501 characters', withSubject(so, { reason: 'x'.repeat(501) })],
  ['seq 0', withSubject(so, { seq: 0 })],
  ['seq 1.5', withSubject(so, { seq: 1.5 })],
  ['seq 2 without prev', withSubject(so, { seq: 2 })],
  ['seq 1 with prev', withSubject(so, { prev: R(9) })],
  ['prev in capitals', withSubject(so, { seq: 2, prev: R(0xab).toUpperCase() })],
  ['a subject of 63 characters', withSubject(so, { subject: R(1).slice(1) })],
  ['a person id of 64 characters', withSubject(so, { personId: R(1) })],
  ['signedAt without an offset', withSubject(so, { signedAt: '2027-03-02T10:00:00' })],
  ['signedAt with a fraction of a second', withSubject(so, { signedAt: '2027-03-02T10:00:00.5+01:00' })],
  ['signedAt on 30 February', withSubject(so, { signedAt: '2027-02-30T10:00:00+01:00' })],
  ['signedAt in the year 70, which is not 1970', withSubject(so, { signedAt: '0070-01-01T00:00:00Z' })],
  ['signedAt before 1970', withSubject(so, { signedAt: '1969-12-31T23:59:59Z' })],
  ['a time zone name with a space', withSubject(so, { timeZone: 'America/New York' })],
  ['signedAt with the offset -00:00 (RFC 3339: offset unknown)', withSubject(so, { signedAt: '2027-03-02T09:00:00-00:00' })],
  ['head on a sign-off that is not history-reviewed', withSubject(so, { head: [R(5)] })],
  ['history-reviewed without head', withSubject(so, { meaning: 'history-reviewed', reason: undefined })],
  ['head not sorted', withSubject(so, { meaning: 'history-reviewed', reason: undefined, head: [R(6), R(5)] })],
  ['proof is one object, not an array', { ...so, proof: so.proof[0] }],
  ['the same verification method twice', { ...ch, proof: [ch.proof[0], ch.proof[0]] }],
  ['proofs not sorted', { ...ch, proof: [...ch.proof].reverse() }],
  ['a proof with created', { ...so, proof: [{ ...so.proof[0], created: z(T0) }] }],
  ['a verification method whose fragment is not its own key', { ...so, proof: [{ ...so.proof[0], verificationMethod: `${K.ken.did}#key-1` }] }],
  ['a staff key that is not an Ed25519 did:key', withSubject(en, { staffKey: 'did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc' }, EN)],
  ['charter: threshold above the number of admin people', withSubject(ch, { threshold: 4 }, CH)],
  ['charter: sole operator with two admin people', withSubject(ch, { soleOperator: true }, CH)],
  ['charter: admins not sorted by key', withSubject(ch, { admins: [...ch.credentialSubject.admins].reverse() }, CH)],
  ['charter: previous and restartOf together', withSubject(ch, { version: 2, previous: R(1), restartOf: R(2) }, CH)],
  ['charter: version 1 with previous', withSubject(ch, { previous: R(1) }, CH)],
  ['charter: version 2 with neither previous nor restartOf', withSubject(ch, { version: 2 }, CH)],
  ['charter: gapLimitSeconds 59', withSubject(ch, { gapLimitSeconds: 59 }, CH)],
  ['charter: the recovery key is an admin key', withSubject(ch, { recovery: K.A.did }, CH)],
  ['charter: org differs from the issuer', withSubject(ch, { org: '6f'.repeat(16) }, CH)],
  ['enrolment: roles not sorted', withSubject(en, { roles: ['reviewed', 'approved'] }, EN)],
  ['enrolment: withdrawn is not a role', withSubject(en, { roles: ['approved', 'withdrawn'] }, EN)],
  ['enrolment: no roles', withSubject(en, { roles: [] }, EN)],
  ['key change: reinstate with compromisedFrom', withSubject(kc, { change: 'reinstate', validUntil: undefined, compromisedFrom: z(T0) }, ['A'])],
  ['key change: reinstate that names no suspension it lifts', withSubject(kc, { change: 'reinstate', validUntil: undefined }, ['A', 'B'])],
  ['key change: lifts on a suspension', withSubject(kc, { lifts: R(3) }, ['A'])],
  ['a reason of 501 code points (500 emoji is 1000 UTF-16 units and stands; this does not)', withSubject(so, { reason: '\u{1F331}'.repeat(501) })],
  ['charter: the same key listed twice', charter({ admins: [{ personId: P.A, key: K.A.did }, { personId: P.B, key: K.A.did }], threshold: 1 }, ['A'])],
  ['charter: one person with two keys and threshold 2', charter({ admins: admins(['A', 'A'], ['A', 'B']), threshold: 2 }, ['A', 'B'])],
  ['enrolment: a person id in capitals', withSubject(en, { personId: P.jane.toUpperCase() }, EN)],
  ['enrolment: a person id with a full-width digit', withSubject(en, { personId: '\uFF10' + '0'.repeat(31) }, EN)],
  ['enrolment: identityCheck not in NFC', withSubject(en, { identityCheck: 'Pass seen by Jose\u0301' }, EN)],
  ['seq above 2^32', withSubject(so, { seq: 2 ** 32 + 1, prev: R(9) })],
  ['checkpoint: seq above 2^32', withSubject(cpb, { keys: [{ ...cpb.credentialSubject.keys[0], seq: 2 ** 32 + 1 }] }, ['A'])],
  ['charter: the outward key is an admin key', withSubject(ch, { outwardKey: K.A.did }, CH)],
  ['charter: two admin people, threshold 2, no recovery key: no way back', withSubject(ch, { admins: admins(['A', 'A'], ['B', 'B']), threshold: 2 }, CH), 'no-way-back'],
  ['charter: one admin person, threshold 1, no recovery key: no way back', withSubject(ch, { admins: admins(['A', 'A']), threshold: 1, soleOperator: true }, CH), 'no-way-back'],
  ['charter: one person with two admin keys, threshold 1, no recovery key: no way back', withSubject(ch, { admins: admins(['A', 'A'], ['A', 'Astaff']), threshold: 1 }, CH), 'no-way-back'],
  ['charter: the outward key is the recovery key', withSubject(ch, { recovery: K.R.did, outwardKey: K.R.did }, CH)],
  // A strict JSON reader refuses a lone surrogate escape, so the file holds none: this one gives
  // `loneSurrogate`, a marker that a runner replaces with the lone code unit U+D800 before reading.
  ['a reason with a lone surrogate, which is not text', withSubject(so, { reason: 'bad <U+D800> text' }), undefined, { loneSurrogate: '<U+D800>' }],
  // No member of any object can hold a value nested 17 deep, so this one also has a reason that
  // is not text; `rule` names the rule it tests.
  ['nested more than 16 levels deep', withSubject(so, { reason: (() => { let v = 'x'; for (let i = 0; i < 40; i++) v = [v]; return v; })() }), 'depth'],
  // 65 proofs by 65 different keys, sorted, each of correct form: only the cap refuses it.
  ['more than 64 proofs', signWith((({ proof, ...doc }) => doc)(ch), Array.from({ length: 65 }, (_, i) => keyOf(`proof ${i}`))), 'proofs'],
  ['key change: a change that is not suspend or reinstate', withSubject(kc, { change: 'revoke' }, ['A'])],
  ['key change: no reason', withSubject(kc, { reason: undefined }, ['A'])],
  ['checkpoint: seq 0', withSubject(cpb, { keys: [{ ...cpb.credentialSubject.keys[0], seq: 0 }] }, ['A'])],
  ['checkpoint: previous not sorted', withSubject(cpb, { previous: [R(6), R(5)] }, ['A'])],
].map(([name, object, rule, extra]) => ({ name, object, ...(rule ? { rule } : {}), ...extra }));

const out = {
  description:
    'Named sign-offs (SPEC 11.13, a draft): name commitments, objects of correct form with their ids, objects to refuse, and histories with what a verifier reports. Made from the text by conformance/signoffs-vectors.mjs with node:crypto alone; the reports are written out by hand.',
  keys: Object.fromEntries(Object.values(K).map((k) => [k.label, k.did])),
  nameCommits,
  objects,
  refusals,
  histories,
};
writeFileSync(process.env.SIGNOFFS_OUT ?? new URL('./signoffs-v1.json', import.meta.url), `${JSON.stringify(out, null, 1)}\n`);
console.log(
  `signoffs-v1.json: ${nameCommits.length} name commitments, ${objects.length} objects, ${refusals.length} refusals, ${histories.length} histories`,
);
