// Record IDs and fingerprints stay out of a registry's addresses (src/registry-call.ts).
//
// The property being protected: a host logs each request's address beside the caller's IP
// address, so a lookup must not name a record in its address when the registry offers
// POST /call. The stand-in registry below is a real HTTP server with VeilCore's /call rules:
// it forwards { method, path } to the route and marks every answer X-VeilCore-Via-Body.
// SPDX-License-Identifier: Apache-2.0

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { computeCommitment, verifyAgainstRegistry, resolveRecord, COMMITMENT_ALGORITHM } from '../dist/index.js';
import { callAccepts, forgetRegistries, registryGet, NO_CALL_MEMORY_MS, VIA_BODY_GET_ROUTES } from '../dist/registry-call.js';

beforeEach(() => forgetRegistries());

const record = async (id = 'VEIL-9D75F6') => {
  const r = {
    formatVersion: '0.1', recordId: id, subjectType: 'plant-variety', profile: 'veilcore/profile/plant-variety/v1',
    commitment: '', commitmentAlgorithm: COMMITMENT_ALGORITHM, anchor: { chain: 'midnight', network: 'preprod' },
    sealedAt: '2026-12-10T12:00:00Z', holder: { id: 'vc_hld_test' }, parents: [], attestations: [],
    profileData: { denomination: 'Harbour Mist', nonce: createHash('sha256').update(id).digest('hex') },
  };
  r.commitment = await computeCommitment(r);
  return r;
};

const PARENT = 'ab'.repeat(32);

/**
 * A stand-in registry. Which lookups /call takes is callAccepts, the SDK's copy of the
 * registry's own list: VIA_BODY_ROUTES and viaBodyTarget in veilcore-api via-body.js, the
 * source of truth. `call` says what POST /call does: 'yes' (forward, marked), 'none' (an
 * older registry: a plain 404), or { status, marked } (a refusal, or a proxy's error).
 */
const standIn = async (rec, { call = 'yes', holds = true } = {}) => {
  const seen = [];
  const state = { call };
  const route = (method, path, body) => {
    if (method === 'GET' && path === `/verify/${encodeURIComponent(rec.recordId)}`)
      return holds ? [200, { found: true, commitment: rec.commitment }] : [404, { found: false }];
    if (method === 'GET' && path === `/lineage/ancestors/${rec.commitment}`) return [200, { ancestors: [PARENT] }];
    if (method === 'POST' && path === '/lineage/verify')
      return [200, { ok: body?.record === rec.commitment && body?.chain?.[0] === PARENT }];
    return [404, { error: 'not found' }];
  };
  const server = createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, type: req.headers['content-type'], body: raw });
      const send = (status, json, marked) => {
        res.writeHead(status, { 'content-type': 'application/json', ...(marked ? { 'X-VeilCore-Via-Body': '1' } : {}) });
        res.end(JSON.stringify(json));
      };
      if (req.method === 'POST' && req.url === '/call') {
        if (state.call === 'none') return send(404, { error: 'Cannot POST /call' }, false);
        if (state.call !== 'yes') return send(state.call.status, { error: 'refused' }, state.call.marked);
        const asked = JSON.parse(raw);
        if (!callAccepts(asked.path)) return send(400, { error: 'path not allowed here' }, true);
        return send(...route(asked.method, asked.path, asked.body), true);
      }
      return send(...route(req.method, req.url, raw ? JSON.parse(raw) : undefined), false);
    });
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    seen,
    state,
    close: () => new Promise((ok) => server.close(ok)),
  };
};

const methodNotAllowed = (status) => ({ status, marked: false });
const lines = (seen) => seen.map((s) => `${s.method} ${s.url}`);
const namesRecord = (rec, seen) => seen.some((s) => s.url.includes(rec.recordId) || s.url.includes(rec.commitment));

test('with /call, the lookups go through it and no address names the record', async () => {
  const rec = await record();
  const reg = await standIn(rec);
  try {
    const verdict = await verifyAgainstRegistry(rec, reg.url);
    assert.deepEqual(verdict, { intact: true, reasons: [], known: true, matchesRegistry: true, cleanDescent: true });
    assert.deepEqual(lines(reg.seen), ['POST /call', 'POST /call', 'POST /lineage/verify']);
    assert.equal(namesRecord(rec, reg.seen), false);
    assert.deepEqual(JSON.parse(reg.seen[0].body), { method: 'GET', path: `/verify/${rec.recordId}` });
    assert.deepEqual(JSON.parse(reg.seen[1].body), { method: 'GET', path: `/lineage/ancestors/${rec.commitment}` });
    // text/plain: a browser sends it without a pre-flight request.
    assert.equal(reg.seen[0].type, 'text/plain');
  } finally {
    await reg.close();
  }
});

test('a registry without /call (a plain 404) is asked by address, and the verdict is the same', async () => {
  const rec = await record();
  const withCall = await standIn(rec);
  const old = await standIn(rec, { call: 'none' });
  try {
    const a = await verifyAgainstRegistry(rec, withCall.url);
    const b = await verifyAgainstRegistry(rec, old.url);
    assert.deepEqual(b, a);
    // One /call to learn it is missing; the second lookup goes straight to its address.
    assert.deepEqual(lines(old.seen), [
      'POST /call',
      `GET /verify/${rec.recordId}`,
      `GET /lineage/ancestors/${rec.commitment}`,
      'POST /lineage/verify',
    ]);
  } finally {
    await withCall.close();
    await old.close();
  }
});

test("the route's own 404 through /call is the answer: the record is not re-sent by address", async () => {
  const rec = await record();
  const reg = await standIn(rec, { holds: false });
  try {
    const verdict = await verifyAgainstRegistry(rec, reg.url);
    assert.equal(verdict.known, false);
    assert.ok(verdict.reasons.includes('the registry does not hold a record with this identifier'));
    assert.equal(namesRecord(rec, reg.seen), false);
    assert.equal(reg.seen.filter((s) => s.method === 'GET').length, 0);
  } finally {
    await reg.close();
  }
});

for (const [status, what] of [
  [405, 'Express, Django or FastAPI with no POST /call route'],
  [501, "Python's http.server with no POST handler"],
]) {
  test(`an unmarked ${status} from /call (${what}) is a registry without /call: asked by address`, async () => {
    const rec = await record();
    const reg = await standIn(rec, { call: methodNotAllowed(status) });
    try {
      const verdict = await verifyAgainstRegistry(rec, reg.url);
      assert.equal(verdict.matchesRegistry, true);
      assert.equal(verdict.cleanDescent, true);
      // Remembered like the 404: the second lookup goes straight to its address.
      assert.deepEqual(lines(reg.seen), [
        'POST /call',
        `GET /verify/${rec.recordId}`,
        `GET /lineage/ancestors/${rec.commitment}`,
        'POST /lineage/verify',
      ]);
    } finally {
      await reg.close();
    }
  });
}

for (const [status, marked, what] of [
  [429, true, "the registry's rate limit"],
  [429, false, "a proxy's rate limit"],
  [413, true, 'too large'],
  [502, false, "a proxy's error"],
  [503, false, "a proxy's error"],
  [500, false, 'a server error'],
  [404, true, "/call's own marked 404"],
  [405, true, "/call's own marked 405"],
  [501, true, "/call's own marked 501"],
]) {
  test(`${status} from /call (${what}) is returned as it is, never re-sent by address, and /call stays on`, async () => {
    const rec = await record();
    const reg = await standIn(rec, { call: { status, marked } });
    try {
      const verdict = await verifyAgainstRegistry(rec, reg.url, { chain: [PARENT] });
      if (status === 404) assert.equal(verdict.known, false);
      else assert.ok(verdict.reasons.some((x) => x.includes(`HTTP ${status}`)), verdict.reasons.join('; '));
      assert.equal(verdict.matchesRegistry, undefined);
      assert.equal(namesRecord(rec, reg.seen), false);
      assert.deepEqual(lines(reg.seen), ['POST /call', 'POST /lineage/verify']);

      // The next lookup still goes through /call.
      reg.state.call = 'yes';
      reg.seen.length = 0;
      const again = await verifyAgainstRegistry(rec, reg.url);
      assert.equal(again.matchesRegistry, true);
      assert.deepEqual(lines(reg.seen), ['POST /call', 'POST /call', 'POST /lineage/verify']);
    } finally {
      await reg.close();
    }
  });
}

const withFetch = async (impl, body) => {
  const real = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return impl(String(url), init);
  };
  try {
    return { result: await body(), calls };
  } finally {
    globalThis.fetch = real;
  }
};

// In a browser, a registry without /call that sends no CORS headers on its 404 is a network
// error to fetch (the browser hides the status). That stays a failure: nothing tells it apart
// from a dropped connection, and a dropped connection must never be re-sent by address.
test('a network error on /call is reported, never re-sent by address, and /call stays on', async () => {
  const rec = await record();
  const reg = await standIn(rec);
  const url = reg.url;
  await reg.close(); // nothing listens there now
  const verdict = await verifyAgainstRegistry(rec, url);
  assert.deepEqual(verdict.reasons, ['the registry could not be reached — the local integrity check still passed']);

  const failing = await withFetch(() => { throw new TypeError('fetch failed'); }, () => verifyAgainstRegistry(rec, 'https://reg.example'));
  assert.deepEqual(failing.calls.map((c) => c.url), ['https://reg.example/call']);
  const after = await withFetch(() => new Response('{}', { status: 500 }), () => verifyAgainstRegistry(rec, 'https://reg.example', { chain: [PARENT] }));
  assert.equal(after.calls[0].url, 'https://reg.example/call');
});

// resolveRecord only speaks https to a public name, so its registry is a stand-in fetch.
const descriptor = JSON.stringify({ name: 'Northfield', api: 'https://api.northfield.example/v1/', formatVersions: ['0.1'] });
const resolver = (onCall, onAddress) => (url, init) => {
  if (url.endsWith('/.well-known/veilcore-registry')) return new Response(descriptor);
  if (url === 'https://api.northfield.example/v1/call') return onCall(JSON.parse(init.body), init);
  return onAddress(url, init);
};
const marked = { 'X-VeilCore-Via-Body': '1' };

test('resolveRecord asks through /call: the local identifier is in the body, not an address', async () => {
  const { result, calls } = await withFetch(
    resolver(
      (asked) => new Response(JSON.stringify({ recordId: asked.path }), { headers: marked }),
      () => assert.fail('asked by address'),
    ),
    () => resolveRecord('vc:northfield.example/LAB-2026-00417'),
  );
  assert.deepEqual(result.record, { recordId: '/records/LAB-2026-00417' });
  assert.equal(calls.some((c) => c.url.includes('LAB-2026-00417')), false);
  assert.equal(calls[1].init.method, 'POST');
  assert.equal(calls[1].init.redirect, 'error', 'redirects are still refused');
});

test('resolveRecord falls back to the address only on an unmarked 404, 405 or 501', async () => {
  for (const status of [404, 405, 501]) {
    forgetRegistries();
    const old = await withFetch(
      resolver(() => new Response('Cannot POST /call', { status }), () => new Response('{"recordId":"LAB-1"}')),
      () => resolveRecord('vc:northfield.example/LAB-1'),
    );
    assert.deepEqual(old.result.record, { recordId: 'LAB-1' }, `unmarked ${status}`);
    assert.deepEqual(old.calls.map((c) => c.url).slice(1), ['https://api.northfield.example/v1/call', 'https://api.northfield.example/v1/records/LAB-1']);
    assert.equal(old.calls[2].init.method, undefined, 'the fallback is the plain GET it always was');
  }

  forgetRegistries();
  for (const res of [
    () => new Response('{}', { status: 404, headers: marked }),
    () => new Response('{}', { status: 405, headers: marked }),
    () => new Response('{}', { status: 501, headers: marked }),
    () => new Response('{}', { status: 403 }),
    () => new Response('{}', { status: 400 }),
    () => new Response('{}', { status: 429, headers: marked }),
    () => new Response('{}', { status: 413, headers: marked }),
    () => new Response('bad gateway', { status: 502 }),
    () => { throw new TypeError('fetch failed'); },
  ]) {
    const { result, calls } = await withFetch(resolver(res, () => assert.fail('asked by address')), () => resolveRecord('vc:northfield.example/LAB-1'));
    assert.ok(typeof result.error === 'string');
    assert.equal(calls.some((c) => c.url.includes('LAB-1')), false);
  }
});

test('a registry found without /call is tried again after a while', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  let hasCall = false;
  const impl = (url) => (url.endsWith('/call') ? (hasCall ? new Response('{}', { headers: marked }) : new Response('', { status: 404 })) : new Response('{}'));
  const urls = async () => (await withFetch(impl, () => registryGet('https://r.example/', '/records/A1'))).calls.map((c) => c.url);
  assert.deepEqual(await urls(), ['https://r.example/call', 'https://r.example/records/A1']);
  hasCall = true;
  assert.deepEqual(await urls(), ['https://r.example/records/A1']);
  t.mock.timers.tick(NO_CALL_MEMORY_MS);
  assert.deepEqual(await urls(), ['https://r.example/call']);
  assert.deepEqual(await urls(), ['https://r.example/call']);
});

test('only what /call takes is sent to it', async () => {
  // The registry's own rule (veilcore-api via-body.js): a listed route, and no "..", "//",
  // "\", "#" or encoded "/", "\" or "." in the path.
  for (const p of ['/verify/VEIL-9D75F6', '/records/LAB-2026-00417', `/lineage/ancestors/${PARENT}`, '/records/2026.417%20rev2'])
    assert.equal(callAccepts(p), true, p);
  for (const p of ['/lineage/verify', '/.well-known/veilcore-registry', '/records/a%2Fb', '/records/a%5Cb', '/records/..', '/records/.', '/records/a/b', '/records/a#b', 'records/a', '//records/a', `/records/${'a'.repeat(2048)}`, ''])
    assert.equal(callAccepts(p), false, p);
  assert.equal(VIA_BODY_GET_ROUTES.length, 22);

  // An identifier /call would refuse (a "/" in it) is looked up by address, as before.
  const { result, calls } = await withFetch(
    resolver(() => assert.fail('sent to /call'), () => new Response('{"ok":true}')),
    () => resolveRecord('vc:northfield.example/a/b/c'),
  );
  assert.deepEqual(result.record, { ok: true });
  assert.equal(calls[1].url, 'https://api.northfield.example/v1/records/a%2Fb%2Fc');
});
