// Record IDs and fingerprints out of a registry's addresses. Internal: not exported from the
// package entry points.
//
// A host usually logs every request's address next to the caller's IP address. VeilCore's
// registry host keeps that log 90 days and it cannot be turned off, so a lookup at
// /verify/<record id> tied that record to whoever asked. The registry takes the same lookup at
// POST /call, as { method, path } in the body, and its log then shows only "/call".
//
// The rules are the VeilCore site's (bboard-ui/src/veilcore/registry-via-body.ts):
//   - A lookup on the registry's list below goes to /call first.
//   - Every answer /call gives carries the header X-VeilCore-Via-Body. Only a 404, 405 or 501
//     without it (a registry that has no /call) sends the lookup to its old address, and
//     lookups to that registry then go by address for a while. The site checks for 404 alone,
//     because it only talks to VeilCore's registry. The SDK talks to anyone's: a server with no
//     /call route answers 404, 405 (Express, Django, FastAPI and others when the path exists
//     for another method) or 501 (Python's http.server for a method it has no handler for).
//     VeilCore's /call marks every answer, its refusals included, so an unmarked 405 or 501
//     cannot be VeilCore's /call refusing.
//   - Every other answer is the answer: a 429, a 413, a proxy's 502. A request that fails on
//     the network fails. None of them is re-sent by address.
// SPDX-License-Identifier: Apache-2.0

const SEG = '[^/?#]+';
const r = (s: string): RegExp => new RegExp(`^${s.replaceAll(':x', SEG)}$`);

/** The lookups the registry takes at /call (veilcore-api via-body.js VIA_BODY_ROUTES, GET). */
export const VIA_BODY_GET_ROUTES: readonly RegExp[] = [
  r('/proof/:x'),
  r('/proof/:x/instant'),
  r('/proof/:x/instant\\.tst'),
  r('/verify/:x'),
  r('/records/:x'),
  r('/records/:x/evidence'),
  r('/api/records/:x/disclosure'),
  r('/api/records/:x/license-notices'),
  r('/attestations/subject/:x'),
  r('/lineage/ancestors/:x'),
  r('/license-answers/:x'),
  r('/payment-receipts/:x'),
  r('/batches/:x/root\\.bin'),
  r('/batches/:x/root\\.bin\\.ots'),
  r('/batches/:x/root\\.tst'),
  r('/restamps/:x/proof/:x'),
  r('/transfers/:x/custody'),
  r('/transfers/:x/offer'),
  r('/transfers/:x/results'),
  r('/transfers/:x/results/:x'),
  r('/prove-requests/:x'),
  r('/license-invites/:x'),
];

/** The answer header that says the registry took the request at /call. */
export const VIA_BODY_HEADER = 'x-veilcore-via-body';

/** Statuses that, without VIA_BODY_HEADER, mean the registry has no /call. */
export const NO_CALL_STATUSES: readonly number[] = [404, 405, 501];

const PATH_MAX = 2048;

/**
 * Would /call take this lookup? The registry's own test (via-body.js viaBodyTarget): a listed
 * route, at most 2048 characters, and no "..", "//", "\", "#", space or encoded "/", "\" or
 * "." in the path. A lookup it would refuse is not sent to it.
 */
export const callAccepts = (path: string): boolean => {
  if (path.length === 0 || path.length > PATH_MAX) return false;
  const pathname = path.split('?')[0];
  if (!path.startsWith('/') || /[\\#\s]|\/\/|(^|\/)\.\.?(\/|$|\?)|%2f|%5c|%2e/i.test(pathname)) return false;
  return VIA_BODY_GET_ROUTES.some((re) => re.test(pathname));
};

/**
 * How long a registry found to have no /call is asked by address before /call is tried
 * again. A web page forgets when it is closed; a server that runs for months would otherwise
 * keep using addresses long after a registry gained /call.
 */
export const NO_CALL_MEMORY_MS = 10 * 60 * 1000;
const NO_CALL_MAX = 256;
const noCall = new Map<string, number>();

/** Forget which registries have no /call. For tests. */
export const forgetRegistries = (): void => noCall.clear();

/**
 * GET `path` (which starts with "/") from the registry at `base`, through /call when the
 * registry takes it there. The answer is the route's own, as a GET to `${base}${path}` gave.
 */
export const registryGet = async (base: string, path: string, init: RequestInit = {}): Promise<Response> => {
  const root = base.replace(/\/+$/, '');
  const byAddress = (): Promise<Response> => fetch(`${root}${path}`, init);
  if (!callAccepts(path)) return byAddress();
  const until = noCall.get(root);
  if (until !== undefined) {
    if (Date.now() < until) return byAddress();
    noCall.delete(root);
  }
  const res = await fetch(`${root}/call`, {
    ...init,
    method: 'POST',
    // text/plain keeps a public lookup a "simple" request in a browser: no pre-flight.
    headers: { 'content-type': 'text/plain' },
    body: JSON.stringify({ method: 'GET', path }),
  });
  if (NO_CALL_STATUSES.includes(res.status) && !res.headers.has(VIA_BODY_HEADER)) {
    if (noCall.size >= NO_CALL_MAX) noCall.clear();
    noCall.set(root, Date.now() + NO_CALL_MEMORY_MS);
    await res.body?.cancel().catch(() => undefined);
    return byAddress();
  }
  return res;
};
