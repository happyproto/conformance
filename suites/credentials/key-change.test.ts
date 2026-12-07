// Service auth after the authority's key changes (#space-authority): a space
// authority's "#atproto key signs ... any service auth it sends as the
// authority", and that key is whatever its DID document lists now. When the
// authority moves #atproto to a key on the other curve with a PLC op, a repo
// host that verified its service auth under the old key must accept service
// auth signed with the new one. A verifier that checks the token's alg
// against a cached DID document, before refreshing it, fails exactly there.
//
// The row is graded at should (basis open-deadline): 0016 requires the current
// key but doesn't say how soon a verifier must see a change, so the 30-second
// window is the harness's.
//
// The harness is the authority, with its own DID (not the shared one other
// rows use, since this row changes its key). An account on the host under
// test writes into a space under it, and the harness sends
// notifyCredentialsRevoked (2026-10-29: notifyCredentialRevoked) for a jti
// that was never issued, so nothing is revoked:
//   1. Setup: the write is accepted.
//   2. Prime: a revocation signed with the authority's first key is accepted.
//   3. A PLC op moves #atproto to a key on the other curve.
//   4. Graded: a revocation signed with the new key must be accepted within
//      a 30-second window (retried every 5 seconds, each with a new token;
//      the assertion deadline is just under a minute).
//   5. Control, last: a revocation signed by a key the DID document doesn't
//      list is refused on auth grounds.

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { ForeignAuthority } from '../../harness/actors/authority.ts';
import type { Account } from '../../harness/adapter.ts';
import type { RunContext } from '../../harness/context.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { didKey, generate } from '../../harness/crypto/keys.ts';
import { http, type HttpResponse, json } from '../../harness/http.ts';
import { ownerSpace, settled, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { note, writes } from '../repo.ts';
import { setupOk, short, transient, useReceiver } from '../sync.ts';

const receiver = useReceiver();

const revokeMethod = (ctx: RunContext) => (settled(ctx) ? 'com.atproto.space.notifyCredentialsRevoked' : 'com.atproto.space.notifyCredentialRevoked');

/** A revocation of a jti nobody holds, with service auth from `authority`, addressed to `aud`. */
function revokeNothing(ctx: RunContext, authority: ForeignAuthority, owner: Account, space: string, aud: string): Promise<HttpResponse> {
  const method = revokeMethod(ctx);
  return http(xrpcUrl(owner.repoHost, method), {
    ...json({ space, credentials: [hex(randomBytes(16))] }),
    headers: { 'content-type': 'application/json', authorization: `Bearer ${authority.serviceAuth(aud, method)}` },
  });
}

const refusedOnAuth = (r: HttpResponse) => r.status === 401 || r.status === 403;

/** How long a host gets to accept the new key, and how often the harness asks. */
const WINDOW_MS = 30_000;
const RETRY_MS = 5_000;

assertion('cred.service-auth-after-key-change', async (ctx) => {
  const { owner } = await ownerSpace(ctx);

  // The harness's own authority for this row: first key secp256k1, then P-256.
  const first = generate('secp256k1');
  const authority = await ForeignAuthority.ensure(ctx.plc, first);
  receiver().hostFor(authority.did);
  const space = authority.space(SPACE_TYPE, ctx.revision);
  setupOk('createRecord into a space under the harness authority', await writes({ ctx, owner, space }).create(note('key-change')));

  // The aud the host takes (the spec doesn't name one): the repo DID, then the host's did:web.
  const audiences = [owner.did, `did:web:${new URL(owner.repoHost).host}`];
  let aud: string | undefined;
  const tried: Record<string, string> = {};
  for (const a of audiences) {
    const r = await revokeNothing(ctx, authority, owner, space, a);
    tried[a] = short(r);
    if (transient(r)) pending(`${revokeMethod(ctx)} answered ${short(r)}`);
    if (!refusedOnAuth(r) && r.status < 300) {
      aud = a;
      break;
    }
  }
  if (!aud) pending(`${revokeMethod(ctx)} with service auth from the authority's first key wasn't accepted with either aud (${JSON.stringify(tried)})`);

  // Move #atproto to a key on the other curve.
  const next = generate('p256');
  await ctx.plc.update(authority.did, first, (op) => ({ ...op, verificationMethods: { ...op.verificationMethods, atproto: didKey(next) } }));
  const moved = new ForeignAuthority(authority.did, next);

  // Graded, over a short window: 0016 doesn't say how soon a host must see
  // the new key, so a host whose cached document expires within the window
  // passes. Each try carries a new token.
  const started = Date.now();
  const answers: string[] = [];
  let r: HttpResponse;
  for (;;) {
    r = await revokeNothing(ctx, moved, owner, space, aud!);
    answers.push(short(r));
    if (r.status < 300 || transient(r) || Date.now() - started >= WINDOW_MS) break;
    await new Promise((res) => setTimeout(res, RETRY_MS));
  }

  // Control, after the graded calls: service auth signed by a key the DID
  // document doesn't list is refused, so an acceptance above means something.
  // It runs last so a host that re-fetches a document only so often can't
  // spend that re-fetch on the control.
  const stranger = new ForeignAuthority(authority.did, generate('p256'));
  const control = await revokeNothing(ctx, stranger, owner, space, aud!);
  if (transient(control)) pending(`the control call answered ${short(control)}`);
  if (!refusedOnAuth(control)) pending(`service auth signed by a key the authority's DID document doesn't list answered ${short(control)}, so the host isn't checking the signature`);

  if (transient(r!)) pending(`${revokeMethod(ctx)} answered ${short(r!)}`);
  if (r!.status >= 300)
    fail(`${revokeMethod(ctx)} refused service auth signed with the authority's current #atproto (moved from secp256k1 to P-256) for ${WINDOW_MS / 1000}s, after accepting it under the old key`, {
      authority: authority.did,
      aud: aud!,
      atproto: didKey(next),
      first_call: tried[aud!],
      tries: answers.length,
      window_seconds: WINDOW_MS / 1000,
      answer: short(r!),
    });
});
