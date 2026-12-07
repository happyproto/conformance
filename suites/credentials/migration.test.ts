// A delegation token after the account moves in (#delegation-token): the
// token is signed "using the account's signing key", which is whatever the
// DID document's #atproto is now. An account that migrates to a PDS changes
// that key with a PLC op, and the PDS then signs with its own key.
//
// The case that breaks: the PDS, as the authority of a space the account is a
// member of, already verified one of the account's tokens under its old key,
// before the move. After the move, a fresh token from the PDS (signed with
// the new #atproto) must still get a credential from that same PDS. A host
// that verifies against a cached DID document has to refresh it when the
// signature doesn't match.
//
// The row is graded at should (basis open-deadline): 0016 requires the
// account's current key but doesn't say how soon a verifier must see a change,
// and this row asks right after the move. See bluesky-social/atproto#6098.
//
// Steps (all setup until the last request):
//   1. Control: an account the PDS created owns a private space, gets a
//      delegation token from the PDS for it, and gets a credential.
//   2. The harness makes the moving account's identity (its own rotation and
//      signing keys, the signing key on the other curve from the PDS's own
//      keys), and the owner adds it as a reader of the space.
//   3. Prime: the harness signs a delegation token with the old key, and the
//      PDS grants a credential for it.
//   4. Move in: createAccount with the DID and a service-auth token from the
//      old key, a PLC op moving #atproto and the PDS service to the PDS's
//      recommended credentials, activateAccount.
//   5. getDelegationToken for the space from the PDS. The harness checks the
//      token verifies against the account's current #atproto (alg, kid and
//      signature); a token that doesn't is cred.delegation-token-verifiable's
//      business, so this row pends.
//   6. Graded: authorizeSpaceSync on the same PDS with that token.
// A PDS that can't import an account, add a reader or mint a token pends the
// row.

import { randomBytes } from 'node:crypto';
import type { Account } from '../../harness/adapter.ts';
import { assertion, fail, pending } from '../../harness/assert.ts';
import type { RunContext } from '../../harness/context.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { verificationKey } from '../../harness/actors/plc.ts';
import { generate, parseMultikey } from '../../harness/crypto/keys.ts';
import { decodeJwt, signJwt, verifyJwt } from '../../harness/crypto/jwt.ts';
import { http, type HttpResponse, json } from '../../harness/http.ts';
import { bearer, PASSWORD } from '../../harness/setup.ts';
import { ownerSpace, settled, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { delegationToken, requestCredential } from './delegation-token.ts';

const short = (r: HttpResponse) => `${r.status} ${JSON.stringify(r.body).slice(0, 300)}`;

/** A delegation token for `space` from the account's PDS. */
async function pdsToken(account: Account, space: string) {
  const t = await account.auth.request('GET', xrpcUrl(account.repoHost, 'com.atproto.space.getDelegationToken', { space }));
  return { response: t, token: t.status === 200 && typeof t.body?.token === 'string' ? (t.body.token as string) : null };
}

assertion('cred.delegation-token-after-migration', async (ctx: RunContext) => {
  const base = ctx.baseUrl;

  // 1. Control.
  const { owner } = await ownerSpace(ctx);
  const space = await ctx.adapter.createSpace(ctx, owner, SPACE_TYPE, { $type: 'com.atproto.memberspace.policy', publicRead: false });
  const own = await pdsToken(owner, space);
  if (!own.token) pending(`getDelegationToken for an account the PDS created answered ${short(own.response)}, so there's no token to test with`);
  const control = await requestCredential(ctx, owner, space, own.token!);
  if (control.status !== 200) pending(`authorizeSpaceSync refused the owner's own delegation token (${short(control)}), so a refusal below couldn't be told apart`);

  // 2. The moving account's identity, and its membership.
  const describe = await http(xrpcUrl(base, 'com.atproto.server.describeServer'));
  const serviceDid = describe.body?.did;
  if (typeof serviceDid !== 'string') pending(`describeServer answered ${short(describe)}, with no service DID to address the import to`);
  // The old key is on the other curve from the keys this PDS makes (read off
  // the owner's #atproto), so the move changes the token's alg as well as its
  // key: a verifier that checks alg against a cached document fails there.
  const ownerKey = verificationKey(await ctx.plc.resolve(owner.did), 'atproto');
  const oldCurve = ownerKey?.curve === 'p256' ? 'secp256k1' : 'p256';
  const rotation = generate('secp256k1');
  const oldKey = generate(oldCurve);
  const handle = `moved-${hex(randomBytes(4))}.test`;
  const did = await ctx.plc.register({ rotation, signing: oldKey, handle, pdsUrl: base });
  const added = settled(ctx)
    ? await owner.auth.request('POST', xrpcUrl(base, 'com.atproto.memberspace.putMembers'), { space, members: [{ did, read: true, write: false }] })
    : await owner.auth.request('POST', xrpcUrl(base, 'com.atproto.memberspace.putMember'), { space, did, read: true, write: false });
  if (added.status >= 300) pending(`adding the moving account as a reader answered ${short(added)}`);
  const before: Account = { did, handle, repoHost: base, auth: bearer('') };

  // 3. Prime: the PDS verifies a token signed with the old key.
  const primed = await requestCredential(ctx, before, space, delegationToken(before, space, oldKey));
  if (primed.status !== 200) pending(`authorizeSpaceSync refused a delegation token signed with the account's key before the move (${short(primed)})`);

  // 4. Move in.
  const iat = Math.floor(Date.now() / 1000);
  const serviceAuth = signJwt({ typ: 'JWT' }, { iss: did, aud: serviceDid, lxm: 'com.atproto.server.createAccount', iat, exp: iat + 60, jti: hex(randomBytes(16)) }, oldKey);
  const created = await http(xrpcUrl(base, 'com.atproto.server.createAccount'), {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${serviceAuth}` },
    body: JSON.stringify({ did, handle, email: `${handle}@example.invalid`, password: PASSWORD }),
  });
  if (created.status !== 200 || typeof created.body?.accessJwt !== 'string') pending(`createAccount for an existing DID (an import) answered ${short(created)}`);
  const moved: Account = { did, handle, repoHost: base, auth: bearer(created.body.accessJwt) };
  const rec = await moved.auth.request('GET', xrpcUrl(base, 'com.atproto.identity.getRecommendedDidCredentials'));
  const pdsKey = rec.body?.verificationMethods?.atproto;
  if (rec.status !== 200 || typeof pdsKey !== 'string') pending(`getRecommendedDidCredentials answered ${short(rec)}`);
  try {
    parseMultikey(pdsKey.replace(/^did:key:/, ''));
  } catch {
    pending(`getRecommendedDidCredentials gave #atproto ${pdsKey}, which isn't a did:key`);
  }
  try {
    await ctx.plc.update(did, rotation, (op) => ({
      ...op,
      rotationKeys: [...new Set([...(rec.body.rotationKeys ?? []), ...op.rotationKeys])],
      verificationMethods: { ...op.verificationMethods, ...rec.body.verificationMethods },
      services: { ...op.services, ...rec.body.services },
      alsoKnownAs: rec.body.alsoKnownAs ?? op.alsoKnownAs,
    }));
  } catch (e) {
    // The op carries the host's recommended credentials, so a refusal may be
    // about them: setup, not graded.
    pending(`the PLC directory refused the move's update op: ${(e as Error).message}`);
  }
  const activated = await moved.auth.request('POST', xrpcUrl(base, 'com.atproto.server.activateAccount'));
  if (activated.status >= 300) pending(`activateAccount after the PLC update answered ${short(activated)}`);

  // 5. Graded: a fresh token from the PDS, signed with the new #atproto.
  const fresh = await pdsToken(moved, space);
  if (!fresh.token) pending(`getDelegationToken for the migrated account answered ${short(fresh.response)}`);
  // The token must verify against the account's current #atproto, or a
  // refusal below would say nothing about the verifier.
  const current = verificationKey(await ctx.plc.resolve(did), 'atproto');
  let jwt;
  try {
    jwt = decodeJwt(fresh.token!);
  } catch (e) {
    return pending(`getDelegationToken returned something that isn't a JWT (${(e as Error).message})`);
  }
  if (!current || jwt.header.kid !== '#atproto' || !verifyJwt(jwt, current))
    pending(`the PDS's delegation token (alg ${String(jwt.header.alg)}, kid ${String(jwt.header.kid)}) doesn't verify against the account's current #atproto, so a refusal couldn't be blamed on the verifier`);
  const r = await requestCredential(ctx, moved, space, fresh.token!);
  if (r.status === 429 || r.status >= 500) pending(`authorizeSpaceSync answered ${short(r)}`);
  if (r.status !== 200)
    fail(
      'authorizeSpaceSync refused a delegation token that verifies against the account\'s current #atproto, for an account that migrated in, after accepting one under its old key',
      { space, did, old_key_curve: oldCurve, atproto: pdsKey, token_header: fresh.token!.split('.')[0], answer: short(r) },
    );
});
