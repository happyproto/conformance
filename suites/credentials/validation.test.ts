// What a host checks in a credential before it serves a read
// (#presenting-a-space-credential, #credential-expiration-and-revocation):
// the subject space, the issuer, and the type, and who may revoke one.
//
// Reads go to the repo host (getLatestCommit for the owner's repo, with a MAC
// request) and the space host (listWriters, or listRepos at 2026-10-29), at
// whichever of the two roles the implementation serves. Each case first
// checks that a correct credential reads there, or is left out; the row pends
// unless another case gets it wrong.

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { CREDENTIAL_TYP, ForeignAuthority } from '../../harness/actors/authority.ts';
import { authorityOf, SpaceSync } from '../../harness/actors/space-sync.ts';
import type { Account } from '../../harness/adapter.ts';
import type { RunContext } from '../../harness/context.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { signJwt } from '../../harness/crypto/jwt.ts';
import { didKey, fromSecret, generate, type KeyPair } from '../../harness/crypto/keys.ts';
import { http, type HttpResponse, json } from '../../harness/http.ts';
import { ownerSpace, settled, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { note, setupWrites, writes } from '../repo.ts';
import { credentialed, credentialSyncer, foreignAuthority, publicSpace, setupOk, short, spaceHost, transient, useReceiver } from '../sync.ts';

const receiver = useReceiver();

type Role = 'repo-host' | 'space-host';

/** Read the owner's repo in `space`, or the space's writer list, presenting `sync`'s credential. */
async function read(ctx: RunContext, role: Role, owner: Account, space: string, sync: SpaceSync): Promise<HttpResponse> {
  if (role === 'repo-host') {
    const { syncer, target } = await credentialSyncer(ctx, sync, owner);
    return (await syncer.commit({ ...target, space })).response;
  }
  const method = settled(ctx) ? 'com.atproto.space.listWriters' : 'com.atproto.space.listRepos';
  return http(xrpcUrl(await spaceHost(ctx, space, owner), method, { space }), { headers: sync.present(authorityOf(space)) });
}

const roles = (ctx: RunContext): Role[] => (['repo-host', 'space-host'] as const).filter((r) => ctx.manifest.roles.includes(r));

/** A publicRead space with a record from the owner, and a credential the host issued for it. */
async function readable(ctx: RunContext) {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  await setupWrites(repo).put('validated', note('validated'));
  const { sync } = await credentialed(repo);
  return { owner, space: repo.space, sync };
}

/** A SpaceSync holding a credential the harness signed with `key`. */
function forged(space: string, key: KeyPair, header: Record<string, unknown>, payload: Record<string, unknown>) {
  const cnf = generate('p256');
  const iat = Math.floor(Date.now() / 1000);
  const token = signJwt(header, { sub: space, cnf: { kid: didKey(cnf) }, iat, exp: iat + 600, jti: hex(randomBytes(16)), ...payload }, key);
  const sync = new SpaceSync('', space, true);
  sync.adopt(token, cnf);
  return sync;
}

/** Each case at each role: the control reads, the case is refused. */
async function grade(ctx: RunContext, cases: { name: string; role: Role; control: () => Promise<HttpResponse>; probe: () => Promise<HttpResponse> }[]) {
  if (!cases.length) pending('the implementation serves none of the roles this row grades');
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  const unjudged: string[] = [];
  for (const c of cases) {
    const ok = await c.control();
    if (ok.status !== 200) {
      unjudged.push(`the correct credential at the ${c.role} answered ${short(ok)}, so ${c.name} can't be judged there`);
      continue;
    }
    const r = await c.probe();
    const key = `${c.role}: ${c.name}`;
    answers[key] = short(r);
    if (transient(r)) pending(`${key} answered ${short(r)}`);
    if (r.status < 300) accepted.push(key);
  }
  if (accepted.length) fail(`accepted: ${accepted.join('; ')}`, { answers: JSON.stringify(answers).slice(0, 3000) });
  if (unjudged.length) pending(unjudged.join('; '));
}

assertion('cred.credential-wrong-space', async (ctx) => {
  const a = await readable(ctx);
  const b = await readable(ctx);
  await grade(
    ctx,
    roles(ctx).map((role) => ({
      name: "a credential for another of the owner's spaces",
      role,
      control: () => read(ctx, role, a.owner, a.space, a.sync),
      probe: () => read(ctx, role, a.owner, a.space, b.sync),
    })),
  );
});

/** A second harness key, for signatures that aren't the authority's. */
const otherKey = () => fromSecret('p256', new Uint8Array(randomBytes(32)));

assertion('cred.credential-wrong-issuer', async (ctx) => {
  const authority = await foreignAuthority(ctx, receiver());
  const a = await readable(ctx);
  const issuer = authorityOf(a.space);
  const header = { typ: CREDENTIAL_TYP, kid: '#atproto' };
  await grade(
    ctx,
    roles(ctx).flatMap((role) => [
      {
        name: `iss ${authority.did}, signed with its key`,
        role,
        control: () => read(ctx, role, a.owner, a.space, a.sync),
        probe: () => read(ctx, role, a.owner, a.space, forged(a.space, authority.key, header, { iss: authority.did })),
      },
      {
        name: `iss ${issuer}, signed with another key`,
        role,
        control: () => read(ctx, role, a.owner, a.space, a.sync),
        probe: () => read(ctx, role, a.owner, a.space, forged(a.space, otherKey(), header, { iss: issuer })),
      },
    ]),
  );
});

/** The owner's repo in a fresh space under the harness authority. */
async function foreignRepo(ctx: RunContext) {
  const authority = await foreignAuthority(ctx, receiver());
  const { owner } = await ownerSpace(ctx);
  const space = authority.space(SPACE_TYPE, ctx.revision);
  setupOk('createRecord into a space under the harness authority', await writes({ ctx, owner, space }).create(note('validated')));
  return { authority, owner, space };
}

const fromAuthority = (authority: ForeignAuthority, space: string, typ: string) =>
  forged(space, authority.key, { typ, kid: '#atproto' }, { iss: authority.did });

assertion('cred.credential-wrong-typ', async (ctx) => {
  const { authority, owner, space } = await foreignRepo(ctx);
  await grade(
    ctx,
    ['atproto-space-delegation+jwt', 'JWT'].map((typ) => ({
      name: `typ ${typ}`,
      role: 'repo-host' as const,
      control: () => read(ctx, 'repo-host', owner, space, fromAuthority(authority, space, CREDENTIAL_TYP)),
      probe: () => read(ctx, 'repo-host', owner, space, fromAuthority(authority, space, typ)),
    })),
  );
});

const revokeMethod = (ctx: RunContext) => (settled(ctx) ? 'com.atproto.space.notifyCredentialsRevoked' : 'com.atproto.space.notifyCredentialRevoked');

/** Service auth for `lxm`, as `iss`, signed with `key`. */
function serviceAuth(iss: string, key: KeyPair, aud: string, lxm: string) {
  const iat = Math.floor(Date.now() / 1000);
  return signJwt({ typ: 'JWT' }, { iss, aud, lxm, iat, exp: iat + 60, jti: hex(randomBytes(16)) }, key);
}

assertion('cred.revocation-requires-authority', async (ctx) => {
  const { authority, owner, space } = await foreignRepo(ctx);
  const other = await ForeignAuthority.ensure(ctx.plc, otherKey());
  const key = generate('p256');
  const c = authority.credential(space, key);
  const sync = new SpaceSync('', space, true);
  sync.adopt(c.token, key);
  const before = await read(ctx, 'repo-host', owner, space, sync);
  if (before.status !== 200) pending(`the harness authority's credential answered ${short(before)} before any revocation; cred.foreign-authority-accepted grades that`);
  const method = revokeMethod(ctx);
  const send = (token: string) =>
    http(xrpcUrl(owner.repoHost, method), { ...json({ space, credentials: [c.jti] }), headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` } });
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  for (const aud of [owner.did, `did:web:${new URL(owner.repoHost).host}`])
    for (const [name, token] of [
      [`service auth from ${other.did}`, serviceAuth(other.did, other.key, aud, method)],
      [`service auth naming ${authority.did}, signed with ${other.did}'s key`, serviceAuth(authority.did, other.key, aud, method)],
    ] as const) {
      const r = await send(token);
      answers[`${name}, aud ${aud}`] = short(r);
      if (transient(r)) pending(`${name} answered ${short(r)}`);
      if (r.status < 300) accepted.push(`${name}, aud ${aud}`);
    }
  const after = await read(ctx, 'repo-host', owner, space, sync);
  answers.readAfter = short(after);
  if (transient(after)) pending(`the read after the refused revocations answered ${short(after)}`);
  if (after.status !== 200) fail('a revocation that did not come from the space authority took effect: the credential no longer reads', { answers: JSON.stringify(answers).slice(0, 3000) });
  if (accepted.length) fail(`a revocation that did not come from the space authority was accepted: ${accepted.join('; ')}`, { answers: JSON.stringify(answers).slice(0, 3000) });
});
