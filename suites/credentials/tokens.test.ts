// The tokens themselves (#delegation-token, #space-credential,
// #access-control): what the PDS mints with getDelegationToken, what the
// space host issues from authorizeSpaceSync, and what the space host does
// with a delegation token it has already seen, one that expired, or one for
// another space.
//
// Delegation tokens come from the account's PDS with its session. When the
// PDS won't mint one for that session (0016 names OAuth; a password session
// is a legacy one it may refuse), the rows about the PDS's token pend. The
// space-host rows can use a token the harness signs itself when it made the
// account's identity, since any valid token will do there.

import { assertion, fail, pending, setup } from '../../harness/assert.ts';
import { Resolver } from '../../harness/actors/identity.ts';
import { verificationKey } from '../../harness/actors/plc.ts';
import { authorityOf, sameSpace, SpaceSync } from '../../harness/actors/space-sync.ts';
import type { Account } from '../../harness/adapter.ts';
import type { RunContext } from '../../harness/context.ts';
import { decodeJwt, type Jwt, verifyJwt } from '../../harness/crypto/jwt.ts';
import { didKey } from '../../harness/crypto/keys.ts';
import type { HttpResponse } from '../../harness/http.ts';
import { memberAccount, ownerSpace, settled, xrpcUrl } from '../fixtures.ts';
import { freshRepo, type Repo } from '../repo.ts';
import { publicSpace, setupOk, short, spaceHost, transient } from '../sync.ts';
import { delegationToken } from './delegation-token.ts';

interface Minted {
  token: string;
  jwt: Jwt;
  /** Where it came from: the PDS's getDelegationToken, or the harness's own signature. */
  source: 'pds' | 'harness';
}

/** getDelegationToken for `space` with `account`'s session; undefined with the answer when there's none. */
async function fromPds(account: Account, space: string): Promise<{ minted?: Minted; answer: HttpResponse }> {
  const r = await account.auth.request('GET', xrpcUrl(account.repoHost, 'com.atproto.space.getDelegationToken', { space }));
  if (r.status !== 200 || typeof r.body?.token !== 'string') return { answer: r };
  try {
    return { minted: { token: r.body.token, jwt: decodeJwt(r.body.token), source: 'pds' }, answer: r };
  } catch (e) {
    return fail(`getDelegationToken returned a token that isn't a JWT: ${(e as Error).message}`, { answer: short(r) });
  }
}

/** A PDS token for a row about the PDS's token: none pends. */
async function pdsToken(account: Account, space: string): Promise<Minted> {
  const { minted, answer } = await fromPds(account, space);
  if (transient(answer)) pending(`getDelegationToken answered ${short(answer)}`);
  return minted ?? pending(`getDelegationToken with the account's ${account.auth.mode} session answered ${short(answer)}`);
}

/** Any valid token for `account` on `space`, for the space-host rows: the PDS's, else the harness's own when it holds the key. */
async function anyToken(account: Account, space: string): Promise<Minted> {
  const { minted, answer } = await fromPds(account, space);
  if (minted) return minted;
  if (account.keys) {
    const token = delegationToken(account, space, account.keys.signing);
    return { token, jwt: decodeJwt(token), source: 'harness' };
  }
  return pending(`getDelegationToken with the account's ${account.auth.mode} session answered ${short(answer)}, and the harness doesn't hold the account's key`);
}

/** The #atproto key of `did`, from its DID document (setup). */
async function signingKey(ctx: RunContext, did: string) {
  const doc = await setup(`resolve ${did}`, () => new Resolver(ctx.plc).resolve(did, true));
  return verificationKey(doc, 'atproto') ?? pending(`${did}'s DID document lists no #atproto key`);
}

/** A private memberspace space owned by the fixture owner, with the member on its list as a reader. */
async function privateSpace(ctx: RunContext): Promise<Repo & { member: Account }> {
  const repo = await freshRepo(ctx);
  const member = await memberAccount(ctx);
  const { owner, space } = repo;
  const [nsid, body] = settled(ctx)
    ? ['com.atproto.memberspace.putMembers', { space, members: [{ did: member.did, read: true, write: false }] }]
    : ['com.atproto.memberspace.putMember', { space, did: member.did, read: true, write: false }];
  setupOk(nsid.split('.').pop()!, await owner.auth.request('POST', xrpcUrl(owner.repoHost, nsid), body));
  return { ...repo, member };
}

/** authorizeSpaceSync (2026-10-29: getSpaceCredential) for `space` with `token`, from a new SpaceSync each time. */
async function authorizeWith(ctx: RunContext, repo: Repo, token?: string): Promise<{ sync: SpaceSync; r: HttpResponse }> {
  const sync = new SpaceSync(await spaceHost(ctx, repo.space, repo.owner), repo.space, settled(ctx));
  return { sync, r: await sync.authorize(token ? { delegationToken: token } : {}) };
}

const issued = (r: HttpResponse) => r.status === 200 && typeof r.body?.credential === 'string';

/** A credential for a publicRead space, decoded, and the key it was asked for. */
async function credential(ctx: RunContext) {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const { sync, r } = await authorizeWith(ctx, repo);
  if (transient(r)) pending(`authorizeSpaceSync answered ${short(r)}`);
  if (!issued(r)) fail(`authorizeSpaceSync for a publicRead space answered ${short(r)}`, { answer: short(r) });
  let jwt: Jwt;
  try {
    jwt = decodeJwt(sync.credential!);
  } catch (e) {
    return fail(`the credential isn't a JWT: ${(e as Error).message}`, { credential: sync.credential!.slice(0, 500) });
  }
  return { repo, sync, jwt };
}

const claims = (jwt: Jwt) => JSON.stringify({ header: jwt.header, payload: jwt.payload }).slice(0, 1500);

assertion('cred.credential-shape', async (ctx) => {
  const { repo, sync, jwt } = await credential(ctx);
  const { header: h, payload: p } = jwt;
  const evidence = { claims: claims(jwt) };
  const authority = authorityOf(repo.space);
  if (h.typ !== 'atproto-space-credential+jwt') fail(`typ is ${JSON.stringify(h.typ)}, not atproto-space-credential+jwt`, evidence);
  if (h.kid !== '#atproto') fail(`kid is ${JSON.stringify(h.kid)}, not #atproto`, evidence);
  if (p.iss !== authority) fail(`iss is ${JSON.stringify(p.iss)}, not the space authority ${authority}`, evidence);
  if (!sameSpace(p.sub, repo.space)) fail(`sub is ${JSON.stringify(p.sub)}, not the space ${repo.space}`, evidence);
  const cnf = p.cnf as { kid?: unknown } | undefined;
  if (cnf?.kid !== didKey(sync.key)) fail(`cnf.kid is ${JSON.stringify(cnf?.kid)}, not the key the harness sent (${didKey(sync.key)})`, evidence);
  if (typeof p.jti !== 'string' || !p.jti) fail('there is no jti', evidence);
  if ('aud' in p) fail(`the credential carries aud ${JSON.stringify(p.aud)}; a space credential has none`, evidence);
  const life = Number(p.exp) - Number(p.iat);
  if (!(life > 0 && life <= 3600)) fail(`exp minus iat is ${life} s, not within (0, 3600]`, evidence);
  const key = await signingKey(ctx, authority);
  if (!verifyJwt(jwt, key)) fail(`the credential doesn't verify against ${authority}'s #atproto key`, { ...evidence, key: didKey(key) });
});

assertion('cred.credential-lifetime-default', async (ctx) => {
  const { jwt } = await credential(ctx);
  const life = Number(jwt.payload.exp) - Number(jwt.payload.iat);
  if (life !== 600) fail(`exp minus iat is ${life} s, not the default 600`, { claims: claims(jwt) });
});

assertion('cred.delegation-token-shape', async (ctx) => {
  const { owner, space } = await ownerSpace(ctx);
  const { jwt } = await pdsToken(owner, space);
  const { header: h, payload: p } = jwt;
  const evidence = { claims: claims(jwt) };
  if (h.typ !== 'atproto-space-delegation+jwt') fail(`typ is ${JSON.stringify(h.typ)}, not atproto-space-delegation+jwt`, evidence);
  if (h.kid !== '#atproto') fail(`kid is ${JSON.stringify(h.kid)}, not #atproto`, evidence);
  if (p.iss !== owner.did) fail(`iss is ${JSON.stringify(p.iss)}, not the user ${owner.did}`, evidence);
  if (!sameSpace(p.sub, space)) fail(`sub is ${JSON.stringify(p.sub)}, not the space ${space}`, evidence);
  const aud = `${authorityOf(space)}#atproto_pds`;
  if (p.aud !== aud) fail(`aud is ${JSON.stringify(p.aud)}, not ${aud}`, evidence);
  if (typeof p.jti !== 'string' || !p.jti) fail('there is no jti', evidence);
  if ('lxm' in p) fail(`the token carries lxm ${JSON.stringify(p.lxm)}; a delegation token has none`, evidence);
});

assertion('cred.delegation-token-lifetime', async (ctx) => {
  const { owner, space } = await ownerSpace(ctx);
  const { jwt } = await pdsToken(owner, space);
  const life = Number(jwt.payload.exp) - Number(jwt.payload.iat);
  if (life !== 60) fail(`exp minus iat is ${life} s, not the default 60`, { claims: claims(jwt) });
});

assertion('cred.delegation-token-verifiable', async (ctx) => {
  const { owner, space } = await ownerSpace(ctx);
  const { jwt } = await pdsToken(owner, space);
  const key = await signingKey(ctx, owner.did);
  if (!verifyJwt(jwt, key)) fail(`the token doesn't verify against ${owner.did}'s #atproto key`, { claims: claims(jwt), key: didKey(key) });
});

assertion('cred.delegation-token-single-use', async (ctx) => {
  const repo = await privateSpace(ctx);
  const t = await anyToken(repo.member, repo.space);
  const first = await authorizeWith(ctx, repo, t.token);
  if (!issued(first.r)) pending(`the member's first use of its token answered ${short(first.r)}; policy.member-read-gate grades that`);
  const second = await authorizeWith(ctx, repo, t.token);
  if (transient(second.r)) pending(`the second use answered ${short(second.r)}`);
  const fresh = await anyToken(repo.member, repo.space);
  const after = await authorizeWith(ctx, repo, fresh.token);
  if (!issued(after.r)) pending(`a fresh token for the member answered ${short(after.r)} after the reuse, so a refusal can't be told from host state`);
  if (second.r.status < 300) fail('the space host issued a second credential for a delegation token it had already accepted', { source: t.source, first: short(first.r), second: short(second.r) });
});

/** How long past exp the harness waits before presenting an unused token. */
const PAST_EXP_MS = 5_000;

assertion(
  'cred.delegation-token-expired',
  async (ctx) => {
    const repo = await privateSpace(ctx);
    const t = await anyToken(repo.member, repo.space);
    const wait = Number(t.jwt.payload.exp) * 1000 - Date.now() + PAST_EXP_MS;
    if (!(wait > 0) || wait > 80_000) pending(`the token's exp leaves ${Math.round(wait / 1000)} s to wait, outside the harness's 80-second window`);
    await new Promise((res) => setTimeout(res, wait));
    const late = await authorizeWith(ctx, repo, t.token);
    if (transient(late.r)) pending(`the expired token answered ${short(late.r)}`);
    const fresh = await anyToken(repo.member, repo.space);
    const after = await authorizeWith(ctx, repo, fresh.token);
    if (!issued(after.r)) pending(`a fresh token for the member answered ${short(after.r)}, so the refusal can't be told from the member's access`);
    if (late.r.status < 300) fail(`the space host issued a credential for a delegation token ${PAST_EXP_MS / 1000} s past its exp`, { source: t.source, exp: String(t.jwt.payload.exp), answer: short(late.r) });
  },
  { timeoutMs: 120_000 },
);

assertion('cred.delegation-token-bound-to-space', async (ctx) => {
  const a = await privateSpace(ctx);
  const member = a.member;
  const b = await privateSpace(ctx);
  const forA = await anyToken(member, a.space);
  const r = await authorizeWith(ctx, b, forA.token);
  if (transient(r.r)) pending(`the token for another space answered ${short(r.r)}`);
  const forB = await anyToken(member, b.space);
  const control = await authorizeWith(ctx, b, forB.token);
  if (!issued(control.r)) pending(`the member's own token for the space answered ${short(control.r)}; policy.member-read-gate grades that`);
  if (r.r.status < 300) fail("the space host issued a credential for a delegation token whose sub is another space the member reads", { source: forA.source, sub: String(forA.jwt.payload.sub), space: b.space, answer: short(r.r) });
});

assertion('cred.extra-assertion-not-rejected', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const bare = await authorizeWith(ctx, repo);
  if (!issued(bare.r)) pending(`authorizeSpaceSync for a publicRead space with no token answered ${short(bare.r)}; policy.public-read grades that`);
  const t = await anyToken(owner, repo.space);
  const r = await authorizeWith(ctx, repo, t.token);
  if (transient(r.r)) pending(`authorizeSpaceSync with the token answered ${short(r.r)}`);
  if (!issued(r.r)) fail('a publicRead space refused a credential because the request carried a valid delegation token it does not require', { source: t.source, answer: short(r.r) });
});
