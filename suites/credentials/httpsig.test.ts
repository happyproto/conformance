// Presenting a space credential (#presenting-a-space-credential,
// #credential-key-binding). The harness holds a credential for a publicRead
// space on the host under test and presents it in each way the text accepts
// or refuses, at each role the row and the implementation share:
//
//   repo-host   getLatestCommit for the owner's repo (with a MAC request,
//               as a credential read makes one), audience the repo DID
//   space-host  listWriters, audience the space authority
//
// The well-formed presentation is the control, before and after the
// variants. An endpoint whose control isn't answered 200 is left out, and the
// row pends unless another endpoint gets it wrong. A variant the host must
// refuse fails on a 2xx; one it must accept fails on any refusal. 429 and
// 5xx pend.

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { credentialed, credentialSyncer, foreignAuthority, publicSpace, setupOk, short, transient, useReceiver } from '../sync.ts';
import { SpaceSync } from '../../harness/actors/space-sync.ts';
import { Syncer } from '../../harness/actors/syncer.ts';
import type { RunContext } from '../../harness/context.ts';
import type { Role } from '../../harness/catalogue.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { presentCredential, type PresentOptions } from '../../harness/crypto/httpsig.ts';
import { didKey, generate } from '../../harness/crypto/keys.ts';
import { http, type HttpResponse } from '../../harness/http.ts';
import { memberAccount, ownerSpace, settled, slow, SLOW_PENDING, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { note, setupWrites, writes } from '../repo.ts';

const receiver = useReceiver();

type Headers = Record<string, string>;

interface Endpoint {
  role: 'repo-host' | 'space-host';
  audience: string;
  call: (headers: Headers) => Promise<HttpResponse>;
}

interface Bench {
  sync: SpaceSync;
  endpoints: Endpoint[];
}

let bench: Promise<Bench> | undefined;

/** One publicRead space with a record, a credential for it, and the endpoints the run's implementation serves. */
function benchFor(ctx: RunContext, roles: readonly Role[]): Promise<Bench> {
  bench ??= (async () => {
    const { owner } = await ownerSpace(ctx);
    const repo = await publicSpace(ctx, owner);
    await setupWrites(repo).put('presented', note('presented'));
    const { sync } = await credentialed(repo);
    const { target } = await credentialSyncer(ctx, sync, owner);
    const repoHost: Endpoint = {
      role: 'repo-host',
      audience: owner.did,
      call: async (headers) => (await new Syncer((url, h) => http(url, { headers: { ...h, ...headers } }), { macsig: settled(ctx) }).commit(target)).response,
    };
    const method = settled(ctx) ? 'com.atproto.space.listWriters' : 'com.atproto.space.listRepos';
    const spaceHost: Endpoint = {
      role: 'space-host',
      audience: sync.authority,
      call: (headers) => http(xrpcUrl(sync.host, method, { space: sync.space }), { headers }),
    };
    return { sync, endpoints: [repoHost, spaceHost] };
  })();
  return bench.then((b) => ({ ...b, endpoints: b.endpoints.filter((e) => roles.includes(e.role) && ctx.manifest.roles.includes(e.role)) }));
}

const present = (b: Bench, e: Endpoint, o: PresentOptions = {}) => presentCredential(b.sync.credential!, e.audience, b.sync.key, o);

interface Variant {
  name: string;
  headers: (b: Bench, e: Endpoint) => Headers;
}

/** The endpoints whose well-formed presentation is answered 200, and why the others aren't. */
async function control(b: Bench, endpoints: Endpoint[], when: string) {
  const usable: Endpoint[] = [];
  const unusable: string[] = [];
  for (const e of endpoints) {
    const r = await e.call(present(b, e));
    if (r.status === 200) usable.push(e);
    else unusable.push(`the well-formed presentation at the ${e.role} answered ${short(r)} ${when}`);
  }
  return { usable, unusable };
}

/** Run each variant at each usable endpoint, expecting a refusal or a 200, then grade them together. */
async function grade(ctx: RunContext, roles: readonly Role[], expect: 'refused' | 'accepted', variants: Variant[]) {
  const b = await benchFor(ctx, roles);
  if (!b.endpoints.length) pending('the implementation serves none of the roles this row grades');
  const before = await control(b, b.endpoints, 'before the variants');
  if (!before.usable.length) pending(`${before.unusable.join('; ')}, so the variants can't be judged`);
  const answers: Record<string, string> = {};
  const wrong: string[] = [];
  for (const e of before.usable)
    for (const v of variants) {
      const r = await e.call(v.headers(b, e));
      const key = `${e.role}: ${v.name}`;
      answers[key] = short(r);
      if (transient(r)) pending(`${key} answered ${short(r)}`);
      if (expect === 'refused' ? r.status < 300 : r.status !== 200) wrong.push(key);
    }
  const after = await control(b, before.usable, 'after the variants');
  if (after.unusable.length) pending(`${after.unusable.join('; ')}, so the variants can't be judged`);
  if (wrong.length)
    fail(`${expect === 'refused' ? 'accepted' : 'refused'}: ${wrong.join('; ')}`, { answers: JSON.stringify(answers).slice(0, 3000) });
  if (before.unusable.length) pending(`${before.unusable.join('; ')}; the variants were answered as expected at the ${before.usable.map((e) => e.role).join(' and ')}`);
}

const ROLES: readonly Role[] = ['repo-host', 'space-host'];

const without = (h: Headers, ...names: string[]) => Object.fromEntries(Object.entries(h).filter(([k]) => !names.includes(k)));

assertion('cred.httpsig-no-signature', (ctx) =>
  grade(ctx, ROLES, 'refused', [
    { name: 'no Signature or Signature-Input', headers: (b, e) => present(b, e, { omitSignature: true }) },
    { name: 'no Signature', headers: (b, e) => without(present(b, e), 'signature') },
    { name: 'no Signature-Input', headers: (b, e) => without(present(b, e), 'signature-input') },
    { name: 'no Atproto-Space-Audience', headers: (b, e) => without(present(b, e), 'atproto-space-audience') },
  ]),
);

assertion('cred.httpsig-wrong-components', (ctx) =>
  grade(ctx, ROLES, 'refused', [
    { name: 'only ("authorization")', headers: (b, e) => present(b, e, { components: ['authorization'] }) },
    { name: 'the two components in the other order', headers: (b, e) => present(b, e, { components: ['atproto-space-audience', 'authorization'] }) },
  ]),
);

/** Two signatures, both tagged atproto-space-credential and both valid, under two labels. */
function twoTagged(b: Bench, e: Endpoint): Headers {
  const one = present(b, e, { label: 'a' });
  const two = present(b, e, { label: 'b' });
  return { ...one, 'signature-input': `${one['signature-input']}, ${two['signature-input']}`, signature: `${one.signature}, ${two.signature}` };
}

assertion('cred.httpsig-wrong-tag', (ctx) =>
  grade(ctx, ROLES, 'refused', [
    { name: 'tag "atproto-space-commit"', headers: (b, e) => present(b, e, { tag: 'atproto-space-commit' }) },
    { name: 'two signatures tagged atproto-space-credential', headers: twoTagged },
  ]),
);

assertion('cred.httpsig-wrong-audience', async (ctx) => {
  const other = (await memberAccount(ctx)).did;
  return grade(ctx, ROLES, 'refused', [
    { name: `audience ${other}, signed as sent`, headers: (b, e) => presentCredential(b.sync.credential!, other, b.sync.key) },
    { name: 'the right audience sent, another signed', headers: (b, e) => present(b, e, { signedAudience: other }) },
  ]);
});

assertion('cred.httpsig-non-p256-key', (ctx) =>
  grade(ctx, ROLES, 'refused', [{ name: 'signed by a P-256 key other than cnf.kid', headers: (b, e) => present(b, e, { signer: generate('p256') }) }]),
);

assertion('cred.httpsig-high-s-accepted', (ctx) => grade(ctx, ROLES, 'accepted', [{ name: 'a high-S signature', headers: (b, e) => present(b, e, { highS: true }) }]));

assertion('cred.scheme-case-insensitive', (ctx) =>
  grade(ctx, ROLES, 'accepted', [
    { name: 'scheme atproto-space-credential', headers: (b, e) => present(b, e, { scheme: 'atproto-space-credential' }) },
    { name: 'scheme ATPROTO-SPACE-CREDENTIAL', headers: (b, e) => present(b, e, { scheme: 'ATPROTO-SPACE-CREDENTIAL' }) },
  ]),
);

assertion('cred.reuse-allowed', async (ctx) => {
  const signed = new Map<string, Headers>();
  const once = (b: Bench, e: Endpoint) => {
    const h = signed.get(e.role) ?? present(b, e);
    signed.set(e.role, h);
    return h;
  };
  return grade(ctx, ROLES, 'accepted', [
    { name: 'one signature, first use', headers: once },
    { name: 'the same signature again', headers: once },
    { name: 'the same signature a third time', headers: once },
  ]);
});

assertion('cred.httpsig-alg', (ctx) =>
  grade(ctx, ROLES, 'refused', [
    { name: 'alg="ecdsa-p384-sha384"', headers: (b, e) => present(b, e, { extraParams: ';alg="ecdsa-p384-sha384"' }) },
    { name: 'alg="hmac-sha256"', headers: (b, e) => present(b, e, { extraParams: ';alg="hmac-sha256"' }) },
  ]).then(() => grade(ctx, ROLES, 'accepted', [{ name: 'alg="ecdsa-p256-sha256"', headers: (b, e) => present(b, e, { extraParams: ';alg="ecdsa-p256-sha256"' }) }])),
);

assertion('cred.httpsig-keyid-mismatch', (ctx) =>
  grade(ctx, ROLES, 'refused', [
    { name: 'keyid another P-256 did:key', headers: (b, e) => present(b, e, { extraParams: `;keyid="${didKey(generate('p256'))}"` }) },
  ]).then(() => grade(ctx, ROLES, 'accepted', [{ name: 'keyid cnf.kid', headers: (b, e) => present(b, e, { extraParams: `;keyid="${didKey(b.sync.key)}"` }) }])),
);

assertion('cred.httpsig-tag-not-label', (ctx) =>
  grade(ctx, ROLES, 'accepted', [
    { name: 'label "relabeled"', headers: (b, e) => present(b, e, { label: 'relabeled' }) },
    { name: 'label "sig1"', headers: (b, e) => present(b, e, { label: 'sig1' }) },
  ]),
);

assertion('cred.httpsig-extra-params-ignored', (ctx) =>
  grade(ctx, ROLES, 'accepted', [
    { name: 'with created', headers: (b, e) => present(b, e, { extraParams: `;created=${Math.floor(Date.now() / 1000)}` }) },
    { name: 'with nonce', headers: (b, e) => present(b, e, { extraParams: `;nonce="${hex(randomBytes(8))}"` }) },
  ]),
);

/** Past any clock-skew allowance a host might give. */
const EXPIRED_FOR_SEC = 600;

/**
 * Expired credentials. At the repo host the harness authority mints one that
 * expired ten minutes ago, for a space under it the owner wrote in
 * (implementations that serve foreign authorities). At the space host the
 * host's own credential is waited out, which runs only with --slow.
 */
assertion(
  'cred.httpsig-expired',
  async (ctx) => {
    const foreign = (ctx.manifest.capabilities as { repo_host?: { foreign_authorities?: boolean } }).repo_host?.foreign_authorities;
    const repoHost = ctx.manifest.roles.includes('repo-host') && foreign;
    const spaceHostRole = ctx.manifest.roles.includes('space-host');
    if (!repoHost && !(spaceHostRole && slow())) pending(spaceHostRole ? SLOW_PENDING : 'the repo host serves no foreign authorities, so the harness has no expired credential to present');
    if (repoHost) {
      const authority = await foreignAuthority(ctx, receiver());
      const { owner } = await ownerSpace(ctx);
      const space = authority.space(SPACE_TYPE, ctx.revision);
      setupOk('createRecord into a space under the harness authority', await writes({ ctx, owner, space }).create(note('expiring')));
      const minted = (iat: number) => {
        const key = generate('p256');
        const sync = new SpaceSync('', space, true);
        sync.adopt(authority.credential(space, key, { iat }).token, key);
        return sync;
      };
      const now = Math.floor(Date.now() / 1000);
      const read = async (sync: SpaceSync) => {
        const { syncer, target } = await credentialSyncer(ctx, sync, owner);
        return (await syncer.commit(target)).response;
      };
      const live = await read(minted(now));
      if (live.status !== 200) pending(`the harness authority's live credential answered ${short(live)} at the repo host; cred.foreign-authority-accepted grades that`);
      const expired = minted(now - EXPIRED_FOR_SEC - 600);
      const r = await read(expired);
      if (transient(r)) pending(`the expired credential at the repo host answered ${short(r)}`);
      if (r.status < 300) fail(`the repo host accepted a credential that expired ${EXPIRED_FOR_SEC} s earlier`, { answer: short(r), exp: String(expired.claims()?.exp) });
    }
    if (!slow() || !spaceHostRole) return;
    const b = await benchFor(ctx, ['space-host']);
    const e = b.endpoints[0];
    const exp = Number(b.sync.claims()?.exp) * 1000;
    const wait = exp - Date.now() + 5_000;
    if (!(wait > 0) || wait > 11 * 60_000) pending(`the credential's exp leaves ${Math.round(wait / 1000)} s to wait, outside the harness's 11-minute window`);
    await new Promise((res) => setTimeout(res, wait));
    const r = await e.call(present(b, e));
    if (transient(r)) pending(`the expired credential at the space host answered ${short(r)}`);
    if (r.status < 300) fail('the space host accepted its own credential after it expired', { answer: short(r), exp: String(b.sync.claims()?.exp) });
  },
  { timeoutMs: slow() ? 14 * 60_000 : undefined },
);
