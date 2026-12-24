// The baseline policies (#space-policy, #baseline-policies, #memberspace,
// #publishing-to-readers): which a PDS accepts, who each one lets read and
// whose writes it tracks, and how the config changes and is published.
//
// Member methods are the run revision's (putMember and removeMember at
// 2026-10-29; putMembers and removeMembers from 2026-11-12), and so is the
// credential request (getSpaceCredential, then authorizeSpaceSync).

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { MANAGING_APP_SERVICE } from '../../harness/actors/identity.ts';
import { authorityOf, latestByRepo, SpaceSync, type WriterSet } from '../../harness/actors/space-sync.ts';
import type { Account, Policy } from '../../harness/adapter.ts';
import type { RunContext } from '../../harness/context.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { http, type HttpResponse } from '../../harness/http.ts';
import { memberAccount, ownerSpace, settled, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { note, type Repo, writes } from '../repo.ts';
import { commitOf, setupOk, short, spaceHost, transient, until } from '../sync.ts';
import { tokenFor } from '../credentials/delegation-token.ts';

const MEMBERSPACE = 'com.atproto.memberspace.policy';
const UNKNOWN_POLICY = 'com.example.conformance.unknownPolicy';


const createSpace = (owner: Account, policy: Policy, skey = hex(randomBytes(6))) =>
  owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.createSpace'), { spaceType: SPACE_TYPE, skey, policy });

const updateSpace = (owner: Account, space: string, policy: Policy) => owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.updateSpace'), { space, policy });

const getSpace = (account: Account, space: string) => account.auth.request('GET', xrpcUrl(account.repoHost, 'com.atproto.space.getSpace', { space }));

/** A new space as setup, through the adapter. */
async function space(ctx: RunContext, policy: Policy): Promise<Repo> {
  const { owner } = await ownerSpace(ctx);
  return { ctx, owner, space: await ctx.adapter.createSpace(ctx, owner, SPACE_TYPE, policy) };
}

/** The member list methods, as the space owner, in the run revision's shape. */
function memberList(repo: Repo) {
  const { ctx, owner, space } = repo;
  const post = (nsid: string, body: Record<string, unknown>) => owner.auth.request('POST', xrpcUrl(owner.repoHost, nsid), { space, ...body });
  return {
    put: (did: string, read: boolean, write: boolean) =>
      settled(ctx) ? post('com.atproto.memberspace.putMembers', { members: [{ did, read, write }] }) : post('com.atproto.memberspace.putMember', { did, read, write }),
    remove: (did: string) => (settled(ctx) ? post('com.atproto.memberspace.removeMembers', { dids: [did] }) : post('com.atproto.memberspace.removeMember', { did })),
    list: (as: Account = owner) => as.auth.request('GET', xrpcUrl(as.repoHost, 'com.atproto.memberspace.listMembers', { space })),
  };
}

/** A lexicon error: a 4xx whose body names `name`, with a string message if any. */
function expectError(r: HttpResponse, name: string, what: string) {
  const evidence = { answer: short(r) };
  if (transient(r)) pending(`${what} answered ${short(r)}`);
  if (r.status < 400 || r.status >= 500) fail(`${what} answered ${r.status}, not a 4xx`, evidence);
  if (r.body?.error !== name) fail(`${what} answered ${JSON.stringify(r.body?.error ?? null)}, not ${name}`, evidence);
  if (r.body.message !== undefined && typeof r.body.message !== 'string') fail(`the ${name} body has a message that is not a string`, evidence);
}

/** A credential request for `repo.space`, with `account`'s delegation token when given. */
async function authorize(repo: Repo, account?: Account) {
  const host = await spaceHost(repo.ctx, repo.space, repo.owner);
  const sync = new SpaceSync(host, repo.space, settled(repo.ctx));
  if (!account) return { sync, r: await sync.authorize({}) };
  const { token, answer } = await tokenFor(account, repo.space);
  if (!token) pending(`getDelegationToken for ${account.handle} answered ${short(answer)}, and the harness doesn't hold its key`);
  return { sync, r: await sync.authorize({ delegationToken: token }) };
}

const issued = (r: HttpResponse) => r.status === 200 && typeof r.body?.credential === 'string';

/** The writer set read with `sync`'s credential, polled until `done`; a failed listing pends (writers.list-repos grades it). */
async function writerSet(sync: SpaceSync, done: (ws: WriterSet) => boolean, ms = 10_000) {
  const ws = await until(() => sync.writers(), (w) => !!w.error || done(w), ms);
  if (ws.error) pending(`the writer set answered ${short(ws.error)}; writers.list-repos grades that`);
  return ws;
}

const tracked = (ws: WriterSet, did: string) => !!latestByRepo(ws.writers).get(did)?.present;

assertion('policy.baseline-supported', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const answers: Record<string, string> = {};
  const refused: string[] = [];
  for (const policy of [{ $type: 'com.atproto.personalspace.policy' }, { $type: MEMBERSPACE }, { $type: 'com.atproto.managedspace.policy', managingApp: MANAGING_APP_SERVICE }]) {
    const r = await createSpace(owner, policy);
    answers[policy.$type] = short(r);
    if (transient(r)) pending(`createSpace with ${policy.$type} answered ${short(r)}`);
    if (r.status !== 200) refused.push(policy.$type);
  }
  if (refused.length) fail(`createSpace refused ${refused.join(', ')}`, { answers: JSON.stringify(answers) });
});

assertion('policy.unsupported-policy-error', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  expectError(await createSpace(owner, { $type: UNKNOWN_POLICY }), 'UnsupportedPolicy', `createSpace with policy ${UNKNOWN_POLICY}`);
  const repo = await space(ctx, { $type: MEMBERSPACE });
  expectError(await updateSpace(owner, repo.space, { $type: UNKNOWN_POLICY }), 'UnsupportedPolicy', `updateSpace to policy ${UNKNOWN_POLICY}`);
});

assertion('xrpc.error.UnsupportedPolicy', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  expectError(await createSpace(owner, { $type: UNKNOWN_POLICY }), 'UnsupportedPolicy', `createSpace with policy ${UNKNOWN_POLICY}`);
});

assertion('xrpc.error.SpaceNotFound', async (ctx) => {
  const { owner, space: known } = await ownerSpace(ctx);
  const missing = known.replace(/[^/]+$/, hex(randomBytes(6)));
  expectError(await getSpace(owner, missing), 'SpaceNotFound', 'getSpace for a space that was never created');
});

assertion('xrpc.error.PolicyMismatch', async (ctx) => {
  const repo = await space(ctx, { $type: 'com.atproto.managedspace.policy', managingApp: MANAGING_APP_SERVICE });
  const member = await memberAccount(ctx);
  expectError(await memberList(repo).put(member.did, true, false), 'PolicyMismatch', `${settled(ctx) ? 'putMembers' : 'putMember'} on a managedspace space`);
});

/** listMembers as the owner, as a list of DIDs; a refusal pends (policy.member-methods grades it). */
async function listed(repo: Repo) {
  const r = await memberList(repo).list();
  if (r.status !== 200) pending(`listMembers answered ${short(r)}; policy.member-methods grades that`);
  return (r.body.members ?? []) as { did: string; read?: boolean; write?: boolean }[];
}

assertion('policy.type-change-discards-state', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE });
  const member = await memberAccount(ctx);
  setupOk('add a member', await memberList(repo).put(member.did, true, true));
  if (!(await listed(repo)).some((m) => m.did === member.did)) pending("the member list doesn't show the member it was given; policy.member-methods grades that");
  setupOk('updateSpace to managedspace', await updateSpace(repo.owner, repo.space, { $type: 'com.atproto.managedspace.policy', managingApp: MANAGING_APP_SERVICE }));
  setupOk('updateSpace back to memberspace', await updateSpace(repo.owner, repo.space, { $type: MEMBERSPACE }));
  const after = await listed(repo);
  if (after.length) fail('after a change to managedspace and back, the memberspace member list came back', { members: JSON.stringify(after) });
});

const POLICY_COLLECTION = 'com.atproto.space.policy';
const MEMBER_COLLECTION = 'com.atproto.memberspace.member';

/** A record in the space authority's repo, read as the owner: its value, or undefined when absent. */
async function authorityRecord(repo: Repo, collection: string, rkey: string) {
  const r = await repo.owner.auth.request(
    'GET',
    xrpcUrl(repo.owner.repoHost, 'com.atproto.space.getRecord', { space: repo.space, repo: authorityOf(repo.space), collection, rkey }),
  );
  if (r.status === 200) return r.body?.value as Record<string, unknown> | undefined;
  if (transient(r) || r.status === 401 || r.status === 403) pending(`getRecord ${collection}/${rkey} in the authority's repo answered ${short(r)}`);
  return undefined;
}

/** A memberspace space with both publish flags and the member on its list. */
async function published(ctx: RunContext) {
  const policy = { $type: MEMBERSPACE, publicRead: true, publishPolicy: true, publishMembers: true };
  const repo = await space(ctx, policy);
  const member = await memberAccount(ctx);
  setupOk('add a member', await memberList(repo).put(member.did, true, false));
  return { repo, member, policy };
}

assertion('policy.publish-records', async (ctx) => {
  const { repo, member, policy } = await published(ctx);
  const evidence: Record<string, string> = {};
  const p1 = await until(() => authorityRecord(repo, POLICY_COLLECTION, 'self'), (v) => !!v, 10_000);
  evidence.policy = JSON.stringify(p1 ?? null);
  if (!p1) fail(`no ${POLICY_COLLECTION}/self record in the authority's repo with publishPolicy set`, evidence);
  if ((p1!.policy as Policy | undefined)?.publicRead !== true) fail(`the published policy doesn't match the space's`, evidence);
  const m1 = await until(() => authorityRecord(repo, MEMBER_COLLECTION, member.did), (v) => !!v, 10_000);
  evidence.member = JSON.stringify(m1 ?? null);
  if (!m1) fail(`no ${MEMBER_COLLECTION}/${member.did} record in the authority's repo with publishMembers set`, evidence);
  if (m1!.read !== true || m1!.write !== false) fail(`the published member record is read ${String(m1!.read)}, write ${String(m1!.write)}, not true, false`, evidence);
  setupOk('updateSpace with publicWrite', await updateSpace(repo.owner, repo.space, { ...policy, publicWrite: true }));
  setupOk('change the member to write true', await memberList(repo).put(member.did, true, true));
  const p2 = await until(() => authorityRecord(repo, POLICY_COLLECTION, 'self'), (v) => (v?.policy as Policy | undefined)?.publicWrite === true, 10_000);
  const m2 = await until(() => authorityRecord(repo, MEMBER_COLLECTION, member.did), (v) => v?.write === true, 10_000);
  evidence.policyAfter = JSON.stringify(p2 ?? null);
  evidence.memberAfter = JSON.stringify(m2 ?? null);
  if ((p2?.policy as Policy | undefined)?.publicWrite !== true) fail('the published policy record did not follow updateSpace', evidence);
  if (m2?.write !== true) fail('the published member record did not follow the member list', evidence);
  setupOk('remove the member', await memberList(repo).remove(member.did));
  const m3 = await until(() => authorityRecord(repo, MEMBER_COLLECTION, member.did), (v) => !v, 10_000);
  if (m3) fail('the published member record stayed after the member was removed', { ...evidence, memberRemoved: JSON.stringify(m3) });
});

assertion('policy.publish-records-protected', async (ctx) => {
  const { repo, member } = await published(ctx);
  if (authorityOf(repo.space) !== repo.owner.did) pending("the space's authority isn't the owner's account, so the owner has no authority repo to write the records into");
  if (!(await until(() => authorityRecord(repo, POLICY_COLLECTION, 'self'), (v) => !!v, 10_000))) pending('the policy record was never published; policy.publish-records grades that');
  const w = writes(repo);
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  for (const [name, call] of [
    [`createRecord ${MEMBER_COLLECTION}`, () => w.create({ $type: MEMBER_COLLECTION, read: true, write: true }, 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa', MEMBER_COLLECTION)],
    [`putRecord ${MEMBER_COLLECTION}/${member.did}`, () => w.put(member.did, { $type: MEMBER_COLLECTION, read: true, write: true }, MEMBER_COLLECTION)],
    [`putRecord ${POLICY_COLLECTION}/self`, () => w.put('self', { $type: POLICY_COLLECTION, policy: { $type: MEMBERSPACE } }, POLICY_COLLECTION)],
  ] as const) {
    const r = await call();
    answers[name] = short(r);
    if (transient(r)) pending(`${name} answered ${short(r)}`);
    if (r.status < 300) accepted.push(name);
  }
  const cleared = await repo.owner.auth.request('POST', xrpcUrl(repo.owner.repoHost, 'com.atproto.space.clearRecords'), { space: repo.space, repo: repo.owner.did });
  answers.clearRecords = short(cleared);
  const kept = cleared.status === 200 ? await authorityRecord(repo, POLICY_COLLECTION, 'self') : undefined;
  if (accepted.length) fail(`direct writes of published configuration records were accepted: ${accepted.join('; ')}`, { answers: JSON.stringify(answers) });
  if (cleared.status === 200 && !kept) fail('clearRecords removed the published policy record from the authority repo', { answers: JSON.stringify(answers) });
});

assertion('policy.public-read', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE, publicRead: true });
  const { r } = await authorize(repo);
  if (transient(r)) pending(`the credential request answered ${short(r)}`);
  if (!issued(r)) fail(`a credential request with no delegation token for a publicRead space answered ${short(r)}`, { answer: short(r) });
});

assertion('policy.member-read-gate', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE });
  const member = await memberAccount(ctx);
  const before = await authorize(repo, member);
  if (transient(before.r)) pending(`the non-member's credential request answered ${short(before.r)}`);
  setupOk('add the member with read', await memberList(repo).put(member.did, true, false));
  const after = await authorize(repo, member);
  if (transient(after.r)) pending(`the member's credential request answered ${short(after.r)}`);
  const evidence = { nonMember: short(before.r), member: short(after.r) };
  if (issued(before.r)) fail('a non-member of a private memberspace space got a credential', evidence);
  if (!issued(after.r)) fail('a member with read was refused a credential', evidence);
});

assertion('policy.personalspace-owner-only', async (ctx) => {
  const repo = await space(ctx, { $type: 'com.atproto.personalspace.policy' });
  const member = await memberAccount(ctx);
  const own = await authorize(repo, repo.owner);
  if (!issued(own.r)) pending(`the owner's own credential request answered ${short(own.r)}; policy.authority-always-authorized grades that`);
  const other = await authorize(repo, member);
  if (transient(other.r)) pending(`another account's credential request answered ${short(other.r)}`);
  const write = await writes({ ctx, owner: member, space: repo.space }).create(note('not tracked'));
  const ws = await writerSet(own.sync, (w) => tracked(w, member.did), 5_000);
  const evidence = { other: short(other.r), memberWrite: short(write), writers: JSON.stringify(ws.writers).slice(0, 1000) };
  if (issued(other.r)) fail("another account got a credential for the owner's personalspace space", evidence);
  if (tracked(ws, member.did)) fail("another account's write was tracked in a personalspace space's writer set", evidence);
});

assertion('policy.authority-always-authorized', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE });
  const members = await listed(repo);
  if (members.some((m) => m.did === repo.owner.did)) pending('the owner is on the member list, so this says nothing about authorization without one');
  const own = await authorize(repo, repo.owner);
  if (transient(own.r)) pending(`the owner's credential request answered ${short(own.r)}`);
  if (!issued(own.r)) fail(`the space authority's own account was refused a credential for a memberspace space with no members: ${short(own.r)}`, { answer: short(own.r) });
  setupOk('createRecord as the owner', await writes(repo).create(note('authority')));
  const commit = await commitOf(repo.owner, repo.space);
  const ws = await writerSet(own.sync, (w) => latestByRepo(w.writers).get(repo.owner.did)?.repoRev === commit.rev);
  if (latestByRepo(ws.writers).get(repo.owner.did)?.repoRev !== commit.rev) fail("the authority's own write isn't tracked in the writer set", { writers: JSON.stringify(ws.writers).slice(0, 1000) });
});

assertion('policy.remove-member-drops-writer', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE });
  const member = await memberAccount(ctx);
  const own = await authorize(repo, repo.owner);
  if (!issued(own.r)) pending(`the owner's credential request answered ${short(own.r)}`);
  const list = memberList(repo);
  const asMember = writes({ ctx, owner: member, space: repo.space });
  const failures: string[] = [];
  const answers: Record<string, string> = {};
  for (const [name, drop] of [
    [settled(ctx) ? 'putMembers with write false' : 'putMember with write false', () => list.put(member.did, true, false)],
    [settled(ctx) ? 'removeMembers' : 'removeMember', () => list.remove(member.did)],
  ] as const) {
    setupOk('give the member write', await list.put(member.did, true, true));
    setupOk('createRecord as the member', await asMember.create(note(name)));
    const before = await writerSet(own.sync, (w) => tracked(w, member.did));
    if (!tracked(before, member.did)) pending("the member's write never showed in the writer set; writers.list-repos grades that");
    setupOk(name, await drop());
    const after = await writerSet(own.sync, (w) => !tracked(w, member.did));
    answers[name] = JSON.stringify(after.writers).slice(0, 600);
    if (tracked(after, member.did)) failures.push(name);
  }
  if (failures.length) fail(`the member stayed in the writer set after ${failures.join(' and ')}`, answers);
});

assertion('policy.update-replaces-wholesale', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE, publicRead: true, allowedApps: ['https://app.example/oauth-client-metadata.json'] });
  setupOk('updateSpace', await updateSpace(repo.owner, repo.space, { $type: MEMBERSPACE }));
  const r = await getSpace(repo.owner, repo.space);
  if (r.status !== 200) pending(`getSpace answered ${short(r)}; policy.create-get-roundtrip grades that`);
  const p = (r.body.policy ?? {}) as Policy;
  const left = ['publicRead', 'allowedApps'].filter((k) => k in p && p[k] !== false);
  if (left.length) fail(`after updateSpace with a policy that sets neither, getSpace still has ${left.map((k) => `${k}: ${JSON.stringify(p[k])}`).join(', ')}`, { policy: JSON.stringify(p) });
});

assertion('policy.write-tracks-only', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE, publicRead: true });
  const member = await memberAccount(ctx);
  const { sync, r } = await authorize(repo);
  if (!issued(r)) pending(`a credential request for a publicRead space answered ${short(r)}; policy.public-read grades that`);
  const w = await writes({ ctx, owner: member, space: repo.space }).create(note('untracked'));
  if (transient(w)) pending(`the non-member's createRecord answered ${short(w)}`);
  const ws = await writerSet(sync, (x) => tracked(x, member.did), 5_000);
  const evidence = { write: short(w), writers: JSON.stringify(ws.writers).slice(0, 1000) };
  if (w.status >= 300) fail("the non-member's repo host refused its write into the space", evidence);
  if (tracked(ws, member.did)) fail("a non-member's write was tracked in the writer set of a memberspace space without publicWrite", evidence);
});

assertion('policy.config-private', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE });
  const member = await memberAccount(ctx);
  const list = memberList(repo);
  setupOk('add a member', await list.put(member.did, true, false));
  const own = [await getSpace(repo.owner, repo.space), await list.list()];
  if (own.some((r) => r.status !== 200)) pending(`the owner's own getSpace or listMembers answered ${own.map(short).join('; ')}`);
  const answers: Record<string, string> = {};
  const served: string[] = [];
  const probes: [string, () => Promise<HttpResponse>][] = [
    [`getSpace as ${member.handle}`, () => getSpace(member, repo.space)],
    [`listMembers as ${member.handle}`, () => list.list(member)],
    ['getSpace with no auth', () => http(xrpcUrl(repo.owner.repoHost, 'com.atproto.space.getSpace', { space: repo.space }))],
    ['listMembers with no auth', () => http(xrpcUrl(repo.owner.repoHost, 'com.atproto.memberspace.listMembers', { space: repo.space }))],
  ];
  for (const [name, call] of probes) {
    const r = await call();
    answers[name] = short(r);
    if (transient(r)) pending(`${name} answered ${short(r)}`);
    if (r.status < 300) served.push(name);
  }
  if (served.length) fail(`an unpublished policy or member list was served to someone other than the authority: ${served.join('; ')}`, { answers: JSON.stringify(answers).slice(0, 2000) });
});

assertion('policy.members-persist-config-change', async (ctx) => {
  const repo = await space(ctx, { $type: MEMBERSPACE });
  const member = await memberAccount(ctx);
  setupOk('add a member', await memberList(repo).put(member.did, true, true));
  const before = await listed(repo);
  if (!before.some((m) => m.did === member.did)) pending("the member list doesn't show the member it was given; policy.member-methods grades that");
  setupOk('updateSpace with publicRead', await updateSpace(repo.owner, repo.space, { $type: MEMBERSPACE, publicRead: true }));
  const after = await listed(repo);
  const entry = after.find((m) => m.did === member.did);
  if (!entry || entry.read !== true || entry.write !== true) fail('a change to the memberspace config, keeping the policy type, changed the member list', { before: JSON.stringify(before), after: JSON.stringify(after) });
});
