// Deactivated accounts (#takedowns, #account-lifecycle). Each row makes a
// fresh account, deactivates it, and reactivates it after, so it runs only
// where the harness creates accounts.

import { assertion, fail, pending } from '../../harness/assert.ts';
import type { Account } from '../../harness/adapter.ts';
import { SpaceSync } from '../../harness/actors/space-sync.ts';
import type { RunContext } from '../../harness/context.ts';
import type { HttpResponse } from '../../harness/http.ts';
import { COLLECTION, memberAccount, ownerSpace, settled, xrpcUrl } from '../fixtures.ts';
import { note, writes } from '../repo.ts';
import { credentialed, credentialSyncer, publicSpace, setupOk, short, spaceHost, transient, until } from '../sync.ts';

async function freshAccount(ctx: RunContext) {
  if (!settled(ctx)) pending('graded from 2026-11-12');
  if (ctx.manifest.accounts.mode !== 'create-account') pending(`the harness creates accounts only on create-account hosts, not ${ctx.manifest.accounts.mode}`);
  const account = await ctx.adapter.provisionAccount(ctx, 'carol');
  return {
    account,
    deactivate: async () => setupOk('deactivateAccount', await account.auth.request('POST', xrpcUrl(account.repoHost, 'com.atproto.server.deactivateAccount'), {})),
    reactivate: () => account.auth.request('POST', xrpcUrl(account.repoHost, 'com.atproto.server.activateAccount')),
  };
}

const addMember = async (owner: Account, space: string, did: string) =>
  setupOk('putMembers', await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMembers'), { space, members: [{ did, read: true, write: true }] }));

const named = (r: HttpResponse, name: string) => r.status >= 400 && r.status < 500 && r.body?.error === name;

assertion('lifecycle.deactivated-repo-error', async (ctx) => {
  const { account, deactivate, reactivate } = await freshAccount(ctx);
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  await addMember(owner, repo.space, account.did);
  setupOk('createRecord as the fresh account', await writes({ ctx, owner: account, space: repo.space }).put('kept', note('kept')));
  const { sync } = await credentialed(repo);
  const { syncer, target } = await credentialSyncer(ctx, sync, account);
  setupOk('getLatestCommit before deactivation', (await syncer.commit(target)).response);
  try {
    await deactivate();
    const { response } = await syncer.commit(target);
    if (transient(response)) pending(`getLatestCommit answered ${short(response)}`);
    if (!named(response, 'RepoDeactivated')) fail(`getLatestCommit, with a credential, for a deactivated member's repo answered ${short(response)}, not RepoDeactivated`, { answer: short(response) });
  } finally {
    await reactivate();
  }
});

/** A publicRead space the fresh account is the authority of, with a record from it and one from a member, and a credential issued before deactivation. */
async function suspended(ctx: RunContext) {
  const fresh = await freshAccount(ctx);
  const member = await memberAccount(ctx);
  const repo = await publicSpace(ctx, fresh.account);
  await addMember(fresh.account, repo.space, member.did);
  setupOk('createRecord as the authority', await writes(repo).put('authority', note('authority')));
  setupOk('createRecord as the member', await writes({ ctx, owner: member, space: repo.space }).put('member', note('member')));
  const { sync } = await credentialed(repo);
  const before = await sync.writers();
  if (before.error) pending(`listWriters before deactivation answered ${short(before.error)}`);
  const host = await spaceHost(ctx, repo.space, fresh.account);
  return { ...fresh, member, repo, sync, host };
}

assertion('lifecycle.authority-deactivated-suspends', async (ctx) => {
  const { member, repo, sync, host, deactivate, reactivate } = await suspended(ctx);
  const memberRead = await credentialSyncer(ctx, sync, member);
  try {
    await deactivate();
    const authorize = await new SpaceSync(host, repo.space, true).authorize({});
    const writers = await sync.writers();
    const read = await memberRead.syncer.record(memberRead.target, COLLECTION, 'member');
    const evidence = { authorize: short(authorize), listWriters: writers.error ? short(writers.error) : JSON.stringify(writers.pages), memberRead: short(read.response) };
    if (transient(authorize) || (writers.error && transient(writers.error)) || transient(read.response)) pending(`a read during suspension answered ${evidence.authorize}; ${evidence.listWriters}; ${evidence.memberRead}`);
    if (!named(authorize, 'RepoDeactivated')) fail(`authorizeSpaceSync for a space whose authority is deactivated answered ${short(authorize)}, not RepoDeactivated`, evidence);
    if (!writers.error || !named(writers.error, 'RepoDeactivated')) fail(`listWriters for a space whose authority is deactivated answered ${evidence.listWriters}, not RepoDeactivated`, evidence);
    if (read.response.status !== 200 || read.response.body?.value?.n !== 'member') fail(`a member's record, read with a credential issued before the suspension, answered ${short(read.response)}`, evidence);
    setupOk('activateAccount', await reactivate());
    const resumed = await until(() => new SpaceSync(host, repo.space, true).authorize({}), (r) => r.status === 200, 10_000);
    if (resumed.status !== 200) fail(`after the authority is reactivated, authorizeSpaceSync answered ${short(resumed)}`, { ...evidence, resumed: short(resumed) });
  } finally {
    await reactivate();
  }
});

assertion('xrpc.error.RepoDeactivated', async (ctx) => {
  const { repo, host, deactivate, reactivate } = await suspended(ctx);
  try {
    await deactivate();
    const r = await new SpaceSync(host, repo.space, true).authorize({});
    if (!named(r, 'RepoDeactivated')) pending(`authorizeSpaceSync answered ${short(r)}; lifecycle.authority-deactivated-suspends grades whether it should be RepoDeactivated`);
    if (r.body.message !== undefined && typeof r.body.message !== 'string') fail('the RepoDeactivated body has a message that is not a string', { answer: short(r) });
  } finally {
    await reactivate();
  }
});
