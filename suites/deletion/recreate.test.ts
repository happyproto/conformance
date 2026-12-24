// What deleting a space does to the authority's repo and the members' repos,
// seen through a space the authority deletes and recreates with the same type
// and skey (#space-deletion). From 2026-12-01 the authority deletes its repo,
// so its oplog keeps no ops from before.

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import type { RunContext } from '../../harness/context.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { COLLECTION, memberAccount, ownerSpace, settled, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { note, type Repo, writes } from '../repo.ts';
import { credentialed, credentialSyncer, setupOk, short, transient } from '../sync.ts';

const POLICY = { $type: 'com.atproto.memberspace.policy', publicRead: true, publicWrite: true };

/** A publicRead, publicWrite space with an skey the harness picks, and a way to delete and recreate it. */
async function recreatable(ctx: RunContext) {
  const { owner } = await ownerSpace(ctx);
  const skey = hex(randomBytes(6));
  const create = () => owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.createSpace'), { spaceType: SPACE_TYPE, skey, policy: POLICY });
  const first = await create();
  if (first.status !== 200 || typeof first.body?.space !== 'string') pending(`createSpace with skey ${skey} answered ${short(first)}`);
  const repo: Repo = { ctx, owner, space: first.body.space };
  const cycle = async () => {
    setupOk('deleteSpace', await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.deleteSpace'), { space: repo.space }));
    const again = await create();
    if (again.status !== 200) pending(`recreating the deleted space with the same type and skey answered ${short(again)}`);
  };
  return { repo, cycle };
}

assertion('deletion.member-records-survive', async (ctx) => {
  const { repo, cycle } = await recreatable(ctx);
  const member = await memberAccount(ctx);
  const { owner } = repo;
  setupOk(
    'add a member',
    settled(ctx)
      ? await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMembers'), { space: repo.space, members: [{ did: member.did, read: true, write: true }] })
      : await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMember'), { space: repo.space, did: member.did, read: true, write: true }),
  );
  setupOk('createRecord as the member', await writes({ ctx, owner: member, space: repo.space }).put('kept', note('kept')));
  await cycle();
  const { sync } = await credentialed(repo);
  const { syncer, target } = await credentialSyncer(ctx, sync, member);
  const { response } = await syncer.record(target, COLLECTION, 'kept');
  if (transient(response)) pending(`getRecord for the member's record answered ${short(response)}`);
  if (response.status !== 200 || response.body?.value?.n !== 'kept') fail("after the space was deleted and recreated, the member's record isn't readable with a credential", { answer: short(response) });
});

assertion('deletion.authority-repo-cleared', async (ctx) => {
  const { repo, cycle } = await recreatable(ctx);
  const w = writes(repo);
  setupOk('createRecord as the authority', await w.put('a', note('a')));
  setupOk('createRecord as the authority', await w.put('b', note('b')));
  await cycle();
  const r = await repo.owner.auth.request('GET', xrpcUrl(repo.owner.repoHost, 'com.atproto.space.listRecords', { space: repo.space, repo: repo.owner.did, collection: COLLECTION }));
  if (transient(r)) pending(`listRecords answered ${short(r)}`);
  const left = r.status === 200 ? ((r.body?.records ?? []) as { rkey: string }[]) : [];
  if (r.status !== 200 && r.status !== 404 && r.body?.error !== 'RepoNotFound') pending(`listRecords on the recreated space answered ${short(r)}`);
  if (left.length) fail(`after deleteSpace and recreation, the authority's repo still has ${left.map((x) => x.rkey).join(', ')}`, { answer: short(r) });
  if (ctx.revision < '2026-12-01') return;
  const { sync } = await credentialed(repo);
  const { syncer, target } = await credentialSyncer(ctx, sync, repo.owner);
  const log = await syncer.oplog(target);
  if (log.error && log.error.status !== 404 && (log.error.body as { error?: string } | undefined)?.error !== 'RepoNotFound')
    pending(`listRepoOps on the recreated space answered ${log.error.status} ${JSON.stringify(log.error.body).slice(0, 300)}`);
  const old = log.ops.filter((op) => op.collection === COLLECTION && (op.rkey === 'a' || op.rkey === 'b'));
  if (old.length) fail("after deleteSpace and recreation, the authority's oplog still has ops for its deleted records: the repo was emptied, not deleted", { ops: JSON.stringify(old).slice(0, 1000) });
});
