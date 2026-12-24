// getRepo then importRepo (#account-migration). With one host in the stack,
// a member exports its repo in a space, clears it, and imports the archive
// back. A host that won't take the archive back that way pends the row.

import { assertion, fail, pending } from '../../harness/assert.ts';
import { COLLECTION, memberAccount, ownerSpace, settled, xrpcUrl } from '../fixtures.ts';
import { note, writes } from '../repo.ts';
import { commitOf, publicSpace, setupOk, short, transient } from '../sync.ts';

assertion('migration.get-import-repo', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const member = await memberAccount(ctx);
  const { space } = await publicSpace(ctx, owner);
  setupOk(
    'add a member',
    settled(ctx)
      ? await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMembers'), { space, members: [{ did: member.did, read: true, write: true }] })
      : await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMember'), { space, did: member.did, read: true, write: true }),
  );
  const w = writes({ ctx, owner: member, space });
  for (const rkey of ['a', 'b', 'c']) setupOk('createRecord as the member', await w.put(rkey, note(rkey)));
  const before = await commitOf(member, space);
  const list = () => member.auth.request('GET', xrpcUrl(member.repoHost, 'com.atproto.space.listRecords', { space, repo: member.did, collection: COLLECTION }));
  const listed = (r: Awaited<ReturnType<typeof list>>) => ((r.body?.records ?? []) as { rkey: string; value: { n?: string } }[]).map((x) => `${x.rkey}=${x.value?.n}`).sort();
  const exported = await member.auth.request('GET', xrpcUrl(member.repoHost, 'com.atproto.space.getRepo', { space, repo: member.did }));
  if (exported.status !== 200) pending(`getRepo answered ${short(exported)}`);
  setupOk('clearRecords', await member.auth.request('POST', xrpcUrl(member.repoHost, 'com.atproto.space.clearRecords'), { space, repo: member.did }));
  const cleared = await list();
  if (cleared.status !== 200 || listed(cleared).length) pending(`after clearRecords, listRecords answered ${short(cleared)}`);
  const imported = await member.auth.request('POST', xrpcUrl(member.repoHost, 'com.atproto.space.importRepo', { space }), exported.bytes, { 'content-type': 'application/vnd.dasl.star' });
  if (transient(imported)) pending(`importRepo answered ${short(imported)}`);
  if (imported.status !== 200) pending(`importing the member's own repo back after clearRecords answered ${short(imported)}; the harness has no second host to migrate to`);
  const after = await list();
  const commit = await commitOf(member, space);
  const evidence = { before: JSON.stringify(before), after: JSON.stringify(commit), records: JSON.stringify(listed(after)) };
  if (JSON.stringify(listed(after)) !== JSON.stringify(['a=a', 'b=b', 'c=c'])) fail(`after importRepo, listRecords lists ${listed(after).join(', ') || 'nothing'}, not a, b and c`, evidence);
  if (commit.data !== before.data) fail(`after importRepo, the commit's data is ${commit.data}, not the exported ${before.data}`, evidence);
});
