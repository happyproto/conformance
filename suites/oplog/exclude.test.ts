// listRepoOps with excludeValues (#incremental-sync), as the owner's session.

import { assertion, fail, pending } from '../../harness/assert.ts';
import { COLLECTION, xrpcUrl } from '../fixtures.ts';
import { freshRepo, note, setupWrites } from '../repo.ts';
import { short, transient } from '../sync.ts';

assertion('oplog.exclude-values', async (ctx) => {
  const repo = await freshRepo(ctx);
  const w = setupWrites(repo);
  await w.put('a', note('a'));
  await w.put('b', note('b'));
  await w.put('a', note('a2'));
  const ops = async (extra: Record<string, string>) => {
    const r = await repo.owner.auth.request('GET', xrpcUrl(repo.owner.repoHost, 'com.atproto.space.listRepoOps', { space: repo.space, repo: repo.owner.did, limit: '100', ...extra }));
    if (transient(r)) pending(`listRepoOps answered ${short(r)}`);
    if (r.status !== 200 || !Array.isArray(r.body?.ops)) fail(`listRepoOps answered ${short(r)}`, { answer: short(r) });
    return (r.body.ops as Record<string, unknown>[]).filter((o) => o.collection === COLLECTION);
  };
  const full = await ops({});
  if (!full.some((o) => 'value' in o)) pending('listRepoOps with no flags inlined no values, so their absence with excludeValues says nothing');
  const bare = await ops({ excludeValues: 'true' });
  const evidence = { full: JSON.stringify(full).slice(0, 1000), excluded: JSON.stringify(bare).slice(0, 1000) };
  const valued = bare.filter((o) => 'value' in o);
  if (valued.length) fail(`listRepoOps with excludeValues still gave ${valued.length} of ${bare.length} entries a value`, evidence);
  const key = (o: Record<string, unknown>) => `${o.rev} ${o.rkey} ${o.cid} ${o.prev}`;
  if (full.map(key).join('\n') !== bare.map(key).join('\n')) fail('listRepoOps with excludeValues listed different entries than without', evidence);
});
