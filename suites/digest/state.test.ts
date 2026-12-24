// The commit digest of an emptied repo, and of one record set written in two
// orders (#commit-digest).

import { assertion, fail } from '../../harness/assert.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { EMPTY_DIGEST_HEX } from '../../harness/crypto/lthash.ts';
import { COLLECTION, xrpcUrl } from '../fixtures.ts';
import { commitOrFail, freshRepo, note, type Repo, setupWrites } from '../repo.ts';
import { short } from '../sync.ts';

async function data(repo: Repo) {
  const { owner, space } = repo;
  const r = await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.space.getLatestCommit', { space, repo: owner.did }));
  if (r.status !== 200) fail(`getLatestCommit answered ${short(r)}`, { answer: short(r) });
  return hex(commitOrFail(r.body.commit).data);
}

assertion('digest.empty-repo', async (ctx) => {
  const repo = await freshRepo(ctx);
  const w = setupWrites(repo);
  await w.put('a', note('a'));
  await w.put('b', note('b'));
  await w.del('a');
  await w.del('b');
  const got = await data(repo);
  if (got !== EMPTY_DIGEST_HEX) fail(`after every record was deleted the commit's data is ${got}, not the empty repo's ${EMPTY_DIGEST_HEX}`, { data: got });
});

assertion('digest.order-independent', async (ctx) => {
  const one = await freshRepo(ctx);
  const two = await freshRepo(ctx);
  const records = { a: note('a'), b: note('b', { tags: ['x'] }), c: note('c') };
  const w1 = setupWrites(one);
  for (const rkey of ['a', 'b', 'c'] as const) await w1.put(rkey, records[rkey]);
  const w2 = setupWrites(two);
  await w2.put('c', records.c);
  await w2.put('gone', note('gone'));
  await w2.put('a', note('a-first'));
  await w2.del('gone');
  await w2.put('b', records.b);
  await w2.put('a', records.a);
  const [d1, d2] = [await data(one), await data(two)];
  if (d1 !== d2) fail(`the same ${COLLECTION} records written in two orders give data ${d1} and ${d2}`, { first: d1, second: d2 });
});
