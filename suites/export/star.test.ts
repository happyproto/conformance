// getRepo's STAR archive (#repo-serialization). The archive is read as the
// owner's session, except for its MAC, which 0016 requires only on a
// credential read.

import { assertion, fail, pending } from '../../harness/assert.ts';
import { compareBytes, fromUtf8, hex, readVarint } from '../../harness/crypto/bytes.ts';
import { decode } from '../../harness/crypto/drisl.ts';
import { MAGIC, readStar } from '../../harness/crypto/star.ts';
import type { RunContext } from '../../harness/context.ts';
import { ownerSpace } from '../fixtures.ts';
import { note, type Repo, setupWrites, syncerFor } from '../repo.ts';
import { commitOf, credentialed, credentialSyncer, publicSpace, short, transient, unpad } from '../sync.ts';
import { requireAuthorKem, requireMac } from '../mac/precondition.ts';

const OTHER = 'com.example.conformance.reaction';

/** A publicRead space whose owner wrote records in two collections, out of key order. */
async function written(ctx: RunContext): Promise<Repo> {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const w = setupWrites(repo);
  await w.put('zz', note('zz'));
  await w.put('b', { $type: OTHER, n: 'b' }, OTHER);
  await w.put('aa', note('aa'));
  await w.put('m', note('m'));
  await w.put('a', { $type: OTHER, n: 'a' }, OTHER);
  return repo;
}

/** getRepo as the owner, raw. */
async function archive(repo: Repo) {
  const { syncer, target } = await syncerFor(repo);
  const r = await syncer.request(target, 'com.atproto.space.getRepo', { ...syncer.keyShare(target).headers, accept: 'application/vnd.dasl.star' });
  if (transient(r)) pending(`getRepo answered ${short(r)}`);
  if (r.status !== 200) fail(`getRepo answered ${short(r)}`, { answer: short(r) });
  return r.bytes;
}

assertion('export.star-magic-and-metadata', async (ctx) => {
  const repo = await written(ctx);
  const b = await archive(repo);
  const commit = await commitOf(repo.owner, repo.space);
  const evidence = { head: hex(b.subarray(0, 64)), commit: JSON.stringify(commit) };
  if (hex(b.subarray(0, 4)) !== hex(MAGIC)) fail(`the archive starts ${hex(b.subarray(0, 4))}, not ${hex(MAGIC)}`, evidence);
  const v = readVarint(b, 4) ?? fail('no varint metadata length follows the magic', evidence);
  let meta: Record<string, unknown>;
  try {
    meta = decode(b.subarray(v.next, v.next + v.value)) as Record<string, unknown>;
  } catch (e) {
    return fail(`the metadata isn't canonical DRISL: ${(e as Error).message}`, evidence);
  }
  const shown = { ...evidence, meta: JSON.stringify(meta, (_k, x) => (x instanceof Uint8Array ? hex(x) : x)) };
  if (meta?.$type !== 'atproto-space-repo') fail(`the metadata's $type is ${JSON.stringify(meta?.$type)}, not atproto-space-repo`, shown);
  if (meta.ver !== 1) fail(`the metadata's ver is ${JSON.stringify(meta.ver)}, not 1`, shown);
  if (meta.repo !== repo.owner.did) fail(`the metadata's repo is ${JSON.stringify(meta.repo)}, not ${repo.owner.did}`, shown);
  if (meta.space !== repo.space) fail(`the metadata's space is ${JSON.stringify(meta.space)}, not ${repo.space}`, shown);
  if (meta.rev !== commit.rev) fail(`the metadata's rev is ${JSON.stringify(meta.rev)}, not the latest commit's ${commit.rev}`, shown);
  if (!(meta.data instanceof Uint8Array) || meta.data.length !== 32) fail("the metadata's data is not 32 bytes", shown);
  if (unpad(Buffer.from(meta.data as Uint8Array).toString('base64')) !== unpad(commit.data)) fail("the metadata's data is not the latest commit's", shown);
});

assertion('export.star-sorted-unique', async (ctx) => {
  const repo = await written(ctx);
  const b = await archive(repo);
  let pairs: { key: Uint8Array }[];
  try {
    pairs = readStar(b).pairs;
  } catch (e) {
    return pending(`the archive doesn't parse as STAR (${(e as Error).message}), so its key order can't be read`);
  }
  const keys = pairs.map((p) => fromUtf8(p.key));
  for (let i = 1; i < pairs.length; i++)
    if (compareBytes(pairs[i - 1].key, pairs[i].key) >= 0) fail(`key ${keys[i]} follows ${keys[i - 1]}: not strictly increasing`, { keys: JSON.stringify(keys) });
  if (keys.length !== 5) fail(`the archive has ${keys.length} records, not the 5 written`, { keys: JSON.stringify(keys) });
});

assertion('export.star-digest', async (ctx) => {
  const repo = await written(ctx);
  const { sync } = await credentialed(repo);
  const { syncer, target } = await credentialSyncer(ctx, sync, repo.owner);
  requireAuthorKem(target);
  const control = await syncer.commit(target);
  if (control.response.status !== 200 || !control.mac?.verified) pending(`a credential read with a commit MAC request answered ${short(control.response)}; the mac rows grade that`);
  const a = await syncer.archive(target);
  if (transient(a.response)) pending(`getRepo answered ${short(a.response)}`);
  if (a.error || !a.check) fail(`getRepo with a credential: ${a.error}`, { answer: short(a.response) });
  const evidence = { computed: hex(a.check!.computed), data: hex(a.check!.meta.data), mac: JSON.stringify(a.mac) };
  if (!a.digestMatches) fail("the streamed records' digest isn't the metadata's data", evidence);
  requireMac(a.mac!, true, evidence);
  if (!a.mac!.verified) fail(`the archive's MAC doesn't verify: ${a.mac!.reason}`, evidence);
});
