// exportSpaceMeta's archive (#space-meta-archive).

import { assertion, fail, pending } from '../../harness/assert.ts';
import { compareBytes, fromUtf8 } from '../../harness/crypto/bytes.ts';
import { readStar } from '../../harness/crypto/star.ts';
import { memberAccount, settled, xrpcUrl } from '../fixtures.ts';
import { freshRepo, note, setupWrites } from '../repo.ts';
import { setupOk, short, transient } from '../sync.ts';

assertion('migration.export-meta', async (ctx) => {
  const repo = await freshRepo(ctx);
  const { owner, space } = repo;
  const member = await memberAccount(ctx);
  setupOk(
    'add a member',
    settled(ctx)
      ? await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMembers'), { space, members: [{ did: member.did, read: true, write: true }] })
      : await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMember'), { space, did: member.did, read: true, write: true }),
  );
  await setupWrites(repo).put('a', note('a'));
  const r = await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.space.exportSpaceMeta', { space }));
  if (transient(r)) pending(`exportSpaceMeta answered ${short(r)}`);
  if (r.status !== 200) fail(`exportSpaceMeta answered ${short(r)}`, { answer: short(r) });
  let archive: ReturnType<typeof readStar>;
  try {
    archive = readStar(r.bytes);
  } catch (e) {
    return fail(`the archive doesn't parse as STAR: ${(e as Error).message}`, { head: Buffer.from(r.bytes.subarray(0, 64)).toString('hex') });
  }
  const keys = archive.pairs.map((p) => fromUtf8(p.key));
  const evidence = { meta: JSON.stringify(archive.meta), keys: JSON.stringify(keys) };
  if (archive.meta.$type !== 'atproto-space-meta') fail(`the metadata's $type is ${JSON.stringify(archive.meta.$type)}, not atproto-space-meta`, evidence);
  if (archive.meta.ver !== 1) fail(`the metadata's ver is ${JSON.stringify(archive.meta.ver)}, not 1`, evidence);
  if (archive.meta.space !== space) fail(`the metadata's space is ${JSON.stringify(archive.meta.space)}, not ${space}`, evidence);
  if (keys[0] !== 'policy') fail(`the first key is ${JSON.stringify(keys[0])}, not policy`, evidence);
  if (keys.indexOf('policy', 1) >= 0) fail('the archive has more than one policy key', evidence);
  const section = (k: string) => (k === 'policy' ? 0 : k.startsWith('writer/') ? 2 : 1);
  for (let i = 1; i < keys.length; i++) {
    const [a, b] = [archive.pairs[i - 1].key, archive.pairs[i].key];
    if (section(keys[i]) < section(keys[i - 1])) fail(`key ${keys[i]} comes after ${keys[i - 1]}: the sections are out of order`, evidence);
    if (section(keys[i]) === section(keys[i - 1]) && compareBytes(a, b) >= 0) fail(`key ${keys[i]} follows ${keys[i - 1]} in the same section: not strictly increasing`, evidence);
  }
  if (!keys.includes(`com.atproto.memberspace.member/${member.did}`)) fail(`no com.atproto.memberspace.member/${member.did} key for the member`, evidence);
  if (!keys.includes(`writer/${owner.did}`)) fail(`no writer/${owner.did} key for the owner, who wrote`, evidence);
});
