// importSpaceMeta (#space-meta-archive). With one host in the stack, the
// harness exports a space's meta archive, deletes the space, and imports the
// archive back as the same authority. A host that won't take the archive
// back that way pends both rows: the harness has no second host to migrate to.

import { assertion, fail, pending } from '../../harness/assert.ts';
import { latestByRepo, SpaceSync } from '../../harness/actors/space-sync.ts';
import type { RunContext } from '../../harness/context.ts';
import { fromUtf8, utf8 } from '../../harness/crypto/bytes.ts';
import { encode } from '../../harness/crypto/drisl.ts';
import { readStar, writeStar } from '../../harness/crypto/star.ts';
import type { HttpResponse } from '../../harness/http.ts';
import { memberAccount, ownerSpace, settled, xrpcUrl } from '../fixtures.ts';
import { note, type Repo, writes } from '../repo.ts';
import { commitOf, publicSpace, setupOk, short, spaceHost, transient, until } from '../sync.ts';

const STAR = { 'content-type': 'application/vnd.dasl.star' };

/** A publicRead space with a member, written by the owner and the member, its archive, and the space deleted. */
async function exported(ctx: RunContext) {
  const { owner } = await ownerSpace(ctx);
  const member = await memberAccount(ctx);
  const repo = await publicSpace(ctx, owner);
  setupOk(
    'add a member',
    settled(ctx)
      ? await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMembers'), { space: repo.space, members: [{ did: member.did, read: true, write: true }] })
      : await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMember'), { space: repo.space, did: member.did, read: true, write: true }),
  );
  setupOk('createRecord as the owner', await writes(repo).create(note('owner')));
  setupOk('createRecord as the member', await writes({ ctx, owner: member, space: repo.space }).create(note('member')));
  const commits = { [owner.did]: await commitOf(owner, repo.space), [member.did]: await commitOf(member, repo.space) };
  const sync = new SpaceSync(await spaceHost(ctx, repo.space, owner), repo.space, settled(ctx));
  setupOk('authorizeSpaceSync', await sync.authorize({}));
  const both = await until(() => sync.writers(), (w) => !!w.error || Object.entries(commits).every(([did, c]) => latestByRepo(w.writers).get(did)?.repoRev === c.rev));
  if (both.error || !Object.entries(commits).every(([did, c]) => latestByRepo(both.writers).get(did)?.repoRev === c.rev)) pending("the writer set never showed both writers' commits before export");
  const policy = (await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.space.getSpace', { space: repo.space }))).body?.policy;
  const r = await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.space.exportSpaceMeta', { space: repo.space }));
  if (r.status !== 200) pending(`exportSpaceMeta answered ${short(r)}; migration.export-meta grades that`);
  const archive = r.bytes;
  setupOk('deleteSpace', await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.deleteSpace'), { space: repo.space }));
  const importMeta = (bytes: Uint8Array) => owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.importSpaceMeta'), bytes, STAR);
  return { repo, member, commits, policy, archive, importMeta, sync };
}

const refusedBack = (r: HttpResponse) => `importing the space's own archive back after deleteSpace answered ${short(r)}; the harness has no second host to migrate to`;

/** The archive with its pairs changed by `fn`, re-encoded. */
function edited(archive: Uint8Array, fn: (pairs: { key: string; value: Uint8Array }[]) => { key: string; value: Uint8Array }[]) {
  const { meta, pairs } = readStar(archive);
  const out = fn(pairs.map((p) => ({ key: fromUtf8(p.key), value: p.value })));
  return writeStar(meta, out.map((p) => ({ key: utf8(p.key), value: p.value })));
}

/** Insert `pair` at its byte-order place among the policy-state keys (after policy, before writer/). */
function withPolicyState(pairs: { key: string; value: Uint8Array }[], pair: { key: string; value: Uint8Array }) {
  const state = pairs.filter((p) => p.key !== 'policy' && !p.key.startsWith('writer/'));
  const sorted = [...state, pair].sort((a, b) => (Buffer.from(a.key) < Buffer.from(b.key) ? -1 : 1));
  return [pairs.find((p) => p.key === 'policy')!, ...sorted, ...pairs.filter((p) => p.key.startsWith('writer/'))];
}

assertion('migration.import-meta', async (ctx) => {
  const { repo, member, commits, policy, archive, importMeta, sync } = await exported(ctx);
  const unknown = edited(archive, (pairs) => withPolicyState(pairs, { key: 'com.example.conformance.unknown/self', value: encode({ $type: 'com.example.conformance.unknown' }) }));
  const bad = await importMeta(unknown);
  const good = await importMeta(archive);
  if (good.status !== 200) pending(refusedBack(good));
  const { owner } = repo;
  const got = await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.space.getSpace', { space: repo.space }));
  const members = await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.listMembers', { space: repo.space }));
  setupOk('authorizeSpaceSync after import', await sync.authorize({}));
  const ws = await sync.writers();
  const evidence = { unknownKey: short(bad), getSpace: short(got), listMembers: short(members), writers: JSON.stringify(ws.writers).slice(0, 800) };
  if (transient(bad)) pending(`the import with an unknown policy-state key answered ${short(bad)}`);
  if (bad.status < 300) fail('importSpaceMeta accepted an archive with a policy-state key it does not recognize', evidence);
  if (JSON.stringify(got.body?.policy) !== JSON.stringify(policy)) fail(`after import, getSpace's policy is ${JSON.stringify(got.body?.policy)}, not the exported ${JSON.stringify(policy)}`, evidence);
  const entry = (members.body?.members ?? []).find((m: { did: string }) => m.did === member.did);
  if (!entry || entry.read !== true || entry.write !== true) fail('after import, listMembers lacks the member with read and write', evidence);
  for (const [did, c] of Object.entries(commits)) if (latestByRepo(ws.writers).get(did)?.repoRev !== c.rev) fail(`after import, the writer set doesn't list ${did} at repoRev ${c.rev}`, evidence);
});

assertion('migration.import-meta-rejects-malformed', async (ctx) => {
  const { archive, importMeta } = await exported(ctx);
  const cases: [string, Uint8Array, string?][] = [
    ['a truncated archive', archive.subarray(0, archive.length - 3)],
    ['no policy key', edited(archive, (pairs) => pairs.filter((p) => p.key !== 'policy'))],
    ['a duplicate writer key', edited(archive, (pairs) => [...pairs, pairs[pairs.length - 1]])],
    [
      'writer keys out of order',
      edited(archive, (pairs) => {
        const w = pairs.filter((p) => p.key.startsWith('writer/'));
        return [...pairs.filter((p) => !p.key.startsWith('writer/')), ...w.reverse()];
      }),
    ],
    ['a policy the host does not implement', edited(archive, (pairs) => pairs.map((p) => (p.key === 'policy' ? { key: 'policy', value: encode({ $type: 'com.example.conformance.unknownPolicy' }) } : p))), 'UnsupportedPolicy'],
  ];
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  const misnamed: string[] = [];
  for (const [name, bytes, error] of cases) {
    const r = await importMeta(bytes);
    answers[name] = short(r);
    if (transient(r)) pending(`importing ${name} answered ${short(r)}`);
    if (r.status < 300) accepted.push(name);
    else if (error && r.body?.error !== error) misnamed.push(`${name} answered ${JSON.stringify(r.body?.error ?? null)}, not ${error}`);
  }
  const good = await importMeta(archive);
  if (good.status !== 200) pending(refusedBack(good));
  const evidence = { answers: JSON.stringify(answers).slice(0, 2000) };
  if (accepted.length) fail(`importSpaceMeta accepted ${accepted.join('; ')}`, evidence);
  if (misnamed.length) fail(misnamed.join('; '), evidence);
});
