// Creating spaces, listing them, and clearing a repo (#repo-lifecycle,
// #xrpc-api).

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import type { Received } from '../../harness/actors/receiver.ts';
import { authorityOf, sameSpace } from '../../harness/actors/space-sync.ts';
import type { Account } from '../../harness/adapter.ts';
import { fromHex, hex } from '../../harness/crypto/bytes.ts';
import { EMPTY_DIGEST_HEX } from '../../harness/crypto/lthash.ts';
import { memberAccount, ownerSpace, settled, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { freshRepo, note, setupWrites, writes } from '../repo.ts';
import { commitOf, foreignAuthority, received, setupOk, short, transient, unpad, useReceiver } from '../sync.ts';

const receiver = useReceiver();

const EMPTY_DATA = Buffer.from(fromHex(EMPTY_DIGEST_HEX)).toString('base64');

const clear = (owner: Account, space: string) => owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.clearRecords'), { space, repo: owner.did });

assertion('lifecycle.self-authority-needs-space', async (ctx) => {
  const { owner, space } = await ownerSpace(ctx);
  const missing = space.replace(/[^/]+$/, hex(randomBytes(6)));
  if (authorityOf(missing) !== owner.did) pending(`the host creates the owner's spaces under ${authorityOf(missing)}, not the owner's DID, so there's no self-authority space to miss`);
  const r = await writes({ ctx, owner, space: missing }).create(note('nowhere'));
  if (transient(r)) pending(`createRecord answered ${short(r)}`);
  if (r.status < 300) fail("a write into a space under the writer's own DID that was never created was accepted", { space: missing, answer: short(r) });
});

assertion('lifecycle.clear-records-empty-digest', async (ctx) => {
  const repo = await freshRepo(ctx);
  const w = setupWrites(repo);
  await w.put('a', note('a'));
  await w.put('b', note('b'));
  const before = await commitOf(repo.owner, repo.space);
  const r = await clear(repo.owner, repo.space);
  if (transient(r)) pending(`clearRecords answered ${short(r)}`);
  if (r.status !== 200) fail(`clearRecords answered ${short(r)}`, { answer: short(r) });
  const after = await commitOf(repo.owner, repo.space);
  const evidence = { before: JSON.stringify(before), after: JSON.stringify(after) };
  if (unpad(after.data) !== unpad(EMPTY_DATA)) fail(`after clearRecords the commit's data is ${after.data}, not the empty repo's ${EMPTY_DATA}`, evidence);
  if (!(after.rev > before.rev)) fail(`after clearRecords the rev is ${after.rev}, not later than ${before.rev}`, evidence);
});

assertion('lifecycle.create-caller-is-authority', async (ctx) => {
  const repo = await freshRepo(ctx);
  if (authorityOf(repo.space) !== repo.owner.did) fail(`createSpace by ${repo.owner.did} returned ${repo.space}, whose authority is ${authorityOf(repo.space)}`, { space: repo.space });
});

/** Every space listSpaces gives `account` with `params`, following cursors. With `mayRefuse`, a 4xx lists nothing. */
async function listSpaces(account: Account, params: Record<string, string>, o: { mayRefuse?: boolean } = {}) {
  const spaces: string[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 50; page++) {
    const r = await account.auth.request('GET', xrpcUrl(account.repoHost, 'com.atproto.space.listSpaces', { limit: '100', ...params, ...(cursor ? { cursor } : {}) }));
    if (transient(r)) pending(`listSpaces answered ${short(r)}`);
    if (o.mayRefuse && r.status >= 400 && r.status < 500) return spaces;
    if (r.status !== 200 || !Array.isArray(r.body?.spaces)) fail(`listSpaces ${JSON.stringify(params)} answered ${short(r)}`, { answer: short(r) });
    const got = (r.body.spaces as { space?: unknown; uri?: unknown }[]).map((s) => String(s.space ?? s.uri));
    spaces.push(...got);
    if (!r.body.cursor || r.body.cursor === cursor || !got.length) return spaces;
    cursor = r.body.cursor;
  }
  return fail('listSpaces kept answering a cursor past 50 pages');
}

const has = (list: string[], space: string) => list.some((s) => sameSpace(s, space));

assertion('lifecycle.list-spaces', async (ctx) => {
  const mine = await freshRepo(ctx);
  await setupWrites(mine).put('listed', note('listed'));
  const member = await memberAccount(ctx);
  const theirs = { space: await ctx.adapter.createSpace(ctx, member, SPACE_TYPE, { $type: 'com.atproto.memberspace.policy' }) };
  const authorityParam = settled(ctx) ? 'spaceDid' : 'did';
  const ofType = await listSpaces(mine.owner, { spaceType: SPACE_TYPE });
  const evidence = (extra: Record<string, unknown> = {}) => ({ mine: mine.space, theirs: theirs.space, listed: JSON.stringify(ofType).slice(0, 1500), ...extra });
  if (!has(ofType, mine.space)) fail('listSpaces left out a space the caller created and wrote in', evidence());
  if (has(ofType, theirs.space)) fail('listSpaces listed a space the caller neither wrote in nor is the authority of', evidence());
  const otherType = await listSpaces(mine.owner, { spaceType: `${SPACE_TYPE}x` }, { mayRefuse: true });
  if (has(otherType, mine.space)) fail(`listSpaces with spaceType ${SPACE_TYPE}x listed a ${SPACE_TYPE} space`, evidence({ otherType: JSON.stringify(otherType).slice(0, 500) }));
  const byAuthority = await listSpaces(mine.owner, { spaceType: SPACE_TYPE, [authorityParam]: authorityOf(mine.space) });
  if (!has(byAuthority, mine.space)) fail(`listSpaces with ${authorityParam} ${authorityOf(mine.space)} left out a space under that authority`, evidence());
  const otherAuthority = await listSpaces(mine.owner, { spaceType: SPACE_TYPE, [authorityParam]: member.did });
  if (has(otherAuthority, mine.space)) fail(`listSpaces with ${authorityParam} ${member.did} listed a space under ${authorityOf(mine.space)}`, evidence({ otherAuthority: JSON.stringify(otherAuthority).slice(0, 500) }));
});

assertion('lifecycle.clear-notifies', async (ctx) => {
  const rx = receiver();
  const authority = await foreignAuthority(ctx, rx);
  const { owner } = await ownerSpace(ctx);
  const space = authority.space(SPACE_TYPE, ctx.revision);
  const w = writes({ ctx, owner, space });
  setupOk('createRecord into a space under the harness authority', await w.create(note('cleared'), 'a'));
  const before = await commitOf(owner, space);
  const from = rx.mark();
  const r = await clear(owner, space);
  if (transient(r)) pending(`clearRecords answered ${short(r)}`);
  if (r.status !== 200) fail(`clearRecords answered ${short(r)}`, { answer: short(r) });
  const method = settled(ctx) ? 'com.atproto.space.notifyRepoUpdate' : 'com.atproto.space.notifyWrite';
  const about = (e: Received) => e.method === method && sameSpace(e.input.space, space) && e.input.repo === owner.did;
  const empty = (e: Received) => unpad((e.input.data as { $bytes?: string } | undefined)?.$bytes) === unpad(EMPTY_DATA);
  const [e] = await received(rx, from, (x) => about(x) && empty(x), 1);
  const seen = rx.since(from, about);
  const evidence = { before: JSON.stringify(before), received: JSON.stringify(seen.map((x) => x.input)).slice(0, 1500) };
  if (!e) fail(seen.length ? `${method} came after clearRecords, but none with the empty repo's data` : `no ${method} reached the authority's space host within 20 s of clearRecords`, evidence);
  if (!(String(e!.input.repoRev) > before.rev)) fail(`the notification's repoRev ${String(e!.input.repoRev)} is not later than the rev before clearing, ${before.rev}`, evidence);
});

assertion('xrpc.error.SpaceAlreadyExists', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const skey = hex(randomBytes(6));
  const create = () =>
    owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.createSpace'), { spaceType: SPACE_TYPE, skey, policy: { $type: 'com.atproto.memberspace.policy' } });
  const first = await create();
  if (first.status !== 200) pending(`createSpace with skey ${skey} answered ${short(first)} the first time`);
  const r = await create();
  const evidence = { first: short(first), second: short(r) };
  if (transient(r)) pending(`the second createSpace answered ${short(r)}`);
  if (r.status < 400 || r.status >= 500) fail(`createSpace for a type and skey that already exist answered ${r.status}, not a 4xx`, evidence);
  if (r.body?.error !== 'SpaceAlreadyExists') fail(`createSpace for a type and skey that already exist answered ${JSON.stringify(r.body?.error ?? null)}, not SpaceAlreadyExists`, evidence);
  if (r.body.message !== undefined && typeof r.body.message !== 'string') fail('the SpaceAlreadyExists body has a message that is not a string', evidence);
});
