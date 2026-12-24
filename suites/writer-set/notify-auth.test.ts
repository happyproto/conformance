// Who signs a repo host's write notification, and to whom it's addressed
// (#write-notifications, from 2026-12-01): service auth from the writer's
// DID, addressed to the space authority's DID. Service auth may name the
// DID's service too, so `{authority}#atproto_pds` counts as that DID. The
// space's authority is the harness, so the notification comes to the
// harness's receiver.

import { assertion, fail, pending } from '../../harness/assert.ts';
import type { Received } from '../../harness/actors/receiver.ts';
import { sameSpace } from '../../harness/actors/space-sync.ts';
import { ownerSpace, SPACE_TYPE } from '../fixtures.ts';
import { note, writes } from '../repo.ts';
import { commitOf, foreignAuthority, received, setupOk, useReceiver } from '../sync.ts';

const receiver = useReceiver();

const METHOD = 'com.atproto.space.notifyRepoUpdate';

assertion('writers.notify-auth-addressed', async (ctx) => {
  const rx = receiver();
  const authority = await foreignAuthority(ctx, rx);
  const { owner } = await ownerSpace(ctx);
  const space = authority.space(SPACE_TYPE, ctx.revision);
  const from = rx.mark();
  setupOk('createRecord into a space under the harness authority', await writes({ ctx, owner, space }).create(note('addressed')));
  const commit = await commitOf(owner, space);
  const about = (e: Received) => e.method === METHOD && sameSpace(e.input.space, space) && e.input.repo === owner.did;
  const [e] = await received(rx, from, (x) => about(x) && x.input.repoRev === commit.rev, 1);
  const seen = rx.since(from, about);
  const evidence = {
    authority: authority.did,
    writer: owner.did,
    received: JSON.stringify(seen.map((x) => ({ input: x.input, auth: x.auth && { ok: x.auth.ok, reason: x.auth.reason, iss: x.auth.iss, aud: x.auth.claims?.aud } }))).slice(0, 2000),
  };
  if (!e) pending(`${seen.length ? `${METHOD} came, but none with repoRev ${commit.rev}` : `no ${METHOD} for the write reached the authority's space host within 20 s`}; writers.notify-write-sent grades that`);
  const auth = e!.auth;
  if (auth?.iss !== owner.did) fail(`${METHOD}'s service auth is issued by ${auth?.iss ?? 'nobody'}, not the writer's DID ${owner.did}`, evidence);
  if (![authority.did, `${authority.did}#atproto_pds`].includes(String(auth?.claims?.aud))) fail(`${METHOD}'s service auth is addressed to ${String(auth?.claims?.aud)}, not the space authority's DID ${authority.did}`, evidence);
  if (!auth?.ok) fail(`${METHOD}'s service auth doesn't verify against the writer's key: ${auth?.reason ?? 'none'}`, evidence);
});
