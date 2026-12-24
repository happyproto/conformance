// managedspace (#managedspace): the harness is the managing app, and its
// checkAccess answer decides who reads and whose writes are tracked.

import { assertion, fail, pending } from '../../harness/assert.ts';
import { MANAGING_APP_SERVICE } from '../../harness/actors/identity.ts';
import type { Received } from '../../harness/actors/receiver.ts';
import { authorityOf, latestByRepo, sameSpace, SpaceSync } from '../../harness/actors/space-sync.ts';
import { memberAccount, ownerSpace, settled, SPACE_TYPE } from '../fixtures.ts';
import { note, writes } from '../repo.ts';
import { tokenFor } from '../credentials/delegation-token.ts';
import { setupOk, short, spaceHost, transient, until, useReceiver } from '../sync.ts';

const receiver = useReceiver();

const CHECK = 'com.atproto.managedspace.checkAccess';

assertion('policy.managed-check-user-access', async (ctx) => {
  if (!settled(ctx)) pending('no 2026-10-29 test; this row is graded from 2026-11-12');
  const rx = receiver();
  const { owner } = await ownerSpace(ctx);
  const member = await memberAccount(ctx);
  const space = await ctx.adapter.createSpace(ctx, owner, SPACE_TYPE, { $type: 'com.atproto.managedspace.policy', managingApp: MANAGING_APP_SERVICE });
  const answer = { read: false, write: false };
  rx.access = (q) => (sameSpace(q.space, space) && q.repo === member.did ? { ...answer } : { read: false, write: false });
  const host = await spaceHost(ctx, space, owner);
  const ask = async () => {
    const { token, answer: minted } = await tokenFor(member, space);
    if (!token) pending(`getDelegationToken for the member answered ${short(minted)}, and the harness doesn't hold its key`);
    const sync = new SpaceSync(host, space, true);
    return { sync, r: await sync.authorize({ delegationToken: token }) };
  };
  const about = (e: Received) => e.method === CHECK && sameSpace(e.input.space, space) && e.input.repo === member.did;
  try {
    let from = rx.mark();
    const denied = await ask();
    const checks = rx.since(from, about);
    answer.read = true;
    from = rx.mark();
    const granted = await ask();
    if (transient(denied.r) || transient(granted.r)) pending(`the credential requests answered ${short(denied.r)}; ${short(granted.r)}`);
    const evidence = { denied: short(denied.r), granted: short(granted.r), checks: JSON.stringify(checks.map((e) => ({ input: e.input, auth: e.auth && { ok: e.auth.ok, iss: e.auth.iss, aud: e.auth.claims?.aud } }))).slice(0, 1500) };
    if (!checks.length) fail(`the space host issued or refused the member's credential without calling ${CHECK} on the managing app`, evidence);
    if (!checks[0].auth?.ok) fail(`${CHECK}'s service auth doesn't verify: ${checks[0].auth?.reason ?? 'none'}`, evidence);
    if (String(checks[0].auth?.iss ?? '').split('#')[0] !== authorityOf(space)) fail(`${CHECK}'s service auth is from ${checks[0].auth?.iss}, not the space authority ${authorityOf(space)}`, evidence);
    if (ctx.revision >= '2026-12-01' && checks[0].auth?.claims?.aud !== MANAGING_APP_SERVICE) fail(`${CHECK}'s service auth is addressed to ${String(checks[0].auth?.claims?.aud)}, not the managingApp ${MANAGING_APP_SERVICE}`, evidence);
    if (denied.r.status < 300) fail('the member got a credential while the managing app answered read false', evidence);
    if (granted.r.status !== 200) fail(`the member was refused a credential while the managing app answered read true: ${short(granted.r)}`, evidence);
    answer.write = true;
    setupOk('createRecord as the member', await writes({ ctx, owner: member, space }).create(note('managed')));
    const ws = await until(() => granted.sync.writers(), (w) => !!w.error || !!latestByRepo(w.writers).get(member.did)?.present, 10_000);
    if (ws.error) pending(`the writer set answered ${short(ws.error)}; writers.list-repos grades that`);
    if (!latestByRepo(ws.writers).get(member.did)?.present) fail("the member's write isn't tracked while the managing app answers write true", { ...evidence, writers: JSON.stringify(ws.writers).slice(0, 800) });
  } finally {
    rx.access = () => ({ read: false, write: false });
  }
});
