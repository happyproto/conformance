// Space references the hosts must refuse (#addressing), and the skey limits a
// host enforces (#space-key-skey).

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { authorityOf } from '../../harness/actors/space-sync.ts';
import type { Account } from '../../harness/adapter.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import type { HttpResponse } from '../../harness/http.ts';
import { COLLECTION, ownerSpace, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { note, writes } from '../repo.ts';
import { short, transient } from '../sync.ts';

const getSpace = (owner: Account, space: string) => owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.space.getSpace', { space }));

/** Each probe is refused, after a control that answers 200. */
async function refused(control: () => Promise<HttpResponse>, probes: [string, () => Promise<HttpResponse>][]) {
  const ok = await control();
  if (ok.status !== 200) pending(`the well-formed request answered ${short(ok)}, so a refusal can't be judged`);
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  for (const [name, call] of probes) {
    const r = await call();
    answers[name] = short(r);
    if (transient(r)) pending(`${name} answered ${short(r)}`);
    if (r.status < 300) accepted.push(name);
  }
  if (accepted.length) fail(`accepted: ${accepted.join('; ')}`, { answers: JSON.stringify(answers).slice(0, 2000) });
}

assertion('addressing.did-not-handle', async (ctx) => {
  const { owner, space } = await ownerSpace(ctx);
  if (authorityOf(space) !== owner.did) pending(`the owner's space is under ${authorityOf(space)}, not the owner's DID, so the harness has no handle to put in its place`);
  const byHandle = space.replace(owner.did, owner.handle);
  await refused(
    () => getSpace(owner, space),
    [
      [`getSpace for ${byHandle}`, () => getSpace(owner, byHandle)],
      [`createRecord into ${byHandle}`, () => writes({ ctx, owner, space: byHandle }).create(note('by handle'))],
    ],
  );
});

assertion('addressing.space-ref-length', async (ctx) => {
  const { owner, space } = await ownerSpace(ctx);
  const toDid = `at:space/${authorityOf(space)}`;
  const toCollection = `${space}/${owner.did}/${COLLECTION}`;
  await refused(
    () => getSpace(owner, space),
    [
      [`getSpace for ${toDid}`, () => getSpace(owner, toDid)],
      [`getSpace for ${toCollection}`, () => getSpace(owner, toCollection)],
    ],
  );
});

assertion('addressing.skey-limits', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const create = (skey: string) =>
    owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.createSpace'), { spaceType: SPACE_TYPE, skey, policy: { $type: 'com.atproto.memberspace.policy' } });
  const cases: [string, string][] = [
    ['513 bytes', `k${hex(randomBytes(256))}`],
    ['512 bytes', `k${hex(randomBytes(255))}k`],
    ['"bad skey!"', 'bad skey!'],
    ['".."', '..'],
  ];
  const out: string[] = [];
  for (const [name, skey] of cases) out.push(`${name}: ${(await create(skey)).status}`);
  return `createSpace with an skey of ${out.join(', ')}`;
});
