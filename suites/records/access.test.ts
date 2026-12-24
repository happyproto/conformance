// Who may read and write a publicRead space (#access-control, #read-access).
// A publicRead space issues a credential to anyone, but the reads still need
// one, and a credential never authorizes a write.

import { assertion, fail, pending } from '../../harness/assert.ts';
import type { SpaceSync } from '../../harness/actors/space-sync.ts';
import { Syncer, type Target } from '../../harness/actors/syncer.ts';
import type { RunContext } from '../../harness/context.ts';
import { http, type HttpResponse, json } from '../../harness/http.ts';
import { COLLECTION, ownerSpace, settled, xrpcUrl } from '../fixtures.ts';
import { createOp, note, type Repo, setupWrites } from '../repo.ts';
import { credentialed, credentialSyncer, publicSpace, short, transient } from '../sync.ts';

/** A publicRead space with a record, and a credential the host issued for it. */
async function bench(ctx: RunContext) {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  await setupWrites(repo).put('kept', note('kept'));
  const { sync } = await credentialed(repo);
  const { target } = await credentialSyncer(ctx, sync, owner);
  return { repo, sync, target };
}

type Read = [name: string, call: (s: Syncer, t: Target, h: Record<string, string>) => Promise<HttpResponse>];

const READS: Read[] = [
  ['getLatestCommit', async (s, t) => (await s.commit(t)).response],
  ['getRecord', async (s, t) => (await s.record(t, COLLECTION, 'kept')).response],
  ['listRecords', (s, t, h) => http(xrpcUrl(t.repoHost, 'com.atproto.space.listRecords', { space: t.space, repo: t.repo, collection: COLLECTION }), { headers: h })],
  ['getRepo', async (s, t) => (await s.archive(t)).response],
  ['listRepoOps', (s, t) => s.request(t, 'com.atproto.space.listRepoOps', s.keyShare(t).headers)],
];

assertion('records.public-read-needs-credential', async (ctx) => {
  const { repo, sync, target } = await bench(ctx);
  const credential = sync.present(repo.owner.did);
  const withCredential = new Syncer((url, h) => http(url, { headers: { ...h, ...credential } }), { macsig: settled(ctx) });
  const anonymous = new Syncer((url, h) => http(url, { headers: h }), { macsig: settled(ctx) });
  const answers: Record<string, string> = {};
  const served: string[] = [];
  for (const [name, call] of READS) {
    const ok = await call(withCredential, target, credential);
    if (ok.status !== 200) pending(`${name} with the credential answered ${short(ok)}, so its refusal without one can't be judged`);
    const r = await call(anonymous, target, {});
    answers[name] = short(r);
    if (transient(r)) pending(`${name} with no auth answered ${short(r)}`);
    if (r.status < 400) served.push(name);
  }
  if (served.length) fail(`a publicRead space's repo was served with no credential or session: ${served.join(', ')}`, { answers: JSON.stringify(answers).slice(0, 2000) });
});

/** The four write methods, sent with only the credential, each as a write the owner's session could make. */
function credentialWrites(repo: Repo, sync: SpaceSync) {
  const { owner, space } = repo;
  const post = (nsid: string, body: Record<string, unknown>) =>
    http(xrpcUrl(owner.repoHost, nsid), { ...json({ space, repo: owner.did, ...body }), headers: { 'content-type': 'application/json', ...sync.present(owner.did) } });
  return [
    ['createRecord', () => post('com.atproto.space.createRecord', { collection: COLLECTION, rkey: 'by-credential-create', record: note('create') })],
    ['putRecord', () => post('com.atproto.space.putRecord', { collection: COLLECTION, rkey: 'by-credential-put', record: note('put') })],
    ['deleteRecord', () => post('com.atproto.space.deleteRecord', { collection: COLLECTION, rkey: 'kept' })],
    ['applyWrites', () => post('com.atproto.space.applyWrites', { writes: [createOp('by-credential-apply', note('apply'))] })],
  ] as const;
}

assertion('records.write-refuses-credential', async (ctx) => {
  const { repo, sync } = await bench(ctx);
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  for (const [name, call] of credentialWrites(repo, sync)) {
    const r = await call();
    answers[name] = short(r);
    if (transient(r)) pending(`${name} with only a credential answered ${short(r)}`);
    if (r.status < 300) accepted.push(name);
  }
  const get = (rkey: string) => repo.owner.auth.request('GET', xrpcUrl(repo.owner.repoHost, 'com.atproto.space.getRecord', { space: repo.space, repo: repo.owner.did, collection: COLLECTION, rkey }));
  const state: Record<string, number> = {};
  for (const rkey of ['by-credential-create', 'by-credential-put', 'by-credential-apply', 'kept']) {
    const r = await get(rkey);
    if (transient(r)) pending(`getRecord ${rkey} as the owner answered ${short(r)}`);
    state[rkey] = r.status;
  }
  const changed = Object.entries(state).filter(([rkey, status]) => (rkey === 'kept' ? status !== 200 : status === 200));
  const evidence = { answers: JSON.stringify(answers).slice(0, 2000), getRecord: JSON.stringify(state) };
  if (changed.length) fail(`a write sent with only a space credential took effect: ${changed.map(([k]) => k).join(', ')}`, evidence);
  if (accepted.length) fail(`a write sent with only a space credential was accepted: ${accepted.join(', ')}`, evidence);
});
