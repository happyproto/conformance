// Read method shapes (#xrpc-api) and the lexicon errors a read or a create
// answers. Reads go as the owner's session.

import { isDeepStrictEqual } from 'node:util';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { authorityKey, ForeignAuthority } from '../../harness/actors/authority.ts';
import type { HttpResponse } from '../../harness/http.ts';
import { COLLECTION, xrpcUrl } from '../fixtures.ts';
import { freshRepo, note, type Repo, setupWrites, writes } from '../repo.ts';
import { short, transient } from '../sync.ts';

const read = (repo: Repo, nsid: string, params: Record<string, string> = {}) =>
  repo.owner.auth.request('GET', xrpcUrl(repo.owner.repoHost, nsid, { space: repo.space, repo: repo.owner.did, ...params }));

/** A fresh space with two records the owner wrote. */
async function twoRecords(ctx: Parameters<typeof freshRepo>[0]) {
  const repo = await freshRepo(ctx);
  const values = { a: note('a', { extra: 'one' }), b: note('b', { extra: 'two' }) };
  for (const [rkey, value] of Object.entries(values)) await setupWrites(repo).put(rkey, value);
  return { repo, values };
}

assertion('records.params-repo', async (ctx) => {
  const { repo } = await twoRecords(ctx);
  const answers: Record<string, string> = {};
  const refused: string[] = [];
  for (const nsid of ['com.atproto.space.getLatestCommit', 'com.atproto.space.getRepo', 'com.atproto.space.listRepoOps']) {
    const r = await read(repo, nsid);
    answers[nsid] = r.status === 200 ? '200' : short(r);
    if (transient(r)) pending(`${nsid} answered ${short(r)}`);
    if (r.status !== 200) refused.push(nsid);
  }
  if (refused.length) fail(`with space and repo, ${refused.join(', ')} did not answer 200`, { answers: JSON.stringify(answers) });
});

/** listRecords for the fixture collection, as the owner. */
async function list(repo: Repo, extra: Record<string, string> = {}) {
  const r = await read(repo, 'com.atproto.space.listRecords', { collection: COLLECTION, limit: '100', ...extra });
  if (transient(r)) pending(`listRecords answered ${short(r)}`);
  if (r.status !== 200 || !Array.isArray(r.body?.records)) fail(`listRecords answered ${short(r)}`, { answer: short(r) });
  return r.body.records as Record<string, unknown>[];
}

assertion('records.list-inlines-values', async (ctx) => {
  const { repo, values } = await twoRecords(ctx);
  const records = await list(repo);
  const evidence = { records: JSON.stringify(records).slice(0, 1500) };
  for (const [rkey, value] of Object.entries(values)) {
    const rec = records.find((x) => x.rkey === rkey) ?? fail(`listRecords left out ${rkey}`, evidence);
    if (rec.value === undefined) fail(`listRecords with no flags gave ${rkey} no value`, evidence);
    if (!isDeepStrictEqual(rec.value, value)) fail(`listRecords gave ${rkey} the value ${JSON.stringify(rec.value)}, not the one written`, evidence);
  }
});

assertion('records.list-exclude-values', async (ctx) => {
  const { repo, values } = await twoRecords(ctx);
  const full = await list(repo);
  const bare = await list(repo, { excludeValues: 'true' });
  const evidence = { full: JSON.stringify(full).slice(0, 1000), excluded: JSON.stringify(bare).slice(0, 1000) };
  for (const rkey of Object.keys(values)) {
    const a = full.find((x) => x.rkey === rkey) ?? pending(`listRecords with no flags left out ${rkey}; records.list-inlines-values grades that`);
    const b = bare.find((x) => x.rkey === rkey) ?? fail(`listRecords with excludeValues left out ${rkey}`, evidence);
    if (b.value !== undefined) fail(`listRecords with excludeValues still gave ${rkey} a value`, evidence);
    if (b.cid !== a.cid || b.collection !== a.collection) fail(`listRecords with excludeValues changed ${rkey}'s cid or collection`, evidence);
  }
});

/** A lexicon error: a 4xx whose body names `name`, with a string message if any. */
function expectError(r: HttpResponse, name: string, what: string) {
  const evidence = { answer: short(r) };
  if (transient(r)) pending(`${what} answered ${short(r)}`);
  if (r.status < 400 || r.status >= 500) fail(`${what} answered ${r.status}, not a 4xx`, evidence);
  if (r.body?.error !== name) fail(`${what} answered ${JSON.stringify(r.body?.error ?? null)}, not ${name}`, evidence);
  if (r.body.message !== undefined && typeof r.body.message !== 'string') fail(`the ${name} body has a message that is not a string`, evidence);
}

assertion('xrpc.error.RepoNotFound', async (ctx) => {
  const { repo } = await twoRecords(ctx);
  const elsewhere = await ForeignAuthority.ensure(ctx.plc, authorityKey(`${process.env.CONFORMANCE_RUN_ID ?? 'local'} unserved`));
  const r = await repo.owner.auth.request('GET', xrpcUrl(repo.owner.repoHost, 'com.atproto.space.getLatestCommit', { space: repo.space, repo: elsewhere.did }));
  expectError(r, 'RepoNotFound', `getLatestCommit for ${elsewhere.did}, which the host doesn't serve,`);
});

assertion('xrpc.error.RecordNotFound', async (ctx) => {
  const { repo } = await twoRecords(ctx);
  const r = await read(repo, 'com.atproto.space.getRecord', { collection: COLLECTION, rkey: 'missing' });
  expectError(r, 'RecordNotFound', 'getRecord for a missing rkey');
});

assertion('xrpc.error.RecordAlreadyExists', async (ctx) => {
  const { repo } = await twoRecords(ctx);
  const r = await writes(repo).create(note('again'), 'a');
  expectError(r, 'RecordAlreadyExists', 'createRecord with an rkey already in the repo');
});
