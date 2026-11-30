// Space URIs (#addressing). Until 2026-11-12 a space URI is
// `at://{spaceDid}/space/{spaceType}/{skey}`; from 2026-11-25
// (proposals#146) it is `at:space/{spaceDid}/{spaceType}/{skey}`, and there
// is no `at://` form. Each row checks the form of the revision it grades.

import { assertion, fail, pending } from '../../harness/assert.ts';
import { AT_SPACE_REVISION } from '../../harness/actors/authority.ts';
import type { RunContext } from '../../harness/context.ts';
import { requestedMode } from '../../harness/setup.ts';
import { COLLECTION, ownerSpace, xrpcUrl } from '../fixtures.ts';
import { freshRepo, note, setupWrites, writes } from '../repo.ts';

const atSpace = (ctx: RunContext) => ctx.revision >= AT_SPACE_REVISION;

const DID = /^did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]$/;

/** The space's {did, type, skey}, read from a URI in either form. */
function spaceParts(uri: string): { did: string; type: string; skey: string } | undefined {
  const rest = uri.startsWith('at:space/') ? uri.slice('at:space/'.length).split('/') : uri.startsWith('at://') ? uri.slice('at://'.length).split('/') : undefined;
  if (!rest) return undefined;
  if (uri.startsWith('at://')) {
    if (rest[1] !== 'space') return undefined;
    rest.splice(1, 1);
  }
  const [did, type, skey] = rest;
  return did && type && skey ? { did, type, skey } : undefined;
}

/** The URI the revision expects for a space, or for a record in it. */
function expected(ctx: RunContext, s: { did: string; type: string; skey: string }, record?: { author: string; collection: string; rkey: string }) {
  const tail = record ? `/${record.author}/${record.collection}/${record.rkey}` : '';
  return atSpace(ctx) ? `at:space/${s.did}/${s.type}/${s.skey}${tail}` : `at://${s.did}/space/${s.type}/${s.skey}${tail}`;
}

assertion('addressing.space-uri-scheme', async (ctx) => {
  const { space } = await ownerSpace(ctx);
  // Only space.createSpace is graded: simplespace.createSpace is a pre-0016 setup path.
  if (requestedMode(ctx.manifest) === 'simplespace') pending('this run creates spaces through simplespace.createSpace, not space.createSpace');
  const evidence = { space };
  if (!space.startsWith('at:space/')) fail(`createSpace returned the space as ${space.slice(0, 200)}, not an at:space/ URI`, evidence);
  const s = spaceParts(space);
  if (!s || space !== expected(ctx, s)) fail('createSpace returned a space URI that is not at:space/{spaceDid}/{spaceType}/{skey}', evidence);
  if (!DID.test(s!.did)) fail(`the space URI's authority ${s!.did} is not a DID`, evidence);
});

assertion('addressing.record-uri-shape', async (ctx) => {
  const repo = await freshRepo(ctx);
  const { owner, space } = repo;
  const s = spaceParts(space);
  if (!s) fail(`createSpace returned ${space.slice(0, 200)}, which isn't a space URI in either form`, { space });
  await setupWrites(repo).put('listed', note('listed'));
  const want = (rkey: string) => expected(ctx, s!, { author: owner.did, collection: COLLECTION, rkey });
  const form = atSpace(ctx) ? 'at:space/{spaceDid}/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}' : 'at://{spaceDid}/space/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}';

  const c = await writes(repo).create(note('created'), 'created');
  if (c.status >= 300) fail(`createRecord answered ${c.status}`, { body: JSON.stringify(c.body).slice(0, 1000) });
  if (c.body?.uri !== want('created')) fail(`createRecord returned uri ${String(c.body?.uri).slice(0, 300)}, not ${form}`, { got: String(c.body?.uri), want: want('created') });

  const g = await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.space.getRecord', { space, repo: owner.did, collection: COLLECTION, rkey: 'listed' }));
  if (g.status !== 200) fail(`getRecord answered ${g.status}`, { body: JSON.stringify(g.body).slice(0, 1000) });
  if (g.body?.uri !== want('listed')) fail(`getRecord returned uri ${String(g.body.uri).slice(0, 300)}, not ${form}`, { got: String(g.body.uri), want: want('listed') });
});
