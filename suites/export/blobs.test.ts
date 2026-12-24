// A blob referenced by a space record, listed and fetched with a space
// credential (#blob-sync). The blob is uploaded with com.atproto.repo.uploadBlob
// as the owner, which is setup.

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { http } from '../../harness/http.ts';
import { COLLECTION, ownerSpace, xrpcUrl } from '../fixtures.ts';
import { note, writes } from '../repo.ts';
import { credentialed, publicSpace, setupOk, short, transient } from '../sync.ts';

assertion('export.blob-roundtrip', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const bytes = new Uint8Array(randomBytes(300));
  const up = await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.repo.uploadBlob'), bytes, { 'content-type': 'application/octet-stream' });
  const blob = up.body?.blob;
  const cid = blob?.ref?.$link;
  if (up.status !== 200 || typeof cid !== 'string') pending(`uploadBlob answered ${short(up)}`);
  setupOk('createRecord referencing the blob', await writes(repo).put('with-blob', note('blob', { file: blob })));
  const { sync } = await credentialed(repo);
  const headers = sync.present(owner.did);
  const listed = await http(xrpcUrl(owner.repoHost, 'com.atproto.space.listBlobs', { space: repo.space, repo: owner.did }), { headers });
  const got = await http(xrpcUrl(owner.repoHost, 'com.atproto.space.getBlob', { space: repo.space, repo: owner.did, cid }), { headers });
  const evidence = { cid, listBlobs: short(listed), getBlob: `${got.status} ${got.headers.get('content-type')} ${got.bytes.length} bytes` };
  if (transient(listed) || transient(got)) pending(`listBlobs or getBlob answered ${listed.status}, ${got.status}`);
  if (listed.status !== 200 || !(listed.body?.cids ?? []).includes(cid)) fail(`listBlobs with a credential doesn't list the blob ${COLLECTION}/with-blob references`, evidence);
  if (got.status !== 200) fail(`getBlob with a credential answered ${short(got)}`, evidence);
  if (!Buffer.from(got.bytes).equals(Buffer.from(bytes))) fail("getBlob's bytes aren't the uploaded blob's", evidence);
});
