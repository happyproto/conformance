// The KEM key's separation from the signing key (#kem-key), and a MAC request
// that also asks for a signature under another tag (#requesting-a-mac).

import { assertion, fail, pending } from '../../harness/assert.ts';
import { verificationKey } from '../../harness/actors/plc.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { syncerExportSecret } from '../../harness/crypto/kem.ts';
import { didKey, generate } from '../../harness/crypto/keys.ts';
import { COMMIT_PROFILE, macRequestList } from '../../harness/crypto/macsig.ts';
import { serializeDictionary } from '../../harness/crypto/sf.ts';
import { ownerSpace, settled } from '../fixtures.ts';
import { note, setupWrites } from '../repo.ts';
import { credentialed, credentialSyncer, publicSpace, short, transient } from '../sync.ts';
import { requireAuthorKem, requireMac } from './precondition.ts';

assertion('mac.kem-key-dedicated', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const doc = await ctx.plc.resolve(owner.did);
  const kem = verificationKey(doc, 'atproto_kem') ?? pending('no #atproto_kem key (graded by mac.kem-key-published)');
  const signing = verificationKey(doc, 'atproto') ?? pending(`${owner.did}'s DID document lists no #atproto key`);
  if (kem.curve === signing.curve && hex(kem.compressed) === hex(signing.compressed)) fail('#atproto_kem is the same key as #atproto', { key: didKey(kem) });
});

assertion('mac.other-tags-ignored', async (ctx) => {
  if (!settled(ctx)) pending('no 2026-10-29 test; this row is graded from 2026-11-12');
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  await setupWrites(repo).put('m', note('tags'));
  const { sync } = await credentialed(repo);
  const { syncer, target } = await credentialSyncer(ctx, sync, owner);
  const kem = requireAuthorKem(target);
  const control = await syncer.commit(target);
  if (control.response.status !== 200 || !control.mac?.verified) pending(`a plain commit MAC request answered ${short(control.response)}; mac.commit-header-present and mac.commit-valid grade that`);
  const eph = generate('p256');
  const other = { ...macRequestList(COMMIT_PROFILE, generate('p256')), params: [['keyid', didKey(generate('p256'))], ['tag', 'conformance-other']] as [string, string][] };
  const header = serializeDictionary([['mac', macRequestList(COMMIT_PROFILE, eph)], ['other', other]]);
  const ks = { headers: { 'accept-signature': header }, secret: syncerExportSecret(eph, kem), keyid: didKey(eph) };
  const { response, mac } = await syncer.commit(target, ks);
  const evidence = { request: header, status: response.status, mac: JSON.stringify(mac).slice(0, 1500) };
  if (transient(response)) pending(`getLatestCommit answered ${short(response)}`);
  if (response.status !== 200) fail(`getLatestCommit with a commit MAC request and one under another tag answered ${short(response)}`, evidence);
  requireMac(mac, true, evidence);
  if (!mac.verified) fail(`the commit MAC doesn't verify when the request also asks for another tag: ${mac.reason}`, evidence);
});
