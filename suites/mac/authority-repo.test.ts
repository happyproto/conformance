// MACs on the space authority's own repo (#publishing-to-readers). The other
// mac rows read the space owner's repo. On a standalone space host the owner
// is a user whose repo the host may hold without that user's #atproto_kem
// key. These rows read the authority's repo instead: a space created with
// publishPolicy has com.atproto.space.policy/self there, and the authority's
// host holds the authority's KEM key, so it can MAC that repo. On a PDS the
// authority is the owner, and the rows read the same repo the others do.
//
// The reader presents a space credential. When the host won't issue one, the
// authority publishes no #atproto_kem, or the policy record isn't there, the
// row pends: those are graded elsewhere, or aren't this row's check.

import { assertion, fail, pending, setup } from '../../harness/assert.ts';
import { Resolver } from '../../harness/actors/identity.ts';
import { verificationKey } from '../../harness/actors/plc.ts';
import { authorityOf } from '../../harness/actors/space-sync.ts';
import { Syncer, type MacCheck, type Target } from '../../harness/actors/syncer.ts';
import { http } from '../../harness/http.ts';
import type { RunContext } from '../../harness/context.ts';
import { recordFromFields } from '../../harness/crypto/macsig.ts';
import { parseDictionary } from '../../harness/crypto/sf.ts';
import { ownerSpace, SPACE_TYPE, settled } from '../fixtures.ts';
import { commitOrFail } from '../repo.ts';
import { credentialed, spaceHost } from '../sync.ts';

const POLICY_COLLECTION = 'com.atproto.space.policy';
const NOT_BEFORE_G2 = 'no 2026-10-29 test; this row is graded from 2026-11-12';

const sigEvidence = (mac: MacCheck) => ({ covered: mac.header ?? null, signature_input: mac.signatureInput ?? null, signature: mac.signature ?? null });

/** A credential reader aimed at the authority's repo in a fresh publishPolicy space. */
async function authorityReader(ctx: RunContext): Promise<{ syncer: Syncer; target: Target; evidence: Record<string, string> }> {
  const { owner } = await ownerSpace(ctx);
  const space = await ctx.adapter.createSpace(ctx, owner, SPACE_TYPE, {
    $type: 'com.atproto.memberspace.policy',
    publicRead: true,
    publishPolicy: true,
  });
  const authority = authorityOf(space);
  const host = await spaceHost(ctx, space, owner);
  const { sync } = await credentialed({ ctx, owner, space });
  const doc = await setup('resolve the authority DID document', () => new Resolver(ctx.plc).resolve(authority));
  const kem = verificationKey(doc, 'atproto_kem');
  if (!kem) pending(`the space authority ${authority} publishes no #atproto_kem, so no MAC can be requested for its repo`);
  const syncer = new Syncer((url, headers) => http(url, { headers: { ...headers, ...sync.present(authority) } }), { macsig: true });
  return {
    syncer,
    target: { repoHost: host, space, repo: authority, authorKem: kem! },
    evidence: { read_auth: 'space-credential', space, authority, repo_host: host },
  };
}

assertion('mac.authority-repo-commit-valid', async (ctx) => {
  if (!settled(ctx)) pending(NOT_BEFORE_G2);
  const { syncer, target, evidence } = await authorityReader(ctx);
  const { response, mac } = await syncer.commit(target);
  const ev = { ...evidence, status: response.status, ...sigEvidence(mac), commit: (JSON.stringify(response.body?.commit) ?? 'none').slice(0, 800) };
  if (response.status === 404 || response.status === 400)
    pending(`getLatestCommit for the authority's repo answered ${response.status}: the host may hold no repo for the authority, which publishPolicy should have created`);
  if (response.status !== 200) fail(`getLatestCommit for the authority's repo answered ${response.status}`, ev);
  commitOrFail(response.body?.commit);
  if (!mac.present) fail('a read of the authority repo with a space credential and a MAC request came back with no MAC', ev);
  if (!mac.verified) fail(`the authority repo's commit MAC doesn't verify against the authority's #atproto_kem: ${mac.reason}`, ev);
});

assertion('mac.authority-repo-record-valid', async (ctx) => {
  if (!settled(ctx)) pending(NOT_BEFORE_G2);
  const { syncer, target, evidence } = await authorityReader(ctx);
  const { response, uri, mac } = await syncer.record(target, POLICY_COLLECTION, 'self');
  const ev = { ...evidence, status: response.status, uri, ...sigEvidence(mac), body: JSON.stringify(response.body).slice(0, 1000) };
  if (response.status === 404 || response.status === 400)
    pending(`getRecord for ${POLICY_COLLECTION}/self in the authority's repo answered ${response.status}: the space's policy isn't published there`);
  if (response.status !== 200) fail(`getRecord for the published policy answered ${response.status}`, ev);
  if (!mac.present) fail('a read of the authority repo with a space credential and a MAC request came back with no MAC', ev);
  if (!mac.verified) fail(`the published policy record's MAC doesn't verify against the authority's #atproto_kem: ${mac.reason}`, ev);
  const covered = recordFromFields(parseDictionary(mac.header!));
  if (typeof covered !== 'string') {
    if (response.body?.uri !== undefined && response.body.uri !== covered.uri) fail(`getRecord's uri ${response.body.uri} differs from the MAC's ${covered.uri}`, ev);
    if (response.body?.cid !== undefined && response.body.cid !== covered.cid) fail(`getRecord's cid ${response.body.cid} differs from the MAC's ${covered.cid}`, ev);
  }
});
