// The KEM key across account migration (#account-migration, from
// 2026-12-01). A host reserves one with reserveKemKey and lists it in
// getRecommendedDidCredentials, and a PDS should refuse a PLC operation that
// drops or replaces the KEM key it holds.
//
// A host may want service auth to reserve a key for a DID it doesn't serve
// yet, so a refused reservation for an unused DID is retried with the
// account's session and no DID.
//
// To sign PLC operations the harness needs a rotation key on the DID, so the
// account for the second row is created with the harness's key as its
// recovery key. A host that won't add one pends that row.

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending, setup } from '../../harness/assert.ts';
import { type UnsignedOp, verificationKey } from '../../harness/actors/plc.ts';
import { base32, hex } from '../../harness/crypto/bytes.ts';
import { didKey, generate, parseDidKey, type PublicKey } from '../../harness/crypto/keys.ts';
import { http, json } from '../../harness/http.ts';
import { bearer, PASSWORD } from '../../harness/setup.ts';
import { ownerSpace, xrpcUrl } from '../fixtures.ts';
import { short, transient } from '../sync.ts';

assertion('migration.kem-key-reserved', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const unused = `did:plc:${base32(randomBytes(15)).slice(0, 24)}`;
  const url = xrpcUrl(owner.repoHost, 'com.atproto.server.reserveKemKey');
  const forDid = await http(url, json({ did: unused }));
  const reserved = forDid.status === 401 || forDid.status === 403 ? await owner.auth.request('POST', url, {}) : forDid;
  if (transient(reserved)) pending(`reserveKemKey answered ${short(reserved)}`);
  if (reserved.status !== 200) fail(`reserveKemKey answered ${short(reserved)}`, { forDid: short(forDid), answer: short(reserved) });
  const kemKey = reserved.body?.kemKey;
  let key: PublicKey | undefined;
  try {
    key = parseDidKey(String(kemKey));
  } catch (e) {
    fail(`reserveKemKey answered kemKey ${JSON.stringify(kemKey)}, not a did:key: ${(e as Error).message}`, { answer: short(reserved) });
  }
  if (key!.curve !== 'p256') fail(`reserveKemKey answered a ${key!.curve} key, not P-256`, { kemKey: String(kemKey) });

  const doc = await setup('resolve the owner DID document', () => ctx.plc.resolve(owner.did));
  const published = verificationKey(doc, 'atproto_kem');
  if (!published) pending("the owner's DID document publishes no #atproto_kem key; mac.kem-key-published grades that");
  const recommended = await owner.auth.request('GET', xrpcUrl(owner.repoHost, 'com.atproto.identity.getRecommendedDidCredentials'));
  if (transient(recommended)) pending(`getRecommendedDidCredentials answered ${short(recommended)}`);
  if (recommended.status !== 200) fail(`getRecommendedDidCredentials answered ${short(recommended)}`, { answer: short(recommended) });
  const listed = recommended.body?.verificationMethods?.atproto_kem;
  if (listed !== didKey(published!)) fail(`getRecommendedDidCredentials lists atproto_kem ${JSON.stringify(listed)}, not the published #atproto_kem ${didKey(published!)}`, { answer: short(recommended) });
});

type Change = (op: Omit<UnsignedOp, 'prev'>) => Omit<UnsignedOp, 'prev'>;

assertion('migration.plc-op-keeps-kem-key', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const host = owner.repoHost;
  const recovery = generate('p256');
  const handle = `kem-${hex(randomBytes(4))}.test`;
  const made = await http(xrpcUrl(host, 'com.atproto.server.createAccount'), json({ handle, email: `${handle}@example.invalid`, password: PASSWORD, recoveryKey: didKey(recovery) }));
  if (made.status !== 200 || typeof made.body?.accessJwt !== 'string' || typeof made.body?.did !== 'string') pending(`createAccount with a recovery key answered ${short(made)}`);
  const did: string = made.body.did;
  const auth = bearer(made.body.accessJwt);
  const head = await setup('read the account from PLC', () => ctx.plc.head(did));
  if (!head.op.rotationKeys.includes(didKey(recovery))) pending(`the host left the requested recovery key out of the DID's rotation keys ${JSON.stringify(head.op.rotationKeys)}`);
  const held = head.op.verificationMethods.atproto_kem;
  if (!held) pending("the new account's DID document names no atproto_kem key; mac.kem-key-published grades that");

  const submit = async (change: Change) =>
    auth.request('POST', xrpcUrl(host, 'com.atproto.identity.submitPlcOperation'), { operation: await ctx.plc.signUpdate(did, recovery, change) });
  const control = await submit((op) => op);
  if (control.status >= 300) pending(`submitPlcOperation with an operation that keeps the PDS's credentials answered ${short(control)}`);

  const answers: Record<string, string> = { control: short(control) };
  const accepted: string[] = [];
  const cases: [string, Change][] = [
    ['an operation without atproto_kem', (op) => ({ ...op, verificationMethods: Object.fromEntries(Object.entries(op.verificationMethods).filter(([k]) => k !== 'atproto_kem')) })],
    ['an operation naming another KEM key', (op) => ({ ...op, verificationMethods: { ...op.verificationMethods, atproto_kem: didKey(generate('p256')) } })],
  ];
  for (const [name, change] of cases) {
    const r = await submit(change);
    answers[name] = short(r);
    if (transient(r)) pending(`${name} answered ${short(r)}`);
    if (r.status < 300) accepted.push(name);
  }
  const after = await setup('read the account from PLC', () => ctx.plc.head(did));
  const evidence = { held, now: String(after.op.verificationMethods.atproto_kem), answers: JSON.stringify(answers).slice(0, 2000) };
  if (accepted.length) fail(`submitPlcOperation accepted ${accepted.join(' and ')}`, evidence);
  if (after.op.verificationMethods.atproto_kem !== held) fail('the DID document no longer names the KEM key the PDS holds', evidence);
});
