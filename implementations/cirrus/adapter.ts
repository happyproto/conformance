// Cirrus setup hooks (ungraded). Cirrus hosts one account per worker and has
// no createAccount: the account (a did:web on the instance's own hostname)
// and its keys are fixed by the worker's vars, set in compose.yml. Each
// harness user has its own instance, cirrus-<name>.test.
//
// Requests use the account's password session (createSession, then Bearer).
// Cirrus also serves OAuth; its consent isn't scripted yet.

import { createHash } from 'node:crypto';
import type { Adapter } from '../../harness/adapter.ts';
import { setup } from '../../harness/assert.ts';
import { fromSecret, type KeyPair } from '../../harness/crypto/keys.ts';
import { http, json } from '../../harness/http.ts';
import { bearer, createSpace, recordedMode } from '../../harness/setup.ts';

export const PASSWORD = 'password123';

/** The harness users that have a Cirrus instance (compose.yml). */
export const USERS = ['alice', 'bob'] as const;

/**
 * The throwaway keys compose.yml gives each instance: SIGNING_KEY
 * (secp256k1, `signing`) and SPACES_KEM_KEY (P-256, `kem`). They are fixed,
 * because the worker reads them at startup.
 */
export function accountKeys(name: string): { signing: KeyPair; kem: KeyPair } {
  const key = (curve: 'p256' | 'secp256k1', label: string) =>
    fromSecret(curve, new Uint8Array(createHash('sha256').update(`conformance cirrus ${name} ${label}`).digest()));
  return { signing: key('secp256k1', 'signing'), kem: key('p256', 'kem') };
}

export const adapter: Adapter = {
  setupMode: (m) => recordedMode(m, 'custom'),
  provisionAccount: (_ctx, name) =>
    setup(`Cirrus account ${name}`, async () => {
      if (!(USERS as readonly string[]).includes(name)) throw new Error(`Cirrus has an instance only for ${USERS.join(', ')}, not ${name}`);
      const handle = `cirrus-${name}.test`;
      const repoHost = `https://${handle}`;
      const r = await http(`${repoHost}/xrpc/com.atproto.server.createSession`, json({ identifier: handle, password: PASSWORD }));
      if (r.status !== 200 || typeof r.body?.accessJwt !== 'string') throw new Error(`createSession answered ${r.status}: ${JSON.stringify(r.body)}`);
      const { signing, kem } = accountKeys(name);
      return { did: r.body.did, handle, repoHost, auth: bearer(r.body.accessJwt), keys: { signing, others: [{ id: '#atproto_kem', key: kem }] } };
    }),
  createSpace: (ctx, owner, spaceType, policy) => createSpace(ctx.manifest, owner.repoHost, owner, spaceType, policy),
};
