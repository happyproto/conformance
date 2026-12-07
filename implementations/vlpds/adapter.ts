// vlPDS setup hooks (ungraded). Accounts come from createAccount with a .test
// handle. vlPDS serves space data to OAuth sessions only: a password session
// gets no space reads, writes or delegation tokens. So each account signs in
// over OAuth with DPoP, through vlPDS's own sign-in and consent forms, as a
// loopback client, and the run records write_auth: oauth-dpop.

import type { Adapter } from '../../harness/adapter.ts';
import { setup } from '../../harness/assert.ts';
import { generate } from '../../harness/crypto/keys.ts';
import { authorize, loopbackClientId } from '../../harness/oauth/client.ts';
import { vlpdsConsent } from '../../harness/oauth/consent/vlpds.ts';
import { dpopSession } from '../../harness/oauth/session.ts';
import { createAccount, createSpace, PASSWORD, recordedMode } from '../../harness/setup.ts';

/**
 * Every space type, any authority, every collection, and managing spaces.
 * transition:generic covers the account methods the suites call outside
 * spaces, as a password session would.
 */
export const SCOPE = 'atproto transition:generic space:*?authority=*&collection=*&manage=create&manage=update&manage=delete';

export const adapter: Adapter = {
  setupMode: (m) => recordedMode(m, 'create-account'),
  provisionAccount: async (ctx, name) => {
    const made = await createAccount(ctx.baseUrl, name);
    return setup(`OAuth sign-in ${name}`, async () => {
      const clientId = loopbackClientId(SCOPE);
      const dpopKey = generate('p256');
      const tokens = await authorize({
        issuer: ctx.baseUrl,
        clientId,
        scope: SCOPE,
        loginHint: made.did,
        dpopKey,
        consent: vlpdsConsent(made.handle, PASSWORD, made.did),
      });
      return { ...made, auth: dpopSession(tokens, dpopKey, clientId) };
    });
  },
  createSpace: (ctx, owner, spaceType, policy) => createSpace(ctx.manifest, owner.repoHost, owner, spaceType, policy),
};
