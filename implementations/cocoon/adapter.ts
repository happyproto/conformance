// Cocoon setup hooks (ungraded). Accounts come from createAccount with a .test
// handle, and requests use the account's password session (Bearer), which
// 0016 doesn't name; Cocoon lets a password session read and write the
// account's own space repos. The run records write_auth: password-session.

import type { Adapter } from '../../harness/adapter.ts';
import { createAccount, createSpace, recordedMode } from '../../harness/setup.ts';

export const adapter: Adapter = {
  setupMode: (m) => recordedMode(m, 'create-account'),
  provisionAccount: (ctx, name) => createAccount(ctx.baseUrl, name),
  createSpace: (ctx, owner, spaceType, policy) => createSpace(ctx.manifest, owner.repoHost, owner, spaceType, policy),
};
