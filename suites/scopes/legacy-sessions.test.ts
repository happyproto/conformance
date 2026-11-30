// Legacy sessions (#legacy-sessions, from 2026-11-30). A PDS may take a
// full-password session on space methods, but should not take one created
// with an app password. The harness makes an app password with the
// account's own session, signs in with it, and tries a space write.
//
// The app password, and the session made from it, are setup: a host that
// won't issue either pends the row. The usual session's write, and
// getSession with the app-password session, are controls: a refusal under
// test is about space methods, not the space's state or an unreadable token.

import { assertion, fail, pending } from '../../harness/assert.ts';
import { http, json } from '../../harness/http.ts';
import { COLLECTION, ownerSpace, xrpcUrl } from '../fixtures.ts';
import { note } from '../repo.ts';

const short = (r: { status: number; body: unknown }) => `${r.status} ${JSON.stringify(r.body).slice(0, 300)}`;

assertion('scope.app-password-session-refused', async (ctx) => {
  const { owner, space } = await ownerSpace(ctx);
  const write = (rkey: string) => ({ space, repo: owner.did, collection: COLLECTION, rkey, record: note(rkey) });

  // Control: the account's usual session can write here.
  const control = await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.space.createRecord'), write('usual-session'));
  if (control.status >= 300) pending(`createRecord with the account's usual session answered ${short(control)}, so a refusal below couldn't be told apart`);

  const made = await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.server.createAppPassword'), { name: `conformance-${Date.now()}` });
  const appPassword = made.body?.password;
  if (made.status >= 300 || typeof appPassword !== 'string')
    pending(`createAppPassword (with a ${owner.auth.mode} session) answered ${short(made)}, so there's no app password to sign in with`);
  const bearer = (token: string) => ({ 'content-type': 'application/json', authorization: `Bearer ${token}` });
  try {
    const session = await http(xrpcUrl(owner.repoHost, 'com.atproto.server.createSession'), json({ identifier: owner.did, password: appPassword }));
    const token = session.body?.accessJwt;
    if (session.status >= 300 || typeof token !== 'string') pending(`createSession with the app password answered ${short(session)}`);
    // Control: the app-password session works on this host at all, so a
    // refusal below is about space methods, not a token the host can't read.
    const works = await http(xrpcUrl(owner.repoHost, 'com.atproto.server.getSession'), { headers: bearer(token) });
    if (works.status >= 300) pending(`getSession with the app-password session answered ${short(works)}, so the session doesn't work on this host at all`);

    const r = await http(xrpcUrl(owner.repoHost, 'com.atproto.space.createRecord'), {
      method: 'POST',
      headers: bearer(token),
      body: JSON.stringify(write('app-password-session')),
    });
    if (r.status === 429 || r.status >= 500) pending(`createRecord with the app-password session answered ${short(r)}`);
    if (r.status < 300) fail('createRecord with a session created from an app password was accepted', { status: r.status, body: JSON.stringify(r.body).slice(0, 500) });
    if (r.status !== 401 && r.status !== 403 && !/InvalidToken|AuthRequired|Forbidden/i.test(String(r.body?.error)))
      pending(`createRecord with the app-password session answered ${short(r)}, which isn't an authorization refusal`);
  } finally {
    // Leave no app password behind on the shared fixture account.
    await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.server.revokeAppPassword'), { name: made.body.name }).catch(() => undefined);
  }
});
