// An OAuth session as a WriteAuth: each request carries a DPoP proof bound
// to the access token, and the token is refreshed shortly before it
// expires, so a run longer than one access token keeps working.

import type { WriteAuth } from '../adapter.ts';
import type { KeyPair } from '../crypto/keys.ts';
import type { HttpResponse } from '../http.ts';
import { discover, OAuthError, type TokenSet } from './client.ts';
import { dpopRequest, NonceStore } from './dpop.ts';

/** Refresh this long before the access token expires. */
const REFRESH_MARGIN_MS = 60_000;

export function dpopSession(tokens: TokenSet, key: KeyPair, clientId: string): WriteAuth {
  let current = tokens;
  const nonces = new NonceStore();
  let refreshing: Promise<void> | undefined;

  async function refresh(): Promise<void> {
    if (!current.refreshToken) throw new Error('the OAuth session has no refresh token');
    const as = await discover(current.issuer);
    const r = await dpopRequest(key, 'POST', as.token_endpoint, {
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: current.refreshToken, client_id: clientId }).toString(),
      nonces,
    });
    if (r.status >= 300 || !r.body?.access_token) throw new OAuthError('token', r.status, r.body);
    current = {
      ...current,
      accessToken: r.body.access_token,
      refreshToken: r.body.refresh_token ?? current.refreshToken,
      expiresAt: typeof r.body.expires_in === 'number' ? new Date(Date.now() + r.body.expires_in * 1000).toISOString() : undefined,
      scope: typeof r.body.scope === 'string' ? r.body.scope : current.scope,
    };
  }

  async function fresh(): Promise<void> {
    if (!current.expiresAt || Date.parse(current.expiresAt) - Date.now() > REFRESH_MARGIN_MS) return;
    // One refresh at a time: a refresh token is single use.
    refreshing ??= refresh().finally(() => {
      refreshing = undefined;
    });
    await refreshing;
  }

  return {
    mode: 'oauth-dpop',
    async request(method, url, body, headers = {}): Promise<HttpResponse> {
      await fresh();
      return dpopRequest(key, method, url, {
        accessToken: current.accessToken,
        nonces,
        headers: body === undefined || body instanceof Uint8Array ? headers : { ...headers, 'content-type': 'application/json' },
        body: body === undefined ? undefined : body instanceof Uint8Array ? new Uint8Array(body) : JSON.stringify(body),
      });
    },
  };
}
