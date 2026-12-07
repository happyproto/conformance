// vlPDS headless consent: the same HTML forms a browser fills in. The
// authorize page sets a device cookie, and each form carries a CSRF token
// bound to that cookie and the request. Sign in with the account password,
// then approve the consent screen for the account's DID. The approval
// answers 303 with the client's redirect URL.

import { http, type HttpResponse } from '../../http.ts';
import type { AuthServer, Consent } from '../client.ts';

const csrfOf = (r: HttpResponse): string => {
  const html = typeof r.body === 'string' ? r.body : '';
  const m = html.match(/name="csrf"\s+value="([^"]+)"/) ?? html.match(/value="([^"]+)"\s+name="csrf"/);
  if (!m) throw new Error(`vlPDS consent: no CSRF token in the page (${r.status})`);
  return m[1];
};

export function vlpdsConsent(identifier: string, password: string, did: string): Consent {
  return {
    async approve(as: AuthServer, { requestUri, clientId }) {
      const page = await http(`${as.authorization_endpoint}?${new URLSearchParams({ request_uri: requestUri, client_id: clientId })}`);
      const cookie = (page.headers.get('set-cookie') ?? '').split(';')[0];
      if (page.status !== 200 || !cookie) throw new Error(`vlPDS authorize page answered ${page.status} without a device cookie`);
      const post = (path: string, fields: Record<string, string>) =>
        http(new URL(path, as.issuer).toString(), {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
          body: new URLSearchParams({ request_uri: requestUri, ...fields }).toString(),
        });
      const signedIn = await post('/oauth/authorize/sign-in', { csrf: csrfOf(page), identifier, password });
      if (signedIn.status === 303) return redirectOf(signedIn);
      if (signedIn.status !== 200) throw new Error(`vlPDS sign-in answered ${signedIn.status}`);
      const approved = await post('/oauth/authorize/consent', { csrf: csrfOf(signedIn), did, action: 'allow' });
      return redirectOf(approved);
    },
  };
}

function redirectOf(r: HttpResponse): string {
  const loc = r.headers.get('location');
  if (r.status !== 303 || !loc) throw new Error(`vlPDS consent answered ${r.status}, not a redirect to the client`);
  return loc;
}
