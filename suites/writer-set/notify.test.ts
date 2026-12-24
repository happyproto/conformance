// What the space host does with write notifications and registrations
// (#write-notifications, #registering-for-notifications,
// #the-sync-boundary-writer-set), and how a repo host retries a notification.
//
// For the space-host rows the harness is also a writer: a PLC DID of its own
// that sends notifyRepoUpdate (2026-10-29: notifyWrite) to the space host
// with service auth, as a repo host would. The space host isn't expected to
// check the data, so the harness sends any 32 bytes. The spec doesn't say
// what aud that service auth carries before 2026-12-01, so the harness tries
// the space authority, then the space host's did:web, and keeps whichever
// the host takes. From 2026-12-01 it's the space authority's DID.

import { randomBytes } from 'node:crypto';
import { assertion, fail, pending } from '../../harness/assert.ts';
import { authorityKey, ForeignAuthority } from '../../harness/actors/authority.ts';
import type { Received } from '../../harness/actors/receiver.ts';
import { authorityOf, latestByRepo, sameSpace, SpaceSync, type WriterSet } from '../../harness/actors/space-sync.ts';
import type { Account } from '../../harness/adapter.ts';
import type { RunContext } from '../../harness/context.ts';
import { HARNESS_DID } from '../../harness/actors/identity.ts';
import { hex } from '../../harness/crypto/bytes.ts';
import { signJwt } from '../../harness/crypto/jwt.ts';
import { generate, type KeyPair } from '../../harness/crypto/keys.ts';
import { http, type HttpResponse, json } from '../../harness/http.ts';
import { memberAccount, ownerSpace, settled, slow, SPACE_TYPE, xrpcUrl } from '../fixtures.ts';
import { note, type Repo, writes } from '../repo.ts';
import { commitOf, credentialed, foreignAuthority, publicSpace, received, setupOk, short, spaceHost, transient, unpad, until, useReceiver } from '../sync.ts';

const receiver = useReceiver();

const notifyMethod = (ctx: RunContext) => (settled(ctx) ? 'com.atproto.space.notifyRepoUpdate' : 'com.atproto.space.notifyWrite');

const TID_CHARS = '234567abcdefghijklmnopqrstuvwxyz';

/** A TID for `ms` since the epoch. */
function tid(ms: number): string {
  let v = (BigInt(ms) * 1000n) << 10n;
  let out = '';
  for (let i = 0; i < 13; i++) {
    out = TID_CHARS[Number(v & 31n)] + out;
    v >>= 5n;
  }
  return out;
}

const randomData = () => Buffer.from(randomBytes(32)).toString('base64');

let writerP: Promise<ForeignAuthority> | undefined;

/** The harness's own writer DID, registered in PLC once per run. */
const harnessWriter = (ctx: RunContext) => (writerP ??= ForeignAuthority.ensure(ctx.plc, authorityKey(`${process.env.CONFORMANCE_RUN_ID ?? 'local'} writer`)));

interface Notifier {
  host: string;
  aud?: string;
  send(o: { rev: string; data?: string; auth?: 'valid' | 'none' | 'forged'; aud?: string }): Promise<HttpResponse>;
}

/** Write notifications from the harness writer to `space`'s space host. */
async function notifier(ctx: RunContext, space: string, owner: Account): Promise<Notifier> {
  const writer = await harnessWriter(ctx);
  const host = await spaceHost(ctx, space, owner);
  const method = notifyMethod(ctx);
  const sign = (aud: string, key: KeyPair) => {
    const iat = Math.floor(Date.now() / 1000);
    return signJwt({ typ: 'JWT' }, { iss: writer.did, aud, lxm: method, iat, exp: iat + 60, jti: hex(randomBytes(16)) }, key);
  };
  const n: Notifier = {
    host,
    async send({ rev, data = randomData(), auth = 'valid', aud }) {
      const post = (aud: string) =>
        http(xrpcUrl(host, method), {
          ...json({ space, repo: writer.did, repoRev: rev, data: { $bytes: data } }),
          headers: { 'content-type': 'application/json', ...(auth === 'none' ? {} : { authorization: `Bearer ${sign(aud, auth === 'forged' ? generate('p256') : writer.key)}` }) },
        });
      if (aud) return post(aud);
      if (n.aud) return post(n.aud);
      let last: HttpResponse | undefined;
      for (const aud of [authorityOf(space), `did:web:${new URL(host).host}`]) {
        last = await post(aud);
        if (last.status !== 401 && last.status !== 403) {
          if (auth === 'valid' && last.status < 300) n.aud = aud;
          return last;
        }
      }
      return last!;
    },
  };
  if (ctx.revision >= AUDIENCE_NAMED) n.aud = authorityOf(space);
  return n;
}

/** The first revision that names the notification's audience: the space authority's DID. */
const AUDIENCE_NAMED = '2026-12-01';

const listedAs = (ws: WriterSet, did: string) => latestByRepo(ws.writers).get(did);

/** The writer set as a reader with a credential; a failed listing pends, since writers.list-repos grades it. */
async function listing(sync: SpaceSync, done: (ws: WriterSet) => boolean = () => true, ms = 10_000) {
  const ws = await until(() => sync.writers(), (w) => !!w.error || done(w), ms);
  if (ws.error) pending(`the writer set answered ${short(ws.error)}; writers.list-repos grades that`);
  return ws;
}

const shown = (ws: WriterSet) => JSON.stringify(ws.writers).slice(0, 1500);

/** A publicWrite space, a reader for its writer set, and the harness writer's control notification, listed. */
async function openSpace(ctx: RunContext) {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner, { publicWrite: true });
  const { sync } = await credentialed(repo);
  const n = await notifier(ctx, repo.space, owner);
  const writer = (await harnessWriter(ctx)).did;
  return { repo, sync, n, writer };
}

/** The control: a valid notification from the harness writer is taken and listed. */
async function control(sync: SpaceSync, n: Notifier, writer: string, rev = tid(Date.now()), data = randomData()) {
  const r = await n.send({ rev, data });
  if (r.status >= 300) pending(`a valid notification from the harness writer answered ${short(r)}`);
  const ws = await listing(sync, (w) => listedAs(w, writer)?.repoRev === rev);
  if (listedAs(ws, writer)?.repoRev !== rev) pending(`a valid notification from the harness writer was taken but never listed (${shown(ws)})`);
  return { rev, data, ws };
}

assertion('writers.future-rev-rejected', async (ctx) => {
  const { sync, n, writer } = await openSpace(ctx);
  const first = await control(sync, n, writer);
  const future = tid(Date.now() + 3_600_000);
  const r = await n.send({ rev: future });
  if (transient(r)) pending(`the notification with a future rev answered ${short(r)}`);
  const ws = await listing(sync);
  const evidence = { control: first.rev, future, answer: short(r), writers: shown(ws) };
  if (listedAs(ws, writer)?.repoRev === future) fail('the space host listed a repoRev an hour in the future', evidence);
  if (r.status < 300) fail('the space host accepted a notification whose repoRev is an hour in the future', evidence);
});

assertion('writers.stale-rev-ignored', async (ctx) => {
  const { sync, n, writer } = await openSpace(ctx);
  const now = Date.now();
  const kept = await control(sync, n, writer, tid(now));
  const answers = {
    lower: short(await n.send({ rev: tid(now - 60_000) })),
    equal: short(await n.send({ rev: kept.rev })),
  };
  const ws = await listing(sync);
  const entry = listedAs(ws, writer);
  const evidence = { ...answers, kept: JSON.stringify({ rev: kept.rev, data: kept.data }), writers: shown(ws) };
  if (entry?.repoRev !== kept.rev || unpad(entry?.data) !== unpad(kept.data)) fail('a notification with a lower or equal repoRev changed the repo in the writer set', evidence);
});

assertion('writers.unauthorized-write-rejected', async (ctx) => {
  const open = await openSpace(ctx);
  await control(open.sync, open.n, open.writer);
  const { owner } = await ownerSpace(ctx);
  const closed = await publicSpace(ctx, owner);
  const { sync } = await credentialed(closed);
  const n = await notifier(ctx, closed.space, owner);
  n.aud = open.n.aud;
  const rev = tid(Date.now());
  const r = await n.send({ rev });
  if (transient(r)) pending(`the notification answered ${short(r)}`);
  const ws = await listing(sync, (w) => !!listedAs(w, open.writer), 5_000);
  if (listedAs(ws, open.writer)?.present) fail('a writer that is not a member of a memberspace without publicWrite was added to the writer set', { answer: short(r), writers: shown(ws) });
});

assertion('writers.notify-requires-auth', async (ctx) => {
  const { sync, n, writer } = await openSpace(ctx);
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  for (const [name, auth] of [
    ['no service auth', 'none'],
    ["service auth from the writer's DID, signed with another key", 'forged'],
  ] as const) {
    const r = await n.send({ rev: tid(Date.now()), auth });
    answers[name] = short(r);
    if (transient(r)) pending(`${name} answered ${short(r)}`);
    if (r.status < 300) accepted.push(name);
  }
  const ws = await listing(sync, (w) => !!listedAs(w, writer), 5_000);
  const evidence = { answers: JSON.stringify(answers), writers: shown(ws) };
  if (listedAs(ws, writer)) fail('an unauthenticated write notification added its repo to the writer set', evidence);
  if (accepted.length) fail(`the space host accepted a write notification with ${accepted.join(' and ')}`, evidence);
  await control(sync, n, writer);
});

assertion('writers.notify-audience', async (ctx) => {
  const { sync, n, writer } = await openSpace(ctx);
  const space = sync.space;
  const answers: Record<string, string> = {};
  const accepted: string[] = [];
  const wrong = [`did:web:${new URL(n.host).host}`, HARNESS_DID].filter((d) => d !== authorityOf(space));
  for (const aud of wrong) {
    const r = await n.send({ rev: tid(Date.now()), aud });
    answers[`aud ${aud}`] = short(r);
    if (transient(r)) pending(`the notification addressed to ${aud} answered ${short(r)}`);
    if (r.status < 300) accepted.push(aud);
  }
  const ws = await listing(sync, (w) => !!listedAs(w, writer), 5_000);
  const evidence = { authority: authorityOf(space), answers: JSON.stringify(answers), writers: shown(ws) };
  if (listedAs(ws, writer)) fail('a write notification not addressed to the space authority added its repo to the writer set', evidence);
  if (accepted.length) fail(`the space host accepted a write notification addressed to ${accepted.join(' and ')}, not the space authority`, evidence);
  await control(sync, n, writer);
});

assertion('writers.only-writers-listed', async (ctx) => {
  const { repo, sync, writer } = await openSpace(ctx);
  const member = await memberAccount(ctx);
  setupOk('createRecord as the owner', await writes(repo).create(note('wrote')));
  const commit = await commitOf(repo.owner, repo.space);
  const ws = await listing(sync, (w) => listedAs(w, repo.owner.did)?.repoRev === commit.rev);
  const evidence = { writers: shown(ws), member: member.did, harnessWriter: writer };
  if (listedAs(ws, repo.owner.did)?.repoRev !== commit.rev) fail("the owner wrote, but the writer set doesn't list its repoRev", evidence);
  const listed = [member.did, writer].filter((d) => listedAs(ws, d));
  if (listed.length) fail(`the writer set lists accounts that may write in a publicWrite space but never wrote: ${listed.join(', ')}`, evidence);
});

assertion('writers.list-requires-credential', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const { sync } = await credentialed(repo);
  const ok = await sync.writersPage({});
  if (ok.status !== 200) pending(`listWriters with a credential answered ${short(ok)}; writers.list-repos grades that`);
  const r = await http(xrpcUrl(sync.host, 'com.atproto.space.listWriters', { space: repo.space }));
  if (transient(r)) pending(`listWriters with no auth answered ${short(r)}`);
  if (r.status < 400) fail('listWriters answered a request with no space credential', { answer: short(r) });
});

/** A notifySpaceUpdate to the receiver for `token` about `space`, of the given update kind. */
const toToken = (space: string, token: string, kind: string) => (e: Received) =>
  e.method === 'com.atproto.space.notifySpaceUpdate' && e.input.token === token && sameSpace(e.input.space, space) && String((e.input.update as Record<string, unknown>)?.$type ?? '').endsWith(kind);

assertion('writers.registrations-per-token', async (ctx) => {
  const rx = receiver();
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const [t1, t2] = [rx.issue(repo.space), rx.issue(repo.space)];
  await credentialed(repo, { receiver: rx, register: true, token: t1 });
  await credentialed(repo, { receiver: rx, register: true, token: t2 });
  const from = rx.mark();
  setupOk('createRecord as the owner', await writes(repo).create(note('both')));
  const [a, b] = await Promise.all([received(rx, from, toToken(repo.space, t1, '#repoWrite'), 1), received(rx, from, toToken(repo.space, t2, '#repoWrite'), 1)]);
  const missing = [a.length ? undefined : 'the first', b.length ? undefined : 'the second'].filter(Boolean);
  if (missing.length) fail(`two registrations on one endpoint with different tokens: ${missing.join(' and ')} got no write notice within 20 s`, { received: JSON.stringify(rx.since(from).map((e) => ({ method: e.method, input: e.input }))).slice(0, 1500) });
});

const updateSpace = (repo: Repo, policy: Record<string, unknown>) =>
  repo.owner.auth.request('POST', xrpcUrl(repo.owner.repoHost, 'com.atproto.space.updateSpace'), { space: repo.space, policy });

assertion('writers.denied-reauth-drops-registration', async (ctx) => {
  const rx = receiver();
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const token = rx.issue(repo.space);
  const { sync } = await credentialed(repo, { receiver: rx, register: true, token });
  let from = rx.mark();
  setupOk('createRecord as the owner', await writes(repo).create(note('before')));
  if (!(await received(rx, from, toToken(repo.space, token, '#repoWrite'), 1)).length) pending("the registration got no write notice before access was withdrawn; writers.notify-write-forwarded grades that");
  setupOk('updateSpace to drop publicRead', await updateSpace(repo, { $type: 'com.atproto.memberspace.policy' }));
  const again = await new SpaceSync(sync.host, repo.space, true).authorize({ notifyToken: token });
  if (again.status < 300) pending(`reauthorizing after publicRead was dropped still answered ${short(again)}; the policy rows grade that`);
  from = rx.mark();
  setupOk('createRecord as the owner', await writes(repo).create(note('after')));
  const late = await rx.maybe(toToken(repo.space, token, '#repoWrite'), 10_000, from);
  if (late) fail('after the space host denied a reauthorization with the registration, the registration still got a write notice', { reauthorize: short(again), notice: JSON.stringify(late.input).slice(0, 1000) });
});

/** removeWriter for `did` as the owner. */
const removeWriter = (repo: Repo, did: string) => repo.owner.auth.request('POST', xrpcUrl(repo.owner.repoHost, 'com.atproto.space.removeWriter'), { space: repo.space, repo: did });

assertion('writers.removal-notified', async (ctx) => {
  const rx = receiver();
  const { owner } = await ownerSpace(ctx);
  const member = await memberAccount(ctx);
  const repo = await publicSpace(ctx, owner, { publicWrite: true });
  const token = rx.issue(repo.space);
  await credentialed(repo, { receiver: rx, register: true, token });
  const from = rx.mark();
  setupOk('createRecord as the member', await writes({ ctx, owner: member, space: repo.space }).create(note('member')));
  const [write] = await received(rx, from, (e) => toToken(repo.space, token, '#repoWrite')(e) && (e.input.update as Record<string, unknown>).repo === member.did, 1);
  if (!write) pending("the member's write never reached the registration; writers.notify-write-forwarded grades that");
  const r = await removeWriter(repo, member.did);
  if (r.status >= 300) pending(`removeWriter answered ${short(r)}; writers.remove-writer grades that`);
  const [removed] = await received(rx, from, (e) => toToken(repo.space, token, '#repoRemoved')(e) && (e.input.update as Record<string, unknown>).repo === member.did, 1);
  const notices = rx.since(from, (e) => e.method === 'com.atproto.space.notifySpaceUpdate' && e.input.token === token).map((e) => e.input.update);
  const evidence = { notices: JSON.stringify(notices).slice(0, 1500) };
  if (!removed) fail('no #repoRemoved for the member reached the registration within 20 s of removeWriter', evidence);
  const u = removed!.input.update as Record<string, unknown>;
  const w = write!.input.update as Record<string, unknown>;
  if (typeof u.spaceRev !== 'string' || !(u.spaceRev > String(w.spaceRev))) fail(`the removal's spaceRev ${String(u.spaceRev)} doesn't follow the write's ${String(w.spaceRev)}`, evidence);
  const last = notices.filter((x) => x !== u).map((x) => String((x as Record<string, unknown>).spaceRev)).filter((s) => s < String(u.spaceRev)).sort().pop();
  if (u.prevSpaceRev !== last) fail(`the removal's prevSpaceRev is ${String(u.prevSpaceRev)}, not the previous notice's spaceRev ${last}`, evidence);
});

assertion('writers.write-false-blocks-retrack', async (ctx) => {
  const { owner } = await ownerSpace(ctx);
  const member = await memberAccount(ctx);
  const repo = await publicSpace(ctx, owner, { publicWrite: true });
  const { sync } = await credentialed(repo);
  const asMember = writes({ ctx, owner: member, space: repo.space });
  setupOk('createRecord as the member', await asMember.create(note('first')));
  const before = await listing(sync, (w) => !!listedAs(w, member.did)?.present);
  if (!listedAs(before, member.did)?.present) pending("the member's first write never showed in the writer set; writers.list-repos grades that");
  setupOk('removeWriter', await removeWriter(repo, member.did));
  setupOk('putMembers with write false', await owner.auth.request('POST', xrpcUrl(owner.repoHost, 'com.atproto.memberspace.putMembers'), { space: repo.space, members: [{ did: member.did, read: true, write: false }] }));
  const again = await asMember.create(note('again'));
  const ws = await listing(sync, (w) => !!listedAs(w, member.did)?.present, 10_000);
  if (listedAs(ws, member.did)?.present) fail('a removed writer on the member list with write false was tracked again after it wrote', { write: short(again), writers: shown(ws) });
});

assertion('xrpc.error.RegistrationNotConfirmed', async (ctx) => {
  const rx = receiver();
  const { owner } = await ownerSpace(ctx);
  const repo = await publicSpace(ctx, owner);
  const host = await spaceHost(ctx, repo.space, owner);
  const control = await new SpaceSync(host, repo.space, true).authorize({ notifyToken: rx.issue(repo.space) });
  if (control.status !== 200) pending(`authorizeSpaceSync with an endpoint that echoed the challenge answered ${short(control)}; writers.register-expiry grades registration`);
  rx.respond('com.atproto.space.confirmRegistration', (e) => (sameSpace(e.input.space, repo.space) ? { status: 200, body: { challenge: `${String(e.input.challenge)}x` } } : undefined));
  try {
    const r = await new SpaceSync(host, repo.space, true).authorize({ notifyToken: rx.issue(repo.space) });
    const evidence = { answer: short(r) };
    if (transient(r)) pending(`authorizeSpaceSync answered ${short(r)}`);
    if (r.status < 400 || r.status >= 500) fail(`authorizeSpaceSync with an endpoint that echoed the wrong challenge answered ${r.status}, not a 4xx`, evidence);
    if (r.body?.error !== 'RegistrationNotConfirmed') fail(`authorizeSpaceSync with an endpoint that echoed the wrong challenge answered ${JSON.stringify(r.body?.error ?? null)}, not RegistrationNotConfirmed`, evidence);
  } finally {
    rx.respond('com.atproto.space.confirmRegistration', undefined);
  }
});

/** How long a retry after a transient status may take: the harness's choice, since the spec sets no deadline. */
const RETRY_WINDOW_MS = slow() ? 15 * 60_000 : 120_000;
/** How long the harness watches for a retry after a permanent status: past a one-minute first backoff. */
const NO_RETRY_WINDOW_MS = 75_000;

assertion(
  'writers.notify-retry',
  async (ctx) => {
    const rx = receiver();
    const authority = await foreignAuthority(ctx, rx);
    const { owner } = await ownerSpace(ctx);
    const space = authority.space(SPACE_TYPE, ctx.revision);
    const method = notifyMethod(ctx);
    const about = (e: Pick<Received, 'method' | 'input'>) => e.method === method && sameSpace(e.input.space, space) && e.input.repo === owner.did;
    let armed: number | undefined;
    rx.respond(method, (e) => {
      if (!about(e) || armed === undefined) return undefined;
      const status = armed;
      armed = undefined;
      return { status, body: { error: status === 503 ? 'Unavailable' : 'InvalidRequest', message: 'scripted' } };
    });
    try {
      const w = writes({ ctx, owner, space });
      let from = rx.mark();
      setupOk('createRecord into a space under the harness authority', await w.create(note('first')));
      if (!(await received(rx, from, about, 1)).length) pending(`no ${method} reached the harness space host; writers.notify-write-sent grades that`);
      /** Answer the next notification with `status`; the scripted one, and every one after it for the same rev within `ms`. */
      const scripted = async (status: number, ms: number, enough: number) => {
        armed = status;
        from = rx.mark();
        setupOk('createRecord into a space under the harness authority', await w.create(note(`answered ${status}`)));
        const [first] = await received(rx, from, (e) => about(e) && e.answered === status, 1);
        if (!first) pending(`no ${method} for the second write reached the harness space host`);
        const rev = String(first!.input.repoRev);
        const again = await received(rx, from, (e) => about(e) && e.answered !== status && String(e.input.repoRev) >= rev, enough, ms);
        return { rev, again, seen: rx.since(from, about).map((e) => ({ rev: e.input.repoRev, answered: e.answered, at: e.at })) };
      };
      const t = await scripted(503, RETRY_WINDOW_MS, 1);
      if (!t.again.length && !slow()) pending(`the repo host didn't retry a ${method} answered 503 within ${RETRY_WINDOW_MS / 1000} s; a run with --slow waits 15 minutes`);
      if (!t.again.length) fail(`the repo host didn't retry a ${method} answered 503 within 15 minutes`, { seen: JSON.stringify(t.seen) });
      const p = await scripted(400, NO_RETRY_WINDOW_MS, 1);
      const retried = p.again.filter((e) => String(e.input.repoRev) === p.rev);
      if (retried.length) fail(`the repo host retried a ${method} answered 400 (permanent)`, { seen: JSON.stringify(p.seen) });
    } finally {
      rx.respond(method, undefined);
    }
  },
  { timeoutMs: RETRY_WINDOW_MS + NO_RETRY_WINDOW_MS + 90_000 },
);
