// The PLC actor: mint did:plc identities in the stack's own directory, and
// resolve DID documents and the keys the spec names (#atproto, #atproto_kem).

import { sha256 } from '@noble/hashes/sha2.js';
import { b64url, base32 } from '../crypto/bytes.ts';
import { encode } from '../crypto/drisl.ts';
import { curveOf, didKey, type KeyPair, parseMultikey, type PublicKey } from '../crypto/keys.ts';
import { http, json } from '../http.ts';

export interface GenesisInput {
  rotation: KeyPair;
  signing: PublicKey;
  kem?: PublicKey;
  handle?: string;
  pdsUrl: string;
}

export interface UnsignedOp {
  type: 'plc_operation';
  rotationKeys: string[];
  verificationMethods: Record<string, string>;
  alsoKnownAs: string[];
  services: Record<string, { type: string; endpoint: string }>;
  prev: string | null;
}

export function genesisOp(g: GenesisInput): UnsignedOp {
  const verificationMethods: Record<string, string> = { atproto: didKey(g.signing) };
  if (g.kem) verificationMethods.atproto_kem = didKey(g.kem);
  return {
    type: 'plc_operation',
    rotationKeys: [didKey(g.rotation)],
    verificationMethods,
    alsoKnownAs: g.handle ? [`at://${g.handle}`] : [],
    services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: g.pdsUrl } },
    prev: null,
  };
}

/** Sign with the rotation key (low-S, sha256 of the DRISL bytes) and derive the DID. */
export function signGenesis(op: UnsignedOp, rotation: KeyPair): { did: string; signed: UnsignedOp & { sig: string } } {
  const sig = curveOf(rotation.curve).sign(encode(op as never), rotation.secret, { lowS: true });
  const signed = { ...op, sig: b64url(sig) };
  const did = `did:plc:${base32(sha256(encode(signed as never))).slice(0, 24)}`;
  return { did, signed };
}

export class Plc {
  readonly url: string;
  constructor(url: string) {
    this.url = url.replace(/\/$/, '');
  }

  async register(g: GenesisInput): Promise<string> {
    const { did, signed } = signGenesis(genesisOp(g), g.rotation);
    const r = await http(`${this.url}/${did}`, json(signed));
    if (r.status >= 300) throw new Error(`PLC refused the genesis op for ${did} (${r.status}): ${JSON.stringify(r.body)}`);
    return did;
  }

  /**
   * Apply a change to a DID's current state as a signed update op (rotation
   * key `rotation`, which must be one of the DID's rotation keys). `prev` is
   * the CID of the newest op, from the directory's audit log.
   */
  async update(did: string, rotation: KeyPair, change: (op: Omit<UnsignedOp, 'prev'>) => Omit<UnsignedOp, 'prev'>): Promise<void> {
    const signed = await this.signUpdate(did, rotation, change);
    const r = await http(`${this.url}/${did}`, json(signed));
    if (r.status >= 300) throw new Error(`PLC refused the update op for ${did} (${r.status}): ${JSON.stringify(r.body)}`);
  }

  /** The signed update op `update` would send, for a caller to submit elsewhere (e.g. through a PDS). */
  async signUpdate(did: string, rotation: KeyPair, change: (op: Omit<UnsignedOp, 'prev'>) => Omit<UnsignedOp, 'prev'>): Promise<UnsignedOp & { sig: string }> {
    const { cid, op: current } = await this.head(did);
    const op = { ...change(current), prev: cid };
    const sig = curveOf(rotation.curve).sign(encode(op as never), rotation.secret, { lowS: true });
    return { ...op, sig: b64url(sig) };
  }

  /** The DID's newest live op, without its sig and prev, and that op's CID. */
  async head(did: string): Promise<{ cid: string; op: Omit<UnsignedOp, 'prev'> }> {
    const log = await http(`${this.url}/${did}/log/audit`);
    if (log.status !== 200 || !Array.isArray(log.body) || !log.body.length) throw new Error(`PLC has no audit log for ${did} (${log.status})`);
    const live = (log.body as { cid: string; nullified?: boolean; operation: UnsignedOp & { sig?: string } }[]).filter((e) => !e.nullified);
    const last = live[live.length - 1];
    if (!last) throw new Error(`PLC has no live op for ${did}`);
    const { sig: _sig, prev: _prev, ...op } = last.operation;
    return { cid: last.cid, op };
  }

  async resolve(did: string): Promise<DidDocument> {
    // Accounts with a did:web identity (Cirrus) resolve over https, so the
    // suites' plc.resolve works for either method.
    if (did.startsWith('did:web:')) {
      const host = decodeURIComponent(did.slice('did:web:'.length));
      const w = await http(`https://${host}/.well-known/did.json`);
      if (w.status !== 200) throw new Error(`did:web ${did}: ${w.status}`);
      return w.body as DidDocument;
    }
    const r = await http(`${this.url}/${did}`);
    if (r.status !== 200) throw new Error(`PLC has no document for ${did} (${r.status})`);
    return r.body as DidDocument;
  }
}

export interface DidDocument {
  id: string;
  alsoKnownAs?: string[];
  verificationMethod?: { id: string; type: string; controller: string; publicKeyMultibase: string }[];
  service?: { id: string; type: string; serviceEndpoint: string }[];
}

/** A verification method by fragment (e.g. "atproto_kem"), checked against the spec's #kem-key shape. */
export function verificationKey(doc: DidDocument, fragment: string): PublicKey | null {
  const vm = doc.verificationMethod?.find((m) => m.id === `${doc.id}#${fragment}` || m.id === `#${fragment}`);
  if (!vm || vm.type !== 'Multikey' || vm.controller !== doc.id) return null;
  return parseMultikey(vm.publicKeyMultibase);
}

export function serviceEndpoint(doc: DidDocument, fragment: string): string | null {
  return doc.service?.find((s) => s.id === `#${fragment}` || s.id === `${doc.id}#${fragment}`)?.serviceEndpoint ?? null;
}
