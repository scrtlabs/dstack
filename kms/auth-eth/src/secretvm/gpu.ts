// SPDX-License-Identifier: Apache-2.0
//
// A3: NVIDIA GPU evidence (K2 passes it through from GetAppKey).
//
// The guest runs `gpu-attest` with nonce = sha256("secretvm-gpu-nonce:" ||
// SPKI of its RA-TLS client cert) and sends the resulting NRAS request
// ({nonce, arch, evidence_list}) as `gpu_evidence`. The KMS computes the same
// nonce from the client cert it verified, so the evidence is bound to this
// TLS session and cannot be replayed from another VM.
//
// Here the evidence is submitted to NVIDIA NRAS, every returned JWT is checked
// against NVIDIA's JWKS, and the per-GPU claims the policy needs are returned.
// Any problem throws: the caller turns it into a failed check.

import crypto from 'node:crypto';

export interface GpuEvidenceInput {
  /** hex, the nonce the KMS expects (from the client cert) */
  expectedNonce: string;
  /** raw `gpu_evidence` string from the guest */
  evidence: string;
}

export interface GpuClaims {
  id: string;
  hwmodel: string;
  driverVersion: string;
  vbiosVersion: string;
  ueid: string;
}

export interface GpuVerification {
  arch: string;
  gpus: GpuClaims[];
}

export type FetchFn = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
  text(): Promise<string>;
}>;

export interface GpuVerifierOptions {
  nrasUrl?: string;
  jwksUrl?: string;
  /** How long a fetched JWKS is reused. An unknown kid always refetches. */
  jwksCacheMs?: number;
  fetch?: FetchFn;
  now?: () => number;
}

export const DEFAULT_NRAS_URL = 'https://nras.attestation.nvidia.com/v4/attest/gpu';
export const DEFAULT_NRAS_JWKS_URL = 'https://nras.attestation.nvidia.com/.well-known/jwks.json';

const b64url = (s: string) => Buffer.from(s, 'base64url');
const normHex = (h: string) => (h.startsWith('0x') ? h.slice(2) : h).toLowerCase();

function decodeJwt(token: string) {
  if (typeof token !== 'string') throw new Error('NRAS token is not a string');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('NRAS token is not a JWT');
  return {
    header: JSON.parse(b64url(parts[0]).toString()) as Record<string, any>,
    claims: JSON.parse(b64url(parts[1]).toString()) as Record<string, any>,
    signed: Buffer.from(`${parts[0]}.${parts[1]}`),
    sig: b64url(parts[2]),
  };
}

export class GpuVerifier {
  private nrasUrl: string;
  private jwksUrl: string;
  private jwksCacheMs: number;
  private fetch: FetchFn;
  private now: () => number;
  private jwks?: { at: number; keys: Map<string, crypto.KeyObject> };

  constructor(o: GpuVerifierOptions = {}) {
    this.nrasUrl = o.nrasUrl ?? DEFAULT_NRAS_URL;
    this.jwksUrl = o.jwksUrl ?? DEFAULT_NRAS_JWKS_URL;
    this.jwksCacheMs = o.jwksCacheMs ?? 3600_000;
    this.fetch = o.fetch ?? (globalThis.fetch as unknown as FetchFn);
    this.now = o.now ?? Date.now;
  }

  async verify(input: GpuEvidenceInput): Promise<GpuVerification> {
    const expected = normHex(input.expectedNonce);
    if (!/^[0-9a-f]{64}$/.test(expected)) throw new Error('KMS did not supply a 32-byte expected nonce');

    let req: any;
    try {
      req = JSON.parse(input.evidence);
    } catch {
      throw new Error('gpu_evidence is not JSON');
    }
    if (typeof req?.nonce !== 'string' || normHex(req.nonce) !== expected) {
      throw new Error('gpu_evidence nonce is not bound to this request\'s client certificate');
    }
    if (!Array.isArray(req.evidence_list) || req.evidence_list.length === 0) {
      throw new Error('gpu_evidence has no GPUs');
    }

    const resp = await this.fetch(this.nrasUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: input.evidence,
    });
    if (!resp.ok) throw new Error(`NRAS returned ${resp.status}: ${(await resp.text()).slice(0, 200)}`);
    const body = (await resp.json()) as any;

    // [["JWT", <platform token>], {"GPU-0": <token>, ...}]
    if (!Array.isArray(body) || !Array.isArray(body[0]) || body[0][0] !== 'JWT') {
      throw new Error('NRAS response has no platform token');
    }
    const platform = await this.checkedClaims(body[0][1], 'platform token');
    if (platform['x-nvidia-overall-att-result'] !== true) throw new Error('NRAS overall attestation result is not true');
    if (typeof platform.eat_nonce !== 'string' || normHex(platform.eat_nonce) !== expected) {
      throw new Error('NRAS platform token nonce does not match');
    }

    const perGpu = body[1];
    if (!perGpu || typeof perGpu !== 'object' || Array.isArray(perGpu)) throw new Error('NRAS response has no per-GPU tokens');
    const ids = Object.keys(perGpu).sort();
    if (ids.length !== req.evidence_list.length) {
      throw new Error(`NRAS returned ${ids.length} GPU tokens for ${req.evidence_list.length} evidence entries`);
    }

    const gpus: GpuClaims[] = [];
    for (const id of ids) {
      const c = await this.checkedClaims(perGpu[id], `${id} token`);
      const flag = (k: string) => {
        if (c[k] !== true) throw new Error(`${id}: ${k} is not true`);
      };
      flag('x-nvidia-gpu-attestation-report-parsed');
      flag('x-nvidia-gpu-attestation-report-signature-verified');
      flag('x-nvidia-gpu-attestation-report-nonce-match');
      flag('x-nvidia-gpu-arch-check');
      if (c.measres !== 'success') throw new Error(`${id}: measurement result is ${c.measres}`);
      if (c.dbgstat !== 'disabled') throw new Error(`${id}: debug status is ${c.dbgstat}`);
      const str = (k: string) => {
        const v = c[k];
        if (typeof v !== 'string' || !v) throw new Error(`${id}: no ${k} claim`);
        return v;
      };
      gpus.push({
        id,
        hwmodel: str('hwmodel'),
        driverVersion: str('x-nvidia-gpu-driver-version'),
        vbiosVersion: str('x-nvidia-gpu-vbios-version'),
        ueid: str('ueid'),
      });
    }
    return { arch: String(req.arch ?? ''), gpus };
  }

  /** Signature (ES384 against NVIDIA's JWKS) and expiry, then the claims. */
  private async checkedClaims(token: string, what: string): Promise<Record<string, any>> {
    const t = decodeJwt(token);
    if (t.header.alg !== 'ES384') throw new Error(`${what}: unexpected alg ${t.header.alg}`);
    const key = await this.key(String(t.header.kid));
    const ok = crypto.verify('sha384', t.signed, { key, dsaEncoding: 'ieee-p1363' }, t.sig);
    if (!ok) throw new Error(`${what}: signature does not verify against NVIDIA JWKS`);
    if (typeof t.claims.exp === 'number' && t.claims.exp * 1000 < this.now()) throw new Error(`${what}: expired`);
    return t.claims;
  }

  private async key(kid: string): Promise<crypto.KeyObject> {
    const fresh = this.jwks && this.now() - this.jwks.at < this.jwksCacheMs;
    if (!fresh || !this.jwks!.keys.has(kid)) await this.loadJwks();
    const k = this.jwks!.keys.get(kid);
    if (!k) throw new Error(`NVIDIA JWKS has no key ${kid}`);
    return k;
  }

  private async loadJwks() {
    const resp = await this.fetch(this.jwksUrl);
    if (!resp.ok) throw new Error(`NVIDIA JWKS fetch returned ${resp.status}`);
    const body = (await resp.json()) as any;
    const keys = new Map<string, crypto.KeyObject>();
    for (const jwk of body?.keys ?? []) {
      if (!jwk.kid) continue;
      // Prefer the certificate when present, as secretvm-verify does.
      const x5c: string[] = jwk.x5c ?? [];
      keys.set(
        jwk.kid,
        x5c.length
          ? new crypto.X509Certificate(Buffer.from(x5c[0], 'base64')).publicKey
          : crypto.createPublicKey({ key: jwk, format: 'jwk' }),
      );
    }
    this.jwks = { at: this.now(), keys };
  }
}
