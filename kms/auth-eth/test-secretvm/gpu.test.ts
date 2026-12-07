// SPDX-License-Identifier: Apache-2.0
//
// GpuVerifier against a fake NRAS and JWKS signed with a local P-384 key.

import { describe, expect, test } from '@jest/globals';
import crypto from 'node:crypto';
import { FetchFn, GpuVerifier } from '../src/secretvm/gpu';

const NONCE = 'ab'.repeat(32);
const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
const other = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });

function jwt(claims: Record<string, unknown>, key = privateKey, kid = 'nv-1'): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const head = `${enc({ alg: 'ES384', kid })}.${enc(claims)}`;
  const sig = crypto.sign('sha384', Buffer.from(head), { key, dsaEncoding: 'ieee-p1363' });
  return `${head}.${sig.toString('base64url')}`;
}

function gpuClaims(o: Record<string, unknown> = {}) {
  return {
    hwmodel: 'GH100 A01 GSP BROM',
    ueid: '123456789012345678901234567890',
    dbgstat: 'disabled',
    measres: 'success',
    'x-nvidia-gpu-driver-version': '550.90.07',
    'x-nvidia-gpu-vbios-version': '96.00.9F.00.01',
    'x-nvidia-gpu-attestation-report-parsed': true,
    'x-nvidia-gpu-attestation-report-signature-verified': true,
    'x-nvidia-gpu-attestation-report-nonce-match': true,
    'x-nvidia-gpu-arch-check': true,
    ...o,
  };
}

interface Fake {
  nonce?: string;
  gpus?: number;
  platform?: Record<string, unknown>;
  gpu?: Record<string, unknown>;
  key?: crypto.KeyObject;
  nrasStatus?: number;
}

function fakeFetch(f: Fake = {}) {
  const calls: string[] = [];
  const fetch: FetchFn = async (url, init) => {
    calls.push(url);
    if (url.endsWith('jwks.json')) {
      const jwk = publicKey.export({ format: 'jwk' });
      return { ok: true, status: 200, json: async () => ({ keys: [{ ...jwk, kid: 'nv-1' }] }), text: async () => '' };
    }
    const req = JSON.parse(init!.body!);
    const n = f.gpus ?? req.evidence_list.length;
    const perGpu: Record<string, string> = {};
    for (let i = 0; i < n; i++) perGpu[`GPU-${i}`] = jwt(gpuClaims(f.gpu), f.key);
    const body = [
      ['JWT', jwt({ 'x-nvidia-overall-att-result': true, eat_nonce: f.nonce ?? req.nonce, ...f.platform }, f.key)],
      perGpu,
    ];
    const status = f.nrasStatus ?? 200;
    return { ok: status === 200, status, json: async () => body, text: async () => 'nras error' };
  };
  return { fetch, calls };
}

const evidence = (nonce = NONCE, gpus = 2) =>
  JSON.stringify({
    nonce,
    arch: 'HOPPER',
    evidence_list: Array.from({ length: gpus }, () => ({ evidence: 'AA==', certificate: 'AA==' })),
  });

const verify = (f: Fake = {}, ev = evidence(), expected = NONCE) =>
  new GpuVerifier({ fetch: fakeFetch(f).fetch }).verify({ expectedNonce: expected, evidence: ev });

describe('GpuVerifier', () => {
  test('returns the per-GPU claims the policy checks', async () => {
    const r = await verify();
    expect(r.arch).toBe('HOPPER');
    expect(r.gpus).toHaveLength(2);
    expect(r.gpus[0]).toEqual({
      id: 'GPU-0',
      hwmodel: 'GH100 A01 GSP BROM',
      driverVersion: '550.90.07',
      vbiosVersion: '96.00.9F.00.01',
      ueid: '123456789012345678901234567890',
    });
  });

  test('evidence made for another client certificate is refused before NRAS', async () => {
    const { fetch, calls } = fakeFetch();
    const v = new GpuVerifier({ fetch });
    await expect(v.verify({ expectedNonce: NONCE, evidence: evidence('cd'.repeat(32)) })).rejects.toThrow(/not bound/);
    expect(calls).toHaveLength(0);
  });

  test('a token not signed by the NVIDIA key is refused', async () => {
    await expect(verify({ key: other.privateKey })).rejects.toThrow(/signature does not verify/);
  });

  test('NRAS nonce mismatch, failed overall result, debug GPU and bad measurements are refused', async () => {
    await expect(verify({ nonce: 'ee'.repeat(32) })).rejects.toThrow(/nonce does not match/);
    await expect(verify({ platform: { 'x-nvidia-overall-att-result': false } })).rejects.toThrow(/overall/);
    await expect(verify({ gpu: { dbgstat: 'enabled' } })).rejects.toThrow(/debug status/);
    await expect(verify({ gpu: { measres: 'fail' } })).rejects.toThrow(/measurement result/);
    await expect(verify({ gpu: { 'x-nvidia-gpu-attestation-report-nonce-match': false } })).rejects.toThrow(/nonce-match/);
  });

  test('a GPU missing from the NRAS answer is refused', async () => {
    await expect(verify({ gpus: 1 })).rejects.toThrow(/1 GPU tokens for 2/);
  });

  test('expired tokens, NRAS errors and malformed evidence are refused', async () => {
    await expect(verify({ platform: { exp: 1 } })).rejects.toThrow(/expired/);
    await expect(verify({ nrasStatus: 400 })).rejects.toThrow(/NRAS returned 400/);
    await expect(verify({}, 'not json')).rejects.toThrow(/not JSON/);
    await expect(verify({}, evidence(NONCE, 0))).rejects.toThrow(/no GPUs/);
  });

  test('JWKS is fetched once and reused', async () => {
    const { fetch, calls } = fakeFetch();
    const v = new GpuVerifier({ fetch });
    await v.verify({ expectedNonce: NONCE, evidence: evidence() });
    await v.verify({ expectedNonce: NONCE, evidence: evidence() });
    expect(calls.filter((u) => u.endsWith('jwks.json'))).toHaveLength(1);
  });
});
