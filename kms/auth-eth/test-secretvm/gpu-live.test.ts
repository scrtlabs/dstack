// SPDX-License-Identifier: Apache-2.0
//
// GpuVerifier against the real NVIDIA NRAS with real evidence (H100 from the
// jedi SecretVM's /gpu). Network: runs only with NRAS_LIVE=1.

import { describe, expect, test } from '@jest/globals';
import fs from 'node:fs';
import path from 'node:path';
import { GpuVerifier } from '../src/secretvm/gpu';

const live = process.env.NRAS_LIVE === '1' ? describe : describe.skip;
const evidence = fs.readFileSync(path.join(__dirname, 'fixtures/gpu-evidence-h100-jedi.json'), 'utf8');
const nonce = JSON.parse(evidence).nonce as string;

live('GpuVerifier against NRAS (NRAS_LIVE=1)', () => {
  test('real H100 evidence verifies and yields the policy claims', async () => {
    const r = await new GpuVerifier().verify({ expectedNonce: nonce, evidence });
    expect(r.gpus).toHaveLength(1);
    expect(r.gpus[0].hwmodel).toBe('GH100');
    expect(r.gpus[0].driverVersion).toMatch(/^\d+\.\d+\.\d+$/);
    expect(r.gpus[0].ueid).toMatch(/^\d+$/);
  });

  test('the same evidence with a wrong arch is refused by NRAS', async () => {
    const wrong = JSON.stringify({ ...JSON.parse(evidence), arch: 'BLACKWELL' });
    await expect(new GpuVerifier().verify({ expectedNonce: nonce, evidence: wrong })).rejects.toThrow(/overall/);
  });

  test('a tampered evidence entry is refused', async () => {
    const e = JSON.parse(evidence);
    const b = Buffer.from(e.evidence_list[0].evidence, 'base64');
    b[100] ^= 0xff;
    e.evidence_list[0].evidence = b.toString('base64');
    await expect(new GpuVerifier().verify({ expectedNonce: nonce, evidence: JSON.stringify(e) })).rejects.toThrow();
  });
});
