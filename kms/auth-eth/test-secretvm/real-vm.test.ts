// SPDX-License-Identifier: Apache-2.0
//
// Real values from a running SecretVM (see fixtures/green-silkworm.json):
// the RTMR3 events the KMS extracts must replay to the quote's RTMR3, and a
// policy approved from the artifacts registry must allow the VM.

import { afterAll, beforeAll, describe, expect, test } from '@jest/globals';
import { createHash } from 'crypto';
import { Anvil, startAnvil } from './anvil';
import { SecretVmAppPolicy__factory } from '../typechain-types/factories/contracts/SecretVmAppPolicy__factory';
import { SecretVmAppPolicy } from '../typechain-types/contracts/SecretVmAppPolicy';
import {
  Kind,
  composePreimage,
  guestPlatformPreimage,
  hostPlatformPreimage,
  imagePreimage,
} from '../src/secretvm/preimage';
import { PolicyReader } from '../src/secretvm/policy';
import { SecretVmPolicyEngine } from '../src/secretvm/engine';
import { SecretVmBootInfo, TdxEvidence } from '../src/secretvm/types';

const fx = require('./fixtures/green-silkworm.json');
const tdx: TdxEvidence = fx.tdx;

/** dstack-util event digest: sha384(LE32(0x08000001) || ":" || name || ":" || payload). */
function eventDigest(name: string, payloadHex: string): Buffer {
  const type = Buffer.alloc(4);
  type.writeUInt32LE(0x08000001);
  return createHash('sha384')
    .update(Buffer.concat([type, Buffer.from(':'), Buffer.from(name), Buffer.from(':'), Buffer.from(payloadHex, 'hex')]))
    .digest();
}

function replayRtmr3(events: Array<[string, string]>): string {
  let mr = Buffer.alloc(48);
  for (const [name, payload] of events) mr = createHash('sha384').update(Buffer.concat([mr, eventDigest(name, payload)])).digest();
  return mr.toString('hex');
}

describe('real SecretVM values (green-silkworm, v0.0.35)', () => {
  let anvil: Anvil;
  let policy: SecretVmAppPolicy;
  let engine: SecretVmPolicyEngine;
  let bootInfo: SecretVmBootInfo;

  test('compose hash in the fixture is sha256 of the compose file', () => {
    expect(createHash('sha256').update(fx.dockerCompose).digest('hex')).toBe(tdx.rtmr3Events.composeHash);
  });

  test('RTMR3 events replay to the RTMR3 in the quote', () => {
    const e = tdx.rtmr3Events;
    expect(replayRtmr3([
      ['app-id', e.appId],
      ['compose-hash', e.composeHash],
      ['os-image-hash', e.osImageHash],
    ])).toBe(tdx.rtmr3);
    // The rootfs measured by the guest is the registry's rootfs for v0.0.35.
    expect(e.osImageHash).toBe(fx.registry.rootfs);
  });

  beforeAll(async () => {
    anvil = await startAnvil();
    const owner = await anvil.wallet.getAddress();
    policy = await new SecretVmAppPolicy__factory(anvil.wallet).deploy(owner, {
      requireTcbUpToDate: true, enforceHostPlatform: true, enforceHostAllowlist: false,
      requireGpu: false, enforceGpuHostAllowlist: false,
    });
    // The real VM's app id is a contract on Base; here the policy lives at a
    // new address, so the request is pointed at it. The checks do not use
    // the app id otherwise.
    const appId = (await policy.getAddress()).slice(2).toLowerCase();
    bootInfo = {
      tcbStatus: tdx.tcbStatus, advisoryIds: [], mrAggregated: '', mrSystem: '',
      osImageHash: tdx.rtmr3Events.osImageHash, appId, composeHash: tdx.rtmr3Events.composeHash,
      instanceId: '', deviceId: tdx.deviceId, tdx,
    };
    // What the customer approves, from the registry row and the compose file.
    await (await policy.approveBatch(
      [Kind.COMPOSE, Kind.IMAGE, Kind.GUEST_PLATFORM, Kind.HOST_PLATFORM],
      [
        composePreimage(createHash('sha256').update(fx.dockerCompose).digest('hex')),
        imagePreimage(tdx.rtmr1, tdx.rtmr2, fx.registry.rootfs),
        guestPlatformPreimage(tdx.mrTd, tdx.rtmr0),
        hostPlatformPreimage(tdx.mrSeam, tdx.teeTcbSvn, tdx.fmspc, tdx.pckTcb.components, tdx.pckTcb.pcesvn),
      ],
    )).wait();
    engine = new SecretVmPolicyEngine(new PolicyReader(anvil.provider, { cacheMs: 0 }));
  });

  afterAll(async () => anvil?.stop());

  test('allowed by a policy approved from the registry', async () => {
    const r = await engine.decide(bootInfo);
    expect(r.reason).toBe('');
    expect(r.isAllowed).toBe(true);
    expect(r.policy!.checks).toMatchObject({
      'cpu.debug': 'pass', 'cpu.tcb': 'pass', 'cpu.config_ids': 'pass', 'cpu.os_image': 'pass',
      'cpu.image': 'pass', 'cpu.guest_platform': 'pass', 'app.compose': 'pass',
      'platform.tdx_module': 'pass', 'platform.firmware': 'pass',
    });
  });

  test('the v0.0.35 medium template is another guest platform', async () => {
    // Same image, different VM size: RTMR0 changes (registry), so the guest
    // platform needs its own entry.
    const medium = JSON.parse(JSON.stringify(bootInfo));
    // RTMR0 of v0.0.35 medium prod from the secretvm-verify TDX registry.
    medium.tdx.rtmr0 = '09d747e568e012bb560b37604e25f1a83988037d8286e81bb97e46fb31ec4d35edf9e23236ae573265417e7ed2f89b99';
    const r = await engine.decide(medium);
    expect(r.policy!.checks['cpu.image']).toBe('pass');
    expect(r.policy!.checks['cpu.guest_platform']).toBe('fail');
  });
});
