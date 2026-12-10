// SPDX-License-Identifier: Apache-2.0
//
// Policy engine against real contracts on anvil: SecretVmAppPolicy (the app,
// owned by the "customer") and DstackKms (app registry).

import { afterAll, beforeAll, describe, expect, jest, test } from '@jest/globals';
import { ethers } from 'ethers';
import { Anvil, startAnvil } from './anvil';
import { SecretVmAppPolicy__factory } from '../typechain-types/factories/contracts/SecretVmAppPolicy__factory';
import { SecretVmAppPolicy } from '../typechain-types/contracts/SecretVmAppPolicy';
import { DstackKms__factory } from '../typechain-types/factories/contracts/DstackKms__factory';
import { ERC1967Proxy__factory } from '../typechain-types/factories/@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy__factory';
import { DstackKms } from '../typechain-types/contracts/DstackKms';
import {
  Kind,
  composePreimage,
  gpuHostPreimage,
  gpuProfilePreimage,
  guestPlatformPreimage,
  hostPlatformPreimage,
  hostPreimage,
  imagePreimage,
  valueHash,
} from '../src/secretvm/preimage';
import { PolicyReader } from '../src/secretvm/policy';
import { SecretVmPolicyEngine } from '../src/secretvm/engine';
import { SecretVmBootInfo } from '../src/secretvm/types';
import { GpuVerification } from '../src/secretvm/gpu';

const GPU_NONCE = 'ab'.repeat(32);
const H100 = { hwmodel: 'GH100 A01 GSP BROM', driverVersion: '550.90.07', vbiosVersion: '96.00.9F.00.01' };
const gpuResult = (ueids: string[]): GpuVerification => ({
  arch: 'HOPPER',
  gpus: ueids.map((ueid, i) => ({ id: `GPU-${i}`, ...H100, ueid })),
});

const hex = (byte: number, len: number) => Buffer.alloc(len, byte).toString('hex');

function bootInfo(appId: string): SecretVmBootInfo {
  const compose = hex(0xc0, 32);
  const rootfs = hex(0xf5, 32);
  return {
    tcbStatus: 'UpToDate',
    advisoryIds: [],
    mrAggregated: hex(0, 32),
    mrSystem: hex(0, 32),
    osImageHash: rootfs,
    appId: appId.slice(2).toLowerCase(),
    composeHash: compose,
    instanceId: hex(0x1d, 20),
    deviceId: hex(0xde, 32),
    tdx: {
      mrTd: hex(0x7d, 48),
      rtmr0: hex(0x10, 48),
      rtmr1: hex(0x11, 48),
      rtmr2: hex(0x12, 48),
      rtmr3: hex(0x13, 48),
      tdAttributes: '0000001000000000', // SEPT_VE_DISABLE set, DEBUG clear
      xfam: 'e702060000000000',
      mrConfigId: hex(0, 48),
      mrOwner: hex(0, 48),
      mrOwnerConfig: hex(0, 48),
      mrSeam: hex(0x5e, 48),
      mrSignerSeam: hex(0, 48),
      seamAttributes: hex(0, 8),
      teeTcbSvn: '05010200000000000000000000000000',
      teeTcbSvn2: '',
      qeSvn: 8,
      pceSvn: 13,
      fmspc: '00806f050000',
      pckTcb: { components: [3, 3, 2, 2, 4, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0], pcesvn: 13 },
      tcbStatus: 'UpToDate',
      advisoryIds: [],
      platformTcbStatus: 'UpToDate',
      qeTcbStatus: 'UpToDate',
      deviceId: hex(0xde, 32),
      rtmr3Events: {
        appId: appId.slice(2).toLowerCase(),
        composeHash: compose,
        osImageHash: rootfs,
        instanceId: hex(0x1d, 20),
        dockerFilesHash: '',
        keyProvider: '',
        names: ['app-id', 'compose-hash', 'os-image-hash'],
      },
    },
  };
}

const flags = (o: Partial<Record<string, boolean>> = {}) => ({
  requireTcbUpToDate: true,
  enforceHostPlatform: false,
  enforceHostAllowlist: false,
  requireGpu: false,
  enforceGpuHostAllowlist: false,
  ...o,
});

describe('SecretVM policy engine on anvil', () => {
  let anvil: Anvil;
  let kms: DstackKms;
  let policy: SecretVmAppPolicy;
  let appId: string;
  let engine: SecretVmPolicyEngine;
  let base: SecretVmBootInfo;
  // What the stub GPU verifier answers next: claims, or an error to throw.
  let gpuAnswer: GpuVerification | Error = gpuResult(['ueid-0', 'ueid-1']);
  const gpuCalls: { expectedNonce: string; evidence: string }[] = [];
  const withGpu = () => mutate((b) => (b.gpu = { expectedNonce: GPU_NONCE, evidence: '{"nonce":"…"}' }));

  const t = () => base.tdx;
  const preimages = () => ({
    compose: composePreimage(base.composeHash, base.tdx.rtmr3Events.dockerFilesHash),
    image: imagePreimage(t().rtmr1, t().rtmr2, t().rtmr3Events.osImageHash),
    guest: guestPlatformPreimage(t().mrTd, t().rtmr0),
    hostPlatform: hostPlatformPreimage(t().mrSeam, t().teeTcbSvn, t().fmspc, t().pckTcb.components, t().pckTcb.pcesvn),
    host: hostPreimage(t().deviceId),
  });
  const decide = (b: SecretVmBootInfo = base) => engine.decide(b);
  const mutate = (f: (b: SecretVmBootInfo) => void) => {
    const b = JSON.parse(JSON.stringify(base));
    f(b);
    return b as SecretVmBootInfo;
  };

  beforeAll(async () => {
    anvil = await startAnvil();
    const owner = await anvil.wallet.getAddress();
    const impl = await new DstackKms__factory(anvil.wallet).deploy();
    const init = impl.interface.encodeFunctionData('initialize', [owner, ethers.ZeroAddress]);
    const proxy = await new ERC1967Proxy__factory(anvil.wallet).deploy(await impl.getAddress(), init);
    kms = DstackKms__factory.connect(await proxy.getAddress(), anvil.wallet);

    policy = await new SecretVmAppPolicy__factory(anvil.wallet).deploy(owner, flags());
    appId = await policy.getAddress();
    await (await kms.registerApp(appId)).wait();

    base = bootInfo(appId);
    const p = preimages();
    await (
      await policy.approveBatch([Kind.COMPOSE, Kind.IMAGE, Kind.GUEST_PLATFORM], [p.compose, p.image, p.guest])
    ).wait();

    const reader = new PolicyReader(anvil.provider, { kmsContract: await kms.getAddress(), cacheMs: 0 });
    engine = new SecretVmPolicyEngine(reader, async () => '', {
      verify: async (input) => {
        gpuCalls.push(input);
        if (gpuAnswer instanceof Error) throw gpuAnswer;
        return gpuAnswer;
      },
    });
  });

  afterAll(async () => anvil?.stop());

  test('preimages hash the same way as the contract', async () => {
    const p = preimages();
    for (const v of Object.values(p)) {
      expect(await policy.valueHashOf(v)).toBe(valueHash(v));
    }
  });

  test('approved values: allow, with a full decision record', async () => {
    const r = await decide();
    expect(r.reason).toBe('');
    expect(r.isAllowed).toBe(true);
    expect(r.policy!.policyVersion).toBe(1);
    expect(r.policy!.policyContract).toBe(appId);
    expect(r.policy!.policyHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(r.policy!.checks).toMatchObject({
      'app.registered': 'pass',
      'cpu.debug': 'pass',
      'cpu.tcb': 'pass',
      'cpu.config_ids': 'pass',
      'cpu.os_image': 'pass',
      'cpu.image': 'pass',
      'cpu.guest_platform': 'pass',
      'app.compose': 'pass',
      'platform.tdx_module': 'pass',
      'platform.firmware': 'skip',
      'platform.host': 'skip',
      'gpu.present': 'skip',
    });
  });

  const denials: Array<[string, string, (b: SecretVmBootInfo) => void]> = [
    ['different kernel (RTMR1)', 'cpu.image', (b) => (b.tdx.rtmr1 = hex(0x99, 48))],
    ['different initramfs (RTMR2)', 'cpu.image', (b) => (b.tdx.rtmr2 = hex(0x99, 48))],
    ['different rootfs in RTMR3', 'cpu.image', (b) => {
      b.tdx.rtmr3Events.osImageHash = hex(0x99, 32);
      b.osImageHash = hex(0x99, 32);
    }],
    ['host lies about os_image_hash in vm_config', 'cpu.os_image', (b) => (b.osImageHash = hex(0x98, 32))],
    ['no os-image-hash event', 'cpu.os_image', (b) => (b.tdx.rtmr3Events.osImageHash = '')],
    ['different OVMF (MRTD)', 'cpu.guest_platform', (b) => (b.tdx.mrTd = hex(0x99, 48))],
    ['different VM template (RTMR0)', 'cpu.guest_platform', (b) => (b.tdx.rtmr0 = hex(0x99, 48))],
    ['unapproved compose', 'app.compose', (b) => {
      b.composeHash = hex(0x99, 32);
      b.tdx.rtmr3Events.composeHash = hex(0x99, 32);
    }],
    ['compose differs from RTMR3', 'app.compose', (b) => (b.composeHash = hex(0x98, 32))],
    ['docker-files added by the host', 'app.compose', (b) => (b.tdx.rtmr3Events.dockerFilesHash = hex(0xdf, 32))],
    ['malformed docker-files hash', 'app.compose', (b) => (b.tdx.rtmr3Events.dockerFilesHash = hex(0xdf, 31))],
    ['debug TD', 'cpu.debug', (b) => (b.tdx.tdAttributes = '0100001000000000')],
    ['SEPT_VE_DISABLE off', 'cpu.debug', (b) => (b.tdx.tdAttributes = '0000000000000000')],
    ['TCB out of date', 'cpu.tcb', (b) => (b.tdx.tcbStatus = 'OutOfDate')],
    ['MROWNER set by host', 'cpu.config_ids', (b) => (b.tdx.mrOwner = hex(1, 48))],
    ['MRCONFIGID set by host', 'cpu.config_ids', (b) => (b.tdx.mrConfigId = hex(1, 48))],
    ['non-Intel TDX module', 'platform.tdx_module', (b) => (b.tdx.mrSignerSeam = hex(1, 48))],
    ['malformed RTMR1 length', 'cpu.image', (b) => (b.tdx.rtmr1 = hex(0x11, 32))],
  ];

  test.each(denials)('%s: deny on %s', async (_name, check, f) => {
    const r = await decide(mutate(f));
    expect(r.isAllowed).toBe(false);
    expect(r.policy!.checks[check]).toBe('fail');
    expect(r.reason).toContain(check);
  });

  test('the stock DstackKms boot check never allows a SecretVmAppPolicy app', async () => {
    const rootfs = '0x' + base.osImageHash;
    await (await kms.addOsImageHash(rootfs)).wait();
    const [ok, reason] = await kms.isAppAllowed({
      appId, composeHash: '0x' + base.composeHash, instanceId: ethers.ZeroAddress,
      deviceId: ethers.ZeroHash, mrAggregated: ethers.ZeroHash, mrSystem: ethers.ZeroHash,
      osImageHash: rootfs, tcbStatus: 'UpToDate', advisoryIds: [],
    });
    expect(ok).toBe(false);
    expect(reason).toMatch(/policy engine/);
  });

  test('unregistered app: deny on app.registered', async () => {
    const other = await new SecretVmAppPolicy__factory(anvil.wallet).deploy(await anvil.wallet.getAddress(), flags());
    const b = bootInfo(await other.getAddress());
    const r = await decide(b);
    expect(r.isAllowed).toBe(false);
    expect(r.policy!.checks['app.registered']).toBe('fail');
  });

  test('app id that is not a SecretVmAppPolicy: error, no allow', async () => {
    await expect(decide(bootInfo(await kms.getAddress()))).rejects.toThrow(/not a SecretVmAppPolicy/);
  });

  test('host platform: deny until approved, then allow (S4.AC2)', async () => {
    await (await policy.setFlags(flags({ enforceHostPlatform: true }))).wait();
    let r = await decide();
    expect(r.policy!.checks['platform.firmware']).toBe('fail');
    expect(r.isAllowed).toBe(false);

    await (await policy.approve(Kind.HOST_PLATFORM, preimages().hostPlatform)).wait();
    r = await decide();
    expect(r.isAllowed).toBe(true);
    expect(r.policy!.checks['platform.firmware']).toBe('pass');

    // A microcode update moves one PCK TCB component: deny again.
    r = await decide(mutate((b) => (b.tdx.pckTcb.components[0] = 4)));
    expect(r.policy!.checks['platform.firmware']).toBe('fail');
    // So does a TDX module update.
    r = await decide(mutate((b) => (b.tdx.mrSeam = hex(0x5f, 48))));
    expect(r.policy!.checks['platform.firmware']).toBe('fail');
  });

  test('host allowlist: deny for an unknown host, allow after approval', async () => {
    await (await policy.setFlags(flags({ enforceHostPlatform: true, enforceHostAllowlist: true }))).wait();
    expect((await decide()).policy!.checks['platform.host']).toBe('fail');
    await (await policy.approve(Kind.HOST, preimages().host)).wait();
    expect((await decide()).isAllowed).toBe(true);
  });

  test('no GPU evidence: GPU checks skip, and requireGpu denies', async () => {
    const r = await decide();
    expect(r.isAllowed).toBe(true);
    expect(r.policy!.checks['gpu.present']).toBe('skip');
    expect(r.policy!.checks['gpu.profile']).toBe('skip');
    expect(r.policy!.gpu).toBeUndefined();

    await (await policy.setFlags(flags({ requireGpu: true }))).wait();
    const d = await decide();
    expect(d.isAllowed).toBe(false);
    expect(d.policy!.checks['gpu.present']).toBe('fail');
    await (await policy.setFlags(flags())).wait();
  });

  test('GPU evidence: unknown profile denies, approved profile allows, summary is recorded', async () => {
    gpuAnswer = gpuResult(['ueid-0', 'ueid-1']);
    const before = await decide(withGpu());
    expect(gpuCalls.at(-1)!.expectedNonce).toBe(GPU_NONCE);
    expect(before.isAllowed).toBe(false);
    expect(before.policy!.checks['gpu.present']).toBe('pass');
    expect(before.policy!.checks['gpu.profile']).toBe('fail');
    const profile = gpuProfilePreimage(H100.hwmodel, H100.driverVersion, H100.vbiosVersion);
    expect(before.reason).toContain(valueHash(profile));

    await (await policy.approve(Kind.GPU_PROFILE, profile)).wait();
    await (await policy.setFlags(flags({ requireGpu: true }))).wait();
    const after = await decide(withGpu());
    expect(after.isAllowed).toBe(true);
    expect(after.policy!.checks['gpu.host']).toBe('skip');
    expect(after.policy!.gpu!.gpus.map((g) => g.ueid)).toEqual(['ueid-0', 'ueid-1']);
    await (await policy.setFlags(flags())).wait();
  });

  test('GPU evidence that does not verify denies even when requireGpu is off', async () => {
    gpuAnswer = new Error('NRAS overall attestation result is not true');
    const r = await decide(withGpu());
    expect(r.isAllowed).toBe(false);
    expect(r.policy!.checks['gpu.present']).toBe('fail');
    expect(r.reason).toContain('NRAS overall attestation result is not true');
    gpuAnswer = gpuResult(['ueid-0', 'ueid-1']);
  });

  test('GPU host allowlist: every GPU must be approved', async () => {
    await (await policy.setFlags(flags({ requireGpu: true, enforceGpuHostAllowlist: true }))).wait();
    await (await policy.approve(Kind.GPU_HOST, gpuHostPreimage('ueid-0'))).wait();
    const one = await decide(withGpu());
    expect(one.policy!.checks['gpu.host']).toBe('fail');
    expect(one.reason).toContain('GPU-1');
    expect(one.reason).not.toContain('GPU-0 (');

    await (await policy.approve(Kind.GPU_HOST, gpuHostPreimage('ueid-1'))).wait();
    expect((await decide(withGpu())).isAllowed).toBe(true);
    await (await policy.setFlags(flags())).wait();
  });

  test('the decision carries the contract changes it rests on', async () => {
    const r = await decide();
    const changes = r.policy!.changes!;
    const ids = changes.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.every((id) => /^0x[0-9a-f]{64}:\d+$/.test(id))).toBe(true);
    // Oldest first.
    const order = changes.map((c) => [c.block, c.logIndex]);
    expect([...order].sort((a, b) => a[0] - b[0] || a[1] - b[1])).toEqual(order);

    const registered = changes.find((c) => c.event === 'AppRegistered');
    expect(registered).toMatchObject({ source: 'DstackKms', args: { appId } });
    const approved = changes.filter((c) => c.source === 'SecretVmAppPolicy' && c.event === 'Approved');
    expect(approved.map((c) => c.args.kindName)).toEqual(
      expect.arrayContaining(['COMPOSE', 'IMAGE', 'GUEST_PLATFORM']),
    );
    expect(approved[0].args.valueHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(typeof approved[0].args.version).toBe('string');

    // Another app's registration is not this app's change.
    const other = ethers.Wallet.createRandom().address;
    await (await kms.registerApp(other)).wait();
    const after = (await decide()).policy!.changes!;
    expect(after.some((c) => c.event === 'AppRegistered' && c.args.appId === other)).toBe(false);
  });

  test('revoke, then roll back; each change has its own version and hash (S13.3)', async () => {
    const before = await decide();
    expect(before.isAllowed).toBe(true);

    await (await policy.revoke(Kind.IMAGE, valueHash(preimages().image))).wait();
    const revoked = await decide();
    expect(revoked.isAllowed).toBe(false);
    expect(revoked.policy!.checks['cpu.image']).toBe('fail');
    expect(revoked.policy!.policyVersion).toBe(before.policy!.policyVersion + 1);
    expect(revoked.policy!.policyHash).not.toBe(before.policy!.policyHash);

    const revokeChange = revoked.policy!.changes!.at(-1)!;
    expect(revokeChange).toMatchObject({ event: 'Revoked', args: { kindName: 'IMAGE' } });
    expect(revokeChange.block).toBeLessThanOrEqual(revoked.policy!.policyBlock);

    await (await policy.approve(Kind.IMAGE, preimages().image)).wait();
    const restored = await decide();
    expect(restored.isAllowed).toBe(true);
    expect(restored.policy!.policyVersion).toBe(before.policy!.policyVersion + 2);
    // Same entries and flags as before, but a different version.
    expect(restored.policy!.policyHash).not.toBe(revoked.policy!.policyHash);
  });

  test('compose with docker-files: only that exact pair is allowed', async () => {
    const withFiles = mutate((b) => (b.tdx.rtmr3Events.dockerFilesHash = hex(0xd1, 32)));
    expect((await decide(withFiles)).policy!.checks['app.compose']).toBe('fail');
    await (await policy.approve(Kind.COMPOSE, composePreimage(base.composeHash, hex(0xd1, 32)))).wait();
    expect((await decide(withFiles)).isAllowed).toBe(true);
    const otherFiles = mutate((b) => (b.tdx.rtmr3Events.dockerFilesHash = hex(0xd2, 32)));
    expect((await decide(otherFiles)).policy!.checks['app.compose']).toBe('fail');
    // The entry without docker-files still covers VMs without them.
    expect((await decide()).isAllowed).toBe(true);
  });

  test('a new image coexists with the old one', async () => {
    const newImage = imagePreimage(hex(0x21, 48), hex(0x22, 48), hex(0xf6, 32));
    await (await policy.approve(Kind.IMAGE, newImage)).wait();
    expect((await decide()).isAllowed).toBe(true);
    const upgraded = mutate((b) => {
      b.tdx.rtmr1 = hex(0x21, 48);
      b.tdx.rtmr2 = hex(0x22, 48);
      b.tdx.rtmr3Events.osImageHash = hex(0xf6, 32);
      b.osImageHash = hex(0xf6, 32);
    });
    expect((await decide(upgraded)).isAllowed).toBe(true);
  });

  test('the decision is read at one block: a later change does not alter it', async () => {
    const r = await decide();
    const block = r.policy!.policyBlock;
    await (await policy.revoke(Kind.COMPOSE, valueHash(preimages().compose))).wait();
    const now = await decide();
    expect(now.isAllowed).toBe(false);
    expect(now.policy!.policyBlock).toBeGreaterThan(block);
    // At the old block the entry is still approved.
    expect(await policy.isAllowed(Kind.COMPOSE, valueHash(preimages().compose), { blockTag: block })).toBe(true);
    await (await policy.approve(Kind.COMPOSE, preimages().compose)).wait();
  });

  test('policy events are scanned incrementally; the hash equals a full rescan', async () => {
    const addr = await policy.getAddress();
    const reader = new PolicyReader(anvil.provider, { cacheMs: 0, logsChunk: 2 });
    const first = await reader.read(addr);

    const newImage = imagePreimage(hex(0x31, 48), hex(0x32, 48), hex(0xf7, 32));
    await (await policy.approve(Kind.IMAGE, newImage)).wait();
    const spy = jest.spyOn(anvil.provider, 'getLogs');
    const second = await reader.read(addr);
    const calls = spy.mock.calls.length;
    spy.mockRestore();
    // Only the blocks after the first read, in chunks of 2.
    expect(calls).toBeLessThanOrEqual(Math.ceil((second.block - first.block) / 2));
    expect(second.version).toBe(first.version + 1);

    const full = await new PolicyReader(anvil.provider, { cacheMs: 0 }).read(addr);
    expect(second.hash).toBe(full.hash);
    expect(second.hash).not.toBe(first.hash);
    await (await policy.revoke(Kind.IMAGE, valueHash(newImage))).wait();
  });

  test('a failed eth_getLogs call is retried, not turned into an error', async () => {
    const addr = await policy.getAddress();
    const expected = await new PolicyReader(anvil.provider, { cacheMs: 0 }).read(addr);
    const spy = jest.spyOn(anvil.provider, 'getLogs');
    spy.mockRejectedValueOnce(new Error('25/second request limit reached'));
    spy.mockRejectedValueOnce(new Error('25/second request limit reached'));
    try {
      const view = await new PolicyReader(anvil.provider, { cacheMs: 0, logsRetryDelayMs: 1 }).read(addr);
      expect(view.hash).toBe(expected.hash);
    } finally {
      spy.mockRestore();
    }
    const spy2 = jest.spyOn(anvil.provider, 'getLogs').mockRejectedValue(new Error('down'));
    try {
      await expect(
        new PolicyReader(anvil.provider, { cacheMs: 0, logsRetries: 2, logsRetryDelayMs: 1 }).read(addr),
      ).rejects.toThrow('down');
      expect(spy2.mock.calls.length).toBe(3);
    } finally {
      spy2.mockRestore();
    }
  });
});
