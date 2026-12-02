// SPDX-License-Identifier: Apache-2.0
//
// The HTTP route the KMS calls (POST /secretvm/bootAuth/app), on anvil.

import { afterAll, beforeAll, describe, expect, test } from '@jest/globals';
import { FastifyInstance } from 'fastify';
import { ethers } from 'ethers';
import { Anvil, startAnvil } from './anvil';
import { build } from '../src/server';
import { SecretVmAppPolicy__factory } from '../typechain-types/factories/contracts/SecretVmAppPolicy__factory';
import { DstackKms__factory } from '../typechain-types/factories/contracts/DstackKms__factory';
import { ERC1967Proxy__factory } from '../typechain-types/factories/@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy__factory';
import { Kind, composePreimage, guestPlatformPreimage, imagePreimage } from '../src/secretvm/preimage';

const hex = (byte: number, len: number) => Buffer.alloc(len, byte).toString('hex');

describe('POST /secretvm/bootAuth/app', () => {
  let anvil: Anvil;
  let server: FastifyInstance;
  let body: any;

  beforeAll(async () => {
    anvil = await startAnvil();
    const owner = await anvil.wallet.getAddress();
    const impl = await new DstackKms__factory(anvil.wallet).deploy();
    const init = impl.interface.encodeFunctionData('initialize', [owner, ethers.ZeroAddress]);
    const proxy = await new ERC1967Proxy__factory(anvil.wallet).deploy(await impl.getAddress(), init);
    const kms = DstackKms__factory.connect(await proxy.getAddress(), anvil.wallet);
    const policy = await new SecretVmAppPolicy__factory(anvil.wallet).deploy(owner, {
      requireTcbUpToDate: true, enforceHostPlatform: false, enforceHostAllowlist: false,
      requireGpu: false, enforceGpuHostAllowlist: false,
    });
    const appId = await policy.getAddress();
    await (await kms.registerApp(appId)).wait();
    const compose = hex(0xc0, 32), rootfs = hex(0xf5, 32);
    const [mrTd, rtmr0, rtmr1, rtmr2] = [0x7d, 0x10, 0x11, 0x12].map((b) => hex(b, 48));
    await (await policy.approveBatch(
      [Kind.COMPOSE, Kind.IMAGE, Kind.GUEST_PLATFORM],
      [composePreimage(compose), imagePreimage(rtmr1, rtmr2, rootfs), guestPlatformPreimage(mrTd, rtmr0)],
    )).wait();

    // The shape the Rust KMS sends (BootInfo + tdx), as in its serde output.
    body = {
      attestationMode: 'dstack-tdx', mrAggregated: hex(0, 32), osImageHash: rootfs, mrSystem: hex(0, 32),
      appId: appId.slice(2).toLowerCase(), composeHash: compose, instanceId: hex(1, 20), deviceId: hex(0xde, 32),
      keyProviderInfo: '', tcbStatus: 'UpToDate', advisoryIds: [],
      tdx: {
        mrTd, rtmr0, rtmr1, rtmr2, rtmr3: hex(0x13, 48), tdAttributes: '0000001000000000', xfam: 'e702060000000000',
        mrConfigId: hex(0, 48), mrOwner: hex(0, 48), mrOwnerConfig: hex(0, 48), mrSeam: hex(0x5e, 48),
        mrSignerSeam: hex(0, 48), seamAttributes: hex(0, 8), teeTcbSvn: hex(1, 16), teeTcbSvn2: '',
        qeSvn: 8, pceSvn: 13, fmspc: '00806f050000', pckTcb: { components: Array(16).fill(1), pcesvn: 13 },
        tcbStatus: 'UpToDate', advisoryIds: [], platformTcbStatus: 'UpToDate', qeTcbStatus: 'UpToDate',
        deviceId: hex(0xde, 32),
        rtmr3Events: { appId: appId.slice(2).toLowerCase(), composeHash: compose, osImageHash: rootfs,
          instanceId: hex(1, 20), dockerFilesHash: '', keyProvider: '', names: [] },
      },
    };

    process.env.ETH_RPC_URL = (anvil.provider as any)._getConnection().url;
    process.env.KMS_CONTRACT_ADDR = await kms.getAddress();
    process.env.SECRETVM_POLICY_CACHE_MS = '0';
    server = await build();
  });

  afterAll(async () => {
    await server?.close();
    await anvil?.stop();
  });

  test('allow with the decision record', async () => {
    const res = await server.inject({ method: 'POST', url: '/secretvm/bootAuth/app', payload: body });
    expect(res.statusCode).toBe(200);
    const r = res.json();
    expect(r.isAllowed).toBe(true);
    expect(r.policy.policyVersion).toBe(1);
    expect(r.policy.checks['cpu.image']).toBe('pass');
  });

  test('deny with the failed check named', async () => {
    const bad = JSON.parse(JSON.stringify(body));
    bad.tdx.rtmr1 = hex(0x99, 48);
    const r = (await server.inject({ method: 'POST', url: '/secretvm/bootAuth/app', payload: bad })).json();
    expect(r.isAllowed).toBe(false);
    expect(r.policy.checks['cpu.image']).toBe('fail');
  });

  test('request without tdx is rejected', async () => {
    const { tdx, ...noTdx } = body;
    const res = await server.inject({ method: 'POST', url: '/secretvm/bootAuth/app', payload: noTdx });
    expect(res.statusCode).toBe(400);
  });
});
