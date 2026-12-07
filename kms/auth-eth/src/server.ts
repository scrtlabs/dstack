// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

import fastify, { FastifyInstance } from 'fastify';
import { EthereumBackend } from './ethereum';
import { BootInfo, BootResponse } from './types';
import { ethers } from 'ethers';
import { PolicyReader } from './secretvm/policy';
import { SecretVmPolicyEngine } from './secretvm/engine';
import { GpuVerifier } from './secretvm/gpu';
import { SecretVmBootInfo, SecretVmBootResponse } from './secretvm/types';

declare module 'fastify' {
  interface FastifyInstance {
    ethereum: EthereumBackend;
    secretvm: SecretVmPolicyEngine;
  }
}

export async function build(): Promise<FastifyInstance> {
  const server = fastify({
    logger: true
  });

  // Register schema for request/response validation
  server.addSchema({
    $id: 'bootInfo',
    type: 'object',
    required: ['mrAggregated', 'osImageHash', 'appId', 'composeHash', 'instanceId', 'deviceId'],
    properties: {
      mrAggregated: { type: 'string', description: 'Aggregated MR measurement' },
      osImageHash: { type: 'string', description: 'OS Image hash' },
      appId: { type: 'string', description: 'Application ID' },
      composeHash: { type: 'string', description: 'Compose hash' },
      instanceId: { type: 'string', description: 'Instance ID' },
      deviceId: { type: 'string', description: 'Device ID' }
    }
  });

  server.addSchema({
    $id: 'bootResponse',
    type: 'object',
    required: ['isAllowed', 'reason', 'gatewayAppId'],
    properties: {
      isAllowed: { type: 'boolean' },
      reason: { type: 'string' },
      gatewayAppId: { type: 'string' },
    }
  });

  // Initialize backend
  const rpcUrl = process.env.ETH_RPC_URL || 'http://localhost:8545';
  const kmsContractAddr = process.env.KMS_CONTRACT_ADDR || '0x0000000000000000000000000000000000000000';
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  server.decorate('ethereum', new EthereumBackend(provider, kmsContractAddr));

  // SecretVM PoC policy engine (Nebius PoC). Reads the app's SecretVmAppPolicy.
  const env = (name: string) => (process.env[name] ? Number(process.env[name]) : undefined);
  const reader = new PolicyReader(provider, {
    kmsContract: kmsContractAddr === ethers.ZeroAddress ? undefined : kmsContractAddr,
    confirmations: env('SECRETVM_POLICY_CONFIRMATIONS'),
    cacheMs: env('SECRETVM_POLICY_CACHE_MS') ?? 2000,
    logsFromBlock: env('SECRETVM_POLICY_LOGS_FROM_BLOCK'),
    logsChunk: env('SECRETVM_POLICY_LOGS_CHUNK'),
  });
  const gpuVerifier = new GpuVerifier({
    nrasUrl: process.env.SECRETVM_NRAS_URL || undefined,
    jwksUrl: process.env.SECRETVM_NRAS_JWKS_URL || undefined,
  });
  server.decorate('secretvm', new SecretVmPolicyEngine(reader, () => server.ethereum.getGatewayAppId(), gpuVerifier));

  server.get('/', async (request, reply) => {
    const batch = await Promise.all([
      server.ethereum.getGatewayAppId(),
      server.ethereum.getChainId(),
      server.ethereum.getAppImplementation(),
    ]);
    return {
      status: 'ok',
      kmsContractAddr: kmsContractAddr,
      gatewayAppId: batch[0],
      chainId: batch[1],
      appAuthImplementation: batch[2], // NOTE: for backward compatibility
      appImplementation: batch[2],
    };
  });

  // Define routes
  server.post<{
    Body: BootInfo;
    Reply: BootResponse;
  }>('/bootAuth/app', {
    schema: {
      body: { $ref: 'bootInfo#' },
      response: {
        200: { $ref: 'bootResponse#' }
      }
    }
  }, async (request, reply) => {
    try {
      return await server.ethereum.checkBoot(request.body, false);
    } catch (error) {
      console.error(error);
      reply.code(200).send({
        isAllowed: false,
        gatewayAppId: '',
        reason: `${error instanceof Error ? error.message : String(error)}`
      });
    }
  });

  server.post<{
    Body: BootInfo;
    Reply: BootResponse;
  }>('/bootAuth/kms', {
    schema: {
      body: { $ref: 'bootInfo#' },
      response: {
        200: { $ref: 'bootResponse#' }
      }
    }
  }, async (request, reply) => {
    try {
      return await server.ethereum.checkBoot(request.body, true);
    } catch (error) {
      if (!(error instanceof Error && "Test backend error" == error.message)) {
        console.error(error);
      }
      reply.code(200).send({
        isAllowed: false,
        gatewayAppId: '',
        reason: `${error instanceof Error ? error.message : String(error)}`
      });
    }
  });

  server.post<{
    Body: SecretVmBootInfo;
    Reply: SecretVmBootResponse;
  }>('/secretvm/bootAuth/app', {
    // GPU evidence (certificate chains and reports for up to 8 GPUs) can go
    // past fastify's 1 MiB default.
    bodyLimit: 8 * 1024 * 1024,
    schema: {
      body: {
        type: 'object',
        required: ['appId', 'composeHash', 'osImageHash', 'tdx'],
        properties: { tdx: { type: 'object' } },
      },
    },
  }, async (request, reply) => {
    try {
      return await server.secretvm.decide(request.body);
    } catch (error) {
      // No decision record: the KMS treats this as a deny.
      request.log.error(error);
      reply.code(200).send({
        isAllowed: false,
        gatewayAppId: '',
        reason: `policy engine error: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  });

  return server;
}
