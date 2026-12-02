// SPDX-License-Identifier: Apache-2.0
//
// A1: read an app's SecretVmAppPolicy at one block.
//
// Every value of a decision is read at the same block, so the decision can be
// checked later against the chain at `policyBlock`. `policyHash` identifies
// the whole policy in force: it is computed from the contract's events (the
// active entries and the flags), not only from the version counter.

import { ethers } from 'ethers';
import { SecretVmAppPolicy__factory } from '../../typechain-types/factories/contracts/SecretVmAppPolicy__factory';
import { DstackKms__factory } from '../../typechain-types/factories/contracts/DstackKms__factory';
import { Kind } from './preimage';

export interface Flags {
  requireTcbUpToDate: boolean;
  enforceHostPlatform: boolean;
  enforceHostAllowlist: boolean;
  requireGpu: boolean;
  enforceGpuHostAllowlist: boolean;
}

/** What the checks need from the policy. Implemented over the chain below. */
export interface PolicyView {
  contract: string;
  block: number;
  version: number;
  hash: string;
  flags: Flags;
  isAllowed(kind: Kind, valueHash: string): Promise<boolean>;
}

export interface PolicyReaderOptions {
  /** DstackKms address; when set, the app must be registered there. */
  kmsContract?: string;
  /** Blocks behind the head to read at (reorg safety on a real chain). */
  confirmations?: number;
  /** How long a snapshot is reused, in ms. 0 disables the cache. */
  cacheMs?: number;
  /** First block to scan for policy events. */
  logsFromBlock?: number;
  /** Max blocks per eth_getLogs call. */
  logsChunk?: number;
}

const coder = ethers.AbiCoder.defaultAbiCoder();

export class PolicyReader {
  private snapshots = new Map<string, { at: number; view: PolicyView }>();
  private hashes = new Map<string, string>();

  constructor(
    private provider: ethers.Provider,
    private opts: PolicyReaderOptions = {},
  ) {}

  async isAppRegistered(appId: string, block: number): Promise<boolean> {
    if (!this.opts.kmsContract) return true;
    const kms = DstackKms__factory.connect(this.opts.kmsContract, this.provider);
    return kms.registeredApps(appId, { blockTag: block });
  }

  async read(appId: string): Promise<PolicyView> {
    const contract = ethers.getAddress(appId);
    const cacheMs = this.opts.cacheMs ?? 0;
    const cached = this.snapshots.get(contract);
    if (cached && Date.now() - cached.at < cacheMs) return cached.view;

    const head = await this.provider.getBlockNumber();
    const block = Math.max(0, head - (this.opts.confirmations ?? 0));
    const policy = SecretVmAppPolicy__factory.connect(contract, this.provider);
    const at = { blockTag: block };

    let version: bigint;
    let f: Awaited<ReturnType<typeof policy.flags>>;
    try {
      [version, f] = await Promise.all([policy.policyVersion(at), policy.flags(at)]);
    } catch (e) {
      throw new Error(`app ${contract} is not a SecretVmAppPolicy contract at block ${block}`);
    }
    const flags: Flags = {
      requireTcbUpToDate: f.requireTcbUpToDate,
      enforceHostPlatform: f.enforceHostPlatform,
      enforceHostAllowlist: f.enforceHostAllowlist,
      requireGpu: f.requireGpu,
      enforceGpuHostAllowlist: f.enforceGpuHostAllowlist,
    };
    const hash = await this.policyHash(contract, Number(version), block);
    const view: PolicyView = {
      contract,
      block,
      version: Number(version),
      hash,
      flags,
      isAllowed: (kind, valueHash) => policy.isAllowed(kind, valueHash, at),
    };
    if (cacheMs > 0) this.snapshots.set(contract, { at: Date.now(), view });
    return view;
  }

  /**
   * keccak256(abi.encode(chainId, contract, version, flags, sorted active
   * entries)), rebuilt from Approved/Revoked/FlagsChanged events up to
   * `block`. The version in the events must equal `policyVersion()`.
   */
  private async policyHash(contract: string, version: number, block: number): Promise<string> {
    const key = `${contract}:${version}`;
    const known = this.hashes.get(key);
    if (known) return known;

    const policy = SecretVmAppPolicy__factory.connect(contract, this.provider);
    const from = this.opts.logsFromBlock ?? 0;
    const chunk = this.opts.logsChunk ?? 10_000;
    const logs: ethers.Log[] = [];
    for (let start = from; start <= block; start += chunk) {
      const end = Math.min(block, start + chunk - 1);
      logs.push(...(await this.provider.getLogs({ address: contract, fromBlock: start, toBlock: end })));
    }

    const active = new Set<string>();
    let flags: unknown[] | undefined;
    let lastVersion = 0;
    for (const log of logs) {
      const ev = policy.interface.parseLog(log);
      if (!ev) continue;
      if (ev.name === 'Approved') {
        active.add(`${Number(ev.args.kind)}:${ev.args.valueHash}`);
        lastVersion = Number(ev.args.version);
      } else if (ev.name === 'Revoked') {
        active.delete(`${Number(ev.args.kind)}:${ev.args.valueHash}`);
        lastVersion = Number(ev.args.version);
      } else if (ev.name === 'FlagsChanged') {
        flags = [...ev.args.newFlags];
        lastVersion = Number(ev.args.version);
      }
    }
    if (lastVersion !== version || flags === undefined) {
      throw new Error(
        `policy events of ${contract} do not match policyVersion ${version} ` +
          `(events give ${lastVersion}); check logsFromBlock`,
      );
    }
    const network = await this.provider.getNetwork();
    const entries = [...active].sort().map((e) => {
      const [kind, h] = e.split(':');
      return coder.encode(['uint8', 'bytes32'], [Number(kind), h]);
    });
    const hash = ethers.keccak256(
      coder.encode(
        ['uint256', 'address', 'uint64', 'bool[5]', 'bytes[]'],
        [network.chainId, contract, version, flags, entries],
      ),
    );
    this.hashes.set(key, hash);
    return hash;
  }
}

export { Kind };
