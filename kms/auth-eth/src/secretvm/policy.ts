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
  /** Retries of a failed eth_getLogs call (public RPCs rate-limit bursts). */
  logsRetries?: number;
  /** First retry delay in ms; doubles on each retry. */
  logsRetryDelayMs?: number;
}

const coder = ethers.AbiCoder.defaultAbiCoder();

export class PolicyReader {
  private snapshots = new Map<string, { at: number; view: PolicyView }>();
  private hashes = new Map<string, string>();
  private scans = new Map<string, ScanState>();
  private locks = new Map<string, Promise<unknown>>();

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
    // One scan per contract at a time: the scan state is shared.
    const prev = this.locks.get(contract) ?? Promise.resolve();
    const run = prev.then(() => this.policyHashLocked(contract, version, block));
    this.locks.set(contract, run.catch(() => undefined));
    return run;
  }

  private async policyHashLocked(contract: string, version: number, block: number): Promise<string> {
    const key = `${contract}:${version}`;
    const known = this.hashes.get(key);
    if (known) return known;

    // Events are folded into a per-contract state and only new blocks are
    // fetched, so a policy change costs a few eth_getLogs calls instead of a
    // rescan from logsFromBlock (public RPCs cap the range, e.g. 200 blocks on
    // sepolia.base.org). If the state is already past `block` (a read at an
    // older block), fold into a fresh state instead.
    const from = this.opts.logsFromBlock ?? 0;
    let state = this.scans.get(contract);
    const fresh = (): ScanState => ({ scannedTo: from - 1, active: new Set(), lastVersion: 0 });
    if (!state) {
      state = fresh();
      this.scans.set(contract, state);
    } else if (state.scannedTo > block) {
      state = fresh();
    }
    await this.scan(contract, state, block);

    if (state.lastVersion !== version || state.flags === undefined) {
      throw new Error(
        `policy events of ${contract} do not match policyVersion ${version} ` +
          `(events give ${state.lastVersion}); check logsFromBlock`,
      );
    }
    const network = await this.provider.getNetwork();
    const entries = [...state.active].sort().map((e) => {
      const [kind, h] = e.split(':');
      return coder.encode(['uint8', 'bytes32'], [Number(kind), h]);
    });
    const hash = ethers.keccak256(
      coder.encode(
        ['uint256', 'address', 'uint64', 'bool[5]', 'bytes[]'],
        [network.chainId, contract, version, state.flags, entries],
      ),
    );
    this.hashes.set(key, hash);
    return hash;
  }

  /** Fetch events of (state.scannedTo, block] and fold them into `state`. */
  private async scan(contract: string, state: ScanState, block: number): Promise<void> {
    const policy = SecretVmAppPolicy__factory.connect(contract, this.provider);
    const chunk = this.opts.logsChunk ?? 10_000;
    for (let start = state.scannedTo + 1; start <= block; start += chunk) {
      const end = Math.min(block, start + chunk - 1);
      const logs = await this.getLogs(contract, start, end);
      for (const log of logs) {
        const ev = policy.interface.parseLog(log);
        if (!ev) continue;
        if (ev.name === 'Approved') {
          state.active.add(`${Number(ev.args.kind)}:${ev.args.valueHash}`);
          state.lastVersion = Number(ev.args.version);
        } else if (ev.name === 'Revoked') {
          state.active.delete(`${Number(ev.args.kind)}:${ev.args.valueHash}`);
          state.lastVersion = Number(ev.args.version);
        } else if (ev.name === 'FlagsChanged') {
          state.flags = [...ev.args.newFlags];
          state.lastVersion = Number(ev.args.version);
        }
      }
      // Advance only after a whole chunk is folded in: a failed call leaves
      // the state consistent and the next read resumes from here.
      state.scannedTo = end;
    }
  }

  private async getLogs(contract: string, fromBlock: number, toBlock: number): Promise<ethers.Log[]> {
    const retries = this.opts.logsRetries ?? 4;
    let delay = this.opts.logsRetryDelayMs ?? 500;
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.provider.getLogs({ address: contract, fromBlock, toBlock });
      } catch (e) {
        if (attempt >= retries) throw e;
        await new Promise((r) => setTimeout(r, delay));
        delay *= 2;
      }
    }
  }
}

interface ScanState {
  scannedTo: number;
  active: Set<string>;
  flags?: unknown[];
  lastVersion: number;
}

export { Kind };
