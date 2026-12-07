// SPDX-License-Identifier: Apache-2.0
//
// A2: CPU, app and platform checks (plan 2.3). Each check has a fixed name and
// returns pass, fail or skip with a reason. A check that cannot evaluate its
// input (missing or malformed field) fails.

import {
  Kind,
  composePreimage,
  gpuHostPreimage,
  gpuProfilePreimage,
  guestPlatformPreimage,
  hostPlatformPreimage,
  hostPreimage,
  imagePreimage,
  isZero,
  valueHash,
} from './preimage';
import { PolicyView } from './policy';
import { CheckResult, GpuSummary, SecretVmBootInfo } from './types';

export interface CheckOutcome {
  name: string;
  result: CheckResult;
  reason?: string;
}

/**
 * Inputs computed once per request and shared by several checks. `gpu` is
 * absent when the request carried no GPU evidence; `error` is set when it
 * carried evidence that did not verify.
 */
export interface CheckContext {
  gpu?: { summary?: GpuSummary; error?: string };
}

type Check = (b: SecretVmBootInfo, p: PolicyView, ctx: CheckContext) => Promise<Omit<CheckOutcome, 'name'>>;

const pass = () => ({ result: 'pass' as const });
const fail = (reason: string) => ({ result: 'fail' as const, reason });
const skip = (reason: string) => ({ result: 'skip' as const, reason });

const norm = (h: string) => (h.startsWith('0x') ? h.slice(2) : h).toLowerCase();

/** TD_ATTRIBUTES is a little-endian u64. */
function tdAttributeBit(hex: string, bit: number): boolean {
  const bytes = Buffer.from(norm(hex), 'hex');
  if (bytes.length !== 8) throw new Error('TD_ATTRIBUTES must be 8 bytes');
  return ((bytes[bit >> 3] >> (bit & 7)) & 1) === 1;
}

async function approved(p: PolicyView, kind: Kind, preimage: () => string, what: string) {
  let h: string;
  try {
    h = valueHash(preimage());
  } catch (e) {
    return fail(`${what}: ${(e as Error).message}`);
  }
  return (await p.isAllowed(kind, h)) ? pass() : fail(`no approved ${what} entry (${h})`);
}

export const CHECKS: Array<[string, Check]> = [
  [
    'cpu.debug',
    async (b) => {
      // DEBUG = bit 0, SEPT_VE_DISABLE = bit 28. The KMS already rejects
      // debug TDs (dcap-qvl validate_tcb); this records the rule in the log.
      if (tdAttributeBit(b.tdx.tdAttributes, 0)) return fail('TD DEBUG attribute is set');
      if (!tdAttributeBit(b.tdx.tdAttributes, 28)) return fail('SEPT_VE_DISABLE is not set');
      return pass();
    },
  ],
  [
    'cpu.tcb',
    async (b, p) => {
      if (!p.flags.requireTcbUpToDate) return skip('requireTcbUpToDate is off');
      return b.tdx.tcbStatus === 'UpToDate' ? pass() : fail(`TCB status is ${b.tdx.tcbStatus}`);
    },
  ],
  [
    'cpu.config_ids',
    async (b) => {
      const set = (['mrConfigId', 'mrOwner', 'mrOwnerConfig'] as const).filter((k) => !isZero(b.tdx[k]));
      return set.length ? fail(`non-zero ${set.join(', ')}`) : pass();
    },
  ],
  [
    'cpu.os_image',
    async (b) => {
      const measured = norm(b.tdx.rtmr3Events.osImageHash);
      if (measured.length !== 64) return fail('no 32-byte os-image-hash event in RTMR3');
      const claimed = norm(b.osImageHash);
      if (claimed && claimed !== measured) {
        return fail(`vm_config os_image_hash ${claimed} differs from the measured ${measured}`);
      }
      return pass();
    },
  ],
  [
    'cpu.image',
    async (b, p) =>
      approved(p, Kind.IMAGE, () => imagePreimage(b.tdx.rtmr1, b.tdx.rtmr2, b.tdx.rtmr3Events.osImageHash), 'IMAGE (RTMR1, RTMR2, rootfs)'),
  ],
  [
    'cpu.guest_platform',
    async (b, p) =>
      approved(p, Kind.GUEST_PLATFORM, () => guestPlatformPreimage(b.tdx.mrTd, b.tdx.rtmr0), 'GUEST_PLATFORM (MRTD, RTMR0)'),
  ],
  [
    'app.compose',
    async (b, p) => {
      const event = norm(b.tdx.rtmr3Events.composeHash);
      if (norm(b.composeHash) !== event) return fail('compose hash differs from the RTMR3 event');
      const files = b.tdx.rtmr3Events.dockerFilesHash;
      return approved(p, Kind.COMPOSE, () => composePreimage(event, files), 'COMPOSE (compose, docker-files)');
    },
  ],
  [
    'platform.tdx_module',
    async (b) => {
      if (!isZero(b.tdx.mrSignerSeam)) return fail('MRSIGNERSEAM is not zero (not an Intel-signed TDX module)');
      if (!isZero(b.tdx.seamAttributes)) return fail('SEAMATTRIBUTES is not zero');
      return pass();
    },
  ],
  [
    'platform.firmware',
    async (b, p) => {
      if (!p.flags.enforceHostPlatform) return skip('enforceHostPlatform is off');
      const t = b.tdx;
      return approved(
        p,
        Kind.HOST_PLATFORM,
        () => hostPlatformPreimage(t.mrSeam, t.teeTcbSvn, t.fmspc, t.pckTcb.components, t.pckTcb.pcesvn),
        'HOST_PLATFORM (MRSEAM, TEE_TCB_SVN, FMSPC, PCK TCB)',
      );
    },
  ],
  [
    'platform.host',
    async (b, p) => {
      if (!p.flags.enforceHostAllowlist) return skip('enforceHostAllowlist is off');
      return approved(p, Kind.HOST, () => hostPreimage(b.tdx.deviceId), 'HOST (device id)');
    },
  ],
  [
    'gpu.present',
    async (_b, p, ctx) => {
      if (!ctx.gpu) return p.flags.requireGpu ? fail('requireGpu is set and the request has no GPU evidence') : skip('no GPU evidence and requireGpu is off');
      // Evidence that was sent must verify, required or not.
      if (ctx.gpu.error) return fail(ctx.gpu.error);
      return pass();
    },
  ],
  [
    'gpu.profile',
    async (_b, p, ctx) => {
      const gpus = ctx.gpu?.summary?.gpus;
      if (!gpus) return skip('no verified GPU evidence');
      const missing: string[] = [];
      for (const g of gpus) {
        const h = valueHash(gpuProfilePreimage(g.hwmodel, g.driverVersion, g.vbiosVersion));
        if (!(await p.isAllowed(Kind.GPU_PROFILE, h))) missing.push(`${g.id} ${g.hwmodel}/${g.driverVersion}/${g.vbiosVersion} (${h})`);
      }
      return missing.length ? fail(`no approved GPU_PROFILE (model, driver, VBIOS) entry for ${missing.join(', ')}`) : pass();
    },
  ],
  [
    'gpu.host',
    async (_b, p, ctx) => {
      if (!p.flags.enforceGpuHostAllowlist) return skip('enforceGpuHostAllowlist is off');
      const gpus = ctx.gpu?.summary?.gpus;
      if (!gpus) return p.flags.requireGpu ? fail('no verified GPU evidence') : skip('no verified GPU evidence');
      const missing: string[] = [];
      for (const g of gpus) {
        const h = valueHash(gpuHostPreimage(g.ueid));
        if (!(await p.isAllowed(Kind.GPU_HOST, h))) missing.push(`${g.id} (${h})`);
      }
      return missing.length ? fail(`no approved GPU_HOST (UEID) entry for ${missing.join(', ')}`) : pass();
    },
  ],
];

export async function runChecks(b: SecretVmBootInfo, p: PolicyView, ctx: CheckContext = {}): Promise<CheckOutcome[]> {
  const out: CheckOutcome[] = [];
  for (const [name, check] of CHECKS) {
    try {
      out.push({ name, ...(await check(b, p, ctx)) });
    } catch (e) {
      out.push({ name, result: 'fail', reason: (e as Error).message });
    }
  }
  return out;
}
