// SPDX-License-Identifier: Apache-2.0
//
// A4: one decision per request, with every check result, the reasons and the
// exact policy it was evaluated against.

import { PolicyReader } from './policy';
import { CheckContext, runChecks } from './checks';
import { GpuVerifier } from './gpu';
import { PolicyDecision, SecretVmBootInfo, SecretVmBootResponse } from './types';

export class SecretVmPolicyEngine {
  constructor(
    private reader: PolicyReader,
    private gatewayAppId: () => Promise<string> = async () => '',
    private gpuVerifier: Pick<GpuVerifier, 'verify'> = new GpuVerifier(),
  ) {}

  /** Verify the GPU evidence once; the GPU checks read the result. */
  private async gpuContext(b: SecretVmBootInfo): Promise<CheckContext['gpu']> {
    if (!b.gpu || !b.gpu.evidence) return undefined;
    try {
      return { summary: await this.gpuVerifier.verify(b.gpu) };
    } catch (e) {
      return { error: `GPU evidence did not verify: ${(e as Error).message}` };
    }
  }

  async decide(bootInfo: SecretVmBootInfo): Promise<SecretVmBootResponse> {
    if (!bootInfo.tdx) {
      return { isAllowed: false, gatewayAppId: '', reason: 'cpu.evidence: request has no TDX evidence' };
    }
    const appId = '0x' + (bootInfo.appId.startsWith('0x') ? bootInfo.appId.slice(2) : bootInfo.appId);
    if (appId.length !== 42) {
      return { isAllowed: false, gatewayAppId: '', reason: `app.id: app id must be 20 bytes` };
    }
    const policy = await this.reader.read(appId);

    const checks: PolicyDecision['checks'] = {};
    const reasons: string[] = [];
    const registered = await this.reader.isAppRegistered(policy.contract, policy.block);
    checks['app.registered'] = registered ? 'pass' : 'fail';
    if (!registered) reasons.push('app.registered: app is not registered in DstackKms');

    const gpu = await this.gpuContext(bootInfo);
    for (const c of await runChecks(bootInfo, policy, { gpu })) {
      checks[c.name] = c.result;
      if (c.result === 'fail') reasons.push(`${c.name}: ${c.reason}`);
    }
    const isAllowed = reasons.length === 0;
    return {
      isAllowed,
      gatewayAppId: isAllowed ? await this.gatewayAppId() : '',
      reason: reasons.join('; '),
      policy: {
        policyContract: policy.contract,
        policyVersion: policy.version,
        policyBlock: policy.block,
        policyHash: policy.hash,
        checks,
        reasons,
        ...(gpu?.summary ? { gpu: gpu.summary } : {}),
        changes: policy.changes,
      },
    };
  }
}
