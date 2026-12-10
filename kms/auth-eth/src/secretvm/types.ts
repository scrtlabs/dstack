// SPDX-License-Identifier: Apache-2.0
//
// Request and response of the SecretVM PoC policy engine. The request is the
// stock BootInfo plus the `tdx` object the KMS extracts from the verified
// quote (kms/src/main_service/secretvm_policy.rs). Byte fields are hex
// strings without 0x, as serde_human_bytes writes them.

import { BootInfo } from '../types';
import type { PolicyChange } from './policy';

export interface Rtmr3Events {
  appId: string;
  composeHash: string;
  osImageHash: string;
  instanceId: string;
  dockerFilesHash: string;
  keyProvider: string;
  names: string[];
}

export interface TdxEvidence {
  mrTd: string;
  rtmr0: string;
  rtmr1: string;
  rtmr2: string;
  rtmr3: string;
  tdAttributes: string;
  xfam: string;
  mrConfigId: string;
  mrOwner: string;
  mrOwnerConfig: string;
  mrSeam: string;
  mrSignerSeam: string;
  seamAttributes: string;
  teeTcbSvn: string;
  teeTcbSvn2: string;
  qeSvn: number;
  pceSvn: number;
  fmspc: string;
  pckTcb: { components: number[]; pcesvn: number };
  tcbStatus: string;
  advisoryIds: string[];
  platformTcbStatus: string;
  qeTcbStatus: string;
  deviceId: string;
  rtmr3Events: Rtmr3Events;
}

/** K2: GPU evidence from GetAppKey and the nonce the KMS expects in it. */
export interface GpuEvidenceField {
  expectedNonce: string;
  evidence: string;
}

export interface SecretVmBootInfo extends BootInfo {
  tdx: TdxEvidence;
  gpu?: GpuEvidenceField;
}

/** What the decision log records about the GPUs (the evidence itself is not logged). */
export interface GpuSummary {
  arch: string;
  gpus: { id: string; hwmodel: string; driverVersion: string; vbiosVersion: string; ueid: string }[];
}

export type CheckResult = 'pass' | 'fail' | 'skip';

export interface PolicyDecision {
  policyContract: string;
  policyVersion: number;
  policyBlock: number;
  policyHash: string;
  checks: Record<string, CheckResult>;
  reasons: string[];
  gpu?: GpuSummary;
  /** Contract changes the decision rests on; the KMS logs them separately. */
  changes?: PolicyChange[];
}

export interface SecretVmBootResponse {
  isAllowed: boolean;
  gatewayAppId: string;
  reason: string;
  policy?: PolicyDecision;
}
