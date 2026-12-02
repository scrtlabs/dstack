// SPDX-License-Identifier: Apache-2.0
//
// K6: verify the PoC KMS decision log on the customer side (plan 2.5).
//
// What is checked:
// - the log key belongs to the KMS: the KMS root k256 key signed it
//   (`GET /log/key`), and the root key is the one the customer pinned;
// - every entry is signed by the log key (EIP-191 over the exact body);
// - entries of an epoch are numbered 1, 2, 3, … with no gap and no repeat;
// - nothing was cut from the tail: in the current epoch the newest entry is
//   younger than two heartbeat intervals (the KMS writes a heartbeat every
//   interval, so an older newest entry means the tail is gone or the log
//   stopped); a closed epoch should end with a heartbeat; an epoch the
//   customer already verified must still be served.

import { ethers } from 'ethers';

export interface SignedLine {
  body: string;
  sig: string;
}

export interface LogKeyInfo {
  address: string;
  publicKey: string;
  rootK256PublicKey: string;
  rootSignature: string;
}

export interface Problem {
  kind:
    | 'bad-key'
    | 'bad-signature'
    | 'gap'
    | 'duplicate'
    | 'out-of-order'
    | 'wrong-epoch'
    | 'cut-tail'
    | 'stale'
    | 'unclosed-epoch'
    | 'malformed';
  seq?: number;
  detail: string;
}

export interface EpochState {
  /** Highest seq verified for the epoch. */
  lastSeq: number;
  /** Time and type of that entry. */
  lastTime?: string;
  lastType?: string;
}

export interface VerifyResult {
  ok: boolean;
  problems: Problem[];
  state: EpochState;
  entries: Array<Record<string, any>>;
}

const hex0x = (h: string) => (h.startsWith('0x') ? h : '0x' + h);

/**
 * The KMS signs keccak256("dstack-kms-decision-log-key" ‖ ":" ‖ publicKey)
 * with its root k256 key (crypto.rs sign_message with an empty app id).
 */
export function verifyLogKey(info: LogKeyInfo, pinnedRootK256PublicKey?: string): Problem[] {
  const problems: Problem[] = [];
  const root = ethers.SigningKey.computePublicKey(hex0x(info.rootK256PublicKey), false);
  if (pinnedRootK256PublicKey) {
    const pinned = ethers.SigningKey.computePublicKey(hex0x(pinnedRootK256PublicKey), false);
    if (pinned !== root) {
      problems.push({ kind: 'bad-key', detail: 'the KMS root key is not the pinned one' });
    }
  }
  const digest = ethers.keccak256(
    ethers.concat([ethers.toUtf8Bytes('dstack-kms-decision-log-key:'), hex0x(info.publicKey)]),
  );
  const sig = ethers.getBytes(hex0x(info.rootSignature));
  try {
    const recovered = ethers.SigningKey.recoverPublicKey(digest, {
      r: ethers.hexlify(sig.slice(0, 32)),
      s: ethers.hexlify(sig.slice(32, 64)),
      v: 27 + sig[64],
    });
    if (recovered !== root) problems.push({ kind: 'bad-key', detail: 'log key is not signed by the KMS root key' });
  } catch (e) {
    problems.push({ kind: 'bad-key', detail: `root signature does not parse: ${(e as Error).message}` });
  }
  if (ethers.computeAddress(hex0x(info.publicKey)).toLowerCase() !== info.address.toLowerCase()) {
    problems.push({ kind: 'bad-key', detail: 'log key address does not match its public key' });
  }
  return problems;
}

/** Verify the entries of one epoch, in the order served. */
export function verifyEpoch(
  lines: SignedLine[],
  logKeyAddress: string,
  epoch: string,
  previous?: EpochState,
): VerifyResult {
  const problems: Problem[] = [];
  const entries: Array<Record<string, any>> = [];
  let expected = previous ? previous.lastSeq + 1 : 1;
  const state: EpochState = { ...(previous ?? { lastSeq: 0 }) };
  const seen = new Set<number>();

  for (const line of lines) {
    let body: Record<string, any>;
    try {
      body = JSON.parse(line.body);
    } catch {
      problems.push({ kind: 'malformed', detail: 'entry body is not JSON' });
      continue;
    }
    const seq = Number(body.seq);
    let signer = '';
    try {
      signer = ethers.verifyMessage(line.body, line.sig);
    } catch {
      /* reported below */
    }
    if (signer.toLowerCase() !== logKeyAddress.toLowerCase()) {
      problems.push({ kind: 'bad-signature', seq, detail: 'entry is not signed by the log key' });
      continue;
    }
    if (body.epoch !== epoch) {
      problems.push({ kind: 'wrong-epoch', seq, detail: `entry belongs to epoch ${body.epoch}` });
      continue;
    }
    if (seen.has(seq)) {
      problems.push({ kind: 'duplicate', seq, detail: `seq ${seq} appears twice` });
      continue;
    }
    seen.add(seq);
    if (seq < expected) {
      problems.push({ kind: 'out-of-order', seq, detail: `seq ${seq} after ${expected - 1}` });
      continue;
    }
    if (seq > expected) {
      problems.push({ kind: 'gap', seq, detail: `missing seq ${expected}..${seq - 1}` });
    }
    expected = seq + 1;
    state.lastSeq = seq;
    state.lastTime = body.time;
    state.lastType = body.type;
    entries.push(body);
  }
  return { ok: problems.length === 0, problems, state, entries };
}

/**
 * Tail checks after an epoch was verified.
 * - current epoch: its newest entry must be younger than `maxAgeMs`;
 * - a closed epoch (a newer one exists) should end with a heartbeat. A KMS
 *   crash also leaves an epoch unclosed, so this is a warning to look at, not
 *   proof of tampering.
 */
export function checkTail(state: EpochState, isCurrent: boolean, maxAgeMs: number, now = Date.now()): Problem[] {
  if (isCurrent) {
    const age = state.lastTime ? now - Date.parse(state.lastTime) : Infinity;
    if (age > maxAgeMs) {
      return [{
        kind: 'stale',
        seq: state.lastSeq,
        detail: `newest entry (seq ${state.lastSeq}) is ${Math.round(age / 1000)} s old; the tail was cut or the log stopped`,
      }];
    }
    return [];
  }
  if (state.lastType !== 'heartbeat') {
    return [{
      kind: 'unclosed-epoch',
      seq: state.lastSeq,
      detail: `epoch ends at seq ${state.lastSeq} without a heartbeat; entries after it may be missing (or the KMS crashed)`,
    }];
  }
  return [];
}
