// SPDX-License-Identifier: Apache-2.0
//
// Customer-side log-sync for the PoC KMS decision log (plan 2.5, task K6).
//
//   npx ts-node scripts/secretvm-log-sync.ts \
//     --kms https://<poc-kms-host>:8000 \
//     --root-key <KMS root k256 public key, hex, from the KMS attestation> \
//     --out ./kms-log [--max-age-seconds 600]
//
// Pulls new entries of every epoch, verifies the log key, each signature,
// the numbering and the tail, appends verified entries to
// <out>/<epoch>.jsonl and remembers the last verified seq in <out>/state.json.
// Exit code 1 and a report on stderr if anything does not verify; nothing is
// stored from a run that found a problem in that epoch.
//
// Run it every few minutes (cron). The window between runs is the window in
// which a wiped KMS volume loses entries, visibly, as a cut tail.

import * as fs from 'fs';
import * as path from 'path';
import { EpochState, LogKeyInfo, SignedLine, checkTail, verifyEpoch, verifyLogKey } from '../src/secretvm/logverify';

interface State {
  logKeyAddress?: string;
  epochs: Record<string, EpochState>;
}

function arg(name: string, required = true): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  const v = i >= 0 ? process.argv[i + 1] : undefined;
  if (required && !v) {
    console.error(`missing --${name}`);
    process.exit(2);
  }
  return v;
}

async function getJson(url: string): Promise<any> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.json();
}

async function main() {
  const kms = arg('kms')!.replace(/\/$/, '');
  const rootKey = arg('root-key', false);
  const out = arg('out')!;
  // Two heartbeat intervals (the KMS default is 5 minutes).
  const maxAgeMs = Number(arg('max-age-seconds', false) ?? 600) * 1000;
  if (!rootKey) console.warn('warning: no --root-key; the log key is only checked against the root key the KMS reports');
  fs.mkdirSync(out, { recursive: true });
  const statePath = path.join(out, 'state.json');
  const state: State = fs.existsSync(statePath) ? JSON.parse(fs.readFileSync(statePath, 'utf8')) : { epochs: {} };

  const key: LogKeyInfo = await getJson(`${kms}/log/key`);
  const keyProblems = verifyLogKey(key, rootKey);
  if (state.logKeyAddress && state.logKeyAddress.toLowerCase() !== key.address.toLowerCase()) {
    keyProblems.push({ kind: 'bad-key', detail: `log key changed from ${state.logKeyAddress} to ${key.address}` });
  }
  if (keyProblems.length) {
    for (const p of keyProblems) console.error(`[${p.kind}] ${p.detail}`);
    process.exit(1);
  }

  const { epochs, currentEpoch } = await getJson(`${kms}/log/epochs`);
  const served = new Set<string>(epochs.map((e: any) => e.epoch));
  let failed = false;
  for (const known of Object.keys(state.epochs)) {
    if (!served.has(known)) {
      console.error(`[cut-tail] epoch ${known} (verified up to seq ${state.epochs[known].lastSeq}) is gone from the KMS`);
      failed = true;
    }
  }

  for (const { epoch } of epochs) {
    const previous = state.epochs[epoch];
    const lines: SignedLine[] = [];
    for (let from = (previous?.lastSeq ?? 0) + 1; ; ) {
      const page = await getJson(`${kms}/log?epoch=${epoch}&from=${from}&limit=1000`);
      lines.push(...page.entries);
      if (page.entries.length < 1000) break;
      from = JSON.parse(page.entries[page.entries.length - 1].body).seq + 1;
    }
    const r = verifyEpoch(lines, key.address, epoch, previous);
    const tail = checkTail(r.state, epoch === currentEpoch, maxAgeMs);
    for (const p of [...r.problems, ...tail]) {
      console.error(`[${p.kind}] epoch ${epoch}${p.seq ? ` seq ${p.seq}` : ''}: ${p.detail}`);
    }
    if (!r.ok || tail.some((p) => p.kind !== 'unclosed-epoch')) failed = true;
    if (!r.ok) continue;
    if (lines.length) {
      fs.appendFileSync(path.join(out, `${epoch}.jsonl`), lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
      const deny = r.entries.filter((e) => e.decision === 'deny').length;
      console.log(`epoch ${epoch}: +${lines.length} entries (${deny} denials), verified up to seq ${r.state.lastSeq}`);
    }
    state.epochs[epoch] = r.state;
  }
  state.logKeyAddress = key.address;
  fs.writeFileSync(statePath, JSON.stringify(state, null, 2));
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
