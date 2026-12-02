// SPDX-License-Identifier: Apache-2.0
//
// Start a throwaway anvil node for a test file.

import { ChildProcess, spawn } from 'child_process';
import { ethers } from 'ethers';

// anvil's first default account (public test key, holds no real funds)
export const ANVIL_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

export interface Anvil {
  provider: ethers.JsonRpcProvider;
  wallet: ethers.NonceManager;
  stop(): Promise<void>;
}

export async function startAnvil(): Promise<Anvil> {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const proc: ChildProcess = spawn('anvil', ['--port', String(port), '--silent'], { stdio: 'ignore' });
  const url = `http://127.0.0.1:${port}`;
  const provider = new ethers.JsonRpcProvider(url, undefined, { staticNetwork: true, cacheTimeout: -1 });
  for (let i = 0; ; i++) {
    try {
      await provider.getBlockNumber();
      break;
    } catch (e) {
      if (i > 100) throw new Error(`anvil did not start on ${url}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  const wallet = new ethers.NonceManager(new ethers.Wallet(ANVIL_KEY, provider));
  return {
    provider,
    wallet,
    stop: async () => {
      provider.destroy();
      proc.kill();
    },
  };
}
