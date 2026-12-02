// SPDX-License-Identifier: Apache-2.0
//
// Preimages of SecretVmAppPolicy entries. Must match the encodings the
// contract validates in `_validate`: the stored key is keccak256(preimage).

import { ethers } from 'ethers';

export enum Kind {
  COMPOSE = 0,
  IMAGE = 1,
  GUEST_PLATFORM = 2,
  HOST_PLATFORM = 3,
  HOST = 4,
  GPU_PROFILE = 5,
  GPU_HOST = 6,
}

const coder = ethers.AbiCoder.defaultAbiCoder();

/** Hex string (with or without 0x) to 0x-prefixed hex; checks the byte length. */
export function hexBytes(hex: string, len?: number, what = 'value'): string {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]*$/.test(h) || h.length % 2 !== 0) {
    throw new Error(`${what}: not a hex string`);
  }
  if (len !== undefined && h.length !== len * 2) {
    throw new Error(`${what}: expected ${len} bytes, got ${h.length / 2}`);
  }
  return '0x' + h.toLowerCase();
}

export const isZero = (hex: string): boolean => /^(0x)?0*$/.test(hex);

/**
 * COMPOSE entry: the compose hash and the docker-files hash from RTMR3.
 * An app without docker-files has no `docker-files-hash` event; that is
 * encoded as a zero hash.
 */
export function composePreimage(composeHash: string, dockerFilesHash = ''): string {
  const files = dockerFilesHash === '' || dockerFilesHash === '0x' ? ethers.ZeroHash : hexBytes(dockerFilesHash, 32, 'docker-files hash');
  return coder.encode(['bytes32', 'bytes32'], [hexBytes(composeHash, 32, 'compose hash'), files]);
}

export function imagePreimage(rtmr1: string, rtmr2: string, rootfsHash: string): string {
  return coder.encode(
    ['bytes', 'bytes', 'bytes32'],
    [hexBytes(rtmr1, 48, 'RTMR1'), hexBytes(rtmr2, 48, 'RTMR2'), hexBytes(rootfsHash, 32, 'rootfs hash')],
  );
}

export function guestPlatformPreimage(mrtd: string, rtmr0: string): string {
  return coder.encode(['bytes', 'bytes'], [hexBytes(mrtd, 48, 'MRTD'), hexBytes(rtmr0, 48, 'RTMR0')]);
}

export function hostPlatformPreimage(
  mrSeam: string,
  teeTcbSvn: string,
  fmspc: string,
  tcbComponents: number[],
  pceSvn: number,
): string {
  if (tcbComponents.length !== 16) throw new Error('PCK TCB: expected 16 components');
  return coder.encode(
    ['bytes', 'bytes16', 'bytes6', 'uint8[16]', 'uint16'],
    [
      hexBytes(mrSeam, 48, 'MRSEAM'),
      hexBytes(teeTcbSvn, 16, 'TEE_TCB_SVN'),
      hexBytes(fmspc, 6, 'FMSPC'),
      tcbComponents,
      pceSvn,
    ],
  );
}

export function hostPreimage(deviceId: string): string {
  return coder.encode(['bytes32'], [hexBytes(deviceId, 32, 'device id')]);
}

export function gpuProfilePreimage(hwmodel: string, driverVersion: string, vbiosVersion: string): string {
  return coder.encode(['string', 'string', 'string'], [hwmodel, driverVersion, vbiosVersion]);
}

export function gpuHostPreimage(ueid: string): string {
  return coder.encode(['string'], [ueid]);
}

export const valueHash = (preimage: string): string => ethers.keccak256(preimage);
