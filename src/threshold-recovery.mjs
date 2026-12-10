import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { grant, unlock } from "./crypto.mjs";

const format = "threshold-offline-device-recovery-v1";
function purpose(vaultId) {
  if (typeof vaultId !== "string" || !/^[a-zA-Z0-9_.-]{1,128}$/.test(vaultId)) throw Error("Invalid vault");
  return JSON.stringify([format, vaultId]);
}

export async function backupThresholdDeviceShare(vaultId, share, recoveryKey) {
  if (typeof share !== "string" || !/^[0-9a-f]{64}$/.test(share)) throw Error("Invalid threshold share");
  const raw = hexToBytes(share);
  try {
    return { format, wrapped: await grant(raw, recoveryKey, purpose(vaultId)) };
  } finally {
    raw.fill(0);
  }
}

export async function recoverThresholdDeviceShare(vaultId, backup, recoveryKey) {
  if (backup?.format !== format) throw Error("Invalid threshold recovery format");
  const { wrapped } = backup;
  if (!wrapped || ![["salt", 32], ["iv", 12], ["blob", 48]].every(([key, length]) =>
    Array.isArray(wrapped[key]) && wrapped[key].length === length &&
    wrapped[key].every(x => Number.isInteger(x) && x >= 0 && x <= 255))) throw Error("Invalid threshold recovery backup");
  const transient = await unlock(wrapped, recoveryKey, purpose(vaultId));
  try {
    return bytesToHex(Uint8Array.from(transient));
  } finally {
    transient.fill(0);
  }
}
