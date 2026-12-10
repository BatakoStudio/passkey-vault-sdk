import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { grant, unlock } from "./crypto.mjs";

const currentFormat = "threshold-offline-device-recovery-v2";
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

function validateWrapped(wrapped) {
  if (!wrapped || ![["salt", 32], ["iv", 12], ["blob", 48]].every(([key, length]) =>
    Array.isArray(wrapped[key]) && wrapped[key].length === length &&
    wrapped[key].every(x => Number.isInteger(x) && x >= 0 && x <= 255))) throw Error("Invalid threshold recovery backup");
}

function generationPurpose(vaultId, epoch, publicShare) {
  purpose(vaultId);
  if (!Number.isSafeInteger(epoch) || epoch < 1 || typeof publicShare !== "string" ||
      !/^04[a-f0-9]{128}$/.test(publicShare)) throw Error("Invalid threshold backup generation");
  return JSON.stringify([currentFormat, vaultId, epoch, publicShare]);
}

// The backup contains only the device share. The Relay share, operational
// state, device registrations and revocations are never taken from a backup.
export async function backupThresholdGeneration({ vaultId, epoch }, share, recoveryKey) {
  if (typeof share !== "string" || !/^[a-f0-9]{64}$/.test(share)) throw Error("Invalid threshold share");
  const raw = hexToBytes(share);
  try {
    const publicShare = bytesToHex(p256.getPublicKey(raw, false));
    return { format: currentFormat, epoch, publicShare,
      wrapped: await grant(raw, recoveryKey, generationPurpose(vaultId, epoch, publicShare)) };
  } finally { raw.fill(0); }
}

// expected epoch and public share must originate from the trusted current
// deployment, never from the backup metadata or an end-user request.
export async function recoverThresholdGeneration({ vaultId, epoch, publicShare }, backup, recoveryKey) {
  if (backup?.format !== currentFormat) throw Error("Invalid threshold recovery format");
  if (backup.epoch !== epoch || backup.publicShare !== publicShare) throw Error("Backup is not for the active generation");
  validateWrapped(backup.wrapped);
  const unpacked = await unlock(backup.wrapped, recoveryKey, generationPurpose(vaultId, epoch, publicShare));
  const raw = Uint8Array.from(unpacked);
  unpacked.fill(0);
  try {
    if (bytesToHex(p256.getPublicKey(raw, false)) !== publicShare) throw Error("Recovered share mismatch");
    return bytesToHex(raw);
  } finally { raw.fill(0); }
}

export async function recoverThresholdDeviceShare(vaultId, backup, recoveryKey) {
  if (backup?.format !== format) throw Error("Invalid threshold recovery format");
  validateWrapped(backup.wrapped);
  const transient = await unlock(backup.wrapped, recoveryKey, purpose(vaultId));
  const raw = Uint8Array.from(transient);
  transient.fill(0);
  try { return bytesToHex(raw); }
  finally { raw.fill(0); }
}
