import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { grant, unlock } from "./crypto.mjs";
import { readPasskeyPrf } from "./passkey.mjs";
import { openThresholdRecord } from "./threshold.mjs";

const version = "threshold-device-share-v1";
const duration = 5 * 60 * 1000;
function context({ vaultId, deviceId, credentialId, epoch = 1 }) {
  if (![vaultId, deviceId].every(id => typeof id === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(id)) ||
      !Number.isSafeInteger(epoch) || epoch < 1 ||
      !(credentialId instanceof Uint8Array) || credentialId.length < 1 || credentialId.length > 1024) {
    throw Error("Invalid threshold device");
  }
  const fields = [version, vaultId, deviceId, bytesToHex(credentialId)];
  if (epoch > 1) fields.push(epoch);
  return JSON.stringify(fields);
}

export async function protectThresholdShare(binding, shareHex, credentials) {
  const purpose = context(binding);
  if (typeof shareHex !== "string" || !/^[a-f0-9]{64}$/.test(shareHex)) throw Error("Invalid threshold share");
  const raw = hexToBytes(shareHex);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  try {
    const prf = new Uint8Array(await readPasskeyPrf({ id: binding.credentialId, salt }, credentials));
    try {
      return { version, salt: bytesToHex(salt), wrapped: await grant(raw, prf, purpose) };
    } finally {
      prf.fill(0);
    }
  } finally {
    raw.fill(0);
  }
}

// The receiver wrapper and the vault share wrapper use disjoint HKDF
// purposes and independent AEAD salts, even on the same WebAuthn PRF output.
export async function protectThresholdShareWithPrf(binding, raw, salt, prf) {
  const purpose = context(binding);
  if (!(raw instanceof Uint8Array) || raw.length !== 32 ||
      !(salt instanceof Uint8Array) || salt.length !== 32 ||
      !(prf instanceof Uint8Array) || prf.length !== 32) throw Error("Invalid threshold key material");
  return { version, salt: bytesToHex(salt), wrapped: await grant(raw, prf, purpose) };
}

export async function withUnlockedThresholdShare(binding, saved, credentials, consume) {
  const purpose = context(binding);
  if (saved?.version !== version || typeof saved.salt !== "string" || !/^[a-f0-9]{64}$/.test(saved.salt)) {
    throw Error("Invalid protected threshold share");
  }
  const { wrapped } = saved;
  if (!wrapped || ![["salt", 32], ["iv", 12], ["blob", 48]].every(([key, size]) =>
    Array.isArray(wrapped[key]) && wrapped[key].length === size &&
    wrapped[key].every(v => Number.isInteger(v) && v >= 0 && v < 256))) throw Error("Invalid protected threshold share");

  const prf = new Uint8Array(await readPasskeyPrf(
    { id: binding.credentialId, salt: hexToBytes(saved.salt) }, credentials));
  let transient;
  try {
    transient = await unlock(wrapped, prf, purpose);
  } finally {
    prf.fill(0);
  }
  const raw = Uint8Array.from(transient);
  transient.fill(0);
  try { return await consume(raw); }
  finally { raw.fill(0); }
}

export function unlockThresholdSession(binding, saved, credentials) {
  return withUnlockedThresholdShare(binding, saved, credentials, startThresholdSession);
}

export function startThresholdSession(raw) {
  if (!raw || raw.length !== 32) throw Error("Invalid threshold session material");
  const share = Uint8Array.from(raw);
  const expires = performance.now() + duration;
  let closed = false, timer;
  function close() {
    closed = true;
    share.fill(0);
    clearTimeout(timer);
  }
  timer = setTimeout(close, duration);
  function assertOpen() {
    if (closed || performance.now() >= expires) {
      close();
      throw Error("Threshold session is locked");
    }
  }
  return {
    assertOpen,
    async open(publicKey, recordId, row, contribution) {
      assertOpen();
      const value = await openThresholdRecord(publicKey, recordId, row, share, contribution);
      assertOpen();
      return value;
    },
    close,
  };
}
