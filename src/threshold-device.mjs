import { bytesToHex } from "@noble/curves/utils.js";

const text = new TextEncoder();
const purpose = "passkey-vault/threshold-contribution/v2";

export async function createThresholdDeviceProof() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"],
  );
  return { privateKey, proofKey: bytesToHex(new Uint8Array(await crypto.subtle.exportKey("raw", publicKey))) };
}

export async function signThresholdRequest(privateKey, { subject, vaultId, deviceId, recordId, enc, now, epoch = 1 }) {
  if (!Number.isSafeInteger(epoch) || epoch < 1) throw Error("Invalid threshold epoch");
  const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = now + 30;
  const message = text.encode(JSON.stringify([purpose, subject, vaultId, deviceId, recordId, enc, epoch, nonce, expiresAt]));
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, message);
  return { vaultId, deviceId, recordId, enc, epoch, nonce, expiresAt, signature: bytesToHex(new Uint8Array(signature)) };
}

export async function signThresholdDeliveryRequest(privateKey, { subject, vaultId, deviceId, now }) {
  const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = now + 30;
  const message = text.encode(JSON.stringify([
    "passkey-vault/threshold-delivery-request/v1", subject, vaultId, deviceId, nonce, expiresAt,
  ]));
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, message);
  return { vaultId, deviceId, nonce, expiresAt, signature: bytesToHex(new Uint8Array(signature)) };
}
