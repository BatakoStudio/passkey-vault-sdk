import { bytesToHex } from "@noble/curves/utils.js";

const text = new TextEncoder();
const purpose = "passkey-vault/threshold-contribution/v1";

export async function createThresholdDeviceProof() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"],
  );
  return { privateKey, proofKey: bytesToHex(new Uint8Array(await crypto.subtle.exportKey("raw", publicKey))) };
}

export async function signThresholdRequest(privateKey, { subject, vaultId, deviceId, recordId, enc, now }) {
  const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = now + 30;
  const message = text.encode(JSON.stringify([purpose, subject, vaultId, deviceId, recordId, enc, nonce, expiresAt]));
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, message);
  return { vaultId, deviceId, recordId, enc, nonce, expiresAt, signature: bytesToHex(new Uint8Array(signature)) };
}
