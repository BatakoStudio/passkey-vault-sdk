// Threshold rotation transport only. Keep the provisioning sender's key
// separate from Relay, and pin its public key in the integrating application.
import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { grant, unlock } from "./crypto.mjs";
import { readPasskeyPrf } from "./passkey.mjs";

const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() });
const encoder = new TextEncoder();
const info = encoder.encode("passkey-vault/threshold-delivery/v1");
const id = x => typeof x === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(x);
const hex = (x, n) => typeof x === "string" && x.length === n * 2 && /^[a-f0-9]+$/.test(x);
const point = x => {
  if (!hex(x, 65) || !x.startsWith("04")) throw Error("Invalid delivery public key");
  return p256.Point.fromBytes(hexToBytes(x)).toBytes(false);
};
function devicePurpose({ vaultId, deviceId, credentialId }) {
  if (!id(vaultId) || !id(deviceId) || !(credentialId instanceof Uint8Array) ||
      credentialId.length < 1 || credentialId.length > 1024) throw Error("Invalid delivery device");
  return JSON.stringify(["passkey-vault/threshold-receiver/v1", vaultId, deviceId, bytesToHex(credentialId)]);
}
function envelopeContext({ vaultId, deviceId, epoch, recipientPublic, newPublicShare }) {
  if (!id(vaultId) || !id(deviceId) || !Number.isSafeInteger(epoch) || epoch < 1) throw Error("Invalid delivery context");
  point(recipientPublic);
  point(newPublicShare);
  return encoder.encode(JSON.stringify([vaultId, deviceId, epoch, recipientPublic, newPublicShare]));
}
const bytes = buffer => new Uint8Array(buffer);
const base64url = value => btoa(String.fromCharCode(...value)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

async function importThresholdReceiverKey(raw, expectedPublic) {
  const publicBytes = p256.getPublicKey(raw, false);
  if (bytesToHex(publicBytes) !== expectedPublic) throw Error("Invalid local receiver key");
  // The HPKE library's scalar-only PKCS#8 import leaves out the public point,
  // which WebKit rejects. A complete EC JWK works with the same stored bytes.
  const alg = { name: "ECDH", namedCurve: "P-256" };
  const privateKey = await crypto.subtle.importKey("jwk", {
    kty: "EC", crv: "P-256", d: base64url(raw),
    x: base64url(publicBytes.subarray(1, 33)), y: base64url(publicBytes.subarray(33)),
    ext: false, key_ops: ["deriveBits"],
  }, alg, false, ["deriveBits"]);
  // Give HPKE the pair so it does not have to export the private key to
  // discover the public point.
  const publicKey = await suite.kem.deserializePublicKey(publicBytes);
  return { privateKey, publicKey };
}

export async function createThresholdDeliverySender() {
  const keyPair = await suite.kem.generateKeyPair();
  return { keyPair, publicKey: bytesToHex(bytes(await suite.kem.serializePublicKey(keyPair.publicKey))) };
}

export async function createThresholdReceiver(binding, credentials) {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  devicePurpose(binding);
  // Begin the WebAuthn ceremony before the first unrelated async operation.
  const prf = bytes(await readPasskeyPrf({ id: binding.credentialId, salt }, credentials));
  try { return await createThresholdReceiverWithPrf(binding, salt, prf); }
  finally { prf.fill(0); }
}

export async function createThresholdReceiverWithPrf(binding, salt, prf) {
  const purpose = devicePurpose(binding);
  if (!(salt instanceof Uint8Array) || salt.length !== 32 ||
      !(prf instanceof Uint8Array) || prf.length !== 32) throw Error("Invalid threshold receiver PRF");
  let raw;
  try {
    const pair = await suite.kem.generateKeyPair();
    raw = bytes(await suite.kem.serializePrivateKey(pair.privateKey));
    const recipientPublic = bytesToHex(bytes(await suite.kem.serializePublicKey(pair.publicKey)));
    return { recipientPublic, salt: bytesToHex(salt), wrapped: await grant(raw, prf, purpose) };
  } finally { raw?.fill(0); }
}

export async function sealThresholdDelivery(fields, share, senderKey) {
  if (!hex(share, 32)) throw Error("Invalid delivery share");
  const raw = hexToBytes(share);
  try { return await sealThresholdDeliveryBytes(fields, raw, senderKey); }
  finally { raw.fill(0); }
}

export async function sealThresholdDeliveryBytes({ vaultId, deviceId, epoch, recipientPublic }, raw, senderKey) {
  if (!(raw instanceof Uint8Array) || raw.length !== 32 || !senderKey?.privateKey || !senderKey?.publicKey) {
    throw Error("Invalid delivery sender or share");
  }
  const newPublicShare = bytesToHex(p256.getPublicKey(raw, false));
  const fields = { vaultId, deviceId, epoch, recipientPublic, newPublicShare };
  const recipientPublicKey = await suite.kem.deserializePublicKey(point(recipientPublic));
  const { enc, ct } = await suite.seal({ recipientPublicKey, senderKey, info }, raw, envelopeContext(fields));
  return { ...fields, enc: bytesToHex(bytes(enc)), ct: bytesToHex(bytes(ct)) };
}

export function openThresholdDelivery(binding, receiver, envelope, pinnedSender, credentials) {
  return useThresholdDelivery(binding, receiver, envelope, pinnedSender, credentials, raw => bytesToHex(raw));
}

// Internal callback must finish the local operation before these buffers are
// wiped. Neither the PRF nor the unwrapped share is sent to the Relay.
export async function useThresholdDelivery(binding, receiver, envelope, pinnedSender, credentials, consume) {
  const salt = hexToBytes(receiver.salt);
  const prf = bytes(await readPasskeyPrf({ id: binding.credentialId, salt }, credentials));
  try { return await useThresholdDeliveryWithPrf(binding, receiver, envelope, pinnedSender, prf, consume); }
  finally { prf.fill(0); }
}

export async function useThresholdDeliveryWithPrf(binding, receiver, envelope, pinnedSender, prf, consume) {
  const purpose = devicePurpose(binding);
  if (!(prf instanceof Uint8Array) || prf.length !== 32 || envelope?.vaultId !== binding.vaultId || envelope?.deviceId !== binding.deviceId ||
      envelope?.recipientPublic !== receiver?.recipientPublic || !hex(receiver?.salt, 32) ||
      !hex(envelope?.ct, 48)) throw Error("Invalid recipient delivery");
  const aad = envelopeContext(envelope);
  const enc = point(envelope.enc), sender = point(pinnedSender);
  const salt = hexToBytes(receiver.salt);
  let unpacked, raw, plaintext;
  try {
    unpacked = await unlock(receiver.wrapped, prf, purpose);
    raw = Uint8Array.from(unpacked);
    const recipientKey = await importThresholdReceiverKey(raw, receiver.recipientPublic);
    const senderPublicKey = await suite.kem.deserializePublicKey(sender);
    plaintext = bytes(await suite.open({ recipientKey, senderPublicKey, enc, info }, hexToBytes(envelope.ct), aad));
    if (plaintext.length !== 32 || bytesToHex(p256.getPublicKey(plaintext, false)) !== envelope.newPublicShare) {
      throw Error("Delivered public share mismatch");
    }
    return await consume(plaintext, salt, prf);
  } finally { unpacked?.fill(0); raw?.fill(0); plaintext?.fill(0); }
}
