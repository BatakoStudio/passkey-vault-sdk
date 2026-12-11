// Trusted sharing UI only: verifiedRecipient must come from an independently
// checked enrollment, not a key taken solely from a Relay response.
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { sealThresholdDeliveryBytes } from "./threshold-delivery.mjs";
import { withUnlockedThresholdShare } from "./threshold-unlock.mjs";

export function prepareThresholdDeviceShare(source, saved, verifiedRecipient, senderKey) {
  const id = value => typeof value === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(value);
  const recipientKey = verifiedRecipient?.recipientPublic;
  if (!id(source?.vaultId) || !id(source.deviceId) ||
      source.vaultId !== verifiedRecipient?.vaultId || !id(verifiedRecipient.deviceId) ||
      source.deviceId === verifiedRecipient.deviceId || !Number.isSafeInteger(source.epoch) ||
      source.epoch < 1 || source.epoch !== verifiedRecipient.epoch ||
      typeof recipientKey !== "string" || !/^04[a-f0-9]{128}$/.test(recipientKey) ||
      !senderKey?.privateKey || !senderKey?.publicKey) throw Error("Invalid verified recipient");
  p256.Point.fromBytes(hexToBytes(recipientKey));
  if (typeof source.publicShare !== "string" || !/^04[a-f0-9]{128}$/.test(source.publicShare)) {
    throw Error("Missing trusted device public share");
  }
  p256.Point.fromBytes(hexToBytes(source.publicShare));
  const expectedPublic = source.publicShare;
  const binding = { vaultId: source.vaultId, deviceId: source.deviceId,
    credentialId: Uint8Array.from(source.credentialId), epoch: source.epoch };
  const destination = { vaultId: source.vaultId, deviceId: verifiedRecipient.deviceId,
    epoch: source.epoch, recipientPublic: recipientKey };
  const issuer = { privateKey: senderKey.privateKey, publicKey: senderKey.publicKey };
  let used = false;
  return async credentials => {
    if (used) throw Error("Sharing confirmation already used");
    used = true;
    return withUnlockedThresholdShare(binding, saved, credentials, async bytes => {
      if (bytesToHex(p256.getPublicKey(bytes, false)) !== expectedPublic) throw Error("Device share mismatch");
      return sealThresholdDeliveryBytes(destination, bytes, issuer);
    });
  };
}
