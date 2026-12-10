import assert from "node:assert/strict";
import { test } from "node:test";
import { createThresholdShare } from "../src/threshold.mjs";
import { createThresholdDeliverySender, createThresholdReceiver, sealThresholdDelivery,
  openThresholdDelivery } from "../src/threshold-delivery.mjs";

test("delivery is bound to a passkey-protected recipient, sender and epoch", async () => {
  const binding = { vaultId: "v", deviceId: "d", credentialId: Uint8Array.of(1) };
  const credential = value => ({ get: async () => ({ getClientExtensionResults: () =>
    ({ prf: { results: { first: new Uint8Array(32).fill(value).buffer } } }) }) });
  const passkey = credential(1);
  const receiver = await createThresholdReceiver(binding, passkey);
  const sender = await createThresholdDeliverySender(), other = await createThresholdDeliverySender();
  const share = createThresholdShare();
  const envelope = await sealThresholdDelivery({ ...binding, epoch: 2, recipientPublic: receiver.recipientPublic },
    share.secret, sender.keyPair);
  assert.equal(await openThresholdDelivery(binding, receiver, envelope, sender.publicKey, passkey), share.secret);
  await assert.rejects(openThresholdDelivery(binding, receiver, envelope, other.publicKey, passkey));
  await assert.rejects(openThresholdDelivery(binding, receiver, envelope, sender.publicKey, credential(2)));
  await assert.rejects(openThresholdDelivery(binding, receiver, { ...envelope, epoch: 3 }, sender.publicKey, passkey));
  await assert.rejects(openThresholdDelivery({ ...binding, deviceId: "other" }, receiver, envelope, sender.publicKey, passkey));
  await assert.rejects(openThresholdDelivery(binding, receiver, { ...envelope, ct: "00".repeat(48) }, sender.publicKey, passkey));
  const substitute = await createThresholdReceiver(binding, passkey);
  await assert.rejects(openThresholdDelivery(binding, { ...substitute, recipientPublic: receiver.recipientPublic },
    envelope, sender.publicKey, passkey));
});
