import assert from "node:assert/strict";
import { test } from "node:test";
import { createThresholdShare } from "../src/threshold.mjs";
import { protectThresholdShare } from "../src/threshold-unlock.mjs";
import { createThresholdDeliverySender, createThresholdReceiver, openThresholdDelivery } from "../src/threshold-delivery.mjs";
import { prepareThresholdDeviceShare } from "../src/threshold-share-device.mjs";

test("a passkey-confirmed share packages the existing share only for the checked recipient", async () => {
  let prompts = 0;
  const credentials = value => ({ async get({ publicKey }) {
    prompts++;
    assert.equal(publicKey.userVerification, "required");
    return { getClientExtensionResults: () => ({
      prf: { results: { first: new Uint8Array(32).fill(value).buffer } },
    }) };
  } });
  const share = createThresholdShare(), sender = await createThresholdDeliverySender();
  const a = { vaultId: "vault", deviceId: "a", epoch: 2, credentialId: Uint8Array.of(1),
    publicShare: share.publicShare };
  const b = { vaultId: "vault", deviceId: "b", epoch: 2, credentialId: Uint8Array.of(2) };
  const receiver = await createThresholdReceiver(b, credentials(8));
  const saved = await protectThresholdShare(a, share.secret, credentials(7));
  const recipient = { ...b, recipientPublic: receiver.recipientPublic };
  const previous = prompts;
  for (const invalid of [{ vaultId: "other" }, { epoch: 1 }, { deviceId: "a" }]) {
    assert.throws(() => prepareThresholdDeviceShare(a, saved, { ...recipient, ...invalid }, sender.keyPair));
  }
  assert.equal(prompts, previous);
  const shareOnce = prepareThresholdDeviceShare(a, saved, recipient, sender.keyPair);
  recipient.deviceId = "mismatch";
  const packet = await shareOnce(credentials(7));
  assert.equal(prompts, previous + 1);
  assert.equal(packet.deviceId, "b");
  assert.equal(packet.epoch, 2);
  assert.equal(JSON.stringify(packet).includes(share.secret), false);
  assert.equal(await openThresholdDelivery(b, receiver, packet, sender.publicKey, credentials(8)), share.secret);
  await assert.rejects(shareOnce(credentials(7)), /already used/);
  await assert.rejects(prepareThresholdDeviceShare(a, saved, { ...recipient, deviceId: "b" }, sender.keyPair)(
    credentials(9)));
});
