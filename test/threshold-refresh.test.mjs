import assert from "node:assert/strict";
import { test } from "node:test";
import { combineThresholdPublicShares, createThresholdShare, makeThresholdContribution,
  openThresholdRecord, sealThresholdRecord } from "../src/threshold.mjs";
import { createThresholdAdjustment, refreshThresholdShare } from "../src/threshold-refresh.mjs";

test("new shares open unchanged ciphertext but mixed generations do not", async () => {
  const device = createThresholdShare(), relay = createThresholdShare();
  const publicKey = combineThresholdPublicShares(device.publicShare, relay.publicShare);
  const row = await sealThresholdRecord(publicKey, "old", "before refresh");
  const adjustment = createThresholdAdjustment();
  const device2 = refreshThresholdShare(device.secret, adjustment, "device");
  const relay2 = refreshThresholdShare(relay.secret, adjustment, "relay");
  assert.equal(combineThresholdPublicShares(device2.publicShare, relay2.publicShare), publicKey);
  const oldResult = makeThresholdContribution(relay.secret, row.enc);
  const newResult = makeThresholdContribution(relay2.secret, row.enc);
  assert.equal(await openThresholdRecord(publicKey, "old", row, device2.secret, newResult), "before refresh");
  await assert.rejects(openThresholdRecord(publicKey, "old", row, device.secret, newResult));
  await assert.rejects(openThresholdRecord(publicKey, "old", row, device2.secret, oldResult));
  // Already captured old decryption material cannot be recalled.
  assert.equal(await openThresholdRecord(publicKey, "old", row, device.secret, oldResult), "before refresh");
});

test("invalid adjustments and zero resulting shares fail closed", () => {
  const one = "01".padStart(64, "0");
  assert.throws(() => refreshThresholdShare(one, "0".repeat(64), "relay"), /scalar/);
  assert.throws(() => refreshThresholdShare(one, one, "unknown"), /holder/);
  assert.throws(() => refreshThresholdShare(one, one, "relay"), /restart/);
});
