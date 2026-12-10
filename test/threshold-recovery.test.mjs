import assert from "node:assert/strict";
import { test } from "node:test";
import { createThresholdShare, combineThresholdPublicShares, makeThresholdContribution,
  openThresholdRecord, sealThresholdRecord } from "../src/threshold.mjs";
import { backupThresholdDeviceShare, recoverThresholdDeviceShare } from "../src/threshold-recovery.mjs";

test("offline backup restores only the device share for its original vault", async () => {
  const device = createThresholdShare(), relay = createThresholdShare();
  const recoveryKey = crypto.getRandomValues(new Uint8Array(32));
  const pub = combineThresholdPublicShares(device.publicShare, relay.publicShare);
  const oldRecord = await sealThresholdRecord(pub, "old", "before recovery");
  const backup = JSON.parse(JSON.stringify(await backupThresholdDeviceShare("vault-a", device.secret, recoveryKey)));
  await assert.rejects(recoverThresholdDeviceShare("vault-b", backup, recoveryKey));
  await assert.rejects(recoverThresholdDeviceShare("vault-a", backup, new Uint8Array(32)));
  const recovered = await recoverThresholdDeviceShare("vault-a", backup, recoveryKey);
  assert.equal(recovered, device.secret);
  await assert.rejects(openThresholdRecord(pub, "old", oldRecord, recovered, undefined));
  assert.equal(await openThresholdRecord(pub, "old", oldRecord, recovered,
    makeThresholdContribution(relay.secret, oldRecord.enc)), "before recovery");
});

test("offline recovery accepts only the authenticated current generation", async () => {
  const { backupThresholdGeneration, recoverThresholdGeneration } = await import("../src/threshold-recovery.mjs");
  const { createThresholdShare } = await import("../src/threshold.mjs");
  const key = crypto.getRandomValues(new Uint8Array(32)), vaultId = "fixture";
  const old = createThresholdShare(), current = createThresholdShare();
  const stale = await backupThresholdGeneration({ vaultId, epoch: 1 }, old.secret, key);
  const fresh = await backupThresholdGeneration({ vaultId, epoch: 2 }, current.secret, key);
  const expected = { vaultId, epoch: 2, publicShare: current.publicShare };
  assert.equal(await recoverThresholdGeneration(expected, fresh, key), current.secret);
  await assert.rejects(recoverThresholdGeneration(expected, stale, key), /active generation/);
  await assert.rejects(recoverThresholdGeneration(expected, { ...stale, epoch: 2, publicShare: current.publicShare }, key));
  await assert.rejects(recoverThresholdGeneration({ ...expected, vaultId: "other" }, fresh, key));
  await assert.rejects(recoverThresholdGeneration(expected, fresh, new Uint8Array(32)));
});
