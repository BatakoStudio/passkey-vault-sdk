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
