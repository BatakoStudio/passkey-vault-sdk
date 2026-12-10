import assert from "node:assert/strict";
import { test } from "node:test";
import { combineThresholdPublicShares, createThresholdShare, makeThresholdContribution,
  openThresholdRecord, sealThresholdRecord } from "../src/threshold.mjs";

test("public-only HPKE seal and two-share open use distinct contributions per record", async () => {
  const device = createThresholdShare();
  const relay = createThresholdShare();
  const pub = combineThresholdPublicShares(device.publicShare, relay.publicShare);
  const r1 = await sealThresholdRecord(pub, "r1", "保護した値");
  const r2 = await sealThresholdRecord(pub, "r2", "second");
  const a = makeThresholdContribution(relay.secret, r1.enc);
  const b = makeThresholdContribution(relay.secret, r2.enc);
  assert.notEqual(a, b);
  assert.equal(await openThresholdRecord(pub, "r1", r1, device.secret, a), "保護した値");
  assert.equal(await openThresholdRecord(pub, "r2", r2, device.secret, b), "second");
  await assert.rejects(openThresholdRecord(pub, "r1", r1, device.secret, b));
  await assert.rejects(openThresholdRecord(pub, "r1", r1, device.secret,
    makeThresholdContribution(device.secret, r1.enc)));
  await assert.rejects(openThresholdRecord(pub, "r2", r1, device.secret, a));
  await assert.rejects(openThresholdRecord(pub, "r1", { ...r1, ct: r1.ct + "00" }, device.secret, a));
});

test("malformed points, missing contributions and alternate formats fail closed", async () => {
  const device = createThresholdShare();
  const relay = createThresholdShare();
  const pub = combineThresholdPublicShares(device.publicShare, relay.publicShare);
  const row = await sealThresholdRecord(pub, "r1", "fixture");
  const partial = makeThresholdContribution(relay.secret, row.enc);
  assert.throws(() => makeThresholdContribution(relay.secret, "04" + "00".repeat(64)));
  await assert.rejects(openThresholdRecord(pub, "r1", row, device.secret, undefined));
  await assert.rejects(openThresholdRecord(pub, "r1", { ...row, format: "legacy" }, device.secret, partial));
});
