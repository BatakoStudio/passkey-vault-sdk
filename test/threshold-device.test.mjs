import assert from "node:assert/strict";
import { test } from "node:test";
import { createThresholdDeviceProof, signThresholdRequest } from "../src/threshold-device.mjs";

test("device proof keys cannot be exported and each request gets a fresh signed nonce", async () => {
  const device = await createThresholdDeviceProof();
  await assert.rejects(crypto.subtle.exportKey("pkcs8", device.privateKey));
  assert.match(device.proofKey, /^04[0-9a-f]{128}$/);
  const fields = { subject: "member", vaultId: "vault", deviceId: "device", recordId: "row", enc: "fixture", now: 100 };
  const first = await signThresholdRequest(device.privateKey, fields);
  const second = await signThresholdRequest(device.privateKey, fields);
  assert.notEqual(first.nonce, second.nonce);
  assert.equal(first.expiresAt, 130);
  assert.match(first.signature, /^[0-9a-f]{128}$/);
  assert.equal("privateKey" in first, false);
});
