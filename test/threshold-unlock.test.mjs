import assert from "node:assert/strict";
import { test } from "node:test";
import { combineThresholdPublicShares, createThresholdShare, makeThresholdContribution,
  sealThresholdRecord } from "../src/threshold.mjs";
import { protectThresholdShare, unlockThresholdSession } from "../src/threshold-unlock.mjs";

test("a local WebAuthn PRF unlock opens multiple rows and rejects the wrong device or a closed session", async t => {
  let prompts = 0;
  const provider = value => ({ get: async options => {
    prompts++;
    assert.equal(options.publicKey.userVerification, "required");
    assert.equal(options.publicKey.extensions.prf.eval.first.length, 32);
    return { getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(value).buffer } } }) };
  } });
  const binding = { vaultId: "vault", deviceId: "a", credentialId: Uint8Array.of(1, 2) };
  const device = createThresholdShare(), relay = createThresholdShare();
  const publicKey = combineThresholdPublicShares(device.publicShare, relay.publicShare);
  const saved = await protectThresholdShare(binding, device.secret, provider(7));
  assert.equal(JSON.stringify(saved).includes(device.secret), false);
  await assert.rejects(unlockThresholdSession({ ...binding, deviceId: "b" }, saved, provider(7)));
  await assert.rejects(unlockThresholdSession(binding, saved, provider(8)));
  const session = await unlockThresholdSession(binding, saved, provider(7));
  t.after(() => session.close());
  const before = prompts;
  for (const id of ["one", "two"]) {
    const row = await sealThresholdRecord(publicKey, id, id);
    assert.equal(await session.open(publicKey, id, row, makeThresholdContribution(relay.secret, row.enc)), id);
  }
  assert.equal(prompts, before);
  session.close();
  await assert.rejects(session.open(publicKey, "two", null, null), /locked/);
});
