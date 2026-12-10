import assert from "node:assert/strict";
import { test } from "node:test";
import { createThresholdBrowserClient, createThresholdPasskey } from "../src/threshold-browser.mjs";

test("local registration requires user verification and a PRF-capable passkey", async () => {
  const localId = new Uint8Array([1, 2, 3]);
  let enabled = true;
  const provider = { create: async ({ publicKey }) => {
    assert.equal(publicKey.authenticatorSelection.userVerification, "required");
    assert.deepEqual(publicKey.extensions, { prf: {} });
    return { rawId: localId.buffer, getClientExtensionResults: () => ({ prf: { enabled } }) };
  } };
  const device = { deviceId: "test", label: "Test" };
  assert.deepEqual(await createThresholdPasskey(device, provider), localId);
  enabled = false;
  await assert.rejects(createThresholdPasskey(device, provider), /does not support/);
});

test("client uses one identity read per unlock but requests fresh permission for each record", async () => {
  let closed = false;
  const calls = [];
  const devices = { unlock: async () => ({
    close: () => { closed = true; },
    async sign({ subject, recordId, enc }) {
      if (closed) throw Error("locked");
      assert.equal(subject, "operator");
      return { recordId, enc, nonce: recordId };
    },
    async open(_publicKey, id, _row, partial) { return id + ":" + partial; },
  }) };
  const client = createThresholdBrowserClient({ devices, fetcher: async (url, init) => {
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
    assert.equal(init.credentials, "same-origin");
    calls.push([url, JSON.parse(init.body)]);
    if (url.endsWith("/session")) return Response.json({ subject: "operator", canApprove: false });
    if (calls.length === 2) return Response.json({ contribution: "fixture" });
    return Response.json({ error: "not authorized" }, { status: 403 });
  } });
  const open = await client.unlock({});
  assert.equal(await open.open("key", "one", { enc: "one" }), "one:fixture");
  await assert.rejects(open.open("key", "two", { enc: "two" }), { status: 403 });
  open.close();
  await assert.rejects(open.open("key", "three", { enc: "three" }), /locked/);
  assert.deepEqual(calls, [
    ["/api/threshold/session", {}],
    ["/api/threshold/contribute", { recordId: "one", enc: "one", nonce: "one" }],
    ["/api/threshold/contribute", { recordId: "two", enc: "two", nonce: "two" }],
  ]);
});

test("failed or non-JSON identity closes the freshly unlocked key", async () => {
  let closed = 0;
  const devices = { unlock: async () => ({ close: () => { closed++; } }) };
  for (const reply of [new Response("login"), Response.json({ subject: "bad" })]) {
    const client = createThresholdBrowserClient({ devices, fetcher: async () => reply });
    await assert.rejects(client.unlock({}), /Invalid threshold/);
  }
  assert.equal(closed, 2);
});
