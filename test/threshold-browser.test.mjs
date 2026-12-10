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

test("a delivered generation may be downloaded again after an interrupted installation", async () => {
  const device = { vaultId: "v", deviceId: "d" };
  const envelope = { epoch: 4, newPublicShare: "fixture-point" };
  const credentials = {};
  let localEpoch = 1, downloads = 0, reads = 0, saves = 0;
  const devices = {
    async prepareDelivery(binding, subject) {
      assert.deepEqual(binding, device);
      assert.equal(subject, "operator");
      return {
        epoch: localEpoch,
        request: async () => ({ nonce: ++downloads }),
        unwrap: async (packet, sender, provider) => {
          assert.deepEqual(packet, envelope);
          assert.equal(sender, "pinned-sender");
          assert.equal(provider, credentials);
          reads++;
          return "fixture-share";
        },
      };
    },
    async prepareReplacement(target) {
      assert.deepEqual(target, { ...device, previousEpoch: 1, targetEpoch: 4, newPublicShare: "fixture-point" });
      return async (share, provider) => {
        assert.equal(share, "fixture-share");
        assert.equal(provider, credentials);
        saves++;
        localEpoch = target.targetEpoch;
        return { epoch: localEpoch, changed: true };
      };
    },
  };
  const client = createThresholdBrowserClient({ devices, fetcher: async url => Response.json(url.endsWith("/session")
    ? { subject: "operator", canApprove: false } : envelope) });
  const interrupted = await client.prepareUpdate(device, "pinned-sender");
  await interrupted.unwrap(credentials); // Simulate closing the page before committing.
  assert.equal(localEpoch, 1);
  const resumed = await client.prepareUpdate(device, "pinned-sender");
  const save = await resumed.unwrap(credentials);
  assert.deepEqual(await save(credentials), { epoch: 4, changed: true });
  await assert.rejects(save(credentials), /prepare the threshold update/i);
  assert.equal(await client.prepareUpdate(device, "pinned-sender"), null);
  assert.deepEqual({ downloads, reads, saves }, { downloads: 3, reads: 2, saves: 1 });
});

test("registration uses creation PRF when available and otherwise requests verification with the same credential", async () => {
  const { beginThresholdPasskeyRegistration } = await import("../src/threshold-browser.mjs");
  const binding = { vaultId: "v", deviceId: "d", label: "Test" };
  const id = new Uint8Array([7, 8, 9]);
  const raw = new Uint8Array(32).fill(6);
  const credential = ext => ({ rawId: id.buffer, getClientExtensionResults: () => ({ prf: ext }) });
  let salt;
  const ready = await beginThresholdPasskeyRegistration(binding, {
    async create({ publicKey }) {
      salt = publicKey.extensions.prf.eval.first;
      assert.equal(salt.length, 32);
      return credential({ enabled: true, results: { first: raw.buffer } });
    },
    get() { assert.fail("a second verification is not needed"); },
  });
  assert.deepEqual(ready.credentialId, id);
  assert.match(ready.receiver.recipientPublic, /^04[a-f0-9]{128}$/);
  assert.equal(ready.receiver.salt, Buffer.from(salt).toString("hex"));
  assert.equal(raw.every(b => b === 0), true);
  const fallback = await beginThresholdPasskeyRegistration(binding, {
    create: async () => credential({ enabled: true }),
    get() { assert.fail("fallback must follow its own user gesture"); },
  });
  assert.deepEqual(fallback, { credentialId: id, receiver: null });
  await assert.rejects(beginThresholdPasskeyRegistration(binding, {
    create: async () => credential({ enabled: false }),
  }), /does not support/);
});

test("a restore assertion uses the server challenge but never returns local PRF output in its signed payload", async () => {
  const { authenticateRestorePasskey } = await import("../src/threshold-restore-passkey.mjs");
  const salt = new Uint8Array(32).fill(4), secret = new Uint8Array(32).fill(13);
  const rawId = Uint8Array.of(1);
  const signed = await authenticateRestorePasskey({
    challenge: "AQI", allowCredentials: [{ type: "public-key", id: "AQ" }],
  }, salt, { async get({ publicKey }) {
    assert.deepEqual(publicKey.challenge, Uint8Array.of(1, 2));
    assert.deepEqual(publicKey.allowCredentials[0].id, rawId);
    assert.deepEqual(publicKey.extensions.prf.eval.first, salt);
    assert.equal(publicKey.userVerification, "required");
    return { rawId: rawId.buffer, id: "AQ", type: "public-key",
      response: { clientDataJSON: rawId, authenticatorData: rawId, signature: rawId },
      getClientExtensionResults: () => ({ prf: { results: { first: secret.buffer } } }),
    };
  } });
  assert.deepEqual(signed.prf, secret);
  assert.deepEqual(signed.assertion.clientExtensionResults, {});
  assert.equal("prf" in signed.assertion, false);
});

test("same-passkey restore prepares a fresh browser proof and consumes one local assertion", async () => {
  const device = { vaultId: "v", deviceId: "restored" };
  let checks = 0, proof, saved, protector;
  const rawId = Uint8Array.of(1), prf = new Uint8Array(32).fill(7), salt = "08".repeat(32);
  const credentials = { async get(args) {
    checks++;
    assert.deepEqual(args.publicKey.challenge, Uint8Array.of(1, 2));
    return { rawId: rawId.buffer, id: "AQ", type: "public-key",
      response: { clientDataJSON: rawId, authenticatorData: rawId, signature: rawId },
      getClientExtensionResults: () => ({ prf: { results: { first: prf.buffer } } }),
    };
  } };
  const devices = {
    getDevice: async () => null,
    async saveRestoredReceiver(value) {
      assert.deepEqual(value.credentialId, rawId);
      assert.equal(value.proof.proofKey, proof);
      assert.equal(value.proof.privateKey.extractable, false);
      saved = value;
    },
    async prepareDelivery(target, subject) {
      assert.deepEqual(target, device);
      assert.equal(subject, "operator");
      return {
        request: async () => ({ signature: "one-time" }),
        async applyAndUnlock(envelope, sender, inputCredentials, localPrf) {
          assert.ok(saved);
          assert.deepEqual(envelope, { epoch: 2 });
          assert.equal(sender, "pinned");
          assert.equal(inputCredentials, credentials);
          assert.equal(localPrf[0], 7);
          protector = localPrf;
          return { close() {}, sign: async () => ({}), open: async () => "existing log" };
        },
      };
    },
  };
  const client = createThresholdBrowserClient({ devices, fetcher: async (route, init) => {
    const body = JSON.parse(init.body);
    if (route.endsWith("/session")) return Response.json({ subject: "operator", canApprove: false, epoch: 2 });
    if (route.endsWith("/options")) {
      proof = body.nextProof;
      assert.equal(body.credentialId, "AQ");
      return Response.json({ ...device, salt, challengeId: "one", options: {
        challenge: "AQI", allowCredentials: [{ type: "public-key", id: "AQ" }],
      } });
    }
    if (route.endsWith("/finish")) {
      assert.deepEqual(Object.keys(body), ["assertion", "challengeId"]);
      assert.deepEqual(body.assertion.clientExtensionResults, {});
      return Response.json({ ...device, proofKey: proof, receiver: { salt } });
    }
    if (route.endsWith("/delivery")) return Response.json({ epoch: 2 });
    return Response.json({ contribution: "fixture" });
  } });
  const restore = await client.prepareBrowserRestore("AQ", "pinned");
  assert.equal(checks, 0);
  const result = await restore(credentials);
  assert.equal(checks, 1);
  assert.equal(await result.session.open("key", "row", { enc: "fixture" }), "existing log");
  assert.equal(protector.every(value => value === 0), true);
  result.session.close();
});
