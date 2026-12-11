import { prepareThresholdDeviceShare } from "./threshold-share-device.mjs";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import { registerPasskey } from "./passkey.mjs";
import { authenticateRestorePasskey } from "./threshold-restore-passkey.mjs";
import { createThresholdDeviceProof, signThresholdDeliveryRequest, signThresholdRequest } from "./threshold-device.mjs";
import { createThresholdReceiver, createThresholdReceiverWithPrf, openThresholdDelivery, useThresholdDelivery, useThresholdDeliveryWithPrf } from "./threshold-delivery.mjs";
import { protectThresholdShare, protectThresholdShareWithPrf, startThresholdSession, unlockThresholdSession } from "./threshold-unlock.mjs";

const store = "devices";
const id = value => typeof value === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(value);
const keyFor = (vaultId, deviceId) => {
  if (!id(vaultId) || !id(deviceId)) throw Error("Invalid threshold device");
  return [vaultId, deviceId];
};

// For local key protection only. This credential is not an Access identity
// or proof of authorization to register the device on the Relay.
async function newLocalPasskey({ deviceId, label }, credentials, salt) {
  if (!id(deviceId) || typeof label !== "string" || !label || label.length > 80 || !credentials) {
    throw Error("Invalid threshold passkey registration");
  }
  const credential = await credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { name: "Passkey Vault" },
    user: { id: crypto.getRandomValues(new Uint8Array(32)), name: deviceId, displayName: label },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
    timeout: 60_000, attestation: "none", extensions: { prf: salt ? { eval: { first: salt } } : {} },
  } });
  const extension = credential?.getClientExtensionResults()?.prf;
  if (extension?.enabled !== true ||
      !(credential.rawId instanceof ArrayBuffer) || credential.rawId.byteLength < 1 || credential.rawId.byteLength > 1024) {
    throw Error("This credential does not support local passkey PRF");
  }
  return { credentialId: new Uint8Array(credential.rawId), initialResult: salt ? extension.results?.first : undefined };
}

export async function createThresholdPasskey(device, credentials = globalThis.navigator?.credentials) {
  return (await newLocalPasskey(device, credentials)).credentialId;
}

export async function beginThresholdPasskeyRegistration(binding, credentials = globalThis.navigator?.credentials) {
  keyFor(binding.vaultId, binding.deviceId);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const { credentialId, initialResult } = await newLocalPasskey(binding, credentials, salt);
  if (initialResult === undefined) return { credentialId, receiver: null };
  if (!(initialResult instanceof ArrayBuffer)) throw Error("Invalid passkey registration PRF");
  const prf = new Uint8Array(initialResult);
  try {
    if (prf.length !== 32) throw Error("Invalid passkey registration PRF");
    return { credentialId, receiver: await createThresholdReceiverWithPrf({ ...binding, credentialId }, salt, prf) };
  } finally { prf.fill(0); }
}

function openDatabase(factory) {
  return new Promise((resolve, reject) => {
    if (!factory) return reject(Error("IndexedDB is required for device enrollment"));
    const request = factory.open("passkey-vault-threshold", 1);
    request.onupgradeneeded = () => request.result.createObjectStore(store);
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(Error("Close older Passkey Vault tabs and retry"));
    request.onsuccess = () => {
      request.result.onversionchange = () => request.result.close();
      resolve(request.result);
    };
  });
}

async function run(factory, mode, operation) {
  const db = await openDatabase(factory);
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(store, mode);
      const result = operation(tx.objectStore(store));
      tx.oncomplete = () => resolve(result.result);
      tx.onabort = () => reject(tx.error ?? Error("Device storage transaction was aborted"));
    });
  } finally {
    db.close();
  }
}

function deviceSession(row, { vaultId, deviceId }, epoch, session) {
  return {
    open: session.open, close: session.close,
    async sign({ subject, recordId, enc }) {
      session.assertOpen();
      const signed = await signThresholdRequest(row.privateKey, { subject, vaultId, deviceId, recordId, enc,
        epoch, now: Math.floor(Date.now() / 1000) });
      session.assertOpen();
      return signed;
    },
  };
}

async function commitReplacement(factory, key, proofKey, previous, epoch, publicShare, protectedShare) {
  const db = await openDatabase(factory);
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readwrite");
      const table = tx.objectStore(store), read = table.get(key);
      let result, conflict = false;
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(conflict ? Error("Threshold generation changed") :
        tx.error ?? Error("Device storage transaction was aborted"));
      read.onsuccess = () => {
        const current = read.result;
        if (!current || current.proofKey !== proofKey) { conflict = true; tx.abort(); return; }
        if (current.epoch === epoch && current.publicShare === publicShare) {
          result = { epoch, changed: false };
          return;
        }
        if ((current.epoch ?? 1) !== previous) { conflict = true; tx.abort(); return; }
        table.put({ ...current, protectedShare, epoch, publicShare }, key);
        result = { epoch, changed: true };
      };
    });
  } finally { db.close(); }
}

// Stores only an encrypted device share, credential ID and a non-exportable
// proof key. Never stores the PRF output, unwrapped share or decrypted records.
export function createThresholdBrowserStore(factory = globalThis.indexedDB) {
  async function saveNewReceiver({ vaultId, deviceId, credentialId }, receiver, restoreSetup = null,
      proof = null) {
    const key = keyFor(vaultId, deviceId);
    const { privateKey, proofKey } = proof ?? await createThresholdDeviceProof();
    // Until approved, the browser contains no data-decryption share.
    await run(factory, "readwrite", table => table.add({ credentialId, receiver, privateKey, proofKey, epoch: 0,
      restoreSetup }, key));
    return { vaultId, deviceId, proofKey, deliveryKey: receiver.recipientPublic, ...(restoreSetup ? { restoreSetup } : {}) };
  }

  const devices = {
    async enroll({ vaultId, deviceId, credentialId, share }, credentials) {
      const key = keyFor(vaultId, deviceId);
      const protectedShare = await protectThresholdShare({ vaultId, deviceId, credentialId }, share, credentials);
      const { privateKey, proofKey } = await createThresholdDeviceProof();
      await run(factory, "readwrite", table => table.add({ credentialId, protectedShare, privateKey, proofKey }, key));
      return { vaultId, deviceId, proofKey };
    },
    // Prepare server options before the button so that WebAuthn starts under
    // a real user gesture. Only the assertion/attestation and encrypted receiver
    // are returned for the trusted approver; raw PRF output stays here.
    async prepareVerifiedRegistration(binding, fetchOptions) {
      keyFor(binding.vaultId, binding.deviceId);
      const proof = await createThresholdDeviceProof();
      const { challengeId, options } = await fetchOptions({ ...binding, proofKey: proof.proofKey });
      const salt = crypto.getRandomValues(new Uint8Array(32));
      return async (credentials = globalThis.navigator?.credentials) => {
        let prf;
        try {
          const { rawId, registration } = await registerPasskey(options, {
            async create({ publicKey }) {
              const created = await credentials.create({ publicKey: { ...publicKey,
                extensions: { prf: { eval: { first: salt } } } } });
              const extension = created?.getClientExtensionResults()?.prf;
              if (extension?.enabled !== true) throw Error("This credential does not support local passkey PRF");
              if (extension.results?.first) {
                if (!(extension.results.first instanceof ArrayBuffer)) throw Error("Invalid passkey PRF result");
                prf = new Uint8Array(extension.results.first);
              }
              return created;
            },
          });
          const enrolled = { ...binding, credentialId: new Uint8Array(rawId) };
          const finish = receiver => saveNewReceiver(enrolled, receiver, { challengeId, registration, receiver }, proof);
          if (prf) return { state: "ready", enrollment: await finish(
            await createThresholdReceiverWithPrf(enrolled, salt, prf)) };
          return { state: "needs-verification", finish: async provider =>
            finish(await createThresholdReceiver(enrolled, provider)) };
        } finally { prf?.fill(0); }
      };
    },
    async beginRegistration(binding, credentials) {
      const { credentialId, receiver } = await beginThresholdPasskeyRegistration(binding, credentials);
      if (!receiver) return { state: "needs-verification", credentialId };
      return { state: "ready", enrollment: await saveNewReceiver({ ...binding, credentialId }, receiver) };
    },
    async saveRestoredReceiver({ vaultId, deviceId, credentialId, proof, receiver }) {
      const key = keyFor(vaultId, deviceId);
      await run(factory, "readwrite", table => table.add({ credentialId, receiver,
        privateKey: proof.privateKey, proofKey: proof.proofKey, epoch: 0 }, key));
    },
    async registerReceiver(binding, credentials) {
      keyFor(binding.vaultId, binding.deviceId);
      return saveNewReceiver(binding, await createThresholdReceiver(binding, credentials));
    },
    async getDevice({ vaultId, deviceId }) {
      const row = await run(factory, "readonly", table => table.get(keyFor(vaultId, deviceId)));
      if (!row) return null;
      const view = { vaultId, deviceId, proofKey: row.proofKey };
      if (row.receiver) view.deliveryKey = row.receiver.recipientPublic;
      if (row.restoreSetup) view.restoreSetup = row.restoreSetup;
      return view;
    },
    async prepareReceiver({ vaultId, deviceId }) {
      const key = keyFor(vaultId, deviceId);
      const row = await run(factory, "readonly", table => table.get(key));
      if (!row) throw Error("Threshold device is not enrolled in this browser");
      if (row.receiver) return async () => ({ vaultId, deviceId, proofKey: row.proofKey,
        deliveryKey: row.receiver.recipientPublic });
      return async credentials => {
        const receiver = await createThresholdReceiver({ vaultId, deviceId, credentialId: row.credentialId }, credentials);
        const db = await openDatabase(factory);
        try {
          return await new Promise((resolve, reject) => {
            const tx = db.transaction(store, "readwrite");
            const table = tx.objectStore(store), read = table.get(key);
            let deliveryKey;
            tx.oncomplete = () => resolve({ vaultId, deviceId, proofKey: row.proofKey, deliveryKey });
            tx.onabort = () => reject(tx.error ?? Error("Threshold device changed"));
            read.onsuccess = () => {
              const current = read.result;
              if (!current || current.proofKey !== row.proofKey) { tx.abort(); return; }
              deliveryKey = (current.receiver ?? receiver).recipientPublic;
              if (!current.receiver) table.put({ ...current, receiver }, key);
            };
          });
        } finally { db.close(); }
      };
    },
    async deviceEpoch({ vaultId, deviceId }) {
      const row = await run(factory, "readonly", table => table.get(keyFor(vaultId, deviceId)));
      if (!row) throw Error("Threshold device is not enrolled in this browser");
      return row.epoch ?? 1;
    },
    async prepareDelivery({ vaultId, deviceId }, subject) {
      const key = keyFor(vaultId, deviceId);
      const row = await run(factory, "readonly", table => table.get(key));
      if (!row?.receiver) throw Error("Threshold receiver is not enrolled in this browser");
      return {
        epoch: row.epoch ?? 1,
        request: () => signThresholdDeliveryRequest(row.privateKey, { subject, vaultId, deviceId,
          now: Math.floor(Date.now() / 1000) }),
        unwrap: (envelope, pinnedSender, credentials) => openThresholdDelivery(
          { vaultId, deviceId, credentialId: row.credentialId }, row.receiver, envelope, pinnedSender, credentials),
        async applyAndUnlock(envelope, pinnedSender, credentials, restorePrf) {
          const previous = row.epoch ?? 1, epoch = envelope?.epoch;
          if (!Number.isSafeInteger(epoch) || epoch <= previous) throw Error("Invalid threshold generation");
          const binding = { vaultId, deviceId, credentialId: row.credentialId };
          const apply = async (raw, salt, prf) => {
            const protectedShare = await protectThresholdShareWithPrf({ ...binding, epoch }, raw, salt, prf);
            await commitReplacement(factory, key, row.proofKey, previous, epoch, envelope.newPublicShare, protectedShare);
            return deviceSession(row, binding, epoch, startThresholdSession(raw));
          };
          return restorePrf
            ? useThresholdDeliveryWithPrf(binding, row.receiver, envelope, pinnedSender, restorePrf, apply)
            : useThresholdDelivery(binding, row.receiver, envelope, pinnedSender, credentials, apply);
        },
      };
    },
    // Offline provisioning only. The caller must independently authenticate
    // the next public share and deliver the actual share to this device safely.
    async prepareReplacement({ vaultId, deviceId, previousEpoch, targetEpoch = previousEpoch + 1, newPublicShare }) {
      const key = keyFor(vaultId, deviceId);
      if (!Number.isSafeInteger(previousEpoch) || previousEpoch < 1 ||
          !Number.isSafeInteger(targetEpoch) || targetEpoch <= previousEpoch ||
          typeof newPublicShare !== "string" || !/^04[a-f0-9]{128}$/.test(newPublicShare)) {
        throw Error("Invalid threshold replacement");
      }
      p256.Point.fromBytes(hexToBytes(newPublicShare));
      const nextEpoch = targetEpoch;
      const row = await run(factory, "readonly", table => table.get(key));
      if (!row) throw Error("Threshold device is not enrolled in this browser");
      const alreadySaved = current => current?.epoch === nextEpoch && current.publicShare === newPublicShare;
      if (alreadySaved(row)) return async () => ({ epoch: nextEpoch, changed: false });
      if ((row.epoch ?? 1) !== previousEpoch) throw Error("Threshold generation changed");
      return async (share, credentials) => {
        if (typeof share !== "string" || !/^[a-f0-9]{64}$/.test(share)) throw Error("Invalid threshold share");
        const raw = hexToBytes(share);
        try {
          if (bytesToHex(p256.getPublicKey(raw, false)) !== newPublicShare) throw Error("Threshold share mismatch");
        } finally { raw.fill(0); }
        const protectedShare = await protectThresholdShare({ vaultId, deviceId, credentialId: row.credentialId,
          epoch: nextEpoch }, share, credentials);
        return commitReplacement(factory, key, row.proofKey, previousEpoch, nextEpoch, newPublicShare, protectedShare);
      };
    },
    async unlock(device, credentials) {
      return (await devices.prepareUnlock(device))(credentials);
    },
    async prepareShare({ vaultId, deviceId }, verifiedRecipient, senderKey) {
      const row = await run(factory, "readonly", table => table.get(keyFor(vaultId, deviceId)));
      if (!row?.protectedShare || !row.publicShare) throw Error("No installed share to distribute");
      return prepareThresholdDeviceShare({ vaultId, deviceId, credentialId: row.credentialId,
        epoch: row.epoch, publicShare: row.publicShare }, row.protectedShare, verifiedRecipient, senderKey);
    },
    async prepareUnlock({ vaultId, deviceId }) {
      const row = await run(factory, "readonly", table => table.get(keyFor(vaultId, deviceId)));
      if (!row) throw Error("Threshold device is not enrolled in this browser");
      if (!row.protectedShare) throw Error("Threshold device is awaiting approval");
      return async credentials => {
        const session = await unlockThresholdSession({ vaultId, deviceId, credentialId: row.credentialId, epoch: row.epoch ?? 1 },
          row.protectedShare, credentials);
        return deviceSession(row, { vaultId, deviceId }, row.epoch ?? 1, session);
      };
    },
  };
  return devices;
}

// The application must reverse-proxy these paths on the same origin. Do not
// follow redirects carrying a signed request, or persist a returned partial.
export function createThresholdBrowserClient({ fetcher = globalThis.fetch, devices = createThresholdBrowserStore() } = {}) {
  async function request(route, body) {
    const reply = await fetcher("/api/threshold/" + route, {
      method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
      headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    if (!reply.ok) throw Object.assign(Error("Threshold request rejected"), { status: reply.status });
    if (!/^application\/json(?:\s*;|$)/i.test(reply.headers.get("content-type") ?? "")) {
      throw Error("Invalid threshold response");
    }
    return reply.json();
  }
  async function identity() {
    const result = await request("session", {});
    if (typeof result?.subject !== "string" || result.subject.length === 0 || result.subject.length > 256 ||
        typeof result.canApprove !== "boolean") throw Error("Invalid threshold session");
    if (result.epoch !== undefined && (!Number.isSafeInteger(result.epoch) || result.epoch < 1)) {
      throw Error("Invalid threshold generation");
    }
    return { subject: result.subject, canApprove: result.canApprove, ...(result.epoch === undefined ? {} : { epoch: result.epoch }) };
  }
  function attachSession(session, subject) {
    return {
      close: session.close,
      async open(publicKey, recordId, row) {
        const signed = await session.sign({ subject, recordId, enc: row?.enc });
        const reply = await request("contribute", signed);
        return session.open(publicKey, recordId, row, reply?.contribution);
      },
    };
  }
  async function connect(openSession) {
    const session = await openSession();
    try { return attachSession(session, (await identity()).subject); }
    catch (error) { session.close(); throw error; }
  }

  return {
    identity,
    async prepareBrowserRestore(credentialId, pinnedSender) {
      const proof = await createThresholdDeviceProof();
      const { subject } = await identity();
      const options = await request("browser-restore/options", { credentialId, nextProof: proof.proofKey });
      const device = { vaultId: options.vaultId, deviceId: options.deviceId };
      if (await devices.getDevice(device)) throw Error("This browser already has a device registration");
      return async credentials => {
        const salt = hexToBytes(options.salt);
        const auth = await authenticateRestorePasskey(options.options, salt, credentials);
        try {
          const restored = await request("browser-restore/finish", { assertion: auth.assertion, challengeId: options.challengeId });
          if (restored?.vaultId !== device.vaultId || restored?.deviceId !== device.deviceId ||
              restored?.proofKey !== proof.proofKey || restored?.receiver?.salt !== options.salt) throw Error("Restore response mismatch");
          await devices.saveRestoredReceiver({ ...device, credentialId: new Uint8Array(auth.rawId),
            proof, receiver: restored.receiver });
          const receiver = await devices.prepareDelivery(device, subject);
          const envelope = await request("delivery", await receiver.request());
          return { ...device, session: attachSession(await receiver.applyAndUnlock(envelope, pinnedSender, credentials, auth.prf), subject) };
        } finally { auth.prf.fill(0); }
      };
    },
    // Call before enabling the button. The returned function starts the one
    // WebAuthn ceremony directly from the button's user gesture.
    async prepareOpen(device, pinnedSender) {
      const [{ subject, epoch }, localEpoch] = await Promise.all([identity(), devices.deviceEpoch(device)]);
      if (epoch === undefined || epoch < localEpoch) throw Error("Invalid threshold generation");
      if (epoch === localEpoch) {
        const local = await devices.prepareUnlock(device);
        return async credentials => attachSession(await local(credentials), subject);
      }
      const receiver = await devices.prepareDelivery(device, subject);
      const envelope = await request("delivery", await receiver.request());
      if (envelope?.epoch !== epoch) throw Error("Threshold generation changed; reopen the record");
      return async credentials => attachSession(await receiver.applyAndUnlock(envelope, pinnedSender, credentials), subject);
    },
    async prepareUpdate(device, pinnedSender) {
      const { subject } = await identity();
      const receiver = await devices.prepareDelivery(device, subject);
      const envelope = await request("delivery", await receiver.request());
      if (!Number.isSafeInteger(envelope?.epoch) || envelope.epoch < 2) throw Error("Invalid threshold delivery");
      if (envelope.epoch <= receiver.epoch) return null;
      const save = await devices.prepareReplacement({ ...device, previousEpoch: receiver.epoch,
        targetEpoch: envelope.epoch, newPublicShare: envelope.newPublicShare });
      return {
        epoch: envelope.epoch,
        unwrap: async credentials => {
          // The UI can trigger this second operation from its own button
          // so Safari sees a fresh user gesture for the second PRF call.
          let share = await receiver.unwrap(envelope, pinnedSender, credentials);
          return async saveCredentials => {
            if (!share) throw Error("Prepare the threshold update again");
            try { return await save(share, saveCredentials); } finally { share = null; }
          };
        },
      };
    },
    unlock: (device, credentials) => connect(() => devices.unlock(device, credentials)),
    async prepareUnlock(device) {
      const unlockLocal = await devices.prepareUnlock(device);
      return credentials => connect(() => unlockLocal(credentials));
    },
  };
}
