import { createThresholdDeviceProof, signThresholdRequest } from "./threshold-device.mjs";
import { protectThresholdShare, unlockThresholdSession } from "./threshold-unlock.mjs";

const store = "devices";
const id = value => typeof value === "string" && /^[a-zA-Z0-9_.-]{1,128}$/.test(value);
const keyFor = (vaultId, deviceId) => {
  if (!id(vaultId) || !id(deviceId)) throw Error("Invalid threshold device");
  return [vaultId, deviceId];
};

// For local key protection only. This credential is not an Access identity
// or proof of authorization to register the device on the Relay.
export async function createThresholdPasskey({ deviceId, label }, credentials = globalThis.navigator?.credentials) {
  if (!id(deviceId) || typeof label !== "string" || !label || label.length > 80 || !credentials) {
    throw Error("Invalid threshold passkey registration");
  }
  const credential = await credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { name: "Passkey Vault" },
    user: { id: crypto.getRandomValues(new Uint8Array(32)), name: deviceId, displayName: label },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
    timeout: 60_000, attestation: "none", extensions: { prf: {} },
  } });
  if (credential?.getClientExtensionResults()?.prf?.enabled !== true ||
      !(credential.rawId instanceof ArrayBuffer) || credential.rawId.byteLength < 1 || credential.rawId.byteLength > 1024) {
    throw Error("This credential does not support local passkey PRF");
  }
  return new Uint8Array(credential.rawId);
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

// Stores only an encrypted device share, credential ID and a non-exportable
// proof key. Never stores the PRF output, unwrapped share or decrypted records.
export function createThresholdBrowserStore(factory = globalThis.indexedDB) {
  return {
    async enroll({ vaultId, deviceId, credentialId, share }, credentials) {
      const key = keyFor(vaultId, deviceId);
      const protectedShare = await protectThresholdShare({ vaultId, deviceId, credentialId }, share, credentials);
      const { privateKey, proofKey } = await createThresholdDeviceProof();
      await run(factory, "readwrite", table => table.add({ credentialId, protectedShare, privateKey, proofKey }, key));
      return { vaultId, deviceId, proofKey };
    },
    async getDevice({ vaultId, deviceId }) {
      const row = await run(factory, "readonly", table => table.get(keyFor(vaultId, deviceId)));
      return row ? { vaultId, deviceId, proofKey: row.proofKey } : null;
    },
    async unlock({ vaultId, deviceId }, credentials) {
      const row = await run(factory, "readonly", table => table.get(keyFor(vaultId, deviceId)));
      if (!row) throw Error("Threshold device is not enrolled in this browser");
      const session = await unlockThresholdSession({ vaultId, deviceId, credentialId: row.credentialId },
        row.protectedShare, credentials);
      return {
        open: session.open,
        close: session.close,
        async sign({ subject, recordId, enc }) {
          session.assertOpen();
          const request = await signThresholdRequest(row.privateKey, {
            subject, vaultId, deviceId, recordId, enc, now: Math.floor(Date.now() / 1000),
          });
          session.assertOpen();
          return request;
        },
      };
    },
  };
}
