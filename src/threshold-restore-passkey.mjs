import { authenticatePasskey } from "./passkey.mjs";

// Reuse the signed assertion serializer, but never serialize local PRF bytes.
export async function authenticateRestorePasskey(options, salt, credentials = globalThis.navigator?.credentials) {
  if (!(salt instanceof Uint8Array) || salt.length !== 32 || !options?.allowCredentials?.length || !credentials) {
    throw Error("Invalid browser restore challenge");
  }
  let prf;
  try {
    const signed = await authenticatePasskey(options, {
      async get({ publicKey }) {
        const credential = await credentials.get({ publicKey: { ...publicKey, userVerification: "required",
          extensions: { prf: { eval: { first: salt } } } } });
        const value = credential?.getClientExtensionResults()?.prf?.results?.first;
        if (!(value instanceof ArrayBuffer) || value.byteLength !== 32) throw Error("Missing restore PRF output");
        prf = new Uint8Array(value);
        return credential;
      },
    });
    return { ...signed, prf };
  } catch (error) { prf?.fill(0); throw error; }
}
