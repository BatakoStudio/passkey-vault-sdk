# Passkey Vault SDK

> Active development has moved to [tsuifuda/sdk](https://github.com/tsuifuda/sdk). This repository preserves the standalone SDK and its release history. The existing [npm release 0.1.0](https://www.npmjs.com/package/@batakostudio/passkey-vault-sdk/v/0.1.0) is unchanged.

English · [日本語](https://github.com/BatakoStudio/passkey-vault-sdk/blob/main/README.ja.md)

Passkey Vault SDK lets you keep selected fields in an existing app encrypted until an authorized person needs to read them.

## Why use Passkey Vault SDK?

**Keep your existing database and encrypt only the fields you need to protect.** Your app encrypts them on write, without changing how users submit data. Other fields still work with your existing lists and search. Authorized people can read the protected fields when they need to, without you having to build encryption and passkey-based key protection from scratch.

| Approach | When to choose it |
| --- | --- |
| Database encryption at rest | Protects storage and backups. A database account with read access can still read the data it is allowed to query. It can be used alongside this SDK. |
| Field encryption with server-side decryption | Keeps plaintext out of the database while letting the backend decrypt fields for automated processing. The backend still needs access to a decryption key. |
| [Seald's encryption SDK for sharing data with recipients](https://docs.seald.io/en/sdk/guides/6-encryption-sessions.html) | Organizes encrypted data in sessions with designated recipients. Consider it if encrypted sharing is your main workflow. |
| **Passkey Vault SDK** | Encrypts selected fields in your existing database for occasional review. Your app writes them automatically; authorized readers decrypt in their browser. You can also add more readers later. |

## How it works

```mermaid
flowchart TD
    submit["User submits data"] --> encrypt["App automatically encrypts selected fields with the public key"]
    encrypt --> db["Database stores the protected fields as ciphertext"]
    db -->|When an authorized person needs to read| fetch["Browser retrieves the encrypted data"]
    fetch --> unlock["Unlock the key with a passkey"]
    unlock --> read["Decrypt and read in the browser"]
```

### Why decrypt in the browser?

To keep the application server from decrypting stored data, the decryption key stays with the authorized reader and decryption happens in their browser.

## When not to use it

- **The backend needs plaintext routinely.** This SDK does not let the server run full-text search, sort by plaintext values, calculate aggregates on those values, or send automated messages using protected fields. Keep fields needed for those operations separate, or choose a different design if those fields must be protected too.
- **Readers cannot use a compatible browser and passkey.** Check WebAuthn PRF support on the devices they will use and plan recovery before storing real data.
- **Your main concern is a compromised reader's device or tampered client code.** Browser-side decryption does not protect plaintext or keys once they are available to a compromised client.

## Install

```sh
npm install @batakostudio/passkey-vault-sdk
```

Use an ES module with Node.js 22.16+ or a browser with Web Crypto. TypeScript declarations are included. Passkey operations require a secure context and a browser and authenticator that support the WebAuthn PRF extension.

## Encrypt on write, decrypt in the browser

During setup, create a vault on a trusted client with `createVaultVersion()`. Give the backend only its `keyId` and `publicKey`. Reuse that public key for incoming records until you rotate it.

**Backend:** Encrypt before saving. This takes no passkey or private key.

```js
import { encryptVaultRecord } from "@batakostudio/passkey-vault-sdk";

export function encryptIp(vaultPublic, recordId, ip) {
  return encryptVaultRecord(vaultPublic, recordId, ip);
}
```

Store the encrypted record with a stable `recordId`. The record includes the `keyId` for selecting the right key later. Use this record format for new data; it is distinct from the lower-level `seal` / `read` format.

**Authorized browser:** After unlocking the private key with a passkey, decrypt locally. The passkey protects access to the key; it does not encrypt or decrypt the record itself.

```js
import { decryptVaultRecord } from "@batakostudio/passkey-vault-sdk";

export function readIp(unlockedVault, recordId, encrypted) {
  return decryptVaultRecord(unlockedVault, recordId, encrypted);
}
```

With backend encryption, your backend still sees plaintext on receipt. Do not retain plaintext in logs or telemetry. If plaintext must never reach the backend, call `encryptVaultRecord` in the browser before sending the record instead; this also needs only the public key.

## Add more readers later

The SDK can encrypt and decrypt data on its own. [Passkey Vault Relay](https://github.com/BatakoStudio/passkey-vault-relay) is a separate server you can run when you need to give more people access to data you have already stored. The records stay in your application's database. The server delivers only the encrypted key intended for the approved reader.

**After device loss or a change in staff, you can stop future key retrieval.** To use this setup, store only an encrypted copy of the key on the server and fetch it when needed, without keeping the unlocked key on the device between uses. Revoking the reader's access blocks future retrieval from the server.

Revocation cannot erase keys already held on the device or recover any key or plaintext that was copied. If a key may have been stolen, rotate it before encrypting new records.

## Protect, rotate, and recover keys

- **Passkeys:** Call `registerPasskey`, `authenticatePasskey`, and `readPasskeyPrf` from the relevant user actions. Keep raw PRF outputs, private keys, and recovery keys off the API and out of logs.
- **Rotation:** `prepareVaultRotation` creates a new key. Switch new writes only after confirming the new key has been distributed. Rotation does not re-encrypt old records.
- **Recovery:** `createRecoveryBackup` and `restoreRecoveryBackup` run on the client. Store the recovery key separately from the encrypted backup.

The SDK does not provide a UI or decide who can read your application's data. Your application controls access and decides when to clear unlocked keys and plaintext. Database-only protection does not protect data already decrypted on a compromised device or data exposed by tampered client code.

## Test from source

In the SDK checkout:

```sh
npm test
npm run check:pack
npm pack
```

To try the generated archive, install it from a different application directory with `npm install /path/to/the-generated-package.tgz`.

## License

[MIT](https://github.com/BatakoStudio/passkey-vault-sdk/blob/main/LICENSE)
