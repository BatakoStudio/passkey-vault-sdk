# Passkey Vault SDK

アプリが選んだ項目だけを暗号化し、利用者側で復号するためのUIなしのJavaScript SDKです。
Node.js 22.16+とWeb Crypto対応ブラウザで使えます。パスキーの機能には、WebAuthn PRFに対応するブラウザ・認証器とHTTPSが必要です。

`createVaultVersion` → `encryptVaultRecord` → `decryptVaultRecord` が基本です。
記録を保存したアプリは、`recordId` と鍵の `keyId` を保持してください。
新規の記録にはこの形式を使い、従来の検証用 `seal` / `read` 形式と混ぜないでください。

- `prepareVaultRotation` は新しい鍵を作るだけです。アプリが配布を確認してから書き込み先の鍵を切り替えます。
- `createRecoveryBackup` / `restoreRecoveryBackup` はクライアント側の処理です。復旧キーはバックアップとは別経路・別の保管場所へ置きます。
- `registerPasskey` / `authenticatePasskey` / `readPasskeyPrf` は呼び出し側が適切な画面の操作から呼び出します。復号鍵・PRF結果・復旧キーをAPIに送らないでください。
- `createRelayClient` はWorkerとの接続用。デプロイ先・データベース・画面に依存しません。

## インストール

```sh
npm install @batakostudio/passkey-vault-sdk
```

## 使い方

```js
import { createVaultVersion, encryptVaultRecord, decryptVaultRecord } from "@batakostudio/passkey-vault-sdk";

const vault = await createVaultVersion();
const record = await encryptVaultRecord(vault, "record:1", "192.0.2.1");
const value = await decryptVaultRecord(vault, "record:1", record);
```

実運用では鍵や復号結果をログに出さないでください。鍵の受け渡しが必要なら [Passkey Vault Relay](https://github.com/BatakoStudio/passkey-vault-relay) を使います。

## ソースから検証する

SDKのリポジトリで実行します。

```sh
npm test
npm run check:pack
npm pack
```

生成した `.tgz` を別のアプリで試す場合は、そのアプリのディレクトリで実行します。

```sh
npm install /path/to/batakostudio-passkey-vault-sdk-0.1.0.tgz
```
