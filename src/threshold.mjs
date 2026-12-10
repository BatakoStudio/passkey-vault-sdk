// Experimental split decapsulation, not a reviewed key generation or refresh protocol.
import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/curves/utils.js";

const format = "pv-threshold-p256-hpke-v1";
const text = new TextEncoder();
const info = text.encode(format);
const suite = kem => new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes128Gcm() });
const sender = suite(new DhkemP256HkdfSha256());

function parse(value, min, max = min) {
  if (typeof value !== "string" || value.length < min * 2 || value.length > max * 2 ||
      value.length % 2 !== 0 || !/^[0-9a-f]+$/.test(value)) throw Error("Invalid threshold value");
  return hexToBytes(value);
}

function point(hex) {
  const bytes = parse(hex, 65);
  if (bytes[0] !== 4) throw Error("Expected an uncompressed P-256 point");
  return p256.Point.fromBytes(bytes);
}

const serialize = p => bytesToHex(p.toBytes(false));

function associatedData(recordId) {
  if (typeof recordId !== "string" || recordId.length === 0 || recordId.length > 1024) {
    throw Error("Invalid record ID");
  }
  return text.encode(JSON.stringify([format, recordId]));
}

export function createThresholdShare() {
  const secret = p256.utils.randomSecretKey();
  try {
    return { secret: bytesToHex(secret), publicShare: bytesToHex(p256.getPublicKey(secret, false)) };
  } finally {
    secret.fill(0);
  }
}

export function combineThresholdPublicShares(devicePublic, relayPublic) {
  return serialize(point(devicePublic).add(point(relayPublic)));
}

export function makeThresholdContribution(shareSecret, encapsulatedKey) {
  const secret = shareSecret instanceof Uint8Array && shareSecret.length === 32
    ? Uint8Array.from(shareSecret) : parse(shareSecret, 32);
  try {
    return bytesToHex(p256.getSharedSecret(secret, point(encapsulatedKey).toBytes(false), false));
  } finally {
    secret.fill(0);
  }
}

export async function sealThresholdRecord(publicKey, recordId, plaintext) {
  if (typeof plaintext !== "string") throw Error("Expected a string");
  const bytes = text.encode(plaintext);
  if (bytes.length > 1024 * 1024 - 16) throw Error("Threshold plaintext is too large");
  const recipientPublicKey = await sender.kem.deserializePublicKey(point(publicKey).toBytes(false));
  const result = await sender.seal({ recipientPublicKey, info }, bytes, associatedData(recordId));
  return { format, enc: bytesToHex(new Uint8Array(result.enc)), ct: bytesToHex(new Uint8Array(result.ct)) };
}

// RFC 9180 section 4.1: labeled HKDF over the x coordinate of the sum of
// the independently computed shared points. No private scalar is reconstructed.
class SplitReceiverKem extends DhkemP256HkdfSha256 {
  constructor(sharedPoint, publicBytes) {
    super();
    this.sharedPoint = sharedPoint;
    this.publicBytes = publicBytes;
  }

  async decap({ enc }) {
    const kdf = new HkdfSha256();
    const prefix = concatBytes(text.encode("HPKE-v1KEM"), Uint8Array.of(0, 16));
    const x = this.sharedPoint.toBytes(false).slice(1, 33);
    const labeledIkm = concatBytes(prefix, text.encode("eae_prk"), x);
    try {
      return await kdf.extractAndExpand(
        new Uint8Array(), labeledIkm,
        concatBytes(Uint8Array.of(0, 32), prefix, text.encode("shared_secret"),
          new Uint8Array(enc), this.publicBytes),
        32,
      );
    } finally {
      x.fill(0);
      labeledIkm.fill(0);
    }
  }
}

export async function openThresholdRecord(publicKey, recordId, row, deviceSecret, relayContribution) {
  if (row?.format !== format) throw Error("Invalid threshold envelope");
  const aad = associatedData(recordId);
  const enc = point(row.enc).toBytes(false);
  const ct = parse(row.ct, 16, 1024 * 1024);
  const publicBytes = point(publicKey).toBytes(false);
  const shared = point(makeThresholdContribution(deviceSecret, row.enc)).add(point(relayContribution));
  const receiver = suite(new SplitReceiverKem(shared, publicBytes));
  // This KEM uses its shared point, not a recipient private key.
  const recipientKey = await sender.kem.deserializePublicKey(publicBytes);
  const output = await receiver.open({ recipientKey, enc, info }, ct, aad);
  return new TextDecoder("utf-8", { fatal: true }).decode(output);
}
