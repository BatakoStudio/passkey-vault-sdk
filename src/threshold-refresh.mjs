// Offline prototype only. Both holders must be clean during the update.
// Never persist or send the adjustment to a revoked device. This module does
// not transfer shares, authenticate a rotation, or invalidate old backups.
import { p256 } from "@noble/curves/nist.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";

const order = p256.Point.Fn.ORDER;
const scalar = value => {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) throw Error("Invalid refresh scalar");
  const n = BigInt("0x" + value);
  if (n === 0n || n >= order) throw Error("Invalid refresh scalar");
  return n;
};

export function createThresholdAdjustment() {
  const bytes = p256.utils.randomSecretKey();
  try { return bytesToHex(bytes); } finally { bytes.fill(0); }
}

// The holders apply opposite adjustments without assembling the private key.
export function refreshThresholdShare(secret, adjustment, holder) {
  if (holder !== "device" && holder !== "relay") throw Error("Invalid refresh holder");
  const current = scalar(secret);
  const delta = scalar(adjustment);
  const next = (current + (holder === "device" ? delta : order - delta)) % order;
  if (next === 0n) throw Error("Invalid refreshed share; restart with a fresh adjustment");
  const value = next.toString(16).padStart(64, "0");
  const bytes = hexToBytes(value);
  try { return { secret: value, publicShare: bytesToHex(p256.getPublicKey(bytes, false)) }; }
  finally { bytes.fill(0); }
}
