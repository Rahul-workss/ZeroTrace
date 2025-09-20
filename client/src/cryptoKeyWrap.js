// client/src/cryptoKeyWrap.js
// Provides wrapPrivateKeyWithPassphrase / unwrapPrivateKeyWithPassphrase
// Uses PBKDF2 -> AES-GCM (Web Crypto) to encrypt raw private key bytes.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

async function getKeyMaterial(passphrase) {
  return crypto.subtle.importKey(
    "raw",
    textEncoder.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
}

async function deriveAesKey(keyMaterial, salt) {
  // 200k iterations is a good balance; adjust if too slow on target devices.
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 200000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function u8ToBase64(u8) {
  const CHUNK = 0x8000;
  let i = 0;
  let s = "";
  while (i < u8.length) {
    s += String.fromCharCode.apply(null, u8.subarray(i, Math.min(i + CHUNK, u8.length)));
    i += CHUNK;
  }
  return btoa(s);
}

function base64ToU8(b64) {
  const bin = atob(b64);
  const len = bin.length;
  const u8 = new Uint8Array(len);
  for (let i = 0; i < len; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}

/**
 * Wrap (encrypt) a private key Uint8Array with passphrase.
 * Returns an object { ct: base64, iv: base64, salt: base64 } that is JSON-serializable.
 */
export async function wrapPrivateKeyWithPassphrase(privateKeyU8, passphrase) {
  if (!(privateKeyU8 instanceof Uint8Array)) {
    throw new Error("privateKey must be Uint8Array");
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12)); // AES-GCM IV 12 bytes recommended
  const keyMaterial = await getKeyMaterial(passphrase);
  const aesKey = await deriveAesKey(keyMaterial, salt);
  const ctBuffer = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, privateKeyU8);
  return {
    ct: u8ToBase64(new Uint8Array(ctBuffer)),
    iv: u8ToBase64(iv),
    salt: u8ToBase64(salt),
  };
}

/**
 * Unwrap (decrypt) a wrapped object produced by wrapPrivateKeyWithPassphrase.
 * Accepts wrapped = { ct, iv, salt } and passphrase.
 * Returns a Uint8Array (the private key bytes).
 */
export async function unwrapPrivateKeyWithPassphrase(wrapped, passphrase) {
  try {
    const salt = base64ToU8(wrapped.salt);
    const iv = base64ToU8(wrapped.iv);
    const ct = base64ToU8(wrapped.ct);
    const keyMaterial = await getKeyMaterial(passphrase);
    const aesKey = await deriveAesKey(keyMaterial, salt);
    const plainBuffer = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct.buffer);
    return new Uint8Array(plainBuffer);
  } catch (e) {
    // bubble a clear message
    throw new Error("Incorrect passphrase or corrupted data");
  }
}
