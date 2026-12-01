import { getPublicKey, getSharedSecret, utils } from '@noble/secp256k1';

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('Invalid hex: odd length');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    const pair = hex.substring(i, i + 2);
    if (!/^[0-9a-f]{2}$/i.test(pair)) throw new Error(`Invalid hex character at position ${i}`);
    bytes[i / 2] = parseInt(pair, 16);
  }
  return bytes;
}

export function generateKeypair(): {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  pubKeyHex: string;
} {
  const privateKey = utils.randomSecretKey();
  const publicKey = getPublicKey(privateKey, false); // uncompressed = 65 bytes
  const pubKeyHex = toHex(publicKey);
  return { privateKey, publicKey, pubKeyHex };
}

function normalizePublicKeyHex(hex: string): string {
  let clean = hex.trim();
  if (clean.startsWith('0x') || clean.startsWith('0X')) clean = clean.slice(2);
  if (clean.length === 128) clean = '04' + clean;
  return clean;
}

export async function deriveAESKey(
  myPrivateKey: Uint8Array,
  theirPublicKeyHex: string
): Promise<CryptoKey> {
  const sharedPoint = getSharedSecret(
    myPrivateKey,
    fromHex(normalizePublicKeyHex(theirPublicKeyHex)),
    false
  );
  const xCoord = sharedPoint.slice(1, 33); // 32-byte x-coordinate
  try {
    const hkdfKey = await crypto.subtle.importKey(
      'raw',
      xCoord,
      'HKDF',
      false,
      ['deriveKey']
    );
    return await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new Uint8Array(0),
        info: new TextEncoder().encode('ecdsa_encryption'),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    sharedPoint.fill(0);
    xCoord.fill(0);
  }
}

export async function encryptMessage(
  aesKey: CryptoKey,
  clientPubKeyBytes: Uint8Array,
  plaintext: string
): Promise<string> {
  if (clientPubKeyBytes.length !== 65 || clientPubKeyBytes[0] !== 0x04) {
    throw new Error('Client public key must be 65 uncompressed bytes starting with 0x04');
  }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    new TextEncoder().encode(plaintext)
  );
  const out = new Uint8Array(65 + 12 + ct.byteLength);
  out.set(clientPubKeyBytes, 0);
  out.set(iv, 65);
  out.set(new Uint8Array(ct), 77);
  return toHex(out);
}

export async function decryptChunk(
  clientPrivateKey: Uint8Array,
  hexString: string,
  allowPlaintext = false
): Promise<string> {
  if (typeof hexString !== 'string') {
    throw new TypeError('Encrypted response content must be a string');
  }
  // Venice may emit formatting-only whitespace outside encrypted chunks. It
  // carries no model output, so accepting it does not disclose response text.
  if (!hexString || /^\s+$/.test(hexString)) {
    return hexString;
  }
  const encrypted =
    hexString.length >= 186 && hexString.length % 2 === 0 && /^[0-9a-f]+$/i.test(hexString);
  if (!encrypted) {
    if (allowPlaintext) return hexString;
    throw new Error('Venice E2EE response contained unencrypted content');
  }
  const raw = fromHex(hexString);
  if (raw[0] !== 0x04) {
    if (allowPlaintext) return hexString;
    throw new Error('Venice E2EE response has an invalid ephemeral public key');
  }
  const serverEphemeralPubKey = toHex(raw.slice(0, 65));
  const iv = raw.slice(65, 77);
  const ciphertext = raw.slice(77);
  const chunkKey = await deriveAESKey(clientPrivateKey, serverEphemeralPubKey);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    chunkKey,
    ciphertext
  );
  return new TextDecoder().decode(pt);
}
