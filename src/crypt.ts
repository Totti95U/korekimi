import { base64, base64urlnopad } from "@scure/base";

function toBase64UrlNoPad(bytes: ArrayBuffer): string {
  return base64urlnopad.encode(new Uint8Array(bytes));
}

function fromBase64UrlNoPad(str: string): ArrayBuffer {
  const decoded = base64urlnopad.decode(str);
  const buffer = new ArrayBuffer(decoded.length);
  new Uint8Array(buffer).set(decoded);
  return buffer;
}

export async function testEd25519() {
  const { publicKey, privateKey } =
    (await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;

  const encodedPublicKey = toBase64UrlNoPad(await exportPublicKey(publicKey))
  const encodedPrivateKey = toBase64UrlNoPad(await exportPrivateKey(privateKey))
  console.log("PK: " + encodedPublicKey);
  console.log("SK: " + encodedPrivateKey);

  const decodedPrivateKey = importPrivateKey(fromBase64UrlNoPad(encodedPrivateKey));

  const message = new TextEncoder().encode("hello");

  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    message,
  );

  console.log("Signature: " + toBase64UrlNoPad(signature));

  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    publicKey,
    signature,
    new TextEncoder().encode("hello"),
  );

  console.log(valid); // true
}

// Export
export async function exportPublicKey(key: CryptoKey) {
  return await crypto.subtle.exportKey("raw", key);
}

export async function exportPrivateKey(key: CryptoKey) {
  return await crypto.subtle.exportKey("pkcs8", key);
}

// Import
export async function importPublicKey(keyData: BufferSource) {
  return crypto.subtle.importKey(
    "raw",
    keyData,
    { name: "Ed25519" },
    true,
    ["verify"],
  );
}

export async function importPrivateKey(keyData: BufferSource) {
  return crypto.subtle.importKey(
    "pkcs8",
    keyData,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
}

testEd25519().catch(console.error);
