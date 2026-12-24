/** Client-only WebCrypto AES-GCM for explicitly supplied private bytes.
 * One fresh nonextractable key per stream; no server or KMS dependency.
 */
const encoder = new TextEncoder();
const ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const MAX_PLAIN = 262144;

function associatedData(context) {
  const { tenantId, actorId, streamId, clientKeyId, chunkIndex } = context;
  if (![tenantId, actorId, streamId].every((v) => typeof v === 'string' && ID.test(v))
      || typeof clientKeyId !== 'string' || !/^[0-9a-f]{32}$/.test(clientKeyId)
      || !Number.isInteger(chunkIndex) || chunkIndex < 1 || chunkIndex > 4096) {
    throw new TypeError('Invalid client chunk context');
  }
  return encoder.encode(JSON.stringify(['svd-f49-v2', tenantId, actorId, streamId, clientKeyId, chunkIndex]));
}

export async function createClientKey() {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const clientKeyId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
  return { key, clientKeyId };
}

export async function sealClientChunk(key, context, plaintext) {
  if (!(plaintext instanceof Uint8Array) || plaintext.length < 1 || plaintext.length > MAX_PLAIN) {
    throw new TypeError('Invalid private chunk length');
  }
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: associatedData(context), tagLength: 128 },
    key, plaintext,
  ));
  return { nonce, ciphertext };
}

export async function openClientChunk(key, context, nonce, ciphertext) {
  if (!(nonce instanceof Uint8Array) || nonce.length !== 12 || !(ciphertext instanceof Uint8Array)
      || ciphertext.length < 17 || ciphertext.length > MAX_PLAIN + 16) {
    throw new TypeError('Invalid client ciphertext envelope');
  }
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: associatedData(context), tagLength: 128 },
    key, ciphertext,
  ));
}
