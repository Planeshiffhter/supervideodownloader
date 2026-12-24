import assert from 'node:assert/strict';
import { createClientKey, sealClientChunk, openClientChunk } from '../../core/prod_batch2/f49_client.mjs';
const base = process.env.F49_FIXTURE_BASE;
const keyHeader = process.env.F49_FIXTURE_API_KEY;
const route = '/api/v2/supervideodownloader/client-side-e2ee-streaming/streams';
async function call(path, body, key = keyHeader) {
  const res = await fetch(base + path, { method: body === undefined ? 'GET' : 'POST',
    headers: { 'X-API-Key': key, 'Idempotency-Key': 'fixture', 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body) });
  return [res.status, await res.json()];
}
const { key, clientKeyId } = await createClientKey();
const proposal = { client_key_id: clientKeyId, cipher_suite: 'aes256_gcm_client' };
assert.equal((await call(route, proposal, ''))[0], 401);
const [status, stream] = await call(route, proposal);
assert.equal(status, 201);
const context = { tenantId: 'a', actorId: 'owner', streamId: stream.stream_id, clientKeyId, chunkIndex: 1 };
const plaintext = new TextEncoder().encode('synthetic private fixture');
const sealed = await sealClientChunk(key, context, plaintext);
const envelope = { nonce_hex: Buffer.from(sealed.nonce).toString('hex'),
  ciphertext_base64: Buffer.from(sealed.ciphertext).toString('base64'), expected_version: 1 };
const chunkRoute = route + '/' + stream.stream_id + '/chunks/1';
const [saved, receipt] = await call(chunkRoute, envelope);
assert.equal(saved, 200);
assert.equal(receipt.server_authentication_verified, false);
assert.equal((await call(chunkRoute, envelope))[1].replayed, true);
const [retrieved, chunk] = await call(chunkRoute);
assert.equal(retrieved, 200);
assert.deepEqual(await openClientChunk(key, context, Buffer.from(chunk.nonce_hex, 'hex'),
  Buffer.from(chunk.ciphertext_base64, 'base64')), plaintext);
assert.equal((await call(chunkRoute, undefined, process.env.F49_FIXTURE_OTHER_KEY))[0], 404);
console.log(JSON.stringify({ stream_id: stream.stream_id, ciphertext_sha256: chunk.ciphertext_sha256 }));
