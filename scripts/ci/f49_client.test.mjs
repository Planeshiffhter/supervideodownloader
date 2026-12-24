import assert from 'node:assert/strict';
import test from 'node:test';
import { createClientKey, sealClientChunk, openClientChunk } from '../../core/prod_batch2/f49_client.mjs';

test('actual WebCrypto AES-GCM binds client key and owner context, rejects tamper', async () => {
  const { key, clientKeyId } = await createClientKey();
  const ctx = { tenantId: 'fixture', actorId: 'owner', streamId: 'stream', clientKeyId, chunkIndex: 1 };
  const plain = new TextEncoder().encode('synthetic private fixture');
  assert.equal(key.extractable, false);
  const a = await sealClientChunk(key, ctx, plain);
  const b = await sealClientChunk(key, { ...ctx, chunkIndex: 2 }, plain);
  assert.notDeepEqual(a.nonce, b.nonce);
  assert.notDeepEqual(a.ciphertext, plain);
  assert.deepEqual(await openClientChunk(key, ctx, a.nonce, a.ciphertext), plain);
  const tampered = a.ciphertext.slice(); tampered[0] ^= 1;
  await assert.rejects(openClientChunk(key, ctx, a.nonce, tampered));
  for (const changed of [{ actorId: 'other' }, { chunkIndex: 2 }, { tenantId: 'other' }, { streamId: 'other' }]) {
    await assert.rejects(openClientChunk(key, { ...ctx, ...changed }, a.nonce, a.ciphertext));
  }
  const wrong = await createClientKey();
  await assert.rejects(openClientChunk(wrong.key, ctx, a.nonce, a.ciphertext));
  await assert.rejects(sealClientChunk(key, ctx, new Uint8Array(0)));
});
