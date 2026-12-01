import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { createCappedMemoryStorage } from './memoryUpload.js';

function store(storage, req, chunks) {
  return new Promise((resolve, reject) => {
    storage._handleFile(req, { stream: Readable.from(chunks) }, (error, file) => {
      if (error) reject(error);
      else resolve(file);
    });
  });
}

test('capped memory storage accepts files within the combined request limit', async () => {
  const storage = createCappedMemoryStorage(8);
  const req = {};
  const first = await store(storage, req, [Buffer.from('1234')]);
  const second = await store(storage, req, [Buffer.from('5678')]);

  assert.equal(first.buffer.toString() + second.buffer.toString(), '12345678');
});

test('capped memory storage rejects files that exceed the combined request limit', async () => {
  const storage = createCappedMemoryStorage(5);

  await assert.rejects(store(storage, {}, [Buffer.from('123456')]), error => error.code === 'LIMIT_TOTAL_SIZE');
});

test('capped memory storage applies the byte limit across files in one request', async () => {
  const storage = createCappedMemoryStorage(5);
  const req = {};
  await store(storage, req, [Buffer.from('1234')]);

  await assert.rejects(store(storage, req, [Buffer.from('56')]), error => error.code === 'LIMIT_TOTAL_SIZE');
});
