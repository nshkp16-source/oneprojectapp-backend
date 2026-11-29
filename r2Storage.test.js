import test from 'node:test';
import assert from 'node:assert/strict';
import { DeleteObjectCommand, PutObjectCommand } from '@aws-sdk/client-s3';
import {
  createR2Storage,
  destroyStoredAsset,
  makeR2AssetId,
  makeR2Reference,
  parseR2AssetId,
  parseR2Reference,
  parseR2SignedUrl,
  hasR2References,
  normalizeR2SignedUrls,
  resolveR2References,
} from './r2Storage.js';

test('R2 references and asset ids round-trip object keys', () => {
  const key = 'chat/123/abc-file.pdf';
  assert.equal(parseR2Reference(makeR2Reference(key)), key);
  assert.equal(parseR2AssetId(makeR2AssetId(key)), key);
  assert.equal(parseR2Reference('https://files.example.test/file.pdf'), null);
  assert.equal(parseR2AssetId('cloudinary/public-id'), null);
});

test('R2 reference rejects absolute and traversal-like keys', () => {
  assert.throws(() => makeR2Reference('/private/file.pdf'), /relative path/);
  assert.throws(() => makeR2Reference('private/../file.pdf'), /relative path/);
});

test('signed R2 URLs normalize back to durable references', () => {
  const config = { accountId: 'account123', bucket: 'oneprojectapp-files' };
  const url = 'https://account123.r2.cloudflarestorage.com/oneprojectapp-files/reports/final%20copy.pdf?X-Amz-Credential=key&X-Amz-Signature=sig';
  assert.equal(parseR2SignedUrl(url, config), 'r2://reports/final copy.pdf');
  assert.deepEqual(normalizeR2SignedUrls({ file_url: url }, config), { file_url: 'r2://reports/final copy.pdf' });
  assert.equal(parseR2SignedUrl('https://account123.r2.cloudflarestorage.com/other/file.pdf?X-Amz-Credential=key&X-Amz-Signature=sig', config), null);
  assert.equal(parseR2SignedUrl('https://evil.test/file.pdf?X-Amz-Credential=key&X-Amz-Signature=sig', config), null);
});

test('download URLs produced by the configured S3 client normalize to the original reference', async () => {
  const config = {
    accountId: 'account123',
    bucket: 'oneprojectapp-files',
    accessKeyId: 'access-key',
    secretAccessKey: 'secret-key',
  };
  const storage = createR2Storage(config);
  const url = await storage.signDownload('reports/final copy.pdf');
  assert.equal(parseR2SignedUrl(url, config), 'r2://reports/final copy.pdf');
});

test('R2 references resolve to signed URLs without changing legacy URLs', async () => {
  const signCalls = [];
  const storage = {
    signDownload: async (key) => {
      signCalls.push(key);
      return `https://signed.test/${key}`;
    },
  };
  const value = {
    file_url: 'r2://reports/final.pdf',
    legacy_url: 'https://res.cloudinary.com/demo/file.pdf',
    attachments: [{ file_url: 'r2://reports/final.pdf' }],
  };
  assert.equal(hasR2References(value), true);
  assert.deepEqual(await resolveR2References(value, storage), {
    file_url: 'https://signed.test/reports/final.pdf',
    legacy_url: 'https://res.cloudinary.com/demo/file.pdf',
    attachments: [{ file_url: 'https://signed.test/reports/final.pdf' }],
  });
  assert.deepEqual(signCalls, ['reports/final.pdf']);
  assert.equal(hasR2References({ file_url: 'https://res.cloudinary.com/demo/file.pdf' }), false);
});

test('R2 upload uses a generated key and stores content metadata', async () => {
  const commands = [];
  const storage = createR2Storage({
    bucket: 'app-files',
    client: { send: async (command) => { commands.push(command); } },
  });
  const result = await storage.put(Buffer.from('pdf'), {
    prefix: 'documents',
    filename: 'signed form.pdf',
    contentType: 'application/pdf',
  });

  assert.match(result.key, /^documents\/[0-9a-f-]+-signed-form\.pdf$/i);
  assert.equal(result.url, `r2://${result.key}`);
  assert.equal(result.id, `r2:${result.key}`);
  assert.equal(commands.length, 1);
  assert.ok(commands[0] instanceof PutObjectCommand);
  assert.equal(commands[0].input.Bucket, 'app-files');
  assert.equal(commands[0].input.ContentType, 'application/pdf');
  assert.equal(commands[0].input.ContentLength, 3);
});

test('R2 asset cleanup deletes the object while legacy cleanup stays on Cloudinary', async () => {
  const commands = [];
  const cloudinaryCalls = [];
  const storage = createR2Storage({
    bucket: 'app-files',
    client: { send: async (command) => { commands.push(command); } },
  });
  await destroyStoredAsset({
    id: 'r2:reports/project-1/file.pdf',
    r2Storage: storage,
    cloudinary: { uploader: { destroy: async (...args) => cloudinaryCalls.push(args) } },
  });
  await destroyStoredAsset({
    id: 'legacy/asset',
    resourceType: 'image',
    r2Storage: storage,
    cloudinary: { uploader: { destroy: async (...args) => cloudinaryCalls.push(args) } },
  });

  assert.ok(commands[0] instanceof DeleteObjectCommand);
  assert.equal(commands[0].input.Key, 'reports/project-1/file.pdf');
  assert.deepEqual(cloudinaryCalls, [['legacy/asset', { resource_type: 'image' }]]);
});

test('R2 configuration errors name the missing setting instead of hiding it', async () => {
  const storage = createR2Storage();
  await assert.rejects(storage.head('object.pdf'), /R2_ACCOUNT_ID/);
});
