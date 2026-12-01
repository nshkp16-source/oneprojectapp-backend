import test from 'node:test';
import assert from 'node:assert/strict';
import { createSupportingArchive } from './recordSupportingArchive.js';

test('a lone user-provided ZIP is preserved without repacking', async () => {
  const buffer = Buffer.from('existing zip bytes');
  const archive = await createSupportingArchive([{
    originalname: 'evidence.zip',
    mimetype: 'application/zip',
    size: buffer.length,
    buffer,
  }]);

  assert.equal(archive.buffer, buffer);
  assert.equal(archive.name, 'evidence.zip');
  assert.equal(archive.archive, true);
  assert.equal(archive.contents, null);
});

test('multiple supporting files are bundled into one ZIP with safe member metadata', async () => {
  const archive = await createSupportingArchive([
    { originalname: '..\\evidence.pdf', mimetype: 'application/pdf', buffer: Buffer.from('pdf') },
    { originalname: 'evidence.pdf', mimetype: 'application/pdf', buffer: Buffer.from('second pdf') },
    { originalname: 'photos.zip', mimetype: 'application/zip', buffer: Buffer.from('zip') },
  ]);

  assert.equal(archive.name, 'supporting-files.zip');
  assert.equal(archive.mime, 'application/zip');
  assert.equal(archive.archive, true);
  assert.equal(archive.buffer.readUInt32LE(0), 0x04034b50);
  assert.deepEqual(archive.contents.map(file => file.archive_name), [
    'evidence.pdf', 'evidence (2).pdf', 'photos.zip',
  ]);
  assert.deepEqual(archive.contents.map(file => file.name), [
    'evidence.pdf', 'evidence.pdf', 'photos.zip',
  ]);
});

test('no supporting files produce no archive', async () => {
  assert.equal(await createSupportingArchive([]), null);
});
