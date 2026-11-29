import test from 'node:test';
import assert from 'node:assert/strict';
import { inferUploadMimeType, uploadStoredFile } from './fileStorage.js';

test('upload MIME inference uses a known extension when the browser sends a generic type', () => {
  assert.equal(inferUploadMimeType({ originalname: 'site-photo.HEIC', mimetype: 'application/octet-stream' }), 'image/heic');
  assert.equal(inferUploadMimeType({ originalname: 'voice-note.mp3' }), 'audio/mpeg');
  assert.equal(inferUploadMimeType({ originalname: 'report.pdf' }), 'application/pdf');
});

test('images, video, and audio continue to use Cloudinary', async () => {
  const calls = [];
  const options = {
    r2Storage: { put: async () => { throw new Error('R2 should not receive media.'); } },
    uploadToCloudinary: async (...args) => {
      calls.push(args);
      return { secure_url: `https://cloudinary.test/${calls.length}`, public_id: `media-${calls.length}` };
    },
  };
  for (const [originalname, mimetype, expectedType] of [
    ['camera-image', 'image/jpeg', 'image'],
    ['voice-note', 'audio/mpeg', 'video'],
    ['clip.mp4', 'video/mp4', 'video'],
  ]) {
    await uploadStoredFile({ buffer: Buffer.from('media'), originalname, mimetype }, 'chat', options);
    assert.equal(calls[calls.length - 1][2], expectedType);
  }

  assert.equal(calls.length, 3);
});

test('non-media files go to R2 and retain a provider-marked reference', async () => {
  const cloudinaryCalls = [];
  const r2Calls = [];
  const result = await uploadStoredFile({
    buffer: Buffer.from('pdf'),
    originalname: 'report.pdf',
    mimetype: 'application/pdf',
  }, 'reports/project-3', {
    r2Storage: {
      put: async (...args) => {
        r2Calls.push(args);
        return { id: 'r2:reports/project-3/object.pdf', url: 'r2://reports/project-3/object.pdf', bytes: 3 };
      },
    },
    uploadToCloudinary: async (...args) => cloudinaryCalls.push(args),
  });

  assert.equal(result.public_id, 'r2:reports/project-3/object.pdf');
  assert.equal(result.secure_url, 'r2://reports/project-3/object.pdf');
  assert.equal(r2Calls[0][1].contentType, 'application/pdf');
  assert.equal(cloudinaryCalls.length, 0);
});
