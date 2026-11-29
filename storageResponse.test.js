import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveStoredFileResponses } from './storageResponse.js';

function responseStub() {
  return {
    headers: {},
    headersSent: false,
    statusCode: 200,
    body: undefined,
    set(name, value) { this.headers[name.toLowerCase()] = value; return this; },
    status(value) { this.statusCode = value; return this; },
    json(value) { this.body = value; this.headersSent = true; return this; },
  };
}

test('response middleware signs R2 references and prevents caching signed links', async () => {
  const res = responseStub();
  let continued = false;
  resolveStoredFileResponses({
    signDownload: async (key) => `https://signed.test/${key}`,
  })({}, res, () => { continued = true; });

  res.json({ file_url: 'r2://reports/weekly.pdf' });
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(continued, true);
  assert.equal(res.body.file_url, 'https://signed.test/reports/weekly.pdf');
  assert.equal(res.headers['cache-control'], 'private, no-store');
});

test('response middleware leaves legacy Cloudinary responses unchanged', () => {
  const res = responseStub();
  resolveStoredFileResponses({
    signDownload: async () => { throw new Error('Should not sign a legacy URL.'); },
  })({}, res, () => {});

  const body = { file_url: 'https://res.cloudinary.com/demo/file.pdf' };
  res.json(body);
  assert.equal(res.body, body);
  assert.equal(res.headers['cache-control'], undefined);
});
