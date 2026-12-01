import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRecordSignoffPlacement } from './recordSignoffStamp.js';

test('record sign-off placement accepts a page and normalized coordinates', () => {
  assert.deepEqual(parseRecordSignoffPlacement({
    page: 2, x: 0.63, y: 0.42, scale: 1.2,
  }, 3), { page: 2, x: 0.63, y: 0.42, scale: 1.2 });
});

test('record sign-off placement rejects missing and invalid page coordinates', () => {
  assert.throws(() => parseRecordSignoffPlacement(null, 2), /Choose where your signature/);
  assert.throws(() => parseRecordSignoffPlacement({ page: 3, x: 0.5, y: 0.5 }, 2), /valid page/);
  assert.throws(() => parseRecordSignoffPlacement({ page: 1, x: 1.1, y: 0.5 }, 2), /valid page/);
  assert.throws(() => parseRecordSignoffPlacement('{bad json', 2), /valid signature position/);
});
