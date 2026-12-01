import test from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_RECORD_PAGE_SIZE, MAX_RECORD_PAGE_SIZE, createRecordPage, parseRecordPage } from './recordPagination.js';

test('record pages default to a bounded first page', () => {
  assert.deepEqual(parseRecordPage({}), { limit: DEFAULT_RECORD_PAGE_SIZE, offset: 0 });
});

test('record page size and offset are clamped to valid bounds', () => {
  assert.deepEqual(parseRecordPage({ limit: 500, offset: -4 }), { limit: MAX_RECORD_PAGE_SIZE, offset: 0 });
  assert.deepEqual(parseRecordPage({ limit: 0, offset: 75 }), { limit: 1, offset: 75 });
});

test('invalid pagination values use safe defaults', () => {
  assert.deepEqual(parseRecordPage({ limit: 'many', offset: 'later' }), {
    limit: DEFAULT_RECORD_PAGE_SIZE,
    offset: 0,
  });
});

test('record page response contains only the requested rows and next-page metadata', () => {
  const response = createRecordPage([{ id: 1 }, { id: 2 }, { id: 3 }], 2, 4);

  assert.deepEqual(response, {
    records: [{ id: 1 }, { id: 2 }],
    page: { limit: 2, offset: 4, next_offset: 6, has_more: true },
  });
});
