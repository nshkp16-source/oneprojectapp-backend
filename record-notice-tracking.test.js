import test from 'node:test';
import assert from 'node:assert/strict';
import { getNewRecordNoticeIds } from './recordNoticeTracking.js';

const now = Date.parse('2026-11-20T12:00:00Z');
const notices = [
  { id: 1, issued_date: '2026-11-01T10:00:00Z', uploaded_by: 2 },
  { id: 2, issued_date: '2026-11-19T10:00:00Z', uploaded_by: 3 },
  { id: 3, issued_date: '2026-11-20T10:00:00Z', uploaded_by: 4 },
];

test('new notices are those issued since the user last opened the record', () => {
  const ids = getNewRecordNoticeIds(
    notices,
    '2026-11-19T12:00:00Z',
    () => false,
    now,
  );
  assert.deepEqual(ids, [3]);
});

test('first-time viewers only see notices from the recent 14-day window', () => {
  const ids = getNewRecordNoticeIds(notices, null, () => false, now);
  assert.deepEqual(ids, [2, 3]);
});

test('a notice issued by the current user is not marked new', () => {
  const ids = getNewRecordNoticeIds(
    notices,
    '2026-11-01T00:00:00Z',
    notice => notice.uploaded_by === 3,
    now,
  );
  assert.deepEqual(ids, [1, 3]);
});
