export const DEFAULT_RECORD_PAGE_SIZE = 25;
export const MAX_RECORD_PAGE_SIZE = 50;

export function parseRecordPage(body = {}) {
  const requestedLimit = Number.parseInt(body.limit, 10);
  const requestedOffset = Number.parseInt(body.offset, 10);

  return {
    limit: Number.isInteger(requestedLimit)
      ? Math.min(MAX_RECORD_PAGE_SIZE, Math.max(1, requestedLimit))
      : DEFAULT_RECORD_PAGE_SIZE,
    offset: Number.isSafeInteger(requestedOffset) ? Math.max(0, requestedOffset) : 0,
  };
}

export function createRecordPage(rows, limit, offset) {
  const hasMore = rows.length > limit;
  const records = rows.slice(0, limit);
  return {
    records,
    page: {
      limit,
      offset,
      next_offset: offset + records.length,
      has_more: hasMore,
    },
  };
}
