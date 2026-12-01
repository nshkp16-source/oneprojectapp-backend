import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../frontend/dashboard.html', import.meta.url), 'utf8');
const start = html.indexOf('const recordsCache = {};');
const end = html.indexOf('//  MARK RECORD VIEWED', start);
const source = html.slice(start, end);
assert.ok(start >= 0 && end > start, 'record loader block was not found in dashboard.html');

function createHarness(responses) {
  const calls = [];
  let loadMoreButton = null;
  const recordsList = {
    innerHTML: '',
    insertAdjacentElement(_position, button) { loadMoreButton = button; },
  };
  const placeholder = { style: {}, innerHTML: '' };
  const button = () => loadMoreButton;
  const document = {
    getElementById(id) {
      if (id === 'recordsList') return recordsList;
      if (id === 'loadMoreRecordsButton') return loadMoreButton;
      return null;
    },
    querySelector(selector) {
      return selector === '.no-data-placeholder' ? placeholder : null;
    },
    createElement() {
      return { style: {}, setAttribute() {} };
    },
  };
  const context = vm.createContext({
    document,
    window: { languageSwitcher: { currentLanguage: 'English', applyLanguage() {}, getTranslation: () => 'Load more records' } },
    localStorage: { getItem: () => 'English' },
    ensureActiveProjectId: async () => '9',
    authFetch: async (_url, request) => {
      calls.push(JSON.parse(request.body));
      return { ok: true, status: 200, json: async () => responses.shift() };
    },
    API: '/api',
    tabToTable: () => 'contractual_records',
    renderRecordsList: (records, _tabKey, append) => {
      recordsList.rendered = append ? [...(recordsList.rendered || []), ...records] : records;
    },
    console,
    Promise,
    String,
    Number,
    Boolean,
    JSON,
  });
  vm.runInContext(source, context);
  return { context, calls, button, recordsList };
}

test('dashboard requests bounded pages and loads the next page on demand', async () => {
  const harness = createHarness([
    { records: Array.from({ length: 25 }, (_, i) => ({ id: i + 1 })), page: { next_offset: 25, has_more: true } },
    { records: [{ id: 26 }], page: { next_offset: 26, has_more: false } },
  ]);
  await vm.runInContext("loadTabRecords('contractual')", harness.context);

  assert.equal(harness.calls[0].limit, 25);
  assert.equal(harness.calls[0].offset, 0);
  assert.equal(harness.button().hidden, false);
  assert.equal(harness.recordsList.rendered.length, 25);

  await harness.button().onclick();
  assert.equal(harness.calls[1].offset, 25);
  assert.equal(harness.recordsList.rendered.length, 26);
  assert.equal(harness.button().hidden, true);
});

test('dashboard remains compatible with an older unpaginated API response', async () => {
  const harness = createHarness([{ records: [{ id: 1 }] }]);
  await vm.runInContext("loadTabRecords('contractual')", harness.context);

  assert.equal(harness.recordsList.rendered.length, 1);
  assert.equal(harness.button().hidden, true);
});
