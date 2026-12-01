import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as acorn from 'acorn';
import { JSDOM } from 'jsdom';

const html = fs.readFileSync(new URL('../frontend/dashboard.html', import.meta.url), 'utf8');
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(match => match[1]);
const functions = new Map();
for (const script of scripts) {
  const ast = acorn.parse(script, { ecmaVersion: 'latest', sourceType: 'script' });
  ast.body.filter(node => node.type === 'FunctionDeclaration')
    .forEach(node => functions.set(node.id.name, script.slice(node.start, node.end)));
}

test('Decision history keeps the newest decision visible and folds earlier ones', () => {
  const sandbox = {
    escapeHtml: value => String(value),
    rcBtn: (action, label, icon, variant, attrs) => `<button data-action="${action}" ${attrs || ''}>${label}</button>`,
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcLatestAndEarlier'), sandbox);
  const rendered = vm.runInContext(`rcLatestAndEarlier([
    { html: '<div>Latest decision</div>', label: 'Earlier decision, today' },
    { html: '<div>Earlier decision</div>', label: 'Earlier decision, yesterday' }
  ], 'decision', 'decisions')`, sandbox);

  assert.match(rendered, /^<div>Latest decision<\/div>/);
  assert.match(rendered, /class="rc-earlier" hidden/);
  assert.match(rendered, /<div>Earlier decision<\/div>/);

  assert.match(html, /const decisions = rcNewestFirst\(allReviews\.filter/);
});

test('record card exposes only Progress and Document tabs', () => {
  assert.match(html, /\{ key: 'progress', label: 'Progress'/);
  assert.match(html, /\{ key: 'document', label: 'Document'/);
  assert.doesNotMatch(html, /\{ key: 'record', label: 'Record'|\{ key: 'notices', label: 'Notices'/);
});

test('record warnings cover replaced, final, and overdue states and disable replaced actions', () => {
  const sandbox = {
    escapeHtml: value => String(value),
    rcDate: value => String(value || ''),
    rcBtn: () => '<button>Approve</button>',
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcRecordWarningHtml'), sandbox);
  vm.runInContext(functions.get('rcActionParts'), sandbox);
  vm.runInContext(functions.get('rcCueText'), sandbox);

  const replaced = sandbox.rcRecordWarningHtml({ superseded_by_id: 1198 }, true);
  assert.match(replaced, /A newer version replaced this record \(#1198\)\./);
  assert.equal(sandbox.rcRecordWarningHtml({ status: 'approved_record' }, true),
    '<aside class="rc-record-warning rc-record-warning--final" role="status">This record is final and can no longer be changed.</aside>');
  assert.match(sandbox.rcRecordWarningHtml({ respond_by: '20 Nov' }, true), /The reply date has passed \(20 Nov\)\./);
  assert.equal(sandbox.rcRecordWarningHtml({ status: 'pending_review' }, false), '');
  assert.equal(sandbox.rcActionParts({ superseded_by_id: 1198, btn_state: 'can_approve' }).buttons, '');
  assert.equal(sandbox.rcCueText({ superseded_by_id: 1198, btn_state: 'can_approve' }), '');
});

test('record cards allow the generated rejection summary to translate but preserve custom reasons', () => {
  const sandbox = {
    rcNewestFirst: items => items,
    rcExcerpt: value => String(value || ''),
    escapeHtml: value => String(value),
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcCardLineHtml'), sandbox);

  const generated = sandbox.rcCardLineHtml({
    status: 'rejected',
    reviews: [{ is_decision_maker: true, action: 'rejected', comment: '3 queries raised in notice #15' }],
  }, '', false);
  assert.match(generated, /3 queries raised in notice #15/);
  assert.doesNotMatch(generated, /data-user translate="no"/);

  const custom = sandbox.rcCardLineHtml({
    status: 'rejected',
    reviews: [{ is_decision_maker: true, action: 'rejected', comment: 'Please revise the schedule.' }],
  }, '', false);
  assert.match(custom, /data-user translate="no"/);
});

test('opening a previous-record link switches to All and expands the rejected record', () => {
  const calls = [];
  const target = { dataset: { id: '10', tabKey: 'contractual' } };
  const sandbox = {
    document: { querySelectorAll: () => [target] },
    recordsFilterState: { contractual: 'approved' },
    rcApplyRecordsFilter: () => calls.push('filter'),
    restoreBottomList: () => calls.push('restore'),
    toggleRecordDetail: (id, tabKey) => calls.push(`open:${id}:${tabKey}`),
    alert: message => calls.push(`alert:${message}`),
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('openPreviousRecordCard'), sandbox);

  assert.equal(sandbox.openPreviousRecordCard('10', 'contractual'), true);
  assert.equal(sandbox.recordsFilterState.contractual, 'all');
  assert.deepEqual(calls, ['filter', 'restore', 'open:10:contractual']);

  sandbox.document.querySelectorAll = () => [];
  assert.equal(sandbox.openPreviousRecordCard('404', 'contractual'), false);
  assert.match(calls[3], /not loaded in this list/);
});

test('record card renders a compact header and defers the tab deck', () => {
  const recordsList = { innerHTML: '' };
  const placeholder = { style: {} };
  const sandbox = {
    WORKSPACE_TABS: {},
    RC_RECORD_DETAIL_RENDERERS: new Map(),
    rcProjectTz: '',
    rcFilterKeys: () => '',
    rcRecordDateKey: () => '',
    rcSetupRecordsFilter: () => {},
    document: {
      getElementById: id => id === 'recordsList' ? recordsList : null,
      querySelector: () => placeholder,
    },
    escapeHtml: value => String(value),
    rcRoleLabel: value => value,
    rcIcon: () => '',
    rcDate: value => String(value || ''),
    flowReviewChip: () => '',
    rcCueText: doc => doc.btn_state === 'can_approve' ? 'Your decision is needed' : '',
    rcRecordWarningHtml: () => '',
    statusBadge: () => '<span>Status</span>',
    rcStatusBadgeFor: () => '<span>Status</span>',
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('renderRecordsList'), sandbox);
  sandbox.renderRecordsList([
    {
      id: 11, reference: 'R-11', title: 'Revised item', uploader_role: 'Contractor',
      issued_date: '2026-01-01', status: 'pending_review', revision_no: 2,
      superseded_by_id: 12, btn_state: 'can_approve',
    },
    {
      id: 12, reference: 'R-12', title: 'Final item', uploader_role: 'Consultant',
      issued_date: '2026-01-02', status: 'approved_record', is_locked: true,
    },
  ], 'contractual');

  assert.match(recordsList.innerHTML, /record-card--replaced/);
  assert.match(recordsList.innerHTML, /Revision 2/);
  assert.match(recordsList.innerHTML, /Replaced by record #12/);
  assert.match(recordsList.innerHTML, />Final</);
  assert.equal((recordsList.innerHTML.match(/Your decision is needed/g) || []).length, 1);
  assert.match(recordsList.innerHTML, /data-rendered="false"><\/div>/);
  assert.doesNotMatch(recordsList.innerHTML, /rc-deck|Files and downloads|This is what/);
  assert.equal(sandbox.RC_RECORD_DETAIL_RENDERERS.size, 2);
  assert.match(html, /html: rcDocumentTabHtml\(doc, noticesSorted, tabKey\)/);
  assert.doesNotMatch(html, /\{ key: 'notices', label: 'Notices'/);
});

test('lazy record details are rendered once and discarded from the registry', () => {
  let renderCount = 0;
  const renderers = new Map([['contractual:11', () => { renderCount += 1; return '<div>details</div>'; }]]);
  const sandbox = { RC_RECORD_DETAIL_RENDERERS: renderers };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcEnsureRecordDetail'), sandbox);
  const detail = { dataset: { rendered: 'false' }, innerHTML: '' };

  sandbox.rcEnsureRecordDetail(detail, 'contractual', '11');
  sandbox.rcEnsureRecordDetail(detail, 'contractual', '11');

  assert.equal(detail.innerHTML, '<div>details</div>');
  assert.equal(detail.dataset.rendered, 'true');
  assert.equal(renderCount, 1);
  assert.equal(renderers.size, 0);
});

test('record deck renders every supplied tab without empty-slide handling', () => {
  const sandbox = {};
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcDeckHtml'), sandbox);
  const rendered = vm.runInContext(`rcDeckHtml([
    { key: 'status', label: 'Status', headline: 'Ready', html: '<p>status</p>' },
    { key: 'notices', label: 'Notices', empty: true, html: '' }
  ], 'status')`, sandbox);

  assert.match(rendered, /Status/);
  assert.match(rendered, /Notices/);
  assert.doesNotMatch(rendered, /is-empty/);
  assert.doesNotMatch(functions.get('rcDeckHtml'), /\\.empty/);
});

test('record detail opens on Document when the server flags a new notice', () => {
  const recordsList = { innerHTML: '' };
  const placeholder = { style: {} };
  const sandbox = {
    WORKSPACE_TABS: {},
    RC_RECORD_DETAIL_RENDERERS: new Map(),
    rcProjectTz: '',
    rcFilterKeys: () => '',
    rcRecordDateKey: () => '',
    rcSetupRecordsFilter: () => {},
    document: {
      getElementById: id => id === 'recordsList' ? recordsList : null,
      querySelector: () => placeholder,
    },
    escapeHtml: value => String(value),
    rcRoleLabel: value => value || '',
    rcSideWord: value => value || '',
    rcDate: value => String(value || ''),
    rcIcon: () => '',
    rcCueText: () => '',
    flowReviewChip: () => '',
    rcRecordWarningHtml: () => '',
    rcPreviousRecordNoticeHtml: () => '',
    statusBadge: () => '<span>Status</span>',
    rcStatusBadgeFor: () => '<span>Status</span>',
    rcSection: (icon, title, body) => `<section>${title}${body}</section>`,
    rcActionParts: () => ({ note: '', buttons: '' }),
    rcExcerpt: () => '',
    rcRichText: () => '',
    rcBtn: (action, label) => `<button>${label}</button>`,
    renderWorkflowSteps: () => '<section>Workflow</section>',
    rcNewestFirst: list => list,
    rcNoticeItem: () => '',
    rcPlural: (count, singular, plural) => `${count} ${count === 1 ? singular : plural}`,
    renderQueriesSection: () => '<section>Queries</section>',
    rcDecision: action => ({ tone: 'neutral', label: action }),
    rcCommentHtml: value => String(value),
    rcPendingTeamQueries: () => [],
    rcLatestAndEarlier: items => items.length ? items[0].html : '',
    rcDocumentTabHtml: () => '<section>Files and merged documents</section>',
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcDeckHtml'), sandbox);
  vm.runInContext(functions.get('renderRecordsList'), sandbox);
  sandbox.renderRecordsList([{
    id: 21, reference: 'R-21', title: 'Record without optional activity',
    uploader_role: 'Contractor', issued_date: '2026-01-03',
    status: 'pending_review', workflow_steps: [], reviews: [], queries: [],
    has_new_notice: true, new_notice_ids: [88], embedded_notices: [{ id: 88 }],
  }], 'contractual');

  const rendered = sandbox.RC_RECORD_DETAIL_RENDERERS.get('contractual:21')();
  assert.match(rendered, /data-key="progress"/);
  assert.match(rendered, /is-active" data-key="document"/);
  assert.match(rendered, /rc-deck-dot/);
  assert.doesNotMatch(rendered, /data-key="notices"|data-key="queries"|data-key="documents"/);
  assert.match(rendered, /Files/);
  assert.doesNotMatch(rendered, /This is the summary of record|This is what/);
});

test('Progress shows four milestones, pending decision makers, and separate other reviewers', () => {
  const recordsList = { innerHTML: '' };
  const placeholder = { style: {} };
  const sandbox = {
    WORKSPACE_TABS: {},
    RC_RECORD_DETAIL_RENDERERS: new Map(),
    rcProjectTz: '',
    rcFilterKeys: () => '',
    rcRecordDateKey: () => '',
    rcSetupRecordsFilter: () => {},
    document: {
      getElementById: id => id === 'recordsList' ? recordsList : null,
      querySelector: () => placeholder,
    },
    escapeHtml: value => String(value),
    rcRoleLabel: value => value || '',
    rcSideWord: value => value || '',
    flowCap: value => value || '',
    rcDate: value => String(value || ''),
    rcIcon: () => '',
    rcCueText: () => '',
    rcRecordWarningHtml: () => '',
    rcPreviousRecordNoticeHtml: () => '',
    statusBadge: () => '<span>Status</span>',
    rcStatusBadgeFor: () => '<span>Status</span>',
    rcSection: (icon, title, body, count = '') => `<section><h4>${title}</h4>${count ? `<span>${count}</span>` : ''}${body}</section>`,
    rcActionParts: () => ({ note: '', buttons: '' }),
    rcBtn: (action, label) => `<button>${label}</button>`,
    rcPlural: (count, singular, plural) => `${count} ${count === 1 ? singular : plural}`,
    rcNewestFirst: list => list,
    renderQueriesSection: () => '<section>Queries</section>',
    rcPendingTeamQueries: () => [],
    rcDecision: action => ({ tone: action === 'approved' ? 'success' : 'danger', label: action === 'approved' ? 'Approved' : 'Rejected' }),
    rcCommentHtml: value => `<span>${value}</span>`,
    rcDocumentTabHtml: () => '<article>Document items</article>',
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcDeckHtml'), sandbox);
  vm.runInContext(functions.get('renderRecordsList'), sandbox);
  sandbox.renderRecordsList([{
    id: 31, reference: 'R-31', title: 'Workflow record',
    uploader_role: 'Contractor', issued_date: '2026-11-12', status: 'pending_review',
    workflow_steps: [
      { side: 'Consultant', label: 'Consultant Approval', status: 'done', at: '2026-11-14' },
      { side: 'Client', label: 'Client Acceptance', status: 'pending', at: null },
    ],
    signing_plan: [{
      stage: 1, label: 'Consultant Approval', signed_count: 1, total: 1,
      signers: [{ id: 8, user_id: 55, role: 'Consultant', side: 'Consultant', is_decider: true,
        status: 'signed', signed_at: '2026-11-14', name: 'Consultant Person' }],
    }],
    reviews: [
      { reviewer_id: 55, reviewer_role: 'Consultant', reviewer_name: 'Consultant Person',
        is_decision_maker: true, action: 'approved', action_date: '2026-11-14', comment: 'Scope confirmed.' },
      { reviewer_id: 77, reviewer_role: 'TeamMember', reviewer_name: 'Site Engineer',
        reviewer_assigned_part: 'Site team', is_decision_maker: false, action: 'no_action',
        action_date: '2026-11-16', comment: 'The drawing is clear on site.' },
    ],
    queries: [],
  }], 'contractual');

  const rendered = sandbox.RC_RECORD_DETAIL_RENDERERS.get('contractual:31')();
  assert.equal((rendered.match(/class="rc-pbar-step is-/g) || []).length, 4);
  assert.match(rendered, /2 of 4 steps finished · Next: Client/);
  assert.match(rendered, /Final/);
  assert.match(rendered, /Final approver/);
  assert.match(rendered, /Not seen/);
  assert.equal((rendered.match(/Consultant Person/g) || []).length, 1);
  assert.match(rendered, /Approved/);
  assert.match(rendered, /Other reviewers/);
  assert.match(rendered, /Site Engineer/);
  assert.match(rendered, /Commented/);
  assert.match(rendered, /The drawing is clear on site\./);
  assert.doesNotMatch(rendered, /data-key="notices"/);
  assert.match(html, /rcCommentHtml\(decision\.comment, 'Note:'\)/);
  assert.match(html, /"Final approver": "Approbateur final"/);
  assert.match(html, /"Seen": "Vu"/);
  assert.match(html, /"Not seen": "Non vu"/);
  assert.match(html, /"Note:": "Remarque :"/);
});

test('team sign-off does not overwrite final record signer metadata', () => {
  const server = fs.readFileSync(new URL('../backend/server.js', import.meta.url), 'utf8');
  assert.match(server, /A team member on the submitting side cannot sign this record/);
  assert.match(server, /SET stamped_doc_url=\$1, stamped_doc_public_id=\$2,/);
  assert.doesNotMatch(server.slice(server.indexOf('/api/record-signoff'), server.indexOf('/api/record-signoff') + 9000),
    /signed_by_id=\$3/);
});

test('named signers must choose a signature position before signing the original record', async () => {
  const document = new JSDOM('<!doctype html><body></body>').window.document;
  const errors = [];
  const posts = [];
  const sandbox = {
    projectLifecycleReadOnly: false,
    projectLifecycleReadOnlyReason: '',
    flowCached: () => ({ id: 41, title: 'Review record' }),
    flowCheckSigningReady: async () => null,
    flowShowSetupNeeded: () => {},
    expandGrayPart: html => { document.body.innerHTML = html; },
    escapeHtml: value => String(value),
    mountQueryEditor: () => {},
    document,
    File: class FileStub {
      constructor(parts, name, options) { this.parts = parts; this.name = name; this.type = options.type; }
    },
    fetchRecordFileBlob: async () => new Blob(['%PDF-test'], { type: 'application/pdf' }),
    openStampPlacementModal: (_file, onApply) => onApply({ page: 2, x: 0.4, y: 0.6, scale: 1 }),
    flowError: (_id, message) => errors.push(message),
    flowProjectId: () => 7,
    tabToTable: () => 'contractual_records',
    readQueryEditor: () => [],
    flowPost: async (path, body) => { posts.push({ path, body }); return { ok: true, data: {} }; },
    flowReload: () => {},
    collapseGrayPart: () => {},
    alert: () => {},
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('openSignoffPanel'), sandbox);

  await sandbox.openSignoffPanel(41, 'contractual');
  document.getElementById('soSubmit').click();
  assert.ok(errors.some(message => /Choose a signature position/.test(message)));
  assert.equal(posts.length, 0);

  document.getElementById('soStampChoose').click();
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.match(document.getElementById('soStampPlacement').textContent, /position selected/i);
  document.getElementById('soSubmit').click();
  await new Promise(resolve => setTimeout(resolve, 0));

  assert.equal(posts[0].path, 'record-signoff');
  assert.deepEqual(JSON.parse(JSON.stringify(posts[0].body.stampPlacement)), { page: 2, x: 0.4, y: 0.6, scale: 1 });
});

test('record date filter includes both selected dates and excludes dates outside the range', () => {
  const sandbox = {};
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcRecordDateKey'), sandbox);
  vm.runInContext(functions.get('rcRecordDateMatches'), sandbox);

  assert.equal(sandbox.rcRecordDateKey('2026-11-20T13:15:00.000Z'), '2026-11-20');
  assert.equal(sandbox.rcRecordDateMatches('2026-11-20', '2026-11-20', '2026-11-21'), true);
  assert.equal(sandbox.rcRecordDateMatches('2026-11-19', '2026-11-20', ''), false);
  assert.equal(sandbox.rcRecordDateMatches('2026-11-22', '', '2026-11-21'), false);
  assert.equal(sandbox.rcRecordDateMatches('', '', ''), true);
  assert.equal(sandbox.rcRecordDateMatches('', '2026-11-20', ''), false);
});

test('meeting toolbar keeps type, status and date filters while using the top search', () => {
  assert.doesNotMatch(html, /id="mtgSearch"|meeting-filter-search|bind\('mtgSearch'/);
  assert.match(html, /id="mtgType"/);
  assert.match(html, /id="mtgStatus"/);
  assert.match(html, /id="mtgFrom"/);
  assert.match(html, /id="mtgTo"/);
  assert.match(html, /#bottomContent \.doc-item, #bottomContent \.meeting-card/);
});

test('opening a meeting focuses that card and Back to list restores the list', () => {
  const dom = new JSDOM(`<!doctype html><body><div id="bottomContent">
    <input id="searchBox" value="">
    <div id="mtgList">
      <div class="meeting-card"><button class="meeting-card-header" aria-expanded="false">Meeting one</button></div>
      <div class="meeting-card"><button class="meeting-card-header" aria-expanded="false">Meeting two</button></div>
      <button class="meeting-show-more">Show more</button>
    </div>
  </div></body>`);
  const { document } = dom.window;
  const list = document.getElementById('mtgList');
  const first = list.querySelector('.meeting-card');
  first.scrollIntoView = () => {};
  const sandbox = { document };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('applyDashboardSearch'), sandbox);
  vm.runInContext(functions.get('focusMeetingCard'), sandbox);
  vm.runInContext(functions.get('restoreMeetingList'), sandbox);

  sandbox.focusMeetingCard(list, first);
  assert.equal(first.style.display, '');
  assert.equal(first.querySelector('.meeting-card-header').getAttribute('aria-expanded'), 'true');
  assert.equal(list.querySelectorAll('.meeting-card')[1].style.display, 'none');
  assert.equal(list.querySelector('.meeting-show-more').style.display, 'none');
  assert.ok(list.querySelector('.meeting-list-back'));

  sandbox.restoreMeetingList(list);
  assert.equal(list.querySelectorAll('.meeting-card')[1].style.display, '');
  assert.equal(list.querySelectorAll('.meeting-card.open').length, 0);
  assert.equal(list.querySelector('.meeting-show-more').style.display, '');
  assert.equal(list.querySelector('.meeting-list-back'), null);
});

test('review comments use comment labels while still parsing existing query-formatted entries', () => {
  const sandbox = { escapeHtml: value => String(value), t: value => value };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcComposeReviewComments'), sandbox);
  vm.runInContext(functions.get('rcParseReviewComments'), sandbox);
  vm.runInContext(functions.get('rcCommentHtml'), sandbox);
  vm.runInContext(functions.get('flowQueryRowHtml'), sandbox);

  const stored = sandbox.rcComposeReviewComments([
    { ref: 'Drawing A-12', text: 'Please clarify the beam detail.', required_action: 'Provide the revised drawing.' },
  ]);
  assert.equal(stored, [
    'Comment 1',
    'Reference: Drawing A-12',
    'Comment: Please clarify the beam detail.',
    'Action needed: Provide the revised drawing.',
  ].join('\n'));

  const parsed = JSON.parse(JSON.stringify(sandbox.rcParseReviewComments(
    'Query 1\nReference: Drawing A-11\nQuery: Confirm the dimension.'
  )));
  assert.deepEqual(parsed, [{
    ref: 'Drawing A-11',
    text: 'Confirm the dimension.',
    required_action: '',
  }]);

  const rendered = sandbox.rcCommentHtml(stored);
  assert.match(rendered, /<strong>Comment:<\/strong>/);
  assert.match(rendered, /Please clarify the beam detail\./);
  assert.doesNotMatch(rendered, /Query/);

  const commentEditor = sandbox.flowQueryRowHtml({ text: 'A review note' }, 'comment');
  assert.match(commentEditor, /Comment: add context or observation/);
  assert.match(commentEditor, /Remove this comment/);
  assert.doesNotMatch(commentEditor, /Query:/);
});

test('unnamed team members can comment but cannot approve or reject', () => {
  const sandbox = {
    escapeHtml: value => String(value),
    rcBtn: (action, label) => `<button data-action="${action}">${label}</button>`,
    rcNote: value => value,
  };
  vm.createContext(sandbox);
  vm.runInContext(functions.get('rcActionParts'), sandbox);

  const parts = sandbox.rcActionParts({ btn_state: 'team_member', my_review: {}, reviews: [] });
  assert.match(parts.buttons, /data-action="comment"/);
  assert.doesNotMatch(parts.buttons, /approve|reject/i);
  assert.match(parts.note, /Only named signers and decision makers/);
  assert.match(sandbox.rcActionParts({ btn_state: 'sign_review' }).buttons, /data-action="sign-review"/);
  const decisionMakerParts = sandbox.rcActionParts({ btn_state: 'can_approve', approve_label: 'Approve' });
  assert.match(decisionMakerParts.buttons, /data-action="approve"/);
  assert.match(decisionMakerParts.buttons, /data-action="reject"/);

  const server = fs.readFileSync(new URL('../backend/server.js', import.meta.url), 'utf8');
  assert.match(server, /if \(isWorkflow && actorType === 'team_member'\) return res\.status\(403\)/);
});
