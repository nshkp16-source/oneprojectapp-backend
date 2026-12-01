import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as acorn from 'acorn';

const html = fs.readFileSync(new URL('../frontend/dashboard.html', import.meta.url), 'utf8');
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(match => match[1]);
const functions = new Map();
for (const script of scripts) {
  const ast = acorn.parse(script, { ecmaVersion: 'latest', sourceType: 'script' });
  ast.body.filter(node => node.type === 'FunctionDeclaration')
    .forEach(node => functions.set(node.id.name, script.slice(node.start, node.end)));
}

function context(extra = {}) {
  const sandbox = {
    escapeHtml: value => String(value).replace(/[&<>"']/g, char => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    })[char]),
    rcPlural: (count, singular, plural) => `${count} ${count === 1 ? singular : plural}`,
    rcSection: (icon, title, body, count = '') => `<section><h3>${title}</h3>${count}${body}</section>`,
    rcNoticeLabel: notice => notice.record_kind || 'notice',
    rcBtn: (action, label, icon, variant, attrs) => `<button data-action="${action}" ${attrs || ''}>${label}</button>`,
    rcIcon: () => '',
    ...extra,
  };
  vm.createContext(sandbox);
  return sandbox;
}

test('Document tab combines notices and original files with merge and ZIP selections', () => {
  const sandbox = context({
    rcRoleLabel: value => value || '',
    rcDate: value => String(value || ''),
    rcRichText: value => String(value || ''),
    rcNewestFirst: (items, dateOf) => [...items].sort((a, b) => new Date(dateOf(b) || 0) - new Date(dateOf(a) || 0)),
  });
  [
    'rcSupportingEntries', 'rcFileSizeLabel', 'rcSupportingZipInfo', 'rcSupportingZipRow',
    'rcNoticeLabel', 'rcDocumentPdfCount', 'rcDocumentItem', 'rcDocumentDownloadsHtml', 'rcDocumentTabHtml',
  ].forEach(name => vm.runInContext(functions.get(name), sandbox));
  const rendered = vm.runInContext(`rcDocumentTabHtml({
    id: 11,
    has_new_notice: true,
    new_notice_ids: [12],
    title: 'Ground floor structure',
    revision_no: 2,
    revision_of_id: 10,
    description: 'Original record description',
    issued_date: '2026-11-12',
    file_path: 'https://files.test/original.pdf',
    uploaded_by_name: 'Contractor lead',
    uploader_role: 'Contractor',
    signed_at: '2026-11-13',
    signed_by_display_name: 'Approver One',
    stamp_type: 'STAMPED',
    stamp_status: 'approver',
    supporting_files: [{
      name: 'supporting-files.zip', archive: true, size: 1024,
      contents: [{ name: 'site-photo-gridline-C.jpg' }, { name: 'quantity-check.xlsx' }]
    }]
  }, [{
    id: 12, title: 'Query schedule for drawing set DWG-104', issued_date: '2026-11-18',
    description: 'The record is returned with two queries.',
    file_path: 'https://files.test/notice.pdf', uploaded_by_name: 'Consultant',
    uploader_role: 'Consultant', record_kind: 'rejection_notice',
    signed_at: '2026-11-19', signatories: [{ name: 'Notice signer' }],
    supporting_files: [{ name: 'query-markup.pdf', size: 512 }]
  }], 'contractual')`, sandbox);

  assert.equal((rendered.match(/data-download-select="pdf"/g) || []).length, 2);
  assert.equal((rendered.match(/data-download-select="support"/g) || []).length, 2);
  assert.equal((rendered.match(/data-action="file-view"/g) || []).length, 2);
  assert.match(rendered, /Merge selected PDFs/);
  assert.match(rendered, /Download selected ZIPs/);
  assert.match(rendered, /data-support-archive="true"/);
  assert.match(rendered, /data-support-archive="false"/);
  assert.match(rendered, /Show files/);
  assert.match(rendered, /rc-tag--new">New/);
  assert.match(rendered, /site-photo-gridline-C\.jpg/);
  assert.match(rendered, /query-markup\.pdf/);
  assert.match(rendered, /Submitted and signed by<\/span> Approver One/);
  assert.match(rendered, /Issued and signed by<\/span> Notice signer/);
  assert.doesNotMatch(rendered, /Recorded with document stamp|>Stamped</);
  const unsignedOriginal = vm.runInContext(`rcDocumentItem({
    id: 13, title: 'Unsigned record', uploaded_by_name: 'Contractor lead',
    uploader_role: 'Contractor', issued_date: '2026-11-20',
    file_path: 'https://files.test/unsigned.pdf', description: '', supporting_files: []
  }, true, false, false, false)`, sandbox);
  assert.match(unsignedOriginal, /Submitted by<\/span> Contractor lead/);
  assert.doesNotMatch(unsignedOriginal, /Submitted and signed by|Signed</);
  assert.doesNotMatch(rendered, /Previous foundation layout|previous\.pdf|rc-previous-version/);
  assert.ok(rendered.indexOf('Query schedule for drawing set DWG-104') < rendered.indexOf('Ground floor structure'));
  assert.match(rendered, /Original record/);
  assert.match(html, /html: rcDocumentTabHtml\(doc, noticesSorted, tabKey\)/);
  assert.match(html, /\{ key: 'document', label: 'Document'/);
  assert.doesNotMatch(html, /\{ key: 'notices', label: 'Notices'/);
});

test('PDF selection passes only checked original and notice IDs to the merger', async () => {
  const calls = [];
  const sandbox = context({
    downloadRecordBundle: async (...args) => calls.push(args),
  });
  vm.runInContext(functions.get('downloadSelectedRecordPdfs'), sandbox);
  const selected = [
    { dataset: { ownerId: '11' } },
    { dataset: { ownerId: '12' } },
    { dataset: { ownerId: '13' } },
  ];
  await sandbox.downloadSelectedRecordPdfs({ querySelectorAll: () => selected }, '11', 'contractual');
  assert.equal(JSON.stringify(calls), JSON.stringify([['11', 'contractual', '12,13', 'selected', true]]));
});

test('selected supporting files are placed into one ZIP with source folders', async () => {
  let zipFiles;
  let savedName;
  const sandbox = context({
    Blob,
    Uint8Array,
    fetchRecordFileBlob: async () => new Blob(['file']),
    _dcMakeZip: files => { zipFiles = files; return new Blob(['zip']); },
    _dcSaveBlob: (blob, name) => { savedName = name; },
    alert: message => assert.fail(message),
  });
  vm.runInContext(functions.get('downloadSelectedSupportingZip'), sandbox);
  const selected = [
    { dataset: { ownerId: '11', fileName: 'supporting-files.zip', supportIndices: '[0]', supportNames: '["photo.jpg"]', supportArchive: 'false' } },
    { dataset: { ownerId: '12', fileName: 'supporting-files.zip', supportIndices: '[1]', supportNames: '["schedule.xlsx"]', supportArchive: 'false' } },
  ];
  await sandbox.downloadSelectedSupportingZip({ querySelectorAll: () => selected }, '11', 'contractual');
  assert.equal(JSON.stringify(Array.from(zipFiles, file => file.name)), JSON.stringify(['original-record/photo.jpg', 'notice-12/schedule.xlsx']));
  assert.equal(savedName, 'record-11-supporting-attachments.zip');
});

test('selected stored supporting archives stay as ZIPs in the source folders', async () => {
  let zipFiles;
  const sandbox = context({
    Blob,
    Uint8Array,
    fetchRecordFileBlob: async () => new Blob(['archive']),
    _dcMakeZip: files => { zipFiles = files; return new Blob(['zip']); },
    _dcSaveBlob: () => {},
    alert: message => assert.fail(message),
  });
  vm.runInContext(functions.get('downloadSelectedSupportingZip'), sandbox);
  const selected = [
    { dataset: { ownerId: '11', fileName: 'supporting-files.zip', supportIndices: '[0]', supportNames: '["supporting-files.zip"]', supportArchive: 'true' } },
    { dataset: { ownerId: '12', fileName: 'evidence.zip', supportIndices: '[0]', supportNames: '["evidence.zip"]', supportArchive: 'true' } },
  ];
  await sandbox.downloadSelectedSupportingZip({ querySelectorAll: () => selected }, '11', 'contractual');
  assert.deepEqual(Array.from(zipFiles, file => file.name), [
    'original-record/supporting-files.zip',
    'notice-12/evidence.zip',
  ]);
});
