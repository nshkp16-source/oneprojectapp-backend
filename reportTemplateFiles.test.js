import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { REPORT_TEMPLATE_MAX_BYTES, reportTemplateMimeType } from './reportTemplateFiles.js';

const oleHeader = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
const zipHeader = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]);
const signatures = {
  '.pdf': Buffer.from('%PDF-1.7'),
  '.doc': oleHeader,
  '.xls': oleHeader,
  '.ppt': oleHeader,
  '.docx': zipHeader,
  '.xlsx': zipHeader,
  '.pptx': zipHeader,
  '.odt': zipHeader,
  '.ods': zipHeader,
};

test('accepts supported template extensions with matching file signatures', () => {
  for (const [extension, signature] of Object.entries(signatures)) {
    assert.ok(reportTemplateMimeType({
      originalname: `report${extension}`,
      buffer: signature,
      size: signature.length,
    }), `${extension} should be accepted`);
  }
});

test('rejects unsupported, mislabeled, and oversized templates', () => {
  assert.equal(reportTemplateMimeType({
    originalname: 'script.exe', buffer: zipHeader, size: zipHeader.length,
  }), null);
  assert.equal(reportTemplateMimeType({
    originalname: 'report.docx', buffer: Buffer.from('not a document'), size: 14,
  }), null);
  assert.equal(reportTemplateMimeType({
    originalname: 'report.pdf', buffer: Buffer.from('%PDF-'), size: REPORT_TEMPLATE_MAX_BYTES + 1,
  }), null);
});

test('template pickers allow office formats while completed report uploads remain PDF-only', () => {
  const html = fs.readFileSync(new URL('../frontend/dashboard.html', import.meta.url), 'utf8');
  const accept = 'accept=".pdf,.docx,.doc,.xlsx,.xls,.pptx,.ppt,.odt,.ods"';
  assert.ok(html.includes(`id="wc-cr-report-template" type="file" ${accept}`));
  assert.ok(html.includes(`id="pe2-report-template" type="file" ${accept}`));
  assert.ok(html.includes(`data-task-report-template="${'${i}'}" type="file" ${accept}`));
  assert.match(html, /id="wc-pr-pdf-\$\{task\.id\}" type="file" accept="application\/pdf,\.pdf"/);
  assert.match(html, /id="pe2-document" type="file" accept="application\/pdf,\.pdf"/);
});
