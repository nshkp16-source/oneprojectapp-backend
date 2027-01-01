import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as acorn from 'acorn';
import { JSDOM } from 'jsdom';
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';

const html = fs.readFileSync(new URL('../frontend/dashboard.html', import.meta.url), 'utf8');
const planningRoutes = fs.readFileSync(new URL('./planningRoutes.js', import.meta.url), 'utf8');
const serverSource = fs.readFileSync(new URL('./server.js', import.meta.url), 'utf8');
const breakdownAttachmentMigration = fs.readFileSync(
  new URL('./migrations/2027-01-01-milestone-breakdown-attachments.sql', import.meta.url), 'utf8');
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((match) => match[1]);
test('dashboard modal markup closes before the main layout and CSS contains no JavaScript', () => {
  const modalStart = html.indexOf('<div id="errorFormModal"');
  const layoutStart = html.indexOf('<div class="layout">', modalStart);
  assert.notEqual(modalStart, -1);
  assert.notEqual(layoutStart, -1);
  const modalMarkup = html.slice(modalStart, layoutStart);
  assert.equal((modalMarkup.match(/<div\b/g) || []).length, (modalMarkup.match(/<\/div>/g) || []).length);
  const styleStart = html.indexOf('<style>');
  const styleEnd = html.indexOf('</style>', styleStart);
  assert.doesNotMatch(html.slice(styleStart, styleEnd), /\bconst resources\s*=/);
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /card\.report = null/);
  assert.match(dashboard, /data-pe-summary-preview/);
  assert.match(dashboard, /data-pe-report-files/);
  assert.match(dashboard, /data-activity-package-preview/);
  assert.match(dashboard, /ensureActivityReport/);
  assert.match(dashboard, /Activity progress report \(always included\)/);
  assert.match(dashboard, /Latest report per task/);
  assert.match(dashboard, /Let me choose/);
  assert.match(dashboard, /Select completed PDFs to append after the generated task summary/);
  assert.match(dashboard, /completed_report_pdfs/);
  assert.match(dashboard, /planned_pdf/);
  assert.match(dashboard, /_peAppendReportPdfs\(pdfDoc/);
  assert.match(dashboard, /period_used_quantity/);
  assert.match(dashboard, /_peSystemTaskReportsInPeriod/);
  assert.match(dashboard, /_peCurrentMonthPeriod/);
  assert.match(dashboard, /_pePreparePeriodActivityReport/);
  assert.doesNotMatch(dashboard, /_peAskPeriod|data-period-ok|pe-period-/);
  assert.match(dashboard, /data-wc-site-events/);
  assert.match(dashboard, /siteEvents/);
  assert.match(dashboard, /embedJpg/);
  assert.match(dashboard, /certificates\.map/);
  assert.match(dashboard, /const drawDailyLogTable = \(\) =>/);
  assert.match(dashboard, /reportCounts\.rejected/);
  assert.match(dashboard, /validation_status === 'approved'/);
  assert.doesNotMatch(dashboard, /\['preview', 'Preview'/);
});

test('activity-driven milestone UI removes duplicate progress figures', () => {
  const dashboard = scripts.join('\n');
  assert.doesNotMatch(dashboard, /<div><small>Derived progress<\/small>/);
  assert.doesNotMatch(dashboard, /<div>Derived progress:/);
  assert.match(dashboard, /Number\(activity\.claimed\) === Number\(activity\.certified\)/);
  assert.match(dashboard, /<div><small>Shown progress<\/small>/);
  assert.match(dashboard, /<div><small>Activity coverage<\/small>/);
});

test('opening an activity focuses its card until Back to activities is clicked', () => {
  const dashboard = scripts.join('\n');
  const styleStart = html.indexOf('<style>');
  const styleEnd = html.indexOf('</style>', styleStart);
  const styles = html.slice(styleStart, styleEnd);
  const activityTab = dashboard.match(/'planning-execution': \{[\s\S]*?toggle: \(id\) => _wsToggleDetail\(id, \{[\s\S]*?\n    \}\),/);
  assert.ok(activityTab, 'Planning & Execution tab toggle was not found');
  assert.match(activityTab[0], /focus:\s*true/);
  assert.match(dashboard, /backKey === 'planning-execution' \? '← Back to activities'/);
  assert.match(dashboard, /if \(isOpen && ownCard\?\.classList\.contains\('bottom-item-focused'\)\) \{ restoreBottomList\(\); return; \}/);
  assert.match(styles, /bottom-item-focused\[data-tab-key="planning-execution"\][\s\S]*?\.pe-row-meta[\s\S]*?display:\s*none/);
  assert.match(styles, /bottom-item-focused\[data-tab-key="planning-execution"\][\s\S]*?\.pe-row-bar[\s\S]*?display:\s*none/);
  assert.match(styles, /bottom-item-focused\[data-tab-key="planning-execution"\][\s\S]*?\.pe-row-side[\s\S]*?display:\s*none/);
});

test('activity Overview groups task report files by task and keeps attachment names regular weight', () => {
  const card = {
    viewer_side: 'Contractor',
    can_edit_activity: true,
    activity: {
      id: 5, title: 'Ground floor slab', side: 'Contractor', activity_type: 'percentage', report_mode: 'system',
      start_date: '2026-12-01', end_date: '2026-12-31',
    },
    attachments: [
      { id: 1, file_name: 'Support note.pdf', file_url: 'https://files.test/support-note.pdf', mime_type: 'application/pdf' },
    ],
    tasks: [{ id: 1, title: 'Formwork' }, { id: 2, title: 'Reinforcement' }],
    progress_reports: [
      { id: 10, task_id: 1, task_title: 'Formwork', report_date: '2026-12-08', submitted_at: '2026-12-08T09:00:00Z', attachment_name: 'formwork-first.pdf', attachment_url: 'https://files.test/formwork-first.pdf' },
      { id: 11, task_id: 1, task_title: 'Formwork', report_date: '2026-12-08', submitted_at: '2026-12-08T15:00:00Z', attachment_name: 'formwork-latest.pdf', attachment_url: 'https://files.test/formwork-latest.pdf' },
      { id: 12, task_id: 2, task_title: 'Reinforcement', report_date: '2026-12-18', submitted_at: '2026-12-18T10:00:00Z', attachment_name: 'reinforcement.pdf', attachment_url: 'https://files.test/reinforcement.pdf' },
    ],
  };
  const markup = render(card, 'ContractorPM');
  assert.match(markup, /Activity overview/);
  assert.match(markup, /Activity progress report/);
  assert.match(markup, /data-pe-plan-report/);
  assert.match(markup, /Supporting documents?/);
  assert.match(markup, /class="rc-btn pe-report-download" data-pe-download-report/);
  assert.match(markup, /Task 1: Formwork/);
  assert.match(markup, /Task 2: Reinforcement/);
  assert.match(markup, /formwork-first\.pdf/);
  assert.match(markup, /formwork-latest\.pdf/);
  assert.doesNotMatch(markup, /data-pe-tab="attachments"|data-pe-attachment-upload/);
  assert.doesNotMatch(markup, /Add custom report|data-pe-custom-report-form/);
  assert.doesNotMatch(markup, /data-pe-files-fold/);
  assert.doesNotMatch(markup, /<strong[^>]*>[^<]*formwork-first\.pdf/);

  const customMarkup = render({
    ...card,
    activity: {
      ...card.activity, report_mode: 'pdf',
      linked_file_name: 'Issued activity plan.pdf', linked_file_url: 'https://files.test/activity-plan.pdf',
    },
  }, 'ContractorPM');
  assert.doesNotMatch(customMarkup, /data-pe-plan-report/);
  assert.match(customMarkup, /Activity plan report/);
  assert.match(customMarkup, /Issued activity plan\.pdf/);
  assert.match(customMarkup, /data-ev-url="https:\/\/files\.test\/activity-plan\.pdf"/);
  assert.match(customMarkup, /Supporting documents?/);
  assert.match(customMarkup, /Support note\.pdf/);
});

test('custom-report activities show the uploaded plan document and supporting files, not a generated plan', () => {
  const markup = render({
    viewer_side: 'Contractor',
    activity: {
      id: 5, title: 'Ground floor slab', side: 'Contractor', activity_type: 'percentage',
      report_mode: 'pdf', start_date: '2026-12-01', end_date: '2026-12-31',
      linked_file_name: 'Original plan.pdf', linked_file_url: 'https://files.test/original-plan.pdf',
    },
    attachments: [
      { id: 2, file_name: 'Supporting specification.pdf', file_url: 'https://files.test/specification.pdf', mime_type: 'application/pdf' },
    ],
    tasks: [],
    progress_reports: [],
  }, 'ContractorPM');
  assert.doesNotMatch(markup, /data-pe-plan-report/);
  assert.match(markup, /Activity plan report/);
  assert.match(markup, /Original plan\.pdf/);
  assert.match(markup, /data-ev-url="https:\/\/files\.test\/original-plan\.pdf"/);
  assert.match(markup, /Supporting documents?/);
  assert.match(markup, /Supporting specification\.pdf/);
  assert.match(markup, /Activity progress report/);
});

test('consultant activity cards preserve report mode for choosing the correct plan preview', () => {
  const projection = planningRoutes.match(/const visibleActivity = consultantView \? \{([\s\S]*?)\n      \} : \{/);
  assert.ok(projection, 'consultant activity projection was not found');
  assert.match(projection[1], /report_mode:\s*activity\.report_mode\s*\|\|\s*'system'/);
});

test('system activities offer the activity plan report and supporting documents', () => {
  const markup = render({
    viewer_side: 'Contractor',
    activity: {
      id: 6, title: 'Ground floor slab', side: 'Contractor', activity_type: 'percentage',
      report_mode: 'system', start_date: '2026-12-01', end_date: '2026-12-31',
      linked_file_name: 'Extra reference.pdf', linked_file_url: 'https://files.test/reference.pdf',
    },
    attachments: [
      { id: 3, file_name: 'System support.pdf', file_url: 'https://files.test/system-support.pdf', mime_type: 'application/pdf' },
    ],
    tasks: [],
    progress_reports: [],
  }, 'ContractorPM');
  assert.match(markup, /data-pe-plan-report/);
  assert.match(markup, /Supporting documents?/);
  assert.match(markup, /Extra reference\.pdf/);
  assert.match(markup, /System support\.pdf/);
});

test('milestone permission requests expose consultant decisions and gated contractor entry', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /data-p3-progress-decision="grant_milestone"/);
  assert.match(dashboard, /data-p3-progress-decision="grant_project"/);
  assert.match(dashboard, /data-p3-progress-decision="rejected"/);
  assert.match(dashboard, /api\/milestone-progress-requests\/\$\{encodeURIComponent\(ms\.consultantProgressRequest\.id\)\}\/decision/);
  assert.match(dashboard, /!ms\.contractorProgressAllowed/);
  assert.match(dashboard, /showPermissionStatus/);
  assert.match(dashboard, /permissionStatusBanner/);
  assert.match(dashboard, /contractorProgressPermission/);
  assert.match(dashboard, /window\._openScheduleMilestoneByKind/);
  assert.match(dashboard, /'milestone_progress_request'/);
});

test('all-milestones back bar is hidden by default and only shown in compact milestone view', () => {
  assert.match(html, /#p3root \.p3-msbar\{display:none;\}/);
  assert.match(html, /#p3root\.ms-open \.p3-msbar\s*\{\s*display:\s*flex;/);
});

test('schedule resets compact milestone focus when crossing the responsive breakpoint', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /matchMedia\("\(max-width: 960px\)"\)/);
  assert.match(dashboard, /resetScheduleView\s*=\s*\(\)\s*=>\s*document\.getElementById\('p3root'\)\?\.classList\.remove\('ms-open'\)/);
});

test('activity progress and milestone metadata are not duplicated', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /csec\('milestone', 'Milestone'/);
  assert.match(dashboard, /Milestone share/);
  assert.match(dashboard, /Milestone dates/);
  assert.match(dashboard, /kpi\('Claimed', `\$\{progress\}%`\)/);
  assert.match(dashboard, /kpi\('Certified', `\$\{certified\}%`/);
  assert.doesNotMatch(dashboard, /Counts for \$\{Number\(activity\.milestone_weight_pct\)/);
  assert.doesNotMatch(dashboard, /csec\('milestone'[\s\S]*Open milestone progress/);
});

test('activity forms use only structured planned resources', () => {
  assert.match(html, /Planned resources \(optional\)/);
  assert.match(html, /data-pe2-resource-rows|id="pe2-resource-rows"/);
  assert.doesNotMatch(html, /id="pe2-(work|manpower|equipment|materials)"/);
  assert.doesNotMatch(html, /name="planned_(work|manpower|equipment|materials)"/);
  assert.doesNotMatch(html, /Structured planned resources|Structured resources/);
});

test('custom PDF reporting keeps required progress fields and completed-file submission', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /report_mode/);
  assert.match(dashboard, /task_report_templates/);
  assert.match(dashboard, /effective_report_mode === 'pdf'/);
  assert.match(dashboard, /Completed PDF report \*/);
  assert.match(dashboard, /form\.append\('reportDate', reportDate\)/);
  assert.match(dashboard, /form\.append\('workDone', workDone\)/);
  assert.match(dashboard, /form\.append\('attachment', completedPdf/);
  assert.match(dashboard, /form\.append\('quantityDone'/);
  assert.match(dashboard, /form\.append\('stageId'/);
});

test('activity and task edits open their familiar forms and save through update routes', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /async function _peOpenAddForm\(activityId = null\)/);
  assert.match(dashboard, /_peOpenAddForm\(recordId\)/);
  assert.match(dashboard, /editing\s*\?\s*`\$\{API\}\/planning-execution\/\$\{encodeURIComponent\(editing\.activity\.id\)\}\/plan`/);
  assert.match(dashboard, /async function _wcOpenCreateForm\(taskId = null, taskForEdit = null\)/);
  assert.match(dashboard, /_wcOpenCreateForm\(recordId, task\)/);
  assert.match(dashboard, /editBar\.className = 'pe-primary-bar'/);
  assert.match(dashboard, /class="rc-btn" data-action="wc-edit-task">Edit task<\/button>/);
  const taskList = dashboard.slice(dashboard.indexOf('function _renderWCList'), dashboard.indexOf('async function _wcLoadDetail'));
  assert.match(taskList, /const leader = window\.isCurrentUserLeader === true/);
  assert.doesNotMatch(taskList, /data-action="wc-edit-task"/);
  assert.match(dashboard, /method:\s*'PUT',\s*body:\s*form/);
  assert.match(dashboard, /Its activity link and progress measure stay unchanged/);
  assert.match(dashboard, /class="rc-btn" data-wf-open-edit>Edit activity<\/button>/);
  assert.match(dashboard, /<div class="pe-primary-bar">\$\{primaryAction\}\$\{editAction\}<\/div>/);
  assert.doesNotMatch(dashboard, /data-wf-edit-plan|wc-ed-title-/);
});
const names = ['_wcFmtDate', '_peDeriveStatus', '_peCertificationPanel', '_peActivityCardHtml', '_peReportPanelLine',
  '_peActivityProgressChartModel', '_peActivityProgressChartSvg', '_peActivityReportHtml',
  '_peActivityReportTaskItems', '_peBuildSystemTaskReportPdf', '_peSystemTaskReportsInPeriod',
  '_peRecentActivityPhotos', '_peLatestTaskReportItems', '_peChooseActivityReportPackage', '_peActivityReportPackage',
  '_peCurrentMonthPeriod', '_pePreparePeriodActivityReport', '_peSimplePdf',
  '_peDownloadActivityReportPdf', '_peAppendReportPdfs', '_peBuildSystemTaskReportPdf', '_wcDownloadTaskPdf',
  '_peSimplePdf', '_peInsertActivityReportCover',
  '_supportingAttachmentTypeOptions', '_supportingAttachmentTypeLabel', '_safeHttpsUrl', '_fileDisplayName', '_thumbUrl',
  '_evidenceFileAttrs', '_evidenceFileRowHtml', '_evidencePhotosHtml', '_evidenceFilesHtml', '_peRequestEvidencePickerHtml',
  '_peWorkByTaskHtml', '_wcUpdateSiteEvents', '_wcInitReportWizard'];
const source = scripts.map((script) => {
  const ast = acorn.parse(script, { ecmaVersion: 'latest', sourceType: 'script' });
  return ast.body.filter((node) => node.type === 'FunctionDeclaration' && names.includes(node.id.name))
    .map((node) => script.slice(node.start, node.end)).join('\n');
}).join('\n');
for (const name of names) assert.match(source, new RegExp(`function ${name}\\(`), `${name} was not found`);

test('activity report download appends selected completed PDFs after its generated summary', async () => {
  const attachment = await PDFDocument.create();
  attachment.addPage();
  const attachmentBytes = await attachment.save();
  const context = {
    window: { PDFLib: { PDFDocument, StandardFonts, rgb } },
    _peL: (english) => english,
    _peDay: (value) => String(value || ''),
    _safeHttpsUrl: (url) => String(url).startsWith('https://') ? url : null,
    fetch: async () => ({ ok: true, arrayBuffer: async () => attachmentBytes }),
    generatedBytes: attachmentBytes,
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  context.pdfDoc = await PDFDocument.create();
  context.pdfDoc.addPage();
  await vm.runInContext(`_peAppendReportPdfs(pdfDoc, [{
    task_title: 'Excavation', report_date: '2026-11-02',
    file_name: 'Completed report.pdf', file_url: 'https://files.test/report.pdf'
  }, {
    task_title: 'Formwork', report_date: '2026-11-03',
    file_name: 'Generated task report.pdf', generated_pdf: generatedBytes
  }])`, context);
  assert.equal(context.pdfDoc.getPageCount(), 5); // summary, two appendix covers, and two report pages
});

test('merged activity progress PDFs put a cover before the generated report pages', async () => {
  const context = {
    window: { PDFLib: { PDFDocument, StandardFonts, rgb } },
    _peL: (english) => english,
    _peDay: (value) => String(value || ''),
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  context.pdfDoc = await PDFDocument.create();
  const reportPage = context.pdfDoc.addPage();
  const coverPage = await vm.runInContext(`_peInsertActivityReportCover(pdfDoc, {
    reportTitle: 'Activity progress report', activityTitle: 'Foundation'
  })`, context);
  assert.equal(context.pdfDoc.getPageCount(), 2);
  assert.equal(context.pdfDoc.getPage(0), coverPage);
  assert.equal(context.pdfDoc.getPage(1), reportPage);
  assert.match(source, /if \(coverData\) await _peInsertActivityReportCover\(doc, coverData\);/);
  assert.match(source, /const coverPage = await _peInsertActivityReportCover\(pdfDoc/);
});

test('system task report appendix contains only approved system reports in the requested period', async () => {
  const context = {
    window: { PDFLib: { PDFDocument, StandardFonts, rgb } },
    _peL: (english) => english,
    _pePdfLabel: (key) => key,
    _peDay: (value) => String(value || ''),
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const items = await vm.runInContext(`_peSystemTaskReportsInPeriod({
    activity: { title: 'Bridge deck' },
    daily_log: [
      { report_id: 1, task_id: 8, task_title: 'Pour', date: '2026-12-10', report_mode: 'system', work_done: 'Placed concrete', quantity: 12 },
      { report_id: 2, task_id: 8, task_title: 'Pour', date: '2026-12-11', report_mode: 'pdf', work_done: 'Custom template', quantity: 4 },
      { report_id: 3, task_id: 9, task_title: 'Cure', date: '2026-12-20', report_mode: 'system', work_done: 'Curing' }
    ]
  }, { from: '2026-12-10', to: '2026-12-15' })`, context);
  assert.equal(items.length, 1);
  assert.equal(items[0].task_title, 'Pour');
  assert.equal(items[0].report_date, '2026-12-10');
  assert.ok(items[0].generated_pdf.length > 0);
  const generated = await PDFDocument.load(items[0].generated_pdf);
  assert.equal(generated.getPageCount(), 1);
});

test('task-card system report preview uses the activity appendix information-page builder', async () => {
  let captured;
  const opened = [];
  const context = {
    window: { PDFLib: { PDFDocument, StandardFonts, rgb } },
    _peL: (english) => english,
    _peDay: (value) => String(value || ''),
    _openAttachmentPreviewModal: (...args) => opened.push(args),
    Blob,
    URL: { createObjectURL: () => 'blob:task-report' },
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  context._peBuildSystemTaskReportPdf = async (entry, activityTitle) => {
    captured = { entry, activityTitle };
    return new Uint8Array([1, 2, 3]);
  };
  context.task = { id: 8, title: 'Pour concrete', activity_title: 'Bridge deck', effective_report_mode: 'system' };
  context.entries = [{
    id: 42, report_date: '2026-12-10', validation_status: 'approved', weather: 'Sunny',
    work_done: 'Placed concrete', quantity_done: 12, progress_pct: 35,
    resources: [{ name: 'Crew', quantity: 4, unit: 'people', hours: 8 }],
    issues: 'None', delay_cause: '', delay_days: 0, safety_note: 'PPE used', next_plan: 'Cure slab',
  }];
  await vm.runInContext(`_wcDownloadTaskPdf(task, entries, [], { onlyEntryId: 42, preview: true })`, context);

  assert.equal(captured.activityTitle, 'Bridge deck');
  assert.deepEqual({ ...captured.entry }, {
    task_title: 'Pour concrete', date: '2026-12-10', status: 'Approved', weather: 'Sunny',
    work_done: 'Placed concrete', quantity: 12, progress_pct: 35,
    resources: [{ name: 'Crew', quantity: 4, unit: 'people', hours: 8 }],
    issues: 'None', delay_cause: '', delay_days: 0, delay_note: undefined,
    safety_note: 'PPE used', next_plan: 'Cure slab',
  });
  assert.equal(opened.length, 1);
  assert.match(opened[0][1], /^Task_Report_8_42_\d{4}-\d{2}-\d{2}\.pdf$/);
});

test('activity Preview fetches the current-month report and opens the generated PDF directly', async () => {
  const fetched = [];
  const opened = [];
  const context = {
    window: { PDFLib: { PDFDocument, StandardFonts, rgb }, _peDownloadActivityReportPdf: async () => {} },
  };
  const fetchActivityReport = async (...args) => {
      fetched.push(args);
      return {
        activity: { id: 7, project_id: 2, title: 'Bridge deck', status: 'in_progress',
          start_date: '2026-03-01', end_date: '2026-04-30', activity_type: 'quantity', milestone: null },
        progress: { claimed_pct: 25, certified_pct: 20, planned_today_pct: 30, variance_pct: -5,
          achieved_pace: 1, days_left: 30 },
        quantities: { planned: 100, claimed: 25, remaining: 75, unit: 'm3' },
        daily_log: [], tasks: [], resources: { rows: [] }, delays: [], safety: [],
        deliveries: [], instructions: [], photos: [], certificates: [], quality: {},
        as_of_date: new Date().toISOString().slice(0, 10), viewer: { mode: 'own' },
      };
    };
  const previewPdf = new Function(
    'window', '_peFetchActivityReport', '_safeHttpsUrl',
    '_openAttachmentPreviewModal', '_peAppendReportPdfs', '_peActivityProgressChartModel',
    `${scripts.find((script) => script.includes('const _pePdfLabels'))}; return window._peDownloadActivityReportPdf;`,
  )(
    context.window, fetchActivityReport, () => null,
    (...args) => { opened.push(args); return true; }, async () => {},
    () => ({
      startDay: Date.parse('2026-03-01T00:00:00Z'), endDay: Date.parse('2026-04-30T00:00:00Z'),
      points: [{ day: Date.parse('2026-03-01T00:00:00Z'), value: 0 },
        { day: Date.parse('2026-04-01T00:00:00Z'), value: 25 }],
      hasHistory: true, label: 'Claimed',
    }),
  );
  await previewPdf({ activity: { id: 7, project_id: 2 } }, [], {
    preview: true, activityId: 7, projectId: 2,
  });
  assert.equal(fetched.length, 1);
  const period = fetched[0][3];
  const now = new Date();
  const date = (value) => `${value.getFullYear()}-${String(value.getMonth() + 1).padStart(2, '0')}-${String(value.getDate()).padStart(2, '0')}`;
  assert.equal(period.from, `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-01`);
  assert.equal(period.to, date(now));
  assert.equal(opened.length, 1);
  assert.match(opened[0][1], /^Activity_Progress_/);
});

test('prepared activity report bypasses missing IDs when generating the selected PDF package', async () => {
  const context = {
    _peL: (english) => english,
    _peCurrentMonthPeriod: () => ({ from: '2026-12-01', to: '2026-12-25' }),
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const result = await vm.runInContext(`_pePreparePeriodActivityReport(
    { activity: { title: 'Bridge deck' } },
    { preparedReport: { report: { activity: { title: 'Bridge deck' } }, period: { from: '2026-12-01', to: '2026-12-25' } } }
  )`, context);
  assert.equal(result.period.from, '2026-12-01');
  assert.equal(result.report.activity.title, 'Bridge deck');
});

test('task-report event choices make Nothing exclusive and reveal only selected fields', () => {
  const dom = new JSDOM(`<section id="panel">
    <fieldset data-wc-site-events="4">
      <input type="checkbox" data-wc-event-type="nothing" checked>
      <input type="checkbox" data-wc-event-type="delay">
      <div data-wc-event-fields="delay" hidden></div>
      <input type="checkbox" data-wc-event-type="incident">
      <div data-wc-event-fields="incident" hidden></div>
    </fieldset>
  </section>`);
  const context = { CSS: { escape: (value) => value }, document: dom.window.document };
  vm.createContext(context);
  vm.runInContext(source, context);
  const panel = dom.window.document.getElementById('panel');
  const fieldset = panel.querySelector('fieldset');
  const nothing = fieldset.querySelector('[data-wc-event-type="nothing"]');
  const delay = fieldset.querySelector('[data-wc-event-type="delay"]');
  const incident = fieldset.querySelector('[data-wc-event-type="incident"]');
  vm.runInContext(`_wcUpdateSiteEvents('4', document.getElementById('panel'))`, context);
  assert.equal(nothing.checked, true);
  assert.equal(fieldset.querySelector('[data-wc-event-fields="delay"]').hidden, true);
  delay.checked = true;
  vm.runInContext(`_wcUpdateSiteEvents('4', document.getElementById('panel'))`, context);
  assert.equal(nothing.checked, false);
  assert.equal(fieldset.querySelector('[data-wc-event-fields="delay"]').hidden, false);
  incident.checked = true;
  vm.runInContext(`_wcUpdateSiteEvents('4', document.getElementById('panel'))`, context);
  assert.equal(fieldset.querySelector('[data-wc-event-fields="incident"]').hidden, false);
  delay.checked = false;
  incident.checked = false;
  nothing.checked = true;
  vm.runInContext(`_wcUpdateSiteEvents('4', document.getElementById('panel'))`, context);
  assert.equal(nothing.checked, true);
  assert.equal(fieldset.querySelector('[data-wc-event-fields="incident"]').hidden, true);
  dom.window.close();
});

test('task-report ordering keeps all reports chronological and latest selection keeps one per task', () => {
  const context = {
    _safeHttpsUrl: (url) => String(url || '').startsWith('https://') ? url : '',
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const items = vm.runInContext(`_peActivityReportTaskItems({
    completed_report_pdfs: [
      { report_id: 11, task_id: 1, report_date: '2026-12-15', file_name: 'Latest formwork.pdf', file_url: 'https://files.test/latest-formwork.pdf' },
      { report_id: 20, task_id: 2, report_date: '2026-12-10', file_name: 'Reinforcement.pdf', file_url: 'https://files.test/reinforcement.pdf' },
      { report_id: 10, task_id: 1, report_date: '2026-12-08', file_name: 'Earlier formwork.pdf', file_url: 'https://files.test/earlier-formwork.pdf' },
      { report_id: 11, task_id: 1, report_date: '2026-12-15', file_name: 'Latest formwork attachment.pdf', file_url: 'https://files.test/latest-formwork-attachment.pdf' }
    ]
  })`, context);
  const ordered = [...items].map((item) => item.file_name);
  assert.deepEqual(ordered, ['Earlier formwork.pdf', 'Reinforcement.pdf', 'Latest formwork.pdf', 'Latest formwork attachment.pdf']);
  const latest = vm.runInContext(`_peLatestTaskReportItems(${JSON.stringify([...items])}).map((item) => item.file_name)`, context);
  assert.deepEqual([...latest], ['Reinforcement.pdf', 'Latest formwork.pdf', 'Latest formwork attachment.pdf']);
});

test('activity download includes all by default and Choose can omit an unchecked report', async () => {
  const reports = [
    { report_id: 1, task_id: 1, report_date: '2026-12-08', file_name: 'Old formwork.pdf', file_url: 'https://files.test/old.pdf' },
    { report_id: 2, task_id: 1, report_date: '2026-12-15', file_name: 'New formwork.pdf', file_url: 'https://files.test/new.pdf' },
    { report_id: 2, task_id: 1, report_date: '2026-12-15', file_name: 'New formwork annex.pdf', file_url: 'https://files.test/new-annex.pdf' },
    { report_id: 3, task_id: 2, report_date: '2026-12-10', file_name: 'Reinforcement.pdf', file_url: 'https://files.test/reinforcement.pdf' },
  ];
  const selectReports = async (mode, uncheckedIndex = -1) => {
    const listeners = {};
    const modes = ['all', 'latest', 'choose'].map((value) => ({
      value, checked: value === mode,
      addEventListener: (_event, handler) => { listeners[`mode:${value}`] = handler; },
    }));
    const taskCheckboxes = reports.map((_report, index) => ({
      checked: true, disabled: true, dataset: { activityTaskReportIndex: String(index) },
    }));
    const taskList = { hidden: true };
    const body = {
      innerHTML: '',
      querySelectorAll(selector) {
        if (selector === '[name="activity-task-report-mode"]') return modes;
        if (selector === '[data-activity-task-report-index]') return taskCheckboxes;
        return [];
      },
      querySelector(selector) {
        if (selector === '[data-activity-task-report-list]') return taskList;
        if (selector === '[data-activity-include-plan]') return { checked: true };
        return null;
      },
    };
    const foot = {
      querySelector(selector) {
        return { addEventListener: (_event, handler) => { listeners[selector] = handler; } };
      },
    };
    const context = {
      _safeHttpsUrl: (url) => String(url || '').startsWith('https://') ? url : '',
      escapeHtml: (value) => String(value),
      _dcModal: (_title, html) => {
        body.innerHTML = html;
        return { body, foot, close() {} };
      },
    };
    vm.createContext(context);
    vm.runInContext(source, context);
    const pending = vm.runInContext(`_peChooseActivityReportPackage({
      plannedItem: { file_name: 'Plan.pdf', file_url: 'https://files.test/plan.pdf' },
      taskReports: ${JSON.stringify(reports)}, otherFiles: [], onPreview: async () => {}
    })`, context);
    if (mode === 'choose') {
      taskCheckboxes[uncheckedIndex].checked = false;
      listeners['mode:choose']({ target: modes.find((item) => item.value === 'choose') });
    }
    listeners['[data-activity-package-download]']();
    return { choice: await pending, body, taskCheckboxes, taskList };
  };

  const all = await selectReports('all');
  assert.match(all.body.innerHTML, /value="all" checked/);
  assert.deepEqual([...all.choice.baseItems].map((item) => item.file_name), ['Plan.pdf']);
  assert.deepEqual([...all.choice.appendItems].map((item) => item.file_name), reports.map((item) => item.file_name));

  const chosen = await selectReports('choose', 1);
  assert.equal(chosen.taskList.hidden, false);
  assert.ok(chosen.taskCheckboxes.every((checkbox) => !checkbox.disabled));
  assert.deepEqual([...chosen.choice.appendItems].map((item) => item.file_name), [
    'Old formwork.pdf', 'New formwork annex.pdf', 'Reinforcement.pdf',
  ]);
});

test('activity PDF photo selection prioritizes the latest report and respects its date period', () => {
  const context = {};
  vm.createContext(context);
  vm.runInContext(source, context);
  const photos = vm.runInContext(`_peRecentActivityPhotos([
    { task_id: 1, task_title: 'Excavation', report_id: 4, date: '2026-12-10', file_name: 'older.jpg' },
    { task_id: 2, task_title: 'Formwork', report_id: 7, date: '2026-12-14', submitted_at: '2026-12-14T15:00:00Z', file_name: 'latest.jpg' },
    { task_id: 2, task_title: 'Formwork', report_id: 6, date: '2026-12-14', submitted_at: '2026-12-14T10:00:00Z', file_name: 'earlier-same-day.jpg' },
    { task_id: 3, task_title: 'Rebar', report_id: 8, date: '2026-12-20', file_name: 'outside-period.jpg' }
  ], { from: '2026-12-01', to: '2026-12-15' }).map((photo) => photo.file_name)`, context);
  assert.deepEqual([...photos], ['latest.jpg', 'earlier-same-day.jpg', 'older.jpg']);
});

test('custom activity downloads append its plan document and keep supporting documents distinct', async () => {
  const listeners = {};
  const modes = [
    { value: 'latest', checked: true, addEventListener() {} },
    { value: 'all', checked: false, addEventListener() {} },
    { value: 'choose', checked: false, addEventListener() {} },
  ];
  const body = {
    innerHTML: '',
    querySelectorAll(selector) {
      return selector === '[name="activity-task-report-mode"]' ? modes : [];
    },
    querySelector(selector) {
      return ['[data-activity-include-plan]', '[data-activity-include-supporting]', '[data-activity-include-other]']
        .includes(selector) ? { checked: true } : null;
    },
  };
  const foot = {
    querySelector(selector) {
      return { addEventListener: (_event, handler) => { listeners[selector] = handler; } };
    },
  };
  const context = {
    _safeHttpsUrl: (url) => String(url || '').startsWith('https://') ? url : '',
    escapeHtml: (value) => String(value),
    _dcModal: (_title, html) => {
      body.innerHTML = html;
      return { body, foot, close() {} };
    },
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const pending = vm.runInContext(`_peActivityReportPackage({
    activity: { report_mode: 'pdf', planned_pdf: {
      file_name: 'Original activity plan.pdf', file_url: 'https://files.test/activity.pdf'
    }},
    attachments: [
      { scope: 'activity', file_name: 'Supporting file.pdf', file_url: 'https://files.test/support.pdf' },
      { scope: 'task', file_name: 'Task evidence.txt', file_url: 'https://files.test/task.txt' }
    ],
    photos: [{ task_id: 3, task_title: 'Formwork', file_name: 'Formwork photo.jpg', file_url: 'https://files.test/formwork.jpg' }],
    completed_report_pdfs: [], daily_log: []
  }, async () => {})`, context);
  listeners['[data-activity-package-download]']();
  const choice = await pending;
  assert.match(body.innerHTML, /Activity plan report/);
  assert.match(body.innerHTML, /Supporting documents \(1\)/);
  assert.deepEqual([...choice.baseItems].map((item) => item.file_name), ['Original activity plan.pdf']);
  assert.deepEqual([...choice.otherFiles].map((file) => file.file_name), [
    'Supporting file.pdf', 'Task evidence.txt', 'Formwork photo.jpg',
  ]);
});

test('Work Center report entry uses a short form with optional site details and retains a device draft', () => {
  assert.match(source, /One short form: what I did, how much, photos, notes, submit/);
  assert.match(source, /Add site details \(optional\)/);
  assert.match(source, /data-wc-report-main/);
  assert.match(source, /data-wc-report-more/);
  assert.match(source, /data-wc-report-save-draft/);
  assert.match(source, /wc-report-draft-/);
  assert.match(source, /field\.type !== 'file'/);
  assert.match(html, /incompleteRequiredChecklist/);
  assert.match(html, /Complete all required checklist items before approving this report\./);
});

test('final certified progress can close the activity and then offer milestone completion', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /Number\(result\.certified_progress_pct\) >= 100/);
  assert.match(dashboard, /Close the activity now\? Choose Cancel to leave it open and close it later from the activity details/);
  assert.match(dashboard, /\/activities\/\$\{encodeURIComponent\(recordId\)\}\/close/);
  assert.match(dashboard, /data-pe-action="close-activity"/);
  assert.match(dashboard, /result\.activity_closed && result\.milestone && activity\.drives_milestone/);
  assert.match(dashboard, /detail\.can_complete\?\.ok && window\.confirm/);
  assert.match(dashboard, /Choose Cancel to do this later from the milestone progress log/);
  assert.match(dashboard, /id="p3ActivityMilestoneLogActions"/);
  assert.match(dashboard, /const actionMarkup = canManage/);
  assert.match(dashboard, /Cannot complete yet:/);
  assert.match(dashboard, /!isCompleted && !completion\.ok \? 'disabled/);
  assert.match(dashboard, /data-p3-milestone-log-action/);
  assert.doesNotMatch(dashboard, /data-p3-complete-activity-milestone/);
});

function render(card, viewerRole = 'ConsultantPM', verificationData = { verifications: [], rework: [] }, selectedTab = 'overview') {
  const context = {
    window: { currentUserRole: viewerRole, currentUserId: 8 },
    safeMeetingRichHtml: (value) => String(value || ''),
    isWCLeader: () => true,
    escapeHtml: (value) => String(value).replace(/[&<>"']/g, (char) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    })[char]),
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  return vm.runInContext(
    `_peActivityCardHtml(__card, __verificationData, __selectedTab)`,
    Object.assign(context, { __card: card, __verificationData: verificationData, __selectedTab: selectedTab }),
  );
}

test('certified activity cards expose lifecycle controls only when permitted', () => {
  const card = {
    viewer_side: 'Contractor',
    activity: { id: 44, title: 'Certified foundation', side: 'Contractor', status: 'completed',
      drives_milestone: true, certified_progress_pct: 100, activity_type: 'quantity', planned_quantity: 200, unit: 'm3' },
    tasks: [], progress_reports: [],
    can_request_reopen: true,
    can_request_deletion: true,
    can_edit_activity: false,
    lifecycle_requests: [
      { id: 51, request_type: 'reopen', status: 'pending', request_note: 'Finish the remaining section.',
        attachments: [{ file_name: 'remaining-work.jpg', file_url: 'https://files.test/remaining-work.jpg' }] },
      { id: 52, request_type: 'delete', status: 'approved_notice', scheduled_at: '2027-01-04T00:00:00Z' },
    ],
    can_confirm_deletion: true,
    can_cancel_deletion_notice: false,
  };
  const markup = render(card, 'ContractorPM');
  assert.match(markup, /data-pe-request-reopen/);
  assert.match(markup, /data-pe-request-deletion/);
  assert.match(markup, /data-pe-confirm-deletion/);
  assert.match(markup, /data-pe-tab="requests" aria-selected="true"/);
  assert.match(markup, /data-pe-pane="requests" style="display:block;"/);
  assert.match(markup, /Attachments:[\s\S]*download="remaining-work\.jpg"/);
  assert.doesNotMatch(markup, /href="https:\/\/files\.test\/remaining-work\.jpg" target=/);
  assert.doesNotMatch(markup, /data-pe-direct-reopen|data-pe-cancel-deletion/);
  const consultantMarkup = render({ ...card, viewer_side: 'Consultant', can_request_reopen: false }, 'ConsultantPM');
  assert.match(consultantMarkup, /data-pe-tab="requests" aria-selected="true"/);
  assert.match(consultantMarkup, /data-pe-lifecycle-decision="approve"/);
  assert.match(consultantMarkup, /data-pe-lifecycle-decision="reject"/);
  assert.match(scripts.join('\n'), /data-pe-lifecycle-decision/);
  assert.match(scripts.join('\n'), /lifecycle-requests\/\$\{encodeURIComponent\(target\.dataset\.lifecycleId\)\}\/decision/);
  assert.match(scripts.join('\n'), /data-pe-letter-attachments/);
  const reopenHandler = scripts.join('\n').match(
    /container\.querySelector\('\[data-pe-request-reopen\]'\)\?\.addEventListener\('click', async \(event\) => \{[\s\S]*?\n  \}\);/);
  assert.ok(reopenHandler);
  assert.match(reopenHandler[0], /const button = event\.currentTarget;[\s\S]*?await _peAskActivityLetter[\s\S]*?lifecycleAction\(button,/);
});

test('milestone breakdown requests appear as collapsed items in the activity Requests tab', () => {
  const card = {
    viewer_side: 'Contractor',
    activity: {
      id: 45, project_id: 7, title: 'Foundation', side: 'Contractor',
      drives_milestone: true, baseline_milestone_id: 3, baseline_milestone_title: 'Site preparation',
      activity_type: 'quantity', planned_quantity: 200, unit: 'm3',
    },
    tasks: [], progress_reports: [],
    breakdown_requests: [{
      id: 77, milestone_kind: 'baseline', milestone_id: 3, milestone_title: 'Site preparation', status: 'open',
      note: 'Please split excavation and compaction into separate activities.',
      attachments: [{ file_name: 'breakdown-plan.xlsx', file_url: 'https://files.test/breakdown-plan.xlsx' }],
    }, {
      id: 76, milestone_kind: 'baseline', milestone_id: 3, milestone_title: 'Site preparation', status: 'resolved',
      note: 'Earlier breakdown request.', attachments: [],
    }],
    lifecycle_requests: [{
      id: 78, request_type: 'reopen', status: 'pending', request_note: 'Finish the remaining section.',
      attachments: [],
    }],
  };
  const contractorMarkup = render(card, 'ContractorPM');
  assert.match(contractorMarkup, /data-pe-tab="requests" aria-selected="true"/);
  assert.match(contractorMarkup, /data-pe-pane="requests" style="display:block;"/);
  assert.match(contractorMarkup, /<details data-pe-breakdown-request="77"/);
  assert.match(contractorMarkup, /Milestone activity breakdown request · Site preparation/);
  assert.match(contractorMarkup, /download="breakdown-plan\.xlsx"/);
  assert.match(contractorMarkup, /<details data-pe-breakdown-request="76"/);
  assert.match(contractorMarkup, /<details data-pe-lifecycle-request="78"/);
  assert.doesNotMatch(contractorMarkup, /<details[^>]*open[^>]*data-pe-(?:breakdown|lifecycle)-request/);
  assert.doesNotMatch(contractorMarkup, /data-pe-withdraw-breakdown/);
  const consultantMarkup = render({ ...card, viewer_side: 'Consultant' }, 'ConsultantPM');
  assert.match(consultantMarkup, /data-pe-withdraw-breakdown="baseline:3"/);
  assert.match(scripts.join('\n'), /data-pe-withdraw-breakdown[\s\S]*breakdown-request\/withdraw/);
  assert.match(scripts.join('\n'), /result\.target\.type === 'lifecycle-request' \|\| result\.target\.type === 'breakdown-request'/);
  assert.match(scripts.join('\n'), /data-pe-breakdown-request="\$\{CSS\.escape\(String\(result\.target\.requestId\)\)\}"/);
  assert.match(planningRoutes, /SELECT id, note, requested_at[\s\S]*FROM milestone_breakdown_requests[\s\S]*status = 'open'/);
});

test('request history stays in the Requests tab after approval and reopen notes leave Overview', () => {
  const card = {
    viewer_side: 'Contractor',
    activity: { id: 45, title: 'Foundation', side: 'Contractor', drives_milestone: true },
    tasks: [], progress_reports: [],
    lifecycle_requests: [{
      id: 88, request_type: 'reopen', status: 'approved', request_note: 'Please reopen the activity.',
      consultant_note_html: '<p>Finish the remaining section.</p>', attachments: [],
    }],
    change_history: [{
      id: 89, action: 'reopened', actor_role: 'ConsultantPM', note_html: '<p>Finish the remaining section.</p>',
      created_at: '2027-01-01T14:04:00Z',
    }],
  };
  const markup = render(card, 'ContractorPM', { verifications: [], rework: [] }, 'requests');
  assert.match(markup, /data-pe-tab="requests" aria-selected="true"/);
  assert.match(markup, /<details data-pe-lifecycle-request="88"/);
  assert.match(markup, /<details data-pe-reopen-history="89"/);
  assert.doesNotMatch(markup, /<details[^>]*open[^>]*data-pe-(?:lifecycle-request|reopen-history)/);
  const overviewPane = markup.match(/<div data-pe-pane="overview"[^>]*>([\s\S]*?)<\/div>\s*<div data-pe-pane="work"/)?.[1] || '';
  assert.doesNotMatch(overviewPane, /Finish the remaining section/);
});

test('activity list marks pending requests and shows one breakdown indicator per milestone group', () => {
  const start = serverSource.indexOf("app.post('/api/planning-execution'");
  const end = serverSource.indexOf("app.get('/api/planning-execution'", start);
  const activityListQuery = serverSource.slice(start, end);
  assert.match(activityListQuery, /open_lifecycle_request_count/);
  assert.match(activityListQuery, /has_open_breakdown_request/);
  assert.match(scripts.join('\n'), /m\.openRequestCount \? `<span class="pe-pill pe-pill--request">/);
  assert.match(scripts.join('\n'), /items\.some\(item => item\.has_open_breakdown_request\)/);
});

test('reopening requests accept bounded evidence uploads and return files only to the requester or consultants', () => {
  assert.match(planningRoutes, /lifecycle-requests', authenticateToken,\s*upload\.array\('attachments', 10\)/);
  assert.match(planningRoutes, /activity_lifecycle_request_attachments/);
  assert.match(planningRoutes, /viewerSide === 'Consultant'[\s\S]*requested_by_id/);
  assert.match(planningRoutes, /Attachments are only supported on reopening requests/);
});

test('lifecycle request notifications route reviewers to the activity Requests tab', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /'activity_lifecycle_request'/);
  assert.match(dashboard, /legacyLifecycleRequest = target\?\.entityType === 'activity_lifecycle_requests'/);
  assert.match(dashboard, /workflowEntityType = legacyLifecycleRequest \? 'activity_lifecycle_request'/);
  assert.match(dashboard, /sessionStorage\.setItem\(`pe-activity-tab-\$\{activityId\}`, 'requests'\)/);
  assert.match(dashboard, /data-pe-lifecycle-request="\$\{escapeHtml\(String\(item\.id\)\)\}"/);
  assert.match(dashboard, /type === 'lifecycle-request'[\s\S]*data-pe-tab="requests"/);
});

test('milestone breakdown requests use the formal letter dialog and consultant-only styled controls', () => {
  const dashboard = scripts.join('\n');
  assert.equal((dashboard.match(/_peAskActivityLetter\(\s*'Request activity breakdown'/g) || []).length, 2);
  assert.equal((dashboard.match(/plainText: true, allowAttachments: true, maxCharacters: 5000,[\s\n]*validationMessage: 'Describe the requested breakdown/g) || []).length, 2);
  assert.match(dashboard, /request\.attachments\.forEach\(\(file\) => form\.append\('attachments', file\)\)/);
  assert.doesNotMatch(dashboard, /prompt\('Describe (the activity )?breakdown/);
  assert.match(dashboard, /class="rc-btn rc-btn--primary" data-p3-request-breakdown/);
  assert.match(dashboard, /class="rc-btn rc-btn--primary" data-wf-breakdown/);
  assert.match(dashboard, /const canManage = card\.viewer_side === 'Consultant'[\s\S]*\$\{canManage \? '<button type="button" class="rc-btn rc-btn--sm rc-btn--warn" data-wf-withdraw-breakdown/);
  assert.match(dashboard, /options\.validationMessage \|\| 'Please write at least 10 characters/);
});

test('breakdown request attachments are persisted and shown as download links without preview', () => {
  assert.match(planningRoutes, /upload\.array\('attachments', 10\), requireProjectLifecycleWrite/);
  assert.match(planningRoutes, /milestone_breakdown_request_attachments/);
  assert.match(planningRoutes, /uploaded_by_id, uploaded_by_role/);
  assert.match(breakdownAttachmentMigration, /ENABLE ROW LEVEL SECURITY/);
  assert.match(breakdownAttachmentMigration, /REVOKE ALL PRIVILEGES ON TABLE public\.milestone_breakdown_request_attachments FROM PUBLIC/);
  assert.match(breakdownAttachmentMigration, /request_status IS DISTINCT FROM 'open'/);
  assert.match(scripts.join('\n'), /lifecycleAttachmentsHtml\(item\.attachments\)/);
});

test('certified activity deletion requests use the same letter editor instead of a browser prompt', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /'Request deletion of certified activity'[\s\S]*plainText: true,[\s\S]*maxCharacters: 1000/);
  assert.match(dashboard, /request_type: 'delete', note \}/);
  assert.doesNotMatch(dashboard, /window\.prompt\('Why should this certified activity be deleted\?'/);
  assert.match(dashboard, /options\.maxCharactersMessage \|\| `Keep the note to \$\{options\.maxCharacters\} characters or fewer\.`/);
});

test('reopening a linked activity reopens its milestone and protects certified milestone links', () => {
  assert.match(planningRoutes, /certified_progress_pct = LEAST\(certified_progress_pct, GREATEST\(0, COALESCE\(progress_pct, 0\) - 0\.01\)\)/);
  assert.match(planningRoutes, /const milestone = milestoneKind[\s\S]*?await syncMilestone/);
  assert.match(planningRoutes, /SET progress_pct = \$2, certified_progress_pct = \$3/);
  const start = serverSource.indexOf("app.post('/api/save-schedule'");
  const end = serverSource.indexOf("app.post('/api/report-progress'", start);
  const saveSchedule = serverSource.slice(start, end);
  assert.match(saveSchedule, /baseline_milestone_id = \$2 AND certified_progress_pct > 0/);
  assert.match(saveSchedule, /additional_milestone_id = \$2 AND certified_progress_pct > 0/);
  assert.match(saveSchedule, /if \(err\.status === 409\) return res\.status\(409\)/);
  assert.match(html, /errBody\.message \|\| errBody\.error \|\| `HTTP \$\{res\.status\}`/);
});

test('reopening approval collects one required instructions note without a second prompt', () => {
  const dashboard = scripts.join('\n');
  assert.match(dashboard, /if \(decision === 'approve' && type === 'reopen'\) \{\s*noteHtml = await _peAskActivityLetter/);
  assert.match(dashboard, /const decisionNote = decision === 'approve' && type === 'reopen' \? ''\s*: \(window\.prompt/);
});

test('activity tabs expose Verify only for milestone-driving activity with a pending request', () => {
  const linkedCard = {
    viewer_side: 'Consultant',
    activity: { id: 1, title: 'Foundation', side: 'Contractor', drives_milestone: true, activity_type: 'quantity', planned_quantity: 200, unit: 'm3' },
    tasks: [],
    progress_reports: [],
  };
  const linked = render(linkedCard);
  assert.doesNotMatch(linked, /data-pe-tab="certification"|data-pe-tab="verify-work"/);
  assert.match(linked, /data-pe-tab="overview"/);
  assert.doesNotMatch(linked, /data-pe-tab="tasks"/);   // a consultant does not get the contractor's internal task breakdown
  assert.match(linked, /data-pe-tab="work"/);   // Tasks and Progress now live together in the Work tab
  assert.match(linked, /Counts toward/);
  assert.match(linked, /data-pe-summary-preview/);
  assert.match(linked, /Activity progress report/);
  assert.match(linked, /Report files/);
  assert.match(linked, /Download activity report/);
  assert.match(linked, /data-pe-download-report/);
  assert.doesNotMatch(linked, /data-pe-tab="preview"/);
  assert.doesNotMatch(linked, /More figures/);
  assert.doesNotMatch(linked, /data-pe-files-fold/);
  assert.doesNotMatch(linked, /data-pe-tab="attachments"/);
  assert.match(linked, /class="detail-tab"/);
  assert.doesNotMatch(linked, /rc-btn--approve/);
  assert.doesNotMatch(linked, /Activity dates|Created by|>Title</);
  // the breadcrumb now names the activity, so its title is no longer hidden from the consultant
  assert.doesNotMatch(linked, /Save Execution Entry|pe-save-actual/);
  const pendingVerification = render(linkedCard, 'ConsultantPM', {
    verifications: [{ id: 21, status: 'pending', kind: 'progress', claimed_progress_pct: 50 }],
    rework: [],
  });
  assert.match(pendingVerification, /data-pe-tab="verify-work"/);
  assert.doesNotMatch(pendingVerification, /data-pe-tab="certification"/);
  assert.match(pendingVerification, /name="certification_note"/);
  assert.match(pendingVerification, /name="photos"[^>]+multiple/);
  assert.match(pendingVerification, /data-pe-decision-submit[^>]+disabled/);
  assert.match(pendingVerification, /required for Verify or Verify with changes/);
  assert.match(pendingVerification, /option value="verified_with_changes"/);
  const holdPointVerification = render(linkedCard, 'ConsultantPM', {
    verifications: [{ id: 22, status: 'pending', kind: 'hold_point' }],
    rework: [],
  });
  assert.match(holdPointVerification, /data-pe-cert-note-required="false"/);
  assert.match(holdPointVerification, /Short certification note <span[^>]*>\(optional\)/);
  const completionVerification = render(linkedCard, 'ConsultantPM', {
    verifications: [{ id: 23, status: 'pending', kind: 'completion' }],
    rework: [],
  });
  assert.doesNotMatch(completionVerification, /option value="verified_with_changes"/);
  const consultantProgress = render({
    ...linkedCard,
    activity_summary: { approved_report_count: 3, approved_quantity: 42 },
  });
  assert.match(consultantProgress, /3 approved reports/);
  assert.match(consultantProgress, /42 m3 reported/);
  assert.match(consultantProgress, /details and files are private here/);
  assert.doesNotMatch(consultantProgress, /No approved task reports have been recorded/);
  const withTasks = render({
    ...linkedCard,
    activity_summary: { approved_report_count: 3, approved_quantity: 42 },
    work_by_task: [
      { title: 'Block A', weight_pct: 60, progress_pct: 50, target_quantity: 120, approved_report_count: 2, approved_quantity: 60, last_approved_date: '2026-11-05' },
      { title: 'Block B', weight_pct: 40, progress_pct: 0, target_quantity: 80, approved_report_count: 0, approved_quantity: 0, last_approved_date: null },
    ],
  });
  assert.match(withTasks, /Approved work by task/);
  assert.match(withTasks, />Block A</);
  assert.match(withTasks, /60 of 120 m3/);
  assert.match(withTasks, />Block B</);                       // a task with no approved work is still listed, so the shares add up
  assert.match(withTasks, /No approved work yet/);
  assert.match(withTasks, /2026-11-05/);
  assert.match(withTasks, /Claimed activity progress[^<]*<\/td><td[^>]*>30%/);   // 60% x 50% = 30% (weighted, never an average)
  assert.doesNotMatch(withTasks, /@|member|Reported by/i);   // no member identity
  const wrapperContext = {
    window: { currentUserRole: 'ConsultantPM', currentUserId: 8 },
    isWCLeader: () => true,
    escapeHtml: String,
    __card: linkedCard,
  };
  vm.createContext(wrapperContext);
  vm.runInContext(source, wrapperContext);
  assert.doesNotThrow(() => vm.runInContext(`_peActivityCardHtml(__card)`, wrapperContext));
  const withAttachments = render({
    ...linkedCard, viewer_side: 'Contractor', can_edit_activity: true,
    attachments: [{ id: 5, file_name: 'foundation.dwg', file_url: 'https://files.test/foundation.dwg' }],
  }, 'ContractorPM');
  assert.doesNotMatch(withAttachments, /data-pe-tab="attachments"|foundation\.dwg|data-pe-attachment-upload/);

  const standalone = render({
    viewer_side: 'Contractor',
    can_edit_activity: true,
    activity: { id: 2, title: 'Standalone work', side: 'Contractor', drives_milestone: false, activity_type: 'percentage' },
    tasks: [],
    progress_reports: [],
  }, 'ContractorPM');
  assert.doesNotMatch(standalone, /data-pe-tab="certification"/);
  assert.match(standalone, /Not linked to a milestone/);
  assert.match(standalone, /Link to a milestone/);
  const customReport = render({
    ...linkedCard,
    viewer_side: 'Contractor',
    can_edit_activity: true,
    tasks: [{ id: 31, title: 'Foundation', effective_report_mode: 'pdf' }],
    progress_reports: [{
      task_id: 31,
      task_title: 'Foundation',
      report_date: '2026-12-14',
      attachment_name: 'completed-foundation.pdf',
      attachment_url: 'https://files.test/completed-foundation.pdf',
      work_done: 'Foundation works completed.',
    }],
    custom_reports: [{
      id: 12,
      report_date: '2026-12-15',
      progress_pct: 72,
      quantity_done: 120,
      summary: 'Foundation works completed.',
      issues: 'Waiting for final inspection.',
      file_name: 'foundation-report.pdf',
      file_url: 'https://files.test/foundation-report.pdf',
    }],
  }, 'ContractorPM');
  assert.doesNotMatch(customReport, /Custom report|Add custom report|data-pe-custom-delete="12"/);
  assert.doesNotMatch(source, /data-activity-include-custom/);
  assert.match(customReport, /data-ev-preview[^>]+data-ev-url="https:\/\/files\.test\/completed-foundation\.pdf"/);
  assert.doesNotMatch(customReport, /data-ev-preview[^>]+data-ev-url="https:\/\/files\.test\/foundation-report\.pdf"/);
  assert.doesNotMatch(customReport, /data-pe-preview-report|<iframe[^>]+completed-foundation\.pdf/);

  const client = render({
    viewer_side: 'Client',
    activity: {
      id: 3, title: 'Client view', side: 'Contractor', drives_milestone: true,
      progress_pct: 65, claimed_progress_pct: 65, certified_progress_pct: 40,
      activity_type: 'quantity', planned_quantity: 200, unit: 'm3',
    },
    tasks: [{ title: 'Private task' }],
    progress_reports: [{ work_done: 'Private report' }],
  }, 'ClientPM');
  assert.match(client, /<div class="pe-label">Certified<\/div>/);
  assert.match(client, /No certificate update yet/);
  assert.doesNotMatch(client, /Claimed 65%|Private task|Private report|data-pe-tab="tasks"/);
});

test('verification actions are limited to users who can review or request them', () => {
  const activityCard = {
    viewer_side: 'Consultant',
    activity: { id: 1, title: 'Foundation', side: 'Contractor', drives_milestone: true, activity_type: 'percentage' },
    tasks: [],
    progress_reports: [],
  };
  const consultantHistory = render(activityCard, 'ConsultantPM', {
    verifications: [{ id: 24, status: 'verified', kind: 'progress' }],
    rework: [],
  });
  assert.match(consultantHistory, /data-pe-tab="verify-work"/);
  assert.doesNotMatch(consultantHistory, />Request review</);
  const consultantReviewing = render(activityCard, 'ConsultantPM', {
    verifications: [{ id: 25, status: 'pending', kind: 'progress' }],
    rework: [],
  }, 'verify-work');
  assert.match(consultantReviewing, /data-pe-tab="verify-work" aria-selected="true"/);
  assert.doesNotMatch(consultantReviewing, />Review requests \(1\)</);

  const clientCard = render({ ...activityCard, viewer_side: 'Client' }, 'ClientPM');
  assert.doesNotMatch(clientCard, /data-pe-tab="verify-work"|data-pe-tab="certification"|Review requests|Request review/);

  const dashboard = scripts.join('\n');
  assert.match(dashboard, /currentSide === 'Contractor' \|\| currentSide === 'Consultant'[\s\S]*?actions\.appendChild\(pending\)/);
  const milestoneOpen = dashboard.slice(dashboard.indexOf('window._openMilestoneActivityReport ='), dashboard.indexOf('window.openMilestoneDeepLink ='));
  assert.match(milestoneOpen, /\[data-pe-pane="overview"\]/);
  assert.match(milestoneOpen, /document\.querySelector\([\s\S]*?\[data-pe-tab="overview"\][\s\S]*?\)\?\.click\(\)/);
});

test('consultant can revise a certificate to rejection, and rejected revisions cannot be revised again', () => {
  const card = {
    viewer_side: 'Consultant',
    activity: { id: 1, title: 'Foundation', side: 'Contractor', drives_milestone: true, activity_type: 'percentage' },
    tasks: [],
    progress_reports: [],
  };
  const verified = render(card, 'ConsultantPM', {
    verifications: [{
      id: 31, status: 'verified', effective_status: 'verified', kind: 'progress',
      claimed_progress_pct: 60, certified_progress_pct: 60, decision_revisions: [],
    }],
    rework: [],
  });
  assert.match(verified, /data-pe-revise-status/);
  assert.match(verified, /option value="rejected">Reject decision/);
  assert.match(verified, /data-pe-revise-certified-field/);

  const rejected = render(card, 'ConsultantPM', {
    verifications: [{
      id: 31, status: 'verified', effective_status: 'rejected', effective_certified_progress_pct: null,
      kind: 'progress', claimed_progress_pct: 60, certified_progress_pct: 60,
      decision_revisions: [{ revised_status: 'rejected', revised_certified_pct: null, reason: 'Rejected.' }],
    }],
    rework: [],
  });
  assert.match(rejected, />rejected</);
  assert.doesNotMatch(rejected, /data-pe-form="revise"/);
  assert.match(rejected, /Rejected by consultant/);
});

test('report overview uses the activity-report endpoint payload contract', () => {
  const context = {
    window: { currentUserRole: 'ConsultantPM', currentUserId: 8 },
    isWCLeader: () => true,
    escapeHtml: (value) => String(value).replace(/[&<>"']/g, (char) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    })[char]),
    _thumbUrl: (url) => url,
    _safeHttpsUrl: (url) => url,
    _fileDisplayName: (file) => file.file_name || file.name || 'Attachment',
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const report = {
    activity: {
      id: 9, title: 'Bridge footing', description: 'Footings', done_when: 'Complete all pours',
      start_date: '2026-11-01', end_date: '2026-11-05', unit: 'm3', activity_type: 'quantity', planned_quantity: 100,
    },
    as_of_date: '2026-11-03',
    viewer: { mode: 'consultant', side: 'Consultant' },
    progress: { claimed_pct: 65, certified_pct: 40, variance_pct: 10 },
    quantities: { planned: 100, claimed: 65, certified: 40 },
    daily_log: [{ date: '2026-11-02', task_title: 'Excavation', reported_by_name: 'Ana', work_done: 'Cut trench', quantity: 40, running_total: 40 },
      { date: '2026-11-03', task_title: 'Excavation', reported_by_name: 'Ana', work_done: 'Finished trench', quantity: 25, running_total: 65 }],
    resources: { rows: [{ type: 'manpower', name: 'Crew', unit: 'workers', planned_quantity: 6, used_quantity: 10, planned_hours: 48, used_hours: 52, linked: true },
      { type: 'material', name: 'Concrete', unit: 'm3', planned_quantity: 50, used_quantity: 26, linked: false }] },
    photos: [{ file_name: 'site-1.jpg', file_url: 'https://example.test/site-1.jpg' }],
    attachments: [{ file_name: 'permit.pdf', file_url: 'https://example.test/permit.pdf', mime_type: 'application/pdf' }],
    next_period: { text: 'Next day: finish steel fix' },
    quality: { checklists: [{ title: 'Inspect formwork', task_title: 'Excavation', items: 2, done: 1 }], hold_points: [], rework: [] },
    delays: [{ cause: 'weather', days: 2, text: 'Rain' }],
    safety: [{ note: 'PPE check complete' }],
    certificates: [{ certificate_no: 'CERT-12', status: 'verified', decided_at: '2026-11-04', note: 'Approved' }],
  };
  const html = vm.runInContext(`_peActivityReportHtml(__report)`, Object.assign(context, { __report: report }));
  assert.match(html, /Bridge footing/);
  assert.match(html, /Ana/);
  assert.match(html, /Running total/);
  assert.match(html, /Crew/);
  assert.match(html, /Concrete/);
  assert.match(html, /permit\.pdf/);
  assert.match(html, /Next day: finish steel fix/);
  assert.match(html, /PPE check complete/);
  assert.match(html, /CERT-12/);
  assert.match(html, /OneProjectApp&nbsp; \| &nbsp;Activity Report/);
  assert.match(html, /ACTIVITY PROGRESS REPORT/);
  assert.match(html, /aria-label="Progress against plan chart showing Plan and Claimed"/);
  assert.match(html, /<polyline points="/);
  assert.match(html, /Plan/);
  assert.match(source, /const drawProgressChart = \(\) =>/);
  assert.match(source, /heading\('1\. Progress against plan'\);\s*drawProgressChart\(\);\s*if \(clientView\)/);
  assert.equal((source.match(/drawProgressChart\(\);/g) || []).length, 1);
  assert.doesNotMatch(source, /drawProgressBars|Progress at a glance/);
  const progressPdf = scripts.find((script) => script.includes('const _peOriginalActivityPdf'));
  assert.ok(progressPdf, 'the period-aware progress PDF renderer was not found');
  const timelinePosition = progressPdf.indexOf('lineChart(_peActivityProgressChartModel(data))');
  const barsPosition = progressPdf.indexOf("chart([\n      { label: _peL('Planned'");
  const summaryPosition = progressPdf.indexOf("head(_pePdfLabel('executive')); text(summary)");
  assert.ok(timelinePosition >= 0 && barsPosition > timelinePosition && summaryPosition > barsPosition,
    'the timeline chart and horizontal bars should both appear near the report start, before the executive summary');
  assert.match(html, /data-pe-download-report/);
  assert.match(html, /Planned today/);
  assert.doesNotMatch(html, /pe-fold|Show \d+ more/);
  assert.match(html, /Summary/);
  assert.match(html, /Activity details/);
  for (const section of ['Progress against plan', 'Quantities', 'Daily log',
    'Planned versus used resources', 'Quality / checks', 'Delays', 'Safety', 'Photos',
    'Attachments', 'Next period', 'Certificates']) {
    assert.ok(html.includes(section), `report section missing: ${section}`);
  }
  assert.doesNotMatch(html, /Plan details|Planned manpower|Planned equipment/);
  const clientReport = {
    ...report,
    viewer: { mode: 'client', side: 'Client' },
    certificates: [{ decided_at: '2026-11-02', certified_pct: 25 }],
    progress: { certified_pct: 25 },
  };
  const clientChart = vm.runInContext(
    `_peActivityProgressChartSvg(__clientReport)`,
    Object.assign(context, { __clientReport: clientReport }),
  );
  assert.match(clientChart, /chart showing Plan and Certified/);
  assert.doesNotMatch(clientChart, /Claimed/);
});

test('consultant certification tab includes approved-work review evidence and existing decision flow', () => {
  const card = {
    viewer_side: 'Consultant',
    activity: {
      id: 7, title: 'Excavate foundation', side: 'Contractor', drives_milestone: true,
      baseline_milestone_title: 'Foundation', milestone_weight_pct: 65,
      activity_type: 'quantity', planned_quantity: 200, unit: 'm3',
      progress_pct: 55, claimed_progress_pct: 55, certified_progress_pct: 30,
    },
    tasks: [{ id: 12, title: 'Block A', weight_pct: 100, progress_pct: 55, target_quantity: 200, assigned_members: [], stages: [] }],
    progress_reports: [{
      id: 31, task_id: 12, task_title: 'Block A', report_date: '2026-05-04',
      member_email: 'engineer@example.test', work_done: 'Excavated to formation level',
      quantity_done: 50, manpower: '5 workers', equipment: 'Excavator',
    }],
  };
  const verification = {
    id: 91, kind: 'progress', status: 'pending', cut_off_date: '2026-05-04',
    respond_by: '2026-05-11', claimed_progress_pct: 55,
    claimed_figures: [{ title: 'Block A', weight_pct: 100, progress_pct: 55, target_quantity: 200, approved_quantity: 110 }],
    activity_summary: { task_count: 1, approved_report_count: 1, approved_quantity: 50, planned_quantity: 200 },
    signers: [], request_note: 'Please review this period.',
    work_by_task: [{ title: 'Block A', weight_pct: 100, progress_pct: 55, target_quantity: 200, approved_report_count: 1, approved_quantity: 110, last_approved_date: '2026-05-04' }],
  };
  const context = {
    window: { currentUserRole: 'ConsultantPM', currentUserId: 8 },
    isWCLeader: () => true,
    escapeHtml: (value) => String(value).replace(/[&<>"']/g, (char) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    })[char]),
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const content = vm.runInContext(
    `_peCertificationPanel(__activity, __tasks, __reports, [__verification], [], 'Consultant')`,
    Object.assign(context, { __activity: card.activity, __tasks: card.tasks, __reports: card.progress_reports, __verification: verification }),
  );
  assert.match(content, /Activity tasks/);
  assert.match(content, /Approved reports/);
  assert.match(content, /Work covered by this request/);
  assert.match(content, />Block A</);                         // the approved task and its figures are shown
  assert.match(content, /110 of 200 m3/);
  assert.doesNotMatch(content, /Excavated to formation level|5 workers|engineer@example\.test|Excavator/);   // report details stay private unless shared
  assert.match(content, /data-pe-form="decision"/);
  assert.match(content, /data-pe-decision-status/);
  assert.doesNotMatch(content, /data-action="certify"/);
});

test('an activity is delayed only after its end date while still incomplete', () => {
  const today = new Date();
  const endDate = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
  const futureDate = new Date(today.getFullYear(), today.getMonth(), today.getDate() + 1);
  const iso = (date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
  const context = { window: {}, isWCLeader: () => true, escapeHtml: String };
  vm.createContext(context);
  vm.runInContext(source, context);
  assert.equal(vm.runInContext(`_peDeriveStatus({ status: 'ongoing', progress_pct: 0, end_date: '${iso(endDate)}' }).label`, context), 'Delayed');
  assert.equal(vm.runInContext(`_peDeriveStatus({ status: 'ongoing', progress_pct: 0, end_date: '${iso(futureDate)}' }).label`, context), 'Ongoing');
  assert.equal(vm.runInContext(`_peDeriveStatus({ status: 'ongoing', progress_pct: 100, end_date: '${iso(endDate)}' }).label`, context), 'Completed');
});

const STORAGE_ID = 'work_center/progress/k3j2h1g0f9e8d7c6b5a4';
const evidenceCard = {
  viewer_side: 'Contractor', can_edit_activity: true,
  activity: { id: 9, title: 'Slab', side: 'Contractor', drives_milestone: false, activity_type: 'quantity', planned_quantity: 100, unit: 'm3' },
  tasks: [{ id: 1, title: 'Pour', weight_pct: 100, progress_pct: 40, target_quantity: 100, assigned_members: [], stages: [] }],
  progress_reports: [{
    id: 5, task_id: 1, task_title: 'Pour', report_date: '2026-11-02', member_email: 'a@x.test', work_done: 'Poured bay 1', quantity_done: 40,
    photos: [{ id: 1, file_name: 'bay-1-front.jpg', file_url: `https://res.cloudinary.com/demo/image/upload/v1/${STORAGE_ID}-1.jpg` }],
    supporting_attachments: [
      { id: 7, file_name: 'Cube test results.pdf', file_url: `https://res.cloudinary.com/demo/raw/upload/v1/${STORAGE_ID}-2.pdf`, mime_type: 'application/pdf', attachment_type: 'quality_test', custom_attachment_type: null },
      { id: 8, file_name: 'Delivery note 14.pdf', file_url: `https://res.cloudinary.com/demo/raw/upload/v1/${STORAGE_ID}-3.pdf`, mime_type: 'application/pdf', attachment_type: 'other', custom_attachment_type: 'Concrete tickets' },
    ],
  }],
};

test('Progress tab shows each report\'s photos and documents by their real names, with preview and download', () => {
  const html = render(evidenceCard, 'ContractorPM');
  assert.match(html, />Evidence</);
  assert.match(html, /1 photo · 2 files/);
  assert.match(html, /bay-1-front\.jpg/);
  assert.match(html, /Cube test results\.pdf/);
  assert.match(html, /Delivery note 14\.pdf/);
  assert.match(html, /Other: Concrete tickets/);
  assert.equal((html.match(/data-ev-preview/g) || []).length, 3);     // one photo thumbnail and two documents
  assert.equal((html.match(/data-ev-download/g) || []).length, 2);    // a click target to download each document
  assert.match(html, /c_fill,w_220,h_165/);                           // photos are shown as thumbnails
  assert.doesNotMatch(html, />[^<]*k3j2h1g0f9e8d7c6b5a4[^<]*</);     // the storage name is never shown as text
  assert.doesNotMatch(html, /<a [^>]*href="https:\/\/res\.cloudinary/); // no direct links that would save under the storage name
});

test('a report without evidence shows None and unsafe links are not clickable', () => {
  const html = render({
    ...evidenceCard,
    progress_reports: [{ ...evidenceCard.progress_reports[0], photos: [], supporting_attachments: [
      { id: 9, file_name: 'x.pdf', file_url: 'javascript:alert(1)', attachment_type: 'other', custom_attachment_type: 'T' }] },
    { ...evidenceCard.progress_reports[0], id: 6, photos: [], supporting_attachments: [] }],
  }, 'ContractorPM');
  assert.match(html, />None</);
  assert.doesNotMatch(html, /javascript:/);
});

test('evidence rows use the original name even when only a storage URL is known', () => {
  const context = { escapeHtml: String };
  vm.createContext(context);
  vm.runInContext(source, context);
  assert.equal(vm.runInContext(`_fileDisplayName({ file_url: 'https://x.test/${STORAGE_ID}.pdf' })`, context), 'Attachment');
  assert.equal(vm.runInContext(`_fileDisplayName({ attachment_name: 'Site plan.dwg' })`, context), 'Site plan.dwg');
});

test('verification evidence picker offers individual files and photo previews', () => {
  const context = {
    escapeHtml: (value) => String(value).replace(/[&<>"']/g, (char) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    })[char]),
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const reports = [{
    id: 21, task_title: 'Pour slab', report_date: '2026-11-02',
    attachment_name: 'Legacy ticket.pdf', attachment_url: 'https://files.test/legacy.pdf',
    photos: [{ id: 31, file_name: 'Pour photo.jpg', file_url: 'https://res.cloudinary.com/demo/image/upload/v1/pour.jpg' }],
    supporting_attachments: [{
      id: 41, file_name: 'Test certificate.pdf', file_url: 'https://files.test/test.pdf',
      mime_type: 'application/pdf', attachment_type: 'quality_test',
    }],
  }];
  const html = vm.runInContext(`_peRequestEvidencePickerHtml(__reports)`, Object.assign(context, { __reports: reports }));
  assert.match(html, /Choose evidence to share/);
  assert.match(html, /Pour photo\.jpg/);
  assert.match(html, /c_fill,w_220,h_165/);
  assert.match(html, /<img /);
  assert.match(html, /Legacy ticket\.pdf/);
  assert.match(html, /Test certificate\.pdf/);
  assert.match(html, /name="selectedEvidence"/);
  assert.match(html, /legacy_attachment/);
  assert.match(html, /supporting_attachment/);
  assert.match(html, /type&quot;:&quot;photo/);
});
