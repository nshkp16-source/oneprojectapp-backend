import test from 'node:test';
import assert from 'node:assert/strict';
import { buildActivityReport } from './activityReport.js';

test('activity report calculates approved quantities and resources as of the selected period', async () => {
  const task = {
    id: 11, title: 'Concrete pour', status: 'in_progress', weight_pct: 100,
    target_quantity: 100, progress_pct: 90, activity_type: 'quantity', effective_report_mode: 'system',
  };
  const reports = [
    { id: 1, report_id: 1, task_id: 11, task_title: task.title, report_date: '2026-01-05', validation_status: 'approved',
      quantity_done: 10, quantity_failed: 0, resources: [{ resource_type: 'material', name: 'Cement', quantity: 4, unit: 'bags', hours: 1 }],
      photos: [], files: [] },
    { id: 2, report_id: 2, task_id: 11, task_title: task.title, report_date: '2026-01-10', validation_status: 'approved',
      quantity_done: 20, quantity_failed: 0, delay_cause: 'weather', delay_note: 'Rain', delay_days: 1,
      safety_note: 'PPE checked', submitted_at: '2026-01-10T12:00:00Z',
      photos: [{ file_name: 'Pour.jpg', file_url: 'https://files.test/pour.jpg', captured_at: '2026-01-10T11:00:00Z' }],
      resources: [{ resource_type: 'material', name: 'Cement', quantity: 3, unit: 'bags', hours: 2 }],
      files: [] },
    { id: 3, report_id: 3, task_id: 11, task_title: task.title, report_date: '2026-01-20', validation_status: 'approved',
      quantity_done: 70, quantity_failed: 0, resources: [{ resource_type: 'material', name: 'Cement', quantity: 8, unit: 'bags', hours: 4 }],
      photos: [], files: [] },
  ];
  const pool = {
    async query(sql) {
      if (sql.includes('SELECT w.id, w.title')) return { rows: [task] };
      if (sql.includes('SELECT s.id, s.task_id')) return { rows: [] };
      if (sql.includes('SELECT p.id, p.task_id')) return { rows: reports };
      if (sql.includes('COUNT(*) FILTER')) return { rows: [{ approved: 3, pending: 0, rejected: 0 }] };
      if (sql.includes('FROM work_center_checklists')) return { rows: [] };
      if (sql.includes('FROM rework_items')) return { rows: [] };
      if (sql.includes('SELECT v.id, v.kind')) return { rows: [] };
      if (sql.includes('FROM planned_resources')) return { rows: [] };
      if (sql.includes('FROM card_attachments a JOIN workspace_work_center')) return { rows: [] };
      if (sql.includes('FROM card_attachments')) return { rows: [] };
      if (sql.includes('SELECT id FROM activity_verifications')) return { rows: [] };
      throw new Error(`Unexpected report query: ${sql}`);
    },
  };
  const report = await buildActivityReport(pool, {
    activity: {
      id: 7, project_id: 2, title: 'Bridge deck', side: 'Contractor', activity_type: 'quantity',
      planned_quantity: 100, unit: 'm3', start_date: '2026-01-01', end_date: '2026-02-01',
      status: 'in_progress', progress_pct: 90, certified_progress_pct: 0,
    },
    asOfDate: '2026-01-15',
    period: { from: '2026-01-08', to: '2026-01-15' },
  });

  assert.equal(report.quantities.claimed, 30);
  assert.equal(report.progress.claimed_pct, 30);
  assert.equal(report.as_of_date, '2026-01-15');
  assert.deepEqual(report.period, { from: '2026-01-08', to: '2026-01-15' });
  assert.deepEqual(report.daily_log.map((entry) => [entry.date, entry.quantity, entry.task_title]), [
    ['2026-01-05', 10, 'Concrete pour'],
    ['2026-01-10', 20, 'Concrete pour'],
  ]);
  assert.equal(report.resources.rows[0].period_used_quantity, 3);
  assert.equal(report.resources.rows[0].period_used_hours, 2);
  assert.equal(report.resources.rows[0].used_quantity, 7);
  assert.equal(report.resources.rows[0].used_hours, 3);
  assert.equal(report.activity.report_mode, 'system');
  assert.deepEqual(report.photos.map(({ report_id, submitted_at, task_title, file_name }) =>
    [report_id, submitted_at, task_title, file_name]), [
    [2, '2026-01-10T12:00:00Z', 'Concrete pour', 'Pour.jpg'],
  ]);
  assert.deepEqual(report.delays, [{
    date: '2026-01-10', cause: 'weather', days: 1, text: 'Rain', task_title: 'Concrete pour',
  }]);
  assert.deepEqual(report.safety, [{ date: '2026-01-10', note: 'PPE checked' }]);
  assert.equal(report.tasks[0].report_mode, 'system');
});

test('activity report rolls task events up without counting unapproved progress', async () => {
  const task = {
    id: 21, title: 'Formwork', status: 'in_progress', weight_pct: 100,
    target_quantity: 10, progress_pct: 0, activity_type: 'quantity', effective_report_mode: 'system',
  };
  const reports = [
    { id: 1, report_id: 1, task_id: 21, task_title: task.title, report_date: '2026-03-10', validation_status: 'approved',
      quantity_done: 2, site_events: [
        { type: 'delay', cause: 'weather', details: 'Covered the work area.' },
        { type: 'incident', details: 'Worker slipped; first aid was given.' },
        { type: 'delivery', material: 'Cement', quantity: 20, unit: 'bags' },
        { type: 'instruction', details: 'Use an extra support row.', issued_by: 'Consultant' },
      ], photos: [], files: [], resources: [] },
    { id: 2, report_id: 2, task_id: 21, task_title: task.title, report_date: '2026-03-11', validation_status: 'pending',
      quantity_done: 5, site_events: [{ type: 'incident', details: 'Near miss at the scaffold.' }],
      photos: [], files: [], resources: [] },
    { id: 3, report_id: 3, task_id: 21, task_title: task.title, report_date: '2026-03-12', validation_status: 'rejected',
      quantity_done: 3, site_events: [{ type: 'incident', details: 'Reported incident pending correction.' }],
      photos: [], files: [], resources: [] },
  ];
  const pool = {
    async query(sql) {
      if (sql.includes('SELECT w.id, w.title')) return { rows: [task] };
      if (sql.includes('SELECT s.id, s.task_id')) return { rows: [] };
      if (sql.includes('SELECT p.id, p.task_id')) return { rows: reports };
      if (sql.includes('COUNT(*) FILTER')) return { rows: [{ approved: 1, pending: 1, rejected: 1 }] };
      if (sql.includes('FROM work_center_checklists')) return { rows: [] };
      if (sql.includes('FROM rework_items')) return { rows: [] };
      if (sql.includes('SELECT v.id, v.kind')) return { rows: [] };
      if (sql.includes('FROM planned_resources')) return { rows: [] };
      if (sql.includes('FROM card_attachments a JOIN workspace_work_center')) return { rows: [] };
      if (sql.includes('FROM card_attachments')) return { rows: [] };
      if (sql.includes('SELECT id FROM activity_verifications')) return { rows: [] };
      throw new Error(`Unexpected report query: ${sql}`);
    },
  };
  const report = await buildActivityReport(pool, {
    activity: {
      id: 8, project_id: 2, title: 'Concrete work', side: 'Contractor', activity_type: 'quantity',
      report_mode: 'pdf',
      planned_quantity: 10, unit: 'm3', start_date: '2026-03-01', end_date: '2026-04-01',
      status: 'in_progress', progress_pct: 0, certified_progress_pct: 0,
    },
    asOfDate: '2026-03-31',
    period: { from: '2026-03-01', to: '2026-03-31' },
  });

  assert.equal(report.activity.report_mode, 'pdf');
  assert.equal(report.quantities.claimed, 2);
  assert.equal(report.daily_log.length, 1);
  assert.equal(report.delays.length, 1);
  assert.deepEqual(report.deliveries.map(({ material, quantity, unit, task_title }) =>
    [material, quantity, unit, task_title]), [['Cement', 20, 'bags', 'Formwork']]);
  assert.deepEqual(report.instructions.map(({ details, issued_by, task_title }) =>
    [details, issued_by, task_title]), [['Use an extra support row.', 'Consultant', 'Formwork']]);
  assert.deepEqual(report.safety.filter((event) => event.kind === 'incident')
    .map(({ status, task_title }) => [status, task_title]), [
    ['approved', 'Formwork'], ['pending', 'Formwork'], ['rejected', 'Formwork'],
  ]);
});
