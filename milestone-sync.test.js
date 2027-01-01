import test from 'node:test';
import assert from 'node:assert/strict';
import { syncMilestone } from './planningRoutes.js';

function fakeClient({ milestone, activities, openBreakdown = false, openRework = false }) {
  const statements = [];
  return {
    statements,
    async query(sql, params = []) {
      const statement = sql.replace(/\s+/g, ' ').trim();
      statements.push({ statement, params });
      if (statement.startsWith('SELECT id, project_id, quantity, progress_source')) return { rows: [milestone] };
      if (statement.startsWith('SELECT id, title, side, status')) return { rows: activities };
      if (statement.startsWith('SELECT id FROM milestone_breakdown_requests'))
        return { rows: openBreakdown ? [{ id: 8 }] : [] };
      if (statement.startsWith('SELECT DISTINCT ON (v.activity_id)')) return { rows: [] };
      if (statement.startsWith('SELECT 1 FROM rework_items')) return { rows: openRework ? [{ '?column?': 1 }] : [] };
      if (statement.startsWith('UPDATE milestones SET derived_progress_pct')) return { rows: [] };
      if (statement.startsWith('UPDATE milestone_progress_requests')) return { rows: [] };
      if (statement.startsWith('INSERT INTO milestone_activity_progress')) return { rows: [] };
      throw new Error(`Unexpected query: ${statement}`);
    },
  };
}

const drivingActivity = (id, weight, certified) => ({
  id, title: `Activity ${id}`, side: 'Contractor', status: 'completed',
  baseline_milestone_id: 1, additional_milestone_id: null, drives_milestone: true,
  milestone_weight_pct: weight, certified_progress_pct: certified,
});

test('sync completes a derived milestone when all driving work is fully certified', async () => {
  const client = fakeClient({
    milestone: {
      id: 1, project_id: 5, quantity: 100, progress_source: 'activities',
      activity_status: 'in_progress', completed_at: null, override_pct: null,
    },
    activities: [drivingActivity(10, 100, 100)],
  });

  const result = await syncMilestone(client, 'baseline', 1);
  assert.equal(result.progress_pct, 100);
  assert.equal(result.activity_status, 'completed');
  assert.ok(client.statements.some(({ statement }) => statement.startsWith('UPDATE milestone_progress_requests')));
  const update = client.statements.find(({ statement }) => statement.startsWith('UPDATE milestones SET derived_progress_pct'));
  assert.equal(update.params[4], 'completed');
  assert.equal(update.params[5], false);
});

test('sync reopens a completed milestone when new or reopened driving work is incomplete', async () => {
  const client = fakeClient({
    milestone: {
      id: 1, project_id: 5, quantity: 100, progress_source: 'activities',
      activity_status: 'completed', completed_at: '2026-12-01T00:00:00Z', override_pct: null,
    },
    activities: [drivingActivity(10, 50, 100), drivingActivity(11, 50, 0)],
  });

  const result = await syncMilestone(client, 'baseline', 1);
  assert.equal(result.progress_pct, 50);
  assert.equal(result.activity_status, 'in_progress');
  const update = client.statements.find(({ statement }) => statement.startsWith('UPDATE milestones SET derived_progress_pct'));
  assert.equal(update.params[4], 'in_progress');
  assert.equal(update.params[5], true);
});

test('sync keeps a milestone open after a consultant reopens previously certified activity', async () => {
  const client = fakeClient({
    milestone: {
      id: 1, project_id: 5, quantity: 100, progress_source: 'activities',
      activity_status: 'completed', completed_at: '2026-12-01T00:00:00Z', override_pct: null,
    },
    activities: [{ ...drivingActivity(10, 100, 99.99), status: 'ongoing' }],
  });

  const result = await syncMilestone(client, 'baseline', 1);
  assert.equal(result.progress_pct, 99.99);
  assert.equal(result.activity_status, 'in_progress');
  const update = client.statements.find(({ statement }) => statement.startsWith('UPDATE milestones SET derived_progress_pct'));
  assert.equal(update.params[4], 'in_progress');
  assert.equal(update.params[5], true);
});

test('sync does not complete a derived milestone while rework is open', async () => {
  const client = fakeClient({
    milestone: {
      id: 1, project_id: 5, quantity: 100, progress_source: 'activities',
      activity_status: 'in_progress', completed_at: null, override_pct: null,
    },
    activities: [drivingActivity(10, 100, 100)],
    openRework: true,
  });

  const result = await syncMilestone(client, 'baseline', 1);
  assert.equal(result.activity_status, 'in_progress');
  assert.equal(client.statements.some(({ statement }) => statement.startsWith('UPDATE milestone_progress_requests')), false);
});
