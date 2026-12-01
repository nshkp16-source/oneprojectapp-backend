import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import rateLimit from 'express-rate-limit';
import { createServer } from 'node:http';
import { createRequestLimiters } from './requestProtection.js';

test('request limiter returns 429 after the configured request budget', async t => {
  const app = express();
  const { apiLimiter } = createRequestLimiters(rateLimit, { apiWindowMs: 60_000, apiMax: 1 });
  app.use(apiLimiter);
  app.get('/health', (_req, res) => res.json({ ok: true }));
  const server = createServer(app);

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));

  const url = `http://127.0.0.1:${server.address().port}/health`;
  assert.equal((await fetch(url)).status, 200);
  assert.equal((await fetch(url)).status, 429);
});

test('successful auth requests do not consume the failed-attempt budget', async t => {
  const app = express();
  const { authLimiter } = createRequestLimiters(rateLimit, { authWindowMs: 60_000, authMax: 1 });
  app.use(authLimiter);
  app.get('/auth/:status', (req, res) => res.sendStatus(Number(req.params.status)));
  const server = createServer(app);

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));

  const baseUrl = `http://127.0.0.1:${server.address().port}/auth`;
  assert.equal((await fetch(`${baseUrl}/200`)).status, 200);
  assert.equal((await fetch(`${baseUrl}/200`)).status, 200);
  assert.equal((await fetch(`${baseUrl}/401`)).status, 401);
  assert.equal((await fetch(`${baseUrl}/401`)).status, 429);
});

test('login limiter permits five failed attempts, then reports the remaining wait', async t => {
  const app = express();
  const { loginLimiter } = createRequestLimiters(rateLimit, {
    loginWindowMs: 60_000,
    loginMax: 5,
  });
  app.use(loginLimiter);
  app.post('/login', (req, res) => res.status(Number(req.query.status)).json({ success: false }));
  const server = createServer(app);

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));

  const baseUrl = `http://127.0.0.1:${server.address().port}/login?status=`;
  assert.equal((await fetch(`${baseUrl}200`, { method: 'POST' })).status, 200);
  assert.equal((await fetch(`${baseUrl}200`, { method: 'POST' })).status, 200);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.equal((await fetch(`${baseUrl}401`, { method: 'POST' })).status, 401);
  }
  const blocked = await fetch(`${baseUrl}401`, { method: 'POST' });
  const body = await blocked.json();

  assert.equal(blocked.status, 429);
  assert.ok(body.retryAfterSeconds > 0 && body.retryAfterSeconds <= 60);
  assert.equal(blocked.headers.get('retry-after'), String(body.retryAfterSeconds));
});
