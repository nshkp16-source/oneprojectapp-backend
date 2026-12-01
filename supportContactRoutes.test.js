import test from 'node:test';
import assert from 'node:assert/strict';
import { registerSupportContactRoute } from './supportContactRoutes.js';

function createRoute(deps) {
  let route;
  const app = { post: (...args) => { route = args; } };
  registerSupportContactRoute(app, deps);
  return route;
}

function createResponse() {
  return {
    statusCode: 200,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
}

const validBody = {
  name: 'Ada Lovelace',
  email: 'ada@example.com',
  role: 'Client Project Manager',
  topic: 'Something is not working',
  project: 'Bridge project',
  message: 'The project dashboard will not load.',
};

test('support contact emails the support inbox and sets the submitter as reply-to', async () => {
  let email;
  const limiter = () => {};
  const route = createRoute({
    transporter: { sendMail: async options => { email = options; } },
    limiter,
    from: 'verified-sender@example.com',
    to: 'support@example.com',
  });
  const res = createResponse();

  assert.equal(route[0], '/api/support/contact');
  assert.equal(route[1], limiter);
  await route[2]({ body: { ...validBody, name: '<Ada>' } }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.success, true);
  assert.equal(email.to, 'support@example.com');
  assert.deepEqual(email.replyTo, { name: '<Ada>', address: 'ada@example.com' });
  assert.match(email.html, /&lt;Ada&gt;/);
  assert.doesNotMatch(email.html, /<Ada>/);
  assert.match(email.text, /Bridge project/);
});

test('support contact rejects invalid fields and honeypot submissions without sending', async () => {
  let sendCount = 0;
  const route = createRoute({
    transporter: { sendMail: async () => { sendCount++; } },
    limiter: () => {},
    from: 'verified-sender@example.com',
    to: 'support@example.com',
  });
  const invalidBodies = [
    { ...validBody, email: 'not-an-email' },
    { ...validBody, message: 'Short' },
    { ...validBody, message: 'x'.repeat(5001) },
    { ...validBody, topic: 'Topic\r\nBcc: other@example.com' },
    { ...validBody, website: 'bot-filled-this' },
  ];

  for (const body of invalidBodies) {
    const res = createResponse();
    await route[2]({ body }, res);
    assert.equal(res.statusCode, 400);
    assert.ok(res.body.error);
  }
  assert.equal(sendCount, 0);
});

test('support contact reports mail provider failures to the caller', async () => {
  const errors = [];
  const route = createRoute({
    transporter: { sendMail: async () => { throw new Error('SendGrid unavailable'); } },
    limiter: () => {},
    from: 'verified-sender@example.com',
    to: 'support@example.com',
    logger: { error: (...args) => errors.push(args) },
  });
  const res = createResponse();

  await route[2]({ body: validBody }, res);

  assert.equal(res.statusCode, 502);
  assert.match(res.body.error, /could not send/i);
  assert.equal(errors.length, 1);
});
