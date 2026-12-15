import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const source = fs.readFileSync(new URL('../frontend/language-switcher.js', import.meta.url), 'utf8');
const supportHtml = fs.readFileSync(new URL('../frontend/support_help.html', import.meta.url), 'utf8');
const translations = JSON.parse(fs.readFileSync(new URL('../frontend/translations.json', import.meta.url), 'utf8'));

test('shared language selector moves away from top navigation on compact screens', () => {
  assert.match(source, /@media \(max-width: 960px\)\s*\{\s*#langSwitch\s*\{\s*top: auto !important;\s*bottom: calc\(12px \+ env\(safe-area-inset-bottom, 0px\)\) !important;/);
});

test('Help & Support form and stamped-document card have French translations', () => {
  const keys = [
    '⚡ Quick Actions',
    '✉️ Contact OneProjectApp support',
    'Send us the details and our support team will reply to your email address.',
    'Full name',
    'What do you need help with?',
    'Your role',
    '(optional)',
    'e.g. Contractor Project Manager',
    'Describe what happened and what you expected to happen.',
    'Checking a stamped document',
    'Log In',
    'Contact Support',
    'Arret',
    'Leave this field empty',
    'Your message is sent securely to the OneProjectApp support team.',
    'Work Center',
    'Planning & Execution',
    'Document & Approval',
    'Control & Reports',
    'Communication & Meetings (Workspace)',
  ];

  for (const key of keys) {
    assert.ok(translations.French[key], `Missing French translation for: ${key}`);
  }
  assert.match(supportHtml, /data-i18n="⚡ Quick Actions"/);
  assert.match(supportHtml, /data-translate-placeholder="Describe what happened and what you expected to happen\."/);
  assert.match(supportHtml, /<option data-i18n="Creating a project account">/);
});
