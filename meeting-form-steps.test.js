import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import * as acorn from 'acorn';
import { JSDOM } from 'jsdom';

const html = fs.readFileSync(new URL('../frontend/dashboard.html', import.meta.url), 'utf8');
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(match => match[1]);
const helperNames = new Set(['setMeetingFieldError', 'clearMeetingFormErrors', 'setMeetingFormStep', 'validateMeetingForm',
  'validateCurrentMeetingStep', 'goToFirstMeetingError']);
const helperCode = scripts.map(script => {
  const ast = acorn.parse(script, { ecmaVersion: 'latest', sourceType: 'script' });
  return ast.body.filter(node => node.type === 'FunctionDeclaration' && helperNames.has(node.id.name))
    .map(node => script.slice(node.start, node.end)).join('\n');
}).join('\n');

function setup() {
  const dom = new JSDOM(`<!doctype html><body><form class="meeting-plan-form">
    <p id="meetingStepStatus"></p><button id="meetingStepBack"></button><button id="meetingStepNext"></button>
    <button id="savePlanMeetingBtn"></button><button id="previewMeetingBtn"></button>
    <section class="meeting-form-section">
      <select id="mType"><option value="">Select</option><option value="site">Site</option></select>
      <p class="meeting-field-error" id="mTypeError"></p>
      <input id="mTitle"><p class="meeting-field-error" id="mTitleError"></p>
      <div id="mPurpose"></div><p class="meeting-field-error" id="mPurposeError"></p>
      <input id="mChairperson"><p class="meeting-field-error" id="mChairpersonError"></p>
      <input id="mMinuteTaker"><p class="meeting-field-error" id="mMinuteTakerError"></p>
    </section>
    <section class="meeting-form-section">
      <input id="mDateTime"><p class="meeting-field-error" id="mDateTimeError"></p>
      <input id="mEndTime"><p class="meeting-field-error" id="mEndTimeError"></p>
      <input id="mTimeZone"><p class="meeting-field-error" id="mTimeZoneError"></p>
      <input id="mLocation"><p class="meeting-field-error" id="mLocationError"></p>
      <input id="mVirtualLink"><p class="meeting-field-error" id="mVirtualLinkError"></p>
      <select id="mRecurrence"><option value="">No repeat</option><option value="weekly">Weekly</option></select>
      <input id="mRecurrenceEnd"><p class="meeting-field-error" id="mRecurrenceEndError"></p>
    </section>
    <section class="meeting-form-section"><p class="meeting-field-error" id="mParticipantsError"></p></section>
    <section class="meeting-form-section"><p class="meeting-field-error" id="mAgendaError"></p></section>
    <section class="meeting-form-section"><input id="mAttachments" type="file"></section>
    <button data-meeting-step="0"></button><button data-meeting-step="1"></button>
    <button data-meeting-step="2"></button><button data-meeting-step="3"></button>
    <button data-meeting-step="4"></button>
  </form></body>`, { runScripts: 'outside-only' });
  const ctx = dom.getInternalVMContext();
  vm.runInContext(`
    let meetingFormStep = 0;
    let meetingFormIsEditing = false;
    let participantCount = 0;
    let agendaValid = false;
    const toasts = [];
    function t(value) { return value; }
    function meetingToast(message) { toasts.push(message); }
    function getMeetingParticipants() { return participantCount ? [{}] : []; }
    function readMeetingAgendaItems() { return agendaValid ? [{ title: 'Review', duration_minutes: 15 }] : []; }
    function meetingInputToInstant(value) { return value ? new Date(value + ':00Z') : null; }
  `, ctx);
  vm.runInContext(helperCode, ctx);
  return { dom, ctx, d: dom.window.document };
}

test('meeting wizard validates one section at a time, preserves fields, and exposes all edit steps', () => {
  const s = setup();
  const $ = id => s.d.getElementById(id);
  assert.equal(s.d.querySelectorAll('.meeting-form-section').length, 5);
  vm.runInContext('setMeetingFormStep(0)', s.ctx);
  assert.equal($('meetingStepStatus').textContent, 'Step 1 of 5');
  assert.equal(s.d.querySelectorAll('.meeting-form-section:not([hidden])').length, 1);
  assert.equal(vm.runInContext('validateCurrentMeetingStep()', s.ctx), false);
  assert.match($('mTitleError').textContent, /meeting title/);
  assert.equal($('mParticipantsError').textContent, '');

  $('mType').value = 'site';
  $('mTitle').value = 'Weekly progress';
  $('mPurpose').textContent = 'Review work and risks';
  $('mChairperson').value = 'Amina';
  $('mMinuteTaker').value = 'Beno';
  assert.equal(vm.runInContext('validateCurrentMeetingStep()', s.ctx), true);
  vm.runInContext('setMeetingFormStep(1)', s.ctx);
  assert.equal($('meetingStepStatus').textContent, 'Step 2 of 5');
  assert.equal($('mTitle').value, 'Weekly progress');
  assert.equal(vm.runInContext('validateCurrentMeetingStep()', s.ctx), false);
  assert.match($('mDateTimeError').textContent, /future start time/);

  $('mDateTime').value = '2099-01-01T10:00';
  $('mEndTime').value = '2099-01-01T11:00';
  $('mTimeZone').value = 'UTC';
  $('mLocation').value = 'Site office';
  assert.equal(vm.runInContext('validateCurrentMeetingStep()', s.ctx), true);
  vm.runInContext('setMeetingFormStep(2)', s.ctx);
  assert.equal(vm.runInContext('validateCurrentMeetingStep()', s.ctx), false);
  assert.match($('mParticipantsError').textContent, /at least one/);
  vm.runInContext('participantCount = 1', s.ctx);
  assert.equal(vm.runInContext('validateCurrentMeetingStep()', s.ctx), true);
  vm.runInContext('agendaValid = true; setMeetingFormStep(3)', s.ctx);
  assert.equal(vm.runInContext('validateCurrentMeetingStep()', s.ctx), true);
  vm.runInContext('setMeetingFormStep(4)', s.ctx);
  assert.equal($('meetingStepStatus').textContent, 'Step 5 of 5');
  assert.equal(s.d.querySelectorAll('.meeting-form-section:not([hidden])').length, 1);

  vm.runInContext('meetingFormIsEditing = true; setMeetingFormStep(1)', s.ctx);
  assert.equal($('meetingStepStatus').textContent, 'Step 2 of 5');
  assert.equal($('mTitle').value, 'Weekly progress');
});

test('meeting form renders step navigation with draft saving available independently', () => {
  assert.match(html, /id="meetingStepNext"/);
  assert.match(html, /id="meetingStepBack"/);
  assert.match(html, /id="saveMeetingDraftBtn"/);
  assert.match(html, /if \(validateCurrentMeetingStep\(\)\) setMeetingFormStep\(meetingFormStep \+ 1\)/);
  assert.match(html, /if \(!saveAsDraft && !validateMeetingForm\(\)\)/);
  assert.match(html, /data-meeting-step="4"/);
});
