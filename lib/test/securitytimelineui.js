'use strict';
// lib/test/securitytimelineui.js — SEC-01b Security Center timeline UI + i18n guard. The this-session timeline is
// rendered in app.js from /api/security/events, with all wording in the ONE shared catalog (ui-strings.js). This test
// pins three things with static analysis (the house style — no browser boot):
//   1. i18n COVERAGE — every SecurityState vocabulary type has a real event label (not the raw type token), so a new
//      event never shows as 'login.ok' on the timeline; and the detail resolver falls back cleanly ('unknown' -> '').
//   2. ACTION STRINGS — the clear/export/lockdown labels, confirmations, and status messages all exist in the catalog.
//   3. WIRING — the timeline DOM ids exist in index.ejs and app.js fetches /events, renders it, and wires the three
//      actions (clear, export with a client-side download, lockdown) — so the catalog strings are actually reachable.
// Pure: requires the shared modules and reads source text. No DOM, no network.
//
// Run:  node lib/test/securitytimelineui.js

const fs = require('fs');
const path = require('path');
const { TYPES } = require('../ops/SecurityState');
const VaultUIStrings = require('../webserver/public/shared/ui-strings'); // the module IS the VaultUIStrings object in node (root === module.exports)

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const EJS = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'views', 'index.ejs'), 'utf8');
const APP = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'js', 'app.js'), 'utf8');

// 1. i18n coverage: every vocabulary type resolves to a real label (not the fallback = the type token itself).
const missingLabel = Object.keys(TYPES).filter(t => VaultUIStrings.securityEventLabel(t) === t);
ok('every SecurityState event type has an i18n label' + (missingLabel.length ? ' — MISSING: ' + missingLabel.join(', ') : ''), missingLabel.length === 0);
ok('the detail resolver falls back cleanly ("unknown" and absent -> empty)', VaultUIStrings.securityEventDetail('unknown') === '' && VaultUIStrings.securityEventDetail('') === '' && VaultUIStrings.securityEventDetail(null) === '');
ok('a known detail resolves to a friendly phrase', VaultUIStrings.securityEventDetail('bad_password') === 'wrong password' && VaultUIStrings.securityEventDetail('door') === 'network door');

// 2. action + chrome strings exist in the catalog (text() returns the key itself on a miss).
const need = ['secTimelineTitle', 'secTimelineSub', 'secTimelineEmpty', 'secTimelineMore', 'secTimelineFail',
	'secClear', 'secExport', 'secClearConfirm', 'secCleared', 'secExportConfirm', 'secExported', 'secExportFail',
	'secLockdown', 'secLockdownAria', 'secLockdownConfirm', 'secLockdownDone', 'secLockdownFail'];
const missingStr = need.filter(k => VaultUIStrings.text(k) === k);
ok('every timeline action/chrome string is in the catalog' + (missingStr.length ? ' — MISSING: ' + missingStr.join(', ') : ''), missingStr.length === 0);

// 3a. DOM ids present in the pane.
for (const id of ['secTimeline', 'secTimelineEmpty', 'secTimelineMore', 'secTimelineClear', 'secTimelineExport', 'secTimelineSub', 'secLockdown']) {
	ok('index.ejs has #' + id, EJS.indexOf('id="' + id + '"') >= 0);
}

// 3b. app.js wiring: fetch, render, and the three actions.
ok('app.js fetches the events snapshot', APP.indexOf("api('/api/security/events')") >= 0);
ok('app.js has renderSecTimeline and calls it from renderSecurity', /function\s+renderSecTimeline\s*\(/.test(APP) && /renderSecTimeline\(r\[4\]/.test(APP));
ok('app.js wires Clear to POST /api/security/clear', APP.indexOf("api('/api/security/clear'") >= 0);
ok('app.js wires Export to POST /api/security/export and a client-side download', APP.indexOf("api('/api/security/export'") >= 0 && /function\s+secDownloadJson\s*\(/.test(APP));
ok('app.js wires Lockdown to POST /api/security/lockdown', APP.indexOf("api('/api/security/lockdown'") >= 0);
ok('the destructive actions confirm first (uiConfirm)', /secClearConfirm[\s\S]{0,200}uiConfirm|uiConfirm[\s\S]{0,200}secClearConfirm/.test(APP) && /uiConfirm[\s\S]{0,200}secLockdownConfirm/.test(APP));
ok('Clear and Lockdown use a danger confirmation', /secClearConfirm[\s\S]{0,160}danger:\s*true/.test(APP) && /secLockdownConfirm[\s\S]{0,160}danger:\s*true/.test(APP));

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-TIMELINE-UI (SEC-01b) CHECKS PASSED');
