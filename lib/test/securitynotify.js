'use strict';
// lib/test/securitynotify.js — SEC-01b notifications (M6) guard. The Security Center sends a best-effort, opt-in
// heads-up for a few high-stakes events through the SAME Notify path as the other alerts. This test pins:
//   1. PLUMBING — Notify registers one `security-alert` event; it is OFF unless notifications are enabled, ON by
//      default once they are; emit is non-blocking and skips cleanly when disabled; generic mode drops the specific
//      message (privacy-safe).
//   2. WIRING — index.js has the rate-limited secNotify, the failure-burst counter, and fires on the five wired
//      triggers (new off-box device, failure burst, API-token first use, network door opened, lockdown), all through
//      the single `security-alert` type.
// Pure: requires Notify and reads index.js source. No network, no server boot.
//
// Run:  node lib/test/securitynotify.js

const fs = require('fs');
const path = require('path');
const Notify = require('../notify/Notify');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const IDX = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8');

(async () => {
	// 1. plumbing
	ok('Notify registers the security-alert event', 'security-alert' in Notify.EVENTS);
	ok('security-alert is OFF unless notifications are enabled', Notify.eventEnabled(Notify.configFrom({}), 'security-alert') === false);
	ok('with notifications on, security-alert is ON by default', Notify.eventEnabled(Notify.configFrom({ notify: { enabled: true } }), 'security-alert') === true);
	ok('a per-event mute is honored', Notify.eventEnabled(Notify.configFrom({ notify: { enabled: true, events: { 'security-alert': false } } }), 'security-alert') === false);

	const r = await Notify.emit({ type: 'security-alert', message: 'x' }, {});
	ok('emit is best-effort and skips when disabled (never throws)', r && r.delivered === false && r.skipped === 'disabled');
	const p = Notify.payloadFor(Notify.configFrom({ notify: { enabled: true, generic: true } }), { type: 'security-alert', message: 'a specific detail' });
	ok('generic mode carries no specific message', String(p.message).indexOf('a specific detail') < 0);

	// 2. wiring
	ok('index.js defines the rate-limited secNotify', /function secNotify\(/.test(IDX) && /SEC_NOTIFY_WINDOW_MS/.test(IDX));
	ok('index.js defines the login-failure burst counter', /function bumpLoginFail\(/.test(IDX) && /LOGIN_FAIL_ALERT_AT/.test(IDX));
	ok('a new OFF-BOX device sign-in notifies (loopback never does)', /seenLoginTags/.test(IDX) && /secNotify\('login-new'/.test(IDX) && /tag !== 'local'/.test(IDX));
	ok('a sign-in failure burst notifies', /bumpLoginFail\(\)\) secNotify\('login-spray'/.test(IDX));
	ok('API-token first use notifies', /secNotify\('token-first'/.test(IDX));
	ok('opening the network door notifies', /secNotify\('exposure'/.test(IDX));
	ok('lockdown notifies', /secNotify\('lockdown'/.test(IDX));
	ok('every security notification goes through the one security-alert type', /Notify\.emit\(\{ type: 'security-alert'/.test(IDX));

	if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
	console.log('\nALL SECURITY-NOTIFY (SEC-01b M6) CHECKS PASSED');
})();
