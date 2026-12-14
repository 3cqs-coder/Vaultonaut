'use strict';
// lib/test/securitywiring.js — SEC-01b event wiring guard. The Security Center's event ring (lib/ops/SecurityState.js)
// records with a FIXED vocabulary: an unknown type is a silent no-op and an unknown detail fails closed, so a typo in
// an emitter (recSec('login.faill', …)) would never throw — it would just quietly never appear on the timeline. This
// test is the backstop against that: it scans the webserver source for every fixed-literal recSec() call and asserts
// the (type, detail) pair is in the vocabulary, and it asserts the events we wired this milestone are actually present.
// Pure and fast: reads source text, constructs nothing, no I/O beyond one file read.
//
// Run:  node lib/test/securitywiring.js

const fs = require('fs');
const path = require('path');
const { TYPES } = require('../ops/SecurityState');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// The webserver emits directly via recSec(); the mobile router emits through the injected recordSecurity() hook with
// the SAME fixed-literal shape. Scan both so a typo in either is caught, and so pairing events (which live in the
// router) are checked just like the rest.
const SRC = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8')
	+ '\n' + fs.readFileSync(path.join(__dirname, '..', 'webserver', 'mobileRoutes.js'), 'utf8');

// The singleton and its guarded emitters exist.
ok('the SecurityState singleton is constructed once in the webserver', /\bconst\s+securityState\s*=\s*new\s+SecurityState\(/.test(SRC));
ok('the guarded recSec() emitter is defined', /function\s+recSec\s*\(/.test(SRC));
ok('token.use is deduped to first-use-per-process (noteTokenUse)', /function\s+noteTokenUse\s*\(/.test(SRC));
ok('serve/exposure share one mapper (recServe)', /function\s+recServe\s*\(/.test(SRC));

// Every fixed-literal recSec('type', 'detail') must be a valid pair in the vocabulary — the anti-typo guard.
const LITERAL = /(?:recSec|recordSecurity)\(\s*'([a-z][a-z.]*)'\s*,\s*'([a-z_]+)'/g;
let m, literalCount = 0, bad = [];
while ((m = LITERAL.exec(SRC))) {
	literalCount++;
	const type = m[1], detail = m[2];
	const def = TYPES[type];
	if (!def || def.details.indexOf(detail) < 0) bad.push(type + '/' + detail);
}
ok('the source has fixed-literal recSec() emitters to check', literalCount > 0);
ok('every fixed-literal recSec(type, detail) is a valid vocabulary pair' + (bad.length ? ' — INVALID: ' + bad.join(', ') : ''), bad.length === 0);

// The events wired in this milestone are present (as quoted type literals somewhere in the source). recServe emits
// serve.* / exposure.* via a ternary and noteTokenUse emits token.use, so this is a presence check, not a literal-pair
// check, for those.
const WIRED = [
	'login.ok', 'login.fail', 'login.blocked',
	'token.use', 'token.create', 'token.revoke',
	'session.revoke',
	'exposure.open', 'exposure.close',
	'serve.start', 'serve.stop',
	'relay.start', 'relay.stop',
	'onion.start', 'onion.stop',
	'checkup.run',
	'pair.ok', 'pair.fail', 'send.fail',
];
for (const t of WIRED) ok('wired this milestone: ' + t, SRC.indexOf("'" + t + "'") >= 0);

// Sanity: every WIRED type is itself a real vocabulary entry (so the list above cannot drift from SecurityState).
ok('every wired type is in the SecurityState vocabulary', WIRED.every(t => !!TYPES[t]));

// SEC-01b (spec §5.4): a decoy (duress) mount SUSPENDS recording and the matching unmount RESUMES it, both keyed on
// the server-only `redirected` flag, so neither the duress session nor the real timeline is exposed to a coercer.
ok('a decoy (redirected) mount suspends the Security Center', /r\.redirected[\s\S]{0,80}securityState\.suspend\(\)/.test(SRC));
ok('the matching decoy unmount resumes it', /r\.redirected[\s\S]{0,120}securityState\.resume\(\)/.test(SRC));

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-WIRING (SEC-01b) CHECKS PASSED');
