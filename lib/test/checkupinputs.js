'use strict';
// lib/test/checkupinputs.js — the SEC-05 scorer input mapping (lib/ops/CheckupInputs.js). This pins the load-bearing
// translation from live signals to Posture.score inputs: a mis-keyed field (everRestored reading the wrong signal,
// engine.current inverted, tls.applies dropped) would silently score every install wrong, and the route test alone
// cannot catch it because Posture.score only ever sees pre-shaped inputs. Each assertion checks one field maps from
// the signal it claims. Pure, fast, no I/O.
//
// Run:  node lib/test/checkupinputs.js

const CheckupInputs = require('../ops/CheckupInputs');
const Posture = require('../ops/Posture');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// A fully-populated synthetic context with deliberately DISTINCT values per field, so a swapped mapping is visible.
const ctx = {
	exposure: { reachable: { loopbackOnly: true } },
	authEnabled: true,
	webauthnCount: 2,
	autoLockMinutes: 15,
	vaults: [{ hasBackup: true }, { hasBackup: false }, { hasBackup: false }],
	backupVerifiedCount: 1,
	findings: [{ check: 'engine_version', level: 'warn' }, { check: 'tamper', level: 'error' }, { check: 'x', level: 'warn' }],
	tlsApplies: true,
	tlsDaysToExpiry: 30,
};
const out = CheckupInputs.buildCheckupInputs(ctx);

ok('exposure is passed straight through', out.exposure === ctx.exposure);
ok('auth.enabled maps from authEnabled', out.auth.enabled === true);
ok('auth.webauthn is true when webauthnCount > 0', out.auth.webauthn === true);
ok('auth.webauthn is false when webauthnCount is 0', CheckupInputs.buildCheckupInputs({ webauthnCount: 0 }).auth.webauthn === false);
ok('autoLockMinutes passes through as a number', out.autoLockMinutes === 15);
ok('vaultCount is the number of vaults', out.vaultCount === 3);
ok('backup.anyConfigured is true when any vault has a backup', out.backup.anyConfigured === true);
ok('backup.anyConfigured is false when no vault has a backup', CheckupInputs.buildCheckupInputs({ vaults: [{ hasBackup: false }] }).backup.anyConfigured === false);
ok('backup.everRestored is true when backupVerifiedCount > 0', out.backup.everRestored === true);
ok('backup.everRestored is false when backupVerifiedCount is 0', CheckupInputs.buildCheckupInputs({ backupVerifiedCount: 0 }).backup.everRestored === false);
ok('engine.current is FALSE when an engine_version finding is present', out.engine.current === false);
ok('engine.current is TRUE with no engine_version finding', CheckupInputs.buildCheckupInputs({ findings: [] }).engine.current === true);
ok('engine.known is TRUE unless an engine error finding is present', out.engine.known === true);
ok('engine.known is FALSE on an engine error finding', CheckupInputs.buildCheckupInputs({ findings: [{ check: 'engine', level: 'error' }] }).engine.known === false);
ok('tls.applies maps from tlsApplies', out.tls.applies === true);
ok('tls.daysToExpiry passes through', out.tls.daysToExpiry === 30);
ok('tls.daysToExpiry defaults to null', CheckupInputs.buildCheckupInputs({ tlsApplies: true }).tls.daysToExpiry === null);
ok('selfCheck.errors counts only error findings', out.selfCheck.errors === 1);
ok('selfCheck.warnings counts only warn findings', out.selfCheck.warnings === 2);

// Robustness: an empty/garbage context never throws and yields sane zeros.
let threw = false;
let empty;
try { empty = CheckupInputs.buildCheckupInputs(); CheckupInputs.buildCheckupInputs({ vaults: 'x', findings: 7 }); } catch (_) { threw = true; }
ok('an empty/garbage context never throws', threw === false);
ok('an empty context yields vaultCount 0 and no counts', empty.vaultCount === 0 && empty.selfCheck.errors === 0 && empty.selfCheck.warnings === 0);

// The shape must be exactly what the pure scorer consumes — feed it through and confirm a valid score comes back.
const scored = Posture.score(out);
ok('the assembled inputs produce a valid 0–100 posture score', scored && typeof scored.score === 'number' && scored.score >= 0 && scored.score <= 100);
ok('the assembled inputs produce a grade and a fixes array', scored && typeof scored.grade === 'string' && Array.isArray(scored.fixes));

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL CHECKUP-INPUTS CHECKS PASSED');
