'use strict';
// lib/test/checkup.js — SEC-05 posture checkup. The scorer is PURE and DETERMINISTIC (lib/ops/Posture.score), so it
// is pinned with synthetic inputs: a perfect setup scores 100, each weakness lowers the score and surfaces a fix,
// non-applicable checks are excluded from the score (a loopback-only new install is a clean 100, not punished for not
// running network features), the top-five fixes are ordered worst-first and capped, every fix carries a localizable
// code + an undo value where reversible, the output leaks no secret/path/vault name, and garbage input never throws.
// No I/O, no engine, no network.
//
// Run:  node lib/test/checkup.js

const Posture = require('../ops/Posture');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// A fully-healthy, fully-exercised setup: every applicable check passes → 100.
const PERFECT = {
	auth: { enabled: true, webauthn: true },
	autoLockMinutes: 10,
	vaultCount: 3,
	backup: { anyConfigured: true, everRestored: true },
	engine: { known: true, current: true },
	tls: { applies: true, daysToExpiry: 300 },
	selfCheck: { errors: 0, warnings: 0 },
	exposure: {
		reachable: { loopbackOnly: false, networkListener: true, door: { open: false } },
		tokens: { total: 2, legacy: 0, noExpiry: 0, stale: 0, expired: 0 },
		shares: { total: 1, stale: 0, expired: 0 },
	},
};

function clone(o) { return JSON.parse(JSON.stringify(o)); }

// ── Perfect setup ──
{
	const r = Posture.score(PERFECT);
	ok('a fully-healthy setup scores 100', r.score === 100);
	ok('100 is graded strong', r.grade === 'strong');
	ok('no fixes when everything passes', r.fixes.length === 0 && r.fixCount === 0);
}

// ── Determinism: same inputs → identical result ──
{
	const a = JSON.stringify(Posture.score(PERFECT));
	const b = JSON.stringify(Posture.score(clone(PERFECT)));
	ok('the scorer is deterministic (same inputs → same output)', a === b);
}

// ── Loopback-only brand-new install: nothing applicable yet → clean 100, no password penalty ──
{
	const r = Posture.score({
		auth: { enabled: false, webauthn: false },
		autoLockMinutes: 0,
		vaultCount: 0,
		backup: {}, engine: { known: true, current: true }, tls: {}, selfCheck: { errors: 0 },
		exposure: { reachable: { loopbackOnly: true }, tokens: { total: 0 }, shares: { total: 0 } },
	});
	ok('loopback-only new install is not penalized for no password', r.checks.find(c => c.id === 'web_password').pass === true);
	ok('loopback-only new install scores high', r.score >= 90);
}

// ── Exposed with no password: the worst single state, and the top fix ──
{
	const inp = clone(PERFECT);
	inp.auth.enabled = false; inp.auth.webauthn = false;
	inp.exposure.reachable = { loopbackOnly: false, networkListener: true, door: { open: false } };
	const r = Posture.score(inp);
	ok('exposed + no password fails the web_password check', r.checks.find(c => c.id === 'web_password').pass === false);
	ok('web_password is the highest-weight fix, so it leads the list', r.fixes[0].id === 'web_password');
	ok('the web_password fix names the existing setting to change', r.fixes[0].action === 'set_web_password');
	ok('the score drops below strong', r.score < 90);
}

// ── Each weakness lowers the score and produces exactly its fix ──
function withoutOne(mutate) { const inp = clone(PERFECT); mutate(inp); return Posture.score(inp); }
{
	ok('no auto-lock → lower score + auto_lock fix', (() => { const r = withoutOne(i => i.autoLockMinutes = 0); return r.score < 100 && r.fixes.some(f => f.id === 'auto_lock'); })());
	ok('no backup → backup_configured fix (and backup_restored no longer applies)', (() => { const r = withoutOne(i => { i.backup.anyConfigured = false; i.backup.everRestored = false; }); return r.fixes.some(f => f.id === 'backup_configured') && r.checks.find(c => c.id === 'backup_restored').applies === false; })());
	ok('backup never restored → backup_restored fix', (() => { const r = withoutOne(i => i.backup.everRestored = false); return r.fixes.some(f => f.id === 'backup_restored'); })());
	ok('no passkey → passkey fix (applies only because a password is set)', (() => { const r = withoutOne(i => i.auth.webauthn = false); return r.fixes.some(f => f.id === 'passkey'); })());
	ok('legacy token → token_hygiene fix', (() => { const r = withoutOne(i => i.exposure.tokens.legacy = 1); return r.fixes.some(f => f.id === 'token_hygiene'); })());
	ok('stale share → share_hygiene fix', (() => { const r = withoutOne(i => i.exposure.shares.stale = 1); return r.fixes.some(f => f.id === 'share_hygiene'); })());
	ok('old engine → engine_current fix', (() => { const r = withoutOne(i => i.engine.current = false); return r.fixes.some(f => f.id === 'engine_current'); })());
	ok('expiring TLS → tls_valid fix', (() => { const r = withoutOne(i => i.tls.daysToExpiry = 3); return r.fixes.some(f => f.id === 'tls_valid'); })());
	ok('valid-but-far TLS passes', withoutOne(i => i.tls.daysToExpiry = 90).checks.find(c => c.id === 'tls_valid').pass === true);
	ok('integrity error → integrity fix', (() => { const r = withoutOne(i => i.selfCheck.errors = 2); return r.fixes.some(f => f.id === 'integrity'); })());
}

// ── Top-five cap and worst-first ordering ──
{
	// Break everything at once.
	const r = Posture.score({
		auth: { enabled: false, webauthn: false },
		autoLockMinutes: 0, vaultCount: 3,
		backup: { anyConfigured: false, everRestored: false },
		engine: { known: true, current: false },
		tls: { applies: true, daysToExpiry: 1 },
		selfCheck: { errors: 1 },
		exposure: { reachable: { loopbackOnly: false, networkListener: true, door: { open: true } }, tokens: { total: 2, legacy: 1, noExpiry: 1, stale: 1, expired: 0 }, shares: { total: 2, stale: 1, expired: 1 } },
	});
	ok('a broken setup scores low', r.score < 40);
	ok('fixCount reports the full count while fixes is capped at five', r.fixCount > 5 && r.fixes.length === 5);
	ok('fixes are ordered worst-first (non-increasing weight)', r.fixes.every((f, idx) => idx === 0 || r.fixes[idx - 1].weight >= f.weight));
}

// ── Undo path: a reversible fix carries the value to restore; an additive one does not ──
{
	const r = withoutOne(i => i.autoLockMinutes = 0);
	const autoFix = r.fixes.find(f => f.id === 'auto_lock');
	ok('the auto_lock fix is marked undoable with a value to restore', autoFix.undoable === true && autoFix.undo && typeof autoFix.undo.value === 'number');
	const r2 = withoutOne(i => i.backup.anyConfigured = false);
	const bkFix = r2.fixes.find(f => f.id === 'backup_configured');
	ok('an additive fix (configure backup) is not falsely marked undoable', bkFix.undoable === false);
}

// ── Privacy: the whole output is codes/weights/numbers — no string that looks like a path, secret, or vault name ──
{
	const r = Posture.score(PERFECT);
	const json = JSON.stringify(r);
	ok('output contains no filesystem path', !/\/(Users|home|var|etc)\//.test(json) && !/[A-Za-z]:\\\\/.test(json));
	ok('output exposes only known fix fields', Posture.score({ auth: { enabled: false }, exposure: { reachable: {} } }).fixes.every(f => Object.keys(f).every(k => ['id', 'weight', 'action', 'undoable', 'undo'].includes(k))));
}

// ── Determinism of grade bands ──
ok('grade bands are stable', Posture.gradeFor(95) === 'strong' && Posture.gradeFor(80) === 'good' && Posture.gradeFor(60) === 'fair' && Posture.gradeFor(10) === 'weak');

// ── Resilience: garbage/empty input never throws ──
{
	let threw = false;
	try { Posture.score(); Posture.score(null); Posture.score({ exposure: null, auth: null, backup: null, tls: 'x', selfCheck: 7 }); } catch (_) { threw = true; }
	ok('garbage/empty input never throws', threw === false);
	ok('empty input yields a valid 0–100 score', (() => { const s = Posture.score({}).score; return s >= 0 && s <= 100; })());
}

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL POSTURE-CHECKUP CHECKS PASSED');
