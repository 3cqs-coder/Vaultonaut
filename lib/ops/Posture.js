'use strict';
// lib/ops/Posture.js — SEC-05, the Posture checkup: one deterministic 0–100 score and the top handful of concrete
// fixes, computed from the CURRENT state the app already knows (web-password/passkey, auto-lock, backup + last test
// restore, network exposure, read-link/token hygiene, engine currency, TLS, and boot integrity). It is the security
// pillar's "is my setup safe?" answer, the scored companion to the exposure summary's "what is reachable?".
//
// Design rules (match SelfCheck/Exposure/Redact):
//   • PURE + DETERMINISTIC. score(inputs) is a synchronous function of plain data: the same inputs always give the
//     same score and the same ordered fixes — no clock, no randomness, no I/O. The caller gathers the live inputs;
//     this only shapes and scores them, so it is trivially testable and never blocks.
//   • FAIR ACROSS SETUPS. A check that does not APPLY to this setup (e.g. passkeys when no web password is set, or a
//     backup test-restore when no backup is configured) is excluded from BOTH the numerator and denominator, so the
//     score is "% of the posture that applies to you, satisfied" — a loopback-only single user is not punished for
//     not running network features, and someone who exposes the app is scored on the controls that then matter.
//   • LANGUAGE-AGNOSTIC. Every check and fix is identified by a stable string CODE, never a prose sentence; the
//     interface localizes the title/explanation through the shared i18n catalog. Nothing here is in one language.
//   • PRIVACY-SAFE + NO SECRETS/PATHS/VAULT NAMES. Inputs are booleans, counts, and small numbers; the output carries
//     only codes, weights, and the current value a fix would change (never a secret, path, or vault name). It is NOT
//     a CVE dump — engine currency is one boolean check, not a vulnerability list.
//   • UNDO PATH. Each fix names the existing setting it changes (`action`) and, when that change is reversible,
//     carries `undo` with the value to restore, so the interface can offer a one-click undo against the SAME existing
//     endpoints — Phase 1 adds no new mutation surface and never auto-closes anything.

// The checks, in a single table so the score, the fix list, and the tests all read from ONE definition and cannot
// drift. Each: id, weight (relative importance; the applicable weights are what the score normalizes over),
// applies(inputs)->bool, pass(inputs)->bool, and the fix metadata (action/undo codes) used when it fails. The title
// and explanation are NOT here: the UI labels each fix by its `action` code through the shared catalog (the
// 'secFix_<action>' keys in ui-strings.js), so there is nothing to translate in this module.
const CHECKS = [
	// Sign-in: an exposed interface with no web password is the single worst state; on the loopback default no
	// password is the intended single-user experience and passes.
	{ id: 'web_password', weight: 20,
		applies: () => true,
		pass: (i) => !!i.auth.enabled || !!i.reachable.loopbackOnly,
		action: 'set_web_password', undoable: true },
	// Auto-lock: vaults should re-lock after idle so an unattended, unlocked session is bounded.
	{ id: 'auto_lock', weight: 12,
		applies: (i) => i.vaultCount > 0,
		pass: (i) => Number(i.autoLockMinutes) > 0,
		action: 'set_auto_lock', undoable: true, undoValue: (i) => Number(i.autoLockMinutes) || 0 },
	// Off-site backup configured for at least one vault — the data-safety floor.
	{ id: 'backup_configured', weight: 16,
		applies: (i) => i.vaultCount > 0,
		pass: (i) => !!i.backup.anyConfigured,
		action: 'configure_backup', undoable: false },
	// A backup is only real once it has been seen to restore. "Never restored" is a distinct, important gap.
	{ id: 'backup_restored', weight: 12,
		applies: (i) => !!i.backup.anyConfigured,
		pass: (i) => !!i.backup.everRestored,
		action: 'run_restore_drill', undoable: false },
	// Passkey / security key: the strongest sign-in. Only meaningful once a web password exists; optional, low weight.
	{ id: 'passkey', weight: 6,
		applies: (i) => !!i.auth.enabled,
		pass: (i) => !!i.auth.webauthn,
		action: 'enroll_passkey', undoable: true },
	// API-token hygiene: no legacy (unscoped/never-expiring), no never-expiring, no long-unused token.
	{ id: 'token_hygiene', weight: 8,
		applies: (i) => i.exposure.tokens.total > 0,
		pass: (i) => i.exposure.tokens.legacy === 0 && i.exposure.tokens.noExpiry === 0 && i.exposure.tokens.stale === 0 && i.exposure.tokens.expired === 0,
		action: 'review_tokens', undoable: false },
	// Read-link hygiene: no stale (old, no expiry) and no expired-but-still-listed links left lying around.
	{ id: 'share_hygiene', weight: 6,
		applies: (i) => i.exposure.shares.total > 0,
		pass: (i) => i.exposure.shares.stale === 0 && i.exposure.shares.expired === 0,
		action: 'review_shares', undoable: false },
	// Engine currency: the bundled crypt engine is at or newer than the tested pin (a staleness check, not a CVE list).
	{ id: 'engine_current', weight: 6,
		applies: (i) => i.engine.known,
		pass: (i) => !!i.engine.current,
		action: 'update_engine', undoable: false },
	// TLS validity for an exposed HTTPS listener: the certificate is not about to expire.
	{ id: 'tls_valid', weight: 6,
		applies: (i) => i.tls.applies,
		pass: (i) => i.tls.daysToExpiry == null || Number(i.tls.daysToExpiry) > 14,
		action: 'renew_tls', undoable: false },
	// Boot integrity: no hard self-check error (a tampered/modified install, missing engine, unwritable data dir, …).
	{ id: 'integrity', weight: 8,
		applies: () => true,
		pass: (i) => Number(i.selfCheck.errors) === 0,
		action: 'open_integrity', undoable: false },
];

// Normalize the raw gathered inputs into the exact shape the checks read, defending every field so a missing or
// garbage signal degrades to a safe default (treated as "not applicable" or "needs attention", never a throw).
function normalize(inputs) {
	inputs = inputs || {};
	const exp = inputs.exposure || {};
	const reach = exp.reachable || {};
	const tokens = (exp.tokens) || { total: 0, legacy: 0, noExpiry: 0, stale: 0, expired: 0 };
	const shares = (exp.shares) || { total: 0, stale: 0, expired: 0 };
	const auth = inputs.auth || {};
	const backup = inputs.backup || {};
	const engine = inputs.engine || {};
	const tls = inputs.tls || {};
	const selfCheck = inputs.selfCheck || {};
	return {
		reachable: { loopbackOnly: reach.loopbackOnly !== false ? !!reach.loopbackOnly : false, networkListener: !!reach.networkListener, door: reach.door || { open: false } },
		auth: { enabled: !!auth.enabled, webauthn: !!auth.webauthn },
		autoLockMinutes: Number(inputs.autoLockMinutes) || 0,
		vaultCount: Number(inputs.vaultCount) || 0,
		backup: { anyConfigured: !!backup.anyConfigured, everRestored: !!backup.everRestored },
		engine: { known: engine.known !== false, current: !!engine.current },
		tls: { applies: !!tls.applies, daysToExpiry: (tls.daysToExpiry == null ? null : Number(tls.daysToExpiry)) },
		selfCheck: { errors: Number(selfCheck.errors) || 0, warnings: Number(selfCheck.warnings) || 0 },
		exposure: { tokens: tokens, shares: shares },
	};
}

// Grade band from the numeric score — a stable code the UI localizes. Deterministic cutoffs.
function gradeFor(score) {
	if (score >= 90) return 'strong';
	if (score >= 75) return 'good';
	if (score >= 50) return 'fair';
	return 'weak';
}

// Score the posture. Returns:
//   { score (0–100 int), grade (code), checks: [ { id, weight, applies, pass } ], fixes: [ top-5 failing, by weight ] }
// `fixes` carries only codes + the current value an undo would restore — safe to return to the client and to localize.
function score(inputs) {
	const i = normalize(inputs);
	let applicableWeight = 0, satisfiedWeight = 0;
	const checks = [];
	const failing = [];
	for (const c of CHECKS) {
		let applies = false, pass = false;
		try { applies = !!c.applies(i); } catch (_) { applies = false; }
		if (applies) { try { pass = !!c.pass(i); } catch (_) { pass = false; } }
		checks.push({ id: c.id, weight: c.weight, applies, pass });
		if (!applies) continue;
		applicableWeight += c.weight;
		if (pass) satisfiedWeight += c.weight;
		else {
			let undo = null;
			if (c.undoable && typeof c.undoValue === 'function') { try { undo = { value: c.undoValue(i) }; } catch (_) { undo = null; } }
			failing.push({ id: c.id, weight: c.weight, action: c.action, undoable: !!c.undoable, undo });
		}
	}
	// Deterministic 0–100: the share of applicable weight that is satisfied. With nothing applicable (a brand-new
	// install with no vaults, loopback-only) the posture is a clean 100 — there is nothing yet to get wrong.
	const scoreVal = applicableWeight > 0 ? Math.round(100 * satisfiedWeight / applicableWeight) : 100;
	// Top fixes, worst first. Ties break by the check's table order (stable) so the list is fully deterministic.
	const order = new Map(CHECKS.map((c, idx) => [c.id, idx]));
	failing.sort((a, b) => (b.weight - a.weight) || (order.get(a.id) - order.get(b.id)));
	return { score: scoreVal, grade: gradeFor(scoreVal), checks, fixes: failing.slice(0, 5), fixCount: failing.length };
}

module.exports = { score, normalize, gradeFor, CHECKS };
