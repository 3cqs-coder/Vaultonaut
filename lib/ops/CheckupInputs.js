'use strict';
// lib/ops/CheckupInputs.js — pure assembly of the SEC-05 posture scorer's inputs from the gathered live context.
// Extracted from the /api/security/checkup route so the load-bearing field mapping (which live signal feeds which
// scorer input) is unit-testable in isolation and lives in ONE place. A mis-keyed field here — backup.everRestored
// reading the wrong signal, engine.current inverted — would silently score every install wrong, and the route alone
// could never catch it because Posture.score only ever sees pre-shaped inputs. Keeping this pure (a transform of
// already-resolved primitives, no I/O, no Node-only built-ins) makes it trivially testable with a synthetic context.
//
// The caller resolves each primitive from its own single source first (e.g. the auto-lock default stays owned by
// Vault.effectiveAutoLockMinutes, computed in the route and passed in here), so this module introduces no new source
// of truth and no dependency on the webserver or the vault layer.
//
//   ctx = {
//     exposure,              // the Exposure.build() summary (passed straight through to the scorer)
//     authEnabled,           // bool — a web login password is set
//     webauthnCount,         // number — enrolled passkeys/sign-in keys
//     autoLockMinutes,       // number — the effective idle auto-lock (already resolved from its single source)
//     vaults,                // [ { hasBackup } ] — the known vaults' backup-configured flag
//     backupVerifiedCount,   // number — how many vaults have ever had a verified/test restore
//     findings,              // [ { check, level } ] — the boot self-check findings (engine currency + error/warn counts)
//     tlsApplies,            // bool — an exposed HTTPS listener (so the TLS check applies)
//     tlsDaysToExpiry,       // number|null — days until the interface cert expires (null = not probed / unknown)
//   }
function buildCheckupInputs(ctx) {
	ctx = ctx || {};
	var vaults = Array.isArray(ctx.vaults) ? ctx.vaults : [];
	var findings = Array.isArray(ctx.findings) ? ctx.findings : [];
	return {
		exposure: ctx.exposure,
		auth: { enabled: !!ctx.authEnabled, webauthn: Number(ctx.webauthnCount) > 0 },
		autoLockMinutes: Number(ctx.autoLockMinutes) || 0,
		vaultCount: vaults.length,
		backup: {
			anyConfigured: vaults.some(function (v) { return !!(v && v.hasBackup); }),
			// A backup is only "real" once seen to restore. NOTE: this is currently scored across the whole install (any
			// one vault that has ever test-restored satisfies it), not per vault — a known, deliberate simplification.
			everRestored: Number(ctx.backupVerifiedCount) > 0,
		},
		// Engine currency reuses the boot self-check's engine_version finding (single source), so the checkup and the
		// self-check can never disagree. `known` stays true unless the engine is genuinely absent (its own error).
		engine: {
			known: !findings.some(function (f) { return f && f.check === 'engine' && f.level === 'error'; }),
			current: !findings.some(function (f) { return f && f.check === 'engine_version'; }),
		},
		// TLS only applies to an exposed HTTPS listener; the self-signed cert is long-lived, so expiry is reported as
		// unknown (null → passes) unless the caller probed it.
		tls: { applies: !!ctx.tlsApplies, daysToExpiry: ctx.tlsDaysToExpiry == null ? null : Number(ctx.tlsDaysToExpiry) },
		selfCheck: {
			errors: findings.filter(function (f) { return f && f.level === 'error'; }).length,
			warnings: findings.filter(function (f) { return f && f.level === 'warn'; }).length,
		},
	};
}

module.exports = { buildCheckupInputs: buildCheckupInputs };
