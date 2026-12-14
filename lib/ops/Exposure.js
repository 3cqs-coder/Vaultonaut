'use strict';
// lib/ops/Exposure.js — SEC-01, the Exposure summary: a single, CURRENT-STATE answer to "what is reachable right
// now?" It is deliberately NOT an event log and writes nothing to disk — the personal product is strictly no-trace,
// so there is no ring buffer, no timeline, and no persistent security record here (that stays deferred, operator-
// edition only). This module is the ONE place that shapes the raw live signals into the summary, so the always-visible
// Overview card (fed cheaply from the existing state poll) and the on-demand /api/security/exposure route render the
// SAME structure from the SAME code — more signals or fewer, never a second shaping that could drift.
//
// Design rules (match SelfCheck/Redact/the rest of the tool):
//   • PURE + NON-THROWING. build(signals) is a synchronous transform of plain data — no I/O, no Node-only built-ins —
//     so it is trivially testable with synthetic signals and safe to call on the hot poll path. Every field is
//     defended against a missing/garbage signal (a wedged subsystem that returned nothing degrades to "unknown/none",
//     never a throw).
//   • CURRENT-STATE ONLY. It reports what is true at the instant it is called. No history, no counts-over-time.
//   • PRIVACY-SAFE. No raw IP, no vault name/path, no file name or content — only aggregate counts, current flags, and
//     the SHORT opaque ids the subsystems already assign (a share sid, a token id). The caller still scrubs the whole
//     structure through the shared Redact.scrub as a backstop before it leaves the process.
//   • LANGUAGE-AGNOSTIC. It returns structured data and stable string KEYS (e.g. reason codes), never a prose
//     sentence — the interface localizes those keys through the shared i18n catalog, so there is nothing to translate
//     here and nothing hardcoded in one language.

// Staleness thresholds (days). A share/token/pairing past these reads as "stale" — a current-state hint that it may be
// forgotten, not an event. Chosen generous so ordinary active use never trips them; tunable in one place.
var STALE_SHARE_DAYS = 90;      // a read link with no expiry, this old, is worth reviewing
var STALE_TOKEN_DAYS = 90;      // an API token unused (or, if never used, created) this long ago
var OLD_PAIRING_DAYS = 60;      // a device/session not seen in this long

var DAY_MS = 24 * 60 * 60 * 1000;

// The COMPLETE set of highlight reason codes build() can emit, and which of them are REACHABILITY signals (the app is
// reachable / serving outward) as opposed to loose-credential hygiene (old links, tokens, sign-ins). This is the ONE
// source of that classification: build() stamps each highlight with `reach` from REACHABLE_CODES, and every interface
// (the Overview Security tile and the full Security card) reads that stamp — the frontend keeps NO copy of its own,
// which is what used to drift. The drift guard (lib/test/exposureui.js) pins every code here to a localized frontend
// label and keeps this list in step with the pushes inside build(), so adding a highlight without a label fails CI.
var HIGHLIGHT_CODES = ['exposed_no_password', 'network_listener_open', 'phone_door_open', 'serving_wan', 'serving_relay', 'serving_onion', 'serving_lan', 'relay_hub_running', 'stale_shares', 'legacy_tokens', 'tokens_no_expiry', 'stale_tokens', 'old_sessions'];
var REACHABLE_CODES = ['exposed_no_password', 'network_listener_open', 'phone_door_open', 'serving_wan', 'serving_relay', 'serving_onion', 'serving_lan', 'relay_hub_running'];
var REACHABLE_SET = REACHABLE_CODES.reduce(function (m, c) { m[c] = true; return m; }, {});
// The critical tier: a highlight meaning the UI is reachable from the network with NO password set. It must never read
// as routine hygiene, so it sits above the reachable (warn) tier in its own severity. Single-sourced here, like the
// reachable set, so the interface never re-derives a code's severity from the code string.
var CRITICAL_CODES = ['exposed_no_password'];
var CRITICAL_SET = CRITICAL_CODES.reduce(function (m, c) { m[c] = true; return m; }, {});
// A highlight's severity, from the two sets above: 'bad' = critical, 'warn' = reachable from the network, 'info' =
// local hygiene only. The frontend tints its severity dot straight from h.sev and never matches on a code again.
function severityOf(code) { return CRITICAL_SET[code] ? 'bad' : (REACHABLE_SET[code] ? 'warn' : 'info'); }

// Whole days between two epoch-ms instants (>= 0; null when either is missing/unparseable). Kept tiny and defensive so
// a bad timestamp never throws into the summary.
function ageDays(fromMs, nowMs) {
	var t = Number(fromMs);
	if (!isFinite(t) || t <= 0) return null;
	var d = Math.floor((nowMs - t) / DAY_MS);
	return d >= 0 ? d : 0;
}
function toMs(v) {
	if (v == null) return NaN;
	if (typeof v === 'number') return v;
	var t = Date.parse(String(v)); // ISO string or epoch-string; NaN if unparseable
	return isFinite(t) ? t : NaN;
}
function arr(v) { return Array.isArray(v) ? v : []; }

// Build the exposure summary from whatever live signals the caller gathered. EVERY signal is optional: the cheap poll
// path passes the handful it already has in memory, the on-demand route passes the fuller set (shares, tokens,
// sessions). A signal that is absent simply contributes "none/unknown" rather than a wrong zero where that matters.
//   signals = {
//     now,                 // epoch ms (injected for deterministic tests; defaults to Date.now())
//     exposed,             // bool — the live UI listener is bound to a network address (not loopback)
//     door,                // { open, port } — the on-demand network door
//     secure,              // bool — the live listener is HTTPS
//     authEnabled,         // bool — a web login password is set
//     serves,              // [ { kind:'vault'|'store', bind:'lan'|'wan'|'relay'|'onion'|'127.0.0.1', readOnly } ]
//     relayHubRunning,     // bool — this machine runs a relay hub for other nodes
//     vaults,              // [ { hasBackup, mounted } ] — to count vaults with no off-site backup configured
//     shares,              // [ { sid, createdAt, exp, revoked, expired } ] — read links across all vaults
//     tokens,              // [ { id, createdAt, expiresAt, lastUsedAt, scope, legacy } ] — API tokens
//     sessions,            // [ { sid, createdAt, lastSeenAt } ] — active browser/device sessions (populated once SEC-03 lands)
//   }
function build(signals) {
	signals = signals || {};
	var now = Number(signals.now) || Date.now();

	// ── Reach: how the running app is reachable right now ──
	var exposed = !!signals.exposed;
	var door = signals.door && signals.door.open ? { open: true, port: Number(signals.door.port) || null } : { open: false, port: null };
	var reachable = {
		networkListener: exposed,                       // the main UI is bound to a network address
		door: door,                                     // the on-demand phone door
		loopbackOnly: !exposed && !door.open,           // the safe default: this computer only
		secure: signals.secure == null ? null : !!signals.secure,
		authEnabled: signals.authEnabled == null ? null : !!signals.authEnabled,
	};

	// ── Serves: vault/store nodes this process is currently serving, by reach kind ──
	var byKind = { vault: 0, store: 0, lan: 0, wan: 0, relay: 0, onion: 0, loopback: 0, readOnly: 0 };
	var serveItems = [];
	arr(signals.serves).forEach(function (s) {
		if (!s) return;
		var kind = (s.kind === 'store') ? 'store' : 'vault';
		byKind[kind]++;
		var bind = String(s.bind || '').toLowerCase();
		if (bind === 'lan') byKind.lan++;
		else if (bind === 'wan') byKind.wan++;
		else if (bind === 'relay') byKind.relay++;
		else if (bind === 'onion') byKind.onion++;
		else byKind.loopback++;
		if (s.readOnly) byKind.readOnly++;
		serveItems.push({ kind: kind, bind: bind || 'loopback', readOnly: !!s.readOnly });
	});
	var serves = { total: serveItems.length, byKind: byKind, items: serveItems, relayHubRunning: !!signals.relayHubRunning };

	// ── Vaults with no off-site backup configured (a data-safety exposure, not a reachability one) ──
	var vaultsList = arr(signals.vaults);
	var vaultsWithoutBackup = vaultsList.reduce(function (n, v) { return n + (v && v.hasBackup ? 0 : 1); }, 0);

	// ── Read links (shares) across all vaults: active vs. expired/revoked, and stale (old, no expiry) ──
	var shareItems = [];
	var shareActive = 0, shareStale = 0, shareExpired = 0;
	arr(signals.shares).forEach(function (s) {
		if (!s) return;
		var expired = !!s.expired || (s.exp != null && now > Number(s.exp));
		var revoked = !!s.revoked;
		var age = ageDays(toMs(s.createdAt), now);
		var stale = !revoked && !expired && s.exp == null && age != null && age >= STALE_SHARE_DAYS;
		if (expired) shareExpired++;
		if (!revoked && !expired) shareActive++;
		if (stale) shareStale++;
		shareItems.push({ sid: s.sid || null, ageDays: age, expired: expired, revoked: revoked, stale: stale, hasExpiry: s.exp != null });
	});
	var shares = { total: shareItems.length, active: shareActive, expired: shareExpired, stale: shareStale, items: shareItems };

	// ── API tokens: age, legacy (no scope/expiry), never-expiring, and unused-a-long-time ──
	var tokenItems = [];
	var tokLegacy = 0, tokNoExpiry = 0, tokStale = 0, tokExpired = 0;
	arr(signals.tokens).forEach(function (t) {
		if (!t) return;
		var legacy = !!t.legacy || (!t.scope && !t.expiresAt && !t.lastUsedAt); // an old token minted before scopes/expiry
		var expMs = toMs(t.expiresAt);
		var expired = isFinite(expMs) && now > expMs;
		var noExpiry = !isFinite(expMs);
		// "stale" = not used in a long time; if never used, judge by creation age instead.
		var lastMs = toMs(t.lastUsedAt);
		var refAge = ageDays(isFinite(lastMs) ? lastMs : toMs(t.createdAt), now);
		var stale = !expired && refAge != null && refAge >= STALE_TOKEN_DAYS;
		if (legacy) tokLegacy++;
		if (noExpiry) tokNoExpiry++;
		if (expired) tokExpired++;
		if (stale) tokStale++;
		tokenItems.push({ id: t.id || null, scope: t.scope || null, legacy: legacy, ageDays: ageDays(toMs(t.createdAt), now), lastUsedDays: isFinite(lastMs) ? ageDays(lastMs, now) : null, expired: expired, noExpiry: noExpiry, stale: stale });
	});
	var tokens = { total: tokenItems.length, legacy: tokLegacy, noExpiry: tokNoExpiry, expired: tokExpired, stale: tokStale, items: tokenItems };

	// ── Device/browser sessions (populated once SEC-03's session registry lands; empty-safe until then) ──
	var sessItems = [];
	var sessOld = 0;
	arr(signals.sessions).forEach(function (s) {
		if (!s) return;
		var seen = ageDays(toMs(s.lastSeenAt), now);
		var old = seen != null && seen >= OLD_PAIRING_DAYS;
		if (old) sessOld++;
		sessItems.push({ sid: s.sid || null, ageDays: ageDays(toMs(s.createdAt), now), lastSeenDays: seen, old: old });
	});
	var sessions = { total: sessItems.length, old: sessOld, items: sessItems };

	// ── Highlights: machine-readable reason codes (NOT prose) for the few things most worth the owner's eye right
	// now, so the card can lead with them. The interface localizes each code via the shared i18n catalog; the numeric
	// `count` is interpolated there. Ordered most-reachable first. Current-state only — never "happened", always "is".
	// EXPOSURE is about what is REACHABLE and what credentials are loose — NOT data-safety. A vault without a backup is
	// a data-loss risk, not a reachability/exposure risk, so it is deliberately NOT a highlight here (it would otherwise
	// contradict a "Local only — nothing is reachable" card and mis-lead the Overview Security tile). Backup is surfaced
	// by the Backups tile, and its posture weight stays in the checkup's `backup_configured` check. The count is still
	// returned below as `vaultsWithoutBackup` for any caller that wants the number without treating it as exposure.
	var highlights = [];
	if (reachable.networkListener && reachable.authEnabled === false) highlights.push({ code: 'exposed_no_password' });
	if (reachable.networkListener) highlights.push({ code: 'network_listener_open', count: 1 });
	if (door.open) highlights.push({ code: 'phone_door_open', count: 1 });
	if (byKind.wan > 0) highlights.push({ code: 'serving_wan', count: byKind.wan });
	if (byKind.relay > 0) highlights.push({ code: 'serving_relay', count: byKind.relay });
	if (byKind.onion > 0) highlights.push({ code: 'serving_onion', count: byKind.onion });
	if (byKind.lan > 0) highlights.push({ code: 'serving_lan', count: byKind.lan });
	if (serves.relayHubRunning) highlights.push({ code: 'relay_hub_running' });
	if (shares.stale > 0) highlights.push({ code: 'stale_shares', count: shares.stale });
	if (tokens.legacy > 0) highlights.push({ code: 'legacy_tokens', count: tokens.legacy });
	if (tokens.noExpiry > 0) highlights.push({ code: 'tokens_no_expiry', count: tokens.noExpiry });
	if (tokens.stale > 0) highlights.push({ code: 'stale_tokens', count: tokens.stale });
	if (sessions.old > 0) highlights.push({ code: 'old_sessions', count: sessions.old });

	// Stamp each highlight with its reachability from the single REACHABLE_CODES source, so the interface never has to
	// classify a code itself (the frontend reads h.reach; see the note on HIGHLIGHT_CODES above).
	highlights.forEach(function (h) { h.reach = !!REACHABLE_SET[h.code]; h.sev = severityOf(h.code); });

	return {
		checkedAt: new Date(now).toISOString(),
		reachable: reachable,
		serves: serves,
		vaultsWithoutBackup: vaultsWithoutBackup,
		shares: shares,
		tokens: tokens,
		sessions: sessions,
		highlights: highlights,
	};
}

module.exports = { build, HIGHLIGHT_CODES: HIGHLIGHT_CODES, REACHABLE_CODES: REACHABLE_CODES, CRITICAL_CODES: CRITICAL_CODES, severityOf: severityOf, STALE_SHARE_DAYS: STALE_SHARE_DAYS, STALE_TOKEN_DAYS: STALE_TOKEN_DAYS, OLD_PAIRING_DAYS: OLD_PAIRING_DAYS };
