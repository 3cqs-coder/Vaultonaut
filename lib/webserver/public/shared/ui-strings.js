'use strict';
// Shared catalog for the desktop interface's enumerable UI vocabulary — the small, fixed label maps app.js would
// otherwise hardcode (starting with the field-kind names in the item editor). It exists so these strings live in ONE
// place, translation-ready through the same shared i18n helper the pure models use, instead of scattered English
// literals that drift. Pure data + a resolver: no DOM, no network. Loaded with a <script> tag BEFORE app.js, and it
// also exports for require() in tests. ES5 (var, function expressions — no arrow functions) so it runs on the oldest
// supported browser. A string that is owned by a domain model (dashboard/devices/fleet) belongs in THAT model's
// catalog, not here; this is only for cross-cutting interface vocabulary with no single domain home.
(function (root) {
	var I18n = (typeof require === 'function') ? require('./i18n') : (root.VaultI18n || null);

	var STRINGS = {
		en: {
			// Field-kind display names for the item editor's type dropdown. The SET of kinds is owned by
			// secret-schema.js (its KINDS map); these are only the human labels, keyed by the same kind token.
			kind_text: 'Text', kind_secret: 'Secret', kind_password: 'Password', kind_multiline: 'Multi-line',
			kind_pin: 'PIN', kind_totp: 'One-time code (2FA)', kind_url: 'Website', kind_email: 'Email',
			kind_phone: 'Phone', kind_date: 'Date', 'kind_month-year': 'Month / year', kind_boolean: 'Yes / no',
			kind_number: 'Number',
			// Key-slot kind badges in the Keys dialog. The CSS class token stays in app.js (it styles the badge and is
			// not translatable); these are only the words shown on the badge, keyed by the slot's raw kind.
			keyKind_recovery: 'recovery', keyKind_device: 'device', keyKind_keyfile: 'keyfile',
			keyKind_readonly: 'read-only', keyKind_password: 'password',
			// Phone pairing: the address chooser and the reach guidance. The address values and interface names are
			// language-neutral data; only these labels are translated. The first address is the computer's main
			// Wi-Fi/Ethernet, which is what a phone on the same network needs.
			mobileNetworkAddress: 'Network address',
			mobileAddressHint: 'Choose the address for the network your phone is on. The first is this computer’s main Wi-Fi or Ethernet.',
			mobileReachSecure: 'Your phone can open this over your network — scan the code or enter the address above. Because it is a secure (https) address, it can also be added to the home screen and used offline. (It uses a self-signed certificate, so the phone shows a one-time warning to accept.)',
			mobileReachPlain: 'Your phone can open this over your network while connected — scan the code or enter the address above. For an offline, home-screen app, reach it over a secure https address (a reverse proxy, VPN, or tunnel with a real certificate).',
			mobileReachAlt: 'If the phone can’t connect, choose the address for the network it is on above. The first address is this computer’s main Wi-Fi or Ethernet; virtual machine, VPN, and container addresses follow.',
			// A short in-app helper, not a second guide: it points at the built-in guide (the README) for the full
			// paths. It deliberately names no port; the dialog shows the live address, so a port change cannot drift here.
			mobileOutsideHint: 'From outside this network, use a VPN, tunnel, or reverse proxy you run. To share a vault with family, use a team vault or a view-only link.',
			mobileOutsideHelp: 'Open the guide for remote access',
			// Security pane. The posture FIX labels are keyed by the scorer's action code (lib/ops/Posture.js), so the
			// scorer owns the SET of actions and this owns only their human text — one source each, no drift. Each label
			// says plainly WHAT to do (plain words, e.g. "view-only link", never internal jargon like "restore drill");
			// the pane pairs the ones that live
			// in another screen with a one-line "where to go" hint (secHint_*). Grades, the reach sentence, and the
			// status words below are the pane's own cross-cutting vocabulary.
			secFix_set_web_password: 'Set a password for the interface',
			secFix_set_auto_lock: 'Turn on auto-lock',
			secFix_configure_backup: 'Set up a backup for your vaults',
			secFix_run_restore_drill: 'Test that your backup actually opens',
			secFix_enroll_passkey: 'Add a passkey or Touch ID sign-in',
			secFix_review_tokens: 'Review and tidy your API tokens',
			secFix_review_shares: 'Remove view-only links you no longer use',
			secFix_update_engine: 'Update the storage engine',
			secFix_renew_tls: 'Check the interface certificate',
			secFix_open_integrity: 'Open the system check',
			// "Where to go" hints shown when a fix lives on another screen, so a click never dead-ends.
			secHint_configure_backup: 'Opening Vaults — open a vault’s Manage menu, then Storage & backups → Back up.',
			secHint_run_restore_drill: 'Opening Vaults — open a vault’s Manage menu → Back up, then “Confirm the backup is restorable”.',
			secHint_review_shares: 'Opening Vaults — open a vault’s Manage menu → Keys & rotation → “Who has access…”.',
			secHint_renew_tls: 'This interface uses a self-signed certificate that stays valid for years, so there is rarely anything to do. If it is ever near expiry, remove the stored certificate and restart secure sharing — a fresh one is created automatically.',
			secGrade_strong: 'Strong', secGrade_good: 'Good', secGrade_fair: 'Fair', secGrade_weak: 'Weak',
			secScoreNote_one: '{n} fix recommended', secScoreNote_other: '{n} fixes recommended', secScoreNoteNone: 'No fixes recommended',
			secRingAria: 'Security posture {score} out of 100, {grade}',
			secRingUnknownAria: 'Security posture not available',
			secFixGo: 'Fix', secFixAria: 'Fix: {label}',
			secReachLocal: 'Local only — this interface is not reachable from the network.',
			secReachExposed: 'The interface is reachable from the network {conn}.',
			secReachNoPw: 'Reachable from the network with no password set — set one now.',
			secReachConnSecure: 'over a secure (https) connection',
			secReachConnPlain: 'over an unencrypted (http) connection',
			secServes_one: 'Serving {n} connection', secServes_other: 'Serving {n} connections',
			// Load / action status, so the pane carries no hardcoded English.
			secChecking: 'Checking…', secLoadPartial: 'Some details could not be loaded — try Refresh.',
			secLoadFail: 'Could not load security details.', secCheckupFail: 'Could not run the checkup.',
			secExposureFail: 'Could not read exposure.', secSignedOutOthers: 'Signed out your other sessions.',
			secRevokeTokenConfirm: 'Revoke this API token? Anything using it stops working immediately.',
			secCreating: 'Creating…', secCreateTokenFail: 'Could not create the token.', secCopied: 'Copied',
			// Session + token row vocabulary (the values — ip hash, scope, dates — are language-neutral data).
			secThisDevice: 'This device', secSignedInAgo: 'active {when}', secRevoke: 'Revoke', secSignOut: 'Sign out',
			secTokUntitled: 'untitled',
			secTokLegacy: 'old token — re-create it to limit what it can do', secTokExpired: 'expired', secTokNoExpiry: 'no expiry',
			secTokExpires: 'expires {when}', secTokLastUsed: 'last used {when}', secTokNeverUsed: 'never used',
			secScopeRead: 'read', secScopeWrite: 'write', secScopeAdmin: 'admin',
			// SEC-16 host listener check: what else on THIS machine is listening, and whether any of it is OPEN TO THE
			// NETWORK. Shown on demand under the exposure summary, grouped one row per port (IPv4/IPv6 merged). The counts
			// are of PORTS (one service = one port), matching the grouped list. Port/protocol/address are language-neutral
			// data. This panel deliberately says "open to the network" (not "reachable") so it never collides with the
			// exposure card's "reachable" wording, which is about this app's own interface, not other programs' ports.
			secListenersTitle: 'Open on this machine',
			secListenersNone: 'Nothing else here is open to the network.',
			secListenersOff: 'The local listener scan is off. Turn it on in Settings → Privacy to check what else on this machine is open to the network.',
			// Stat-header tiles (a big number + a short label): how many ports are open to the network, how many
			// connections are live to them right now, and — only shown when any exist — how many are bound to the local
			// link only. The header carries the "open to the network" fact once, so individual rows need no repeated badge.
			// 'Transient UDP' tile: high-numbered UDP sockets in the OS dynamic/ephemeral port range — almost always an
			// app's own outbound connections, not a service. Disclosed as its own count so the "open to network" headline
			// stays stable, yet a legitimate high-port UDP service is never hidden. Classified server-side in Listeners.
			secLsnStatOpen: 'Open to network', secLsnStatActive: 'Connected now', secLsnStatLink: 'Local link',
			secLsnStatTransient: 'Transient UDP',
			secLsnShowAll: 'Show all {n}', secLsnShowLess: 'Show fewer',
			secLsnLink: 'local link', secLsnAnyAddr: 'any address',
			secLsnConnected_one: '{n} connected', secLsnConnected_other: '{n} connected',
			// SEC-07 throttled-sources list: off-box sources the behavioral scorer is currently slowing or blocking, and
			// the owner's control to forgive one (or all). The source tag and the reason phrase come from the shared sets.
			secThrottleTitle: 'Throttled sources',
			secThrottleSub: 'Sources on the network being slowed or briefly blocked for unusual activity. Forgive one that is your own.',
			secThrottleBlocked: 'blocked', secThrottleSlowed: 'slowed',
			secThrottleClear: 'Forgive', secThrottleClearAll: 'Forgive all',
			secThrottleClearAllConfirm: 'Forgive every throttled source? Each one will be scored fresh, so any that is still misbehaving may be slowed or blocked again.',
			// This-session timeline (SEC-01b): the ephemeral event feed and its actions. Values (ip tag, UA family,
			// relative time) are language-neutral data and are not in the catalog.
			secTimelineTitle: 'This session',
			secTimelineSub: 'Recent security events, newest first. This list lives only in memory and disappears when you lock or quit.',
			secTimelineEmpty: 'Nothing yet this session.',
			secTimelineMore: 'Show more', secTimelineFail: 'Could not load the timeline.',
			secClear: 'Clear', secExport: 'Export',
			secClearConfirm: 'Clear this session’s timeline? This erases the in-memory event list and cannot be undone.',
			secCleared: 'Timeline cleared.',
			secExportConfirm: 'Export this session’s timeline to a file? The file is a trace that lives outside the app until you delete it.',
			secExported: 'Exported.', secExportFail: 'Could not export.',
			secLockdown: 'Lock down', secLockdownAria: 'Lock down — contain everything now',
			secLockdownConfirm: 'Lock down now? This locks every vault, stops all sharing (serves, relay, onion, and the network door), signs out every session, and revokes every API token. You will need to sign in again.',
			secLockdownDone: 'Lockdown complete — everything is locked and signed out.',
			secLockdownFail: 'Lockdown could not complete.',
			// Event TYPE labels — one per SecurityState vocabulary type (dots in the type become underscores here).
			secEvt_login_ok: 'Signed in', secEvt_login_fail: 'Sign-in failed', secEvt_login_blocked: 'Sign-in blocked',
			secEvt_pair_ok: 'Device paired', secEvt_pair_fail: 'Pairing failed', secEvt_send_fail: 'Secure send failed',
			secEvt_token_use: 'API token used', secEvt_token_create: 'API token created', secEvt_token_revoke: 'API token revoked',
			secEvt_session_revoke: 'Session signed out',
			secEvt_exposure_open: 'Opened to the network', secEvt_exposure_close: 'Closed to the network',
			secEvt_serve_start: 'Started serving', secEvt_serve_stop: 'Stopped serving',
			secEvt_relay_start: 'Relay hub started', secEvt_relay_stop: 'Relay hub stopped',
			secEvt_onion_start: 'Onion service started', secEvt_onion_stop: 'Onion service stopped',
			secEvt_lockdown: 'Lockdown', secEvt_checkup_run: 'Posture checkup', secEvt_deception_hit: 'Decoy triggered',
			secEvt_anomaly_flag: 'Unusual activity', secEvt_anomaly_block: 'Source blocked',
			// Friendly DETAIL phrases (only the useful ones; a detail without a phrase shows just the type label).
			secEvtD_password: 'password', secEvtD_passkey: 'passkey',
			secEvtD_bad_password: 'wrong password', secEvtD_bad_passkey: 'security key rejected', secEvtD_throttled: 'throttled', secEvtD_no_password: 'no password set',
			secEvtD_global_delay: 'network spray delay', secEvtD_ip_backoff: 'too many attempts', secEvtD_concurrent_limit: 'too many at once',
			secEvtD_door: 'network door', secEvtD_bind: 'network address', secEvtD_relay: 'relay', secEvtD_onion: 'onion',
			secEvtD_lan: 'local network', secEvtD_wan: 'internet', secEvtD_hub: 'hub',
			secEvtD_all: 'all others', secEvtD_mobile: 'mobile', secEvtD_local_viewer: 'local viewer',
			secEvtD_read: 'read', secEvtD_write: 'write', secEvtD_admin: 'admin',
			secEvtD_manual: 'manual', secEvtD_startup: 'startup', secEvtD_user: 'by you',
			secEvtD_canary: 'canary', secEvtD_tarpit: 'tarpit', secEvtD_ephemeral: 'ephemeral', secEvtD_stable: 'stable',
			secEvtD_idle: 'idle', secEvtD_lock: 'on lock', secEvtD_password_removed: 'password removed', secEvtD_lockdown: 'lockdown', secEvtD_expired: 'expired', secEvtD_bad_code: 'bad code',
			secEvtD_rate: 'high request rate', secEvtD_auth: 'repeated sign-in failures', secEvtD_errors: 'many rejected requests', secEvtD_scan: 'endpoint scanning', secEvtD_enumerate: 'id enumeration', secEvtD_burst: 'request burst'
		}
	};
	function T(lang, key, vars) { return I18n ? I18n.t(STRINGS, lang, key, vars) : key; }
	function text(key, vars, lang) { return T(lang || 'en', key, vars); }

	// The display label for a field kind — one source, so the editor dropdown and any future surface agree and a locale
	// translates it in the catalog. An unknown kind falls back to the kind token itself (never a crash, never a raw
	// catalog key): i18n.t returns the key string when a label is missing, so a missing 'kind_x' is detected and the
	// bare kind is shown instead.
	function fieldKindLabel(kind, lang) {
		var key = 'kind_' + String(kind == null ? '' : kind);
		var s = T(lang, key);
		return (s === key) ? String(kind == null ? '' : kind) : s;
	}

	// The badge word for a key-slot kind. An unrecognized kind reads as "password" (its plain read-write meaning), the
	// same fallback the dialog has always shown — never a raw catalog key.
	function keyKindLabel(kind, lang) {
		var key = 'keyKind_' + String(kind == null ? '' : kind);
		var s = T(lang, key);
		return (s === key) ? T(lang, 'keyKind_password') : s;
	}

	// The human label for a posture fix, keyed by the scorer's action code. An unknown action falls back to a generic
	// "Review" rather than a raw catalog key, so a new scorer action never shows an ugly token before its label ships.
	function securityFixLabel(action, lang) {
		var key = 'secFix_' + String(action == null ? '' : action);
		var s = T(lang, key);
		return (s === key) ? 'Review this setting' : s;
	}
	// The human word for a grade token (strong/good/fair/weak); an unknown grade reads as itself.
	function securityGradeLabel(grade, lang) {
		var key = 'secGrade_' + String(grade == null ? '' : grade);
		var s = T(lang, key);
		return (s === key) ? String(grade == null ? '' : grade) : s;
	}

	// The human label for a security event type (SEC-01b timeline), keyed by the vocabulary type with dots turned into
	// underscores ('login.ok' -> secEvt_login_ok). An unknown type falls back to the type token itself — never a raw
	// catalog key, and never a crash — so a new event type shows legibly before its label ships. ONE source for event
	// wording, shared by every surface and translated in one place.
	function securityEventLabel(type, lang) {
		var key = 'secEvt_' + String(type == null ? '' : type).replace(/\./g, '_');
		var s = T(lang, key);
		return (s === key) ? String(type == null ? '' : type) : s;
	}
	// The friendly phrase for an event detail code, or '' when there is none (then the type label stands alone, rather
	// than showing an ugly raw code like 'bad_password'). 'unknown' (the fail-closed detail) also yields ''.
	function securityEventDetail(detail, lang) {
		var d = String(detail == null ? '' : detail);
		if (!d || d === 'unknown') return '';
		var key = 'secEvtD_' + d;
		var s = T(lang, key);
		return (s === key) ? '' : s;
	}

	root.VaultUIStrings = { fieldKindLabel: fieldKindLabel, keyKindLabel: keyKindLabel, text: text, securityFixLabel: securityFixLabel, securityGradeLabel: securityGradeLabel, securityEventLabel: securityEventLabel, securityEventDetail: securityEventDetail, STRINGS: STRINGS };
})(typeof window !== 'undefined' ? window : this);

if (typeof module !== 'undefined' && module.exports) module.exports = (typeof window !== 'undefined' ? window : this).VaultUIStrings;
