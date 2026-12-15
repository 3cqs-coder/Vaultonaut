'use strict';
// lib/webserver/RouteScopes.js — the ONE classification of every /api route by the least privilege it requires. It is
// the single source shared by two features so they can never drift:
//   • SEC-03 least-privilege enforcement: a bearer API token may call a route only if its scope rank is >= the route's
//     required scope (read < write < admin). A browser session cookie is the owner and bypasses scope; a legacy token
//     counts as admin (full), preserving old integrations.
//   • SEC-14 route-coverage audit: a test asserts EVERY registered /api route appears here exactly once, so a newly
//     added route cannot silently ship unclassified (it fails CI until a human classifies it), and that no mutating
//     route is mapped to the read scope.
//
// Classification rule, chosen so a mistake fails SAFE:
//   • READ   — non-mutating: lists, status, info, get, search, probes. The ONLY way a route is reachable by a
//     read-scoped token; everything not explicitly listed here is treated as more privileged, never as read.
//   • WRITE  — ordinary vault/data mutations (create, mount, backup, save, rotate, …).
//   • ADMIN  — sensitive management and anything local-only: credentials, sessions, autostart/service, serving &
//     relay, fleet, emergency/decoy/recovery, sending, and app settings. A token needs explicit admin scope; many of
//     these are ALSO loopback-only and refuse a network peer regardless of scope.
// An unclassified route resolves to ADMIN at runtime (least access for a token) AND is flagged `known:false` so the
// audit fails — classification is never silently guessed.
//
// Pure, DOM-free, Node+browser-loadable, ES5-friendly: no I/O, no throw. The route name is the path segment(s) after
// /api/ (the /api/v1/<name> alias rewrites to /api/<name> before this is consulted, so one entry covers both).

// Non-mutating reads. A read-scoped token is limited to exactly these (plus GETs).
var READ = [
	// GET endpoints (all genuine reads)
	'state', 'version', 'security/exposure', 'security/listeners', 'security/checkup', 'security/events', 'security/anomaly',
	// POST reads: listings / status / info / probes / search
	'attestations', 'audit', 'cloud-remotes', 'cloud-test', 'cloud-test-config', 'content-search', 'content-status',
	'emergency-status', 'fingerprint', 'keys', 'members', 'mobile-sessions', 'notes-health', 'notes-list', 'note-get',
	'notes-session-ping', 'notify-get', 'peers', 'peer-test', 'relay-hub-status', 'autostart-status', 'repair-schedules',
	'serve-info', 'serve-progress', 'sftp-dests', 'sftp-test', 'shards-inspect', 'shares', 'store-slots', 'store-status',
	'search-names', 'selfcheck', 'tamper-log', 'tor-available', 'travel-status', 'update-check', 'vault-meta-get',
	'vault-size', 'versions', 'verify-backup', 'webauthn-list', 'browse',
];

// Sensitive management + local-only. A token needs admin scope; most also refuse a non-loopback peer in the handler.
var ADMIN = [
	'web-password-set', 'web-password-clear', 'change-password', 'network-expose', 'logout',
	'security/sessions', 'security/sessions/revoke', 'security/clear', 'security/export', 'security/lockdown', 'security/anomaly-clear',
	'api-tokens', 'api-token-create', 'api-token-revoke',
	'autostart-install', 'autostart-uninstall', 'service-stop', 'install-driver', 'reveal', 'open-releases', 'settings',
	'relay-config', 'relay-hub-start', 'relay-hub-stop',
	'webauthn-add', 'webauthn-remove', 'webauthn-remove-all',
	'decoy-list', 'decoy-set', 'decoy-remove',
	'emergency-add-contact', 'emergency-arm', 'emergency-backstop-clear', 'emergency-backstop-set', 'emergency-checkin',
	'emergency-disarm', 'emergency-enroll', 'emergency-keypair', 'emergency-remove-contact',
	'owner-recover', 'owner-recovery-setup', 'rotate-owner-key', 'recovery-kit', 'recovery-kit-open', 'recovery-share',
	'read-cap', 'send-create', 'send-revoke', 'threshold-key',
	'travel-restore', 'travel-start',
	'fleet-action', 'fleet-add', 'fleet-move', 'fleet-push', 'fleet-remove',
	'serve-start', 'serve-stop', 'serve-cancel', 'serve-for-move', 'store-serve-start', 'store-serve-stop',
	'store-invite', 'store-slot-remove', 'mobile-start', 'mobile-stop', 'member-owner',
	'notify-set', 'notify-test',
];

// Ordinary data/vault mutations. A write-scoped token may call these.
var WRITE = [
	'add-device-key', 'add-key', 'add-keyfile', 'add-readonly', 'add-recovery', 'add-vault', 'attest',
	'backup', 'backup-schedule', 'consent-on-use', 'content-reindex', 'create', 'disperse', 'favorite', 'heal',
	'import', 'import-files', 'lock-all', 'member-add', 'member-add-device', 'member-remove', 'member-remove-device',
	'mirror-remove', 'mirror-set', 'mirror-sync', 'mount', 'note-delete', 'note-save', 'notes-import', 'notes-session',
	'notes-session-close', 'pack', 'peer', 'peer-remove', 'protect', 'prune-shares', 'receive-vault', 'reconstruct',
	'remove-key', 'remove-vault', 'repair', 'repair-schedule', 'repair-schedule-remove', 'restore', 'restore-drill',
	'restore-from-backup', 'restore-version', 'revoke-share', 'rotate', 'scrub-now', 'scrub-schedule', 'seal',
	'secure-remove', 'sftp-dest', 'sftp-dest-remove', 'cloud-remote', 'cloud-remote-remove', 'cloud-connect',
	'shards-repair', 'snapshot', 'store-quota', 'team-enable', 'tor-bridges', 'unmount', 'unpack', 'unprotect', 'unseal',
	'vault-anonymize', 'vault-color', 'vault-meta-set',
];

var RANK = { read: 0, write: 1, admin: 2 };
function rank(scope) { var r = RANK[String(scope || '').toLowerCase()]; return r == null ? RANK.admin : r; }

// Build the lookup once. A name in two sets would be a mistake the audit catches (see duplicates()).
function buildMap() {
	var m = Object.create(null);
	READ.forEach(function (n) { m[n] = 'read'; });
	WRITE.forEach(function (n) { m[n] = 'write'; });
	ADMIN.forEach(function (n) { m[n] = 'admin'; });
	return m;
}
var MAP = buildMap();

// The route NAME from a request path: the segment(s) after /api/ (so 'security/sessions/revoke' stays whole). Returns
// '' for a non-/api path.
function routeName(pathname) {
	var p = String(pathname || '');
	var i = p.indexOf('/api/');
	if (i < 0) return '';
	var name = p.slice(i + '/api/'.length);
	var q = name.indexOf('?'); if (q >= 0) name = name.slice(0, q);
	if (name.indexOf('v1/') === 0) name = name.slice('v1/'.length); // the v1 alias maps to the same internal name
	return name.replace(/\/+$/, '');
}

// Classify a request. Returns { name, scope, known }. An unknown route is 'admin' (fail-safe) with known:false so the
// coverage audit fails rather than letting it ship unclassified.
function classify(method, pathname) {
	var name = routeName(pathname);
	var scope = MAP[name];
	if (scope) return { name: name, scope: scope, known: true };
	return { name: name, scope: 'admin', known: false };
}

// The scope a request requires (what enforcement compares a token's scope against).
function requiredScope(method, pathname) { return classify(method, pathname).scope; }

// True if a token carrying `tokenScope` may call a route requiring `needScope`.
function scopeAllows(tokenScope, needScope) { return rank(tokenScope) >= rank(needScope); }

// Audit helpers (used by the route-coverage test).
function allClassified() { return Object.keys(MAP).slice(); }
function duplicates() {
	var seen = Object.create(null), dups = [];
	[].concat(READ, WRITE, ADMIN).forEach(function (n) { if (seen[n]) dups.push(n); else seen[n] = 1; });
	return dups;
}

module.exports = { classify, requiredScope, scopeAllows, rank, routeName, allClassified, duplicates, READ: READ, WRITE: WRITE, ADMIN: ADMIN };
