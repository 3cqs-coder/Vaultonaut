'use strict';
// lib/test/exposuresummary.js — SEC-01 exposure summary. The shaping is a PURE transform (lib/ops/Exposure.build), so
// it is pinned deterministically with synthetic signals and an injected `now`: correct reach state (loopback vs
// network listener vs on-demand door), serve classification by kind, no-backup counting, stale-share / token-age /
// old-session detection, privacy (no raw identifiers, only short opaque ids and counts), and resilience to missing or
// garbage signals (a wedged subsystem must degrade, never throw). No I/O, no engine, no network.
//
// Run:  node lib/test/exposuresummary.js

const Exposure = require('../ops/Exposure');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const NOW = Date.parse('2026-12-13T00:00:00Z');
const daysAgo = (n) => new Date(NOW - n * 86400000).toISOString();

// ── Empty / default: the safe loopback-only state ──
{
	const s = Exposure.build({ now: NOW });
	ok('empty signals: loopback only', s.reachable.loopbackOnly === true && s.reachable.networkListener === false && s.reachable.door.open === false);
	ok('empty signals: no serves', s.serves.total === 0);
	ok('empty signals: no highlights', s.highlights.length === 0);
	ok('empty signals: checkedAt is the injected now', s.checkedAt === new Date(NOW).toISOString());
}

// ── Reach states ──
{
	const listener = Exposure.build({ now: NOW, exposed: true, authEnabled: false, secure: true });
	ok('network listener is reported', listener.reachable.networkListener === true && listener.reachable.loopbackOnly === false);
	ok('exposed with no password raises the lead highlight first', listener.highlights[0].code === 'exposed_no_password');
	ok('secure/auth flags pass through', listener.reachable.secure === true && listener.reachable.authEnabled === false);

	const door = Exposure.build({ now: NOW, door: { open: true, port: 7421 } });
	ok('the phone door is reported with its port', door.reachable.door.open === true && door.reachable.door.port === 7421 && door.reachable.loopbackOnly === false);
	ok('an open door raises a highlight', door.highlights.some(h => h.code === 'phone_door_open'));
}

// ── Serves classified by kind ──
{
	const s = Exposure.build({ now: NOW, serves: [
		{ kind: 'vault', bind: 'lan', readOnly: true },
		{ kind: 'vault', bind: 'onion' },
		{ kind: 'store', bind: 'relay' },
		{ kind: 'vault', bind: 'wan' },
		{ kind: 'vault', bind: '127.0.0.1' },
	], relayHubRunning: true });
	ok('serve total counts every serve', s.serves.total === 5);
	ok('serves split vault vs store', s.serves.byKind.vault === 4 && s.serves.byKind.store === 1);
	ok('serves split by reach kind', s.serves.byKind.lan === 1 && s.serves.byKind.onion === 1 && s.serves.byKind.relay === 1 && s.serves.byKind.wan === 1 && s.serves.byKind.loopback === 1);
	ok('read-only serves are counted', s.serves.byKind.readOnly === 1);
	ok('a running relay hub is reported and flagged', s.serves.relayHubRunning === true && s.highlights.some(h => h.code === 'relay_hub_running'));
	ok('wan/relay/onion/lan each raise a highlight', ['serving_wan', 'serving_relay', 'serving_onion', 'serving_lan'].every(c => s.highlights.some(h => h.code === c)));
}

// ── No-backup vaults ──
{
	const s = Exposure.build({ now: NOW, vaults: [{ hasBackup: true }, { hasBackup: false }, { hasBackup: false }, {}] });
	ok('vaults without a backup are counted (missing flag counts as none)', s.vaultsWithoutBackup === 3);
	// Backup is a DATA-SAFETY concern, not exposure, so it must NOT be a highlight: a highlight here would headline the
	// Overview Security tile and contradict a "Local only — nothing reachable" card. The count is still available.
	ok('no-backup is NOT raised as an exposure highlight (backup is a data-safety, not reachability, concern)', !s.highlights.some(h => h.code === 'vaults_no_backup'));
}

// ── Read links: active, expired, stale ──
{
	const s = Exposure.build({ now: NOW, shares: [
		{ sid: 's1', createdAt: daysAgo(10), exp: NOW + 86400000 },        // active, has expiry
		{ sid: 's2', createdAt: daysAgo(200) },                            // stale: old, no expiry
		{ sid: 's3', createdAt: daysAgo(5), exp: NOW - 86400000 },         // expired
		{ sid: 's4', createdAt: daysAgo(400), revoked: true },             // revoked (not stale, not active)
	] });
	ok('shares total counts all', s.shares.total === 4);
	ok('active = usable (not expired, not revoked); a stale share is still active', s.shares.active === 2);
	ok('expired is counted', s.shares.expired === 1);
	ok('stale = old with no expiry, not revoked/expired', s.shares.stale === 1 && s.shares.items.find(i => i.sid === 's2').stale === true);
	ok('a revoked old share is not stale', s.shares.items.find(i => i.sid === 's4').stale === false);
	ok('stale shares raise a highlight', s.highlights.some(h => h.code === 'stale_shares' && h.count === 1));
	ok('share items carry only a short sid, age, and flags — no label/path', Object.keys(s.shares.items[0]).every(k => ['sid', 'ageDays', 'expired', 'revoked', 'stale', 'hasExpiry'].includes(k)));
}

// ── API tokens: legacy, no-expiry, expired, stale ──
{
	const s = Exposure.build({ now: NOW, tokens: [
		{ id: 't1', createdAt: daysAgo(400) },                                             // legacy (no scope/expiry/lastUsed), no-expiry, stale
		{ id: 't2', scope: 'read', createdAt: daysAgo(2), expiresAt: daysAgo(-30), lastUsedAt: daysAgo(1) }, // healthy read token
		{ id: 't3', scope: 'admin', createdAt: daysAgo(5), expiresAt: daysAgo(1), lastUsedAt: daysAgo(3) },  // expired
	] });
	ok('tokens total counts all', s.tokens.total === 3);
	ok('legacy token detected', s.tokens.legacy === 1 && s.tokens.items.find(i => i.id === 't1').legacy === true);
	ok('no-expiry token detected', s.tokens.noExpiry === 1);
	ok('expired token detected', s.tokens.expired === 1);
	ok('stale token detected (unused long)', s.tokens.stale >= 1);
	ok('a healthy scoped token is not legacy/expired', s.tokens.items.find(i => i.id === 't2').legacy === false && s.tokens.items.find(i => i.id === 't2').expired === false);
	ok('legacy/no-expiry/stale each raise a highlight', ['legacy_tokens', 'tokens_no_expiry', 'stale_tokens'].every(c => s.highlights.some(h => h.code === c)));
	ok('token items carry only short id/scope/ages/flags — no label/hash', Object.keys(s.tokens.items[0]).every(k => ['id', 'scope', 'legacy', 'ageDays', 'lastUsedDays', 'expired', 'noExpiry', 'stale'].includes(k)));
}

// ── Sessions (SEC-03): old-session detection, empty-safe before SEC-03 lands ──
{
	const none = Exposure.build({ now: NOW });
	ok('sessions default to empty (SEC-03 not required for SEC-01)', none.sessions.total === 0 && none.sessions.old === 0);
	const s = Exposure.build({ now: NOW, sessions: [{ sid: 'a', createdAt: daysAgo(100), lastSeenAt: daysAgo(90) }, { sid: 'b', lastSeenAt: daysAgo(1) }] });
	ok('an old session is flagged', s.sessions.old === 1 && s.highlights.some(h => h.code === 'old_sessions'));
	// Privacy: a session item must drop the registry's ipHash/uaFamily and carry only a short sid + ages/flags, so a
	// future field added upstream (the route feeds sessionRegistry.list() in) cannot leak into the summary unnoticed.
	ok('session items carry only short sid/ages/flags — no ipHash/uaFamily', Object.keys(s.sessions.items[0]).every(k => ['sid', 'ageDays', 'lastSeenDays', 'old'].includes(k)));
}

// ── Privacy: no highlight carries a raw identifier (only a code and a numeric count) ──
{
	const s = Exposure.build({ now: NOW, exposed: true, serves: [{ kind: 'vault', bind: 'wan' }], shares: [{ sid: 'x', createdAt: daysAgo(200) }] });
	ok('every highlight is {code, reach, sev[, count]} only', s.highlights.every(h => typeof h.code === 'string' && typeof h.reach === 'boolean' && (h.sev === 'bad' || h.sev === 'warn' || h.sev === 'info') && Object.keys(h).every(k => k === 'code' || k === 'count' || k === 'reach' || k === 'sev') && (h.count === undefined || typeof h.count === 'number')));
}

// ── Resilience: garbage/missing signals must degrade, never throw ──
{
	let threw = false;
	try {
		const s = Exposure.build({ now: NOW, serves: [null, {}, { kind: 'weird', bind: 123 }], shares: [null, { createdAt: 'not-a-date' }], tokens: [null], vaults: [null, undefined], sessions: [null] });
		ok('garbage serves are skipped but counted defensively', typeof s.serves.total === 'number');
		ok('an unparseable share date yields a null age, not a throw', s.shares.items.some(i => i.ageDays === null));
	} catch (_) { threw = true; }
	ok('garbage signals never throw', threw === false);

	let threw2 = false;
	try { Exposure.build(); Exposure.build(null); } catch (_) { threw2 = true; }
	ok('no signals at all never throws', threw2 === false);
}

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL EXPOSURE-SUMMARY CHECKS PASSED');
