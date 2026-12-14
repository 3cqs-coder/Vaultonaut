'use strict';
// lib/test/sessionregistry.js — SEC-03 session registry. The in-memory registry lists active sign-in sessions and
// revokes them (one, or all-but-this) so a stolen cookie can be cut off before it expires. Pinned here: privacy (only
// a short non-reversible ip tag and a coarse UA family, never a raw IP or version), the bounded cap (a login flood
// evicts the least-recently-seen, never grows without bound), revoke semantics, and resilience to garbage input. Pure
// and fast: in-memory only, no I/O, no network.
//
// Run:  node lib/test/sessionregistry.js

const { SessionRegistry, ipHash, uaFamily, MAX_SESSIONS } = require('../webserver/SessionRegistry');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// ── ipHash: short, non-reversible, stable within a run ──
ok('ipHash is short (<= 10 hex) so it is never mistaken for a secret blob', /^[0-9a-f]{1,10}$/.test(ipHash('203.0.113.9')));
ok('ipHash is stable for the same IP within a run', ipHash('203.0.113.9') === ipHash('203.0.113.9'));
ok('ipHash differs for different IPs', ipHash('203.0.113.9') !== ipHash('203.0.113.10'));
ok('ipHash never contains the raw IP', ipHash('203.0.113.9').indexOf('203') === -1);
ok('an empty IP yields a stable local tag', ipHash('') === 'local' && ipHash(null) === 'local');

// ── uaFamily: coarse, no version ──
ok('Chrome UA → Chrome', uaFamily('Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36') === 'Chrome');
ok('Edge UA → Edge (checked before Chrome)', uaFamily('Mozilla/5.0 Chrome/131.0 Safari/537.36 Edg/131.0') === 'Edge');
ok('Firefox UA → Firefox', uaFamily('Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0') === 'Firefox');
ok('Safari UA → Safari', uaFamily('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1 (KHTML, like Gecko) Version/18.0 Safari/605.1') === 'Safari');
ok('iPhone UA → Mobile', uaFamily('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1') === 'Mobile');
ok('no UA → Unknown', uaFamily('') === 'Unknown');
ok('uaFamily carries no version digits', !/\d/.test(uaFamily('Chrome/131.0')));

// ── note / list ──
{
	const r = new SessionRegistry();
	r.note('sidA', { ip: '203.0.113.1', ua: 'Chrome/1' });
	r.note('sidB', { ip: '203.0.113.2', ua: 'Firefox/1' });
	ok('two sessions are listed', r.size() === 2 && r.list().length === 2);
	ok('a listed session carries sid/ipHash/uaFamily/times only (no raw ip)', (() => { const e = r.list()[0]; return ['sid', 'ipHash', 'uaFamily', 'createdAt', 'lastSeenAt'].every(k => k in e) && Object.keys(e).length === 5 && !String(e.ipHash).includes('203'); })());
	ok('note with an empty sid is ignored', (r.note('', { ip: 'x' }), r.size() === 2));

	// Refresh moves a session to most-recently-seen and does not duplicate it.
	const before = r.size();
	r.note('sidA', { ip: '203.0.113.1' });
	ok('re-noting an existing sid refreshes, not duplicates', r.size() === before);
	ok('the refreshed session sorts first (most recently seen)', r.list()[0].sid === 'sidA');
}

// ── has / revoke / revokeAllExcept ──
{
	const r = new SessionRegistry();
	r.note('a', {}); r.note('b', {}); r.note('c', {});
	ok('has() is true for a live sid', r.has('a') === true);
	ok('has() is false for an unknown sid', r.has('zzz') === false);
	ok('revoke removes one and reports it existed', r.revoke('a') === true && !r.has('a'));
	ok('revoking an unknown sid reports false', r.revoke('nope') === false);
	ok('revokeAllExcept keeps only the given sid', (r.revokeAllExcept('b'), r.has('b') && !r.has('c') && r.size() === 1));
	r.note('d', {}); r.note('e', {});
	ok('revokeAllExcept(null) revokes everything', (r.revokeAllExcept(null), r.size() === 0));
}

// ── clear(): the "sign out everywhere" primitive (logout + UI-secret rotation call it) ──
{
	const r = new SessionRegistry();
	r.note('a', {}); r.note('b', {}); r.note('c', {});
	const n = r.clear();
	ok('clear() reports how many it removed', n === 3);
	ok('clear() empties the registry', r.size() === 0 && r.list().length === 0);
	ok('clear() leaves has() false for a previously-live sid', r.has('a') === false);
	ok('clear() also clears tombstones (secret rotation makes them moot)', (r.note('a', {}), r.size() === 1));
}

// ── Tombstones: an explicit revoke must STICK even though a valid cookie keeps presenting the sid (SEC-03) ──
// This is the regression that made revoke a no-op on the loopback default: the auth gate re-adopted the "unknown"
// sid via note() right after revoke() deleted it. isRevoked() is what the gate now consults before re-adopting.
{
	const r = new SessionRegistry();
	r.note('x', {});
	r.revoke('x');
	ok('a revoked sid is reported as revoked', r.isRevoked('x') === true);
	ok('note() refuses to re-adopt a revoked sid (the gate re-adopt is neutralized)', (r.note('x', {}), !r.has('x') && r.size() === 0));
	ok('a never-seen sid is NOT revoked (a restart re-adopt still works)', r.isRevoked('neverseen') === false);
}
{
	const r = new SessionRegistry();
	r.note('keep', {}); r.note('o1', {}); r.note('o2', {});
	r.revokeAllExcept('keep');
	ok('revokeAllExcept tombstones the others', r.isRevoked('o1') === true && r.isRevoked('o2') === true);
	ok('revokeAllExcept does NOT tombstone the kept sid', r.isRevoked('keep') === false);
	ok('a tombstoned "other" session cannot be re-adopted', (r.note('o1', {}), !r.has('o1')));
}
{
	// A tombstone only needs to outlive the cookie; once expired it is dropped so the sid could be re-adopted.
	const r = new SessionRegistry(undefined, { revokeTtlMs: 5 });
	r.note('t', {}); r.revoke('t');
	ok('tombstone blocks re-adopt while live', r.isRevoked('t') === true);
	const start = Date.now(); while (Date.now() - start < 12) { /* brief spin past the 5ms TTL */ }
	ok('an expired tombstone is dropped (cookie is gone by then too)', r.isRevoked('t') === false);
	ok('after the tombstone expires the sid can be adopted again', (r.note('t', {}), r.has('t') === true));
}

// ── list() ordering is deterministic even for same-millisecond sessions (monotonic seq tiebreak) ──
{
	const r = new SessionRegistry();
	// Freeze the clock so every note() lands in the same millisecond — without the seq tiebreak the order would be
	// undefined; with it, the most-recently-noted sorts first.
	const realNow = Date.prototype.toISOString;
	const frozen = new Date('2026-01-01T00:00:00.000Z').toISOString();
	Date.prototype.toISOString = function () { return frozen; }; // eslint-disable-line no-extend-native
	try {
		r.note('first', {}); r.note('second', {}); r.note('third', {});
		const order = r.list().map(e => e.sid);
		ok('same-ms sessions order deterministically by most-recent note', order[0] === 'third' && order[2] === 'first');
	} finally { Date.prototype.toISOString = realNow; }
}

// ── Bounded cap: a flood evicts the least-recently-seen, never grows past the cap ──
{
	const r = new SessionRegistry(10);
	for (let i = 0; i < 50; i++) r.note('s' + i, {});
	ok('the registry never exceeds its cap under a flood', r.size() === 10);
	ok('the most recent sessions survive, the oldest are evicted', r.has('s49') && !r.has('s0'));
	ok('default cap is a sane bound', MAX_SESSIONS >= 64 && MAX_SESSIONS <= 4096);
}

// ── Resilience: garbage input never throws ──
{
	const r = new SessionRegistry();
	let threw = false;
	try { r.note(null); r.note(undefined, null); r.note({}, 123); r.has(null); r.revoke(undefined); r.isRevoked(null); r.revokeAllExcept({}); r.clear(); r.list(); } catch (_) { threw = true; }
	ok('garbage input never throws', threw === false);
}

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SESSION-REGISTRY CHECKS PASSED');
