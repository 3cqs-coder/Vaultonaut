'use strict';
// lib/test/securitystate.js — SEC-01b ephemeral Security Center state. Pins the no-trace, bounded, crash-proof
// invariants of lib/ops/SecurityState.js: a fixed-vocabulary event ring that overwrites oldest at capacity, counters
// that cannot grow with input, a monotonic-only time marker (no absolute timestamps), an IP tag that rotates on
// clear, decoy suspension that drops everything, and no secret/raw-IP/free-text leaking into a serialized snapshot.
// Pure and fast: in-memory only, no I/O, no network, no disk.
//
// Run:  node lib/test/securitystate.js

const { SecurityState, TYPES, counterName } = require('../ops/SecurityState');
const Redact = require('../ops/Redact');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// ── vocabulary is the single source for counters ──
ok('counterName maps dotted types to camelCase', counterName('login.ok') === 'loginOk' && counterName('exposure.open') === 'exposureOpen' && counterName('lockdown') === 'lockdown');
{
	const s = new SecurityState();
	const snap = s.snapshot();
	const counterKeys = Object.keys(snap.counters);
	ok('counters have exactly one key per vocabulary type (no drift)', counterKeys.length === Object.keys(TYPES).length && Object.keys(TYPES).every(t => Object.prototype.hasOwnProperty.call(snap.counters, counterName(t))));
	ok('a fresh state holds nothing and starts all counters at zero', snap.held === 0 && snap.events.length === 0 && counterKeys.every(k => snap.counters[k] === 0));
}

// ── recording: known vocabulary only, counters bump, newest-first ──
{
	const s = new SecurityState();
	const ev = s.record('login.fail', 'bad_password', { ip: '203.0.113.9', ua: 'Mozilla/5.0 Chrome/120' });
	ok('record returns the stored event', ev && ev.type === 'login.fail' && ev.severity === 'warn' && ev.detail === 'bad_password');
	ok('record derives a short ip tag, never the raw IP', /^[0-9a-f]{1,10}$/.test(ev.ipTag) && ev.ipTag.indexOf('203') === -1);
	ok('record derives a coarse UA family', ev.uaClass === 'Chrome');
	ok('record stores a monotonic marker, not an absolute timestamp', typeof ev.mono === 'number' && ev.mono < 1e11); // performance.now() is small; Date.now() would be ~1.7e12
	ok('the counter for the type bumped', s.snapshot().counters.loginFail === 1);
	ok('the severity tally bumped', s.snapshot().bySeverity.warn === 1);
}

// ── fail closed: unknown type is a no-op; unknown detail coerces to 'unknown' ──
{
	const s = new SecurityState();
	ok('an unknown type records nothing (keeps the ring/counters bounded by the vocab)', s.record('vault.unlock', 'x', {}) === null && s.size() === 0);
	const ev = s.record('login.ok', 'totally_made_up', {});
	ok('an unknown detail inside a known type fails closed to "unknown"', ev && ev.detail === 'unknown');
	ok('a missing ip tags as local', ev.ipTag === 'local');
}

// ── explicit uaClass passes through (cli / mobile / local_viewer sources) ──
{
	const s = new SecurityState();
	const ev = s.record('token.use', 'read', { uaClass: 'cli' });
	ok('an explicit uaClass is used verbatim (for non-browser sources like the CLI)', ev.uaClass === 'cli');
}

// ── ring overwrites oldest at capacity, O(1), newest-first ──
{
	const s = new SecurityState({ capacity: 3 });
	for (const d of ['read', 'write', 'admin', 'read', 'write']) s.record('token.use', d, {}); // 5 into a cap of 3
	const snap = s.snapshot();
	ok('the ring never exceeds its capacity', snap.held === 3 && snap.events.length === 3);
	ok('newest-first order, oldest overwritten', snap.events[0].detail === 'write' && snap.events[1].detail === 'read' && snap.events[2].detail === 'admin');
	ok('the counter still reflects every record, not just the held ones', snap.counters.tokenUse === 5);
	ok('events(limit) clamps to what is held', s.events(100).length === 3 && s.events(2).length === 2 && s.events(0).length === 0);
}

// ── ip tag: stable within an instance, different across instances, rotates on clear ──
{
	const a = new SecurityState();
	const t1 = a.record('login.ok', 'password', { ip: '198.51.100.7' }).ipTag;
	const t2 = a.record('login.ok', 'password', { ip: '198.51.100.7' }).ipTag;
	ok('the ip tag is stable for the same IP within a run', t1 === t2);
	const b = new SecurityState();
	const t3 = b.record('login.ok', 'password', { ip: '198.51.100.7' }).ipTag;
	ok('a different instance tags the same IP differently (no cross-process correlation)', t3 !== t1);
	a.clear();
	const t4 = a.record('login.ok', 'password', { ip: '198.51.100.7' }).ipTag;
	ok('clear rotates the key so the same IP tags differently afterward (no pre/post-clear correlation)', t4 !== t1);
}

// ── clear resets ring, counters, and uptime baseline ──
{
	const s = new SecurityState();
	s.record('lockdown', 'manual', {});
	s.clear();
	const snap = s.snapshot();
	ok('clear empties the ring and zeroes the counters', snap.held === 0 && snap.events.length === 0 && snap.counters.lockdown === 0 && snap.bySeverity.high === 0);
}

// ── decoy/duress: suspend drops everything, resume restores ──
{
	const s = new SecurityState();
	s.suspend();
	ok('while suspended, record drops the event (no decoy trace)', s.record('login.ok', 'password', { ip: '203.0.113.9' }) === null && s.size() === 0);
	s.resume();
	ok('after resume, recording works again', s.record('login.ok', 'password', {}) !== null && s.size() === 1);
}

// ── snapshot shape + uptime ──
{
	const s = new SecurityState();
	const snap = s.snapshot({ limit: 10 });
	ok('snapshot carries session uptime and capacity', snap.session && typeof snap.session.uptimeSec === 'number' && snap.session.uptimeSec >= 0 && snap.capacity === 200);
}

// ── redaction / privacy backstop: nothing secret, raw-IP, or free-text in a serialized snapshot ──
{
	const s = new SecurityState();
	s.record('login.fail', 'bad_password', { ip: '203.0.113.9', ua: 'Mozilla/5.0 (iPhone) Safari' });
	s.record('token.use', 'admin', { ip: '198.51.100.7', ua: 'Mozilla/5.0 Firefox/121' });
	const serialized = JSON.stringify(s.snapshot());
	ok('a serialized snapshot carries no raw IPv4 address', !/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(serialized));
	ok('a serialized snapshot carries no raw User-Agent string', serialized.indexOf('Mozilla') === -1);
	ok('every event detail stays within the fixed vocabulary', s.snapshot().events.every(e => TYPES[e.type] && (TYPES[e.type].details.indexOf(e.detail) >= 0 || e.detail === 'unknown')));
	const scrubbed = JSON.stringify(Redact.scrub(s.snapshot()));
	ok('the shared redactor passes the snapshot through intact (nothing looks like a secret)', scrubbed === serialized);
}

// ── crash-proof: garbage never throws ──
{
	const s = new SecurityState();
	let threw = false;
	try {
		s.record(null, null, null); s.record(undefined); s.record('login.ok'); s.record('login.ok', 'password', { ip: {} });
		s.record({}, [], 42); s.events('nope'); s.events(-5); s.snapshot(null); s.suspend(); s.record('login.ok', 'password', {}); s.resume(); s.clear();
	} catch (_) { threw = true; }
	ok('garbage input never throws', threw === false);
}

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-STATE (SEC-01b) CHECKS PASSED');
