'use strict';
// lib/ops/SecurityState.js — the ephemeral heart of the Security Center (SEC-01b). A bounded, IN-MEMORY record of
// "what is happening right now" — recent security-relevant events and a handful of counters — so the owner can see a
// credential attack, a new pairing, or a freshly opened network door while it is happening, and act on it.
//
// No-trace (the standing invariant, shared with SessionRegistry and docs/ADR-SECURITY-TELEMETRY.md): this lives ONLY
// in process memory. Nothing is written to disk, ever. Restarting the app forgets everything, by design — it answers
// "what is happening now?", never "what did I do last week?". The one file that can ever exist is an export the owner
// explicitly asks for, and the server does not write even that (it hands the bytes to the browser to save).
//
// Privacy by construction:
//   • Events carry a MONOTONIC marker (performance.now()), never an absolute timestamp — the UI shows relative time
//     only, so the ring can never be reconstructed into a dated activity trail.
//   • The peer IP becomes a short, non-reversible, per-process-keyed tag (reusing SessionRegistry.ipTagWith — one
//     source of truth for IP→tag), and the key is rotated on clear() so old tags can never be correlated afterward.
//   • The User-Agent becomes a coarse family (reusing SessionRegistry.uaFamily), never the raw string.
//   • `type` and `detail` come from a FIXED vocabulary (below). An unknown type is a no-op; an unknown detail inside a
//     known type fails closed to 'unknown'. There is no free-text field anywhere — no error message, path, vault name,
//     token value, or user input can ever enter the ring.
//
// Bounded + non-blocking + crash-proof: the ring is a fixed-capacity circular buffer (O(1) append, no growth under a
// flood), the counters are a fixed object derived from the vocabulary (so they cannot grow with input either), every
// method is synchronous and does no I/O, and record() is wrapped so a garbage argument degrades to a no-op instead of
// throwing on a hot request path.

const crypto = require('crypto');
const { performance } = require('perf_hooks');
const { ipTagWith, uaFamily } = require('../webserver/SessionRegistry');

// --- the one fixed vocabulary (single source: counters, severities, and valid details all derive from this) ---
// Mirrors docs/SECURITY-CENTER-SPEC.md §4. Add an entry only with a test and a redaction review.
const TYPES = {
	'login.ok':       { severity: 'info', details: ['password', 'passkey'] },
	'login.fail':     { severity: 'warn', details: ['bad_password', 'bad_passkey', 'throttled', 'no_password'] },
	'login.blocked':  { severity: 'high', details: ['global_delay', 'ip_backoff', 'concurrent_limit'] },
	'pair.ok':        { severity: 'info', details: ['mobile', 'local_viewer'] },
	'pair.fail':      { severity: 'warn', details: ['bad_code', 'expired', 'throttled'] },
	'send.fail':      { severity: 'warn', details: ['bad_password', 'expired', 'throttled'] },
	'token.use':      { severity: 'info', details: ['read', 'write', 'admin'] },
	'token.create':   { severity: 'info', details: ['read', 'write', 'admin'] },
	'token.revoke':   { severity: 'info', details: ['user', 'lockdown', 'password_removed'] },
	'session.revoke': { severity: 'info', details: ['one', 'all', 'lockdown'] },
	'exposure.open':  { severity: 'high', details: ['door', 'bind', 'relay', 'onion'] },
	'exposure.close': { severity: 'info', details: ['door', 'bind', 'relay', 'onion', 'idle', 'lock'] },
	'serve.start':    { severity: 'info', details: ['lan', 'wan', 'relay', 'onion'] },
	'serve.stop':     { severity: 'info', details: ['lan', 'wan', 'relay', 'onion'] },
	'relay.start':    { severity: 'info', details: ['hub'] },
	'relay.stop':     { severity: 'info', details: ['hub'] },
	'onion.start':    { severity: 'info', details: ['ephemeral', 'stable'] },
	'onion.stop':     { severity: 'info', details: ['ephemeral', 'stable'] },
	'lockdown':       { severity: 'high', details: ['manual'] },
	'checkup.run':    { severity: 'info', details: ['manual', 'startup'] },
	'deception.hit':  { severity: 'high', details: ['canary', 'tarpit'] },
	'anomaly.flag':   { severity: 'warn', details: ['rate', 'auth', 'errors', 'scan', 'enumerate', 'burst'] },
	'anomaly.block':  { severity: 'high', details: ['rate', 'auth', 'errors', 'scan', 'enumerate', 'burst'] },
};
// Pre-build a detail lookup Set per type (O(1) membership; built once, not per record()).
const DETAIL_SETS = Object.create(null);
for (const t of Object.keys(TYPES)) DETAIL_SETS[t] = new Set(TYPES[t].details);

const SEVERITIES = ['info', 'warn', 'high'];
const DEFAULT_CAP = 200;   // ring capacity (spec §3.2); overwrite oldest past this
const MAX_CAP = 10000;     // absolute guard so a bad opts.capacity can never request unbounded memory

// A type's counter name, derived from the type ('login.ok' -> 'loginOk', 'exposure.open' -> 'exposureOpen'). This is
// the ONLY place the mapping lives, so the counter set can never drift from the vocabulary.
function counterName(type) { return String(type).replace(/\.([a-z])/g, (_m, c) => c.toUpperCase()); }

// A fresh zeroed counter object with exactly one key per vocabulary type — bounded by the fixed TYPES, not by input.
function freshCounters() {
	const c = Object.create(null);
	for (const t of Object.keys(TYPES)) c[counterName(t)] = 0;
	return c;
}

function round2(x) { return Math.round(x * 100) / 100; }

class SecurityState {
	constructor(opts) {
		const o = opts || {};
		this.cap = Number(o.capacity) > 0 ? Math.min(Math.floor(Number(o.capacity)), MAX_CAP) : DEFAULT_CAP;
		this._key = '';
		this._rotateKey();
		this._reset();
	}

	// --- recording ---------------------------------------------------------------------------------------------------
	// Record one event. type/detail must come from the fixed vocabulary; meta carries only { ip, ua, uaClass } and is
	// never retained (only the derived tag/family are kept). Returns the stored event (so a caller can fire an opt-in
	// notification from it) or null when nothing was recorded. NEVER throws and NEVER blocks — it runs on request paths.
	record(type, detail, meta) {
		try {
			if (this._suspended) return null;             // decoy/duress: drop everything, leave no real trace (spec §5.4)
			const def = TYPES[type];
			if (!def) return null;                        // unknown type: no-op, so counters/ring stay bounded by the vocab
			const d = DETAIL_SETS[type].has(String(detail)) ? String(detail) : 'unknown'; // fail closed, never free text
			const m = meta || {};
			const ev = {
				mono: round2(performance.now()),          // monotonic only — no absolute time, so no dated trail
				type: type,
				severity: def.severity,
				ipTag: (m.ip != null && m.ip !== '') ? ipTagWith(this._key, m.ip) : (m.ipTag ? String(m.ipTag).slice(0, 12) : 'local'),
				uaClass: m.uaClass ? String(m.uaClass) : uaFamily(m.ua),
				detail: d,
			};
			this._push(ev);
			this._bump(type, def.severity);
			return ev;
		} catch (_) { return null; }                      // a garbage argument degrades to a no-op, never a 500
	}

	// --- reads -------------------------------------------------------------------------------------------------------
	// Recent events, NEWEST FIRST, bounded. `limit` is clamped to [0, count]; omitted returns all held (<= cap).
	events(limit) {
		const n = this._count;
		let lim = n;
		if (limit != null && isFinite(limit)) lim = Math.max(0, Math.min(Math.floor(Number(limit)), n));
		const out = [];
		for (let i = 0; i < lim; i++) {
			const idx = (this._start + n - 1 - i + this.cap) % this.cap; // walk back from the most recent
			out.push(this._buf[idx]);
		}
		return out;
	}

	// The full current snapshot for the UI / export. `limit` bounds the event list (export passes none = all held).
	snapshot(opts) {
		const o = opts || {};
		const now = performance.now();
		return {
			session: { startedMonotonic: this._startedMono, uptimeSec: Math.max(0, Math.round((now - this._startedMono) / 1000)) },
			counters: Object.assign({}, this.counters),
			bySeverity: Object.assign({}, this.bySeverity),
			events: this.events(o.limit),
			suspended: this._suspended,
			capacity: this.cap,
			held: this._count,
		};
	}

	size() { return this._count; }

	// --- lifecycle ---------------------------------------------------------------------------------------------------
	// Empty the ring and counters AND rotate the IP-tag key, so tags recorded before a clear cannot be correlated with
	// tags recorded after it (spec §5.3). Called by POST /clear, lock-all, and normal shutdown.
	clear() { this._reset(); this._rotateKey(); }

	// Decoy/duress (spec §5.4): while suspended, record() drops everything — no decoy activity ever reaches the real
	// ring, counters, export, or a notification. resume() is called when the decoy mount is torn down.
	suspend() { this._suspended = true; }
	resume() { this._suspended = false; }
	isSuspended() { return this._suspended; }

	// --- internals ---------------------------------------------------------------------------------------------------
	_reset() {
		this._buf = new Array(this.cap);
		this._start = 0;   // index of the oldest held entry
		this._count = 0;   // number of valid entries (<= cap)
		this.counters = freshCounters();
		this.bySeverity = { info: 0, warn: 0, high: 0 };
		this._suspended = false;
		this._startedMono = round2(performance.now());
	}

	_rotateKey() { try { this._key = crypto.randomBytes(32).toString('hex'); } catch (_) { this._key = this._key || String(Date.now()); } }

	_push(ev) {
		if (this._count < this.cap) { this._buf[(this._start + this._count) % this.cap] = ev; this._count++; }
		else { this._buf[this._start] = ev; this._start = (this._start + 1) % this.cap; } // full: overwrite oldest, O(1)
	}

	_bump(type, sev) {
		const c = counterName(type);
		if (Object.prototype.hasOwnProperty.call(this.counters, c)) this.counters[c]++;
		if (Object.prototype.hasOwnProperty.call(this.bySeverity, sev)) this.bySeverity[sev]++;
	}
}

module.exports = { SecurityState, TYPES, SEVERITIES, counterName, DEFAULT_CAP };
