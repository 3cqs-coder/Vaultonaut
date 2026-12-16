'use strict';
// lib/webserver/Throttle.js — SEC-02: make credential attacks expensive and stop an authenticated request flood from
// using the app as a CPU/memory amplifier, WITHOUT ever letting an attacker lock the owner out. Two independent,
// pure, in-memory mechanisms (no disk, bounded, non-blocking):
//
//   1. GlobalLoginThrottle — a sliding-window count of FAILED web logins across ALL sources. The existing per-IP
//      backoff stops one address; this adds a global delay so a spray from many rotating IPs is still slowed. Tiered:
//      a modest number of recent failures adds a short delay, more adds a longer one, and a large number raises a
//      "heightened" flag (the UI can then recommend a security key / local CLI unlock). It NEVER hard-locks: the delay
//      is bounded and the loopback owner is exempt by the caller, so the real owner is never denied access — only
//      slowed, and only when exposed.
//
//   2. BudgetRegistry — a per-key token bucket keyed by session/token/peer, charged by a route COST class
//      (read=1, write=3, heavy=10). A caller that outruns its refilling budget gets 429 + Retry-After instead of
//      being allowed to pin the event loop or the threadpool. Bounded: a hard cap on tracked keys with idle pruning,
//      so a spoofed-source flood can never grow memory without bound (OOM-proof). The loopback owner is exempt by the
//      caller, so normal local use is never throttled.
//
// Everything here is pure logic over an injectable clock (`now`), so the whole module is deterministic and testable
// with no timers, sleeps, or sockets. The web server supplies the real clock and does the (bounded) sleeping.

// ── 1. Global failed-login sliding window ──────────────────────────────────────────────────────────────────────
const LOGIN_WINDOW_MS = 15 * 60 * 1000; // failures older than this no longer count
const LOGIN_MAX_SAMPLES = 2000;         // hard cap on retained timestamps (bounded memory even under a sustained spray)
// Tiers: [failureCountAtOrAbove, delayMs]. Highest matching tier wins. The top tier also sets `heightened`.
const LOGIN_TIERS = [
	{ at: 100, delayMs: 30000, heightened: true },
	{ at: 50, delayMs: 30000, heightened: false },
	{ at: 20, delayMs: 5000, heightened: false },
];

class GlobalLoginThrottle {
	constructor() { this.samples = []; } // ascending epoch-ms of recent failures
	_prune(now) {
		const cut = now - LOGIN_WINDOW_MS;
		// Drop expired from the front (ascending), then clamp total to the cap from the front (keep the most recent).
		let i = 0; while (i < this.samples.length && this.samples[i] < cut) i++;
		if (i) this.samples.splice(0, i);
		if (this.samples.length > LOGIN_MAX_SAMPLES) this.samples.splice(0, this.samples.length - LOGIN_MAX_SAMPLES);
	}
	fail(now) { now = now || Date.now(); this.samples.push(now); this._prune(now); }
	count(now) { now = now || Date.now(); this._prune(now); return this.samples.length; }
	// The delay to impose before answering a failed login right now, and whether the situation is heightened.
	status(now) {
		const n = this.count(now);
		for (const t of LOGIN_TIERS) if (n >= t.at) return { delayMs: t.delayMs, heightened: t.heightened, count: n };
		return { delayMs: 0, heightened: false, count: n };
	}
	delayMs(now) { return this.status(now).delayMs; }
	heightened(now) { return this.status(now).heightened; }
	clear() { this.samples.length = 0; }
}

// ── 2. Per-key request budget (token bucket) ───────────────────────────────────────────────────────────────────
// Route cost classes. A heavy route (a big parse, a copy, an index build, OCR, crypto rotation) costs far more than a
// cheap read, so a caller cannot cheaply ask the app to do expensive work in a loop. The HEAVY set is the single list
// of the genuinely expensive endpoints; everything else costs by scope (write > read).
const HEAVY_ROUTES = new Set([
	'content-reindex', 'content-search', 'ocr', 'backup', 'restore', 'restore-from-backup', 'restore-drill',
	'restore-version', 'disperse', 'reconstruct', 'repair', 'shards-repair', 'shards-inspect', 'scrub-now', 'import',
	'import-files', 'pack', 'unpack', 'rotate', 'rotate-owner-key', 'verify-backup', 'audit', 'fingerprint', 'snapshot',
	'seal', 'unseal', 'heal', 'receive-vault', 'recovery-kit', 'vault-size', 'threshold-key', 'reconstruct',
	// These are read-scoped but do disproportionate per-call work, so a loop of them must not be charged as a cheap
	// read on an exposed bind: the two security reads re-run the whole per-vault security gather (share I/O that scales
	// with the vault count), and the listener scan re-reads /proc or re-spawns an OS enumeration tool every call
	// (nothing is cached). Already bounded/OOM-proof in their own right; this charges them fairly. The loopback owner
	// (the UI's own polling) is exempt from the budget entirely, so this never affects local use.
	'security/exposure', 'security/checkup', 'security/listeners',
]);
const COST = { read: 1, write: 3, heavy: 10 };
function routeCost(name, scope) {
	if (HEAVY_ROUTES.has(String(name || ''))) return COST.heavy;
	return scope === 'read' ? COST.read : (scope === 'admin' || scope === 'write' ? COST.write : COST.write);
}

// Token-bucket defaults: a generous steady rate with burst headroom, sized so ordinary interactive use (even a busy UI
// poll + a few actions) never trips, while a tight loop of heavy calls does. Per key (session/token/peer).
const BUCKET_CAPACITY = 240;     // burst headroom (cost units)
const BUCKET_REFILL_PER_SEC = 20; // sustained refill (cost units/sec)
const MAX_KEYS = 4096;           // hard cap on tracked keys (bounded memory)
const KEY_IDLE_MS = 30 * 60 * 1000; // prune a key untouched this long

class BudgetRegistry {
	constructor(opts) {
		opts = opts || {};
		this.capacity = opts.capacity > 0 ? opts.capacity : BUCKET_CAPACITY;
		this.refillPerSec = opts.refillPerSec > 0 ? opts.refillPerSec : BUCKET_REFILL_PER_SEC;
		this.maxKeys = opts.maxKeys > 0 ? opts.maxKeys : MAX_KEYS;
		this.map = new Map(); // key -> { tokens, last }
	}
	_bucket(key, now) {
		let b = this.map.get(key);
		if (!b) { b = { tokens: this.capacity, last: now }; this.map.set(key, b); this._evict(now); }
		else { // refill since last touch, capped at capacity
			const refill = ((now - b.last) / 1000) * this.refillPerSec;
			if (refill > 0) b.tokens = Math.min(this.capacity, b.tokens + refill);
			b.last = now;
			this.map.delete(key); this.map.set(key, b); // move to most-recent (LRU order)
		}
		return b;
	}
	// Charge `cost` to `key`. Returns { ok, retryAfterMs, remaining }. When the bucket lacks the tokens, nothing is
	// deducted and retryAfterMs says how long until it would refill enough.
	take(key, cost, now) {
		now = now || Date.now();
		cost = Number(cost) > 0 ? Number(cost) : 1;
		const b = this._bucket(String(key || ''), now);
		if (b.tokens >= cost) { b.tokens -= cost; return { ok: true, retryAfterMs: 0, remaining: Math.floor(b.tokens) }; }
		const deficit = cost - b.tokens;
		const retryAfterMs = Math.ceil((deficit / this.refillPerSec) * 1000);
		return { ok: false, retryAfterMs, remaining: Math.floor(b.tokens) };
	}
	_evict(now) {
		// Prune idle keys first, then hard-cap by evicting the least-recently-used (Map keeps insertion/refresh order).
		if (this.map.size <= this.maxKeys) return;
		for (const [k, b] of this.map) { if (now - b.last > KEY_IDLE_MS) this.map.delete(k); if (this.map.size <= this.maxKeys) return; }
		while (this.map.size > this.maxKeys) { const oldest = this.map.keys().next().value; if (oldest === undefined) break; this.map.delete(oldest); }
	}
	size() { return this.map.size; }
	clear() { this.map.clear(); }
}

module.exports = {
	GlobalLoginThrottle, BudgetRegistry, routeCost,
	COST, HEAVY_ROUTES, LOGIN_WINDOW_MS, LOGIN_TIERS, BUCKET_CAPACITY, BUCKET_REFILL_PER_SEC, MAX_KEYS,
};
