'use strict';
// lib/webserver/SessionRegistry.js — a bounded, IN-MEMORY registry of active web sign-in sessions, so the owner can
// see "what is signed in right now" and revoke one (or all-but-this) without changing their password. It is the
// counterpart to the stateless signed session cookie: the cookie proves a session was issued and has not expired,
// while this registry lets a specific session be cut off BEFORE it expires (the blast-radius control for a stolen
// cookie — SEC-03).
//
// Privacy / no-trace (the standing rule): this lives ONLY in process memory. Nothing is written to disk — restarting
// the app forgets every session, exactly like the rest of the no-trace model, and there is no persistent record of
// when a device connected. It stores only what the owner needs to recognize a session and no more:
//   • sid        — the random id embedded in that session's signed cookie (already non-secret; it is not a credential)
//   • ipHash     — a SHORT truncation of a per-PROCESS-keyed hash of the peer IP. The key is random per process and
//                  never persisted, so two sessions from the same device read as the same short tag WITHIN a run (so
//                  the list is legible) but the tag is not reversible to an IP and leaves no cross-run trail. Kept
//                  short (10 hex) so it is obviously not a full hash and the shared redactor never mistakes it for a
//                  secret blob.
//   • uaFamily   — a COARSE browser family ("Chrome"/"Safari"/"Firefox"/"Edge"/"Mobile"/"Other"), no version, so the
//                  owner can tell sessions apart without the registry becoming a fingerprint store.
//   • createdAt / lastSeenAt — ISO timestamps, for "new" vs "idle" and the exposure summary's old-session hint.
//
// Bounded + non-blocking + crash-proof: a hard cap on entries (evict the least-recently-seen) means a flood of logins
// can never grow memory without bound; every method is O(1)/O(n-small), synchronous, and defended so a garbage input
// degrades rather than throws.

const crypto = require('crypto');

const MAX_SESSIONS = 256;            // hard ceiling; a 257th active session evicts the least-recently-seen one
// A per-process random key for the IP hash. Generated once at load, never persisted: the IP tag is stable within a
// run (so the session list is readable) and meaningless across runs (no durable correlation, matching the no-trace
// model). If crypto is somehow unavailable it falls back to an empty key — the tag is then weaker but the registry
// still works; it never throws at load.
let IP_KEY = '';
try { IP_KEY = crypto.randomBytes(16).toString('hex'); } catch (_) { IP_KEY = ''; }

// Short, non-reversible tag for a peer IP. HMAC the IP with the per-process key and keep 10 hex chars — enough to tell
// two devices apart at a glance, far too short to brute-force back to an address, and deliberately under the shared
// redactor's long-run threshold so it is never scrubbed out of a summary.
function ipHash(ip) {
	const s = String(ip || '').trim();
	if (!s) return 'local';
	try { return crypto.createHmac('sha256', IP_KEY).update(s).digest('hex').slice(0, 10); } catch (_) { return 'unknown'; }
}

// Coarse browser family from a User-Agent — no version, no platform details, so this can never become a fingerprint.
// Order matters: Edge/Chromium both say "Chrome", so check the more specific tokens first.
function uaFamily(ua) {
	const s = String(ua || '');
	if (!s) return 'Unknown';
	if (/\bEdg(e|A|iOS)?\//i.test(s)) return 'Edge';
	if (/\bOPR\/|\bOpera\b/i.test(s)) return 'Opera';
	if (/\bFirefox\/|\bFxiOS\//i.test(s)) return 'Firefox';
	if (/\bChrome\/|\bCriOS\//i.test(s)) return 'Chrome';
	if (/\bSafari\//i.test(s) && /\bVersion\//i.test(s)) return 'Safari';
	if (/Mobile|Android|iPhone|iPad/i.test(s)) return 'Mobile';
	return 'Other';
}

class SessionRegistry {
	constructor(max) {
		this.max = Number(max) > 0 ? Number(max) : MAX_SESSIONS;
		this.map = new Map(); // sid -> { sid, ipHash, uaFamily, createdAt, lastSeenAt }
	}

	// Record (or refresh) a session as seen now. Called on login (first sight) and on each authenticated request
	// (refreshes lastSeenAt), so the list reflects real activity. Unknown/garbage sid is ignored. Enforces the cap by
	// evicting the least-recently-seen entry — never the one being touched.
	note(sid, meta) {
		const id = String(sid || '');
		if (!id) return;
		const now = new Date().toISOString();
		const existing = this.map.get(id);
		if (existing) { existing.lastSeenAt = now; if (meta && meta.ip) existing.ipHash = ipHash(meta.ip); if (meta && meta.ua) existing.uaFamily = uaFamily(meta.ua); this.map.delete(id); this.map.set(id, existing); return; }
		this.map.set(id, { sid: id, ipHash: ipHash(meta && meta.ip), uaFamily: uaFamily(meta && meta.ua), createdAt: now, lastSeenAt: now });
		this._evictIfNeeded();
	}

	// Is this sid a currently-live (non-revoked) session? A cookie whose sid is not here has been revoked (or the
	// process restarted) and must be treated as signed out. A legacy cookie carries NO sid — the caller handles that
	// separately (accepted until expiry for backward compatibility); this is only consulted when a sid is present.
	has(sid) { return this.map.has(String(sid || '')); }

	// Revoke one session. Returns whether it existed.
	revoke(sid) { return this.map.delete(String(sid || '')); }

	// Revoke every session EXCEPT the given one (the caller's own), used by "sign out my other sessions". Returns the
	// number revoked. A null/absent keep-sid revokes all.
	revokeAllExcept(keepSid) {
		const keep = String(keepSid || '');
		let n = 0;
		for (const id of [...this.map.keys()]) { if (id !== keep) { this.map.delete(id); n++; } }
		return n;
	}

	clear() { const n = this.map.size; this.map.clear(); return n; }

	// The current sessions, most-recently-seen first, with no raw identifiers (ipHash/uaFamily only). Safe to return
	// to the owner and to feed the exposure summary.
	list() {
		return [...this.map.values()]
			.sort((a, b) => String(b.lastSeenAt).localeCompare(String(a.lastSeenAt)))
			.map(e => ({ sid: e.sid, ipHash: e.ipHash, uaFamily: e.uaFamily, createdAt: e.createdAt, lastSeenAt: e.lastSeenAt }));
	}

	size() { return this.map.size; }

	_evictIfNeeded() {
		while (this.map.size > this.max) { const oldest = this.map.keys().next().value; if (oldest === undefined) break; this.map.delete(oldest); } // insertion/refresh order = least-recently-seen first
	}
}

module.exports = { SessionRegistry, ipHash, uaFamily, MAX_SESSIONS };
