'use strict';
// lib/webserver/Anomaly.js — SEC-07 behavioral anomaly scoring. A deterministic, signature-free read of HOW a source
// is behaving over a short sliding window, so machine-speed abuse (credential spraying, endpoint scanning, sequential
// id enumeration, request floods) is slowed or briefly blocked even when no single rule is tripped — and the owner can
// see WHY a source was throttled. It complements, and never replaces, the existing fixed throttles (the global
// anti-spray window and the per-source request budget): those bound raw rate; this reads PATTERN.
//
// Standing rules, by construction:
//   • Non-blocking: pure arithmetic over small in-memory windows. No I/O, no await, nothing that can stall the loop.
//   • OOM-proof: the number of tracked sources is hard-capped with LRU eviction, and each source keeps at most a capped
//     ring of recent request marks. A flood from spoofed/rotating sources evicts oldest-first and can never grow memory
//     without bound. Everything is time-trimmed to the window on read.
//   • Crash-proof: every public method is defended and returns a safe default; a garbage argument can never throw into
//     the request path.
//   • No-trace: in memory only, nothing persisted, no absolute wall-clock stored — marks use a caller-supplied
//     monotonic-ish millisecond stamp. Cleared wholesale on lockdown/lock-all via the caller.
//   • Never the owner: the caller applies this ONLY on an exposed bind and never to a loopback peer, so the local owner
//     is never scored, delayed, or blocked (the same exemption every other exposed-only gate uses).
//   • Single source: the 0–100 score is one pure function (scoreFeatures) of the extracted features, so the scorer can
//     be unit-tested in isolation and the thresholds live in one place.
//
// The score is a weighted, clamped sum of independent behavioral signals; each signal is itself clamped so no single
// one can dominate and the total is always 0–100. Thresholds map the score to an action: allow, delay (add latency),
// or block (a short, self-expiring hold). A block is sticky for a cooldown so a source cannot immediately resume.

const WINDOW_MS = 60 * 1000;        // the sliding behavioral window
const MAX_SOURCES = 4096;           // hard cap on tracked sources (LRU-evicted) — bounds memory under a spoofed flood
const MAX_MARKS = 128;              // hard cap on recent marks kept per source. Well above where every score signal
                                    // saturates (rate at ~100, scan at ~25 distinct, enumerate/burst far lower), so it
                                    // costs no detection while halving the worst-case memory ceiling (sources × marks).
const BLOCK_COOLDOWN_MS = 60 * 1000; // once blocked, stay blocked at least this long (self-expiring)

// The canonical set of reason codes scoreFeatures can emit — the SINGLE SOURCE the other layers align to: the
// SecurityState anomaly.flag/anomaly.block detail sets and the UI reason phrases (secEvtD_*). The tests derive their
// coverage from this list, so adding a reason here forces those surfaces to be updated (and scoreFeatures is checked
// to emit only these). Keep in sync with the add(...) calls in scoreFeatures.
const REASONS = ['rate', 'auth', 'errors', 'scan', 'enumerate', 'burst'];

const DELAY_AT = 50;                // score >= this -> add latency
const BLOCK_AT = 80;                // score >= this -> short block
const DELAY_MAX_MS = 2000;          // the most latency a delayed request is given (bounded, never a hang)

// Normalize a path to a TEMPLATE (numeric and hex/uuid id segments collapsed to "#") and pull the LAST numeric id, so
// distinct-endpoint scanning is counted by template while sequential-id enumeration is detected from the id. Pure.
function templateOf(pathRaw) {
	let p = String(pathRaw == null ? '' : pathRaw);
	const q = p.indexOf('?'); if (q >= 0) p = p.slice(0, q);
	p = p.toLowerCase();
	let lastId = null;
	const segs = p.split('/').map((s) => {
		if (/^\d+$/.test(s)) { lastId = parseInt(s, 10); return '#'; }
		if (/^[0-9a-f]{8,}$/.test(s) || /^[0-9a-f-]{16,}$/.test(s)) return '#'; // long hex / uuid-ish id
		return s;
	});
	return { template: segs.join('/'), id: lastId };
}

// Extract the behavioral features from a source's marks within the window ending at `nowMs`. Pure: no state, no clock.
// A mark is { t, template, id, err4xx:boolean, authFail:boolean }.
function features(marks, nowMs) {
	const from = nowMs - WINDOW_MS;
	const win = [];
	for (const m of marks) if (m && m.t >= from) win.push(m);
	const total = win.length;
	const templates = new Set();
	let err4xx = 0, authFails = 0;
	const idsByTemplate = new Map();
	const secBuckets = new Map(); // 1-second bucket -> count, for burst detection
	for (const m of win) {
		templates.add(m.template);
		if (m.err4xx) err4xx++;
		if (m.authFail) authFails++;
		if (m.id != null) { if (!idsByTemplate.has(m.template)) idsByTemplate.set(m.template, []); idsByTemplate.get(m.template).push(m.id); }
		const b = Math.floor(m.t / 1000);
		secBuckets.set(b, (secBuckets.get(b) || 0) + 1);
	}
	// Longest run of CONSECUTIVE ids on any one template (id enumeration): sort unique ids, find the longest +1 streak.
	let seqRun = 0;
	for (const ids of idsByTemplate.values()) {
		const uniq = [...new Set(ids)].sort((a, b) => a - b);
		let run = uniq.length ? 1 : 0, best = run;
		for (let i = 1; i < uniq.length; i++) { run = (uniq[i] === uniq[i - 1] + 1) ? run + 1 : 1; if (run > best) best = run; }
		if (best > seqRun) seqRun = best;
	}
	let burst = 0;
	for (const c of secBuckets.values()) if (c > burst) burst = c;
	return { total, distinctTemplates: templates.size, err4xx, authFails, seqRun, burst };
}

function clamp(n, lo, hi) { return n < lo ? lo : (n > hi ? hi : n); }

// The one deterministic scorer: features -> { score 0–100, reasons[] }. Each signal is independently clamped so no one
// signal can saturate the score alone, and the dominant reason is reported first so the owner sees WHY. Pure.
function scoreFeatures(f) {
	const g = f || {};
	const total = Number(g.total) || 0;
	const parts = [];
	const add = (code, pts) => { if (pts > 0) parts.push({ code, pts: Math.round(pts) }); };
	add('rate', clamp((total - 40) * 0.5, 0, 30));                                   // sustained high request rate
	add('auth', clamp((Number(g.authFails) || 0) * 10, 0, 60));                       // repeated auth failures (spray): 5 fails alone -> the delay tier, but auth alone (cap 60) never hard-blocks a fat-fingering user
	add('errors', total >= 10 ? clamp((((Number(g.err4xx) || 0) / total) - 0.3) * 60, 0, 20) : 0); // high 4xx ratio with volume (probing)
	add('scan', clamp(((Number(g.distinctTemplates) || 0) - 15) * 2, 0, 20));         // many distinct endpoints fast
	add('enumerate', clamp(((Number(g.seqRun) || 0) - 3) * 6, 0, 25));                // sequential id enumeration
	add('burst', clamp(((Number(g.burst) || 0) - 20) * 1, 0, 15));                    // a one-second spike
	const score = clamp(parts.reduce((s, p) => s + p.pts, 0), 0, 100);
	parts.sort((a, b) => b.pts - a.pts);
	return { score: Math.round(score), reasons: parts };
}

// Map a score (and any live block) to an action. The dominant reason code is the event detail the caller records.
function actionFor(score, blocked) {
	if (blocked || score >= BLOCK_AT) return 'block';
	if (score >= DELAY_AT) return 'delay';
	return 'allow';
}

class Anomaly {
	constructor(opts) {
		const o = opts || {};
		this._sources = new Map(); // key -> { marks:[], blockedUntil:number }  (insertion-ordered -> LRU)
		this._maxSources = Number(o.maxSources) > 0 ? Number(o.maxSources) : MAX_SOURCES;
		this._now = typeof o.now === 'function' ? o.now : () => Date.now();
	}

	_get(key) {
		let s = this._sources.get(key);
		if (s) { this._sources.delete(key); this._sources.set(key, s); return s; } // bump LRU recency
		s = { marks: [], blockedUntil: 0, lastAction: 'allow' };
		this._sources.set(key, s);
		while (this._sources.size > this._maxSources) { const oldest = this._sources.keys().next().value; this._sources.delete(oldest); } // evict oldest
		return s;
	}

	// Record one request's features for a source. `path` is normalized to a template here (single place). Never throws.
	note(key, signal) {
		try {
			if (key == null) return;
			const sig = signal || {};
			const nowMs = Number.isFinite(sig.nowMs) ? sig.nowMs : this._now();
			const t = templateOf(sig.path);
			const status = Number(sig.status) || 0;
			const s = this._get(String(key));
			s.marks.push({ t: nowMs, template: t.template, id: t.id, err4xx: status >= 400 && status < 500, authFail: !!sig.authFail || status === 401 });
			// Trim to the window AND the hard mark cap, so a source's memory is doubly bounded.
			const from = nowMs - WINDOW_MS;
			if (s.marks.length > MAX_MARKS || (s.marks.length && s.marks[0].t < from)) {
				s.marks = s.marks.filter((m) => m.t >= from);
				if (s.marks.length > MAX_MARKS) s.marks = s.marks.slice(s.marks.length - MAX_MARKS);
			}
		} catch (_) {}
	}

	// Read-only verdict for a source from its current window: { action, score, reason, delayMs, blocked }. No writes,
	// so it is safe to call for every source when listing. Never throws — fails OPEN (allow) on any error.
	decide(key) {
		try {
			const s = this._sources.get(String(key));
			const nowMs = this._now();
			if (!s) return { action: 'allow', score: 0, reason: null, delayMs: 0, blocked: false };
			const blocked = s.blockedUntil > nowMs;
			const { score, reasons } = scoreFeatures(features(s.marks, nowMs));
			const action = actionFor(score, blocked);
			const reason = reasons.length ? reasons[0].code : (blocked ? 'rate' : null);
			const delayMs = action === 'delay' ? clamp(Math.round((score - DELAY_AT) / (BLOCK_AT - DELAY_AT) * DELAY_MAX_MS), 0, DELAY_MAX_MS) : 0;
			return { action, score, reason, delayMs, blocked: action === 'block' };
		} catch (_) { return { action: 'allow', score: 0, reason: null, delayMs: 0, blocked: false }; }
	}

	// The request-path verdict: like decide, but it also applies the sticky block (a block is held for a cooldown so a
	// source cannot resume the instant its score dips) and reports `changed` — true only when the action TIER rose to a
	// new level since this source was last observed — so the caller records one timeline event per escalation, never one
	// per blocked request. Mutating; never throws (fails OPEN).
	observe(key) {
		try {
			const s = this._get(String(key));
			const nowMs = this._now();
			const { score, reasons } = scoreFeatures(features(s.marks, nowMs));
			if (score >= BLOCK_AT) s.blockedUntil = Math.max(s.blockedUntil, nowMs + BLOCK_COOLDOWN_MS);
			const blocked = s.blockedUntil > nowMs;
			const action = actionFor(score, blocked);
			const reason = reasons.length ? reasons[0].code : (blocked ? 'rate' : null);
			const delayMs = action === 'delay' ? clamp(Math.round((score - DELAY_AT) / (BLOCK_AT - DELAY_AT) * DELAY_MAX_MS), 0, DELAY_MAX_MS) : 0;
			const rank = { allow: 0, delay: 1, block: 2 };
			const changed = rank[action] > rank[s.lastAction || 'allow']; // only on an escalation, so de-escalation is silent
			s.lastAction = action;
			return { action, score, reason, delayMs, blocked: action === 'block', changed };
		} catch (_) { return { action: 'allow', score: 0, reason: null, delayMs: 0, blocked: false, changed: false }; }
	}

	// The sources currently flagged (delay/block tier), newest-activity first, for the owner's "why was this throttled"
	// view. Returns at most `limit` plain rows: { key, score, action, reason, blocked }. No raw mark data leaves here.
	list(limit) {
		const out = [];
		try {
			const nowMs = this._now();
			const n = Number(limit) > 0 ? Math.min(Number(limit), this._maxSources) : 100;
			const keys = [...this._sources.keys()].reverse(); // most-recent first (insertion order bumped on access)
			for (const key of keys) {
				if (out.length >= n) break;
				const d = this.decide(key);
				if (d.action === 'allow') continue;
				out.push({ key, score: d.score, action: d.action, reason: d.reason, blocked: d.blocked });
			}
		} catch (_) {}
		return out;
	}

	// Clear one source (the owner forgives it) or, with no key, every source. Never throws.
	clear(key) { try { if (key == null) this._sources.clear(); else this._sources.delete(String(key)); } catch (_) {} }

	size() { return this._sources.size; }
}

module.exports = { Anomaly, scoreFeatures, features, templateOf, actionFor, REASONS, WINDOW_MS, DELAY_AT, BLOCK_AT, MAX_SOURCES, MAX_MARKS };
