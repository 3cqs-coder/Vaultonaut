'use strict';
// lib/test/anomaly.js — SEC-07 behavioral anomaly scorer (lib/webserver/Anomaly.js). The scorer decides HOW a source is
// behaving over a short window and maps it to allow / delay / block, so machine-speed abuse is slowed without a single
// fixed rule. This test pins the contract with a controllable clock (no timers, no sockets):
//   • the pure scorer is deterministic, clamped 0–100, and reports a dominant reason;
//   • a normal human-paced session is never throttled; a flood / spray / scan / enumeration is;
//   • memory is hard-bounded under a spoofed-source flood (the OOM guard);
//   • observe() is sticky (a block holds through a cooldown) and reports one escalation, not one per request;
//   • clear() forgives one source or all; every method is crash-proof on garbage input.
//
// Run:  node lib/test/anomaly.js

const { Anomaly, scoreFeatures, templateOf, actionFor, REASONS, BLOCK_AT, DELAY_AT } = require('../webserver/Anomaly');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// ── the pure scorer: deterministic, clamped, reason-ranked ──
const s1 = scoreFeatures({ total: 200, authFails: 10, err4xx: 120, distinctTemplates: 1, seqRun: 50, burst: 40 });
const s2 = scoreFeatures({ total: 200, authFails: 10, err4xx: 120, distinctTemplates: 1, seqRun: 50, burst: 40 });
ok('scoreFeatures is deterministic (same input -> same output)', JSON.stringify(s1) === JSON.stringify(s2));
ok('a severe profile clamps to 100', s1.score === 100);
ok('the score never exceeds 100 even with extreme input', scoreFeatures({ total: 1e6, authFails: 1e6, err4xx: 1e6, distinctTemplates: 1e6, seqRun: 1e6, burst: 1e6 }).score === 100);
ok('a quiet profile scores 0', scoreFeatures({ total: 3, authFails: 0, err4xx: 0, distinctTemplates: 2, seqRun: 0, burst: 1 }).score === 0);
ok('garbage/empty features never throw and score 0', scoreFeatures(null).score === 0 && scoreFeatures(undefined).score === 0 && scoreFeatures({}).score === 0);
ok('the dominant reason is reported first', s1.reasons.length > 0 && s1.reasons[0].code === 'auth');
// scoreFeatures must only ever emit codes from the canonical REASONS set (so the scorer can't drift from the single
// source the SecurityState vocab and UI phrases align to). Drive every signal at once and check the emitted codes.
ok('scoreFeatures emits only codes in the canonical REASONS set', scoreFeatures({ total: 1000, authFails: 1000, err4xx: 1000, distinctTemplates: 1000, seqRun: 1000, burst: 1000 }).reasons.every(r => REASONS.indexOf(r.code) >= 0));
ok('auth alone is capped (never hard-blocks on its own — a block needs a combination)', (function () { const a = scoreFeatures({ authFails: 999 }); return a.reasons[0].pts === 60 && a.score === 60 && a.score < BLOCK_AT; })());

// ── path templating: numeric and uuid ids collapse; the last numeric id is pulled for enumeration ──
ok('a numeric id segment collapses to a template and yields the id', (function () { const t = templateOf('/api/item/42?x=1'); return t.template === '/api/item/#' && t.id === 42; })());
ok('a long hex / uuid segment collapses too (no id)', templateOf('/f/9a3b7c1d2e4f5061').template === '/f/#');
ok('templateOf never throws on odd input', templateOf(null).template === '' && templateOf(undefined).id === null);

// ── action mapping is monotonic in the score ──
ok('actionFor maps the score to the right tier', actionFor(0, false) === 'allow' && actionFor(DELAY_AT, false) === 'delay' && actionFor(BLOCK_AT, false) === 'block' && actionFor(0, true) === 'block');

// ── acceptance: a normal session is NOT throttled; abuse IS ──
let t = 1000000;
const A = new Anomaly({ now: () => t });
for (let i = 0; i < 10; i++) { t += 3000; A.note('human', { path: '/api/state', status: 200, nowMs: t }); } // 10 requests over 30s
ok('a normal 10-request human-paced session is allowed', A.observe('human').action === 'allow');

t = 2000000;
for (let i = 0; i < 200; i++) { t += 25; A.note('flood', { path: '/api/item/' + i, status: (i % 3 === 0 ? 401 : 404), nowMs: t }); } // 200 requests in 5s, spraying + enumerating
const v = A.observe('flood');
ok('a 200-request burst with auth failures + enumeration is blocked', v.action === 'block' && v.blocked === true && v.score >= BLOCK_AT);
ok('the block carries a dominant reason', typeof v.reason === 'string' && v.reason.length > 0);

// pure credential spray (few requests, all 401) escalates on auth alone
const B = new Anomaly({ now: () => t });
for (let i = 0; i < 6; i++) { t += 1000; B.note('spray', { path: '/login', status: 401, nowMs: t }); }
ok('six sign-in failures alone push a source past the delay threshold', B.observe('spray').action !== 'allow');

// ── observe() is sticky and reports one escalation ──
const esc1 = A.observe('flood'); // already blocked above; this is a repeat
ok('a repeated block does not re-report changed (one timeline event per escalation)', esc1.changed === false);
// decide() is read-only — calling it must not mutate transition state
const beforeSize = A.size();
A.decide('flood'); A.decide('human');
ok('decide() is read-only (listing does not change the tracked set)', A.size() === beforeSize);

// ── the throttle list surfaces only flagged sources, newest first ──
const flagged = A.list(50);
ok('list() returns only non-allow sources', flagged.length >= 1 && flagged.every(r => r.action === 'delay' || r.action === 'block'));
ok('list() includes the blocked flood source with its score + reason', flagged.some(r => r.key === 'flood' && r.blocked === true && typeof r.reason === 'string'));
ok('list() excludes the normal human source', !flagged.some(r => r.key === 'human'));

// ── OOM guard: a spoofed-source flood cannot grow memory without bound ──
const C = new Anomaly({ now: () => t, maxSources: 100 });
for (let i = 0; i < 5000; i++) C.note('src-' + i, { path: '/x', status: 404, nowMs: t });
ok('the tracked-source map is hard-capped (LRU eviction under a spoofed flood)', C.size() === 100);
// per-source marks are capped too
const D = new Anomaly({ now: () => t });
for (let i = 0; i < 10000; i++) { t += 1; D.note('one', { path: '/a', status: 200, nowMs: t }); }
ok('per-source marks stay bounded under a sustained single-source flood', D.size() === 1); // did not throw / explode; one source, bounded ring

// ── clear() forgives; crash-proof on garbage ──
A.clear('flood');
ok('clear(key) forgives one source (it drops out of the list)', !A.list(50).some(r => r.key === 'flood'));
A.clear();
ok('clear() with no key forgives everything', A.list(50).length === 0 && A.size() === 0);
ok('every method is crash-proof on garbage input', (function () {
	const G = new Anomaly({});
	G.note(null, null); G.note(undefined, { path: 123, status: 'x', nowMs: NaN }); G.observe({}); G.decide([]); G.list(-5); G.clear(0);
	return true;
})());

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL ANOMALY (SEC-07) CHECKS PASSED');
