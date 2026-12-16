'use strict';
// lib/test/throttle.js — SEC-02 global auth throttle + per-key request budgets. Both mechanisms are pure logic over
// an injected clock, so they are pinned deterministically with no timers:
//   • GlobalLoginThrottle: a spray of failures across many sources crosses the tiers (short → long delay → heightened);
//     the window slides so old failures stop counting; the sample buffer is bounded (no unbounded growth); and a
//     handful of failures imposes no delay (the owner mistyping twice is never slowed).
//   • BudgetRegistry: a caller within budget is allowed; a heavy loop is refused with a Retry-After; the bucket
//     refills over time; route cost classes rank read < write < heavy; and tracked keys are bounded (OOM-proof).
// No I/O, no engine, no network.
//
// Run:  node lib/test/throttle.js

const Throttle = require('../webserver/Throttle');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const T0 = 1_000_000_000_000;

// ── GlobalLoginThrottle ──
{
	const g = new Throttle.GlobalLoginThrottle();
	ok('no failures → no delay', g.delayMs(T0) === 0 && g.heightened(T0) === false);
	for (let i = 0; i < 5; i++) g.fail(T0 + i);
	ok('a few failures still impose no delay (owner typo is not punished)', g.delayMs(T0 + 10) === 0);
	for (let i = 0; i < 20; i++) g.fail(T0 + 100 + i);
	ok('~20 failures cross the first tier (a short delay)', g.delayMs(T0 + 200) === 5000);
	for (let i = 0; i < 40; i++) g.fail(T0 + 300 + i);
	ok('~50 failures cross the next tier (a longer delay)', g.delayMs(T0 + 400) === 30000);
	for (let i = 0; i < 60; i++) g.fail(T0 + 500 + i);
	ok('~100 failures raise the heightened flag', g.heightened(T0 + 600) === true && g.status(T0 + 600).count >= 100);

	// The window slides: far in the future, the old failures no longer count.
	const later = T0 + Throttle.LOGIN_WINDOW_MS + 10_000;
	ok('failures outside the window stop counting', g.count(later) === 0 && g.delayMs(later) === 0);

	// Bounded: a huge spray never grows the buffer without bound.
	const g2 = new Throttle.GlobalLoginThrottle();
	for (let i = 0; i < 10000; i++) g2.fail(T0 + i);
	ok('the failure buffer is bounded under a huge spray', g2.samples.length <= 2000);
}

// ── BudgetRegistry ──
{
	const b = new Throttle.BudgetRegistry({ capacity: 100, refillPerSec: 10 });
	ok('a first cheap call is allowed', b.take('sessionA', Throttle.COST.read, T0).ok === true);
	// Drain the bucket with heavy calls.
	let refusedAt = -1;
	for (let i = 0; i < 50; i++) { const r = b.take('sessionA', Throttle.COST.heavy, T0); if (!r.ok) { refusedAt = i; break; } }
	ok('a heavy loop is eventually refused', refusedAt >= 0);
	const refused = b.take('sessionA', Throttle.COST.heavy, T0);
	ok('a refusal carries a positive Retry-After', refused.ok === false && refused.retryAfterMs > 0);
	// A different key has its own budget (one abuser does not starve another session).
	ok('a different key has an independent budget', b.take('sessionB', Throttle.COST.heavy, T0).ok === true);
	// The bucket refills over time.
	ok('the bucket refills after enough time passes', b.take('sessionA', Throttle.COST.read, T0 + 60_000).ok === true);
}

// ── route cost classes ──
{
	ok('a read route is the cheapest', Throttle.routeCost('shares', 'read') === Throttle.COST.read);
	ok('a write route costs more than a read', Throttle.routeCost('mount', 'write') > Throttle.routeCost('shares', 'read'));
	ok('a heavy route is the most expensive regardless of scope', Throttle.routeCost('content-reindex', 'write') === Throttle.COST.heavy && Throttle.routeCost('content-search', 'read') === Throttle.COST.heavy);
	// The read-scoped security reads that re-run the per-vault gather or the live listener scan on each call must be
	// metered as heavy (by their slash-form route name, as RouteScopes classifies them), so a remote caller cannot poll
	// them cheaply in a loop on an exposed bind. Pins the fair-cost decision against a silent drop from HEAVY_ROUTES.
	for (const r of ['security/exposure', 'security/checkup', 'security/listeners']) {
		ok('the ' + r + ' read is metered as heavy', Throttle.routeCost(r, 'read') === Throttle.COST.heavy);
	}
	ok('cost order is read < write < heavy', Throttle.COST.read < Throttle.COST.write && Throttle.COST.write < Throttle.COST.heavy);
}

// ── bounded key map (OOM-proof under a spoofed-source flood) ──
{
	const b = new Throttle.BudgetRegistry({ capacity: 10, refillPerSec: 1, maxKeys: 100 });
	for (let i = 0; i < 5000; i++) b.take('ip-' + i, 1, T0 + i);
	ok('the tracked-key map never exceeds its cap under a key flood', b.size() <= 100);
}

// ── resilience ──
{
	const b = new Throttle.BudgetRegistry();
	let threw = false;
	try { b.take(null, 0, T0); b.take(undefined); b.take('k', -5, T0); new Throttle.GlobalLoginThrottle().status(); Throttle.routeCost(); } catch (_) { threw = true; }
	ok('garbage input never throws', threw === false);
}

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL THROTTLE CHECKS PASSED');
