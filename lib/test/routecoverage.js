'use strict';
// lib/test/routecoverage.js — SEC-14 route coverage + gate-strength audit. Classification lives in ONE place
// (lib/webserver/RouteScopes.js); this test is the guard that keeps it honest against the routes actually registered
// in the web server:
//   1. COVERAGE — every /api route registered in index.js is classified (no route resolves to the unknown→admin
//      fallback). A new route that nobody classified FAILS CI here, which is the point.
//   2. NO ORPHANS — every name in the classification maps to a real registered route (so the table cannot rot with
//      entries for routes that were renamed or removed).
//   3. NO DUPLICATES — no route name appears in two scope sets (an ambiguous classification).
//   4. GATE STRENGTH — no mutating route is classified read. Every route whose name carries a known mutation verb
//      must be write or admin, so a read-scoped token can never reach a route that changes state.
//   5. SCOPE ORDER — the rank/scopeAllows helpers implement read < write < admin correctly.
// Static analysis only: it reads index.js as text and the pure RouteScopes module. No engine, no network, no server.
//
// Run:  node lib/test/routecoverage.js

const fs = require('fs');
const path = require('path');
const RouteScopes = require('../webserver/RouteScopes');

let failures = 0;
function ok(name, cond, extra) { console.log((cond ? '  ok   ' : '  FAIL ') + name + (cond || !extra ? '' : '  → ' + extra)); if (!cond) failures++; }

// The routes actually registered, scraped from the source so the audit tracks reality, not a hand-kept copy.
const SRC = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8');
const registered = [...new Set((SRC.match(/app\.(?:get|post)\('\/api\/[a-z0-9/-]+'/g) || [])
	.map(s => s.replace(/^app\.(?:get|post)\('\/api\//, '').replace(/'$/, '')))];
registered.sort();

ok('found the registered /api routes in index.js', registered.length > 50, 'only ' + registered.length + ' found — did the scrape break?');

// 1. Coverage: every registered route is explicitly classified (known:true).
const unknown = registered.filter(n => !RouteScopes.classify('POST', '/api/' + n).known);
ok('every registered /api route is classified (none falls to the unknown→admin fallback)', unknown.length === 0, 'unclassified: ' + unknown.join(', '));

// 2. No orphans: every classified name is a real registered route.
const reg = new Set(registered);
const orphans = RouteScopes.allClassified().filter(n => !reg.has(n));
ok('the classification has no orphan entries (every entry maps to a live route)', orphans.length === 0, 'orphans: ' + orphans.join(', '));

// 3. No duplicates across scope sets.
ok('no route name is classified into two scopes', RouteScopes.duplicates().length === 0, 'dups: ' + RouteScopes.duplicates().join(', '));

// 4. Gate strength: a route whose name carries a mutation verb must NOT be read-scoped. Two name shapes are genuine
// reads despite containing a mutation word and are exempt by construction: a `verify-*` probe (reads and reports, e.g.
// verify-backup) and a plural `*-schedules` LISTING (the singular `-schedule` is the write that sets one). This keeps
// the heuristic from false-flagging a reviewed read while still catching a real mutation placed in the read set.
const MUTATION = /(^|-)(create|add|remove|delete|set|save|mount|unmount|backup|restore|rotate|seal|unseal|snapshot|protect|unprotect|heal|disperse|repair|scrub|import|pack|unpack|enable|disarm|arm|checkin|revoke|prune|anonymize|install|uninstall|start|stop|cancel|connect|move|push|receive|clear|invite|quota|reindex|threshold)($|-)/;
const isGenuineRead = (n) => /^verify-/.test(n) || /-schedules$/.test(n);
const misReadMutations = registered.filter(n => MUTATION.test(n) && !isGenuineRead(n) && RouteScopes.classify('POST', '/api/' + n).scope === 'read');
ok('no mutating route is classified as read', misReadMutations.length === 0, 'mis-scoped-as-read: ' + misReadMutations.join(', '));

// The security routes themselves are classified correctly: reads are read, the revoke is not read.
ok('the exposure/checkup reads are read-scoped', RouteScopes.requiredScope('GET', '/api/security/exposure') === 'read' && RouteScopes.requiredScope('GET', '/api/security/checkup') === 'read');
ok('the session revoke is not a read (a read token cannot revoke)', RouteScopes.requiredScope('POST', '/api/security/sessions/revoke') !== 'read');
ok('web-password-set is admin (a read/write token cannot change the login)', RouteScopes.requiredScope('POST', '/api/web-password-set') === 'admin');

// 5. Scope order and the v1 alias.
ok('scope order is read < write < admin', RouteScopes.rank('read') < RouteScopes.rank('write') && RouteScopes.rank('write') < RouteScopes.rank('admin'));
ok('a write token may call a read route but not an admin route', RouteScopes.scopeAllows('write', 'read') && !RouteScopes.scopeAllows('write', 'admin'));
ok('an admin token may call everything', RouteScopes.scopeAllows('admin', 'read') && RouteScopes.scopeAllows('admin', 'write') && RouteScopes.scopeAllows('admin', 'admin'));
ok('a read token may call only reads', RouteScopes.scopeAllows('read', 'read') && !RouteScopes.scopeAllows('read', 'write'));
ok('the /api/v1 alias classifies to the same scope as the internal route', RouteScopes.requiredScope('POST', '/api/v1/shares') === RouteScopes.requiredScope('POST', '/api/shares'));
ok('an unknown route fails safe to admin', RouteScopes.classify('POST', '/api/not-a-real-route').scope === 'admin' && RouteScopes.classify('POST', '/api/not-a-real-route').known === false);

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL ROUTE-COVERAGE CHECKS PASSED');
