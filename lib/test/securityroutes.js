'use strict';
// lib/test/securityroutes.js — SEC-01b Security Center routes guard. The ephemeral ring is reached over three routes:
//   GET  /api/security/events  — read-scoped snapshot, limit clamped 1..200
//   POST /api/security/clear   — admin + LOCAL-ONLY: wipe the ring and rotate the ip-tag key
//   POST /api/security/export  — admin + LOCAL-ONLY: return a one-time snapshot; the server writes NO file
// This pins those invariants with static analysis (the house style for index.js routes — no full server boot): the
// routes are registered, classified at the right scope in the ONE RouteScopes table (so a read token can read but
// never clear/export), the two mutating ones are gated by refuseIfExposed (local-only), and the export handler hands
// back a payload rather than writing a file. Behavior of the snapshot/clear/export primitives themselves is covered by
// lib/test/securitystate.js; this is the wiring-to-HTTP guard.
//
// Run:  node lib/test/securityroutes.js

const fs = require('fs');
const path = require('path');
const RouteScopes = require('../webserver/RouteScopes');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const SRC = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8');

// A single route's registration statement: from `app.get('/api/<name>'` to the end of that line (the clear/export
// handlers are one-liners; events spans a few lines, so for events we take a wider window below).
function lineWith(needle) { const i = SRC.indexOf(needle); if (i < 0) return ''; const end = SRC.indexOf('\n', i); return SRC.slice(i, end < 0 ? SRC.length : end); }
function blockWith(needle, lines) { const i = SRC.indexOf(needle); if (i < 0) return ''; let j = i; for (let k = 0; k < (lines || 6) && j >= 0; k++) j = SRC.indexOf('\n', j + 1); return SRC.slice(i, j < 0 ? SRC.length : j); }

// --- registered ---
ok('GET /api/security/events is registered', SRC.indexOf("app.get('/api/security/events'") >= 0);
ok('POST /api/security/clear is registered', SRC.indexOf("app.post('/api/security/clear'") >= 0);
ok('POST /api/security/export is registered', SRC.indexOf("app.post('/api/security/export'") >= 0);

// --- scope classification (the single source: RouteScopes) ---
ok('events is read-scoped (a read token can see the timeline)', RouteScopes.requiredScope('GET', '/api/security/events') === 'read');
ok('clear is admin-scoped (a read/write token cannot wipe the timeline)', RouteScopes.requiredScope('POST', '/api/security/clear') === 'admin');
ok('export is admin-scoped (a read/write token cannot pull an export)', RouteScopes.requiredScope('POST', '/api/security/export') === 'admin');

// --- local-only gate on the two mutating routes ---
const clearLine = lineWith("app.post('/api/security/clear'");
const exportLine = lineWith("app.post('/api/security/export'");
ok('clear is local-only (refuseIfExposed)', /refuseIfExposed\(/.test(clearLine));
ok('clear calls securityState.clear()', /securityState\.clear\(\)/.test(clearLine));
ok('export is local-only (refuseIfExposed)', /refuseIfExposed\(/.test(exportLine));

// --- export writes NO server file: it returns the snapshot payload, never a filesystem write ---
ok('export returns a snapshot payload (not a file path)', /export:\s*Redact\.scrub\(securityState\.snapshot/.test(exportLine));
ok('export handler performs no filesystem write', !/\bfs\.|writeFile|createWriteStream|\.writeFileSync/.test(exportLine));

// --- events clamps limit to 1..200 (bounded; never an unbounded dump) ---
const eventsBlock = blockWith("app.get('/api/security/events'", 6);
ok('events clamps the limit to at most 200', /Math\.min\(\s*n\s*,\s*200\s*\)/.test(eventsBlock));
ok('events clamps the limit to at least 1', /Math\.max\(\s*1\s*,/.test(eventsBlock));
ok('events scrubs the snapshot through the shared redactor', /Redact\.scrub\(securityState\.snapshot/.test(eventsBlock));

// --- the lock-everything / travel paths reset the ephemeral timeline (spec §5.3) ---
ok('lock-all clears the ephemeral timeline', /\/api\/lock-all'[\s\S]{0,400}?securityState\.clear\(\)/.test(SRC));
ok('travel-start clears the ephemeral timeline', /\/api\/travel-start'[\s\S]{0,400}?securityState\.clear\(\)/.test(SRC));

// --- SEC-04 Lockdown: the containment superset of lock-all ---
ok('POST /api/security/lockdown is registered', SRC.indexOf("app.post('/api/security/lockdown'") >= 0);
ok('lockdown is admin-scoped', RouteScopes.requiredScope('POST', '/api/security/lockdown') === 'admin');
const lockdown = blockWith("app.post('/api/security/lockdown'", 20);
ok('lockdown is local-only (refuseIfExposed)', /refuseIfExposed\(/.test(lockdown));
ok('lockdown records the high-severity lockdown event', /recSec\('lockdown',\s*'manual'/.test(lockdown));
ok('lockdown locks all vaults', /Vault\.lockAll\(/.test(lockdown));
ok('lockdown closes the network door and stops all serves', /closeNetworkDoor\(/.test(lockdown) && /stopAllServing\(/.test(lockdown) && /stopStoreServing\(/.test(lockdown));
ok('lockdown stops the relay hub', /relayHub\s*=\s*null/.test(lockdown));
ok('lockdown rotates the UI secret and clears sessions (a stolen cookie cannot outlive it)', /Vault\.rotateUiSecret\(/.test(lockdown) && /sessionRegistry\.clear\(\)/.test(lockdown));
ok('lockdown revokes every API token (a stolen bearer cannot outlive it)', /Vault\.listApiTokens\(/.test(lockdown) && /Vault\.revokeApiToken\(/.test(lockdown));
ok('lockdown clears the ephemeral timeline (no-trace reset)', /securityState\.clear\(\)/.test(lockdown));
ok('lockdown steps are independently guarded (one failure never aborts containment)', /steps\[name\]\s*=\s*false/.test(lockdown));

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-ROUTES (SEC-01b) CHECKS PASSED');
