'use strict';
// lib/test/securitylockdowncli.js — SEC-04 `vdisk lockdown` CLI guard. The CLI command is the terminal peer of the
// app's one-click Lockdown. To avoid a SECOND copy of the containment sequence (which would drift from the webserver
// route), the command DELEGATES to a running loopback service's `/api/security/lockdown` and, whether or not a service
// is reachable, revokes every API token DIRECTLY (the one attack surface that persists on disk). This test pins that
// shape with static analysis — a behavioral test is avoided on purpose, because actually running the command would
// revoke the real tokens on the machine running the suite.
// Pure: reads source + the help template. No engine, no I/O to the store.
//
// Run:  node lib/test/securitylockdowncli.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const SRC = fs.readFileSync(path.join(__dirname, '..', 'cli', 'Commands.js'), 'utf8');
const HELP = fs.readFileSync(path.join(__dirname, '..', 'templates', 'help.txt'), 'utf8');

// The command is dispatched.
ok('dispatch maps "lockdown" to a handler', /case 'lockdown':[\s\S]{0,80}cmdLockdown\(/.test(SRC));
ok('cmdLockdown is defined', /async function cmdLockdown\s*\(/.test(SRC));

// Isolate the function body so the following checks are about the command itself, not a coincidence elsewhere.
const start = SRC.indexOf('async function cmdLockdown');
const body = start >= 0 ? SRC.slice(start, SRC.indexOf('\nasync function ', start + 1)) : '';

ok('it DELEGATES to the one webserver lockdown route (no second containment copy)', body.indexOf("'/api/security/lockdown'") >= 0 && /OwnerClient\.(find|post)\(/.test(body));
ok('it revokes every API token directly as the persistent-surface backstop', /vdisk\.listApiTokens\(/.test(body) && /vdisk\.revokeApiToken\(/.test(body));
ok('it confirms first unless --yes', /!flags\.yes[\s\S]{0,500}confirmUnderstand\(\)/.test(body));
ok('it never throws out of a transport error (guarded delegate)', /catch \(_\)/.test(body));
ok('it attaches a structured --json result', /jsonData\(\{[\s\S]{0,60}delegated/.test(body));

// Documented in the built-in help (the command-drift guard also pins help ↔ dispatch ↔ README).
ok('help documents the lockdown command', /vdisk lockdown\b/.test(HELP));

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-LOCKDOWN-CLI (SEC-04) CHECKS PASSED');
