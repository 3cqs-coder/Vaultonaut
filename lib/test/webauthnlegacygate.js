'use strict';
// lib/test/webauthnlegacygate.js — drift guard for the legacy passwordless (WebAuthn PRF) sign-in path.
//
// The modern path verifies a real signed assertion (origin + RP id + single-use challenge bound), so a captured value
// cannot be replayed. The LEGACY path verifies a stored PRF secret the client posts as `webauthnSecret`; that value
// carries no such binding, so on the wire it is a standing, replayable bearer credential. It is therefore accepted
// ONLY on the loopback default and MUST be refused on a network-exposed bind. This guard pins that: every
// `Vault.verifyUiWebauthn(body.webauthnSecret …)` call in the login handler has to be gated by `!isExposed()`, so a
// future edit cannot quietly re-enable the replayable path for exposed servers while every other test stays green.
//
// Pure, static — it reads the server source as text; no engine, no DOM, no network.
//
// Run:  node lib/test/webauthnlegacygate.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const src = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8');

// Find every legacy-secret verification call and check the surrounding statement also gates on !isExposed(). We match
// the whole statement the call sits in (from the previous `;`, `{` or newline up to its own line end) so the gate can
// be an `if (… && !isExposed())` guard or an inline `if (!isExposed())`.
const lines = src.split('\n');
const legacyLines = lines.filter(l => /Vault\.verifyUiWebauthn\(\s*body\.webauthnSecret/.test(l));

ok('both legacy-secret verification call sites are present (assertion fallback + pure-legacy)', legacyLines.length === 2);
ok('every legacy-secret verification is gated on !isExposed()', legacyLines.length > 0 && legacyLines.every(l => /!isExposed\(\)/.test(l)));

// Belt and suspenders: there must be no legacy-secret verification anywhere in the file that lacks the gate on its line.
const ungated = legacyLines.filter(l => !/!isExposed\(\)/.test(l));
ok('no ungated legacy-secret verification remains' + (ungated.length ? ' (found ' + ungated.length + ')' : ''), ungated.length === 0);

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL WEBAUTHN-LEGACY-GATE CHECKS PASSED');
