'use strict';
// lib/test/securityanomalyui.js — SEC-07 integration guard. The behavioral anomaly scorer (lib/webserver/Anomaly.js) is
// applied in the request pipeline on exposed binds only, records to the Security Center, and its throttle list is shown
// in the Security pane with an owner "forgive" control. This test pins that wiring with static analysis (the house
// style; the scorer's behavior itself is covered by lib/test/anomaly.js):
//   1. VOCAB — anomaly.flag / anomaly.block exist in the SecurityState vocabulary, with the reason-code detail set.
//   2. ENFORCEMENT — index.js instantiates the scorer, applies it ONLY when exposed and NOT for a loopback peer, skips
//      static assets, fails OPEN, records one event per escalation, and the owner routes refuse an exposed caller.
//   3. PRIVACY — the throttle list exposes a one-way IP tag (ipHash), never a raw peer address.
//   4. UI + i18n — the pane renders the list and wires forgive-one / forgive-all; every string is in the shared catalog.
// Pure: requires the shared modules and reads source text. No engine, no sockets.
//
// Run:  node lib/test/securityanomalyui.js

const fs = require('fs');
const path = require('path');
const { TYPES } = require('../ops/SecurityState');
const { REASONS } = require('../webserver/Anomaly'); // the single source for the reason-code set — coverage below is derived from it
const VaultUIStrings = require('../webserver/public/shared/ui-strings');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const SRV = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8');
const APP = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'js', 'app.js'), 'utf8');
const EJS = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'views', 'index.ejs'), 'utf8');

// 1. vocabulary
ok('SecurityState vocab has anomaly.flag and anomaly.block', !!TYPES['anomaly.flag'] && !!TYPES['anomaly.block']);
const reasons = REASONS; // derived from the scorer's single source, so a new reason there forces this coverage to update
ok('the canonical reason set is non-empty', Array.isArray(reasons) && reasons.length > 0);
ok('anomaly events carry the full reason-code detail set', reasons.every(r => TYPES['anomaly.flag'].details.indexOf(r) >= 0 && TYPES['anomaly.block'].details.indexOf(r) >= 0));
ok('anomaly.block is high severity, anomaly.flag is a warning', TYPES['anomaly.block'].severity === 'high' && TYPES['anomaly.flag'].severity === 'warn');

// 2. enforcement wiring
ok('index.js instantiates the Anomaly scorer', /new Anomaly\(/.test(SRV) && /require\('\.\/Anomaly'\)/.test(SRV));
// the middleware guards: exposed-only, never loopback, static skip, fail-open
const mw = (SRV.match(/anomaly\.observe\(ip\)[\s\S]{0,1600}/) || [''])[0];
const mwHead = (SRV.match(/[\s\S]{0,700}anomaly\.observe\(ip\)/) || [''])[0].slice(-700);
ok('the scorer is applied only on an exposed bind', /if \(!isExposed\(\)\) return next\(\);/.test(mwHead));
ok('a loopback peer is never scored', /isLoopbackAddr\(ip\)\) return next\(\);/.test(mwHead));
ok('static assets are neither scored nor enforced', /anomalyStaticPrefix\.test/.test(mwHead));
ok('a block responds 429 and a delay is a bounded timer (non-blocking)', /status\(429\)/.test(mw) && /setTimeout\(next, v\.delayMs\)/.test(mw));
ok('the middleware fails OPEN (a scorer error never breaks the request path)', /catch \(_\) \{ return next\(\); \}/.test(SRV));
// one event per escalation (guarded by v.changed), with a rate-limited notification
ok('a block records anomaly.block and notifies only on escalation', /if \(v\.changed\) \{ recSec\('anomaly\.block'/.test(SRV) && /secNotify\('anomaly'/.test(SRV));
ok('a delay records anomaly.flag only on escalation', /if \(v\.changed\) \{ recSec\('anomaly\.flag'/.test(SRV));
// the request outcome is recorded on finish (for the NEXT decision), once
ok('the request outcome is noted on finish/close for the next decision', /anomaly\.note\(ip, \{ path: req\.path, status: res\.statusCode/.test(SRV) && /res\.on\('finish', noteOnce\); res\.on\('close', noteOnce\);/.test(SRV));
// owner routes, local-only
ok('GET /api/security/anomaly lists the throttled sources, local-only', /security\/anomaly'[\s\S]{0,200}refuseIfExposed/.test(SRV) && /anomaly\.list\(/.test(SRV));
ok('POST /api/security/anomaly-clear forgives one/all, local-only', /security\/anomaly-clear'[\s\S]{0,260}refuseIfExposed/.test(SRV) && /anomaly\.clear\(/.test(SRV));

// 3. privacy — the list uses the one-way tag, never a raw address
ok('the throttle list maps the peer key through the one-way ipHash tag', /anomaly\.list\(100\)\.map\([\s\S]{0,120}ipHash\(r\.key\)/.test(SRV));
ok('a clear-by-id matches on the tag, never accepts a raw address', /ipHash\(r\.key\) === wantTag/.test(SRV));

// 4. UI + i18n
ok('app.js fetches the anomaly list and renders it', APP.indexOf("api('/api/security/anomaly')") >= 0 && /function\s+renderSecThrottle\s*\(/.test(APP) && /renderSecThrottle\(/.test(APP));
ok('app.js wires forgive-one and forgive-all to the clear route', APP.indexOf("api('/api/security/anomaly-clear'") >= 0 && /data-throttle-clear/.test(APP) && /secThrottleClearAllConfirm/.test(APP));
for (const id of ['secThrottleWrap', 'secThrottle', 'secThrottleEmpty', 'secThrottleClearAll']) ok('index.ejs has #' + id, EJS.indexOf('id="' + id + '"') >= 0);
const strs = ['secThrottleTitle', 'secThrottleSub', 'secThrottleBlocked', 'secThrottleSlowed', 'secThrottleClear', 'secThrottleClearAll', 'secThrottleClearAllConfirm'];
ok('every throttle-list string is in the catalog', strs.every(k => VaultUIStrings.text(k) !== k));
ok('the anomaly event labels and all reason phrases resolve in the catalog', VaultUIStrings.securityEventLabel('anomaly.block') !== 'anomaly.block' && VaultUIStrings.securityEventLabel('anomaly.flag') !== 'anomaly.flag' && reasons.every(r => VaultUIStrings.securityEventDetail(r) !== ''));

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-ANOMALY-UI (SEC-07) CHECKS PASSED');
