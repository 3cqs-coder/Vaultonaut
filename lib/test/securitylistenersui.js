'use strict';
// lib/test/securitylistenersui.js — SEC-16 integration guard. The host listener check (lib/ops/Listeners.js) is folded
// into the Security pane's ON-DEMAND exposure read, never the frequent /api/state poll, and rendered under the exposure
// summary. This test pins that wiring with static analysis (the house style; the parser behavior itself is covered by
// lib/test/listeners.js):
//   1. The exposure route awaits the listener check (double-bounded) and returns it as `hostListeners`.
//   2. The check is NOT called on the status-poll path — it stays on-demand, as the no-trace model requires.
//   3. The UI renders it: a render function fed from the exposure read, the pane markup, and the i18n strings.
// Pure: reads source + requires the shared catalog. No engine, no spawn.
//
// Run:  node lib/test/securitylistenersui.js

const fs = require('fs');
const path = require('path');
const VaultUIStrings = require('../webserver/public/shared/ui-strings');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const SRV = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8');
const APP = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'js', 'app.js'), 'utf8');
const EJS = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'views', 'index.ejs'), 'utf8');

// 1. on-demand exposure route runs the check, bounded, and returns it.
ok('the exposure route runs the host listener check', /security\/exposure[\s\S]{0,900}Listeners\.listListeners\(\)/.test(SRV));
ok('the listener read is time-bounded (cannot hang the request)', /withTimeout\(Listeners\.listListeners\(\)/.test(SRV));
ok('the route returns it as hostListeners', /hostListeners/.test(SRV) && /return \{ exposure:[\s\S]{0,120}hostListeners:/.test(SRV));
ok('the non-loopback sockets are grouped by port on the server (single source), capped', /scope !== 'local'/.test(SRV) && /Listeners\.groupListeners\(/.test(SRV) && /\.slice\(0, \d+\)/.test(SRV));
ok('the route sends the grouped model and a matching summary', /groups:\s*allGroups\.slice/.test(SRV) && /Listeners\.summarizeGroups\(/.test(SRV));

// 2. it stays on demand — the listener check never runs on the frequent status poll. buildState/publicState feed the
// poll; assert listListeners is not reached from there. (A single call site, inside the exposure route, is the intent.)
const callCount = (SRV.match(/listListeners\(\)/g) || []).length;
ok('the listener check has exactly one call site (the on-demand exposure route)', callCount === 1);

// 3. UI: a dedicated renderer fed from the exposure read, the markup, and the strings.
ok('app.js has renderSecListeners and calls it from renderSecExposure', /function\s+renderSecListeners\s*\(/.test(APP) && /renderSecExposure\(exp,\s*hostListeners\)/.test(APP) && /renderSecListeners\(hostListeners\)/.test(APP));
ok('renderSecurity passes hostListeners from the exposure read', /renderSecExposure\([\s\S]{0,180}value\.hostListeners/.test(APP));
ok('renderSecListeners renders the grouped model (port rows), not raw sockets', /hostListeners\.groups/.test(APP) && /g\.port/.test(APP));
ok('the live connection count is shown as text, not colour alone (WCAG 1.4.1)', /secLsnConnected/.test(APP) && /sec-lsn-live/.test(APP));
ok('the plain reachable/local-link wording is used (no "off-box" jargon)', /secLsnReachable/.test(APP) && /secLsnLink/.test(APP) && APP.indexOf('secLsnOffBox') < 0);
for (const id of ['secListenersWrap', 'secListeners', 'secListenersSummary']) ok('index.ejs has #' + id, EJS.indexOf('id="' + id + '"') >= 0);
for (const k of ['secListenersTitle', 'secListenersSummary_one', 'secListenersSummary_other', 'secListenersActive_one', 'secListenersActive_other', 'secListenersLinkOnly', 'secListenersNone', 'secLsnReachable', 'secLsnLink', 'secLsnAnyAddr', 'secLsnConnected_one', 'secLsnConnected_other']) {
	ok('catalog has ' + k, VaultUIStrings.STRINGS.en[k] !== undefined);
}
ok('the old "off-box" jargon badge is gone from the catalog', VaultUIStrings.STRINGS.en.secLsnOffBox === undefined);

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-LISTENERS-UI (SEC-16) CHECKS PASSED');
