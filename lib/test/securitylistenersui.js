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

// 1. ONE shared builder turns the raw sockets into the grouped per-port model (single source), used by both the
// exposure read and the live-refresh endpoint — the grouping/active decision lives in exactly one place on the server.
ok('a single buildHostListenersView helper groups + summarizes the notable (network/link) sockets, capped', /async function buildHostListenersView\(\)/.test(SRV) && /scope === 'network' \|\| l\.scope === 'link'/.test(SRV) && /Listeners\.groupListeners\(/.test(SRV) && /Listeners\.summarizeGroups\(/.test(SRV) && /\.slice\(0, \d+\)/.test(SRV));
ok('the view discloses the transient (ephemeral) count separately, out of the reachable total', /scope === 'ephemeral'/.test(SRV) && /summary\.ephemeral =/.test(SRV));
ok('the listener read is time-bounded (cannot hang the request)', /withTimeout\(Listeners\.listListeners\(\)/.test(SRV));
ok('the exposure route returns the grouped view as hostListeners', /return \{ exposure:[\s\S]{0,160}hostListeners: Redact\.scrub\(await buildHostListenersView\(\)\)/.test(SRV));

// 2. a LIGHT live-refresh endpoint (listeners only) exists and reuses the same builder + scrub; the raw read still has
// exactly one call site (inside the shared builder), so it never rides the frequent /api/state poll.
ok('a light /api/security/listeners endpoint reuses the shared builder', /security\/listeners[\s\S]{0,160}buildHostListenersView\(\)/.test(SRV));
const callCount = (SRV.match(/Listeners\.listListeners\(\)/g) || []).length;
ok('the raw listener read has exactly one call site (the shared builder)', callCount === 1);

// 3. UI: the renderer draws the grouped model as a stat header + rows, with active floated up and plain wording.
ok('app.js has renderSecListeners and calls it from renderSecExposure', /function\s+renderSecListeners\s*\(/.test(APP) && /renderSecExposure\(exp,\s*hostListeners\)/.test(APP) && /renderSecListeners\(hostListeners\)/.test(APP));
ok('renderSecurity passes hostListeners from the exposure read', /renderSecExposure\([\s\S]{0,180}value\.hostListeners/.test(APP));
ok('the renderer draws a stat header from the summary', /secListenersStats/.test(APP) && /secLsnStatOpen/.test(APP) && /secLsnStatActive/.test(APP));
ok('transient high-port UDP is disclosed as its own tile, only when present, never in the reachable count', /secLsnStatTransient/.test(APP) && /s\.ephemeral/.test(APP) && /nEph > 0/.test(APP));
ok('the live-refresh signature keys on ephemeral PRESENCE (not its churning count), to avoid jitter', /s\.ephemeral\) \|\| 0\) > 0 \? 1 : 0/.test(APP));
ok('active ports are floated to the top (sorted by active, then port)', /is-active/.test(APP) && /\.active\) > 0/.test(APP));
ok('the live connection count is shown as text, not colour alone (WCAG 1.4.1)', /secLsnConnected/.test(APP) && /sec-lsn-live/.test(APP));
ok('plain wording only — no "off-box"/"reachable" per-row badge jargon', /secLsnStatOpen/.test(APP) && /secLsnLink/.test(APP) && APP.indexOf('secLsnOffBox') < 0 && APP.indexOf("secText('secLsnReachable')") < 0);
ok('the idle tail folds behind a Show all / Show fewer control', /secListenersMore/.test(APP) && /secLsnShowAll/.test(APP) && /secLsnShowLess/.test(APP) && /_secLsnExpanded/.test(APP));
ok('a changed count flashes (delta highlight), computed against the previous render', /sec-lsn-flash/.test(APP) && /_secLsnPrev/.test(APP));

// 4. near-real-time: a visibility-gated interval polls the light endpoint while the pane is open, and stops on leave.
ok('a live-refresh timer polls /api/security/listeners on an interval', /function startSecListenersLive\(\)/.test(APP) && /setInterval\(/.test(APP) && /api\('\/api\/security\/listeners'\)/.test(APP));
ok('the live refresh is paused when hidden/away and stopped when the pane is left', /document\.hidden \|\| !securityPaneVisible\(\)/.test(APP) && /stopSecListenersLive\(\)/.test(APP));

// 5. opt-out toggle (ON by default). One boolean, reusing the existing settings pattern, gating BOTH the on-demand
// scan and the live refresh so an opted-out machine runs no local network-enumeration command.
ok('the shared builder gates on the setting (default ON, crash-proof) and returns an off marker', /exposureScan !== false/.test(SRV) && /\.catch\(\(\) => true\)/.test(SRV) && /return \{ supported: false, off: true \}/.test(SRV));
ok('publicSettings surfaces exposureScan as ON-by-default (single source for the UI)', /exposureScan: s\.exposureScan !== false/.test(SRV));
ok('the settings route accepts the exposureScan toggle', /body\.exposureScan != null/.test(SRV) && /exposureScan: !!body\.exposureScan/.test(SRV));
ok('the renderer shows a discoverable note when the scan is off (not a blank panel)', /hostListeners\.off/.test(APP) && /secListenersOff/.test(APP));
ok('the live refresh never starts when the scan is opted out', /function startSecListenersLive\(\)\s*\{\s*stopSecListenersLive\(\);\s*if \(lastState && lastState\.settings && lastState\.settings\.exposureScan === false\) return;/.test(APP));
ok('the toggle is wired to the settings route and reflected on the poll (on by default)', /'\/api\/settings', \{ exposureScan: on \}/.test(APP) && /exposureScan\) !== false/.test(APP));

// 6. markup + catalog.
for (const id of ['secListenersWrap', 'secListeners', 'secListenersStats', 'secListenersMore', 'secListenersSummary', 'exposureScan']) ok('index.ejs has #' + id, EJS.indexOf('id="' + id + '"') >= 0);
for (const k of ['secListenersTitle', 'secListenersNone', 'secListenersOff', 'secLsnStatOpen', 'secLsnStatActive', 'secLsnStatLink', 'secLsnStatTransient', 'secLsnShowAll', 'secLsnShowLess', 'secLsnLink', 'secLsnAnyAddr', 'secLsnConnected_one', 'secLsnConnected_other']) {
	ok('catalog has ' + k, VaultUIStrings.STRINGS.en[k] !== undefined);
}
ok('the removed strings are gone from the catalog (no drift)', VaultUIStrings.STRINGS.en.secLsnOffBox === undefined && VaultUIStrings.STRINGS.en.secListenersSummary_one === undefined && VaultUIStrings.STRINGS.en.secLsnReachable === undefined);

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-LISTENERS-UI (SEC-16) CHECKS PASSED');
