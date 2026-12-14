'use strict';
// lib/test/dashboardaction.js — drift guard for the Overview dashboard TILE ACTIONS. Each tile in dashboard-model.js
// carries an `action: '<key>'`; clicking the tile calls dashboardAction(key) in app.js, which must have a matching
// `key === '<key>'` branch. Without this guard, renaming a tile action (or adding a new tile) silently makes the tile
// a dead end on click — the same bug class posturefixui.js prevents for the posture fixes, applied to tile navigation.
// It also catches a dead handler branch for an action no tile emits (so the handler and the model stay in step).
// Pure static analysis — reads the two source files as text, no engine, no DOM.
//
// Run:  node lib/test/dashboardaction.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// Tiles are composed from more than one model — the Overview tiles live in dashboard-model.js, but the Fleet tile is
// emitted by fleet-model.js and merged in by app.js. Scan EVERY shared tile model (`*-model.js`) so an action emitted
// by any of them is counted; missing one (as an earlier version of this guard did) wrongly reports a live action as
// dead.
const sharedDir = path.join(__dirname, '..', 'webserver', 'public', 'shared');
const modelFiles = fs.readdirSync(sharedDir).filter(n => /-model\.js$/.test(n));
const modelSrc = modelFiles.map(n => fs.readFileSync(path.join(sharedDir, n), 'utf8')).join('\n');
const appSrc = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'js', 'app.js'), 'utf8');

// Emitted actions: every `action: '<key>'` across the tile models.
ok('at least two tile models were scanned (dashboard + fleet)', modelFiles.length >= 2);
const emitted = new Set();
let m; const er = /action:\s*'([a-z]+)'/g;
while ((m = er.exec(modelSrc))) emitted.add(m[1]);

// Handled actions: the `key === '<key>'` branches INSIDE dashboardAction(), scoped to that function body so unrelated
// keydown handlers elsewhere in app.js are not mistaken for tile-action branches.
const body = (appSrc.match(/function dashboardAction\(key\)\s*\{[\s\S]*?\n\}/) || [''])[0];
ok('dashboardAction(key) was found in app.js', body.length > 0);
const handled = new Set();
const hr = /key === '([a-z]+)'/g;
while ((m = hr.exec(body))) handled.add(m[1]);

ok('the dashboard model emits at least one tile action', emitted.size > 0);
const unhandled = [...emitted].filter(k => !handled.has(k));
ok('every emitted tile action has a dashboardAction handler' + (unhandled.length ? ' (missing: ' + unhandled.join(', ') + ')' : ''), unhandled.length === 0);
const dead = [...handled].filter(k => !emitted.has(k));
ok('no dead dashboardAction branch for an action no tile emits' + (dead.length ? ' (dead: ' + dead.join(', ') + ')' : ''), dead.length === 0);

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL DASHBOARD-ACTION DRIFT CHECKS PASSED');
