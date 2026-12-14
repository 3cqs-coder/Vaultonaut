'use strict';
// lib/test/posturefixui.js — keep the posture FIX actions in sync across the three places that MUST agree, so the
// Security section can never dead-end or show a raw key. The scorer owns the SET of actions; everything else follows:
//   1. lib/ops/Posture.js   — SOURCE OF TRUTH: the fix `action` codes the checkup can emit.
//   2. shared/ui-strings.js — a human label `secFix_<action>` for each (else it renders the generic fallback).
//   3. public/js/app.js     — an explicit `case '<action>'` in securityFixGo, so each fix deep-links to a real
//                             control instead of silently falling through to the Settings pane (a dead-end — the exact
//                             bug this pass fixed; this test stops it coming back for a future action).
// Also guards the reverse: no ORPHAN label and no ORPHAN handler case for an action the scorer no longer emits.
// Static analysis only: reads the three files as text. No engine, no DOM, no server.
//
// Run:  node lib/test/posturefixui.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond, extra) { console.log((cond ? '  ok   ' : '  FAIL ') + name + (cond || !extra ? '' : '  → ' + extra)); if (!cond) failures++; }

const root = path.join(__dirname, '..');
const POSTURE = fs.readFileSync(path.join(root, 'ops', 'Posture.js'), 'utf8');
const STRINGS = fs.readFileSync(path.join(root, 'webserver', 'public', 'shared', 'ui-strings.js'), 'utf8');
const APP = fs.readFileSync(path.join(root, 'webserver', 'public', 'js', 'app.js'), 'utf8');

// The source of truth: every `action: '<code>'` in Posture's CHECKS table.
const actions = [...new Set((POSTURE.match(/action:\s*'([a-z_]+)'/g) || []).map(s => s.replace(/.*'([a-z_]+)'.*/, '$1')))].sort();
ok('found the posture fix actions in Posture.js', actions.length >= 8, 'only ' + actions.length + ' found — did the scrape break?');

// Scope the handler check to the securityFixGo body (a top-level function closed by a `}` at column 0), so a stray
// mention of an action elsewhere in app.js cannot mask a missing case.
const m = APP.match(/function securityFixGo\(action\) \{[\s\S]*?\n\}/);
ok('found securityFixGo in app.js', !!m, 'the function name/shape changed — update this guard');
const fixGoBody = m ? m[0] : '';

for (const a of actions) {
	ok('action "' + a + '" has a secFix_ label', new RegExp('secFix_' + a + ':').test(STRINGS), 'add secFix_' + a + ' to ui-strings.js');
	ok('action "' + a + '" has an explicit securityFixGo case', new RegExp("case '" + a + "'").test(fixGoBody), 'add a `case \'' + a + '\'` so it does not dead-end in Settings');
}

// No ORPHAN labels: every secFix_<x> maps to a real action, so the catalog cannot rot with stale entries.
const labelled = [...new Set((STRINGS.match(/secFix_([a-z_]+):/g) || []).map(s => s.replace(/secFix_([a-z_]+):/, '$1')))];
for (const l of labelled) ok('secFix label "' + l + '" maps to a live posture action', actions.includes(l), 'remove stale secFix_' + l + ' or add the action');

// No ORPHAN handler cases: every `case '<x>'` in securityFixGo is a real action (catches a renamed/removed action).
const cased = [...new Set((fixGoBody.match(/case '([a-z_]+)'/g) || []).map(s => s.replace(/case '([a-z_]+)'/, '$1')))];
for (const c of cased) ok('securityFixGo case "' + c + '" maps to a live posture action', actions.includes(c), 'remove the stale case for ' + c);

if (failures) { console.error('\n' + failures + ' POSTURE-FIX-UI CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL POSTURE-FIX-UI CHECKS PASSED');
