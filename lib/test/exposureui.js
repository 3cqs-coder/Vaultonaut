'use strict';
// lib/test/exposureui.js — drift guard for the SEC-01 exposure HIGHLIGHT codes, the counterpart to posturefixui.js
// (which guards the posture FIX actions). Every reason code that lib/ops/Exposure.js can emit must have a localized
// frontend label in dashboard-model.js and a reachability classification, and there must be no orphan label for a code
// that no longer exists. Without this, adding or renaming a highlight code silently renders the raw string
// "secHl_<code>" in the Overview Security tile and the Security card, and mis-tints its severity dot — with every
// other test still green. Pure, static + a tiny functional check; no engine, no DOM, no network.
//
// Single source of truth: Exposure.js owns BOTH the set of codes (HIGHLIGHT_CODES) and which are reachability
// (REACHABLE_CODES), and stamps each highlight with `reach`. The frontend keeps no copy — it reads the stamp and the
// labels keyed by code. This guard pins all three together.
//
// Run:  node lib/test/exposureui.js

const fs = require('fs');
const path = require('path');
const Exposure = require('../ops/Exposure');
const Model = require('../webserver/public/shared/dashboard-model');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const CODES = Exposure.HIGHLIGHT_CODES || [];
const REACH = Exposure.REACHABLE_CODES || [];
const STR = (Model.STRINGS && Model.STRINGS.en) || {};

// 1) The exported code list must match the codes actually pushed inside build() — scrape the source so a push added
//    without registering the code (or a stale registered code) fails here.
const src = fs.readFileSync(path.join(__dirname, '..', 'ops', 'Exposure.js'), 'utf8');
const buildBody = (src.match(/function build\(signals\)[\s\S]*?\n}/) || [''])[0];
const pushed = new Set();
let m; const re = /highlights\.push\(\{\s*code:\s*'([a-z_]+)'/g;
while ((m = re.exec(buildBody))) pushed.add(m[1]);
const declared = new Set(CODES);
ok('every pushed highlight code is declared in HIGHLIGHT_CODES', [...pushed].every(c => declared.has(c)));
ok('every HIGHLIGHT_CODES entry is actually pushed by build()', [...declared].every(c => pushed.has(c)));
ok('build() pushes at least one highlight code (scrape sanity)', pushed.size > 0);

// 2) REACHABLE_CODES must be a subset of the full code set.
ok('REACHABLE_CODES is a subset of HIGHLIGHT_CODES', REACH.every(c => declared.has(c)));

// 3) Every code has a localized label: either secHl_<code>, or the plural pair secHl_<code>_one / _other.
function hasLabel(code) {
	if (typeof STR['secHl_' + code] === 'string') return true;
	return typeof STR['secHl_' + code + '_one'] === 'string' && typeof STR['secHl_' + code + '_other'] === 'string';
}
for (const code of CODES) ok('highlight code "' + code + '" has a secHl_ label (singular or _one/_other pair)', hasLabel(code));

// 4) No orphan secHl_ label whose base code is not a live highlight code.
const labelBases = new Set();
for (const key of Object.keys(STR)) {
	const mm = /^secHl_(.+)$/.exec(key);
	if (mm) labelBases.add(mm[1].replace(/_(one|other)$/, ''));
}
const orphans = [...labelBases].filter(b => !declared.has(b));
ok('no orphan secHl_ label without a live highlight code' + (orphans.length ? ' (orphans: ' + orphans.join(', ') + ')' : ''), orphans.length === 0);

// 5) Functional: build() actually stamps `reach` on each highlight from REACHABLE_CODES, so the frontend can read it.
const out = Exposure.build({
	exposed: true, authEnabled: false,              // → exposed_no_password (reach) + network_listener_open (reach)
	tokens: [{ id: 't1', legacy: true }],           // → legacy_tokens (hygiene, not reach)
});
const byCode = {};
out.highlights.forEach(h => { byCode[h.code] = h; });
ok('a reachability highlight is stamped reach:true', byCode.network_listener_open && byCode.network_listener_open.reach === true);
ok('a hygiene highlight is stamped reach:false', byCode.legacy_tokens && byCode.legacy_tokens.reach === false);
ok('every emitted highlight carries a boolean reach stamp', out.highlights.every(h => typeof h.reach === 'boolean'));
// And the frontend classifier agrees with the stamp (one source).
ok('highlightIsReachable reads the stamp', Model.highlightIsReachable(byCode.network_listener_open) === true && Model.highlightIsReachable(byCode.legacy_tokens) === false);

// 6) Severity is single-sourced too: build() stamps h.sev ('bad' | 'warn' | 'info') from Exposure.severityOf, the
//    critical tier is a subset of the reachable tier, and the Security pane renders the dot straight from h.sev — never
//    by matching a code string (the drift this guard exists to prevent).
const CRIT = Exposure.CRITICAL_CODES || [];
ok('CRITICAL_CODES is a subset of REACHABLE_CODES', CRIT.length > 0 && CRIT.every(c => REACH.includes(c)));
ok('every emitted highlight carries a sev of bad|warn|info', out.highlights.every(h => h.sev === 'bad' || h.sev === 'warn' || h.sev === 'info'));
ok('a critical code is sev:bad', typeof Exposure.severityOf === 'function' && Exposure.severityOf('exposed_no_password') === 'bad');
ok('a reachable (non-critical) code is sev:warn', Exposure.severityOf('network_listener_open') === 'warn');
ok('a hygiene code is sev:info', Exposure.severityOf('legacy_tokens') === 'info');
ok('severityOf agrees with the stamp on every code', CODES.every(c => Exposure.severityOf(c) === (byCode[c] ? byCode[c].sev : Exposure.severityOf(c))));
// The pane must tint from h.sev, not re-derive severity from a code literal. Pin that the old magic-string branch is
// gone and that the dot class is built from sev.
const appSrc = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'js', 'app.js'), 'utf8');
const renderBody = (appSrc.match(/function renderSecExposure\([\s\S]*?\n}/) || [''])[0];
ok('renderSecExposure does not match on a highlight code to pick severity', !/h\.code\s*===\s*'exposed_no_password'/.test(renderBody));
ok('renderSecExposure builds the severity dot from h.sev', /sec-hl-dot-'\s*\+\s*sev/.test(renderBody) && /h\.sev/.test(renderBody));

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL EXPOSURE-UI DRIFT CHECKS PASSED');
