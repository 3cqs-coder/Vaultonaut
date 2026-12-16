'use strict';
// lib/test/cssnohardcode.js — a WATCHDOG for the standing "every color comes from a theme token" rule. The theme
// contrast test checks the token palettes; nothing stopped a rule body from hardcoding a literal color that looks fine
// in the light theme but renders unreadable in dark or sepia (and escapes the contrast test entirely, because it never
// touches a token). This strips the token-DEFINITION blocks (`:root` and the `[data-theme]` overrides, where literals
// legitimately live) and the `var(--x, #fallback)` fallbacks (which are token-backed), then holds every remaining
// color literal in a rule body to a REVIEWED allowlist. A NEW hardcoded color trips the test so it gets reviewed —
// either turned into a token or, if it is a deliberate theme-neutral exception, added here with a reason.
//
// Run:  node lib/test/cssnohardcode.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// Reviewed, deliberate literals that are theme-neutral or intentionally fixed:
//   #fff — white text/ground on a colored fill or a QR/switch surface (reads on any theme);
//   the search-highlight trio (dark text on a fixed yellow highlight — a print-marker convention, readable everywhere);
//   translucent dark shadow overlays (a drop shadow is theme-neutral by design);
//   #2f2f33 — the undercover-disguise clock glyph, a dim grey on the fixed black cover. The disguise MUST look identical
//   and innocuous under every theme (it deliberately does not use theme tokens, which would reveal the app), so its
//   colors are intentionally fixed literals, not tokens.
// The mobile PWA viewer ships a SEPARATE, dependency-free stylesheet that cannot use the full token system, so a couple
// of its per-theme literals (verified to clear WCAG AA in every theme) are allowed there:
//   #845400 — the "stored offline" trace tag on the light/sepia grounds;
//   #e0a94a — the same tag on the dark ground.
const ALLOW = new Set([
	'#fff', '#ffffff', '#000', '#000000',
	'#ffe066', '#1a1400', '#ffb300', // search highlight (bg / text / active bg)
	'#2f2f33', // undercover disguise: dim clock glyph on the fixed black cover (theme-neutral by design)
	'#845400', '#e0a94a', // mobile viewer: "stored offline" trace tag (light/sepia and dark; AA-verified in every theme)
	'rgba(0, 0, 0, .22)', 'rgba(0,0,0,.12)', 'rgba(0,0,0,.25)', 'rgba(6, 10, 18, .45)', 'rgba(8, 12, 24, .4)', 'rgba(8, 12, 24, .5)',
]);

// Scan every stylesheet: the shared theme token source, the desktop interface, and the mobile viewer, so a hardcoded
// color can never slip into any of them. Token definitions (the one place literals are legitimate) are stripped below.
const cssFiles = [
	path.join(__dirname, '..', 'webserver', 'public', 'css', 'theme.css'),
	path.join(__dirname, '..', 'webserver', 'public', 'css', 'app.css'),
	path.join(__dirname, '..', 'webserver', 'public', 'mobile', 'app.css'),
];
const offenders = [];
for (const cssFile of cssFiles) {
	let css; try { css = fs.readFileSync(cssFile, 'utf8'); } catch (_) { continue; }
	// Remove where literals legitimately live: token-definition blocks and var() fallbacks.
	css = css.replace(/:root[^{]*\{[^}]*\}/g, '').replace(/\[data-theme[^{]*\{[^}]*\}/g, '').replace(/var\([^)]*\)/g, '');
	const literals = [...css.matchAll(/#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)|hsla?\([^)]*\)/g)].map((m) => m[0]);
	for (const c of new Set(literals)) if (!ALLOW.has(c)) offenders.push(path.basename(path.dirname(cssFile)) + '/' + path.basename(cssFile) + ': ' + c);
}
ok('no un-reviewed hardcoded color literal appears in a CSS rule body (desktop or mobile — use a theme token)', offenders.length === 0);
if (offenders.length) for (const o of offenders) console.log('        hardcoded color not on the reviewed allowlist: ' + o);

// Contrast trap: white label text on a FILL of the bare `--danger` token. In the dark theme `--danger` is a light
// salmon, so white text on it fails WCAG AA — the white-text danger fills must use `--danger-fill` (the darker red,
// AA in every theme). A tinted BORDER of `--danger` with white text is fine (the border is not the text's background),
// so this only flags a `background`/`background-color` of the bare token paired with white text in the same rule body.
// Pins the Lock-down button fix and the sibling convention (every other white-on-red fill already uses `--danger-fill`).
const trap = [];
for (const cssFile of cssFiles) {
	let css; try { css = fs.readFileSync(cssFile, 'utf8'); } catch (_) { continue; }
	for (const m of css.matchAll(/\{[^{}]*\}/g)) {
		const body = m[0];
		const whiteText = /\bcolor\s*:\s*(#fff\b|#ffffff\b|white\b)/i.test(body);
		const bareDangerFill = /\bbackground(-color)?\s*:[^;]*\bvar\(--danger\)/i.test(body); // var(--danger-fill)/var(--danger-soft) do not match (the ')' falls after the suffix)
		if (whiteText && bareDangerFill) trap.push(path.basename(path.dirname(cssFile)) + '/' + path.basename(cssFile) + ': ' + body.replace(/\s+/g, ' ').trim().slice(0, 90));
	}
}
ok('no rule fills with the bare --danger token under white text (use --danger-fill for WCAG AA in every theme)', trap.length === 0);
if (trap.length) for (const t of trap) console.log('        white-on-(bare)--danger fill: ' + t);

console.log('\n' + (failures ? failures + ' CHECK(S) FAILED' : 'ALL CSS-NO-HARDCODE CHECKS PASSED'));
process.exit(failures ? 1 : 0);
