'use strict';
// lib/test/themecontrast.js — a watchdog that locks the web UI's color contrast to WCAG 2.1 AA, so a future theme
// retune cannot silently reintroduce an unreadable combination. The CSS header claims "Contrast is tuned to clear WCAG
// AA on each theme's surfaces"; this proves it, for every theme, by parsing the theme token blocks out of app.css and
// computing the actual contrast ratios. It is pure and offline (no browser, no engine), so it runs everywhere.
//
// The token roles it checks:
//   --accent-btn  is the button FILL behind white --accent-text  -> needs >= 4.5:1 (normal-size button text).
//   --accent-ink  is the accent used AS small text on --panel and --accent-soft -> needs >= 4.5:1.
//   --accent      is used for focus rings / borders / decorative fills -> needs >= 3:1 against the theme background.
//
// Run:  node lib/test/themecontrast.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond, detail) { console.log((cond ? '  ok   ' : '  FAIL ') + name + (cond ? '' : '  ' + (detail || ''))); if (!cond) failures++; }

// Color tokens are single-sourced in css/theme.css; component rules (the dot, placeholder, focus ring) stay in
// app.css. Read each from its own file so a token move cannot silently weaken this contrast gate.
const css = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'css', 'app.css'), 'utf8');
const themeCss = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'public', 'css', 'theme.css'), 'utf8');

// sRGB relative luminance and the WCAG contrast ratio.
function lin(c) { c = c / 255; return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); }
function lum(hex) { const n = parseInt(hex.slice(1), 16); return 0.2126 * lin((n >> 16) & 255) + 0.7152 * lin((n >> 8) & 255) + 0.0722 * lin(n & 255); }
function ratio(a, b) { const la = lum(a), lb = lum(b), hi = Math.max(la, lb), lo = Math.min(la, lb); return (hi + 0.05) / (lo + 0.05); }

// Pull the value of a token from a slice of CSS (the last definition wins, matching the cascade within one block).
function tok(block, name) {
	const m = [...block.matchAll(new RegExp('--' + name + ':\\s*(#[0-9a-fA-F]{6})', 'g'))];
	return m.length ? m[m.length - 1][1].toLowerCase() : null;
}

// Extract the three theme blocks by their selector. The "auto" dark block mirrors the explicit dark block, so testing
// the explicit light (:root) and the explicit [data-theme] blocks covers every rendered theme.
function block(startRe) {
	const i = themeCss.search(startRe); if (i < 0) return '';
	const open = themeCss.indexOf('{', i); const close = themeCss.indexOf('}', open);
	return themeCss.slice(open, close);
}
const THEMES = {
	light: block(/:root\s*\{/),
	dark: block(/:root\[data-theme="dark"\]\s*\{/),
	sepia: block(/:root\[data-theme="sepia"\]\s*\{/),
};

for (const [name, blk] of Object.entries(THEMES)) {
	ok(name + ' theme block found in css/theme.css', blk.length > 0);
	if (!blk) continue;
	const accent = tok(blk, 'accent'), btn = tok(blk, 'accent-btn'), ink = tok(blk, 'accent-ink');
	const text = tok(blk, 'accent-text'), panel = tok(blk, 'panel'), soft = tok(blk, 'accent-soft'), bg = tok(blk, 'bg');
	ok(name + ' defines accent, accent-btn, accent-ink, accent-text, panel, accent-soft, bg', !!(accent && btn && ink && text && panel && soft && bg));
	if (!(accent && btn && ink && text && panel && soft && bg)) continue;

	const r1 = ratio(text, btn);
	ok(name + ': button text on --accent-btn clears AA (>=4.5)', r1 >= 4.5, 'got ' + r1.toFixed(2));
	const r2 = ratio(ink, panel);
	ok(name + ': --accent-ink as text on --panel clears AA (>=4.5)', r2 >= 4.5, 'got ' + r2.toFixed(2));
	const r3 = ratio(ink, soft);
	ok(name + ': --accent-ink as text on --accent-soft clears AA (>=4.5)', r3 >= 4.5, 'got ' + r3.toFixed(2));
	const r4 = ratio(accent, bg);
	ok(name + ': --accent as a focus ring clears 3:1 on --bg', r4 >= 3.0, 'got ' + r4.toFixed(2));
	const r5 = ratio(accent, panel);
	ok(name + ': --accent as a border clears 3:1 on --panel', r5 >= 3.0, 'got ' + r5.toFixed(2));

	// --muted is the token for READABLE secondary text (tile details, counts, timestamps, device notes, fine print).
	// It must clear AA (>=4.5) not only on the plain panels but also on the TINTED tile backgrounds it sits on (the
	// amber warn tile, the red error tile), in every theme — otherwise secondary text goes hard to read (which it did
	// when this text used the decorative --faint token). --faint stays for non-text/decorative use only.
	const panel2 = tok(blk, 'panel-2'), warnbg = tok(blk, 'warn-bg'), dangersoft = tok(blk, 'danger-soft'), muted = tok(blk, 'muted');
	const rail = tok(blk, 'rail'); // the top rail carries --muted text (.version); --bg (read above) carries it too (mobile .sub/.status/.lead)
	ok(name + ' defines --muted, --panel-2, --warn-bg, --danger-soft', !!(muted && panel2 && warnbg && dangersoft));
	if (muted && panel2 && warnbg && dangersoft) {
		for (const [surf, bgc] of [['--panel', panel], ['--panel-2', panel2], ['--warn-bg', warnbg], ['--danger-soft', dangersoft], ['--bg', bg], ['--rail', rail]]) {
			if (!bgc) continue; // only assert surfaces this theme actually defines
			const rm = ratio(muted, bgc);
			ok(name + ': --muted text clears AA (>=4.5) on ' + surf, rm >= 4.5, 'got ' + rm.toFixed(2));
		}
	}

	// The status colors are also used AS small text: --good/--warn/--danger color the health badges and severity chips
	// (e.g. .hb-warn, .badge.notresponding, .sev-medium), which sit on the neutral panels. They are small text, so they
	// must clear AA (>=4.5) on --panel and --panel-2 in every theme. A sepia retune of --warn once landed at 4.32 on the
	// tinted panel-2 (small badge text), which this check would have caught, so it is locked here.
	const good = tok(blk, 'good'), warn = tok(blk, 'warn'), danger = tok(blk, 'danger');
	ok(name + ' defines --good, --warn, --danger', !!(good && warn && danger));
	if (good && warn && danger) {
		for (const [role, val] of [['--good', good], ['--warn', warn], ['--danger', danger]]) {
			for (const [surf, bgc] of [['--panel', panel], ['--panel-2', panel2]]) {
				const rs = ratio(val, bgc);
				ok(name + ': ' + role + ' as text clears AA (>=4.5) on ' + surf, rs >= 4.5, 'got ' + rs.toFixed(2));
			}
		}
	}

	// The status colors are ALSO used as tinted-text-on-their-own-tint: the Security pane's reach banner and badges put
	// --good/--warn/--danger text on the matching --good-bg/--warn-bg/--danger-soft fill (.sec-reach-ok/warn/bad,
	// .sec-badge-*, .sec-grade-*). Those pairs must clear AA (>=4.5) in every theme too — and they are the TIGHTEST in
	// the palette (light danger-on-danger-soft sits near the 4.5 floor), so a future token retune could silently drop
	// one under AA with nothing else catching it. Lock each pair here.
	const goodBg = tok(blk, 'good-bg'), warnBg = tok(blk, 'warn-bg'), dangerSoft = tok(blk, 'danger-soft');
	ok(name + ' defines --good-bg, --warn-bg, --danger-soft', !!(goodBg && warnBg && dangerSoft));
	if (good && warn && danger && goodBg && warnBg && dangerSoft) {
		for (const [role, fg, bgc] of [['--good on --good-bg', good, goodBg], ['--warn on --warn-bg', warn, warnBg], ['--danger on --danger-soft', danger, dangerSoft]]) {
			const rs = ratio(fg, bgc);
			ok(name + ': ' + role + ' clears AA (>=4.5)', rs >= 4.5, 'got ' + rs.toFixed(2));
		}
	}

	// The favorite star is a GRAPHICAL object whose filled/active state is shown by this gold fill, so it must clear the
	// WCAG 1.4.11 non-text bar (>=3:1) on the panels it sits on, in every theme — otherwise the "favorited" marker is
	// nearly invisible on a light ground. (It once sat at ~2:1 on the light panel and ~2.96 on the sepia panel-2.)
	const star = tok(blk, 'star');
	ok(name + ' defines --star', !!star);
	if (star) {
		for (const [surf, bgc] of [['--panel', panel], ['--panel-2', panel2]]) {
			const rs = ratio(star, bgc);
			ok(name + ': --star clears the 3:1 graphical bar on ' + surf, rs >= 3.0, 'got ' + rs.toFixed(2));
		}
	}

	// The vault color-tag palette is a GRAPHICAL trust/sensitivity indicator (the 4px card rail and the color dots), so
	// each tag must clear the 3:1 non-text bar on the card ground (--panel) in every theme. The tags are defined once on
	// :root (the light block) and inherited by every theme, so they are read from there but checked against THIS theme's
	// panel — a single value has to clear the bar on the white, dark, and cream grounds at once.
	for (const t of ['red', 'amber', 'green', 'blue', 'purple', 'slate']) {
		const v = tok(THEMES.light, 'tag-' + t);
		ok(name + ' inherits --tag-' + t, !!v);
		if (v) { const rt = ratio(v, panel); ok(name + ': --tag-' + t + ' clears the 3:1 graphical bar on the card', rt >= 3.0, 'got ' + rt.toFixed(2)); }
	}
}

// The device/node status dot is a meaningful at-a-glance graphical indicator, so its neutral "unknown / not checked
// yet" and base states must use the readable --muted token (which clears the 3:1 non-text bar on the --panel-2 row in
// every theme), never the decorative --faint token (which sits below 3:1 on the light and sepia grounds). Lock both
// the CSS (so it cannot drift back to --faint) and the computed ratio.
{
	const dotBase = (css.match(/\.dev-dot\s*\{[^}]*\}/) || [''])[0];
	const dotUnknown = (css.match(/\.dev-dot-unknown\s*\{[^}]*\}/) || [''])[0];
	ok('the base status dot uses --muted (meaningful graphical), not decorative --faint', /var\(--muted\)/.test(dotBase) && !/--faint/.test(dotBase), 'dev-dot: ' + dotBase);
	ok('the "unknown / not checked" status dot uses --muted, not decorative --faint', /var\(--muted\)/.test(dotUnknown) && !/--faint/.test(dotUnknown), 'dev-dot-unknown: ' + dotUnknown);
	for (const [name, blk] of Object.entries(THEMES)) {
		const muted = tok(blk, 'muted'), panel2 = tok(blk, 'panel-2');
		if (muted && panel2) { const r = ratio(muted, panel2); ok(name + ': the status dot (--muted) clears the 3:1 graphical bar on the --panel-2 row', r >= 3.0, 'got ' + r.toFixed(2)); }
	}
}

// Placeholder hint text must be driven by a theme token, not left to each engine's own gray (which is not theme-aware
// and renders faint on the Linux desktop web view). Lock a tokened ::placeholder rule so it cannot regress.
ok('placeholder text is set from a theme token (not the engine default)', /::placeholder\s*\{[^}]*color:\s*var\(--[a-z0-9-]+\)/.test(css));
// Every custom control gets the shared keyboard-focus ring, including the color-tag trigger, so focus style never
// drifts to an inconsistent per-control default.
ok('the color-tag button is in the shared keyboard-focus-ring list', /\.color-btn:focus-visible/.test(css));

console.log('\n' + (failures ? failures + ' CHECK(S) FAILED' : 'ALL THEME-CONTRAST CHECKS PASSED'));
process.exit(failures ? 1 : 0);
