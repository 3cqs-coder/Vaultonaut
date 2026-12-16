'use strict';
// lib/test/vaultcolor.js — the per-vault color tag (a trust / sensitivity signal). A non-secret, path-keyed preference
// exactly like a favorite: only a name from the fixed palette is stored, an unknown value clears the tag, and the key
// is carried with the vault on rename/travel. Source scans pin the route, the state field, and the UI wiring. No engine.
//
// Run:  node lib/test/vaultcolor.js

const os = require('os');
const path = require('path');
const fs = require('fs');
const fsp = require('fs').promises;
const Common = require('../Common');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }
const read = (p) => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');

async function main() {
	console.log('[storage: a color is a validated, path-keyed, clearable tag]');
	{
		const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'vdisk-color-'));
		const origDataDir = Common.dataDir;
		Common.setDataDir(dir);
		const Vault = require('../vault/Vault');
		const vpath = path.join(dir, 'MyVault');
		try {
			ok('the palette lists the fixed color names', Array.isArray(Vault.VAULT_COLORS) && Vault.VAULT_COLORS.indexOf('red') >= 0 && Vault.VAULT_COLORS.length === 6);
			const set = await Vault.setVaultColor(vpath, 'red');
			ok('setting a valid color returns it', set.color === 'red');
			const s1 = await Vault.getSettings();
			ok('the color is stored under vaultColors, keyed by the resolved path', s1.vaultColors && Object.values(s1.vaultColors)[0] === 'red');
			const bad = await Vault.setVaultColor(vpath, 'chartreuse');
			ok('an unknown color clears the tag (never stored raw)', bad.color === null);
			const s2 = await Vault.getSettings();
			ok('an unknown color leaves nothing behind', !s2.vaultColors || Object.keys(s2.vaultColors).length === 0);
			await Vault.setVaultColor(vpath, 'blue');
			const cleared = await Vault.setVaultColor(vpath, '');
			ok('an empty color clears an existing tag', cleared.color === null);
		} finally { Common.dataDir = origDataDir; await fsp.rm(dir, { recursive: true, force: true }).catch(() => {}); }
	}

	console.log('[wiring: path-keyed carry, route, state field, and the UI]');
	{
		const vaultjs = read('vault/Vault.js');
		ok('vaultColors is a path-keyed setting (carried on rename/travel)', /VAULT_PATH_KEYED = \[[^\]]*'vaultColors'/.test(vaultjs));
		const idx = read('webserver/index.js');
		ok('the vault-color route is registered', /app\.post\('\/api\/vault-color'[\s\S]{0,120}Vault\.setVaultColor/.test(idx));
		ok('the per-vault state carries the color', /color:\s*\(settings\.vaultColors \|\| \{\}\)\[abs\]/.test(idx));
		const app = read('webserver/public/js/app.js');
		ok('the card renders the color rail and a picker', /data-color="\$\{esc\(v\.color\)\}"/.test(app) && /function colorPicker\(/.test(app));
		ok('a swatch click sets the color and never stores "none" as a value', /act === 'set-color'[\s\S]{0,300}color: c \}\)/.test(app) && /=== 'none' \? '' :/.test(app));
		const themeCss = read('webserver/public/css/theme.css');
		const css = read('webserver/public/css/app.css');
		ok('the color palette is defined once as theme tokens (not raw values in rule bodies)', /--tag-red:/.test(themeCss) && /\.card\[data-color="red"\]::before \{ background: var\(--tag-red\)/.test(css));

		// DRIFT GUARD: the palette is named in FOUR places — the backend array, the frontend picker array, the theme
		// tokens, and the per-color CSS selectors (the card rail and the picker swatch). They must list the exact same
		// colors, or a color added in one place is stored with no swatch to show it, or the picker offers one the backend
		// rejects and silently clears. Spot-checking one color ('red') left the other five free to drift, so cross-check
		// every source against the backend array by name.
		const sorted = (a) => [...new Set(a)].sort();
		const colorsFrom = (src, re) => sorted([...src.matchAll(re)].map((m) => m[1]).filter((c) => c !== 'none'));
		const backendColors = colorsFrom((vaultjs.match(/VAULT_COLORS = \[([^\]]*)\]/) || [, ''])[1], /'([a-z]+)'/g);
		const frontendColors = colorsFrom((app.match(/VAULT_COLOR_NAMES = \[([^\]]*)\]/) || [, ''])[1], /'([a-z]+)'/g);
		const tagColors = colorsFrom(themeCss, /--tag-([a-z]+)\s*:/g);
		const railColors = colorsFrom(css, /\.card\[data-color="([a-z]+)"\]/g);
		const swatchColors = colorsFrom(css, /\.color-sw-([a-z]+)\b/g);
		const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
		ok('the backend palette is non-empty (the cross-check has a real baseline)', backendColors.length >= 1);
		ok('the frontend picker palette matches the backend palette exactly', same(frontendColors, backendColors));
		ok('every backend color has a --tag theme token (and no orphan token)', same(tagColors, backendColors));
		ok('every backend color has a .card[data-color] rail selector', same(railColors, backendColors));
		ok('every backend color has a .color-sw picker swatch class', same(swatchColors, backendColors));
	}

	console.log('\n' + (failures ? failures + ' CHECK(S) FAILED' : 'ALL VAULT-COLOR CHECKS PASSED'));
	process.exitCode = failures ? 1 : 0;
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
