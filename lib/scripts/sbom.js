#!/usr/bin/env node
'use strict';
// lib/scripts/sbom.js — generate a CycloneDX Software Bill of Materials for the shipped dependency tree. DEV/CI-ONLY:
// it is never needed at install or run time and is not part of the shipped application (the Docker build removes
// lib/scripts). The SBOM lists every PRODUCTION dependency (name, version, purl, license) so a vulnerability scanner
// (OSV, Grype, Dependency-Track, …) can audit exactly what the app ships, and so a release can publish a machine-
// readable inventory anyone can re-scan independently.
//
//   node lib/scripts/sbom.js [--out <path>] [--dev] [--timestamp] [--print]
//
//     --out <path>   Where to write the SBOM (default: build/sbom.cdx.json). The parent directory is created.
//     --dev          Include devDependencies too (default: production tree only — what actually ships).
//     --timestamp    Stamp metadata.timestamp with the current time. OMITTED by default so the output is BYTE-FOR-BYTE
//                    REPRODUCIBLE: the same source + same installed tree always produces the same SBOM (and so the
//                    same digest), which is what lets the digest be published and re-verified. Use it only for a
//                    throwaway, human-facing report.
//
// Self-contained by design: no extra dependency, no network. It reads npm's OWN resolved tree (`npm ls --json`) so the
// versions match exactly what is installed, then reads each package's license from its package.json. Deterministic:
// components are sorted and de-duplicated, and the serial number is derived from the content (not random), so two runs
// on the same tree agree to the byte. Run it AFTER `npm install` (CI installs with --ignore-scripts, same as the build).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..', '..');
const PKG = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

function arg(name) { const i = process.argv.indexOf(name); return i >= 0 ? (process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : true) : undefined; }
const includeDev = !!arg('--dev');
const withTimestamp = !!arg('--timestamp');
const printOnly = !!arg('--print');
const outPath = (typeof arg('--out') === 'string') ? path.resolve(String(arg('--out'))) : path.join(ROOT, 'build', 'sbom.cdx.json');

// npm's resolved dependency tree. `npm ls` exits non-zero on a peer/optional warning yet still prints valid JSON, so we
// capture stdout regardless of exit code and parse that. --all walks the whole tree; --omit=dev drops devDependencies.
function npmTree() {
	const args = ['ls', '--all', '--json', '--long=false'];
	if (!includeDev) args.push('--omit=dev');
	// On Windows npm is npm.cmd, which Node refuses to spawn without a shell (the CVE-2024-27980 fix), so select the
	// right binary and enable the shell only there. The args are fixed literals, so the shell adds no injection surface.
	// spawnSync returns stdout regardless of exit code, which matters because `npm ls` exits non-zero on a peer/optional
	// warning yet still prints valid JSON on stdout.
	const isWin = process.platform === 'win32';
	const res = spawnSync(isWin ? 'npm.cmd' : 'npm', args, { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'], shell: isWin });
	const out = (res && res.stdout) ? String(res.stdout) : '';
	if (!out.trim()) throw new Error('npm ls produced no output — run "npm install" first.');
	return JSON.parse(out);
}

// Walk the resolved tree into a de-duplicated map of name@version. A dependency reached by several paths appears once.
function collect(node, acc) {
	const deps = (node && node.dependencies) || {};
	for (const name of Object.keys(deps)) {
		const d = deps[name];
		if (!d || !d.version) { collect(d, acc); continue; }
		const key = name + '@' + d.version;
		if (!acc.has(key)) acc.set(key, { name, version: d.version });
		collect(d, acc);
	}
	return acc;
}

// A package's declared license, read from its own package.json (best-effort; omitted when absent or non-standard).
function licenseOf(name) {
	try {
		const p = JSON.parse(fs.readFileSync(path.join(ROOT, 'node_modules', name, 'package.json'), 'utf8'));
		if (typeof p.license === 'string' && p.license) return p.license;
		if (p.license && typeof p.license === 'object' && p.license.type) return String(p.license.type);
		if (Array.isArray(p.licenses) && p.licenses[0] && p.licenses[0].type) return String(p.licenses[0].type);
	} catch (_) {}
	return null;
}

// A CycloneDX component. purl is the universal package coordinate (pkg:npm/<name>@<version>), scoped names encoded.
// `getLicense` is injected so the pure shape is testable without touching the filesystem.
function toComponent(c, getLicense) {
	const enc = c.name.split('/').map(encodeURIComponent).join('/');
	const comp = { type: 'library', name: c.name, version: c.version, purl: 'pkg:npm/' + enc + '@' + encodeURIComponent(c.version) };
	const lic = getLicense ? getLicense(c.name) : null;
	if (lic) comp.licenses = [{ license: { name: lic } }]; // `name` (not `id`) tolerates non-SPDX strings without failing validation
	return comp;
}

// The PURE SBOM builder: a resolved npm tree + the app identity → a complete, deterministic CycloneDX document. No I/O,
// so it is unit-testable. Components are de-duplicated and sorted, and the serial number is derived from the content
// (never random), so the same inputs always produce byte-identical output.
function buildBom(tree, app, opts) {
	opts = opts || {};
	const map = collect(tree, new Map());
	const components = [...map.values()]
		.sort((a, b) => (a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name)))
		.map(c => toComponent(c, opts.getLicense));
	const appPurl = 'pkg:npm/' + encodeURIComponent(app.name) + '@' + encodeURIComponent(app.version);
	const bom = {
		bomFormat: 'CycloneDX',
		specVersion: '1.5',
		version: 1,
		metadata: {
			tools: [{ vendor: app.name, name: 'sbom', version: app.version }],
			component: { type: 'application', name: app.name, version: app.version, purl: appPurl },
		},
		components,
	};
	const basis = JSON.stringify({ app: appPurl, components: components.map(c => c.purl) });
	const h = crypto.createHash('sha256').update(basis).digest('hex');
	bom.serialNumber = 'urn:uuid:' + h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20, 32);
	if (opts.timestamp) bom.metadata.timestamp = new Date().toISOString();
	return bom;
}

function main() {
	const tree = npmTree();
	const bom = buildBom(tree, { name: PKG.name, version: PKG.version }, { getLicense: licenseOf, timestamp: withTimestamp });
	const components = bom.components;

	const json = JSON.stringify(bom, null, 2) + '\n';
	const digest = crypto.createHash('sha256').update(json).digest('hex');
	if (printOnly) { process.stdout.write(json); return; }
	fs.mkdirSync(path.dirname(outPath), { recursive: true });
	fs.writeFileSync(outPath, json);
	console.log('Wrote ' + path.relative(ROOT, outPath) + '  (' + components.length + ' components' + (includeDev ? ', incl. dev' : ', production') + ')');
	console.log('SHA-256: ' + digest);
}

// Export the pure core for the unit test; run the CLI only when invoked directly (not when required).
module.exports = { buildBom, collect, toComponent };
if (require.main === module) main();
