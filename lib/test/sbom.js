'use strict';
// lib/test/sbom.js — guards the CycloneDX SBOM builder (lib/scripts/sbom.js, SEC-08). The generator shells out to
// `npm ls` for the REAL tree; here we feed it a synthetic resolved tree so the PURE shaping is checked without any
// network, filesystem, or npm dependency: the document shape, de-duplication across diamond dependencies, stable
// ordering, scoped-name purl encoding, and the reproducible (content-derived, never random) serial number.
//
// Run:  node -r ./lib/test/_setup.js lib/test/sbom.js

const SBOM = require('../scripts/sbom');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// A synthetic `npm ls --json` tree: a diamond (two paths to the same lodash@4.17.21) and a scoped package, so we can
// prove de-duplication and purl encoding.
const tree = {
	name: 'app', version: '9.9.9',
	dependencies: {
		express: { version: '5.0.0', dependencies: { lodash: { version: '4.17.21' } } },
		'@scope/thing': { version: '2.1.0', dependencies: { lodash: { version: '4.17.21' } } },
	},
};
const app = { name: 'app', version: '9.9.9' };

const bom = SBOM.buildBom(tree, app, {});

ok('declares the CycloneDX format and spec version', bom.bomFormat === 'CycloneDX' && bom.specVersion === '1.5' && bom.version === 1);
ok('metadata.component describes the application itself', bom.metadata && bom.metadata.component && bom.metadata.component.type === 'application' && bom.metadata.component.name === 'app' && bom.metadata.component.version === '9.9.9');
ok('the application purl is correct', bom.metadata.component.purl === 'pkg:npm/app@9.9.9');

const names = bom.components.map(c => c.name);
ok('every dependency is listed', names.indexOf('express') >= 0 && names.indexOf('lodash') >= 0 && names.indexOf('@scope/thing') >= 0);
ok('a diamond dependency appears exactly once', names.filter(n => n === 'lodash').length === 1);
ok('components are sorted by name', names.slice().sort().join(',') === names.join(','));

const scoped = bom.components.find(c => c.name === '@scope/thing');
ok('a scoped name is percent-encoded in its purl', scoped && scoped.purl === 'pkg:npm/%40scope/thing@2.1.0');
const lodash = bom.components.find(c => c.name === 'lodash');
ok('a component carries type + version + purl', lodash && lodash.type === 'library' && lodash.version === '4.17.21' && lodash.purl === 'pkg:npm/lodash@4.17.21');

ok('a license is attached only when the resolver supplies one', !lodash.licenses && (function () {
	const withLic = SBOM.buildBom(tree, app, { getLicense: () => 'MIT' });
	const l = withLic.components.find(c => c.name === 'lodash');
	return l && l.licenses && l.licenses[0] && l.licenses[0].license && l.licenses[0].license.name === 'MIT';
})());

// Reproducibility: same inputs → identical bytes (incl. the serial number); omitting the timestamp is what makes this
// hold, so a published digest can be re-verified.
const a = JSON.stringify(SBOM.buildBom(tree, app, {}));
const b = JSON.stringify(SBOM.buildBom(tree, app, {}));
ok('the SBOM is byte-for-byte reproducible', a === b);
ok('the serial number is a content-derived urn:uuid (not random)', /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(bom.serialNumber));

// A different tree must yield a different serial number (the serial actually tracks the content).
const tree2 = { name: 'app', version: '9.9.9', dependencies: { express: { version: '5.0.1' } } };
ok('a changed dependency set changes the serial number', SBOM.buildBom(tree2, app, {}).serialNumber !== bom.serialNumber);

// A timestamp is opt-in (reproducible by default).
ok('no timestamp unless requested', !bom.metadata.timestamp && !!SBOM.buildBom(tree, app, { timestamp: true }).metadata.timestamp);

console.log('');
if (failures) { console.log(failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('ALL SBOM CHECKS PASSED');
