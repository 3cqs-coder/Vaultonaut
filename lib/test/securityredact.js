'use strict';
// lib/test/securityredact.js — pins the privacy BACKSTOP on the SEC-01/03/05 security read routes. The exposure,
// checkup, and sessions responses must each leave the process through Redact.scrub(...), the last line of defense
// against a secret/path/vault-name ever reaching the client even if a builder regresses. Exposure/Posture/the session
// registry are privacy-by-construction today, so dropping the scrub would NOT fail any output test — only this static
// guard catches a refactor that returns a builder's result directly. Reads index.js as text; no engine, no network.
//
// Run:  node lib/test/securityredact.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const lines = fs.readFileSync(path.join(__dirname, '..', 'webserver', 'index.js'), 'utf8').split('\n');
const ROUTES = ['/api/security/sessions', '/api/security/exposure', '/api/security/checkup'];
const nextRoute = /app\.(get|post|put|delete|use)\(/;

for (const route of ROUTES) {
	// Find the route's own handler declaration (the line that registers it), then take everything up to the next route
	// registration — that slice is this handler's body.
	let start = -1;
	for (let i = 0; i < lines.length; i++) {
		if (lines[i].includes("'" + route + "'") && nextRoute.test(lines[i])) { start = i; break; }
	}
	ok('route ' + route + ' is registered', start >= 0);
	if (start < 0) continue;
	let end = lines.length;
	for (let i = start + 1; i < lines.length; i++) { if (nextRoute.test(lines[i])) { end = i; break; } }
	const block = lines.slice(start, end).join('\n');
	ok('route ' + route + ' returns through Redact.scrub( (privacy backstop present)', /Redact\.scrub\(/.test(block));
}

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL SECURITY-REDACT BACKSTOP CHECKS PASSED');
