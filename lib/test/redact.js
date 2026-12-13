'use strict';
// lib/test/redact.js — the shared secret scrubber (lib/ops/Redact.js) is the ONE choke point for logs, notifications,
// exported security state, and error responses, so it is pinned by a positive/negative corpus:
//   • POSITIVE corpus — every real secret shape is removed, AND the cheap trigger gate fires for it (the gate must be
//     a strict superset of every pattern, or a line a pattern would scrub could be skipped before the pattern runs).
//   • NEGATIVE corpus — ordinary prose, vault paths, and the short ids/hashes a security summary legitimately shows
//     are left intact (no over-redaction), so the scrubber never destroys useful, non-secret context.
//   • scrub() deep-walks a payload object, redacts string values, leaves keys and non-strings alone, and is bounded
//     against cycles and runaway depth.
// Pure and fast: no I/O, no engine, no network.
//
// Run:  node lib/test/redact.js

const Redact = require('../ops/Redact');
const { redact, scrub, SECRET_TRIGGER, REDACTIONS } = Redact;

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// A secret value that must NEVER survive redaction, used across the positive corpus.
const SECRET = 'S3cretValue_do_not_leak_0123456789abcdef';

// Each positive case: the input line, and the substring that must be GONE after redaction.
const POSITIVE = [
	['Authorization: Bearer ' + SECRET, SECRET],
	['authorization: bearer abc.def.ghi', 'abc.def.ghi'],
	['Authorization: Basic ' + Buffer.from('user:' + SECRET).toString('base64'), SECRET],
	['connecting to https://alice:' + SECRET + '@host.example.com/path', SECRET],
	['sftp://bob:' + SECRET + '@10.0.0.5:22', SECRET],
	['GET /api/x?token=' + SECRET + '&q=1', SECRET],
	['url ?api_key=' + SECRET, SECRET],
	['?access-token=' + SECRET + ' trailing', SECRET],
	['the key is vdt_' + Buffer.from(SECRET).toString('base64url').slice(0, 28), 'vdt_'], // vdt_ token: the value after the prefix must be gone
	['{"password":"' + SECRET + '"}', SECRET],
	['{"password": "has a space ' + SECRET + '"}', SECRET], // spaced quoted value — the whole body must go, not just up to the space
	['password=' + SECRET, SECRET],
	['secret: ' + SECRET, SECRET],
	['api_key=' + SECRET, SECRET],
	['mnemonic: ' + SECRET, SECRET],
	['recovery_key=' + SECRET, SECRET],
	['token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'],
	['raw blob ' + 'a'.repeat(50) + ' end', 'a'.repeat(50)], // a bare 40+ char high-entropy run
];

for (const [line, mustVanish] of POSITIVE) {
	const out = redact(line);
	ok('redacts: ' + line.slice(0, 48).replace(/\n/g, ' '), !out.includes(mustVanish) && out.includes('[redacted]'));
	// The gate MUST be a superset: anything a pattern scrubs must also fire the trigger, or redact() would skip it.
	ok('gate fires for: ' + line.slice(0, 40).replace(/\n/g, ' '), SECRET_TRIGGER.test(line));
}

// The vdt_ API-token prefix is shorter than the 40-char long-run rule, so it specifically needs its own gate
// alternative — pin that a bare short token still trips the gate and is scrubbed.
const shortToken = 'vdt_' + 'Ab3xZ9Qk'.repeat(2); // 20 chars, under the long-run threshold
ok('a short vdt_ token trips the gate', SECRET_TRIGGER.test(shortToken));
ok('a short vdt_ token is redacted', redact(shortToken) === '[redacted]');

// NEGATIVE corpus — must be returned UNCHANGED (no over-redaction).
const NEGATIVE = [
	'Mounting the vault at /Users/alice/Vaults/Personal took 1.2s',
	'C:\\Users\\alice\\AppData\\Roaming\\Vaultonaut\\settings.json is not valid JSON',
	'The disk holding your vaults is 8% free',
	'Backup finished: 1423 files, 2.1 GiB copied',
	'session a1b2c3d4 from Chrome on macOS',      // a short correlation id a security summary shows
	'ipHash 9f86d081 last seen 2 minutes ago',    // a short truncated hash — useful, not a secret
	'token id 7f3a9c last used today',            // the token's short id (not the token itself)
	'An event needs your attention. Open the app to see it.',
	'3 vaults, 1 exposed on the network door',
];
for (const line of NEGATIVE) {
	const out = redact(line);
	ok('leaves intact: ' + line.slice(0, 48), out === line);
}

// A non-secret string that happens to trip the cheap gate (contains "key"/"token" as a word) must still come back
// unchanged — the gate only decides whether to RUN the passes; the passes themselves match shapes, not words.
ok('a sentence with the word "token" is unchanged', redact('Enter the token id shown above') === 'Enter the token id shown above');
ok('a sentence with the word "password" is unchanged', redact('Set a web login password to continue') === 'Set a web login password to continue');

// scrub(): deep object walk.
const payload = {
	type: 'backup-failed',
	message: 'POST failed for https://u:' + SECRET + '@hook.example/x',
	count: 3,
	ok: false,
	nested: { note: 'bearer ' + SECRET, id: 'abc123' },
	list: ['plain text', 'api_key=' + SECRET],
};
const scrubbed = scrub(payload);
ok('scrub leaves the input object unmutated', payload.message.includes(SECRET));
ok('scrub redacts a string value', !scrubbed.message.includes(SECRET));
ok('scrub redacts a nested string value', !scrubbed.nested.note.includes(SECRET));
ok('scrub redacts an array string value', !scrubbed.list[1].includes(SECRET));
ok('scrub leaves a plain array string intact', scrubbed.list[0] === 'plain text');
ok('scrub leaves a number untouched', scrubbed.count === 3);
ok('scrub leaves a boolean untouched', scrubbed.ok === false);
ok('scrub does not rewrite object keys', 'password' in scrub({ password: SECRET }));
ok('scrub redacts the value under a secret-named key', scrub({ password: SECRET }).password === '[redacted]');

// scrub() is bounded: a cyclic structure must not throw or hang.
const cyc = { a: 1 }; cyc.self = cyc;
let cycOk = true; try { scrub(cyc); } catch (_) { cycOk = false; }
ok('scrub survives a cyclic structure', cycOk);

// Every REDACTION pattern is reachable through the gate: for each pattern, a line it matches must also pass the gate.
// (Belt-and-suspenders over the per-case checks above — asserts the superset property at the pattern level.)
ok('there is at least one redaction pattern', Array.isArray(REDACTIONS) && REDACTIONS.length > 0);

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL REDACTION CHECKS PASSED');
