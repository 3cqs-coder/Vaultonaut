'use strict';
// lib/ops/Redact.js — the ONE secret scrubber for everything that leaves the process as text a person or a third
// party might read: diagnostic log lines (via Logger), outbound notifications, exported/returned security state, and
// error responses. Before this module the redaction lived only inside Logger; security state, notifications, and error
// bodies each risked re-implementing (or forgetting) the scrub and drifting apart. One implementation, used by all
// callers, is the single source of truth — a new secret shape is added here once and every surface gains it at once.
//
// Design rules (match the rest of the tool):
//   • CHEAP FAST-PATH GATE. The vast majority of lines carry no secret shape, so a single cheap trigger regex decides
//     whether to run the (more expensive) replacement passes at all. The gate is a strict SUPERSET of every pattern:
//     anything a replacement could match also fires the gate, so nothing is ever skipped past it (the redact corpus
//     test asserts this property for every positive sample).
//   • CONSERVATIVE. Only real secret SHAPES are redacted — bearer/basic auth, credentials in a URL, sensitive query
//     params, key=value secrets, JWTs, this tool's own `vdt_` API tokens, and long continuous high-entropy runs.
//     Ordinary prose, vault paths, short ids and short correlation hashes are left intact (the `/` and `.` in host
//     paths keep them under the long-run threshold), so a security summary can still show a useful short id.
//   • PURE + DOM-FREE + NON-THROWING. No I/O, no Node-only built-ins beyond String — safe to require from anywhere in
//     the backend, and it never throws into a caller (a bad input degrades to the input unchanged).
//
// It is deliberately NOT in the shared/ browser catalog: redaction is a server responsibility (scrub before data
// leaves the process), and keeping it backend-only avoids shipping the secret-shape list to every browser.

// The trigger. A line runs the replacement passes only if it matches here. Every alternative below is covered by at
// least one REDACTION pattern, and vice versa, so the gate can never skip a line a pattern would have scrubbed:
//   pass|secret|token|key|bearer|authorization  → labelled key=value / "key": "value" / Authorization headers
//   :\/\/                                        → credentials embedded in a URL (user:pass@host)
//   seed|mnemonic|recovery                       → labelled recovery material
//   eyJ                                          → a bare JWT (header starts "eyJ")
//   vdt_                                          → this tool's API-token prefix (a vdt_ token is shorter than the
//                                                   40-char long-run threshold, so it needs its own gate alternative)
//   [A-Za-z0-9_-]{40,}                           → a bare long high-entropy run (raw key, hex/base64url blob)
const SECRET_TRIGGER = /pass|secret|token|key|bearer|authorization|:\/\/|seed|mnemonic|recovery|eyJ|vdt_|[A-Za-z0-9_-]{40,}/i;

// The replacement passes, applied in order. Earlier, more specific patterns (labelled values, auth headers, URL
// credentials) run before the broad "bare long run" catch-all so a labelled secret keeps its label while losing only
// its value, and the catch-all only has to handle genuinely unlabelled blobs.
const REDACTIONS = [
	[/\b(bearer\s+)[\w.\-]+/gi, '$1[redacted]'],                                                         // Authorization: Bearer <token>
	[/\b(basic\s+)[A-Za-z0-9+/=]{8,}/gi, '$1[redacted]'],                                                // Authorization: Basic <base64>
	[/([a-z][a-z0-9+.\-]*:\/\/[^/\s:@]+:)[^/\s:@]+@/gi, '$1[redacted]@'],                                // user:pass@host in a URL
	[/([?&](?:api[_-]?key|apikey|access[_-]?token|token|password|secret|auth)=)[^&\s"']+/gi, '$1[redacted]'], // ?token=… query params
	[/\bvdt_[A-Za-z0-9_\-]{8,}/g, '[redacted]'],                                                          // this tool's own API token (vdt_ + base64url); shorter than the long-run rule, so matched explicitly
	[/("(?:password|passwd|api[_-]?key|apikey|secret|token|authorization|seed|mnemonic|recovery[_-]?key)"?\s*[:=]\s*)"[^"]*"/gi, '$1"[redacted]"'], // "key": "spaced value" — capture the whole quoted body so a space in the secret can't leak the tail
	[/((?:password|passwd|api[_-]?key|apikey|secret|token|authorization|seed|mnemonic|recovery[_-]?key)"?\s*[:=]\s*"?)([^"\s,}]+)/gi, '$1[redacted]'], // key=value / key: value (unquoted)
	[/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/g, '[redacted]'],                          // a bare JWT (header.payload[.signature]) with no adjacent label
	[/\b[A-Za-z0-9_-]{40,}\b/g, '[redacted]'],                                                            // a bare long secret run (raw key, hex/base64url blob) — the / and . in host paths keep vault paths under 40 unbroken chars, so they stay readable
];

// Scrub one string. Non-throwing: a non-string is coerced, null/empty passes through, and a line with no secret shape
// returns unchanged after only the cheap gate test.
function redact(text) {
	if (text == null || text === '') return text;
	const s = String(text);
	if (!SECRET_TRIGGER.test(s)) return s; // the common case: no secret shape, skip the replacement work
	let out = s;
	for (const [re, rep] of REDACTIONS) out = out.replace(re, rep);
	return out;
}

// Deep-scrub a value for an outbound payload (a notification body, an exported/returned security summary). Walks
// plain objects and arrays, redacts every string, and leaves numbers/booleans/null untouched. Bounded against a
// pathological or cyclic structure: a WeakSet breaks cycles and a depth cap stops runaway nesting, so this can run on
// data built from user input without stalling or recursing without bound. Returns a NEW structure; the input is never
// mutated. Object KEYS are not rewritten (a key is a schema name chosen by the code, never a secret); only string
// VALUES are scrubbed.
const MAX_DEPTH = 12;
function scrub(value, _depth, _seen) {
	_depth = _depth || 0;
	if (typeof value === 'string') return redact(value);
	if (value == null || typeof value !== 'object') return value; // number, boolean, bigint, undefined, null — nothing to scrub
	if (_depth >= MAX_DEPTH) return Array.isArray(value) ? [] : {}; // too deep — drop the subtree rather than recurse without bound
	_seen = _seen || new WeakSet();
	if (_seen.has(value)) return Array.isArray(value) ? [] : {}; // a cycle — break it
	_seen.add(value);
	if (Array.isArray(value)) return value.map((v) => scrub(v, _depth + 1, _seen));
	const out = {};
	for (const k of Object.keys(value)) out[k] = scrub(value[k], _depth + 1, _seen);
	return out;
}

module.exports = { redact, scrub, SECRET_TRIGGER, REDACTIONS };
