'use strict';
// lib/ops/Listeners.js — SEC-16 PROTOTYPE: the Linux `/proc` fast path for the host listener check.
//
// What this is: a measured Phase-2 prototype (see docs/BACKLOG.md, SEC-16), NOT wired into the product. It answers
// the owner's plain question — "is anything on THIS machine listening, and is any of it reachable from off-box?" — by
// enumerating the host's own listening sockets at the moment it is called. This file is the no-spawn Linux path only:
// it reads `/proc/net/{tcp,tcp6,udp,udp6}` with pure `fs` (no `lsof`/`ss`, no child process, no native addon). The
// macOS/Windows spawn paths are a separate, later step; here `supported()` is false and `listListeners()` returns a
// graceful "unsupported" result (never a false "all clear", never a throw).
//
// Why a fast path at all: on Linux the socket table is a plain file, so a point-in-time check needs no external tool —
// cheaper, no process to leak, and nothing to go missing or drift in format the way a spawned tool can. The measurement
// this prototype exists to produce (see measure()) is exactly: is the `/proc` read fast and bounded enough to justify
// shipping, and does it match what a user would see from `ss -tuln`?
//
// Design guarantees (the standing rules):
//   • No-trace: current-state only, computed on demand. Nothing is written to disk, nothing is polled in the
//     background, nothing is cached across calls. The returned bind addresses are point-in-time, exactly like the
//     SEC-01 exposure summary; the caller must not persist them.
//   • Non-blocking: every read is async (`fs.promises`), never a sync read — safe to call from the web server loop.
//   • OOM-proof: each `/proc` file is read through a hard byte cap, and the returned list is hard-capped, so a host
//     with a huge socket table can never grow memory without bound.
//   • Crash-proof: a missing/unreadable file is skipped, a malformed line is skipped, and the whole thing is defended
//     so it degrades to an empty/partial result rather than throwing.
//   • Single source of truth: the loopback-vs-reachable decision reuses Common.isLoopbackHost — the same classifier
//     every other local/exposed security gate uses — so a listener is judged "reachable" exactly as the rest of the
//     app judges a peer address, with no second copy to drift.
//   • Unprivileged: listing ports needs no elevation. This prototype reports port + bind address + protocol only;
//     process-name attribution (which needs walking /proc/<pid>/fd and is permission-limited) is deliberately out of
//     scope here — see the SEC-16 note.

const fsp = require('fs').promises;
const os = require('os');
const { isLoopbackHost } = require('../Common');

// /proc prints each address word as the hex of the kernel's host-order integer, so the byte order in the string
// depends on the CPU: little-endian (x86-64, arm64 — every target this app ships to) prints the bytes reversed, while
// a big-endian Linux host (s390x, some ppc/mips) prints them in order. Decide once, so the decoders stay correct if
// this ever runs on a big-endian arch instead of silently mangling every address.
const LITTLE_ENDIAN = os.endianness() === 'LE';

// Two things to know about reading /proc/net/* (confirmed against the kernel docs):
//   • Namespace-scoped: these tables show the sockets of the READER's network namespace, not the host's. That is the
//     correct behavior for "what is THIS context listening on" — inside a container it reports the container's own
//     listeners, which is exactly what the owner of that container wants. It just means it is not a host-wide scanner
//     from inside a namespace, and it never claims to be.
//   • Legacy-but-stable interface: the kernel marks /proc/net/tcp "deprecated in favor of tcp_diag" (the netlink
//     sock_diag interface `ss` uses). It is not going away and its text format has been stable for decades, so it is
//     the right choice for an on-demand read; if it ever needs replacing, the future-proof no-spawn successor is
//     netlink NETLINK_INET_DIAG (pure syscalls, no child process), not a spawned tool. Recorded for the real feature.
//
// The four socket tables. TCP listeners are state 0A (TCP_LISTEN). UDP has no "listen" — a bound UDP socket sits in
// state 07 (TCP_CLOSE is reused by UDP for an unconnected/bound socket), which is the closest "waiting for datagrams"
// signal /proc exposes, so we treat 07 as a UDP listener.
const PROC_FILES = [
	{ path: '/proc/net/tcp', proto: 'tcp', v6: false, listenState: '0A' },
	{ path: '/proc/net/tcp6', proto: 'tcp6', v6: true, listenState: '0A' },
	{ path: '/proc/net/udp', proto: 'udp', v6: false, listenState: '07' },
	{ path: '/proc/net/udp6', proto: 'udp6', v6: true, listenState: '07' },
];
const MAX_BYTES = 4 * 1024 * 1024; // hard per-file read cap (a very busy host can have a multi-MB socket table)
const MAX_LISTENERS = 4096;        // hard cap on returned rows, so the result can never grow without bound
const READ_CHUNK = 64 * 1024;

// Is the Linux fast path available on this host? Off Linux there is no procfs, so this path does not apply and the
// caller falls back (in the full feature) to the spawn path; here it just reports unsupported.
function supported() { return process.platform === 'linux'; }

// --- pure parsers (no I/O; unit-testable on any OS with fixtures) ---

// /proc stores an IPv4 address as the hex of the 32-bit value in host byte order, so on every Linux target the four
// octets appear reversed: "0100007F" -> 7F 00 00 01 -> "127.0.0.1". Returns null on malformed input.
function hexV4(hex) {
	if (typeof hex !== 'string' || !/^[0-9a-fA-F]{8}$/.test(hex)) return null;
	const b = [hex.slice(0, 2), hex.slice(2, 4), hex.slice(4, 6), hex.slice(6, 8)].map(h => parseInt(h, 16));
	// One 32-bit word in host byte order: reverse its bytes on little-endian (where "0100007F" -> 127.0.0.1), leave
	// them as-is on big-endian (where the same address is already printed "7F000001").
	const o = LITTLE_ENDIAN ? [b[3], b[2], b[1], b[0]] : b;
	return o.join('.');
}

// /proc stores an IPv6 address as four 32-bit words, each in host byte order. Decode to 16 bytes, then render a form
// Common.isLoopbackHost understands for the cases that matter: all-zero -> "::" (all interfaces, reachable), the
// loopback pattern -> "::1", a v4-mapped ::ffff:a.b.c.d -> that (so the embedded v4 is classified), and anything else
// a plain (uncompressed) 8-group string — good enough for display and always classified "reachable" (non-loopback),
// which is the safe side. Returns null on malformed input.
function hexV6(hex) {
	if (typeof hex !== 'string' || !/^[0-9a-fA-F]{32}$/.test(hex)) return null;
	const bytes = [];
	for (let w = 0; w < 4; w++) {
		const word = hex.slice(w * 8, w * 8 + 8); // one 32-bit word in host byte order
		const wb = [parseInt(word.slice(0, 2), 16), parseInt(word.slice(2, 4), 16), parseInt(word.slice(4, 6), 16), parseInt(word.slice(6, 8), 16)];
		if (LITTLE_ENDIAN) wb.reverse(); // reverse bytes WITHIN each word on little-endian — reversing the whole address would be wrong (::1 would decode as 01000000…)
		for (const x of wb) bytes.push(x);
	}
	if (bytes.every(x => x === 0)) return '::';
	if (bytes.slice(0, 15).every(x => x === 0) && bytes[15] === 1) return '::1';
	if (bytes.slice(0, 10).every(x => x === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
		return '::ffff:' + bytes[12] + '.' + bytes[13] + '.' + bytes[14] + '.' + bytes[15];
	}
	const groups = [];
	for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
	return groups.join(':');
}

// "0100007F:0035" -> { address, port } using the matching width decoder. Port is plain big-endian hex.
function parseLocal(field, v6) {
	if (typeof field !== 'string') return null;
	const i = field.lastIndexOf(':');
	if (i < 0) return null;
	const addr = v6 ? hexV6(field.slice(0, i)) : hexV4(field.slice(0, i));
	const port = parseInt(field.slice(i + 1), 16);
	if (addr == null || !Number.isFinite(port) || port < 0 || port > 65535) return null;
	return { address: addr, port };
}

// A bind address's reachability SCOPE — a three-tier classification so "reachable off-box" means exactly what the
// owner thinks it does. Binary loopback-vs-not over-counts: a socket bound to a multicast group or a link-local
// address is NOT a routable unicast service an off-LAN attacker reaches, yet it is not loopback either. The tiers:
//   'local'   — loopback (127.0.0.0/8, ::1): never leaves this machine. (Reuses Common.isLoopbackHost, the single
//               source every other local/exposed gate uses.)
//   'link'    — link-local (169.254.0.0/16, fe80::/10) or multicast (224.0.0.0/4, ff00::/8): reachable only on the
//               local link or via a group, not a routable service an off-LAN host can connect to.
//   'network' — a wildcard bind (0.0.0.0, ::) or a routable unicast address (LAN/public IP): genuinely reachable
//               off-box. This is the only tier that counts as "reachable" for the owner's "what's open?" question.
function scopeOf(address) {
	let a = String(address == null ? '' : address).trim().toLowerCase();
	// Future-proof for the later spawn paths (ss / netstat / Get-NetTCPConnection), whose addresses can carry brackets
	// and/or a zone id — "[fe80::1]%eth0", "fe80::1%eth0", "[::]". Strip both before classifying. The /proc path never
	// produces them, so this is a no-op there.
	if (a.startsWith('[')) { const e = a.indexOf(']'); if (e > 0) a = a.slice(1, e); }
	const pct = a.indexOf('%'); if (pct >= 0) a = a.slice(0, pct);
	if (isLoopbackHost(a)) return 'local';
	// IPv4, directly or embedded in a v4-mapped ::ffff:a.b.c.d — classify by the dotted octets either way.
	const mapped = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(a);
	const dotted = mapped ? mapped[1] : (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(a) ? a : null);
	if (dotted) {
		const o = dotted.split('.').map(Number);
		if (o.some(x => x > 255)) return 'network'; // malformed octet: fail toward the attention-worthy tier
		if (o[0] === 169 && o[1] === 254) return 'link'; // 169.254.0.0/16 link-local
		if (o[0] >= 224 && o[0] <= 239) return 'link';   // 224.0.0.0/4 multicast
		return 'network';
	}
	// IPv6.
	if (a === '::') return 'network';         // wildcard bind
	if (/^fe[89ab]/.test(a)) return 'link';   // fe80::/10 link-local (fe80..febf)
	if (/^ff/.test(a)) return 'link';          // ff00::/8 multicast
	return 'network';                          // any other (global / ULA) unicast
}

// Back-compatible boolean: is this address genuinely reachable off-box? True only for the 'network' tier.
function classify(address) { return scopeOf(address) === 'network'; }

// Parse one /proc/net/* file's text into listener rows for the given table. Skips the header line and any socket not
// in the table's listening state; skips (never throws on) a malformed row. Caps output defensively.
function parseListeners(text, opts) {
	const o = opts || {};
	const out = [];
	const lines = String(text || '').split('\n');
	for (let li = 0; li < lines.length; li++) {
		if (out.length >= MAX_LISTENERS) break;
		const line = lines[li].trim();
		if (!line || /^sl\b/.test(line)) continue; // header
		const cols = line.split(/\s+/);
		// cols: [sl, local_address, rem_address, st, ...]. Need at least through the state column.
		if (cols.length < 4) continue;
		const st = cols[3];
		if (o.listenState && st !== o.listenState) continue;
		const local = parseLocal(cols[1], o.v6);
		if (!local) continue;
		const scope = scopeOf(local.address);
		out.push({ proto: o.proto || (o.v6 ? 'tcp6' : 'tcp'), address: local.address, port: local.port, scope: scope, reachable: scope === 'network' });
	}
	return out;
}

// Remove exact duplicates (same proto+address+port) — a socket can appear once; defensive against any double-read.
function dedup(rows) {
	const seen = new Set();
	const out = [];
	for (const r of rows) {
		const k = r.proto + '|' + r.address + '|' + r.port;
		if (seen.has(k)) continue;
		seen.add(k);
		out.push(r);
	}
	return out;
}

// A one-line rollup the future exposure integration would fold in: how many listeners, by scope tier. `reachable` is
// kept as an alias for the `network` tier (genuinely reachable off-box) so existing callers keep working.
function summarize(listeners) {
	const arr = Array.isArray(listeners) ? listeners : [];
	let network = 0, link = 0, local = 0;
	for (const l of arr) {
		const s = l && l.scope;
		if (s === 'network') network++;
		else if (s === 'link') link++;
		else local++;
	}
	return { total: arr.length, reachable: network, network: network, link: link, local: local };
}

// --- live read (Linux only, async, byte-capped) ---

// Read a /proc file through a hard byte cap. /proc files report size 0 and are not seekable like a regular file, so we
// read sequentially and stop at the cap. Returns the text, or null if the file cannot be opened/read.
async function readCapped(path, maxBytes) {
	let fh;
	try { fh = await fsp.open(path, 'r'); } catch (_) { return null; }
	try {
		const chunks = [];
		let total = 0;
		const buf = Buffer.alloc(READ_CHUNK);
		while (total < maxBytes) {
			let r;
			try { r = await fh.read(buf, 0, buf.length, null); } catch (_) { break; }
			if (!r || !r.bytesRead) break;
			chunks.push(Buffer.from(buf.subarray(0, r.bytesRead)));
			total += r.bytesRead;
		}
		return Buffer.concat(chunks).toString('utf8');
	} catch (_) {
		return null;
	} finally {
		try { await fh.close(); } catch (_) {}
	}
}

// Enumerate this machine's listening sockets from /proc. Linux only; off Linux returns a graceful unsupported result.
// Never throws: an unreadable table is skipped, so a partial result is possible and is reported as supported:true.
async function listListeners() {
	if (!supported()) return { supported: false, reason: 'the /proc fast path is Linux-only on this build', listeners: [] };
	const rows = [];
	for (const f of PROC_FILES) {
		if (rows.length >= MAX_LISTENERS) break;
		const text = await readCapped(f.path, MAX_BYTES);
		if (!text) continue; // a missing table (e.g. IPv6 disabled -> no tcp6) is normal; skip it
		for (const row of parseListeners(text, f)) {
			if (rows.length >= MAX_LISTENERS) break;
			rows.push(row);
		}
	}
	const listeners = dedup(rows);
	return { supported: true, listeners: listeners, summary: summarize(listeners) };
}

// --- the "measured" harness: the whole reason this is a *measured* prototype ---
// Time the /proc read over `runs` iterations and report the average, so the SEC-16 gate (is the fast path cheap and
// bounded enough to ship?) can be judged with real numbers on a real Linux host. Pure timing; stores nothing.
async function measure(runs) {
	const n = Number(runs) > 0 ? Math.min(Number(runs), 1000) : 50;
	if (!supported()) return { supported: false, runs: 0, reason: 'Linux-only; run this on a Linux host' };
	const first = await listListeners();
	const t0 = process.hrtime.bigint();
	for (let i = 0; i < n; i++) await listListeners();
	const t1 = process.hrtime.bigint();
	const totalMs = Number(t1 - t0) / 1e6;
	return {
		supported: true,
		runs: n,
		totalMs: Number(totalMs.toFixed(2)),
		avgMs: Number((totalMs / n).toFixed(3)),
		listeners: first.listeners.length,
		reachable: first.summary ? first.summary.reachable : 0,
	};
}

module.exports = {
	supported, listListeners, measure, summarize,
	// exported for the fixture-driven parser tests (no live sockets in CI):
	parseListeners, parseLocal, hexV4, hexV6, scopeOf, classify, dedup, readCapped,
	MAX_LISTENERS, PROC_FILES,
};
