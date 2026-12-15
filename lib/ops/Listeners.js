'use strict';
// lib/ops/Listeners.js — SEC-16: the host listener check, cross-platform.
//
// What this is: it answers the owner's plain question — "is anything on THIS machine listening, and is any of it
// reachable from off-box?" — by enumerating the host's own listening sockets at the moment it is called. There are two
// collectors behind one contract:
//   • Linux: a NO-SPAWN fast path that reads `/proc/net/{tcp,tcp6,udp,udp6}` with pure `fs` (no `lsof`/`ss`, no child
//     process, no native addon) — cheaper, no process to leak, and nothing to drift in format the way a spawned tool
//     can. If it ever needs replacing, the future-proof no-spawn successor is netlink NETLINK_INET_DIAG, not a tool.
//   • macOS / Windows: a BOUNDED SPAWN path (no native addon). macOS parses `netstat -an`; Windows prefers the
//     locale-proof PowerShell cmdlets `Get-NetTCPConnection`/`Get-NetUDPEndpoint` (as JSON) and falls back to numeric
//     `netstat -ano`. Every spawn is argv-array (no shell), time-bounded, output-capped, windowless, and killed on
//     timeout, so a hung or hostile tool can never wedge or flood the caller.
// Every collector produces the SAME row shape and feeds the SAME scope classifier, dedup, and summary, so the result
// is identical in meaning on every OS. On an unknown platform `supported()` is false and `listListeners()` returns a
// graceful "unsupported" result (never a false "all clear", never a throw).
//
// Design guarantees (the standing rules):
//   • No-trace: current-state only, computed on demand. Nothing is written to disk, nothing is polled in the
//     background, nothing is cached across calls. The returned bind addresses are point-in-time, exactly like the
//     SEC-01 exposure summary; the caller must not persist them.
//   • Non-blocking: the Linux read is async (`fs.promises`); the spawn paths are async `execFile` with a timeout — no
//     sync read and no unbounded wait, so it is safe to call from the web server loop.
//   • OOM-proof: each `/proc` file is read through a hard byte cap, each spawn has a `maxBuffer`, and the returned list
//     is hard-capped, so a host with a huge socket table can never grow memory without bound.
//   • Crash-proof: a missing/unreadable source is skipped, a malformed line is skipped, a spawn that fails or times out
//     yields null, and the whole thing degrades to an empty/partial result rather than throwing.
//   • Single source of truth: the loopback-vs-reachable decision reuses Common.isLoopbackHost — the same classifier
//     every other local/exposed security gate uses — so a listener is judged "reachable" exactly as the rest of the
//     app judges a peer address, with no second copy to drift. One `scopeOf` classifies every OS's addresses.
//   • Unprivileged: listing ports needs no elevation on any platform. It reports port + bind address + protocol only;
//     process-name attribution (which needs elevation or per-pid walks) is deliberately out of scope — see the note.

const fsp = require('fs').promises;
const os = require('os');
const { execFile } = require('child_process');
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

// Is the host listener check available on this platform? Linux (the /proc fast path), macOS and Windows (the bounded
// spawn paths) are supported; anything else reports unsupported and returns a graceful empty result.
function supported() { const p = process.platform; return p === 'linux' || p === 'darwin' || p === 'win32'; }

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
	let network = 0, link = 0, local = 0, ephemeral = 0;
	for (const l of arr) {
		const s = l && l.scope;
		if (s === 'network') network++;
		else if (s === 'link') link++;
		else if (s === 'ephemeral') ephemeral++;
		else local++;
	}
	return { total: arr.length, reachable: network, network: network, link: link, local: local, ephemeral: ephemeral };
}

// --- ephemeral-range reclassification (keeps the "open to the network" count stable and truthful) ---
// A bound UDP socket on a DYNAMIC/EPHEMERAL port is almost always a transient client socket — the source port of an
// app's own outbound query or connection — not a service waiting for datagrams. UDP has no "listening" state, so by
// socket state alone such a socket is indistinguishable from a real UDP service; the standard signal is the port
// range (process attribution would need elevation and is deliberately out of scope). These sockets appear and vanish
// between reads, so counting them as "reachable" makes the number flicker and buries the genuine services. We move
// them to a distinct 'ephemeral' tier: not loopback, but not reported as reachable either — still disclosed (as a
// separate count) so a legitimate high-port UDP service (e.g. a relay) is never silently hidden. TCP is NEVER
// reclassified: a TCP socket only reaches us in LISTEN state, so a high TCP port is a deliberately listening service.
//
// The range's low bound is OS-dependent, so it is resolved per platform rather than hardcoded:
//   • Linux exposes the live, admin-configurable range at /proc/sys/net/ipv4/ip_local_port_range (default
//     32768-60999), read with the same no-spawn, byte-capped reader used for the socket tables.
//   • macOS and Windows (Vista and later) use the IANA dynamic range 49152-65535.
// Any read failure falls back to the IANA default, so an odd or missing file never widens the filter onto a
// registered-service port — on Linux it can only ever be the same as, or more conservative than, the real range.
const IANA_DYNAMIC_LO = 49152;
const PORT_MAX = 65535;
async function ephemeralRange() {
	if (process.platform === 'linux') {
		const text = await readCapped('/proc/sys/net/ipv4/ip_local_port_range', 128);
		const m = text && /^\s*(\d{1,5})\s+(\d{1,5})\b/.exec(text);
		if (m) {
			const lo = Number(m[1]), hi = Number(m[2]);
			if (Number.isFinite(lo) && Number.isFinite(hi) && lo >= 1024 && hi >= lo && hi <= PORT_MAX) return { lo: lo, hi: hi };
		}
	}
	return { lo: IANA_DYNAMIC_LO, hi: PORT_MAX };
}
// Reclassify transient ephemeral-range UDP rows in place — one pass over the collected rows, after dedup and before
// the summary, so every platform and every caller (web view, CLI, tests) sees one consistent classification.
function markEphemeral(listeners, range) {
	const lo = (range && Number.isFinite(range.lo)) ? range.lo : IANA_DYNAMIC_LO;
	const hi = (range && Number.isFinite(range.hi)) ? range.hi : PORT_MAX;
	const arr = Array.isArray(listeners) ? listeners : [];
	for (let i = 0; i < arr.length; i++) {
		const l = arr[i];
		if (!l || l.scope === 'local') continue;           // loopback is already excluded from display; leave it
		if (!/^udp/.test(String(l.proto || ''))) continue;  // TCP listeners are real services — never reclassified
		const p = Number(l.port);
		if (Number.isFinite(p) && p >= lo && p <= hi) { l.scope = 'ephemeral'; l.reachable = false; }
	}
	return arr;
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

// Build one listener row from a collected (proto, address, port), classified by the shared scope rule — the single
// place every OS's rows get their reachability. Returns null on a malformed address/port, so a bad line is dropped.
function makeRow(proto, address, port) {
	const p = Number(port);
	if (address == null || address === '' || !Number.isFinite(p) || p < 0 || p > 65535) return null;
	const scope = scopeOf(address);
	return { proto: String(proto || 'tcp'), address: String(address), port: p, scope: scope, reachable: scope === 'network' };
}

// --- macOS / BSD: `netstat -an` ---
// Split "127.0.0.1.49152" / "*.22" / "::1.631" / "fe80::1%lo0.123" into { address, port }. BSD netstat uses a DOT
// between the address and the port, so the port is after the LAST dot (IPv6 colons and a v4-mapped address's own dots
// are all to the left of it). "*" is the wildcard bind -> the family's any-address. A "*" port is an unbound socket,
// not a concrete listener, so it is dropped. scopeOf later strips any %zone.
function splitAddrPortDot(field, v6) {
	const s = String(field || '');
	const i = s.lastIndexOf('.');
	if (i < 0) return null;
	let addr = s.slice(0, i);
	const portStr = s.slice(i + 1);
	if (!/^\d+$/.test(portStr)) return null;
	if (addr === '*') addr = v6 ? '::' : '0.0.0.0';
	return { address: addr, port: parseInt(portStr, 10) };
}

// Parse `netstat -an` text into listener rows. A TCP row is a listener only in state LISTEN; a UDP row is a bound
// socket (the closest "listener" UDP has), matching the Linux /proc rule. Unix-domain and header rows are skipped.
function parseNetstat(text) {
	const out = [];
	for (const raw of String(text || '').split('\n')) {
		if (out.length >= MAX_LISTENERS) break;
		const line = raw.trim();
		if (!line) continue;
		const cols = line.split(/\s+/);
		const proto = (cols[0] || '').toLowerCase();
		if (!/^(tcp|udp)[46]*$/.test(proto)) continue; // skip "Active…", headers, and "stream/dgram" unix rows
		const isTcp = proto.indexOf('tcp') === 0;
		const v6 = proto.indexOf('6') >= 0;
		if (isTcp && cols.indexOf('LISTEN') < 0) continue; // a connected/other TCP socket is not a listener
		const parsed = splitAddrPortDot(cols[3], v6);
		if (!parsed) continue;
		const row = makeRow(v6 ? (isTcp ? 'tcp6' : 'udp6') : (isTcp ? 'tcp' : 'udp'), parsed.address, parsed.port);
		if (row) out.push(row);
	}
	return out;
}

// --- Windows: PowerShell cmdlets (JSON) with a numeric netstat fallback ---
// Parse the JSON array of { p:'tcp'|'udp', a:LocalAddress, port:LocalPort } the PowerShell path emits. ConvertTo-Json
// renders a SINGLE row as a bare object, so normalize to an array. Returns null on unparsable text (so the caller
// falls back to netstat), or an array (possibly empty) on success. The family is read from the address itself.
function parseWinJson(jsonText) {
	let data;
	try { data = JSON.parse(String(jsonText || '').trim() || 'null'); } catch (_) { return null; }
	if (data == null) return [];
	const arr = Array.isArray(data) ? data : [data];
	const out = [];
	for (const e of arr) {
		if (out.length >= MAX_LISTENERS) break;
		if (!e) continue;
		const addr = e.a != null ? String(e.a) : '';
		if (!addr) continue;
		const base = (e.p === 'udp') ? 'udp' : 'tcp';
		// A TCP entry is a LISTENER only in the Listen state. The state name `s` is optional (older callers/fixtures omit
		// it, and those are treated as listeners for back-compat); when present, an Established/Bound TCP row is not a
		// listener and is skipped here (its live count is tallied separately). UDP has no state and is always a listener.
		if (base === 'tcp') { const st = String(e.s == null ? '' : e.s).toLowerCase(); if (st && st !== 'listen') continue; }
		const v6 = addr.indexOf(':') >= 0; // "0.0.0.0" -> v4, "::" / "fe80::1%5" -> v6
		const row = makeRow(v6 ? base + '6' : base, addr, e.port);
		if (row) out.push(row);
	}
	return out;
}

// Split a Windows netstat "Local Address" — "0.0.0.0:135", "[::]:135", "[fe80::1%5]:500" — into { address, port }.
// The port is after the LAST colon; the address keeps its brackets/zone (scopeOf strips them when classifying).
function splitAddrPortColon(field) {
	const s = String(field || '');
	const i = s.lastIndexOf(':');
	if (i < 0) return null;
	let addr = s.slice(0, i);
	const portStr = s.slice(i + 1);
	if (!addr || !/^\d+$/.test(portStr)) return null;
	if (addr.startsWith('[') && addr.endsWith(']')) addr = addr.slice(1, -1); // "[::]" -> "::" so IPv6 displays like the other paths (scopeOf would strip it anyway)
	return { address: addr, port: parseInt(portStr, 10) };
}

// Parse numeric `netstat -ano` text (the fallback for a host without the Net* cmdlets). TCP listener = state LISTENING;
// UDP rows (which have no state column) are bound sockets. The family is read from the address (a ':' means IPv6).
function parseNetstatAno(text) {
	const out = [];
	for (const raw of String(text || '').split('\n')) {
		if (out.length >= MAX_LISTENERS) break;
		const line = raw.trim();
		if (!line) continue;
		const cols = line.split(/\s+/);
		const proto = (cols[0] || '').toUpperCase();
		if (proto !== 'TCP' && proto !== 'UDP') continue;
		const isTcp = proto === 'TCP';
		if (isTcp && cols.indexOf('LISTENING') < 0) continue;
		const parsed = splitAddrPortColon(cols[1]);
		if (!parsed) continue;
		const v6 = parsed.address.indexOf(':') >= 0;
		const row = makeRow(v6 ? (isTcp ? 'tcp6' : 'udp6') : (isTcp ? 'tcp' : 'udp'), parsed.address, parsed.port);
		if (row) out.push(row);
	}
	return out;
}

// --- active connections (the "in use right now" signal) ---
// How many connections each LISTENING port currently has. Only TCP has a connection state, and only ESTABLISHED means
// a live connection carrying data — TIME_WAIT / CLOSE_WAIT / SYN_* are transitional or lingering and are NOT counted
// (this matches the standard "active connections" definition, e.g. Microsoft's own). We collect only a COUNT keyed by
// local port; never a remote address, so nothing identifying is gathered or stored — point-in-time, like everything
// else here. Counting is keyed by local port and later intersected with the listener ports, so an outbound connection
// from an ephemeral local port (which never equals one of our listeners) is naturally excluded; only inbound
// connections to a port we actually listen on are counted.

// Linux /proc/net/{tcp,tcp6}: state 01 is TCP_ESTABLISHED. Returns the local ports of established rows (with repeats).
function establishedProc(text, v6) {
	const out = [];
	const lines = String(text || '').split('\n');
	for (let li = 0; li < lines.length; li++) {
		if (out.length >= MAX_LISTENERS) break;
		const line = lines[li].trim();
		if (!line || /^sl\b/.test(line)) continue;
		const cols = line.split(/\s+/);
		if (cols.length < 4 || cols[3] !== '01') continue;
		const local = parseLocal(cols[1], v6);
		if (local) out.push(local.port);
	}
	return out;
}

// macOS `netstat -an`: a TCP row whose state column is ESTABLISHED. (The state-name match is on the fixed English token
// `netstat -an` prints on this platform; the local port is language-neutral.) Returns local ports (with repeats).
function establishedNetstat(text) {
	const out = [];
	for (const raw of String(text || '').split('\n')) {
		if (out.length >= MAX_LISTENERS) break;
		const line = raw.trim();
		if (!line) continue;
		const cols = line.split(/\s+/);
		const proto = (cols[0] || '').toLowerCase();
		if (proto.indexOf('tcp') !== 0) continue;
		if (cols.indexOf('ESTABLISHED') < 0) continue;
		const parsed = splitAddrPortDot(cols[3], proto.indexOf('6') >= 0);
		if (parsed) out.push(parsed.port);
	}
	return out;
}

// Windows numeric `netstat -ano` fallback: a TCP row whose state is ESTABLISHED. NOTE the state word here CAN be
// localized on a non-English Windows, so this fallback is best-effort; the primary cmdlet path below reads the state
// from the fixed, language-neutral enum name instead, so the normal Windows path is locale-proof.
function establishedAno(text) {
	const out = [];
	for (const raw of String(text || '').split('\n')) {
		if (out.length >= MAX_LISTENERS) break;
		const line = raw.trim();
		if (!line) continue;
		const cols = line.split(/\s+/);
		if ((cols[0] || '').toUpperCase() !== 'TCP') continue;
		if (cols.indexOf('ESTABLISHED') < 0) continue;
		const parsed = splitAddrPortColon(cols[1]);
		if (parsed) out.push(parsed.port);
	}
	return out;
}

// Windows cmdlet JSON: entries carry a language-neutral state name `s` ('Listen'|'Established'|…). Established TCP only.
function establishedWinJson(jsonText) {
	let data;
	try { data = JSON.parse(String(jsonText || '').trim() || 'null'); } catch (_) { return []; }
	if (data == null) return [];
	const arr = Array.isArray(data) ? data : [data];
	const out = [];
	for (const e of arr) {
		if (out.length >= MAX_LISTENERS) break;
		if (!e || e.p === 'udp') continue;
		if (String(e.s == null ? '' : e.s).toLowerCase() !== 'established') continue;
		const port = Number(e.port);
		if (Number.isFinite(port)) out.push(port);
	}
	return out;
}

// Tally a flat list of ports into { "<port>": count }. Distinct ports are hard-capped (MAX_LISTENERS) so a host with a
// huge connection table can never grow this map without bound; extra ports past the cap are simply not tracked.
function countByPort(ports) {
	const m = {};
	if (!Array.isArray(ports)) return m;
	let distinct = 0;
	for (let i = 0; i < ports.length; i++) {
		const p = Number(ports[i]);
		if (!Number.isFinite(p) || p < 0 || p > 65535) continue;
		const k = String(p);
		if (m[k] === undefined) { if (distinct >= MAX_LISTENERS) continue; distinct++; m[k] = 0; }
		m[k]++;
	}
	return m;
}

// --- grouping for display (collapse IPv4/IPv6 duplicates of one service into one row) ---
// A dual-stack listener appears as two rows (tcp 0.0.0.0:P and tcp6 :::P); grouping by PORT collapses them into one
// line so the owner reads "port P, reachable" once instead of twice. Pure and testable. The group carries the most-
// exposed scope among its binds, the base protocol(s), whether it is a wildcard (any-address) bind, the concrete bind
// addresses otherwise, and the live connection count for the port. Sorted by port so the list is stable across reads
// (a stable order is calmer to scan than one that reshuffles by activity on every refresh).
const SCOPE_RANK = { local: 0, ephemeral: 0, link: 1, network: 2 };
function baseProto(p) { return String(p || '').replace(/6$/, ''); } // tcp6 -> tcp, udp6 -> udp (family is shown via scope, not here)
function isWildcardAddr(a) { const s = String(a == null ? '' : a); return s === '0.0.0.0' || s === '::'; }
function groupListeners(listeners, activeByPort) {
	const arr = Array.isArray(listeners) ? listeners : [];
	const active = (activeByPort && typeof activeByPort === 'object') ? activeByPort : {};
	const byPort = {};
	const order = [];
	for (let i = 0; i < arr.length; i++) {
		const l = arr[i];
		if (!l) continue;
		const port = Number(l.port);
		if (!Number.isFinite(port)) continue;
		const key = String(port);
		let g = byPort[key];
		if (!g) {
			if (order.length >= MAX_LISTENERS) continue;
			g = { port: port, protos: [], scope: 'local', _rank: -1, wildcard: false, addresses: [], active: 0 };
			byPort[key] = g; order.push(key);
		}
		const bp = baseProto(l.proto);
		if (bp && g.protos.indexOf(bp) < 0) g.protos.push(bp);
		let r = SCOPE_RANK[l.scope]; if (r == null) r = 2; // an unknown scope sorts as the attention-worthy tier
		if (r > g._rank) { g._rank = r; g.scope = l.scope; }
		const addr = String(l.address == null ? '' : l.address);
		if (isWildcardAddr(addr)) g.wildcard = true;
		else if (addr && g.addresses.indexOf(addr) < 0 && g.addresses.length < 8) g.addresses.push(addr);
	}
	const out = [];
	for (let j = 0; j < order.length; j++) {
		const g = byPort[order[j]];
		g.protos.sort();
		const a = Number(active[String(g.port)]);
		g.active = (Number.isFinite(a) && a > 0) ? a : 0;
		delete g._rank;
		out.push(g);
	}
	// Risk-ordered but stable: the genuinely off-box ('network') ports come before link-local ones, and within a tier by
	// port ascending — so the rows that matter most sit at the top, yet the order never reshuffles between reads.
	out.sort(function (x, y) {
		let rx = SCOPE_RANK[x.scope]; if (rx == null) rx = 2;
		let ry = SCOPE_RANK[y.scope]; if (ry == null) ry = 2;
		if (rx !== ry) return ry - rx;
		return x.port - y.port;
	});
	return out;
}

// A one-line rollup over grouped rows: how many ports (and of which tier), and the live-connection totals. Used for the
// summary line so its counts match the grouped list exactly (one service = one port, not one per address family).
function summarizeGroups(groups) {
	const arr = Array.isArray(groups) ? groups : [];
	let network = 0, link = 0, activePorts = 0, activeConns = 0;
	for (const g of arr) {
		if (!g) continue;
		if (g.scope === 'network') network++;
		else if (g.scope === 'link') link++;
		const a = Number(g.active);
		if (Number.isFinite(a) && a > 0) { activePorts++; activeConns += a; }
	}
	return { ports: arr.length, network: network, link: link, activePorts: activePorts, activeConns: activeConns };
}

// --- bounded, no-shell spawn (macOS/Windows collectors) ---
// Run a tool with an argv array (never a shell string, so there is nothing to inject), time-bounded, output-capped,
// and windowless. Resolves the captured stdout, or null if the tool is missing, errors with no output, or times out
// (execFile kills the child on timeout). NEVER rejects — the caller treats null as "this source was unavailable".
const SPAWN_TIMEOUT_MS = 8000;
function runCmd(cmd, args, opts) {
	const timeoutMs = (opts && opts.timeoutMs) || SPAWN_TIMEOUT_MS;
	return new Promise((resolve) => {
		let settled = false;
		const finish = (v) => { if (!settled) { settled = true; resolve(v); } };
		let child;
		try {
			child = execFile(cmd, args, { timeout: timeoutMs, maxBuffer: MAX_BYTES, windowsHide: true, killSignal: 'SIGKILL' }, (err, stdout) => {
				const text = typeof stdout === 'string' ? stdout : (stdout ? stdout.toString('utf8') : '');
				// A timeout or non-zero exit still often prints the table first; keep stdout when there is any, else null.
				if (err && !text) return finish(null);
				finish(text);
			});
		} catch (_) { return finish(null); }
		if (child) child.on('error', () => finish(null)); // ENOENT etc. (the callback also fires, but finish is idempotent)
	});
}

async function collectDarwin() {
	const text = await runCmd('netstat', ['-an']); // -n: numeric, no DNS — locale-stable and no network round-trips
	if (text == null) return { listeners: [], active: {}, note: 'the socket list could not be read (netstat unavailable)' };
	// BSD netstat prints fixed English state names (LISTEN/ESTABLISHED), so both parses are locale-stable on macOS.
	return { listeners: parseNetstat(text), active: countByPort(establishedNetstat(text)) };
}

async function collectWin32() {
	// Prefer the cmdlets: their JSON carries field NAMES, so it never depends on the localized column headers that a
	// netstat parse would. We ask for the Listen AND Established states (the state name comes from the fixed, language-
	// neutral enum, cast to string), so the one short script yields both the listeners and the live connection counts.
	const ps = "$ErrorActionPreference='SilentlyContinue';"
		+ "$t=Get-NetTCPConnection -State Listen,Established|ForEach-Object{[pscustomobject]@{p='tcp';a=$_.LocalAddress;port=$_.LocalPort;s=[string]$_.State}};"
		+ "$u=Get-NetUDPEndpoint|ForEach-Object{[pscustomobject]@{p='udp';a=$_.LocalAddress;port=$_.LocalPort;s='Listen'}};"
		+ "@($t)+@($u)|ConvertTo-Json -Compress";
	const out = await runCmd('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps]);
	const viaJson = out == null ? null : parseWinJson(out);
	if (viaJson) return { listeners: viaJson, active: countByPort(establishedWinJson(out)) };
	const net = await runCmd('netstat', ['-ano']); // fallback for a host without the Net* cmdlets (older Windows)
	if (net == null) return { listeners: [], active: {}, note: 'the socket list could not be read (PowerShell and netstat unavailable)' };
	return { listeners: parseNetstatAno(net), active: countByPort(establishedAno(net)) };
}

// Enumerate this machine's listening sockets. Linux uses the no-spawn /proc path; macOS/Windows use the bounded spawn
// collectors. Off those platforms it returns a graceful unsupported result. Never throws: an unreadable source is
// skipped, so a partial result is possible and is reported as supported:true.
async function listLinux() {
	const rows = [];
	const estPorts = [];
	for (const f of PROC_FILES) {
		if (rows.length >= MAX_LISTENERS) break;
		const text = await readCapped(f.path, MAX_BYTES);
		if (!text) continue; // a missing table (e.g. IPv6 disabled -> no tcp6) is normal; skip it
		for (const row of parseListeners(text, f)) {
			if (rows.length >= MAX_LISTENERS) break;
			rows.push(row);
		}
		// Established connections live in the same tcp/tcp6 tables we just read — tally them from the same text (no extra
		// read). UDP is connectionless, so it has no "established" count.
		if (f.proto === 'tcp' || f.proto === 'tcp6') { const ep = establishedProc(text, f.v6); for (let i = 0; i < ep.length; i++) estPorts.push(ep[i]); }
	}
	const listeners = markEphemeral(dedup(rows), await ephemeralRange());
	return { supported: true, listeners: listeners, active: countByPort(estPorts), summary: summarize(listeners) };
}

async function listListeners() {
	const platform = process.platform;
	if (platform === 'linux') return listLinux();
	if (platform === 'darwin' || platform === 'win32') {
		let res;
		try { res = platform === 'darwin' ? await collectDarwin() : await collectWin32(); }
		catch (_) { res = { listeners: [], note: 'the host listener check could not run' }; }
		const listeners = markEphemeral(dedup(Array.isArray(res.listeners) ? res.listeners : []), await ephemeralRange());
		const out = { supported: true, listeners: listeners, active: (res.active && typeof res.active === 'object') ? res.active : {}, summary: summarize(listeners) };
		if (res.note) out.note = res.note;
		return out;
	}
	return { supported: false, reason: 'the host listener check is not available on this platform', listeners: [], active: {} };
}

// --- the "measured" harness ---
// Time the listener read over `runs` iterations and report the average, so the SEC-16 cost (is the check cheap and
// bounded enough to call on demand?) can be judged with real numbers on each platform — the no-spawn /proc read on
// Linux, the bounded spawn on macOS/Windows. Pure timing; stores nothing.
async function measure(runs) {
	const n = Number(runs) > 0 ? Math.min(Number(runs), 1000) : 50;
	if (!supported()) return { supported: false, runs: 0, reason: 'the host listener check is not available on this platform' };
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
	// grouping + active-connection model (also used by the exposure route to shape the API response):
	groupListeners, summarizeGroups, countByPort,
	// exported for the fixture-driven parser tests (no live sockets in CI):
	parseListeners, parseLocal, hexV4, hexV6, scopeOf, classify, dedup, readCapped, makeRow,
	ephemeralRange, markEphemeral,
	parseNetstat, splitAddrPortDot, parseWinJson, parseNetstatAno, splitAddrPortColon,
	establishedProc, establishedNetstat, establishedAno, establishedWinJson,
	baseProto, isWildcardAddr,
	MAX_LISTENERS, PROC_FILES,
};
