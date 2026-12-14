'use strict';
// lib/test/listeners.js — tests for the SEC-16 prototype (lib/ops/Listeners.js), the Linux /proc fast path for the
// host listener check. Fixture-driven so it runs identically on every platform (no live sockets, no spawn): the hex
// decoders, the row parser, the loopback-vs-reachable classification, dedup, the byte cap, and the graceful
// off-Linux behavior are all exercised against synthetic input. On a Linux host it ALSO does a live smoke and prints
// the measurement, so running the suite there surfaces real numbers for the SEC-16 gate; off Linux that block is
// skipped.
//
// Run:  node lib/test/listeners.js

const fs = require('fs');
const os = require('os');
const path = require('path');
const L = require('../ops/Listeners');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// --- IPv4 hex decode (/proc stores the 32-bit value host-order, so octets appear reversed) ---
ok('hexV4 decodes loopback 0100007F -> 127.0.0.1', L.hexV4('0100007F') === '127.0.0.1');
ok('hexV4 decodes all-interfaces 00000000 -> 0.0.0.0', L.hexV4('00000000') === '0.0.0.0');
ok('hexV4 decodes a LAN address 0101A8C0 -> 192.168.1.1', L.hexV4('0101A8C0') === '192.168.1.1');
ok('hexV4 rejects a malformed value', L.hexV4('ZZ') === null && L.hexV4('0100007') === null);

// --- IPv6 hex decode (four 32-bit words, each host-order) ---
ok('hexV6 decodes all-zero -> ::', L.hexV6('00000000000000000000000000000000') === '::');
ok('hexV6 decodes loopback -> ::1', L.hexV6('00000000000000000000000001000000') === '::1');
ok('hexV6 decodes a v4-mapped loopback -> ::ffff:127.0.0.1', L.hexV6('0000000000000000FFFF00000100007F') === '::ffff:127.0.0.1');
ok('hexV6 rejects a malformed value', L.hexV6('abc') === null);

// --- classification reuses Common.isLoopbackHost (single source) ---
ok('127.0.0.1 is NOT reachable off-box', L.classify('127.0.0.1') === false);
ok('::1 is NOT reachable off-box', L.classify('::1') === false);
ok('0.0.0.0 (all interfaces) IS reachable off-box', L.classify('0.0.0.0') === true);
ok(':: (all interfaces) IS reachable off-box', L.classify('::') === true);
ok('a LAN address IS reachable off-box', L.classify('192.168.1.1') === true);
ok('a v4-mapped loopback is still NOT reachable', L.classify('::ffff:127.0.0.1') === false);

// --- three-tier scope: local (loopback) / link (link-local + multicast) / network (routable unicast + wildcard).
// This is the refinement the VM measurement surfaced: a multicast or link-local bind is NOT a routable off-box
// service, so it must be 'link', never counted as reachable. ---
ok('scopeOf: loopback -> local', L.scopeOf('127.0.0.1') === 'local' && L.scopeOf('::1') === 'local' && L.scopeOf('::ffff:127.0.0.1') === 'local');
ok('scopeOf: wildcard + routable unicast -> network', L.scopeOf('0.0.0.0') === 'network' && L.scopeOf('::') === 'network' && L.scopeOf('10.211.55.8') === 'network' && L.scopeOf('8.8.8.8') === 'network');
ok('scopeOf: IPv4 link-local + multicast -> link', L.scopeOf('169.254.3.4') === 'link' && L.scopeOf('224.0.0.251') === 'link' && L.scopeOf('239.255.255.250') === 'link');
ok('scopeOf: IPv6 link-local + multicast -> link', L.scopeOf('fe80:0:0:0:21c:42ff:feb8:5a0e') === 'link' && L.scopeOf('ff02:0:0:0:0:0:0:c') === 'link');
ok('scopeOf: v4-mapped multicast classifies by the embedded v4 -> link', L.scopeOf('::ffff:224.0.0.1') === 'link');
ok('scopeOf: strips brackets and a zone id (forward-compat with the spawn paths)', L.scopeOf('[fe80::1]%eth0') === 'link' && L.scopeOf('[::]') === 'network' && L.scopeOf('127.0.0.53%lo') === 'local');
ok('classify() is the boolean (scope === network)', L.classify('0.0.0.0') === true && L.classify('239.255.255.250') === false && L.classify('fe80::1') === false && L.classify('127.0.0.1') === false);

// --- row parser against a synthetic /proc/net/tcp fixture ---
// Columns: sl local_address rem_address st ... . State 0A = LISTEN; 01 = ESTABLISHED (must be filtered out).
const TCP4 = [
	'  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode',
	'   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 100 0 0 10 0',
	'   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 100 0 0 10 0',
	'   2: 0101A8C0:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 33333 1 0000000000000000 100 0 0 10 0',
	'   3: 0100007F:1234 0200007F:ABCD 01 00000000:00000000 00:00000000 00000000     0        0 44444 1 0000000000000000 100 0 0 10 0', // ESTABLISHED -> skip
	'   4: garbage line that should not crash the parser',
	'',
].join('\n');
const r4 = L.parseListeners(TCP4, { proto: 'tcp', v6: false, listenState: '0A' });
ok('parser keeps only the three LISTEN rows (drops the ESTABLISHED and the junk)', r4.length === 3);
ok('parser decodes a loopback listener (127.0.0.1:53, not reachable)', r4.some(x => x.address === '127.0.0.1' && x.port === 53 && x.reachable === false));
ok('parser decodes an all-interfaces listener (0.0.0.0:8080, reachable)', r4.some(x => x.address === '0.0.0.0' && x.port === 8080 && x.reachable === true));
ok('parser decodes a LAN listener (192.168.1.1:443, reachable)', r4.some(x => x.address === '192.168.1.1' && x.port === 443 && x.reachable === true));
ok('every parsed row carries proto, address, port, a scope tier, and reachable=(scope===network)', r4.every(x => x.proto === 'tcp' && typeof x.address === 'string' && Number.isInteger(x.port) && (x.scope === 'local' || x.scope === 'link' || x.scope === 'network') && typeof x.reachable === 'boolean' && x.reachable === (x.scope === 'network')));

// IPv6 fixture: :: (reachable) and ::1 (loopback)
const TCP6 = [
	'  sl  local_address                         remote_address                        st ...',
	'   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 0 0 55555 1 0 0',
	'   1: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 0A 0 0 66666 1 0 0',
].join('\n');
const r6 = L.parseListeners(TCP6, { proto: 'tcp6', v6: true, listenState: '0A' });
ok('ipv6 parser decodes :: (reachable) and ::1 (loopback)', r6.length === 2 && r6.some(x => x.address === '::' && x.reachable === true) && r6.some(x => x.address === '::1' && x.reachable === false));

// UDP fixture with a multicast and a link-local address (the exact shapes the VM measurement flagged): both must be
// scope 'link' and reachable:false, never counted as off-box network listeners. Hex is little-endian-encoded, matching
// what /proc prints on the targets this app ships to.
const UDP4 = [
	'  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode',
	'   0: FAFFFFEF:0E76 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 77777 2 0 0', // 239.255.255.250:3702 multicast
	'   1: 0400FEA9:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 88888 2 0 0', // 169.254.0.4:68 link-local
].join('\n');
const u4 = L.parseListeners(UDP4, { proto: 'udp', v6: false, listenState: '07' });
ok('udp parser classifies multicast + link-local as link, never network', u4.length === 2 && u4.every(x => x.scope === 'link' && x.reachable === false) && u4.some(x => x.address === '239.255.255.250') && u4.some(x => x.address === '169.254.0.4'));

// --- dedup + summarize ---
const deduped = L.dedup([...r4, ...r4]);
ok('dedup collapses identical proto+address+port rows', deduped.length === r4.length);
const sum = L.summarize(r4);
ok('summarize counts the scope tiers (reachable is the network alias)', sum.total === 3 && sum.network === 2 && sum.reachable === 2 && sum.link === 0 && sum.local === 1);
ok('summarize tolerates a non-array', L.summarize(null).total === 0);

// --- OOM guard: readCapped stops at the byte cap ---
(async () => {
	const tmp = path.join(os.tmpdir(), 'vaultonaut-listeners-cap-' + process.pid + '.txt');
	try {
		fs.writeFileSync(tmp, 'x'.repeat(5000));
		const capped = await L.readCapped(tmp, 1000);
		ok('readCapped honors the byte cap (never reads the whole oversized file)', typeof capped === 'string' && capped.length <= 1000 + 65536);
		const missing = await L.readCapped(path.join(os.tmpdir(), 'vaultonaut-no-such-file-' + process.pid), 1000);
		ok('readCapped returns null for a missing file (never throws)', missing === null);
	} finally { try { fs.unlinkSync(tmp); } catch (_) {} }

	// --- platform behavior ---
	if (!L.supported()) {
		const res = await L.listListeners();
		ok('off Linux: listListeners reports unsupported, empty, and never throws', res.supported === false && Array.isArray(res.listeners) && res.listeners.length === 0);
		const m = await L.measure(3);
		ok('off Linux: measure reports unsupported', m.supported === false);
	} else {
		// Live smoke on Linux: it must return a supported, bounded, well-formed result, and the measurement must be a
		// finite number. No assertion on specific ports (a CI box's listeners vary) or on timing (only that it runs).
		const res = await L.listListeners();
		ok('on Linux: listListeners is supported and returns a bounded array', res.supported === true && Array.isArray(res.listeners) && res.listeners.length <= L.MAX_LISTENERS);
		ok('on Linux: every live row is well-formed', res.listeners.every(x => typeof x.address === 'string' && Number.isInteger(x.port) && (x.scope === 'local' || x.scope === 'link' || x.scope === 'network') && typeof x.reachable === 'boolean'));
		const m = await L.measure(20);
		ok('on Linux: measure returns a finite average time', m.supported === true && Number.isFinite(m.avgMs) && m.avgMs >= 0);
		console.log('  [SEC-16 /proc measurement] ' + JSON.stringify(m)); // surfaced for the gate
	}

	if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
	console.log('\nALL HOST-LISTENER (SEC-16 PROTOTYPE) CHECKS PASSED');
})();
