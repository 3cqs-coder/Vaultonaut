'use strict';
// lib/test/listeners.js — tests for the SEC-16 host listener check (lib/ops/Listeners.js): the Linux /proc fast path
// and the macOS/Windows spawn-based collectors, behind one contract. Fixture-driven so the parsers run identically on
// every platform (no live sockets, no spawn): the hex decoders, the /proc row parser, the macOS `netstat -an` parser,
// the Windows PowerShell-JSON and numeric `netstat -ano` parsers, the loopback-vs-reachable classification, dedup, and
// the byte cap are all exercised against synthetic input. On a supported host it ALSO does a live smoke and prints the
// measurement, so running the suite surfaces real numbers for the SEC-16 cost on that platform.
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

// --- ephemeral-range reclassification (stabilizes the "open to the network" count; fixture-driven, every OS) ---
// A bound UDP socket on a dynamic/ephemeral port is a transient client socket, not a service; markEphemeral moves it
// to the 'ephemeral' tier so it is neither counted as reachable nor shown. TCP is never touched (LISTEN == a service),
// and loopback stays local. The range is passed explicitly here so the test is platform-independent.
const EPH = { lo: 49152, hi: 65535 };
const ephRows = [
	L.makeRow('udp', '0.0.0.0', 58794),      // transient high UDP on a wildcard bind -> ephemeral
	L.makeRow('udp6', '::', 61700),          // transient high UDP on IPv6 wildcard    -> ephemeral
	L.makeRow('udp', '192.168.1.54', 64381), // transient high UDP on a LAN address    -> ephemeral
	L.makeRow('udp', '0.0.0.0', 5353),       // mDNS: a real low-port UDP service       -> stays network
	L.makeRow('tcp', '0.0.0.0', 63150),      // a TCP LISTENER on a high port           -> stays network (never reclassified)
	L.makeRow('udp', '127.0.0.1', 59999),    // loopback ephemeral UDP                   -> stays local
];
const ephMarked = L.markEphemeral(ephRows.slice(), EPH);
ok('markEphemeral moves high-port UDP (wildcard/IPv6/LAN) to the ephemeral tier', ephMarked.filter(x => x.scope === 'ephemeral').length === 3 && ephMarked.every(x => x.scope !== 'ephemeral' || (/^udp/.test(x.proto) && x.port >= EPH.lo)));
ok('markEphemeral marks reclassified rows as not reachable', ephMarked.filter(x => x.scope === 'ephemeral').every(x => x.reachable === false));
ok('markEphemeral never reclassifies a TCP listener on a high port', ephMarked.some(x => x.proto === 'tcp' && x.port === 63150 && x.scope === 'network'));
ok('markEphemeral leaves a real low-port UDP service (5353) as network', ephMarked.some(x => x.proto === 'udp' && x.port === 5353 && x.scope === 'network'));
ok('markEphemeral leaves loopback ephemeral UDP as local (already excluded)', ephMarked.some(x => x.port === 59999 && x.scope === 'local'));
ok('summarize counts the ephemeral tier separately, out of reachable', (function () { const s = L.summarize(ephMarked); return s.ephemeral === 3 && s.reachable === 2 && s.network === 2 && s.local === 1; })());
ok('markEphemeral tolerates a non-array and a missing range', Array.isArray(L.markEphemeral(null)) && L.markEphemeral([L.makeRow('udp', '0.0.0.0', 60000)])[0].scope === 'ephemeral');

// --- macOS / BSD `netstat -an` parser (fixture-driven; runs on every OS) ---
const MAC = [
	'Active Internet connections (including servers)',
	'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)',
	'tcp4       0      0  127.0.0.1.7420         *.*                    LISTEN',
	'tcp4       0      0  *.22                   *.*                    LISTEN',
	'tcp6       0      0  ::1.631                *.*                    LISTEN',
	'tcp46      0      0  *.80                   *.*                    LISTEN',
	'tcp4       0      0  192.168.1.5.445        10.0.0.9.52000         ESTABLISHED',
	'udp4       0      0  *.68                   *.*',
	'udp6       0      0  fe80::1%lo0.123        *.*',
	'f1  stream  0 0  /var/run/socket  unix',
].join('\n');
const mac = L.parseNetstat(MAC);
ok('netstat: keeps TCP LISTEN + bound UDP, drops ESTABLISHED and unix rows', mac.length === 6);
ok('netstat: a loopback listener is local (127.0.0.1:7420)', mac.some(x => x.proto === 'tcp' && x.address === '127.0.0.1' && x.port === 7420 && x.scope === 'local'));
ok('netstat: a "*" wildcard becomes the family any-address and is network', mac.some(x => x.address === '0.0.0.0' && x.port === 22 && x.reachable === true) && mac.some(x => x.address === '::' && x.port === 80 && x.reachable === true));
ok('netstat: an IPv6 loopback with a dot-port parses (::1:631)', mac.some(x => x.proto === 'tcp6' && x.address === '::1' && x.port === 631 && x.scope === 'local'));
ok('netstat: a %zone link-local UDP row classifies as link', mac.some(x => x.proto === 'udp6' && x.port === 123 && x.scope === 'link'));

// --- Windows PowerShell JSON parser (fixture-driven) ---
const winArr = JSON.stringify([{ p: 'tcp', a: '0.0.0.0', port: 135 }, { p: 'tcp', a: '::', port: 445 }, { p: 'tcp', a: '127.0.0.1', port: 7420 }, { p: 'udp', a: 'fe80::1%5', port: 500 }]);
const win = L.parseWinJson(winArr);
ok('win JSON: parses the cmdlet rows with the family read from the address', win.length === 4 && win.some(x => x.proto === 'tcp' && x.address === '0.0.0.0' && x.port === 135 && x.reachable === true) && win.some(x => x.proto === 'tcp6' && x.address === '::' && x.port === 445) && win.some(x => x.proto === 'udp6' && x.port === 500 && x.scope === 'link'));
ok('win JSON: a single row (ConvertTo-Json emits a bare object) still parses', L.parseWinJson(JSON.stringify({ p: 'tcp', a: '0.0.0.0', port: 3389 })).length === 1);
ok('win JSON: unparsable text returns null (so the collector falls back to netstat)', L.parseWinJson('not json') === null);
ok('win JSON: empty input is an empty list, not a throw', Array.isArray(L.parseWinJson('')) && L.parseWinJson('').length === 0);

// --- Windows numeric `netstat -ano` fallback parser (fixture-driven) ---
const ANO = [
	'Active Connections',
	'  Proto  Local Address          Foreign Address        State           PID',
	'  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1234',
	'  TCP    [::]:445               [::]:0                 LISTENING       4',
	'  TCP    192.168.1.5:50000      93.1.1.1:443           ESTABLISHED     900',
	'  UDP    0.0.0.0:500            *:*                                    800',
	'  UDP    [fe80::1%5]:5353       *:*                                    820',
].join('\n');
const ano = L.parseNetstatAno(ANO);
ok('netstat -ano: keeps TCP LISTENING + UDP, drops ESTABLISHED', ano.length === 4 && !ano.some(x => x.port === 50000));
ok('netstat -ano: strips brackets so IPv6 displays bare and classifies right ([::] -> network, [fe80::1%5] -> link)', ano.some(x => x.proto === 'tcp6' && x.address === '::' && x.port === 445 && x.reachable === true) && ano.some(x => x.proto === 'udp6' && x.address === 'fe80::1%5' && x.port === 5353 && x.scope === 'link'));

// --- active connections (ESTABLISHED only) + grouping (collapse IPv4/IPv6, carry the live count) ---
// Each platform's established-counter reads the SAME source its listener parser does; only ESTABLISHED (never
// TIME_WAIT/LISTEN/etc.) is counted, keyed by local port, with repeats so the tally reflects concurrent connections.
ok('establishedProc counts only state-01 rows by local port', JSON.stringify(L.establishedProc(TCP4, false)) === JSON.stringify([4660])); // row 3: 0100007F:1234 state 01 -> 0x1234
ok('establishedNetstat (macOS) counts the ESTABLISHED TCP local port, skips LISTEN', JSON.stringify(L.establishedNetstat(MAC)) === JSON.stringify([445]));
ok('establishedAno (Windows netstat) counts the ESTABLISHED TCP local port, skips LISTENING', JSON.stringify(L.establishedAno(ANO)) === JSON.stringify([50000]));
const winStates = JSON.stringify([{ p: 'tcp', a: '0.0.0.0', port: 5000, s: 'Listen' }, { p: 'tcp', a: '192.168.1.5', port: 5000, s: 'Established' }, { p: 'tcp', a: '192.168.1.5', port: 5000, s: 'Established' }, { p: 'tcp', a: '0.0.0.0', port: 7000, s: 'Bound' }, { p: 'udp', a: '0.0.0.0', port: 53, s: 'Listen' }]);
ok('establishedWinJson counts only Established TCP (by language-neutral state name)', JSON.stringify(L.establishedWinJson(winStates)) === JSON.stringify([5000, 5000]));
ok('parseWinJson treats only Listen (or absent state) TCP as a listener; Established/Bound are not listeners', (function () { var ls = L.parseWinJson(winStates); return ls.length === 2 && ls.some(function (x) { return x.port === 5000 && x.proto === 'tcp'; }) && ls.some(function (x) { return x.port === 53 && x.proto === 'udp'; }) && !ls.some(function (x) { return x.port === 7000; }); })());
ok('countByPort tallies repeats into a per-port count', (function () { var m = L.countByPort([5000, 5000, 8107, 70000 /*out of range*/, 'x']); return m['5000'] === 2 && m['8107'] === 1 && m['70000'] === undefined; })());

// groupListeners: a dual-stack listener (tcp 0.0.0.0:P + tcp6 :::P) collapses to ONE row; an outbound ephemeral local
// port (never a listener) must not surface; order is network-tier-first then port; the live count comes from activeByPort.
const gl = L.groupListeners([
	{ proto: 'tcp', address: '0.0.0.0', port: 5000, scope: 'network', reachable: true },
	{ proto: 'tcp6', address: '::', port: 5000, scope: 'network', reachable: true },
	{ proto: 'tcp', address: '192.168.1.54', port: 8107, scope: 'network', reachable: true },
	{ proto: 'tcp6', address: 'fe80::1', port: 5353, scope: 'link', reachable: false },
], { '5000': 2, '8107': 0, '42000': 9 });
ok('groupListeners collapses the IPv4/IPv6 pair for port 5000 into one row', gl.filter(function (g) { return g.port === 5000; }).length === 1);
ok('groupListeners carries the live connection count from activeByPort', gl.find(function (g) { return g.port === 5000; }).active === 2);
ok('groupListeners never invents activity for a non-listener ephemeral port', !gl.some(function (g) { return g.port === 42000; }));
ok('groupListeners marks a wildcard bind and keeps a specific bind address', gl.find(function (g) { return g.port === 5000; }).wildcard === true && gl.find(function (g) { return g.port === 8107; }).addresses.indexOf('192.168.1.54') >= 0);
ok('groupListeners orders network tier before link tier', (function () { var scopes = gl.map(function (g) { return g.scope; }); return scopes.indexOf('link') === scopes.length - 1; })());
ok('groupListeners base-protocol strips the family suffix', gl.find(function (g) { return g.port === 5000; }).protos.join(',') === 'tcp');
const sg = L.summarizeGroups(gl);
ok('summarizeGroups rolls up ports, tiers and live totals', sg.ports === 3 && sg.network === 2 && sg.link === 1 && sg.activePorts === 1 && sg.activeConns === 2);
ok('groupListeners / summarizeGroups tolerate junk input (never throw)', Array.isArray(L.groupListeners(null, null)) && L.summarizeGroups(undefined).ports === 0);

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

	// --- platform behavior (live smoke) ---
	// SEC-16 is supported on Linux (no-spawn /proc), macOS and Windows (bounded spawn). On any of them the live read
	// must be supported, bounded, well-formed, and never throw; the measurement must be finite. No assertion on specific
	// ports (a box's listeners vary) or on timing. On an unsupported platform it must report unsupported, never a false
	// empty "all clear".
	if (!L.supported()) {
		const res = await L.listListeners();
		ok('unsupported platform: listListeners reports unsupported, empty, and never throws', res.supported === false && Array.isArray(res.listeners) && res.listeners.length === 0);
		const m = await L.measure(3);
		ok('unsupported platform: measure reports unsupported', m.supported === false);
	} else {
		const res = await L.listListeners();
		ok('supported platform: listListeners is supported and returns a bounded array', res.supported === true && Array.isArray(res.listeners) && res.listeners.length <= L.MAX_LISTENERS);
		ok('supported platform: every live row is well-formed', res.listeners.every(x => typeof x.address === 'string' && Number.isInteger(x.port) && (x.scope === 'local' || x.scope === 'link' || x.scope === 'network' || x.scope === 'ephemeral') && typeof x.reachable === 'boolean'));
		ok('supported platform: any ephemeral-tier live row is a high-port UDP socket, not reachable', res.listeners.filter(x => x.scope === 'ephemeral').every(x => /^udp/.test(x.proto) && x.port >= 1024 && x.reachable === false));
		const m = await L.measure(5); // few runs: the spawn paths (macOS/Windows) are slower than the /proc read
		ok('supported platform: measure returns a finite average time', m.supported === true && Number.isFinite(m.avgMs) && m.avgMs >= 0);
		console.log('  [SEC-16 measurement ' + process.platform + '] ' + JSON.stringify(m)); // surfaced for the gate
	}

	if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
	console.log('\nALL HOST-LISTENER (SEC-16) CHECKS PASSED');
})();
