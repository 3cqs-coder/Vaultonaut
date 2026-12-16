'use strict';
// lib/Onion.js — publish an ephemeral v3 onion service through a Tor that is ALREADY running (a system tor, or the Tor
// Browser). It lets a served vault or node be reached over an anonymizing overlay network with NO exposed IP and NO
// forwarded port, and it pierces NAT for free. It bundles nothing: it detects a running Tor's control port and speaks
// the control protocol. When no Tor is found it fails with a clear, actionable message, so onion mode simply stays
// unavailable rather than breaking anything else. The vault payload is ALREADY end-to-end encrypted (rclone crypt +
// the pinned TLS serve), so the overlay adds transport anonymity and reachability, never content secrecy — the onion
// address is an unguessable capability, and the existing serve login still gates access on top.
//
// Cross-platform: the control protocol and SOCKS are identical on macOS, Windows, and Linux — no platform-specific
// code. Non-blocking: every exchange is async socket I/O with hard timeouts.
const net = require('net');
const fsp = require('fs').promises;
const path = require('path');
const crypto = require('crypto');
const generateKeyPairAsync = require('util').promisify(crypto.generateKeyPair);

const CONTROL_PORTS = [9051, 9151]; // a system tor's control port, then the Tor Browser's bundled tor
const SOCKS_PORTS = [9050, 9150];   // the matching SOCKS ports (used by the CONNECTING side to reach a .onion)

// Open one control connection to 127.0.0.1:<port>. Resolves the connected socket or rejects (no Tor there).
function connectControl(port, host, timeoutMs) {
	host = host || '127.0.0.1'; timeoutMs = timeoutMs || 4000;
	return new Promise((resolve, reject) => {
		const sock = net.connect({ host: host, port: port });
		let settled = false;
		const to = setTimeout(() => { if (!settled) { settled = true; try { sock.destroy(); } catch (_) {} reject(new Error('control connect timed out')); } }, timeoutMs);
		sock.once('connect', () => { clearTimeout(to); if (!settled) { settled = true; resolve(sock); } });
		sock.once('error', (e) => { clearTimeout(to); if (!settled) { settled = true; reject(e); } });
	});
}

// Send one control command and resolve with { code, lines } (the reply lines with their status code stripped). A
// control reply ends at the first line that begins "NNN " (a space after the 3-digit code); "NNN-"/"NNN+" continue it.
// Rejects on a non-2xx status or a timeout, so a caller can fail closed.
function sendCmd(sock, cmd, timeoutMs) {
	timeoutMs = timeoutMs || 8000;
	return new Promise((resolve, reject) => {
		let buf = '';
		const lines = [];
		function cleanup() { clearTimeout(to); sock.removeListener('data', onData); sock.removeListener('error', onErr); }
		const onData = (d) => {
			buf += d.toString('utf8');
			// Cap the reply buffer so a malfunctioning or hostile local Tor control endpoint that streams an endless line
			// with no terminator cannot grow it until the process runs out of memory (an OOM the resilient handler cannot
			// catch). A real control reply is short and CRLF-framed, so 1 MiB is far beyond any legitimate response.
			if (buf.length > 1024 * 1024) { cleanup(); reject(new Error('Tor control reply exceeded the size limit')); return; }
			let idx;
			while ((idx = buf.indexOf('\r\n')) >= 0) {
				const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
				// Also cap the accumulated line array, not just the raw buffer above: an endpoint that streams many SHORT
				// complete lines keeps `buf` small (each line is sliced out at once) while `lines` grows for the whole
				// command timeout. A legitimate reply is a handful of lines, so this ceiling is far beyond any real one.
				if (lines.length > 4096) { cleanup(); reject(new Error('Tor control reply exceeded the line limit')); return; }
				const m = /^(\d{3})([ +-])([\s\S]*)$/.exec(line);
				if (!m) { lines.push(line); continue; }
				lines.push(m[3]);
				if (m[2] === ' ') { cleanup(); const code = Number(m[1]); if (code >= 200 && code < 300) resolve({ code: code, lines: lines }); else reject(Object.assign(new Error('Tor control error ' + code + ': ' + m[3]), { code: code })); return; }
			}
		};
		const onErr = (e) => { cleanup(); reject(e); };
		const to = setTimeout(() => { cleanup(); reject(new Error('Tor control command timed out')); }, timeoutMs);
		sock.on('data', onData); sock.once('error', onErr);
		sock.write(cmd + '\r\n');
	});
}

// The SAFECOOKIE HMAC keys are these exact ASCII strings (Tor control-spec §3.24).
const SC_SERVER_KEY = 'Tor safe cookie authentication server-to-controller hash';
const SC_CLIENT_KEY = 'Tor safe cookie authentication controller-to-server hash';

// Authenticate with whatever PROTOCOLINFO offers, preferring the safest available: NULL (open control port),
// SAFECOOKIE (challenge/response over the cookie — the Tor Browser default), or plain COOKIE.
async function authenticate(sock) {
	const pi = await sendCmd(sock, 'PROTOCOLINFO 1');
	const text = pi.lines.join('\n');
	const methods = ((/METHODS=([A-Z,]+)/.exec(text) || [])[1] || '');
	const cookieFile = (/COOKIEFILE="([^"]+)"/.exec(text) || [])[1];
	if (/\bNULL\b/.test(methods)) { await sendCmd(sock, 'AUTHENTICATE'); return 'null'; }
	if (cookieFile && /\bSAFECOOKIE\b/.test(methods)) {
		const cookie = await fsp.readFile(cookieFile);
		const clientNonce = crypto.randomBytes(32);
		const ch = await sendCmd(sock, 'AUTHCHALLENGE SAFECOOKIE ' + clientNonce.toString('hex'));
		const chText = ch.lines.join(' ');
		const serverHash = Buffer.from(((/SERVERHASH=([0-9A-Fa-f]+)/.exec(chText) || [])[1] || ''), 'hex');
		const serverNonce = Buffer.from(((/SERVERNONCE=([0-9A-Fa-f]+)/.exec(chText) || [])[1] || ''), 'hex');
		const msg = Buffer.concat([cookie, clientNonce, serverNonce]);
		const expectServer = crypto.createHmac('sha256', SC_SERVER_KEY).update(msg).digest();
		if (serverHash.length !== expectServer.length || !crypto.timingSafeEqual(serverHash, expectServer)) throw new Error('Tor SAFECOOKIE server hash did not verify — refusing to authenticate.');
		const clientHash = crypto.createHmac('sha256', SC_CLIENT_KEY).update(msg).digest();
		await sendCmd(sock, 'AUTHENTICATE ' + clientHash.toString('hex'));
		return 'safecookie';
	}
	if (cookieFile && /\bCOOKIE\b/.test(methods)) {
		const cookie = await fsp.readFile(cookieFile);
		await sendCmd(sock, 'AUTHENTICATE ' + cookie.toString('hex'));
		return 'cookie';
	}
	throw new Error('This Tor has no control-authentication method Vaultonaut can use (needs NULL, SAFECOOKIE, or COOKIE). If it is password-protected, remove the control password or use a cookie-authenticated Tor.');
}

// ── v3 client authorization ────────────────────────────────────────────────────────────────────────────────────
// A v3 onion address is an unguessable capability, but anyone who learns it can still reach the service. Client
// authorization closes that gap: the service is published with a client's x25519 PUBLIC key, and Tor then refuses to
// even acknowledge the service to anyone who cannot prove possession of the matching PRIVATE key. The address becomes
// useless on its own — invisible without the key — so a leaked or logged .onion is not enough to connect. We generate
// a fresh keypair per serve, hand Tor the public key (ClientAuthV3), and carry the private key inside the connect code
// so the intended peer authorizes automatically with no extra setup (matching how the rest of onion mode "just works").
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // RFC 4648 base32 — the alphabet Tor uses for onion keys/addresses
function base32(buf) {
	let out = '', bits = 0, val = 0;
	for (let i = 0; i < buf.length; i++) { val = (val << 8) | buf[i]; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
	if (bits > 0) out += B32[(val << (5 - bits)) & 31];
	return out;
}
// Generate a fresh x25519 keypair and return the two forms Tor's control protocol wants: the public key base32-encoded
// (for ADD_ONION ClientAuthV3=) and the private key base64-encoded (for ONION_CLIENT_AUTH_ADD x25519:). Async, so key
// generation never blocks the event loop. Raw 32-byte key bytes are read out via JWK, which works across Node versions.
async function makeClientAuthKeypair() {
	const { publicKey, privateKey } = await generateKeyPairAsync('x25519', {});
	const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
	const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url');
	return { pub32: base32(pub), privB64: priv.toString('base64') };
}
// Derive the base32 ClientAuthV3 PUBLIC key from a base64 x25519 PRIVATE key, so a SAVED client key (for a stable
// address) yields the same public key — and therefore the same connect code — on every serve. Rebuilds a PKCS8 key
// from the 32 raw private bytes (the one x25519 form Node imports without also needing the public half).
function clientAuthPubFromPriv(privB64) {
	const der = Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), Buffer.from(String(privB64 || ''), 'base64')]);
	const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
	return base32(Buffer.from(crypto.createPublicKey(priv).export({ format: 'jwk' }).x, 'base64url'));
}
// Register a client-authorization private key with a running Tor so THIS side can reach an authorized onion. The key is
// held in that Tor's client state for its lifetime only (no Flags=Permanent → nothing is written to disk), so it self-
// cleans and never persists a secret. The control socket is opened only for the add and closed immediately — the auth
// does not depend on the connection staying open (unlike an ephemeral service). Idempotent: re-adding replaces (251).
async function registerClientAuth(onionHost, privB64, opts) {
	opts = opts || {};
	const serviceId = String(onionHost || '').replace(/\.onion$/i, '');
	if (!/^[a-z2-7]{56}$/i.test(serviceId)) throw new Error('That onion address is not valid, so client authorization cannot be registered.');
	if (!privB64) throw new Error('No client-authorization key was provided.');
	const ports = opts.controlPort ? [opts.controlPort] : CONTROL_PORTS;
	let sock = null;
	for (const p of ports) { try { sock = await connectControl(p, opts.host, opts.timeoutMs); break; } catch (_) {} }
	if (!sock) throw Object.assign(new Error('No running Tor was found to register client authorization.'), { code: 'NO_TOR' });
	try { await authenticate(sock); await sendCmd(sock, 'ONION_CLIENT_AUTH_ADD ' + serviceId + ' x25519:' + privB64); return { ok: true }; }
	finally { try { sock.destroy(); } catch (_) {} }
}

// Publish a v3 onion that forwards <virtualPort> to 127.0.0.1:<localPort>. Returns { onion, port, stop, clientAuthPriv,
// serviceKey }. The control connection is KEPT OPEN for the serve's lifetime: an onion lives only while its control
// connection is open, so `stop()` (and any process exit that drops the socket) removes it automatically — nothing leaks
// past the session. `controlPort` overrides the auto-detected ports (used by tests).
//
// Address lifetime:
//   • Default (ephemeral) — a NEW key with DiscardPK: a fresh, throwaway .onion each serve, nothing persisted.
//   • Stable (opts.stable) — a NEW key WITHOUT DiscardPK the FIRST time, so Tor returns the private key; it comes back as
//     `serviceKey` (an "ED25519-V3:<blob>" string) for the caller to persist. On later serves the caller passes it back
//     as opts.stableKey and the SAME .onion is re-published. `serviceKey` is null when a key was reused or ephemeral.
//
// Client authorization: with opts.clientAuth, the private half is returned as `clientAuthPriv` to ride the connect code.
// A fresh key is generated unless opts.clientAuthPriv is supplied (a saved key for a stable address), so a stable
// address keeps the SAME connect code across serves.
async function publishOnion(localPort, opts) {
	opts = opts || {};
	const virtualPort = opts.virtualPort || 80;
	const ports = opts.controlPort ? [opts.controlPort] : CONTROL_PORTS;
	let sock = null, lastErr = null;
	for (const p of ports) { try { sock = await connectControl(p, opts.host, opts.timeoutMs); break; } catch (e) { lastErr = e; } }
	if (!sock) throw Object.assign(new Error('No running Tor was found (looked for a control port on ' + ports.join(' and ') + '). Start Tor — or open the Tor Browser — to use onion mode.' + (lastErr && lastErr.message ? ' (' + lastErr.message + ')' : '')), { code: 'NO_TOR' });
	try {
		await authenticate(sock);
		let clientAuthPriv = opts.clientAuthPriv || null, authFlag = '';
		if (opts.clientAuth) {
			if (!clientAuthPriv) { const kp = await makeClientAuthKeypair(); clientAuthPriv = kp.privB64; authFlag = ' ClientAuthV3=' + kp.pub32; }
			else { authFlag = ' ClientAuthV3=' + clientAuthPubFromPriv(clientAuthPriv); } // reuse a saved key → same connect code
		}
		// The key spec: re-add a saved key (stable, subsequent serves) or generate a NEW one. DiscardPK (drop the private
		// key) is used ONLY for a throwaway ephemeral onion; a stable first serve omits it so Tor returns the key to save.
		const keySpec = opts.stableKey ? ('ED25519-V3:' + opts.stableKey) : 'NEW:ED25519-V3';
		const flagList = [];
		if (!opts.stable && !opts.stableKey) flagList.push('DiscardPK'); // ephemeral only
		// Real Tor REQUIRES the V3Auth flag whenever the request carries a ClientAuthV3 key — without it Tor rejects the
		// command with "512 No auth type specified". (A mock control server that ignores the flag hides this, so the
		// flag must be sent whenever client authorization is on.)
		if (authFlag) flagList.push('V3Auth');
		// Single onion services (one hop, non-anonymous) need the NonAnonymous flag AND a Tor started in single-hop
		// non-anonymous mode (see startManagedServerTor). Client authorization is independent of the anonymity mode.
		if (opts.singleHop) flagList.push('NonAnonymous');
		const flagsPart = flagList.length ? ' Flags=' + flagList.join(',') : '';
		const r = await sendCmd(sock, 'ADD_ONION ' + keySpec + flagsPart + ' Port=' + virtualPort + ',127.0.0.1:' + localPort + authFlag);
		const joined = r.lines.join(' ');
		const id = (/ServiceID=([a-z2-7]{56})/.exec(joined) || [])[1];
		if (!id) throw new Error('Tor accepted the request but did not return an onion address.');
		// A NEW stable key returns its private key once (PrivateKey=ED25519-V3:<blob>); hand it back so the caller can
		// persist it. A re-add (opts.stableKey) or an ephemeral serve returns none.
		const serviceKey = (/PrivateKey=ED25519-V3:([A-Za-z0-9+/=]+)/.exec(joined) || [])[1] || null;
		sock.on('error', () => {}); // the socket is now kept open for the serve lifetime; ignore late errors so a Tor blip cannot crash us
		// Count this as a live onion so a managed Tor is never restarted out from under it (see _ensureManaged). The
		// decrement is single-sourced behind `stopped`, so an explicit stop() AND the socket closing on its own (Tor
		// died/restarted) each count down at most once between them — without the 'close' handler the counter would
		// stay > 0 after Tor died, pinning the managed-Tor reuse guard and masking the dead onion.
		_liveOnions++;
		let stopped = false;
		const release = () => { if (!stopped) { stopped = true; _liveOnions = Math.max(0, _liveOnions - 1); } };
		sock.on('close', release);
		return { onion: id + '.onion', port: virtualPort, clientAuthPriv: clientAuthPriv, serviceKey: serviceKey, stop: () => { release(); try { sock.destroy(); } catch (_) {} } };
	} catch (e) { try { sock.destroy(); } catch (_) {} throw e; }
}

// Fast best-effort probe: is a usable Tor control port reachable? Used to offer or hide onion mode in the UI/CLI.
async function torAvailable() {
	for (const p of CONTROL_PORTS) { try { const s = await connectControl(p, '127.0.0.1', 900); s.destroy(); return true; } catch (_) {} }
	return false;
}

// The first reachable Tor SOCKS5 proxy URL, for routing a .onion CONNECTION through Tor (the connecting side). Returns
// `socks5h://127.0.0.1:<port>` (the "h" makes Tor resolve the .onion, never a local DNS leak) or null if none is up. A
// plain TCP connect is enough to tell the port is listening; the transfer tool (rclone) does the SOCKS handshake.
async function socksUrl() {
	if (_managed && _managed.socksPort) return 'socks5h://127.0.0.1:' + _managed.socksPort; // our own managed Tor, if running
	for (const p of SOCKS_PORTS) { try { const s = await connectControl(p, '127.0.0.1', 800); s.destroy(); return 'socks5h://127.0.0.1:' + p; } catch (_) {} }
	return null;
}
// Does a URL point at an onion address? (host ends in .onion) — used to decide whether a transfer needs the SOCKS route.
function isOnionUrl(u) { try { return /\.onion$/i.test(new URL(String(u)).hostname); } catch (_) { return /(^|\/\/|@)[a-z2-7]{16,56}\.onion(\b|[:/])/i.test(String(u || '')); } }

// ── Bridges / pluggable transports: reach Tor from a network that blocks it ────────────────────────────────────────
// A censoring network can block direct Tor. A BRIDGE is an unlisted entry relay reached through a PLUGGABLE TRANSPORT
// that disguises the traffic (obfs4, meek, or Snowflake). The transport binaries and the default bridge lines both ship
// in the Tor bundle's pt_config.json, so this is driven entirely by the Tor Project's own config — nothing brittle is
// hardcoded, and it updates with the bundle. A bridge is opt-in (the setting is off by default) and applies to our own
// managed Tor only; a Tor the user runs themselves keeps their own configuration.
const KNOWN_BRIDGE_MODES = ['off', 'snowflake', 'obfs4', 'meek', 'custom'];
// Validate bridge LINES hard (they may be user-pasted and become Tor arguments): one clean line each, a transport-name
// first token, no whitespace-injection, bounded length and count. A `\n`/`\r` would split into extra args, so reject it.
function sanitizeBridgeLines(lines) {
	if (!Array.isArray(lines)) return [];
	const out = [];
	for (const raw of lines) {
		if (out.length >= 12) break;
		const line = String(raw || '').trim();
		if (!line || line.length > 800 || /[\r\n]/.test(line)) continue;
		if (!/^[a-z0-9_]+\s+\S/i.test(line)) continue; // must start with a transport name then something
		out.push(line);
	}
	return out;
}
// Build the Tor arguments that turn on bridges for a given setting ({ mode, lines }). Reads the bundle's pt_config for
// the ClientTransportPlugin lines and the built-in bridge lines, maps each bridge's transport to the plugin that
// provides it, and returns `--UseBridges 1 --Bridge <line>… --ClientTransportPlugin <plugin>…`. Only bridges whose
// transport has a known plugin are included, so an unknown line can never produce a half-configured Tor. Returns [] when
// bridges are off or unavailable — the caller then starts a normal direct Tor. Async; never blocks the event loop.
async function bridgeArgsFor(bridge) {
	if (!bridge || !bridge.mode || bridge.mode === 'off') return [];
	let cfg = null; try { cfg = await require('../platform/TorSetup').readPtConfig(); } catch (_) { cfg = null; }
	if (!cfg) return [];
	let lines = bridge.mode === 'custom' ? sanitizeBridgeLines(bridge.lines) : sanitizeBridgeLines((cfg.bridges || {})[bridge.mode]);
	if (!lines.length) return [];
	// transport name -> the ClientTransportPlugin value that provides it (parsed from pt_config, so it stays correct).
	const transportPlugin = {};
	for (const key of Object.keys(cfg.transports || {})) {
		const m = /ClientTransportPlugin\s+(\S+)\s+exec\s/.exec(cfg.transports[key]);
		if (m) for (const t of m[1].split(',')) transportPlugin[t] = cfg.transports[key].replace(/^ClientTransportPlugin\s+/, '');
	}
	const args = ['--UseBridges', '1'];
	const plugins = new Set();
	for (const b of lines) {
		const t = b.split(/\s+/)[0];
		if (!transportPlugin[t]) continue;   // no plugin for this transport → skip rather than misconfigure
		plugins.add(transportPlugin[t]);
		args.push('--Bridge', b);
	}
	if (plugins.size === 0) return [];       // no usable bridge → run direct instead of a broken bridge config
	for (const p of plugins) args.push('--ClientTransportPlugin', p);
	return args;
}
// A stable signature of a bridge setting, so a managed Tor started with one bridge config can be told apart from a
// request for a different one (and restarted to match).
function bridgeSig(bridge) { if (!bridge || !bridge.mode || bridge.mode === 'off') return 'off'; return bridge.mode + ':' + (bridge.mode === 'custom' ? sanitizeBridgeLines(bridge.lines).join('|') : ''); }
// The bridge modes this install actually supports: always 'off' and 'custom', plus every built-in mode the DOWNLOADED
// bundle's pt_config.json advertises (obfs4/meek/snowflake today, but whatever the bundle ships tomorrow). Deriving the
// list from pt_config instead of a hardcoded constant means a future bundle that renames or adds a transport can never
// silently reject a mode the UI offered. Falls back to KNOWN_BRIDGE_MODES only when pt_config cannot be read.
async function allowedBridgeModes() {
	const modes = new Set(['off', 'custom']);
	try { const cfg = await require('../platform/TorSetup').readPtConfig(); if (cfg && cfg.bridges) for (const k of Object.keys(cfg.bridges)) modes.add(k); } catch (_) {}
	if (modes.size <= 2) for (const m of KNOWN_BRIDGE_MODES) modes.add(m); // pt_config unavailable → fall back to the known list
	return [...modes];
}

// ── Managed Tor: run our own downloaded Tor when the user has none, so onion mode works with no setup ──────────────
// A single background Tor helper for this process (like the storage engine, it is downloaded once, verified, and
// cached). It is torn down on shutdown/lock/travel and reaped by the process registry if the app is hard-killed, so it
// never leaks. Preferred only when no Tor the user already runs is reachable — then nothing is downloaded or managed.
let _managed = null;        // client Tor: SOCKS out + control — publishes anonymous 3-hop onions and does the connecting
let _managedServer = null;  // server Tor: single-hop, non-anonymous, control-only — publishes fast single onion services
let _managedStarting = null;       // in-flight start promise for the client Tor (single-flight: no double-spawn)
let _managedServerStarting = null; // in-flight start promise for the server Tor
let _liveOnions = 0;               // onion services currently published; while > 0 a managed Tor is never restarted out from under a live serve
// A free loopback TCP port (Tor binds the control and SOCKS ports on 127.0.0.1 only).
function freePort() { return new Promise((resolve, reject) => { const s = net.createServer(); s.on('error', reject); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); }); }
// Remove a managed-Tor data directory, riding out the brief window on Windows where the just-killed tor.exe has not
// yet released its handles on the directory (an immediate remove there throws EBUSY/EPERM/ENOTEMPTY/EACCES). A short
// bounded backoff clears it once the handles drop; on macOS and Linux the first attempt already succeeds. Fire-and-
// forget and never throws, so a teardown is never blocked, and a leftover directory can no longer accumulate per run.
async function rmTorDir(dir) {
	for (let i = 0; i < 6; i++) {
		try { await fsp.rm(dir, { recursive: true, force: true }); return; }
		catch (e) { if (i === 5 || !(e && ['EBUSY', 'EPERM', 'ENOTEMPTY', 'EACCES'].includes(e.code))) return; await new Promise((r) => setTimeout(r, 100 * (i + 1))); }
	}
}
// Reap a managed-Tor PROCESS a hard parent kill orphaned. ProcRegistry reaps children on a clean exit and on a
// catchable signal, but it cannot run on an uncatchable SIGKILL/segfault, so a hard-killed parent can leave its Tor
// running and holding its loopback control/SOCKS ports. We find such a process precisely — not by a stale pid (which
// the OS may have recycled) but by matching the unique, random per-instance DataDirectory path in its own arguments,
// so ONLY the Tor that owned this exact stale directory is ever signaled. POSIX only (pgrep); on Windows the normal
// teardown and the data-dir cleanup below still apply. Fully guarded; never throws or blocks.
async function reapStaleTorForDir(dir) {
	if (process.platform === 'win32' || !dir) return;
	try {
		const { spawn } = require('child_process');
		const ProcRegistry = require('../ops/ProcRegistry');
		const out = await new Promise((res) => {
			try {
				const p = spawn('pgrep', ['-lf', 'DataDirectory'], { stdio: ['ignore', 'pipe', 'ignore'] });
				try { ProcRegistry.track(p); } catch (_) {} // tracked so a clean shutdown reaps it even if it hangs
				let o = '', done = false;
				const finish = (v) => { if (done) return; done = true; clearTimeout(to); try { p.kill('SIGKILL'); } catch (_) {} res(v); };
				// Bound it: a hung pgrep must never keep this (fire-and-forget) sweep pending or leave a stray child.
				const to = setTimeout(() => finish(o), 4000); if (to.unref) to.unref();
				p.stdout.on('data', (d) => { o += d; });
				p.on('close', () => finish(o)); p.on('error', () => finish(''));
			} catch (_) { res(''); }
		});
		for (const line of String(out).split('\n')) {
			const m = line.match(/^\s*(\d+)\s+(.*)$/); if (!m) continue;
			const pid = Number(m[1]);
			// Require the exact DataDirectory argument (dir is a fixed-length random name, so no prefix collision) AND a
			// tor binary in the command line, so a bare liveness/pid match can never hit an unrelated recycled pid.
			if (pid > 1 && pid !== process.pid && m[2].includes('--DataDirectory ' + dir) && /(^|[\\/])tor([\s"']|$)/i.test(m[2])) { try { process.kill(pid, 'SIGTERM'); } catch (_) {} }
		}
	} catch (_) {}
}
// Best-effort backstop: sweep managed-Tor data dirs left by a HARD kill or crash (where the normal teardown never ran).
// Age-gated (older than an hour) so it can never touch a live instance's fresh directory — the current start makes a
// brand-new one — and fully guarded, so it never throws or blocks. Runs once at the start of a managed-Tor spawn. A
// stale directory can also still have a live, orphaned Tor behind it (a hard-killed parent), so reap that process
// before removing its directory — otherwise it keeps holding its control/SOCKS ports until a reboot.
async function sweepStaleTorDirs() {
	try {
		const runDir = Common.runDir();
		const ents = await fsp.readdir(runDir, { withFileTypes: true }).catch(() => []);
		const cutoff = Date.now() - 60 * 60 * 1000;
		for (const e of ents) {
			if (!e.isDirectory() || !/^tor-[0-9a-f]+$/.test(e.name)) continue;
			const full = path.join(runDir, e.name);
			try { const st = await fsp.stat(full); if (st.mtimeMs < cutoff) { await reapStaleTorForDir(full); await rmTorDir(full); } } catch (_) {}
		}
	} catch (_) {}
}
// Spawn a managed Tor with a control port, cookie auth, and the shared lean/disk-light options, plus whatever
// profile-specific args are passed (client SOCKS, or single-hop server mode). Returns the handle and a `ready` promise
// that resolves once Tor reaches "Bootstrapped 100%". Shared by both managed profiles so they can never drift on the
// bootstrap wait, process tracking, or teardown. Non-blocking: all async socket/process I/O with a hard timeout.
async function _spawnTor(extraArgs, bridge, onProgress, signal) {
	if (signal && signal.aborted) throw Object.assign(new Error('Canceled'), { code: 'CANCELED' }); // don't even spawn if already canceled
	const TorSetup = require('../platform/TorSetup');
	const Common = require('../Common');
	const ProcRegistry = require('../ops/ProcRegistry');
	const { spawn } = require('child_process');
	const paths = await TorSetup.ensureTor(); // downloads + verifies once, else cached
	const controlPort = await freePort();
	sweepStaleTorDirs(); // fire-and-forget: clear any data dirs a prior crash/hard-kill left behind (age-gated, never the live one)
	const dataDir = path.join(Common.runDir(), 'tor-' + crypto.randomBytes(5).toString('hex'));
	await fsp.mkdir(dataDir, { recursive: true }); try { await fsp.chmod(dataDir, 0o700); } catch (_) {}
	const bridgeArgs = await bridgeArgsFor(bridge); // [] when bridges are off — then a plain direct Tor
	// AvoidDiskWrites keeps it disk-light; cookie auth means our control client authenticates with the same SAFECOOKIE
	// path it already uses for a system Tor. Control port is loopback-only. Profile args (SOCKS/client, or single-hop) and
	// any bridge args (ClientTransportPlugin + Bridge lines) follow.
	const args = ['--ControlPort', '127.0.0.1:' + controlPort, '--CookieAuthentication', '1',
		'--GeoIPFile', paths.geoip, '--GeoIPv6File', paths.geoip6, '--DataDirectory', dataDir, '--Log', 'notice stdout', '--AvoidDiskWrites', '1'].concat(extraArgs || []).concat(bridgeArgs);
	// Run Tor from its own bundle dir so a ClientTransportPlugin exec path can be RELATIVE (./pluggable_transports/…):
	// the install path contains a space and Tor's plugin-line parser splits on spaces, so a relative path resolved
	// against the working directory is the only form that survives. All other paths above are absolute, so cwd is safe.
	let proc; try { proc = spawn(paths.tor, args, { cwd: paths.torDir, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { throw Object.assign(new Error('Could not start the downloaded Tor: ' + (e && e.message || e)), { code: 'TOR_START' }); }
	try { ProcRegistry.track(proc); } catch (_) {} // reaped on a hard kill, so a managed Tor never leaks
	const stop = () => { try { proc.kill('SIGTERM'); } catch (_) {} rmTorDir(dataDir); }; // fire-and-forget cleanup — never blocks the shared service; rmTorDir rides out the Windows post-kill file-lock window
	const ready = new Promise((resolve, reject) => {
		let done = false, buf = '', lastPct = -1;
		// A first bootstrap can be slow (building circuits); allow a generous window. A network that blocks Tor's own
		// traffic never reaches 100% — the timeout then surfaces a clear, actionable message (try a bridge) so the user
		// is not left guessing, and onion mode is skipped.
		const to = setTimeout(() => { if (!done) { done = true; reject(new Error('Tor started but could not connect to the anonymizing network in time. A firewall or restricted network may be blocking it — turn on a bridge (obfs4 or snowflake) in the Tor options and try again; a bridge can get through a network that blocks direct connections.')); } }, 180000);
		// Surface Tor's OWN bootstrap progress ("Bootstrapped N% (tag): summary") to the caller so the UI can show what
		// is happening instead of a frozen "starting…". Report only when the percent advances (monotonic), and Tor's
		// summary text is already plain and generic, so it is shown as-is. Cross-platform: this log format is identical
		// on macOS, Windows, and Linux.
		const onData = (d) => {
			buf += d.toString('utf8'); if (buf.length > 65536) buf = buf.slice(-8192);
			if (done) return;
			if (onProgress) {
				let m, best = null; const re = /Bootstrapped (\d{1,3})%(?:\s*\([^)]*\))?(?::\s*([^\r\n]*))?/g;
				while ((m = re.exec(buf))) { const p = parseInt(m[1], 10); if (p >= 0 && (!best || p >= best.p)) best = { p: p, s: (m[2] || '').trim() }; }
				if (best && best.p > lastPct) { lastPct = best.p; try { onProgress({ percent: Math.min(100, best.p), summary: best.s }); } catch (_) {} }
			}
			if (/Bootstrapped 100%/.test(buf)) { done = true; clearTimeout(to); resolve(); }
		};
		if (proc.stdout) proc.stdout.on('data', onData); if (proc.stderr) proc.stderr.on('data', onData);
		proc.on('error', (e) => { if (!done) { done = true; clearTimeout(to); reject(e); } });
		proc.on('exit', (c) => { if (!done) { done = true; clearTimeout(to); reject(new Error('Tor exited before connecting (code ' + c + ').')); } });
		// Canceling a serve-start aborts the bootstrap wait immediately: kill this Tor (which also cleans its data dir)
		// and reject, so the start unwinds in seconds instead of hanging out the full timeout. Standard AbortSignal, so
		// it works the same on every platform.
		if (signal) signal.addEventListener('abort', () => { if (!done) { done = true; clearTimeout(to); try { proc.kill('SIGTERM'); } catch (_) {} rmTorDir(dataDir); reject(Object.assign(new Error('Canceled'), { code: 'CANCELED' })); } }, { once: true });
	});
	return { controlPort: controlPort, dataDir: dataDir, proc: proc, stop: stop, ready: ready };
}
// Start (or reuse) one managed Tor. `isServer` picks the profile: the client profile has a loopback SOCKS port for
// connecting OUT plus ClientOnly (never a relay); the server profile is a SEPARATE instance with SocksPort off and
// single-hop non-anonymous mode (Tor forbids a single-hop non-anonymous service on the same instance that acts as a
// SOCKS client), used only to publish fast single onion services while the client Tor still does the anonymous
// connecting. Two guarantees that fix real races: (1) SINGLE-FLIGHTED — concurrent callers share one in-flight start,
// so two operations at once never spawn two Tors (one of which would leak) and both get the same bootstrapped instance;
// (2) it never restarts a running Tor out from under a LIVE serve — while any onion is published (_liveOnions > 0) the
// existing instance is reused even if the bridge config changed, so a bridge-setting change can never kill an active
// serve; the new config takes effect the next time a managed Tor starts with nothing published. Returns the LOCAL
// record, so a stopManagedTor() firing during the bootstrap await can never turn the result into null.
async function _ensureManaged(isServer, bridge, onProgress, signal) {
	if (signal && signal.aborted) throw Object.assign(new Error('Canceled'), { code: 'CANCELED' }); // this caller already gave up
	const sig = bridgeSig(bridge);
	// Check the in-flight start FIRST: while a start is running, `_managed`/`_managedServer` is assigned before its
	// `await h.ready` completes, so returning `existing` here could hand back a not-yet-bootstrapped instance. Joining
	// the in-flight start instead makes a concurrent caller wait for the SAME fully-bootstrapped Tor. Once the start
	// settles, the in-flight slot is cleared and `existing` below is a ready instance.
	let start = isServer ? _managedServerStarting : _managedStarting;
	// Never coalesce onto a start whose last waiter already gave up: once its controller is aborted the start is doomed
	// to reject CANCELED, so a brand-new caller arriving in the tiny window before the in-flight slot is cleared would
	// otherwise inherit that spurious cancel. Treat a dying start as no in-flight start and begin a fresh one instead.
	if (start && start.ctrl.signal.aborted) start = null;
	if (!start) {
		const existing = isServer ? _managedServer : _managed;
		if (existing && (existing.bridgeSig === sig || _liveOnions > 0)) return existing;
		if (existing) { try { existing.stop(); } catch (_) {} if (isServer) _managedServer = null; else _managed = null; }
		// Begin ONE shared start. It carries its OWN abort controller (not any single caller's signal) so that a serve
		// that cancels only unwinds itself; the shared Tor is torn down mid-bootstrap only when EVERY current waiter has
		// canceled (refcounted below). This fixes the race where canceling one onion serve killed a concurrent serve of a
		// different vault that had coalesced onto the same start.
		start = _beginManagedStart(isServer, bridge, onProgress);
		if (isServer) _managedServerStarting = start; else _managedStarting = start;
		const clear = () => { if (isServer) { if (_managedServerStarting === start) _managedServerStarting = null; } else { if (_managedStarting === start) _managedStarting = null; } };
		start.promise.then(clear, clear);
	}
	return _joinManagedStart(start, signal);
}
// Create the shared managed-Tor start. Its `ctrl` is aborted only when the last live waiter cancels (see _joinManagedStart).
function _beginManagedStart(isServer, bridge, onProgress) {
	const sig = bridgeSig(bridge);
	const ctrl = new AbortController();
	const state = { waiters: 0, ctrl: ctrl };
	state.promise = (async () => {
		const socksPort = isServer ? 0 : await freePort();
		const extra = isServer
			? ['--SocksPort', '0', '--HiddenServiceNonAnonymousMode', '1', '--HiddenServiceSingleHopMode', '1']
			: ['--SocksPort', '127.0.0.1:' + socksPort, '--ClientOnly', '1'];
		const h = await _spawnTor(extra, bridge, onProgress, ctrl.signal);
		const rec = { controlPort: h.controlPort, socksPort: isServer ? undefined : socksPort, proc: h.proc, dataDir: h.dataDir, singleHop: !!isServer, bridgeSig: sig,
			stop: () => { h.stop(); if (isServer) { if (_managedServer && _managedServer.proc === h.proc) _managedServer = null; } else if (_managed && _managed.proc === h.proc) _managed = null; } };
		if (isServer) _managedServer = rec; else _managed = rec;
		try { await h.ready; } catch (e) { rec.stop(); throw e; }
		return rec;
	})();
	return state;
}
// Join a shared start on behalf of one caller. A caller with an AbortSignal gets its OWN wrapper promise: its signal
// rejects only ITS wait (never the shared Tor, unless it is the last waiter still wanting the start, in which case the
// shared bootstrap is aborted so nothing keeps starting). A caller with no signal cannot cancel, so it holds the start
// open. Standard AbortSignal + {once:true}, so it behaves identically on macOS, Windows, and Linux and leaks no listeners.
function _joinManagedStart(state, signal) {
	state.waiters++;
	if (!signal) return state.promise;
	return new Promise((resolve, reject) => {
		let settled = false;
		const onAbort = () => {
			if (settled) return; settled = true;
			state.waiters--;
			if (state.waiters <= 0) { try { state.ctrl.abort(); } catch (_) {} } // last waiter gave up — tear the shared start down
			reject(Object.assign(new Error('Canceled'), { code: 'CANCELED' }));
		};
		signal.addEventListener('abort', onAbort, { once: true });
		state.promise.then(
			(rec) => { if (settled) return; settled = true; try { signal.removeEventListener('abort', onAbort); } catch (_) {} resolve(rec); },
			(err) => { if (settled) return; settled = true; try { signal.removeEventListener('abort', onAbort); } catch (_) {} reject(err); }
		);
	});
}
async function startManagedTor(bridge, onProgress, signal) { return _ensureManaged(false, bridge, onProgress, signal); }
async function startManagedServerTor(bridge, onProgress, signal) { return _ensureManaged(true, bridge, onProgress, signal); }
// Stop the managed Tor helpers if running (called on shutdown/lock/travel). Safe to call when none is running.
function stopManagedTor() {
	if (_managed) { try { _managed.stop(); } catch (_) {} _managed = null; }
	if (_managedServer) { try { _managedServer.stop(); } catch (_) {} _managedServer = null; }
}
// Ensure a Tor is available for onion mode and return { controlPort, socksPort?, managed, singleHop? }. For a normal
// (anonymous) onion, prefer a Tor the user is ALREADY running (nothing to download or manage); otherwise run our own
// managed client Tor. For a SINGLE-HOP serve there is no shortcut: an anonymous system Tor cannot publish a single onion
// service, so a dedicated managed server Tor is always started. When a BRIDGE is configured (opts.bridge), we must use
// our OWN managed Tor — a Tor the user runs is not configured with our bridge — so the system-Tor shortcut is skipped.
// Non-blocking.
async function provideTor(opts) {
	opts = opts || {};
	const bridge = opts.bridge || null;
	const bridgesOn = !!(bridge && bridge.mode && bridge.mode !== 'off');
	const onProgress = typeof opts.onProgress === 'function' ? opts.onProgress : null;
	const signal = opts.signal || null; // an AbortSignal that cancels the (possibly minutes-long) bootstrap wait
	if (opts.singleHop) { const s = await startManagedServerTor(bridge, onProgress, signal); return { controlPort: s.controlPort, managed: true, singleHop: true }; }
	if (!bridgesOn) { for (let i = 0; i < CONTROL_PORTS.length; i++) { try { const s = await connectControl(CONTROL_PORTS[i], '127.0.0.1', 800); s.destroy(); return { controlPort: CONTROL_PORTS[i], socksPort: SOCKS_PORTS[i], managed: false }; } catch (_) {} } }
	const m = await startManagedTor(bridge, onProgress, signal);
	return { controlPort: m.controlPort, socksPort: m.socksPort, managed: true };
}
// Can onion mode be offered? True if a Tor is running OR one has already been downloaded (so it can be started quickly).
async function onionAvailable() { if (await torAvailable()) return true; try { return require('../platform/TorSetup').isInstalled(); } catch (_) { return false; } }

module.exports = { publishOnion, registerClientAuth, makeClientAuthKeypair, clientAuthPubFromPriv, base32, torAvailable, socksUrl, isOnionUrl, authenticate, sendCmd, connectControl, provideTor, startManagedTor, startManagedServerTor, stopManagedTor, onionAvailable, bridgeArgsFor, sanitizeBridgeLines, bridgeSig, allowedBridgeModes, KNOWN_BRIDGE_MODES, CONTROL_PORTS, SOCKS_PORTS };
