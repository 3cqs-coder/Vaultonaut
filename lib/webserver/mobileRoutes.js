'use strict';
// lib/webserver/mobileRoutes.js — the /m Express router for mobile access. Factored out of the main web
// server so the exact routing (bearer auth, one-time pairing, ciphertext listing, Range streaming, path
// containment, the mobile-specific security headers) can be exercised directly by a test as well as by the
// running server. It is thin glue over lib/Mobile.js, which owns the session logic and the fail-closed rules.
//
// It is mounted BEFORE the UI login gate, but it is not an un-gated hole: every DATA route carries its own
// mandatory bearer auth. The static app shell it also serves is client code only, safe without the bearer.

const express = require('express');
const path = require('path');
const Mobile = require('../vault/Mobile');
const Brand = require('../Brand');
const Common = require('../Common');

// The Host header's hostname, parsed the ONE shared, DNS-safe way every security gate in the app uses, so the /m
// router can never disagree with the main /api gate about what counts as loopback.
const hostOf = (req) => Common.splitHostPort(req.headers.host || '').host;

// Build the router. `mobileDir` is the folder of PWA assets; `isLoopbackAddr` and `exposed` come from the
// host server so the Host-allowlist (DNS-rebinding) defense matches the rest of the interface. `recordSecurity`
// (optional) is the host's security-event recorder — `(type, detail, req) => void`; the router stays decoupled from
// the Security Center (it never imports it, so the standalone test needs no ring), and a missing hook is a silent
// no-op, so pairing works identically with or without it.
function buildRouter({ mobileDir, sharedDir, isLoopbackAddr, exposed, recordSecurity } = {}) {
	const mobile = express.Router();
	// `exposed` may be a boolean (a fixed bind) OR a per-request getter (the host passes isExposed() so a phone reaching
	// the on-demand network door is gated like any network request while a loopback request is not). Normalize to a
	// function so this router has ONE contract and callers can't drift.
	const exposedNow = typeof exposed === 'function' ? exposed : () => !!exposed;
	// Normalize the recorder to a never-throwing function with ONE contract, so every call site below is a plain call
	// and a recording hiccup can never affect a pairing request.
	const recSec = typeof recordSecurity === 'function' ? (type, detail, req) => { try { recordSecurity(type, detail, req); } catch (_) {} } : () => {};

	mobile.use((req, res, next) => {
		if (!exposedNow()) {
			if (isLoopbackAddr && !isLoopbackAddr(hostOf(req))) return res.status(403).type('text').send('Forbidden');
		}
		// The app shell needs a few capabilities the main UI forbids — the camera (to scan a pairing QR),
		// blob URLs and workers (to render decrypted bytes in memory), and WebAssembly — so it sets its own
		// strict-but-wider policy here, overriding the global headers already set upstream.
		// PDFs render with a bundled pdf.js (a same-origin ES module plus a same-origin module worker), which draws each
		// page to a canvas so the desktop app's WebView and every browser display it the same way — a browser's own PDF
		// viewer does not render a PDF inside a sub-frame in a WebView. script-src 'self' and worker-src 'self' cover the
		// module and its worker; 'wasm-unsafe-eval' lets pdf.js instantiate its own bundled image and color-management
		// WebAssembly. It only ever runs OUR vendored pdf.js code — pdf.js does not execute a PDF's embedded scripts or
		// supply attacker WebAssembly — so the surface stays limited to code we ship and sign. The viewer renders no
		// sub-frames at all (a PDF is a canvas now), so frame-src is 'none'. There is no in-app camera use (pairing uses
		// the phone's native camera to open the URL), so camera is not granted.
		res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; frame-src 'none'; font-src 'self'; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
		res.setHeader('X-Content-Type-Options', 'nosniff');
		res.setHeader('Referrer-Policy', 'no-referrer');
		res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
		res.setHeader('Cache-Control', 'no-store');
		next();
	});

	const bearerOf = (req) => { const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || ''); return m ? m[1].trim() : ''; };

	// The product name and the web-app manifest, rendered from the single-sourced brand so nothing hardcodes
	// the name. Both are open (they carry no secret) and are declared before the static mount so they win.
	mobile.get('/config', (req, res) => res.json({ name: Brand.name }));
	mobile.get('/manifest.webmanifest', (req, res) => {
		res.type('application/manifest+json');
		res.json({
			name: Brand.name + ' viewer', short_name: Brand.name, start_url: './', scope: './', display: 'standalone',
			background_color: '#0c0c0e', theme_color: '#0c0c0e', orientation: 'any',
			icons: [
				{ src: './icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
				{ src: './icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any maskable' },
				{ src: './icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any maskable' },
			],
		});
	});

	// Redeem a one-time pairing code for the read cap + bearer. Fail-closed: unknown/expired/used -> 401.
	// Per-IP backoff (mirroring the desktop login gate) throttles guessing: the code is short-lived and single-use,
	// so this is defense-in-depth, but it keeps an exposed /pair from being hammered. Loopback is exempt (the local
	// in-app viewer redeems its own code and never guesses). The map is bounded.
	const pairFails = Common.failureBackoff(); // per-IP online-guessing backoff, shared with the desktop login gate
	mobile.post('/pair', (req, res) => {
		const ip = (req.socket && req.socket.remoteAddress) || 'unknown';
		// The throttle exemption for the local in-app viewer keys off the real SOCKET PEER, never the Host header:
		// on an exposed bind the Host header is attacker-controlled, so deciding "local" from it would let a remote
		// client send "Host: 127.0.0.1" to skip the per-IP guessing throttle. The socket address cannot be spoofed
		// that way. Fail-secure: an unrecognized/IPv4-mapped loopback peer simply gets the throttle too (harmless —
		// the real local viewer redeems a valid code once and never guesses).
		const local = isLoopbackAddr && isLoopbackAddr(ip);
		const now = Date.now();
		if (!local && pairFails.blocked(ip, now)) { recSec('pair.fail', 'throttled', req); return res.status(429).json({ ok: false, error: 'Too many attempts — wait a moment and try again.' }); }
		const r = Mobile.redeem((req.body || {}).code);
		if (!r) {
			if (!local) pairFails.fail(ip, now);
			recSec('pair.fail', 'bad_code', req); // redeem fails closed (unknown/expired/used all return null) — reported as an invalid code
			return res.status(401).json({ ok: false, error: 'That pairing code is not valid or has already been used. Start mobile access again on the desktop.' });
		}
		pairFails.clear(ip);
		// A LOCAL redeem is the in-app viewer on this machine (no network pairing); a non-local redeem is a phone. The
		// detail distinguishes them so the host can notify for a phone but not for the owner's own viewer.
		recSec('pair.ok', r.local ? 'local_viewer' : 'mobile', req);
		res.json({ ok: true, cap: r.cap, token: r.bearer, name: r.name, base: r.base, list: r.list, sessionId: r.sessionId, local: !!r.local, notesKey: r.notesKey || null, notesDir: r.notesDir || null });
	});
	// End a session now. Used by the viewer's Lock button and — for a LOCAL in-app session — automatically when
	// its tab closes, so the decryption key does not linger in memory for the rest of the TTL. Authorized by the
	// bearer, accepted from the header (fetch) OR the JSON body (navigator.sendBeacon on tab close cannot set headers).
	mobile.post('/stop', (req, res) => {
		const body = req.body || {};
		const sid = String(body.sessionId || '');
		const bearer = bearerOf(req) || String(body.bearer || '');
		if (!Mobile.authorize(sid, bearer)) return res.status(401).type('text').send('Unauthorized');
		Mobile.stop(sid);
		res.json({ ok: true });
	});
	// A cheap liveness ping: it only confirms the session is still valid (so the client learns at once when a desktop
	// lock revokes it) and spawns NO engine call — unlike /list, which for a cloud vault re-runs a full remote listing.
	// The client heartbeats this instead of re-listing.
	mobile.get('/ping/:sid', (req, res) => { const s = Mobile.authorize(req.params.sid, bearerOf(req)); if (!s) return res.status(401).type('text').send('Unauthorized'); res.json({ ok: true }); });
	// List a session's encrypted files (names stay encrypted; the phone decrypts them locally).
	mobile.get('/list/:sid', async (req, res) => {
		const s = Mobile.authorize(req.params.sid, bearerOf(req));
		if (!s) return res.status(401).type('text').send('Unauthorized');
		try { res.json({ ok: true, files: await Mobile.list(s) }); }
		catch (_) { res.status(500).json({ ok: false, error: 'Could not list the vault.' }); }
	});
	// Stream one ciphertext file, Range handled by the battle-tested static sender. The session id is hex and
	// the rest is the encrypted relative path; containment is enforced in Mobile.resolveFile.
	mobile.get(/^\/files\/([0-9a-f]+)\/(.+)$/, async (req, res) => {
		const s = Mobile.authorize(req.params[0], bearerOf(req));
		if (!s) return res.status(401).type('text').send('Unauthorized');
		let rel;
		try { rel = decodeURIComponent(req.params[1]); }
		catch (e) { Common.warn('viewer: bad percent-encoding in a file path — ' + (e && e.message)); return res.status(404).type('text').send('Not found'); }
		// A CLOUD vault has no local file to send: fetch the encrypted object store-direct from the backend (bounded to
		// a small size) and return it whole. No Range here — the viewer fetches small cloud files whole and routes
		// anything large, or media, to a real mount. The host never decrypts; the browser does.
		if (s.cloud) {
			let buf;
			try { buf = await Mobile.fetchCloud(s, rel, Mobile.CLOUD_VIEW_MAX); }
			catch (e) { if (e && e.busy) return res.status(503).type('text').send('Busy'); Common.warn('viewer: could not fetch a cloud file (' + rel.split('/').length + ' path segment(s)) — ' + (e && e.message)); return res.status(404).type('text').send('Not found'); }
			res.setHeader('Content-Type', 'application/octet-stream');
			res.setHeader('Cache-Control', 'no-store');
			return res.end(buf);
		}
		let target;
		try { target = await Mobile.resolveFile(s, rel); }
		catch (e) { Common.warn('viewer: could not open a file (' + rel.split('/').length + ' path segment(s)) — ' + (e && e.message)); return res.status(404).type('text').send('Not found'); }
		res.setHeader('Content-Type', 'application/octet-stream');
		// dotfiles:'allow' is REQUIRED, not cosmetic: on Linux the per-user data dir is under ~/.local/share, and
		// res.sendFile defaults to dotfiles:'ignore', which 404s ANY path with a dot-directory component (".local")
		// — so a perfectly valid file failed to send there while it worked on Windows/macOS (no dot component). The
		// path is already contained and confirmed a real file by Mobile.resolveFile, so serving it is safe.
		res.sendFile(target.abs, { dotfiles: 'allow', acceptRanges: true, cacheControl: false, headers: { 'Cache-Control': 'no-store' } }, (err) => { if (err) { if (!res.headersSent) res.status(404).type('text').send('Not found'); Common.warn('viewer: could not send a resolved file — ' + (err && err.message)); } });
	});
	// Media streaming is served ENTIRELY by the service worker (it fetches ciphertext from /m/files and decrypts
	// each Range in the browser — the host never decrypts). A request that reaches THIS route means the worker did
	// not intercept it (e.g. iOS Safari bypasses the worker for a media element's Range requests) and, coming from a
	// media element, it cannot carry the bearer anyway. Answer with a clear, non-HTML error so the client falls back
	// to a full in-memory decrypt, rather than letting the SPA route below return index.html as if it were media.
	mobile.get(/^\/stream\//, (req, res) => res.status(415).type('text').send('Media streaming is handled in the app; this file will be opened another way.'));
	// Assets shared byte-for-byte with the desktop UI (the typed-secret schema), served from the one shared
	// folder so the viewer and the editor can never drift. Reachable at /m/shared/… under this router.
	if (sharedDir) mobile.use('/shared', express.static(sharedDir, { setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache') }));
	// The app shell (index.html, app.js, sw.js, manifest, the reader, the vendored primitives).
	if (mobileDir) {
		// Serve the service worker with the app version injected, so its cache name changes every release and an
		// installed PWA picks up an updated (or security-fixed) shell at once rather than a load later. Declared BEFORE
		// the static mount so it wins over the raw file; no-store so the worker file itself is always revalidated.
		// A content hash of the shipped shell, folded into the cache version below. The app version alone busts the
		// cache only on a version bump, so a release that edits a shell asset WITHOUT bumping the version would ship a
		// byte-identical worker and an installed PWA would keep serving the stale (possibly security-fixed) shell. The
		// browser re-installs the worker whenever its served bytes change, and folding this fingerprint in makes those
		// bytes change whenever ANY shell file does. Hash the whole mobile directory (index, scripts, styles, icons,
		// vendored primitives) plus the shared typed-secret schema the viewer caches. Computed once at startup and
		// stable for identical files, so an ordinary restart never forces a needless re-install.
		const shellFingerprint = (() => {
			try {
				const fs = require('fs'); const crypto = require('crypto');
				const h = crypto.createHash('sha256');
				const walk = (dir, match) => { for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name < b.name ? -1 : 1)) { const p = path.join(dir, e.name); if (e.isDirectory()) walk(p, match); else if (e.isFile() && (!match || match(p))) { h.update(e.name); h.update(fs.readFileSync(p)); } } };
				walk(mobileDir);
				// Hash the WHOLE shared directory, not just one file: the viewer precaches several shared modules (the
				// typed-secret schema AND the safe-text escaper), and a change to any of them must bust the installed
				// cache. Reusing walk() means a shared file added to the shell later is covered automatically.
				if (sharedDir) { try { walk(sharedDir); } catch (_) {} }
				// The theme model and palette live in the conventional css/ and js/ folders (so they are not scattered),
				// but the mobile page loads them from there and precaches them. Fold their bytes in too, or editing only
				// the theme would not change the served worker and an installed viewer could keep the old one. Reuse
				// walk() with a filter so this adds no new synchronous call site (the watchdog counts those).
				const publicDir = path.join(__dirname, 'public');
				walk(path.join(publicDir, 'css'), (p) => path.basename(p) === 'theme.css');
				walk(path.join(publicDir, 'js'), (p) => path.basename(p) === 'theme.js');
				return h.digest('hex').slice(0, 12);
			} catch (_) { return null; }
		})();
		// Fold the BRAND into the version too: `config` and `manifest.webmanifest` are precached by the worker but are
		// route outputs derived from Brand.name (not files under mobileDir), so the file fingerprint alone would not bust
		// the cache if the product were renamed. A short brand tag ensures a rebrand re-installs the worker.
		const brandTag = (() => { try { return require('crypto').createHash('sha256').update(String(Brand.name)).digest('hex').slice(0, 8); } catch (_) { return ''; } })();
		const swVersion = (() => { try { const v = 'v-' + String(require('../../package.json').version || 'dev'); const base = shellFingerprint ? v + '-' + shellFingerprint : v; return brandTag ? base + '-' + brandTag : base; } catch (_) { return shellFingerprint ? 'dev-' + shellFingerprint : 'dev'; } })();
		let swBody = null; try { swBody = require('fs').readFileSync(path.join(mobileDir, 'sw.js'), 'utf8'); } catch (_) {}
		// Register the injecting route ONLY when the file was actually read: otherwise a transient boot-time read
		// failure would leave this route serving a permanent 404 and mask the good on-disk sw.js (disabling the service
		// worker until restart) — falling through to express.static is the safe degrade. Keep "use strict" the FIRST
		// statement so the injected line does not demote the worker's own directive to a no-op (sloppy mode).
		if (swBody != null) mobile.get('/sw.js', (req, res) => { res.type('application/javascript'); res.setHeader('Cache-Control', 'no-store'); res.send('"use strict";self.__SHELL_VERSION=' + JSON.stringify(swVersion) + ';\n' + swBody); });
		// The app shell files carry no vault data, so they may be stored and revalidated (the service worker is the
		// offline cache; this only spares repeated full downloads on an online load). Data routes above stay no-store.
		mobile.use(express.static(mobileDir, { index: 'index.html', extensions: ['html'], setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache') }));
		mobile.get(/^\/(?:$|[^.]*$)/, (req, res) => res.sendFile(path.join(mobileDir, 'index.html'), { dotfiles: 'allow' })); // SPA fallback; dotfiles:'allow' so a dot-directory install path never 404s the shell
	}
	return mobile;
}

module.exports = { buildRouter };
