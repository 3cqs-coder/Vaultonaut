'use strict';
// lib/test/routeguards.js — pins input-hardening and network-exposure guards on the web routes so they cannot
// silently regress:
//   • Reading host files INTO a vault, or writing a rebuilt/unpacked vault OUT to a host folder, names a path on
//     this computer's disk. Like reveal and start-at-login, those are loopback-only — a network caller must never
//     make this machine read from or write to an arbitrary path (an arbitrary-file-read / drop-file lever). The
//     four routes that do this must refuse on an exposed bind. (Static guard: an exposed-bind end-to-end test needs
//     TLS + a login and would be flaky; a source guard is the right, cheap level, matching the other drift tests.)
//   • An explicit mount cache mode is validated against the engine's allowlist, not forwarded blindly.
//   • A non-numeric emergency grace period falls back to the default instead of persisting NaN.
//
// Run:  node lib/test/routeguards.js

const fs = require('fs');
const path = require('path');
const vdisk = require('../index');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const read = (p) => fs.readFileSync(p, 'utf8');

async function main() {
	// 1. The host-filesystem routes refuse on an exposed bind, via the shared helper.
	const server = read(path.join(__dirname, '..', 'webserver', 'index.js'));
	ok('the server defines refuseHostFsIfExposed', /const refuseHostFsIfExposed\s*=/.test(server));
	// For each route, isolate its handler body and assert it calls the guard.
	const bodyOf = (route, span = 400) => { const at = server.indexOf("'" + route + "'"); return at >= 0 ? server.slice(at, at + span) : ''; };
	for (const route of ['/api/import', '/api/import-files', '/api/reconstruct', '/api/unpack', '/api/shards-inspect', '/api/shards-repair', '/api/verify-backup', '/api/disperse', '/api/restore', '/api/pack', '/api/vault-anonymize']) {
		ok('route ' + route + ' refuses host-filesystem access on an exposed bind', /refuseHostFsIfExposed\(/.test(bodyOf(route)));
	}
	// /api/backup writes to EITHER a local folder (an arbitrary host write) or an owner-configured "sftp:<id>" remote.
	// It must refuse the host-fs case on an exposed bind while still allowing the remote case, so pin BOTH: the guard is
	// present in the handler AND it is gated on the destination not being an sftp target (never a blanket refusal that
	// would also block a legitimate off-site backup over the network).
	ok('route /api/backup refuses a local-folder destination on an exposed bind but allows an sftp: remote',
		/startsWith\('sftp:'\)[\s\S]{0,8}refuseHostFsIfExposed\(/.test(bodyOf('/api/backup', 800)));
	// 1b. Copying/serving a vault's ciphertext (and its wrapped key slots) off-machine, or listing its snapshots,
	// must require a credential that opens the vault on an exposed bind — else a network caller could exfiltrate
	// the key slots for an offline password attack. Pin the vault-read gate on each such route.
	for (const route of ['/api/mirror-set', '/api/mirror-sync', '/api/serve-start', '/api/serve-info', '/api/disperse', '/api/backup', '/api/pack']) {
		ok('route ' + route + ' requires a vault credential when exposed', /requireVaultReadIfExposed\(/.test(bodyOf(route, 800)));
	}
	// 1b-2. Two on-demand reads must not hand a secret to a network caller who only holds the web-login session. The
	// served vault's login/password/connection code is fetched from /api/serve-info (covered above by the vault-read
	// gate), and the relay hub's status carries the invite-code token — which must be withheld on an exposed bind, since
	// the hub can only be started or stopped from loopback. Pin that relay-hub-status strips the token when exposed.
	ok('route /api/relay-hub-status withholds the hub token on an exposed bind', /isExposed\(\) && info\.token != null[\s\S]{0,20}delete info\.token/.test(bodyOf('/api/relay-hub-status', 800)));
	// 1b-3. A mount point and a cache folder are caller-named host paths (the mount location and the plaintext scratch
	// cache). The browser never sends them; refuse them on an exposed bind so a network request cannot steer this
	// computer's mount point or plaintext cache onto an arbitrary host path.
	ok('route /api/mount refuses a caller-supplied mount point or cache folder on an exposed bind', /if \(isExposed\(\) && \(mountpoint \|\| cacheDir\)\) throw/.test(bodyOf('/api/mount', 900)));
	// 1c. Introducing a caller-supplied OUTBOUND destination (a cloud remote, an off-site backup host) must be
	// refused on an exposed bind, so a network request cannot make this machine connect to an arbitrary address.
	for (const route of ['/api/cloud-remote', '/api/sftp-dest']) {
		ok('route ' + route + ' refuses a caller-supplied outbound destination when exposed', /refuseOutboundIfExposed\(/.test(bodyOf(route)));
	}
	// 1d. Opening a location in the file manager is loopback-only (it drives the host's opener).
	ok('route /api/reveal refuses to open a location when exposed', /if \(isExposed\(\)\) throw/.test(bodyOf('/api/reveal')));
	// 1d-0. Printing the Recovery Kit opens the HOST's real browser — a this-computer-only action, like reveal. It must
	// refuse on an exposed bind so a network caller cannot make the host machine spawn a browser. And the kit view
	// itself (which can show a one-time recovery key) must not be served at all on an exposed bind: answer 404 so a
	// remote caller holding a leaked token cannot render it. Both are loopback/desktop-only features.
	ok('route /api/recovery-kit-open refuses to open the host browser when exposed', /refuseHostFsIfExposed\(/.test(bodyOf('/api/recovery-kit-open')));
	ok('route /api/open-releases refuses to open the host browser when exposed', /refuseHostFsIfExposed\(/.test(bodyOf('/api/open-releases')));
	ok('route /kit-view is not served on an exposed bind (404)', /app\.get\('\/kit-view',[\s\S]{0,120}if \(isExposed\(\)\) return res\.status\(404\)/.test(server));
	// 1d-1. The routes that open the host's real browser must ALSO gate on isDesktopApp(), so the BACKEND enforces that
	// only the desktop app spawns a browser — a standalone loopback caller is answered {opened:false} and opens the
	// link itself. Pinning this keeps the contract in the backend rather than trusting the client to only call it in the
	// desktop app. (open-releases -> the releases page; recovery-kit-open -> the kit; mobile-start -> the in-app viewer.)
	ok('route /api/open-releases gates opening the host browser on isDesktopApp()', /!Common\.isDesktopApp\(\)\) return \{ opened: false \}/.test(bodyOf('/api/open-releases', 700)));
	ok('route /api/recovery-kit-open gates opening the host browser on isDesktopApp()', /!Common\.isDesktopApp\(\)\) return \{ opened: false \}/.test(bodyOf('/api/recovery-kit-open', 1000)));
	// The desktop app shows the low-residue viewer IN its own WebView window (out.inApp -> the client navigates this
	// window to /m/, with the viewer's Back control returning to the vault list), NOT by spawning the user's external
	// browser. Pin both halves: the gate sets inApp, and the mobile-start handler never opens an external browser for
	// the viewer — so a future edit cannot quietly send the user back out to a separate browser window.
	ok('route /api/mobile-start shows the viewer in the desktop app window, not an external browser', /local && Common\.isDesktopApp\(\) && !isExposed\(\)\) out\.inApp = true/.test(bodyOf('/api/mobile-start', 1600)) && !/openExternal\([^)]*\/m\//.test(bodyOf('/api/mobile-start', 1600)));

	// 1d-2. Unmounting (locking) a vault must also END any phone/in-app viewer session serving it — otherwise the
	// mobile session keeps serving that vault's ciphertext, and holding its in-memory key, after the user locked it.
	ok('route /api/unmount ends the vault\'s mobile sessions', /Mobile\.stopByVaultPath\(/.test(bodyOf('/api/unmount', 500)));

	// 1d-3. The cooperative stop channel must run the SAME graceful drain-and-lock as a signal (gracefulExit), so a
	// Windows headless service — which cannot catch a stop signal — still flushes writes and locks vaults on stop.
	// It responds first, then gracefulExits on the next tick so the reply reaches the caller before teardown.
	ok('route /api/service-stop triggers a graceful drain-and-lock shutdown', /ProcRegistry\.gracefulExit\(0\)/.test(bodyOf('/api/service-stop', 400)));

	// 1d-4. The shutdown drain must not be aborted by a DIFFERENT stop signal arriving mid-flush — a closing terminal's
	// SIGHUP alongside a service manager's SIGTERM is a normal multi-source teardown, not the impatient double Ctrl+C
	// the force-exit is for. Only a REPEAT of the SAME signal forces an immediate exit. Behaviorally hard to exercise
	// without killing this process (the force path calls process.exit), so pin the mechanism at the source.
	const prSrc = fs.readFileSync(path.join(__dirname, '..', 'ops', 'ProcRegistry.js'), 'utf8');
	ok('gracefulExit forces an exit only on a REPEAT of the same stop signal', /if \(sig && sig === shutdownSignal\)/.test(prSrc) && /shutdownSignal = sig \|\| null/.test(prSrc));
	ok('the signal handlers pass which signal fired to gracefulExit', /process\.on\(sig, \(\) => gracefulExit\(0, sig\)\)/.test(prSrc));

	// 1f. The web-auth choke points. These live in closures inside start() (not exported), so — like the exposed-bind
	// guards above — a source check is the right, non-flaky level: a live test would need TLS + a real login. They pin
	// the CSRF defense (a custom header no cross-origin page can set), the DNS-rebinding defense (loopback Host on the
	// default bind), the login gate (401 an API request / redirect a page when unauthenticated), and that a rotated
	// signing secret takes effect at once (the 1-second auth cache is dropped on logout and on setting the password).
	// The header name/value are single-sourced in Common (so the CLI sender and this checker can never drift); pin
	// the pair here so a rename stays deliberate, and confirm the guard reads them via the shared constants and 403s.
	const Common = require('../Common');
	ok('the anti-CSRF header pair is the single-sourced Common constant', Common.OWNER_CSRF_HEADER === 'x-vdisk' && Common.OWNER_CSRF_VALUE === '1');
	ok('the API guard requires the anti-CSRF custom header via the shared constant', /req\.get\(Common\.OWNER_CSRF_HEADER\) !== Common\.OWNER_CSRF_VALUE[\s\S]{0,40}status\(403\)/.test(server));
	ok('the API guard blocks DNS-rebinding with a loopback Host check on the default bind', /isLoopbackAddr\(host\) && host !== bindAddr\)[\s\S]{0,30}status\(403\)/.test(server));
	// SEC-27 (served-UI lockdown): the running UI is served over HTTP from the backend, so its Content-Security-Policy
	// and hardening headers come from the response — NOT from the Tauri asset protocol. Pin that the page sends a strict
	// CSP whose script-src is 'self' with NO 'unsafe-inline' (so an injected inline script cannot run), locks the frame
	// (X-Frame-Options: DENY / frame-ancestors 'none'), and sends the nosniff + referrer hardening set. A silent
	// weakening here would reopen the exact DOM/script-injection surface the WebView lockdown is meant to close.
	const csp = (server.match(/Content-Security-Policy',\s*"([^"]*default-src 'self'[^"]*)"/) || [])[1] || '';
	ok('the served UI sends a strict CSP (script-src self, no unsafe-inline; object/base/frame-ancestors locked)',
		/script-src 'self'(?![^;]*unsafe-inline)/.test(csp) && /object-src 'none'/.test(csp) && /base-uri 'none'/.test(csp) && /frame-ancestors 'none'/.test(csp));
	ok('the served UI sends the hardening header set (nosniff, frame DENY, no-referrer)',
		/X-Content-Type-Options', 'nosniff'/.test(server) && /X-Frame-Options', 'DENY'/.test(server) && /Referrer-Policy', 'no-referrer'/.test(server));
	ok('the login gate 401s an unauthenticated API request and redirects a page', /req\.path\.startsWith\('\/api'\)[\s\S]{0,60}status\(401\)[\s\S]{0,120}redirect\('\/login'\)/.test(server));
	// The login gate FAILS CLOSED on an exposed bind with no password: startup refuses to bind exposed without one, so
	// the only way to reach "exposed + no password" is clearing the password while an exposed server runs. The gate
	// must refuse (503) rather than wave requests through — otherwise clearing the password at runtime would drop auth
	// for the whole network. The loopback default still waves through with next().
	ok('the login gate fails closed on an exposed bind with no password (does not wave through)', /if \(!a\.enabled\)[\s\S]{0,700}if \(isExposed\(\)\)[\s\S]{0,400}status\(503\)[\s\S]{0,400}return next\(\)/.test(server));
	ok('logout drops the auth cache so a revoked secret cannot validate a stolen cookie', /rotateUiSecret\(\)[\s\S]{0,60}invalidateUiAuthCache\(\)/.test(server));
	ok('setting the web password drops the auth cache at once', /setUiPassword\([\s\S]{0,60}invalidateUiAuthCache\(\)/.test(server));
	// SEC-03 least-privilege WIRING. The token model (tokenscopes.js) and the route→scope table (routecoverage.js) are
	// each tested in isolation, but nothing pinned that they are actually CONNECTED in the request path: a bearer token
	// that verifies must, on an /api path, have its SCOPE checked against the route's required scope and be refused with
	// 403 when it falls short. Without this a refactor could drop the scope block and let `tok && tok.ok` wave every
	// valid token through as full access again — silently restoring the pre-SEC-03 "any valid token = admin," so a leaked
	// read-scoped token could write or administer over an exposed bind. Pin both halves of the live wiring at the source.
	ok('a verified bearer token has its scope checked against the route on an /api path', /resolveApiToken\([\s\S]{0,200}req\.path\.startsWith\('\/api'\)[\s\S]{0,120}RouteScopes\.requiredScope\(req\.method, req\.path\)/.test(server));
	ok('a bearer token whose scope is below the route is refused with 403', /!RouteScopes\.scopeAllows\(tok\.scope, need\)\) return res\.status\(403\)/.test(server));

	// 1f-2. Whole-server sweep: EVERY state-mutating route (POST/PUT/DELETE) must sit under `/api` — where the single
	// `app.use('/api', …)` auth+CSRF middleware gates it — OR be an explicitly public endpoint (the login itself). A
	// route registered outside `/api`, or a `/api` route registered BEFORE the guard installs, would silently lose
	// authentication and CSRF protection, and the whole exposed-serve threat model rests on that one middleware. This
	// catches a future route added in the wrong place.
	{
		const guardAt = server.indexOf("app.use('/api',");
		ok('the /api auth+CSRF middleware is present', guardAt >= 0);
		// /login must be reachable before authentication; the four /__shell-* window-coordination routes sit outside /api
		// because the desktop shell cannot do the web login — they carry their own protections instead (socket-level
		// loopback 404 + a required custom x-vaultonaut-shell header that forces a CSRF-blocking preflight), asserted
		// positively below, and their only surface is window focus/ownership (no vault data, nothing persisted).
		const PUBLIC = new Set(['/login', '/__shell-claim', '/__shell-heartbeat', '/__shell-focus', '/__shell-release']);
		const bad = [];
		for (const m of server.matchAll(/app\.(?:post|put|delete)\('(\/[^']*)'/g)) {
			const route = m[1], at = m.index;
			if (PUBLIC.has(route)) continue;
			if (!route.startsWith('/api/')) { bad.push(route + ' (not under /api and not public)'); continue; }
			if (at < guardAt) bad.push(route + ' (registered before the /api guard)');
		}
		// The sweep above only sees STRING-literal paths. A mutating route defined with a REGEX path — `app.post(/re/, …)`
		// — is invisible to it and, if added outside `/api`, would silently bypass the auth+CSRF guard. Catch those too:
		// the character after `(` is `/` for a regex literal but `'` for a string, so this matches only regex-path routes.
		// Each must contain a marker from the PUBLIC-regex allowlist (today only the independently-throttled send-link redeem).
		const PUBLIC_REGEX = ['redeem'];
		for (const m of server.matchAll(/app\.(?:post|put|delete)\((\/[^\n]{0,60})/g)) {
			if (!PUBLIC_REGEX.some((p) => m[1].includes(p))) bad.push('regex-path mutating route (' + m[1].slice(0, 40) + '…) not on the public allowlist');
		}
		ok('every mutating route (string- or regex-path) is under the /api auth+CSRF guard or explicitly public', bad.length === 0);
		if (bad.length) for (const b of bad) console.log('        ' + b);
	}
	// Enrolling a passwordless sign-in must require the current password (a session alone cannot plant a backdoor).
	ok('web-auth: enrolling a WebAuthn credential requires the current password', /async function addUiWebauthn\([\s\S]{0,900}verifyPassword\(String\(password/.test(read(path.join(__dirname, '..', 'vault', 'Vault.js'))));

	// 1e. Start-at-login installs a system login service on THIS machine, so it is loopback-only — a network caller
	// must never register one. When the caller asks for a network-reachable bind, a web password must already be set
	// (an exposed interface always requires a login), mirroring the live `ui --bind` refusal. And setting the web
	// password from the app must re-issue the current session's cookie, because rotating the signing secret
	// invalidates it; without that the caller would be bounced to the login screen mid-flow. These pin that a future
	// edit cannot quietly let a remote caller install autostart, expose an interface with no login, or break the
	// set-password flow.
	ok('route /api/autostart-install refuses to install over a network connection', /if \(isExposed\(\)\) throw/.test(bodyOf('/api/autostart-install', 1500)));
	ok('route /api/autostart-install requires a web password for a network bind', /getUiAuth\(\)\)\.enabled/.test(bodyOf('/api/autostart-install', 1500)));
	ok('route /api/web-password-set re-issues the session cookie after setting the password', /setUiPassword\(/.test(bodyOf('/api/web-password-set', 1536)) && /setCookieHeader\(/.test(bodyOf('/api/web-password-set', 1536)));
	// Changing an EXISTING web password requires the current one (defense against a hijacked session locking the owner out).
	ok('route /api/web-password-set requires the current password to change an existing one', /cur\.enabled\s*&&\s*!\(await UiAuth\.verifyPassword\(String\(body\.currentPassword/.test(bodyOf('/api/web-password-set', 1024)));

	// The per-IP login lockout exempts a genuine cross-site browser submission ONLY on loopback (so a malicious page
	// the user opens cannot lock them out of their own 127.0.0.1 UI). On an EXPOSED bind that exemption would be a
	// brute-force hole — a script can just claim `Sec-Fetch-Site: cross-site` to dodge the lockout — so a failed attempt
	// must count regardless of the header. Pin that the count is gated on `exposed || !crossSiteBrowser`, never the raw
	// header alone, so the exposed-bind bypass cannot silently return.
	ok('the login lockout counts every failure on an exposed bind (cross-site exemption is loopback-only)', /if \(isExposed\(\) || !crossSiteBrowser\) loginFails\.fail\(/.test(server));

	// 1e-2. Setting up who inherits a vault, and where the recovery backstop sends its shares, is standing config that
	// steers a future read of the vault's contents but takes NO vault credential — unlike arming, which requires the
	// vault's RW password. On an exposed bind a caller holding only the web password could otherwise redirect the
	// inheritance to a beneficiary or backstop they control, or silently drop the owner's grants. So every emergency
	// SETUP mutation must refuse on an exposed bind, while check-in and status stay open (the owner proves liveness and
	// reads state from a phone on the same network). Same source-guard level as the other exposed-bind pins.
	ok('the server defines refuseEmergencyConfigIfExposed', /const refuseEmergencyConfigIfExposed\s*=/.test(server));
	for (const route of ['/api/emergency-enroll', '/api/emergency-add-contact', '/api/emergency-remove-contact', '/api/emergency-backstop-set', '/api/emergency-backstop-clear', '/api/emergency-disarm']) {
		ok('route ' + route + ' refuses emergency setup on an exposed bind', /refuseEmergencyConfigIfExposed\(/.test(bodyOf(route)));
	}
	// Check-in and status must NOT be gated — an owner still proves liveness and reads state from another device.
	// Isolate just this route's own registration (up to the NEXT app.post) so an adjacent guarded route can't bleed in.
	const routeLine = (route) => { const b = bodyOf(route, 600); const next = b.indexOf('app.post(', 1); return next > 0 ? b.slice(0, next) : b; };
	ok('route /api/emergency-checkin stays reachable when exposed (no config gate)', !/refuseEmergencyConfigIfExposed\(/.test(routeLine('/api/emergency-checkin')));
	ok('route /api/emergency-status stays reachable when exposed (no config gate)', !/refuseEmergencyConfigIfExposed\(/.test(routeLine('/api/emergency-status')));

	// 1e-3. Notification config is local-only: the webhook URL can carry a token, so reading it back or repointing it
	// over a network bind would leak it or hijack where a person's critical alerts go. All three notify routes must
	// refuse on an exposed bind (they use a plain `if (isExposed()) throw`, like /api/reveal and autostart-install).
	for (const route of ['/api/notify-get', '/api/notify-set', '/api/notify-test']) {
		ok('route ' + route + ' refuses notification config over a network bind', /if \(isExposed\(\)\) throw/.test(bodyOf(route, 600)));
	}
	// 1e-4. Owner recovery (team vaults) is credential-gated by design — setup needs the owner password, a trustee share
	// needs the trustee's private key, and reconstruction needs a quorum of shares plus a new password — so no extra
	// exposed-bind gate is required. Pin the SHAPE contract instead: each route delegates to its matching Vault
	// function, and recovery-share returns `{ share: … }` (a null share for a non-trustee, NOT a throw) — the contract
	// the client's "not a trustee" message depends on.
	ok('owner-recovery-setup delegates to Vault.setupOwnerRecovery', /Vault\.setupOwnerRecovery\(/.test(bodyOf('/api/owner-recovery-setup', 400)));
	ok('recovery-share delegates to Vault.getRecoveryShare and returns a { share } object (null for a non-trustee)', /Vault\.getRecoveryShare\(/.test(bodyOf('/api/recovery-share', 400)) && /return \{ share:/.test(bodyOf('/api/recovery-share', 400)));
	ok('owner-recover delegates to Vault.recoverOwner', /Vault\.recoverOwner\(/.test(bodyOf('/api/owner-recover', 400)));

	// 1g. The desktop readiness probe (/__ready) lets the packaged shell confirm the responding server is the backend
	// it just started (not a foreign process squatting the loopback port) before it navigates the trusted window. It
	// must be: registered ONLY when a per-launch token was passed (inert for the headless service), reachable BEFORE
	// the login gate (the shell checks it before any login), served ONLY to a loopback peer (never on a network bind),
	// and it echoes the token. Same source-guard level as the other web-auth pins (a live check needs a full launch).
	ok('the /__ready probe is registered only when a launch token is provided', /if \(readyToken\) \{[\s\S]{0,200}app\.get\('\/__ready'/.test(server));
	ok('the /__ready probe is loopback-only and echoes the token', /app\.get\('\/__ready'[\s\S]{0,220}isLoopbackAddr\(\(req\.socket[\s\S]{0,120}\.end\(String\(readyToken\)\)/.test(server));
	ok('the /__ready probe is registered before the login gate (reachable pre-auth)', server.indexOf("'/__ready'") >= 0 && server.indexOf("'/__ready'") < server.indexOf('Login gate.'));
	// 1g-2. The four /__shell-* window-coordination routes are on the PUBLIC allowlist above (outside /api, because the
	// shell cannot do the web login). That exemption is only safe because each handler carries BOTH of its own guards:
	// it 404s a non-loopback peer at the socket level (no remote caller can reach it), AND it requires a non-empty custom
	// x-vaultonaut-shell header (400 without it), which forces a CORS preflight the server never answers — so a malicious
	// local web page cannot drive it with a simple cross-origin POST. Assert both, positively, for every one of the four,
	// so the allowlist entry can never silently become an unguarded mutating route.
	for (const r of ['/__shell-claim', '/__shell-heartbeat', '/__shell-focus', '/__shell-release']) {
		// Capture the whole handler body: from `app.post('<route>'` up to its own close, which is a single-tab `});`
		// (inner statements are indented deeper, so this uniquely ends at the handler, not at a nested block).
		const re = new RegExp("app\\.post\\('" + r + "'[\\s\\S]*?\\n\\t\\}\\);");
		const body = (server.match(re) || [''])[0];
		ok('route ' + r + ' 404s a non-loopback peer at the socket level', /isLoopbackAddr\(\(req\.socket && req\.socket\.remoteAddress\)[\s\S]{0,40}status\(404\)/.test(body));
		ok('route ' + r + ' requires the custom x-vaultonaut-shell header (CSRF-safe preflight)', /shellTokenOf\(req\)/.test(body) && /status\(400\)/.test(body));
	}
	// 1h. The mount-count probe (/__mounted) tells the desktop shell how many vaults are open, so a close can confirm
	// before it locks and unmounts them. It reveals a real count, so unlike /__ready it must be TOKEN-GATED (only the
	// shell that holds the per-launch token can read it), not just loopback-scoped — otherwise any local process could
	// poll how many vaults are open. It must also be: gated inside the same `if (readyToken)` block (inert headless),
	// loopback-only, reachable pre-auth, and sourced from the same active-mounts list the interface uses.
	ok('the /__mounted probe is registered only when a launch token is provided', /if \(readyToken\) \{[\s\S]{0,1400}app\.get\('\/__mounted'/.test(server));
	ok('the /__mounted probe is loopback-only', /app\.get\('\/__mounted'[\s\S]{0,200}isLoopbackAddr\(\(req\.socket/.test(server));
	ok('the /__mounted probe is token-gated (404 unless the header matches the launch token)', /app\.get\('\/__mounted'[\s\S]{0,320}x-vaultonaut-token'\] \|\| ''\) !== String\(readyToken\)\) \{ res\.status\(404\)/.test(server));
	ok('the /__mounted probe reports the count from the shared active-mounts list', /app\.get\('\/__mounted'[\s\S]{0,900}Vault\.listMounts\(\)/.test(server));
	// Fail-safe: a slow or failed state read must NOT report zero. Zero is a definite count the shell would act on by
	// closing WITHOUT confirming, silently tearing down open vaults; on any error the endpoint must send a non-numeric
	// count so the shell reads "unknown" and confirms to be safe. Pin that the catch path sends mounted:null (not 0).
	ok('the /__mounted probe sends a non-numeric count on error, never zero (fail-safe to confirm)', /app\.get\('\/__mounted'[\s\S]{0,1000}catch\s*\(_\)\s*\{[\s\S]{0,160}JSON\.stringify\(\{ mounted: null \}\)/.test(server) && !/catch\s*\(_\)\s*\{[\s\S]{0,120}mounted:\s*0/.test(server));
	ok('the /__mounted probe is registered before the login gate (reachable pre-auth)', server.indexOf("'/__mounted'") >= 0 && server.indexOf("'/__mounted'") < server.indexOf('Login gate.'));
	// 1i. The owner-identity proof (/__owner-check) lets the desktop app confirm the server answering the port is
	// genuinely this user's running instance BEFORE it shows that instance in its trusted window — closing the gap
	// where a stale pidfile with a reused process id, or any other process merely holding the port, could be shown as
	// the vault. Unlike /__ready (whose token is not a secret and is echoed), this proves possession WITHOUT echoing:
	// it must be gated on a loopback bind (the ownerToken exists only there), loopback-only, constant-time, and it must
	// answer 404 (never the token) on a mismatch. It is reachable pre-login (the app checks it before any login).
	ok('the /__owner-check probe exists and is gated on the loopback owner token', /if \(ownerToken\) \{[\s\S]{0,260}app\.get\('\/__owner-check'/.test(server));
	ok('the owner token is loopback-only and never generated on an exposed bind', /const ownerToken = exposed \? null : crypto\.randomBytes\(/.test(server));
	ok('the /__owner-check probe is loopback-only', /app\.get\('\/__owner-check'[\s\S]{0,220}isLoopbackAddr\(\(req\.socket/.test(server));
	ok('the /__owner-check probe compares in constant time and never echoes the token', /app\.get\('\/__owner-check'[\s\S]{0,420}crypto\.timingSafeEqual\(got, ownerTokenBuf\)[\s\S]{0,120}res\.status\(404\)/.test(server) && !/__owner-check'[\s\S]{0,400}\.end\(String\(ownerToken/.test(server));
	ok('the /__owner-check probe is registered before the login gate (reachable pre-auth)', server.indexOf("'/__owner-check'") >= 0 && server.indexOf("'/__owner-check'") < server.indexOf('Login gate.'));
	// The running service writes the owner token into its owner-only pidfile, so the app can read the expected value
	// and prove it against the server. Pin that the pidfile record carries the token.
	ok('the service pidfile advertises the owner token', /writeJsonAtomic\(servicePidFile, \{[^}]*token: ownerToken/.test(server));
	// The CLI ui command threads a --ready-token value through to the server (a bare flag is ignored).
	const cmds = read(path.join(__dirname, '..', 'cli', 'Commands.js'));
	// Each token is derived only from a string-valued flag (a bare flag is ignored), and both are threaded into the one
	// start() call. Checked as independent facts so interleaved comments between the decls and the call can't break them.
	ok('the ui command derives readyToken from a string --ready-token flag', /readyToken = \(typeof flags\['ready-token'\] === 'string' && flags\['ready-token'\]\)/.test(cmds));
	ok('the ui command derives shellToken from a string --shell-token flag', /shellToken = \(typeof flags\['shell-token'\] === 'string' && flags\['shell-token'\]\)/.test(cmds));
	ok('the ui command passes both readyToken and shellToken through to start()', /start\(port, \{[^}]*\breadyToken\b[^}]*\bshellToken\b[^}]*\}\)/.test(cmds));

	// 2. The mount cache mode is validated against the engine's allowlist rather than passed through blindly.
	const vault = read(path.join(__dirname, '..', 'vault', 'Vault.js'));
	ok('mount validates vfsCacheMode against the off/minimal/writes/full allowlist', /vfsCacheMode[\s\S]{0,120}\['off', 'minimal', 'writes', 'full'\]/.test(vault) || /\['off', 'minimal', 'writes', 'full'\]\.includes\(opts\.vfsCacheMode\)/.test(vault));

	// 2b. Defense in depth: the internal mount options (`_cred` skips key derivation, `_presentAs`/`_decoyRedirected`
	// drive the decoy redirect) are set only on trusted internal re-entry. The PUBLIC mount() must strip every
	// `_`-prefixed key so a caller can never inject `_cred` to bypass the KDF. Pin that the strip is present.
	ok('public mount() strips internal _-prefixed options before mounting', /function mount\(vaultDir, opts = \{\}\) \{[\s\S]{0,600}for \(const k of Object\.keys\(opts\)\) if \(k\[0\] !== '_'\)/.test(vault));

	// 3. A non-numeric emergency grace period falls back to the default (14 days), never persists NaN.
	const kp = vdisk.emergencyKeypair();
	await vdisk.emergencyEnroll({ contactPubKey: kp.publicKey, contactLabel: 'Test', inactivityDays: 30, graceDays: 'soon' });
	const st = await vdisk.getSettings();
	const graceMs = st.emergency && st.emergency.graceMs;
	ok('a non-numeric graceDays becomes the 14-day default, not NaN', Number.isFinite(graceMs) && graceMs === 14 * 86400000);
	// A valid number is still honored.
	await vdisk.emergencyEnroll({ contactPubKey: kp.publicKey, contactLabel: 'Test', inactivityDays: 30, graceDays: 7 });
	const st2 = await vdisk.getSettings();
	ok('a valid graceDays is honored', (st2.emergency && st2.emergency.graceMs) === 7 * 86400000);
	// Tidy the settings we wrote so the shared test data dir is left clean.
	try { await vdisk.emergencyDisarm(); } catch (_) {}

	// 4. Send-link routes: the recipient routes (/s and /shared) are the CAPABILITY themselves (the key is in the
	//    link), so they must sit BEFORE the login gate — otherwise setting a web password would silently break every
	//    shared link on an exposed bind. The CREATE endpoint (/api/send-create) must sit AFTER the gate (owner only),
	//    and the redeem route must be throttled against link-password guessing. Static ordering guard.
	const gateAt = server.indexOf("res.redirect('/login')"); // the UI login gate's redirect — everything after it is gated
	ok('the login gate is present (ordering anchor)', gateAt > 0);
	const sharedAt = server.indexOf("app.use('/shared'");
	const sRedeemAt = server.search(/\/\^\\\/s\\\/redeem/); // the /s/redeem route registration
	const sInfoAt = server.search(/\/\^\\\/s\\\/info/);
	const createAt = server.indexOf("'/api/send-create'");
	ok('the /shared mount is registered before the login gate', sharedAt > 0 && sharedAt < gateAt);
	ok('the /s/info and /s/redeem routes are registered before the login gate', sInfoAt > 0 && sInfoAt < gateAt && sRedeemAt > 0 && sRedeemAt < gateAt);
	ok('the /api/send-create route is registered after the login gate (owner only)', createAt > gateAt);
	ok('the /s/redeem route is throttled against link-password guessing', /sendFails\.blocked\(/.test(server) && /sendFails\.fail\(/.test(server));

	// 5. DECOY DENIABILITY on the lock/unmount follow-up. A duress (decoy) mount presents the REAL vault path, so the
	// post-unmount follow-up (recovery refresh + mirror sync) would touch the real vault on disk and sync it to its
	// remote purely because the decoy was opened — a deniability leak. Pin that unmount surfaces a `redirected` flag,
	// that both the single-unmount route and the shared afterLock skip the follow-up for a redirected vault, and that
	// "Lock all" cuts serving too (consistency with travel mode). Source-level, like the other web-auth pins — a live
	// decoy-mount-and-lock test needs the engine, a driver, and a paired decoy vault.
	// The redirected flag must come from the REAL decoy signal, recorded at mount from opts._presentAs (the decoy
	// redirect path), NOT from the always-present `backing` field — deriving it from backing marked every normal vault
	// as a decoy and skipped its self-heal + mirror follow-up on unmount (see unmountfollowup.js).
	ok('unmount derives redirected from the decoy flag, not the always-set backing', /decoy: !!opts\._presentAs/.test(vault) && /redirected: !!\(sk && sk\.decoy\)/.test(vault) && !/redirected: !!\(sk && sk\.backing\)/.test(vault));
	ok('lockAll and autoLockTick report which unmounted vaults were decoy redirects', /return \{ locked, busy, total: targets\.length, vaults, redirected \}/.test(vault) && /return \{ locked, vaults, redirected \}/.test(vault));
	ok('the single-unmount route skips the real-vault follow-up after a decoy unmount', /!r\.forced && !r\.redirected && r\.vault\) schedulePostUnmount/.test(server));
	ok('afterLock skips the recovery/mirror follow-up for a redirected (decoy) vault', /skipFollowUp = new Set\(redirected/.test(server) && /if \(!skipFollowUp\.has\(v\)\) schedulePostUnmount\(v\)/.test(server));
	ok('"Lock all" stops active serve sessions too (matches travel mode)', /\/api\/lock-all'[\s\S]{0,160}stopAllServing\(\)/.test(server));
	// 5b. The local NAME CACHE (the decrypted vault title remembered per machine for the list) must NEVER be seeded from
	// a DECOY (duress) mount: a decoy redirect presents the real vault's identity, so caching a name during it would
	// write one vault's name under the other's id and leak across the deniability boundary. The mount seeds the cache
	// only on a normal unlock, gated on the credential being present AND not a decoy redirect. Pin that exact gate so a
	// refactor cannot drop it. (Source guard — a live decoy-mount test needs a paired decoy vault and a driver.)
	ok('the mount seeds the local name cache only on a non-decoy unlock (never from a duress mount)', /if \(cred && !opts\._decoyRedirected && !opts\._presentAs\)[\s\S]{0,220}rememberVaultName\(/.test(vault));

	// 6. A LOCKED (unmounted) vault must never reveal its contents metadata — file count, total size, or note count —
	// anywhere in the UI. The frequent state poll (buildState) is the one place that would leak it by accident, the
	// moment someone adds "show vault size in the list". Its per-vault object carries only status flags; a live size is
	// fetched separately (Vault.vaultSize, which itself refuses when unmounted — see vaultsize.js). Pin that buildState's
	// output shape emits none of these keys, so the standing "locked vault reveals nothing about its contents" invariant
	// cannot silently regress. (Source-level: buildState needs the full engine + a mounted vault to exercise live.)
	{
		const bsAt = server.indexOf('async function buildState');
		const bsEnd = server.indexOf('\nasync function', bsAt + 1);
		const bs = bsAt >= 0 ? server.slice(bsAt, bsEnd > 0 ? bsEnd : bsAt + 6000) : '';
		ok('the buildState function was located for scanning', bs.length > 0);
		// Match each name only as an emitted object key (preceded by whitespace/brace/comma), so a substring like
		// cacheSizeMB never trips the size check.
		const leaked = ['fileCount', 'noteCount', 'fileList', 'contents', 'size', 'files'].filter(k => new RegExp('[\\s{,]' + k + '\\s*:').test(bs));
		ok('the state poll exposes no locked-vault contents metadata (no size/fileCount/noteCount/files keys)', leaked.length === 0);
		if (leaked.length) console.log('        leaked key(s): ' + leaked.join(', '));
	}

	// 5. The permanent-delete confirmation must check the typed name against what the UI actually shows — the friendly
	// title for an opaque vault (folder named by its id), not the opaque folder basename. When these disagreed, a user
	// who typed the visible name was told it "did not match" the opaque id and could never delete. Pin that the handler
	// derives the expected name from friendlyName (the same value the vault list shows), so this cannot regress.
	{
		const at = server.indexOf("'/api/secure-remove'");
		const body = at >= 0 ? server.slice(at, at + 900) : '';
		ok('the secure-remove handler was located', body.length > 0);
		ok('secure-remove matches the typed name against friendlyName (what the UI shows), not just the opaque folder', /Vault\.friendlyName\(/.test(body));
	}

	console.log('\n' + (failures ? failures + ' CHECK(S) FAILED' : 'ALL ROUTE-GUARD CHECKS PASSED'));
	process.exit(failures ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });
