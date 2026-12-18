'use strict';
// app.js — the browser client for the Vaultonaut UI. Vanilla JS, no build step.
// It calls the loopback JSON API, renders the vault list, and handles create,
// mount (with a password prompt), unmount, add, remove and reveal.

const $ = (sel) => document.querySelector(sel);

// Reflect a saved numeric setting into a preset <select> without disturbing a control the user is mid-change,
// and without silently mis-showing a value the select has no option for. If the saved value has no matching
// option (a power-user's custom number set outside these presets), fall back to `fallback` so the control never
// displays a wrong preset as if it were selected. Returns nothing; a missing element is a no-op.
function setSelect(sel, value, fallback) {
	const el = $(sel);
	if (!el || document.activeElement === el) return;
	const want = String(value == null ? fallback : value);
	const has = Array.prototype.some.call(el.options, (o) => o.value === want);
	el.value = has ? want : String(fallback);
}

// The product name, supplied by the server (see Brand.js) so the client never hardcodes it.
// The product name comes from a data attribute the server renders (see Brand.js), read without any
// inline script so the strict CSP (script-src 'self') is never violated.
const APP_NAME = (document.body && document.body.dataset.appName) || 'Vaultonaut';
const APP_CLI = (document.body && document.body.dataset.cli) || 'vdisk'; // the command name, for accurate "run this" hints

// Every API call carries the X-Vdisk header. Cross-origin pages cannot set it
// without a CORS preflight the server refuses, so this blocks CSRF.
// `opts.timeoutMs` bounds a specific call (the state poll uses it). Without a bound, a server that accepts the
// connection but stops answering would leave refresh() waiting forever and every later poll skipped, so the page
// would look frozen with no error. Mutations with no explicit bound keep their previous unlimited behavior, so a
// legitimately slow backup or create is never cut off by a blanket client-side deadline.
const api = async (path, body, opts = {}) => {
	const req = { headers: { 'X-Vdisk': '1' } };
	if (body) { req.method = 'POST'; req.headers['Content-Type'] = 'application/json'; req.body = JSON.stringify(body); }
	let timer = null, aborted = false;
	if (opts.timeoutMs > 0 && typeof AbortController === 'function') {
		const ctrl = new AbortController();
		req.signal = ctrl.signal;
		timer = setTimeout(() => { aborted = true; try { ctrl.abort(); } catch (_) {} }, opts.timeoutMs);
	}
	let res;
	try { res = await fetch(path, req); }
	catch (e) {
		if (timer) clearTimeout(timer);
		if (aborted) throw new Error('The app did not respond in time. It may be busy or restarting — try again.');
		throw e;
	}
	let data;
	try { data = await res.json(); }
	catch (_) {
		if (aborted) { if (timer) clearTimeout(timer); throw new Error('The app did not respond in time. It may be busy or restarting — try again.'); }
		data = { ok: false, error: 'Bad response' };
	}
	if (timer) clearTimeout(timer);
	if (data && data.login) { location.href = '/login'; throw new Error('Session expired'); } // signed-out — back to the login page
	if (!data.ok) {
		if (data.passwordRequired && body && body.path && !body.password) return retryWithVaultPassword(path, body, api); // exposed-mode copy/serve op: ask for the vault password and retry
		throw Object.assign(new Error(data.error || 'Something went wrong — please try again.'), { install: data.install, locked: data.locked, holder: data.holder, flushing: data.flushing, busy: data.busy });
	}
	return data;
};

// Upload a file's raw bytes to an API endpoint (metadata rides in the query string). Same X-Vdisk CSRF header as
// api(); the octet-stream content-type keeps the file out of the JSON body parser and preserves binary (a .1pux ZIP).
const apiUpload = async (path, bytes, query) => {
	const qs = new URLSearchParams(query || {}).toString();
	const res = await fetch(path + (qs ? '?' + qs : ''), { method: 'POST', headers: { 'X-Vdisk': '1', 'Content-Type': 'application/octet-stream' }, body: bytes });
	const data = await res.json().catch(() => ({ ok: false, error: 'Bad response' }));
	if (data && data.login) { location.href = '/login'; throw new Error('Session expired'); }
	if (!data.ok) throw new Error(data.error || 'Something went wrong — please try again.');
	return data;
};

// When a copy/serve operation on a network-exposed interface needs the vault password (the server answers
// passwordRequired), ask for it once and retry the same request with it added. Kept out of the everyday flow: it is
// requested only when the server actually requires it, never on the loopback default where these ops need no password.
async function retryWithVaultPassword(path, body, call) {
	const password = await uiConfirm({ title: 'Vault password needed', message: 'Doing this over a network connection needs this vault’s password, to confirm you can open it.', confirmLabel: 'Continue', requirePassword: true });
	if (!password) throw new Error('Canceled — no password entered.');
	return call(path, { ...body, password });
}

// Like api(), but for a streaming (newline-delimited JSON) endpoint that reports progress. onProgress
// receives { percent, label } as the operation runs; the resolved value is the final result. Same
// X-Vdisk CSRF header as api(). Realtime, single request, no dependency.
const apiStream = async (path, body, onProgress, opts) => {
	const res = await fetch(path, { method: 'POST', headers: { 'X-Vdisk': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}), signal: opts && opts.signal });
	if (!res.ok || !res.body) { // a non-streaming error response (e.g. blocked/forbidden) — surface it
		let msg = 'Something went wrong — please try again. (Error ' + res.status + ')'; // fallback only when the server sent no curated message; keep the code for support
		try { const j = await res.json(); if (j && j.login) { location.href = '/login'; throw new Error('Session expired'); } if (j && j.error) msg = j.error; } catch (_) {}
		throw new Error(msg);
	}
	const reader = res.body.getReader();
	const dec = new TextDecoder();
	let buf = '', result = null, sawDone = false;
	for (;;) {
		const { value, done } = await reader.read();
		if (value) buf += dec.decode(value, { stream: true });
		let nl;
		while ((nl = buf.indexOf('\n')) >= 0) {
			const line = buf.slice(0, nl).trim(); buf = buf.slice(nl + 1);
			if (!line) continue;
			let msg; try { msg = JSON.parse(line); } catch (_) { continue; }
			if (msg.error) { if (msg.passwordRequired && body && body.path && !body.password) return retryWithVaultPassword(path, body, (p, b) => apiStream(p, b, onProgress, opts)); const err = new Error(msg.error); err.clash = !!msg.clash; throw err; }
			if (msg.done) { result = msg.result; sawDone = true; }
			else if (msg.progress && onProgress) onProgress(msg.progress);
		}
		if (done) break;
	}
	// If the stream ended without a terminating result (server restart, a worker crash, or a dropped
	// connection mid-operation), fail with a clear, actionable message instead of returning null and letting
	// every caller throw a bare "Cannot read properties of null".
	if (!sawDone) throw new Error('The operation was interrupted before it finished. Make sure ' + APP_NAME + ' is still running, then try again.');
	return result;
};

// While an action is in flight, suppress the periodic refresh so it cannot rebuild
// the list and wipe an in-progress button state (or invite a double action). A DEPTH
// counter, not a boolean: a quick action finishing must not clear the pause while a
// slower overlapping action is still running (which would resume the poll mid-operation).
let busyDepth = 0;
function isBusy() { return busyDepth > 0; }
async function withBusy(fn) { busyDepth++; try { return await fn(); } finally { busyDepth = Math.max(0, busyDepth - 1); } }

// Re-entry guard for a consequential button. withBusy only PAUSES the background refresh; it does not stop a
// second click from launching a DUPLICATE operation while the first is still running (two concurrent mirror
// syncs, reindexes, or disperse runs against the same target — a real data-integrity hazard). This does: while
// the wrapped async handler runs, it ignores further invocations AND disables the clicked button, re-enabling it
// when the action settles. Wrap a click handler as: el.addEventListener('click', guarded(async (ev) => { … })).
function guarded(fn) {
	let running = false;
	return async function (ev) {
		if (running) return;
		running = true;
		const btn = ev && ev.currentTarget && ev.currentTarget.tagName === 'BUTTON' ? ev.currentTarget : null;
		if (btn) btn.disabled = true;
		try { return await fn.call(this, ev); }
		finally { running = false; if (btn) { btn.disabled = false; if (document.activeElement === document.body) { try { btn.focus(); } catch (_) {} } } } // restore keyboard focus: disabling a focused button moves focus to <body>, so a keyboard user who pressed Enter would otherwise lose their place

	};
}

// A whole-vault re-encryption (key rotation, or removing a member/device with rotate) is a single heavy operation:
// only ONE may run at a time. Rotate, member-remove, and member-remove-device all trigger it, so one shared flag
// guards them all — while one is streaming, a second attempt (which re-opens the password prompt) is refused rather
// than launching a concurrent re-encrypt. Mirrors the guarded() pattern used for the dedicated heavy buttons.
let vaultReencrypting = false;


// Latest per-vault state, keyed by path (so dialogs can read a vault's enrolled devices etc.).
let vaultsByPath = {};
let lastState = { sftpDests: [] };
let lastCardSig = {}; // path -> the card HTML last written for that vault, so a poll replaces ONLY the cards whose state changed
const vaultSizes = {}; // path -> human-readable storage-used string (or '…' while computing); filled on demand, never on the poll
// Human-readable byte size (1024-based), one decimal below 100 units. Shared by any UI that shows a size.
function fmtBytes(n) {
	n = Number(n); if (!Number.isFinite(n) || n < 0) return '';
	if (n < 1024) return n + ' B';
	const units = ['KB', 'MB', 'GB', 'TB', 'PB']; let i = -1;
	do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
	return (n >= 100 ? n.toFixed(0) : n.toFixed(1)) + ' ' + units[i];
}

// Hide the toast, however it was shown (popover or plain). Safe to call at any time.
function hideToast() { const t = $('#toast'); if (!t) return; clearTimeout(toast._t); try { t.hidePopover(); } catch (_) {} t.hidden = true; if (t.parentNode !== document.body) document.body.appendChild(t); } // re-home to <body> so the no-Popover re-parent into a dialog never leaves the toast stranded in a closed one
// Show a toast. `isError` styles it and makes it interrupt screen readers. `opts.sticky` keeps it up until the user
// dismisses it (for "write this down" messages); `opts.duration` overrides the timeout in ms. Otherwise the duration
// scales with how much there is to read, so a long message stays long enough to read instead of a fixed 3 seconds.
// Every toast is click-to-dismiss, so nothing is ever stuck on screen.
function toast(msg, isError, opts = {}) {
	if (undercoverActive) return; // the disguise must show nothing — suppress every status popover while it is up
	const t = $('#toast');
	t.classList.toggle('error', !!isError);
	t.classList.toggle('sticky', !!opts.sticky);
	t.setAttribute('aria-live', isError ? 'assertive' : 'polite'); // assertive for an error so it interrupts
	clearTimeout(toast._t);
	// Show as a manual popover when the browser supports it, so the toast renders in the top layer ABOVE any open
	// modal dialog (a plain element cannot beat showModal()'s top layer with z-index). Re-show on each toast so it
	// is re-added to the top layer on top of whatever opened since. Fall back to plain visibility otherwise.
	let asPopover = false;
	if (typeof t.showPopover === 'function' && t.hasAttribute('popover')) {
		t.hidden = false; // the [hidden] attribute would otherwise beat the popover's own display
		try { t.hidePopover(); } catch (_) {}
		try { t.showPopover(); asPopover = true; } catch (_) {}
	}
	if (!asPopover) {
		// No Popover API (older WebKitGTK / Safari): a fixed element cannot beat an open modal dialog's top layer
		// with z-index, so a toast fired from inside a dialog would render behind it. Re-parent the toast INTO the
		// open dialog (itself in the top layer) while one is open, and back to <body> otherwise, so it is always seen.
		(document.querySelector('dialog[open]') || document.body).appendChild(t);
		t.hidden = false;
	}
	// Set the text AFTER it is visible/in the a11y tree, so the live region actually announces the message.
	t.textContent = msg;
	t.title = 'Click or press Escape to dismiss';
	if (!toast._wired) {
		t.addEventListener('click', hideToast); // click anywhere on it to dismiss
		// Keyboard/switch users need a non-mouse way out, especially for a STICKY toast that stays until dismissed
		// (e.g. a shown-once recovery key). Escape, Enter, or Space clears it when it holds focus.
		t.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' || ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); hideToast(); } });
		toast._wired = true;
	}
	// A single shared element, so toasts never stack — each replaces the last. Sticky ones stay until clicked;
	// otherwise the on-screen time scales with how much there is to read (~260ms/word, bounded 3.5–20s) so a long
	// message is not gone in a fixed 3 seconds. opts.duration overrides.
	if (!opts.sticky) {
		const words = String(msg == null ? '' : msg).trim().split(/\s+/).filter(Boolean).length;
		const dur = opts.duration != null ? opts.duration : Math.min(20000, Math.max(isError ? 6000 : 3500, words * 260));
		toast._t = setTimeout(hideToast, dur);
	} else {
		// A sticky toast stays until dismissed, so move focus to it — a keyboard/switch user can then press Escape,
		// Enter, or Space to clear it. (An auto-expiring toast never grabs focus, so typing is not interrupted.)
		try { setTimeout(() => { if (!t.hidden) t.focus(); }, 0); } catch (_) {}
	}
}
// When the no-Popover fallback parked the toast INSIDE a dialog (so it could sit above the modal), closing that
// dialog would hide the toast along with it — cutting a sticky "write this down" message short. On any dialog close,
// re-home a visible toast that lives inside it back to <body> so it stays up until its own timer or a click. `close`
// does not bubble, so listen in the capture phase. A no-op when the Popover API is used (the toast lives in the top
// layer, not inside the dialog).
document.addEventListener('close', (ev) => {
	try { const t = $('#toast'); if (t && !t.hidden && ev.target instanceof HTMLElement && ev.target !== t && ev.target.contains(t)) document.body.appendChild(t); } catch (_) {}
}, true);
// A card reconciliation is deferred while any dialog is open (see renderVaults). When the LAST dialog closes,
// fetch fresh state and reconcile at once, so a mount or unmount's new card actions appear immediately rather than
// one action behind. Guarded because the state lives later in the file.
document.addEventListener('close', () => {
	try { if (renderDeferred && !document.querySelector('dialog[open]')) { renderDeferred = false; refresh(); } } catch (_) {}
}, true);

// Escape for HTML. Single quotes are escaped too (not just double), so a value placed in a single-quoted attribute is
// as safe as one in a double-quoted attribute — every attribute in this file uses double quotes today, but this keeps
// a future single-quoted one from becoming an injection point. It ALSO neutralizes invisible bidi-formatting and
// control characters (replacing each with U+FFFD): a file or note name written in a team/shared vault could otherwise
// embed a right-to-left override (U+202E) or similar to SPOOF how the name reads in the list (e.g. make "photo<RLO>gpj.exe"
// display as a .jpg). Strong RTL letters themselves are left alone, so a genuine Arabic or Hebrew name still renders
// correctly; only the override/embedding/isolate FORMAT characters and non-whitespace C0/C1 controls are removed.
// HTML-escape from the shared sanitizer (public/shared/safe-text.js), loaded before this script — one copy for
// every client, so the desktop and mobile bundles can never drift to different escaping.
const esc = window.VaultSafe.escapeHtml;
// Neutralize invisible bidi/control characters for a value assigned through textContent. textContent is already
// markup-safe, so this does NOT HTML-escape (that would show "&amp;" literally in a title); it only strips the
// spoofing characters esc() also strips, keeping a dialog title that echoes a vault name consistent with the list
// card and the mobile client (a received/team vault name can carry a right-to-left override). Use setName() to set
// any element whose text is a vault/file name, so a future title can never reintroduce the spoof.
const strip = (window.VaultSafe && window.VaultSafe.stripUnsafe) || ((s) => String(s == null ? '' : s));
function setName(el, s) { if (el) el.textContent = strip(s); }

// Re-show a dialog only if it isn't already open. The folder/SFTP/peer pickers stack ON TOP of their
// caller dialog without closing it, so a callback that re-shows the caller would call showModal() on an
// already-open <dialog>, which throws InvalidStateError. This makes that re-show a safe no-op.
function reopen(sel) { const d = $(sel); if (d && !d.open) d.showModal(); }

// Show an HTML result inside a `.tamper-result` panel (shared by the Keys and Tamper-check dialogs).
function showResult(el, kind, html) { const label = kind === 'ok' ? 'Success: ' : kind === 'bad' ? 'Error: ' : kind === 'warn' ? 'Warning: ' : ''; el.className = 'tamper-result ' + (kind || ''); el.setAttribute('aria-live', 'polite'); el.hidden = false; el.innerHTML = (label ? '<span class="sr-only">' + label + '</span>' : '') + html; } // live region + content set while visible, so a screen reader announces the result — prefixed with a visually-hidden status word so success/failure is not signaled by panel color alone
// Bind showResult to one panel's result element, so each dialog gets a one-line show(kind, html) helper without
// repeating the selector wiring — and without the copy-paste risk of a wrapper pointing at the wrong #...Result.
const makeShow = (sel) => (kind, html) => showResult($(sel), kind, html);

// Wire a dialog form's submit: a plain Cancel/Close button submits with value "cancel" and just
// closes the dialog, so ignore those; for the primary button (or Enter) prevent the default submit
// and run `handler`. Folds the guard every dialog handler would otherwise repeat.
function onDialogSubmit(formSel, handler) {
	let running = false;
	$(formSel).addEventListener('submit', async (ev) => {
		if (ev.submitter && ev.submitter.value === 'cancel') return;
		ev.preventDefault();
		// Ignore a second submit (a double Enter or click) while the first is still in flight, and disable the
		// submit button meanwhile, so a form can't fire its action twice — e.g. mounting a vault twice.
		if (running) return;
		running = true;
		const submitBtn = ev.submitter && ev.submitter.tagName === 'BUTTON' && ev.submitter.value !== 'cancel' ? ev.submitter : null;
		if (submitBtn) submitBtn.disabled = true;
		try { return await handler(ev); }
		finally { running = false; if (submitBtn) submitBtn.disabled = false; }
	});
}

// A keyfile is read with crypto.subtle, which exists ONLY in a secure context (https, or localhost). When the app is
// opened over a plain-http LAN address it is absent, so keyfile actions cannot work there. One predicate, used both
// to gate keyfileDigest and to hide the keyfile controls, so the promise the UI makes matches what it can deliver.
function secureContext() { return !!(window.isSecureContext && window.crypto && crypto.subtle); }
// Show or hide every keyfile control according to secureContext() — a keyfile UI that cannot function is worse than
// none, since it fails only after the user picks a file. Called on load and whenever the relevant dialogs open.
function renderKeyfileControls() {
	const ok = secureContext();
	for (const sel of ['#keysAddKeyfile']) { const el = $(sel); if (el) el.hidden = !ok; }
}
// The base64 SHA-256 of a chosen file's bytes — a keyfile's unlock secret. Computed entirely in the
// browser (the file never leaves the machine) and matches the command line's digest exactly.
async function keyfileDigest(file) {
	// crypto.subtle exists only in a secure context (https or localhost). The app can be served over plain http on a
	// LAN address, where it is undefined — fail with a clear message instead of a cryptic "cannot read digest of
	// undefined". The UI also HIDES the keyfile controls on such an origin (see secureContext()/renderKeyfileControls);
	// this is the belt-and-suspenders in case one is reached another way.
	if (!secureContext()) throw new Error('Keyfiles need a secure address (https, or localhost on this computer). This page is on a plain http address, so it cannot read a keyfile here — open it on the computer itself, or use a password.');
	const buf = await file.arrayBuffer();
	const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
	let s = ''; for (const b of hash) s += String.fromCharCode(b);
	return btoa(s);
}
// Prompt for a file with a hidden <input type=file> and resolve with the selected File (or null).
function pickFile(inputId) {
	return new Promise((resolve) => {
		const el = $('#' + inputId);
		if (!el) return resolve(null);
		el.value = '';
		const onChange = () => { el.removeEventListener('change', onChange); resolve(el.files && el.files[0] ? el.files[0] : null); };
		el.addEventListener('change', onChange);
		el.click();
	});
}

// ---- Biometric unlock (Touch ID / Windows Hello) via WebAuthn PRF ----
// The device's platform authenticator releases a stable 32-byte secret (the PRF extension),
// gated by the fingerprint/face check; that secret becomes a vault key slot. All native browser
// API — no dependencies, no native code. WebAuthn needs the page opened as "localhost" (not
// 127.0.0.1) as its relying-party id.
const BIO_RP_ID = 'localhost';
let bioOK = false;    // a PLATFORM authenticator (Touch ID / Windows Hello) is available on a localhost origin
let secKeyOK = false; // WebAuthn is available on a localhost origin at all — a roaming SECURITY KEY (e.g. a YubiKey) needs no platform authenticator, so this is the broader capability that gates security-key enroll and every device unlock
async function bioSupported() {
	try {
		if (!window.PublicKeyCredential || location.hostname !== BIO_RP_ID) return false;
		return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
	} catch (_) { return false; }
}
function webauthnSupported() { try { return !!window.PublicKeyCredential && location.hostname === BIO_RP_ID; } catch (_) { return false; } }
// A friendly name for the enrolled unlock method, adapting to what this machine can do: a platform authenticator
// reads as "Touch ID", otherwise a roaming key reads as "security key". The unlock ceremony is identical either way.
function deviceUnlockLabel() { return bioOK ? 'Touch ID' : 'security key'; }
// The base64url codec and the PRF assertion ceremony live in the shared webauthn.js (window.WebAuthnUtil), loaded
// before this script, so the login page and the app never keep two copies of credential-handling code.
function b64uEncode(buf) { return WebAuthnUtil.b64uEncode(buf); }
function b64uDecode(str) { return WebAuthnUtil.b64uDecode(str); }
function randBytes(n) { return crypto.getRandomValues(new Uint8Array(n)); }

// Derive the device key from an assertion (used at unlock, and as the enrollment fallback if create() did not
// return the PRF result directly). Prompts the platform authenticator. The app's descriptors name the credential
// id `credentialId`, so map it to the shared helper's `id` shape.
async function bioDerive(descriptors) {
	// derivePrfSecret now returns { secret, id }; the device-key path needs only the secret (the secret IS the key).
	return (await WebAuthnUtil.derivePrfSecret(BIO_RP_ID, descriptors.map(d => ({ id: d.credentialId, prfSalt: d.prfSalt })))).secret;
}

// Enroll an authenticator (a platform passkey, or a roaming security key) as a device-key slot: create a
// credential with PRF, derive the device key from it, and register it (authorized by the current password). The
// two enroll flavors below differ only in the authenticator selection, an optional hint, and the slot label —
// everything else (the per-vault PRF salt, deriving the secret, and the add-device-key POST) is shared here. The
// derived secret only ever wraps a capability, never the master, so it is safe to reuse this one path.
async function enrollWebAuthn(vaultPath, vaultName, currentPassword, opts) {
	const prfSalt = randBytes(32);
	const publicKey = {
		rp: { name: APP_NAME, id: BIO_RP_ID },
		user: { id: randBytes(16), name: vaultName + ' · ' + APP_NAME, displayName: vaultName },
		challenge: randBytes(32), timeout: 60000,
		pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
		authenticatorSelection: opts.authenticatorSelection,
		extensions: { prf: { eval: { first: prfSalt } } }
	};
	if (opts.hints) publicKey.hints = opts.hints;
	const cred = await navigator.credentials.create({ publicKey });
	if (!cred) throw new Error('Enrollment was canceled.');
	const descriptor = { credentialId: b64uEncode(cred.rawId), prfSalt: b64uEncode(prfSalt) };
	// Prefer the PRF result from create() (one tap); otherwise derive it via an assertion.
	const prf = cred.getClientExtensionResults && cred.getClientExtensionResults().prf;
	const deviceKey = (prf && prf.results && prf.results.first) ? b64uEncode(prf.results.first) : await bioDerive([descriptor]);
	const body = { path: vaultPath, password: currentPassword, deviceKey, webauthn: descriptor };
	if (opts.label) body.label = opts.label;
	await api('/api/add-device-key', body);
}
// Enroll THIS device's built-in authenticator (Touch ID / Windows Hello).
function bioEnroll(vaultPath, vaultName, currentPassword) {
	return enrollWebAuthn(vaultPath, vaultName, currentPassword, { authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' } });
}
// Enroll a roaming SECURITY KEY (a USB/NFC key such as a YubiKey). Cross-platform so the browser targets a
// security key, no discoverable credential consumed (one key backs unlimited vaults via the per-vault PRF salt),
// and user verification required so a stolen key alone (without its PIN/biometric) can never unlock. Works on
// desktop Chrome/Edge/Firefox; Safari/iOS do not expose PRF for roaming keys (a browser limit, surfaced to the
// user, not something the code can work around).
function securityKeyEnroll(vaultPath, vaultName, currentPassword) {
	return enrollWebAuthn(vaultPath, vaultName, currentPassword, { authenticatorSelection: { authenticatorAttachment: 'cross-platform', residentKey: 'discouraged', userVerification: 'required' }, hints: ['security-key'], label: 'Security key' });
}

// Reusable confirmation dialog. Resolves true only if the user confirms.
// A shared confirm dialog. By default it resolves to a boolean (OK vs cancel). With `requirePassword: true` it shows a
// vault-password field, keeps the OK button disabled until one is entered, and resolves to the entered password on OK
// or null on cancel — so a destructive/standing-security action can prove read-write access at the point of use. The
// field is always cleared on close, so a password is never left sitting in the DOM.
// The shared confirm modal, and the one place a password is collected. Options:
//   requirePassword  — show the first (authorizing) field; resolve the entered password (string) or null on cancel.
//   passwordLabel    — label for that first field (default "Vault password").
//   second: {label}  — also show a SECOND masked field (a NEW password to set, with a strength meter); the resolve
//                      value then becomes { password, second } (or null on cancel) instead of a bare string.
// With neither, it is a plain confirm resolving true/false. This is what lets every Keys action prompt for exactly
// the credentials it needs at the moment of the action, so nothing is ever left "armed" in an ambient field.
function uiConfirm({ title = 'Confirm', message = '', confirmLabel = 'Confirm', cancelLabel = 'Cancel', danger = false, requirePassword = false, passwordLabel = 'Vault password', second = null } = {}) {
	return new Promise((resolve) => {
		$('#confirmTitle').textContent = title;
		$('#confirmMsg').textContent = message;
		const okBtn = $('#confirmOk');
		okBtn.textContent = confirmLabel;
		const cancelBtn = $('#confirmCancel'); if (cancelBtn) cancelBtn.textContent = cancelLabel; // honor a custom Cancel label (callers pass one for clarity, e.g. "Keep it")
		okBtn.className = danger ? 'primary-btn danger' : 'primary-btn';
		const pwField = $('#confirmPwField'), pw = $('#confirmPw'), pwLabel = $('#confirmPwLabel');
		const pw2Field = $('#confirmPw2Field'), pw2 = $('#confirmPw2'), pw2Label = $('#confirmPw2Label'), pw2Meter = $('#confirmPw2Meter');
		pw.value = ''; pw2.value = ''; if (pw2Meter) pw2Meter.hidden = true;
		if (pwLabel) pwLabel.textContent = passwordLabel;
		pwField.hidden = !requirePassword;
		pw2Field.hidden = !second;
		if (second && pw2Label) pw2Label.textContent = second.label || 'New password';
		const gate = requirePassword || !!second;
		const need = () => (requirePassword && !pw.value) || (second && !pw2.value);
		okBtn.disabled = gate && need();
		const oninput = () => { okBtn.disabled = need(); };
		pw.oninput = gate ? oninput : null;
		pw2.oninput = second ? oninput : null;
		const dlg = $('#confirmDialog');
		const onClose = () => {
			dlg.removeEventListener('close', onClose);
			const ok = dlg.returnValue === 'ok';
			const password = pw.value, secondVal = pw2.value;
			pw.value = ''; pw2.value = ''; if (pw2Meter) pw2Meter.hidden = true; okBtn.disabled = false; // never leave a password in the DOM
			if (second) return resolve(ok ? { password, second: secondVal } : null);
			resolve(requirePassword ? (ok ? password : null) : ok);
		};
		dlg.addEventListener('close', onClose);
		dlg.showModal();
		if (gate) setTimeout(() => (requirePassword ? pw : pw2).focus(), 50);
	});
}

// ---- Theme ----
// The storage key, the four-choice cycle, the labels, and the browser-chrome sync come from the SHARED theme model
// (public/js/theme.js), which the phone viewer also loads. This function only wires the button and the logout
// control, so the desktop interface and the phone viewer can never drift to different theme behavior.
function initTheme() {
	const theme = window.VaultTheme;
	if (!theme) return;
	theme.apply(theme.saved());
	theme.syncChrome();
	$('#themeToggle').addEventListener('click', () => {
		const next = theme.cycle();
		toast(theme.LABELS[next] || ('Theme: ' + next));
	});
	theme.watchSystem();
	const logout = $('#logoutBtn');
	if (logout) logout.addEventListener('click', async () => { try { await api('/api/logout', {}); } catch (_) {} location.href = '/login'; });
}

// ---- Rendering ----
function renderEnv(doctor) {
	const el = $('#env');
	const engineOk = doctor.engine && doctor.engine.ok;
	const driverOk = doctor.driver && doctor.driver.ok;
	const driverWarn = doctor.driver && doctor.driver.warn;
	if (engineOk && driverOk && !driverWarn) { if (renderEnv._sig !== 'clean') { el.hidden = true; el.innerHTML = ''; renderEnv._sig = 'clean'; } return; }
	let msg = '';
	if (!engineOk) msg += (doctor.engine && doctor.engine.downloading
		? 'Setting up the encryption engine (downloading it now)… This happens once, and the page updates automatically when it is ready.\n'
		: 'The encryption engine is not set up yet. It downloads automatically on first use (requires an internet connection).\n');
	if (!driverOk) msg += (doctor.driver ? doctor.driver.detail + '\n' + (doctor.driver.install || '') : 'A mount driver is required.');
	else if (driverWarn) msg += doctor.driver.warn + '\n' + (doctor.driver.install || '');
	msg = msg.trim();
	const needBtn = !driverOk || driverWarn;
	// An in-progress first-run engine download is informational, not a problem — tint it neutrally. Anything with an
	// actionable fix (a missing or incompatible mount driver) keeps the amber warning treatment.
	const cls = (doctor.engine && doctor.engine.downloading && !needBtn) ? 'info' : 'warn';
	// This is an aria-live region: rewriting its subtree makes a screen reader RE-ANNOUNCE, so skip the write when
	// nothing changed since the last render (the 5-second poll would otherwise re-read the whole message every tick).
	const sig = cls + '\n' + (needBtn ? 'btn\n' : '') + msg;
	if (renderEnv._sig === sig) return;
	renderEnv._sig = sig;
	el.hidden = false;
	el.className = 'banner ' + cls;
	el.innerHTML = '<div class="banner-msg"></div>';
	el.querySelector('.banner-msg').textContent = msg;
	if (needBtn) {
		const btn = document.createElement('button');
		btn.className = 'primary-btn mt-2';
		btn.dataset.act = 'install-driver';
		btn.textContent = 'Install the mount driver';
		el.appendChild(btn);
	}
}

// Surface the boot-time integrity self-check, but only when it has something to report — a clean
// install shows nothing. Each finding pairs a plain-language message with how to fix it. The findings now live in
// the notification-bell dropdown, so there is no minimize/collapse — the dropdown itself keeps them out of the way.
let lastSelfCheck = null; // the latest self-check payload, so the notification badge can recount
// A stable signature of the current findings; the minimized state is keyed to it so it re-expands
// automatically whenever the findings change rather than hiding something new.
function integritySig(findings) { return findings.map(f => (f.level || '') + ':' + f.message).join('|'); }
function renderIntegrity(sc) {
	const el = $('#integrity'); if (!el) return;
	lastSelfCheck = sc;
	// The environment banner already surfaces the engine and mount-driver readiness (with the install button), so
	// drop those two self-check findings here — otherwise a fresh machine shows the same issue in two stacked banners.
	const findings = ((sc && sc.findings) || []).filter(f => f.check !== 'engine' && f.check !== 'driver');
	if (!findings.length) { if (renderIntegrity._key !== 'empty') { el.hidden = true; el.innerHTML = ''; renderIntegrity._key = 'empty'; } return; }
	// This now lives in the notification dropdown, so there is no collapse/minimize (that made sense only for a
	// full-width banner). The list is always shown; the dropdown itself is the "minimize". Severity is carried by the
	// level class (a neutral card for a routine check, a red edge for an error) — never a brown fill.
	const level = findings.some(f => f.level === 'error') ? 'bad' : 'warn';
	const sig = integritySig(findings);
	// aria-live region: rewrite only when the findings actually change, so the 5-second poll does not make a screen
	// reader re-read the whole list every tick.
	const key = level + '|' + sig;
	if (renderIntegrity._key === key) return;
	renderIntegrity._key = key;
	el.hidden = false;
	el.className = 'banner ' + level;
	const n = findings.length, count = n + (n === 1 ? ' item' : ' items');
	const items = findings.map(f => '<li>' + esc(f.message) + (f.fix ? '<br><span class="muted">' + esc(f.fix) + '</span>' : '') + '</li>').join('');
	el.innerHTML = '<div class="banner-row"><span class="banner-msg">System check found ' + count + ' to look at:</span></div>'
		+ '<ul class="integrity-list">' + items + '</ul>';
}

// The at-a-glance dashboard. All logic that turns state into tiles lives in the shared, unit-tested model
// (shared/dashboard-model.js); this only renders the tiles it returns. It follows the same quiet-render rule as the
// other renderers: build the HTML, compare a signature, and touch the DOM only when the tiles actually change, so the
// 5-second poll does not thrash the panel or a screen reader. The model reads only fields safe to show and never a
// size or file count for a locked vault, so this cannot leak locked-vault contents.
// A dependency-free inline-SVG sparkline: a filled area + line over the series, on a fixed `max` scale (100 for a
// percentage, so the shape is meaningful without renormalizing each poll). preserveAspectRatio="none" lets it stretch
// to the tile width; colors come from CSS tokens. No user data, so the markup is safe to inject as-is.
function sparkSvg(vals, max) {
	if (!vals || vals.length < 2) return '';
	var W = 100, H = 26, n = vals.length, m = max || Math.max.apply(null, vals) || 1;
	var pts = [];
	for (var i = 0; i < n; i++) { var x = (i / (n - 1)) * W; var y = H - (Math.min(Number(vals[i]) || 0, m) / m) * (H - 2) - 1; pts.push(x.toFixed(1) + ',' + y.toFixed(1)); }
	var line = pts.join(' ');
	return '<svg class="dspark" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" aria-hidden="true">'
		+ '<polygon class="dspark-area" points="0,' + H + ' ' + line + ' ' + W + ',' + H + '"/>'
		+ '<polyline class="dspark-line" points="' + line + '"/></svg>';
}
// Each dashboard tile's glyph, keyed by the model's STABLE tile id — never the localized title — so the icon survives
// translation and is decided in exactly one place (mirrors catIconFor in the password-manager view). The markup marks
// the badge aria-hidden; the tile's text and aria-label carry the meaning, so the glyph is decoration only.
// Our own stroke icons (inner SVG paths), keyed by the STABLE tile id — never emoji, so every tile renders identically
// on every platform and browser. dashIcon() wraps the path in a sized <svg>; the glyph takes the tile's severity color
// from CSS. Decided in one place, independent of the localized title.
var DASH_ICON = {
	health:       '<path d="M3 12h4l2.5 6 5-12 2.5 6H21"/>',
	vaults:       '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
	disk:         '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="2.5"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/>',
	perf:         '<path d="M3 3v18h18"/><path d="M7 14l3-4 3 3 4-6"/>',
	backups:      '<path d="M12 3v10M8 9l4 4 4-4"/><path d="M4 15a8 8 0 0 0 16 0"/>',
	connectivity: '<path d="M9 17H7A5 5 0 0 1 7 7h2M15 7h2a5 5 0 0 1 0 10h-2M8 12h8"/>',
	engine:       '<circle cx="12" cy="12" r="3"/><path d="M19.4 13a7.5 7.5 0 0 0 0-2l2-1.5-2-3.4-2.3 1a7.5 7.5 0 0 0-1.7-1L15 3.2h-4l-.4 2.4a7.5 7.5 0 0 0-1.7 1l-2.3-1-2 3.4L6.6 11a7.5 7.5 0 0 0 0 2l-2 1.5 2 3.4 2.3-1a7.5 7.5 0 0 0 1.7 1l.4 2.4h4l.4-2.4a7.5 7.5 0 0 0 1.7-1l2.3 1 2-3.4-2-1.5Z"/>',
	update:       '<path d="M12 20V6M6 12l6-6 6 6"/>',
	fleet:        '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
	security:     '<path d="M12 3 5 6v5c0 4.2 2.8 7.9 7 9 4.2-1.1 7-4.8 7-9V6l-7-3Z"/><path d="m9 12 2 2 4-4"/>'
};
function dashIcon(id) {
	return '<svg class="dtile-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (DASH_ICON[id] || '<circle cx="12" cy="12" r="9"/>') + '</svg>';
}
function renderDashboard(state) {
	var host = $('#dashboard'), panel = $('#dashboardPanel');
	if (!host || !panel || !window.VaultDashboard) return;
	var tiles = window.VaultDashboard.computeDashboard(state, fmtBytes);
	// The fleet tile is computed by its own model and slotted in after connectivity, so the two models stay decoupled
	// and the fleet only appears once a node is enrolled. Its severity still feeds the overall verdict below.
	if (window.VaultFleet) {
		var ft = window.VaultFleet.fleetTile(state);
		if (ft) { var ci = -1; for (var i = 0; i < tiles.length; i++) if (tiles[i].id === 'connectivity') ci = i; if (ci >= 0) tiles.splice(ci + 1, 0, ft); else tiles.push(ft); }
	}
	updateStatusPill(window.VaultDashboard.overall(tiles));
	var sig = tiles.map(function (t) { return t.id + ':' + t.level + ':' + t.value + ':' + t.detail + ':' + (t.action || ''); }).join('|');
	if (renderDashboard._sig === sig) { if (panel.hidden) panel.hidden = false; return; }
	renderDashboard._sig = sig;
	host.innerHTML = tiles.map(function (t) {
		var body = '<span class="dtile-title">' + esc(t.title) + '</span>'
			+ '<span class="dtile-value">' + esc(t.value) + '</span>'
			+ (t.detail ? '<span class="dtile-detail">' + esc(t.detail) + '</span>' : '')
			+ (t.spark && t.spark.heap ? sparkSvg(t.spark.heap, 100) : ''); // heap% trend on a fixed 0–100 scale
		// A severity-tinted icon badge anchors each tile (same badge treatment as the password-manager items). The glyph
		// is a trusted constant from dashIcon(t.id), so it is injected as-is; everything from the model is escaped.
		var inner = '<span class="dtile-badge" aria-hidden="true">' + dashIcon(t.id) + '</span>'
			+ '<span class="dtile-body">' + body + '</span>';
		// An actionable tile is a real <button> (native keyboard + focus), a static one a plain card. The label spells out
		// where the button goes so it is clear to a screen reader, not conveyed by color or icon alone.
		if (t.action) return '<button type="button" class="dtile dtile-' + t.level + ' dtile-action" data-action="' + esc(t.action) + '" aria-label="' + esc(t.title + ': ' + t.value + (t.detail ? '. ' + t.detail : '')) + '">' + inner + '</button>';
		return '<div class="dtile dtile-' + t.level + '">' + inner + '</div>';
	}).join('');
	panel.hidden = false; // reveal on the first fill so it never flashes an empty frame
}
// Where each tile's action goes — a jump into the existing area that sets up or manages that subsystem, so the overview
// is a launchpad rather than a dead readout. One delegated listener (added once in initDashboardPanel) covers every
// tile across re-renders. Every target reuses an existing control, so this adds no new management surface of its own.
// Respect a reduced-motion preference for programmatic scrolls: a JS behavior:'smooth' overrides the CSS
// scroll-behavior reset, so read the media query and animate only when motion is allowed.
function scrollBehavior() { try { return (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) ? 'auto' : 'smooth'; } catch (e) { return 'smooth'; } }
function dashboardAction(key) {
	if (key === 'notifications') { var nb = $('#notifBtn'); if (nb) nb.click(); return; } // open the system-check panel
	if (key === 'vaults') { if (window.showSection) window.showSection('vaults'); var vs = $('#vaults'); if (vs) { var first = vs.querySelector('.card button, .card a[href], .card [tabindex]'); if (first && first.focus) try { first.focus(); } catch (e) {} } return; } // open the Vaults section and focus the first card control
	if (key === 'engine') { if (window.showSection) window.showSection('overview'); var env = $('#env'); if (env && !env.hidden) { var b = env.querySelector('button'); if (b && b.focus) try { b.focus(); } catch (e) {} } return; }
	if (key === 'update') { var u = lastState && lastState.settings && lastState.settings.updateStatus; var url = u && u.releasesUrl; if (url) window.open(url, '_blank', 'noopener'); return; }
	if (key === 'devices') { openDevices(); return; }
	if (key === 'fleet') { openFleet(); return; } // the fleet tile is composed from its own model (shared/fleet-model.js), so its action lives outside dashboard-model
	if (key === 'security') { if (window.showSection) window.showSection('security'); return; }
}

// ===== Security pane (SEC-01 exposure, SEC-05 posture checkup, SEC-03 sessions + API tokens) ================
// Everything here is fetched ON DEMAND when the pane is shown — never on the frequent state poll — and is
// current-state only (no persistent security log). Each of the four reads is independent and best-effort: one failing
// leaves the others rendered. The posture SCORE lives only here (the Overview tile shows a reason, not a number), so
// the two can never disagree.
var _securityBusy = false;
function secMsg(t) { var m = $('#securityMsg'); if (m) m.textContent = t || ''; }
function secWhen(iso) { var t = Date.parse(iso); return isFinite(t) ? relTime(t) : ''; }
async function renderSecurity() {
	if (_securityBusy) return; _securityBusy = true;
	secMsg(secText('secChecking'));
	try {
		var r = await Promise.allSettled([
			api('/api/security/checkup'),
			api('/api/security/exposure'),
			api('/api/security/sessions', {}),
			api('/api/api-tokens', {}),
			api('/api/security/events'),
			api('/api/security/anomaly')
		]);
		renderSecPosture(r[0].status === 'fulfilled' ? r[0].value.checkup : null);
		renderSecExposure(r[1].status === 'fulfilled' ? r[1].value.exposure : null, r[1].status === 'fulfilled' ? r[1].value.hostListeners : null);
		renderSecSessions(r[2].status === 'fulfilled' ? r[2].value.sessions : null);
		renderSecTokens(r[3].status === 'fulfilled' ? r[3].value.tokens : null);
		renderSecTimeline(r[4].status === 'fulfilled' ? r[4].value.security : null);
		renderSecThrottle(r[5] && r[5].status === 'fulfilled' ? r[5].value.anomaly : null);
		secMsg(r.some(function (x) { return x.status === 'rejected'; }) ? secText('secLoadPartial') : '');
	} catch (e) { secMsg(secText('secLoadFail')); }
	finally { _securityBusy = false; }
}
function secText(key, vars) { var U = window.VaultUIStrings; return (U && U.text) ? U.text(key, vars) : key; }
var SEC_RING_C = 2 * Math.PI * 52; // circumference of the posture ring (r=52 in its 120×120 viewBox)
function renderSecPosture(checkup) {
	var U = window.VaultUIStrings;
	var numEl = $('#secScoreNum'), arc = $('#secRingArc'), ring = $('#secRing'), gradeEl = $('#secGrade'), noteEl = $('#secScoreNote'), list = $('#secFixes'), clear = $('#secFixesClear');
	if (!numEl) return;
	if (!checkup) { numEl.textContent = '—'; if (arc) { arc.style.strokeDasharray = SEC_RING_C.toFixed(1); arc.style.strokeDashoffset = SEC_RING_C.toFixed(1); } if (ring) { ring.className = 'sec-ring'; ring.setAttribute('aria-label', secText('secRingUnknownAria')); } if (gradeEl) gradeEl.textContent = ''; if (noteEl) noteEl.textContent = secText('secCheckupFail'); if (list) list.innerHTML = ''; return; } // empty the ring (offset = full circumference) so an unknown state never reads as a perfect 100
	var score = Math.max(0, Math.min(100, Number(checkup.score) || 0));
	var gradeText = U ? U.securityGradeLabel(checkup.grade) : String(checkup.grade || '');
	numEl.textContent = String(score);
	if (arc) { arc.style.strokeDasharray = SEC_RING_C.toFixed(1); arc.style.strokeDashoffset = (SEC_RING_C * (1 - score / 100)).toFixed(1); }
	if (ring) ring.className = 'sec-ring sec-ring-' + esc(String(checkup.grade || 'weak'));
	if (ring) ring.setAttribute('aria-label', secText('secRingAria', { score: score, grade: gradeText }));
	if (gradeEl) gradeEl.textContent = gradeText;
	if (gradeEl) gradeEl.className = 'sec-grade sec-grade-' + esc(String(checkup.grade || 'weak'));
	var fixes = Array.isArray(checkup.fixes) ? checkup.fixes : [];
	if (noteEl) noteEl.textContent = fixes.length ? secText('secScoreNote', { n: checkup.fixCount != null ? checkup.fixCount : fixes.length }) : secText('secScoreNoteNone');
	if (list) list.innerHTML = fixes.map(function (f) {
		var label = U ? U.securityFixLabel(f.action) : f.action;
		// The label is in a sibling span; the button alone would read only "Fix" to a screen reader, so carry the
		// full "Fix: <label>" on the button's aria-label.
		return '<li class="sec-fix"><span class="sec-fix-label">' + esc(label) + '</span>'
			+ '<button type="button" class="ghost-btn sec-fix-go" data-fix-action="' + esc(String(f.action)) + '" aria-label="' + esc(secText('secFixAria', { label: label })) + '">' + esc(secText('secFixGo')) + '</button></li>';
	}).join('');
	if (clear) clear.hidden = fixes.length > 0;
}
function renderSecExposure(exp, hostListeners) {
	var D = window.VaultDashboard;
	var reach = $('#secReach'), hl = $('#secHighlights'), clear = $('#secHighlightsClear');
	if (!reach) return;
	renderSecListeners(hostListeners);
	if (!exp) { reach.textContent = secText('secExposureFail'); if (hl) hl.innerHTML = ''; return; }
	var r = exp.reachable || {};
	var reachText, cls;
	if (r.networkListener && r.authEnabled === false) { reachText = secText('secReachNoPw'); cls = 'sec-reach-bad'; }
	else if (r.networkListener) { reachText = secText('secReachExposed', { conn: secText(r.secure ? 'secReachConnSecure' : 'secReachConnPlain') }); cls = 'sec-reach-warn'; }
	else { reachText = secText('secReachLocal'); cls = 'sec-reach-ok'; }
	reach.className = 'sec-reach ' + cls;
	reach.textContent = reachText;
	var hs = Array.isArray(exp.highlights) ? exp.highlights : [];
	if (hl) hl.innerHTML = hs.map(function (h) {
		var label = D ? D.highlightLabel(h.code, h.count) : h.code;
		// Tint the dot straight from the severity the backend stamped (Exposure.severityOf): 'bad' = critical,
		// 'warn' = reachable from the network, 'info' = local hygiene. Single-sourced there, so a "reachable, no
		// password" item never looks like "1 unused token" and the frontend never matches on a code string itself.
		var sev = (h.sev === 'bad' || h.sev === 'warn') ? h.sev : 'info';
		return '<li class="sec-hl"><span class="sec-hl-dot sec-hl-dot-' + sev + '" aria-hidden="true"></span>' + esc(label) + '</li>';
	}).join('');
	if (clear) clear.hidden = hs.length > 0;
}
// SEC-16: render the host listener check that rides along with the exposure read. The backend sends only a summary and
// the NON-loopback (attention-worthy) rows, already capped; a host's many loopback listeners are the expected baseline
// and are never listed. On a platform where the check is unavailable, or on a read error, the whole block is hidden —
// never a misleading empty "all clear".
// SEC-16 listener panel. The server sends the grouped model (one row per PORT, IPv4/IPv6 merged, risk-ordered, each
// with its live established-connection count). The panel reads as a verdict, not a wall: a stat header carries the
// counts once, so individual reachable rows need no repeated "reachable" badge; ports with live connections rise to the
// top and are emphasised, the quiet majority is muted and folded behind "Show all", and a count that changes between
// refreshes pulses briefly then fades (so the near-real-time updates read as alive, not jittery). Count only — a row
// never shows who is connected, keeping the no-trace promise.
var _secLsnExpanded = false; // "Show all" state (reset when the pane is left)
var _secLsnPrev = null;      // last render's port -> active count, for delta highlighting
var _secLsnData = null;      // last data rendered, so the "Show all" toggle can re-render without a refetch
var _secLsnSig = null;       // signature of the last rendered data, so a live tick with no change skips the repaint
var _SEC_LSN_IDLE_SHOWN = 6; // how many idle ports to show before folding the rest behind "Show all"
// A cheap fingerprint of what a render would show (ports, their live counts, their scope, and the header totals), so an
// unchanged live refresh can be a no-op instead of repainting the list (which would interrupt hover/selection).
function secLsnSignature(hl) {
	if (!hl || !hl.supported) return 'x';
	var g = (Array.isArray(hl.groups) ? hl.groups : []).map(function (x) { return x.port + ':' + (Number(x.active) || 0) + ':' + x.scope; }).join('|');
	var s = hl.summary || {};
	// Ephemeral (transient high-port UDP) contributes only its PRESENCE, not its exact count: that count churns every
	// read, so folding the raw number in would repaint the panel constantly. The tile shows a point-in-time sample and
	// refreshes whenever the panel repaints for a real change — in keeping with the no-cache, point-in-time model.
	return g + '#' + (Number(s.network) || 0) + ',' + (Number(s.activeConns) || 0) + ',' + (Number(s.link) || 0) + ',' + ((Number(s.ephemeral) || 0) > 0 ? 1 : 0);
}
function secLsnStatTile(n, label, tone) {
	return '<div class="sec-stat sec-stat-' + tone + '"><div class="sec-stat-n">' + esc(String(n)) + '</div><div class="sec-stat-l">' + esc(label) + '</div></div>';
}
function secLsnRow(g, changed) {
	var active = Number(g.active) || 0;
	var isLink = g.scope === 'link';
	var protos = (g.protos && g.protos.length) ? g.protos.join('+') : 'tcp';
	var bind = g.wildcard ? secText('secLsnAnyAddr') : ((g.addresses && g.addresses.length) ? g.addresses.join(', ') : '');
	var cls = 'sec-row sec-lsn-row' + (active > 0 ? ' is-active' : '') + (isLink ? ' is-link' : '') + (changed ? ' sec-lsn-flash' : '');
	var dotCls = active > 0 ? 'sec-lsn-dot-live' : (isLink ? 'sec-lsn-dot-link' : 'sec-lsn-dot-idle');
	// Right side carries a signal ONLY when there is one: a live count, or (for the exception) the "local link" tag. A
	// plain reachable-but-idle port shows nothing there — the header already said everything is reachable.
	var right = '';
	if (active > 0) right = '<span class="sec-lsn-active"><span class="sec-lsn-live" aria-hidden="true"></span>' + esc(secText('secLsnConnected', { n: active })) + '</span>';
	else if (isLink) right = '<span class="sec-lsn-scope muted">' + esc(secText('secLsnLink')) + '</span>';
	return '<div class="' + cls + '"><span class="sec-lsn-dot ' + dotCls + '" aria-hidden="true"></span>'
		+ '<div class="sec-row-main"><span class="sec-mono sec-lsn-port">' + esc(String(g.port)) + '/' + esc(protos) + '</span>'
		+ (bind ? ' <span class="muted sec-lsn-bind">' + esc(bind) + '</span>' : '') + '</div>'
		+ '<span class="sec-lsn-right">' + right + '</span></div>';
}
function renderSecListeners(hostListeners) {
	var wrap = $('#secListenersWrap'), host = $('#secListeners'), title = $('#secListenersTitle');
	var statsEl = $('#secListenersStats'), moreBtn = $('#secListenersMore'), empty = $('#secListenersSummary');
	if (!wrap || !host) return;
	_secLsnData = hostListeners; // remember for the "Show all" toggle (which re-renders without refetching)
	_secLsnSig = secLsnSignature(hostListeners); // record what we are about to show, so an unchanged live tick is a no-op
	if (title) title.textContent = secText('secListenersTitle');
	// Opted out in Settings → show a discoverable one-line note (not a blank panel), and nothing else.
	if (hostListeners && hostListeners.off) {
		wrap.hidden = false; host.innerHTML = ''; _secLsnPrev = null;
		if (statsEl) statsEl.innerHTML = ''; if (moreBtn) moreBtn.hidden = true;
		if (empty) { empty.hidden = false; empty.textContent = secText('secListenersOff'); }
		return;
	}
	if (!hostListeners || !hostListeners.supported) {
		wrap.hidden = true; host.innerHTML = ''; _secLsnPrev = null;
		if (statsEl) statsEl.innerHTML = ''; if (moreBtn) moreBtn.hidden = true; if (empty) empty.hidden = true;
		return;
	}
	wrap.hidden = false;
	var s = hostListeners.summary || {};
	var groups = Array.isArray(hostListeners.groups) ? hostListeners.groups : [];

	// Nothing reachable at all → a reassuring empty state, no header, no rows.
	if (!groups.length) {
		if (statsEl) statsEl.innerHTML = ''; host.innerHTML = ''; _secLsnPrev = {};
		if (moreBtn) moreBtn.hidden = true;
		if (empty) { empty.hidden = false; empty.textContent = secText('secListenersNone'); }
		return;
	}
	if (empty) empty.hidden = true;

	// Stat header: the verdict in three numbers. The "local link" tile appears only when any such ports exist.
	if (statsEl) {
		var nReach = Number(s.network || 0), nConns = Number(s.activeConns || 0), nLink = Number(s.link || 0), nEph = Number(s.ephemeral || 0);
		var tiles = secLsnStatTile(nReach, secText('secLsnStatOpen'), 'reach')
			+ secLsnStatTile(nConns, secText('secLsnStatActive'), nConns > 0 ? 'live' : 'idle');
		if (nLink > 0) tiles += secLsnStatTile(nLink, secText('secLsnStatLink'), 'link');
		// Transient high-port UDP sockets (an app's own outbound connections) are disclosed as their own muted tile,
		// never mixed into the reachable count — so the headline stays stable and a real high-port UDP service still shows.
		if (nEph > 0) tiles += secLsnStatTile(nEph, secText('secLsnStatTransient'), 'idle');
		statsEl.innerHTML = tiles;
	}

	// Split network vs link; within network, active ports first, then by port. Fold the idle tail behind "Show all".
	var network = [], link = [];
	for (var i = 0; i < groups.length; i++) { (groups[i].scope === 'link' ? link : network).push(groups[i]); }
	network.sort(function (a, b) { var aa = (Number(a.active) > 0) ? 1 : 0, bb = (Number(b.active) > 0) ? 1 : 0; if (aa !== bb) return bb - aa; return a.port - b.port; });
	var activeOnes = [], idleOnes = [];
	for (var k = 0; k < network.length; k++) { (Number(network[k].active) > 0 ? activeOnes : idleOnes).push(network[k]); }
	var shownIdle = _secLsnExpanded ? idleOnes : idleOnes.slice(0, _SEC_LSN_IDLE_SHOWN);
	var visible = activeOnes.concat(shownIdle).concat(link); // link-local (the exception) sits at the bottom

	// Delta highlight: flash a row whose live count changed since the last refresh (never on the very first render).
	var prev = _secLsnPrev, firstRender = (prev == null);
	var next = {};
	host.innerHTML = visible.map(function (g) {
		var key = String(g.port), active = Number(g.active) || 0;
		next[key] = active;
		var changed = !firstRender && prev[key] !== undefined && prev[key] !== active;
		return secLsnRow(g, changed);
	}).join('');
	// Track ALL ports (not just the visible slice) so expanding the list never falsely flashes an unchanged row.
	for (var m = 0; m < network.length; m++) next[String(network[m].port)] = Number(network[m].active) || 0;
	for (var n2 = 0; n2 < link.length; n2++) next[String(link[n2].port)] = Number(link[n2].active) || 0;
	_secLsnPrev = next;

	// "Show all N" / "Show fewer" — only when there is a folded tail.
	if (moreBtn) {
		if (!_secLsnExpanded && idleOnes.length > _SEC_LSN_IDLE_SHOWN) { moreBtn.hidden = false; moreBtn.textContent = secText('secLsnShowAll', { n: network.length }); }
		else if (_secLsnExpanded && idleOnes.length > _SEC_LSN_IDLE_SHOWN) { moreBtn.hidden = false; moreBtn.textContent = secText('secLsnShowLess'); }
		else moreBtn.hidden = true;
	}
}
// SEC-16 near-real-time: while the Security pane is OPEN, poll the light listeners endpoint on a gentle interval so the
// connection counts update on their own; stop the moment the pane is left or the window is hidden (battery), and never
// touch the background state poll. Re-entrant-safe and fully guarded, so it can never throw into the page or leak a
// timer (navigating away clears it; a failed fetch is swallowed and the next tick retries).
var _secLsnTimer = null;
// Poll cadence while the pane is open. 2s reads as live without churn: each sample is a bounded system read, and on
// Windows that is a spawned PowerShell query, so a faster interval would mean near-continuous process spawning for a
// gain a single viewer cannot perceive (push would need a kernel driver we deliberately do not ship). The signature
// guard below skips the repaint when nothing changed, and the timer only runs while the Security pane is visible.
var _SEC_LSN_REFRESH_MS = 2000;
function securityPaneVisible() { var p = $('#pane-security'); return !!(p && !p.hidden); }
function stopSecListenersLive() { if (_secLsnTimer) { try { clearInterval(_secLsnTimer); } catch (e) {} _secLsnTimer = null; } }
function startSecListenersLive() {
	stopSecListenersLive();
	if (lastState && lastState.settings && lastState.settings.exposureScan === false) return; // scan opted out — no live polling at all
	_secLsnTimer = setInterval(function () {
		if (document.hidden || !securityPaneVisible()) return; // paused while hidden/away — the pane is the only consumer
		api('/api/security/listeners').then(function (r) {
			if (!securityPaneVisible() || !r || !r.hostListeners) return;
			if (secLsnSignature(r.hostListeners) === _secLsnSig) return; // nothing changed — skip the repaint
			renderSecListeners(r.hostListeners);
		}).catch(function () {});
	}, _SEC_LSN_REFRESH_MS);
}
// SEC-07: the sources the behavioral scorer is currently slowing or blocking. Only reachable on the local UI (the route
// refuses an exposed caller), so on an exposed bind the fetch rejects and the whole card is hidden — never a misleading
// empty list. Each row shows the one-way source tag, why it was flagged (the dominant reason, as a friendly phrase),
// and a per-row forgive; a "forgive all" clears every source at once.
function renderSecThrottle(anomaly) {
	var U = window.VaultUIStrings;
	var wrap = $('#secThrottleWrap'), host = $('#secThrottle'), empty = $('#secThrottleEmpty'), clearAll = $('#secThrottleClearAll');
	if (!wrap || !host) return;
	if (!anomaly) { wrap.hidden = true; host.innerHTML = ''; return; }
	wrap.hidden = false;
	var items = Array.isArray(anomaly.sources) ? anomaly.sources : [];
	if (empty) empty.hidden = items.length > 0;
	if (clearAll) clearAll.hidden = items.length === 0;
	host.innerHTML = items.map(function (s) {
		var blocked = s.action === 'block';
		var badge = secText(blocked ? 'secThrottleBlocked' : 'secThrottleSlowed');
		var badgeCls = blocked ? 'sec-hl-dot-bad' : 'sec-hl-dot-warn';
		var why = (U && U.securityEventDetail) ? U.securityEventDetail(s.reason) : '';
		var meta = [];
		if (s.id != null) meta.push('<span class="sec-mono">#' + esc(String(s.id)) + '</span>');
		if (why) meta.push(esc(why));
		return '<div class="sec-row sec-evt"><span class="sec-hl-dot ' + badgeCls + '" aria-hidden="true"></span>'
			+ '<div class="sec-row-main">' + meta.join(' · ') + '</div>'
			+ '<span class="sec-evt-when muted">' + esc(badge) + '</span>'
			+ '<button type="button" class="ghost-btn sec-throttle-clear" data-throttle-clear="' + esc(String(s.id)) + '">' + esc(secText('secThrottleClear')) + '</button></div>';
	}).join('');
}
function renderSecSessions(sessions) {
	var host = $('#secSessions'), empty = $('#secSessionsEmpty'), revokeAll = $('#secRevokeAll');
	if (!host) return;
	var items = Array.isArray(sessions) ? sessions : [];
	if (empty) empty.hidden = items.length > 0;
	if (revokeAll) revokeAll.hidden = items.length < 2;
	host.innerHTML = items.map(function (s) {
		var meta = [];
		if (s.current) meta.push('<span class="sec-badge sec-badge-current">' + esc(secText('secThisDevice')) + '</span>');
		if (s.uaFamily) meta.push(esc(String(s.uaFamily)));
		if (s.ipHash) meta.push('<span class="sec-mono">#' + esc(String(s.ipHash)) + '</span>');
		if (s.lastSeenAt) meta.push(secText('secSignedInAgo', { when: secWhen(s.lastSeenAt) }));
		return '<div class="sec-row"><div class="sec-row-main">' + meta.join(' · ') + '</div>'
			+ '<button type="button" class="ghost-btn sec-sess-revoke" data-revoke-sid="' + esc(String(s.sid)) + '">' + esc(secText('secSignOut')) + '</button></div>';
	}).join('');
}
function secScopeBadge(scope) {
	var s = String(scope || 'admin');
	return '<span class="sec-badge sec-badge-' + esc(s) + '">' + esc(secText('secScope' + s.charAt(0).toUpperCase() + s.slice(1))) + '</span>'; // secText returns the key itself on a miss, so the old "|| s" fallback was dead; the scope set (read/write/admin) is guarded and always has a label
}
function renderSecTokens(tokens) {
	var host = $('#secTokens'), empty = $('#secTokensEmpty');
	if (!host) return;
	var items = Array.isArray(tokens) ? tokens : [];
	if (empty) empty.hidden = items.length > 0;
	host.innerHTML = items.map(function (t) {
		var meta = [];
		if (t.legacy) meta.push('<span class="sec-warn-text">' + secText('secTokLegacy') + '</span>');
		if (t.expired) meta.push('<span class="sec-warn-text">' + secText('secTokExpired') + '</span>');
		else if (t.expiresAt) meta.push(secText('secTokExpires', { when: localTime(t.expiresAt) }));
		else meta.push(secText('secTokNoExpiry'));
		meta.push(t.lastUsedAt ? secText('secTokLastUsed', { when: secWhen(t.lastUsedAt) }) : secText('secTokNeverUsed'));
		return '<div class="sec-row"><div class="sec-row-main"><span class="sec-row-title">' + (t.label ? esc(String(t.label)) : '<span class="muted">' + esc(secText('secTokUntitled')) + '</span>') + '</span> ' + secScopeBadge(t.scope)
			+ '<div class="sec-row-meta muted">' + meta.join(' · ') + '</div></div>'
			+ '<button type="button" class="ghost-btn sec-tok-revoke" data-revoke-token="' + esc(String(t.id)) + '">' + esc(secText('secRevoke')) + '</button></div>';
	}).join('');
}
// The this-session timeline (SEC-01b): the ephemeral event feed. Events carry only a MONOTONIC marker (no absolute
// time), so relative age is derived from the snapshot's own clock — now ≈ session.startedMonotonic + uptime — and
// rendered with the same relTime the rest of the UI uses. Everything else (type label, detail phrase) comes from the
// one i18n source. Newest first; up to 50 shown, "Show more" expands to the full 200 the server holds. The whole
// snapshot is cached so expanding does not re-fetch.
var _secSnap = null, _secTimelineExpanded = false;
function renderSecTimeline(security) {
	var U = window.VaultUIStrings;
	var host = $('#secTimeline'), empty = $('#secTimelineEmpty'), more = $('#secTimelineMore');
	if (!host) return;
	_secSnap = security || null;
	if (!security) { host.innerHTML = ''; if (empty) { empty.hidden = false; empty.textContent = secText('secTimelineFail'); } if (more) more.hidden = true; return; }
	var events = Array.isArray(security.events) ? security.events : [];
	if (empty) { empty.hidden = events.length > 0; empty.textContent = secText('secTimelineEmpty'); }
	var shown = _secTimelineExpanded ? Math.min(events.length, 200) : Math.min(events.length, 50);
	if (more) more.hidden = !(events.length > 50 && !_secTimelineExpanded);
	// now, in the server's monotonic frame, from the snapshot itself (never the client clock, which is unrelated to
	// performance.now() on the host). Fall back to hiding the time if the session block is absent.
	var sess = security.session || {};
	var nowMono = (isFinite(sess.startedMonotonic) && isFinite(sess.uptimeSec)) ? (Number(sess.startedMonotonic) + Number(sess.uptimeSec) * 1000) : null;
	function ageText(mono) { if (nowMono == null || !isFinite(mono)) return ''; var ageMs = Math.max(0, nowMono - Number(mono)); return relTime(Date.now() - ageMs); }
	host.innerHTML = events.slice(0, shown).map(function (ev) {
		var label = U ? U.securityEventLabel(ev.type) : ev.type;
		var det = U ? U.securityEventDetail(ev.detail) : '';
		var sev = (ev.severity === 'high') ? 'bad' : (ev.severity === 'warn' ? 'warn' : 'info');
		var meta = [];
		if (det) meta.push(esc(det));
		if (ev.uaClass && ev.uaClass !== 'local' && ev.uaClass !== 'Unknown') meta.push(esc(String(ev.uaClass)));
		if (ev.ipTag && ev.ipTag !== 'local') meta.push('<span class="sec-mono">#' + esc(String(ev.ipTag)) + '</span>');
		var when = ageText(ev.mono);
		return '<div class="sec-row sec-evt">'
			+ '<span class="sec-hl-dot sec-hl-dot-' + sev + '" aria-hidden="true"></span>'
			+ '<div class="sec-row-main"><span class="sec-evt-label">' + esc(label) + '</span>'
			+ (meta.length ? '<div class="sec-row-meta muted">' + meta.join(' · ') + '</div>' : '') + '</div>'
			+ (when ? '<span class="sec-evt-when muted">' + esc(when) + '</span>' : '') + '</div>';
	}).join('');
}
// Save an object as a JSON file through the browser (the server never writes it). Best-effort and self-cleaning; a
// blocked download (rare, locked-down browser) simply does nothing rather than throwing.
function secDownloadJson(name, obj) {
	try {
		var blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
		var url = URL.createObjectURL(blob);
		var a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click();
		setTimeout(function () { try { document.body.removeChild(a); URL.revokeObjectURL(url); } catch (e) {} }, 0);
	} catch (e) {}
}
// Where a posture fix sends the owner. Each lands on the EXACT existing control for that fix — it never just drops the
// owner on a pane to hunt (the old behavior they called out). Three kinds: open a dialog in place (password, passkeys);
// go to a pane and focus/scroll the one control (auto-lock, the token list, the engine banner); or, for a per-vault or
// no-direct-control fix, go to the right pane AND raise a top-layer toast with the exact next click, since the Security
// pane's own status line is hidden once we navigate away. Hint/label text is single-sourced in the i18n catalog.
function securityFixGo(action) {
	var click = function (sel) { var b = $(sel); if (b) { try { b.click(); } catch (e) {} } return !!b; };
	var focusCtl = function (sel) { var el = $(sel); if (el) { try { el.scrollIntoView({ behavior: scrollBehavior(), block: 'center' }); } catch (e) {} try { el.focus({ preventScroll: true }); } catch (e2) {} } return !!el; };
	var go = function (sec) { if (window.showSection) window.showSection(sec); };
	switch (action) {
		case 'set_web_password': click('#webPasswordBtn'); return;                       // opens the web-password dialog
		case 'enroll_passkey': click('#signinKeysBtn'); return;                           // opens the sign-in-keys dialog
		case 'set_auto_lock': go('settings'); focusCtl('#autoLock'); return;              // the idle-lock dropdown
		case 'review_tokens': focusCtl('#secTokens'); return;                             // the token LIST, not the create form
		case 'update_engine': go('overview'); { var env = $('#env'); if (env && !env.hidden) { var b = env.querySelector('button'); if (b && b.focus) { try { b.focus(); } catch (e) {} } } } return;
		case 'open_integrity': click('#notifBtn'); return;                                // opens the system-check panel
		case 'configure_backup': go('vaults'); toast(secText('secHint_configure_backup'), false, { sticky: true }); return;
		case 'run_restore_drill': go('vaults'); toast(secText('secHint_run_restore_drill'), false, { sticky: true }); return;
		case 'review_shares': go('vaults'); toast(secText('secHint_review_shares'), false, { sticky: true }); return;
		case 'renew_tls': toast(secText('secHint_renew_tls'), false, { sticky: true }); return;  // no cert control — explain, stay put
		default: go('settings'); return;
	}
}
function initSecurity() {
	var ref = $('#securityRefresh'); if (ref) ref.addEventListener('click', function () { renderSecurity(); });
	var fixes = $('#secFixes'); if (fixes) fixes.addEventListener('click', function (e) { var b = e.target.closest && e.target.closest('[data-fix-action]'); if (b) securityFixGo(b.getAttribute('data-fix-action')); });
	var sess = $('#secSessions'); if (sess) sess.addEventListener('click', guarded(function (e) { var b = e.target.closest && e.target.closest('[data-revoke-sid]'); if (!b) return Promise.resolve(); return api('/api/security/sessions/revoke', { sid: b.getAttribute('data-revoke-sid') }).then(function () { renderSecurity(); }); }));
	var all = $('#secRevokeAll'); if (all) all.addEventListener('click', guarded(function () { return api('/api/security/sessions/revoke', { all: true }).then(function () { secMsg(secText('secSignedOutOthers')); renderSecurity(); }); }));
	// In-app confirm (uiConfirm) rather than the browser's native confirm(), so revoking a token matches every other
	// destructive prompt in the app and is not a jarring OS popover.
	var toks = $('#secTokens'); if (toks) toks.addEventListener('click', guarded(function (e) { var b = e.target.closest && e.target.closest('[data-revoke-token]'); if (!b) return Promise.resolve(); var id = b.getAttribute('data-revoke-token'); return uiConfirm({ title: secText('secRevoke'), message: secText('secRevokeTokenConfirm'), confirmLabel: secText('secRevoke'), danger: true }).then(function (okd) { if (!okd) return; return api('/api/api-token-revoke', { id: id }).then(function () { renderSecurity(); }); }); }));
	var never = $('#secTokNever'); var days = $('#secTokDays');
	if (never && days) never.addEventListener('change', function () { days.disabled = never.checked; });
	var create = $('#secTokCreate');
	if (create) create.addEventListener('click', guarded(function () {
		var label = ($('#secTokLabel') || {}).value || '';
		var scope = ($('#secTokScope') || {}).value || 'read';
		var neverV = !!(never && never.checked);
		var daysV = (days && days.value) ? parseInt(days.value, 10) : undefined;
		var msg = $('#secTokMsg'); if (msg) msg.textContent = secText('secCreating');
		return api('/api/api-token-create', { label: label, scope: scope, never: neverV, days: neverV ? 0 : daysV }).then(function (r) {
			if (msg) msg.textContent = '';
			var res = $('#secTokResult'), val = $('#secTokValue');
			if (val) val.textContent = r.token || '';
			if (res) res.hidden = false;
			var lab = $('#secTokLabel'); if (lab) lab.value = '';
			renderSecTokens(null); renderSecurity();
		}).catch(function (e) { if (msg) msg.textContent = (e && e.message) || secText('secCreateTokenFail'); });
	}));
	var copy = $('#secTokCopy');
	// Restore the button's OWN original label (from the markup) after the "Copied" flash, so there is no second copy of
	// the word "Copy" to translate or let drift.
	if (copy) copy.addEventListener('click', function () { var v = $('#secTokValue'); if (v && navigator.clipboard) { var orig = copy.textContent; navigator.clipboard.writeText(v.textContent || '').then(function () { copy.textContent = secText('secCopied'); setTimeout(function () { copy.textContent = orig; }, 1500); }).catch(function () {}); } });
	// SEC-01b timeline actions. Static labels are pulled from the ONE catalog (the markup English is only a fallback),
	// so there is no second copy to translate or let drift. Show-more just expands the cached snapshot — no re-fetch.
	var setLabel = function (sel, key) { var el = $(sel); if (el) el.textContent = secText(key); };
	setLabel('#secTimelineClear', 'secClear'); setLabel('#secTimelineExport', 'secExport'); setLabel('#secTimelineMore', 'secTimelineMore'); setLabel('#secLockdown', 'secLockdown');
	var tlSub = $('#secTimelineSub'); if (tlSub) tlSub.textContent = secText('secTimelineSub');
	var ldAria = $('#secLockdown'); if (ldAria) ldAria.setAttribute('aria-label', secText('secLockdownAria'));
	var tlMore = $('#secTimelineMore'); if (tlMore) tlMore.addEventListener('click', function () { _secTimelineExpanded = true; renderSecTimeline(_secSnap); });
	var tlClear = $('#secTimelineClear'); if (tlClear) tlClear.addEventListener('click', guarded(function () { return uiConfirm({ title: secText('secClear'), message: secText('secClearConfirm'), confirmLabel: secText('secClear'), danger: true }).then(function (okd) { if (!okd) return; return api('/api/security/clear', {}).then(function () { _secTimelineExpanded = false; secMsg(secText('secCleared')); renderSecurity(); }); }); }));
	var tlExport = $('#secTimelineExport'); if (tlExport) tlExport.addEventListener('click', guarded(function () { return uiConfirm({ title: secText('secExport'), message: secText('secExportConfirm'), confirmLabel: secText('secExport') }).then(function (okd) { if (!okd) return; return api('/api/security/export', {}).then(function (r) { secDownloadJson('security-timeline-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json', { exportedAt: r && r.exportedAt, security: r && r.export ? r.export : r }); secMsg(secText('secExported')); }).catch(function () { secMsg(secText('secExportFail')); }); }); }));
	var lockBtn = $('#secLockdown'); if (lockBtn) lockBtn.addEventListener('click', guarded(function () { return uiConfirm({ title: secText('secLockdown'), message: secText('secLockdownConfirm'), confirmLabel: secText('secLockdown'), danger: true }).then(function (okd) { if (!okd) return; return api('/api/security/lockdown', {}).then(function () { secMsg(secText('secLockdownDone')); renderSecurity(); }).catch(function () { secMsg(secText('secLockdownFail')); }); }); }));
	// SEC-16: expand/collapse the folded tail of idle listeners. Re-renders from the last data (no refetch); the delta
	// highlight stays quiet because every port's count is unchanged.
	var lsnMore = $('#secListenersMore'); if (lsnMore) lsnMore.addEventListener('click', function () { _secLsnExpanded = !_secLsnExpanded; renderSecListeners(_secLsnData); });
		// SEC-07 throttle list: forgive one source (releases its slow/block so it is re-scored from scratch) or all.
		setLabel('#secThrottleTitle', 'secThrottleTitle'); setLabel('#secThrottleClearAll', 'secThrottleClearAll');
		var thSub = $('#secThrottleSub'); if (thSub) thSub.textContent = secText('secThrottleSub');
		var thList = $('#secThrottle'); if (thList) thList.addEventListener('click', guarded(function (e) { var b = e.target.closest && e.target.closest('[data-throttle-clear]'); if (!b) return Promise.resolve(); return api('/api/security/anomaly-clear', { id: b.getAttribute('data-throttle-clear') }).then(function () { renderSecurity(); }); }));
		var thAll = $('#secThrottleClearAll'); if (thAll) thAll.addEventListener('click', guarded(function () { return uiConfirm({ title: secText('secThrottleClearAll'), message: secText('secThrottleClearAllConfirm'), confirmLabel: secText('secThrottleClearAll'), danger: true }).then(function (okd) { if (!okd) return; return api('/api/security/anomaly-clear', { all: true }).then(function () { renderSecurity(); }); }); }));
}
// The header status pill mirrors the dashboard's overall verdict, so the one-line state of the whole install is visible
// even with the Overview collapsed. Quiet-render: only rewritten when the level changes, so the aria-live pill does not
// re-announce on every poll. Clicking it opens the Overview. The text comes from the dashboard model (one source for
// the whole verdict vocabulary), so it never drifts from the health tile and a locale translates it in one place.
function updateStatusPill(level) {
	var pill = $('#statusPill'); if (!pill) return;
	if (updateStatusPill._level === level) { if (pill.hidden) pill.hidden = false; return; }
	updateStatusPill._level = level;
	pill.className = 'status-pill status-' + level;
	var txt = pill.querySelector('.status-text');
	if (txt) txt.textContent = (window.VaultDashboard && window.VaultDashboard.statusPillText) ? window.VaultDashboard.statusPillText(level) : '';
	pill.hidden = false;
}

// ---- Devices & connections ----
// One place for every paired device, cloud/backup destination, and served vault, with an on-demand reachability check.
// All list/verdict/concurrency logic lives in the shared, unit-tested model (shared/devices-model.js); this renders it
// and drives the probes. Reachability is NEVER on the poll — only when the user asks — so it adds no background load.
// The kind→label text lives in the shared devices model (one source, translation-ready); this view renders it.
var DEVICE_TEST_PATH = { peer: '/api/peer-test', cloud: '/api/cloud-test', sftp: '/api/sftp-test' };
// One glyph per connection kind, keyed off the same kind token as the label above — so a row's icon is decided in one
// place, is language-independent, and matches the leading icon tile used on the cards and in the Manage rows. The
// reachability dot rides the tile as a corner pip (see .dev-ic in the CSS), so state stays separate from identity.
var DEVICE_KIND_ICON = {
	peer: '<rect x="4" y="3" width="9" height="18" rx="2"/><path d="M8.5 18h.01"/><path d="M15 7h5v10a2 2 0 0 1-2 2h-3"/>',
	cloud: '<path d="M7 18a4 4 0 0 1-.5-8A6 6 0 0 1 18 9.5a3.5 3.5 0 0 1-.5 8.5Z"/>',
	sftp: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
	serve: '<path d="M4.5 12a7.5 7.5 0 0 1 15 0"/><path d="M8 12a4 4 0 0 1 8 0"/><circle cx="12" cy="12" r="1.5"/>'
};
// Fleet nodes are all machines, so one icon covers them; the per-node health rides the same corner pip.
var FLEET_ICON = '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>';
// A reachability probe reads the endpoint's own {ok,...} body (which may be ok:false) — so, unlike api(), it must NOT
// throw on a not-ok result. It returns the parsed body for the model to interpret, and a soft failure on any error.
function probeApi(path, body) {
	var opts = { headers: { 'X-Vdisk': '1' } };
	if (body) { opts.method = 'POST'; opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
	return fetch(path, opts).then(function (r) { return r.json(); }).catch(function (e) { return { ok: false, error: (e && e.message) || 'Network error' }; });
}
function deviceRowHtml(d) {
	var actions = '';
	if (d.testable) actions += '<button type="button" class="ghost-btn dev-test" data-test>Test</button>';
	if (d.removable) actions += '<button type="button" class="link-btn danger dev-remove" data-remove>Remove</button>';
	return '<div class="dev-row" data-kind="' + esc(d.kind) + '" data-id="' + esc(String(d.id)) + '">'
		+ '<span class="dev-ic" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">' + (DEVICE_KIND_ICON[d.kind] || '') + '</svg>'
		+ '<span class="dev-dot dev-dot-' + (d.live ? 'live' : 'unknown') + '" data-devdot title="' + (d.live ? 'Serving' : 'Not checked yet') + '"></span></span>'
		+ '<div class="dev-main"><div class="dev-label">' + esc(d.label) + '</div>'
		+ '<div class="dev-sub">' + esc(window.VaultDevices.deviceKindLabel(d.kind)) + (d.sub ? ' · ' + esc(d.sub) : '') + '</div>'
		+ '<div class="dev-note" data-note></div></div>'
		+ '<div class="dev-actions">' + actions + '</div></div>';
}
function renderDevices() {
	var state = lastState || {};
	var list = window.VaultDevices.deviceList(state);
	var host = $('#devicesList'); if (!host) return;
	host.innerHTML = list.map(deviceRowHtml).join('');
	var empty = $('#devicesEmpty'); if (empty) empty.hidden = list.length > 0;
	var check = $('#devicesCheckAll'); if (check) check.hidden = !list.some(function (d) { return d.testable; });
	var act = window.VaultDevices.recentActivity(state);
	var ah = $('#devicesActivity');
	if (ah) ah.innerHTML = act.length
		? act.map(function (a) { return '<div class="dev-evt dev-evt-' + esc(a.level) + '"><span class="dev-evt-text">' + esc(a.text) + '</span><span class="dev-evt-when">' + esc(relTime(a.atMs)) + '</span></div>'; }).join('')
		: '<div class="muted">No recent activity.</div>';
}
function testDeviceRow(row) {
	var kind = row.getAttribute('data-kind'), id = row.getAttribute('data-id');
	var dot = row.querySelector('[data-devdot]'); if (dot) dot.className = 'dev-dot dev-dot-testing';
	var body = kind === 'cloud' ? { id: id, remotePath: '' } : { id: id };
	return probeApi(DEVICE_TEST_PATH[kind], body).then(function (res) {
		var v = window.VaultDevices.reachabilityFrom(kind, res);
		if (dot) dot.className = 'dev-dot dev-dot-' + (v.reachable ? 'ok' : 'bad');
		var n = row.querySelector('[data-note]'); if (n) n.textContent = v.note || '';
		return v;
	});
}
function removeDeviceRow(row) {
	var id = row.getAttribute('data-id');
	uiConfirm({ title: 'Remove device', message: 'Stop trusting this paired device? You can pair it again later with a fresh code.', confirmLabel: 'Remove', danger: true }).then(function (yes) {
		if (!yes) return;
		withBusy(function () { return api('/api/peer-remove', { id: id }); }).then(function () { toast('Removed'); renderDevices(); refresh(); }).catch(function (e) { toast((e && e.message) || 'Could not remove', true); });
	});
}
// Devices is now an in-page section the rail switches to; its render and message-clear run in the section's show hook
// (see showSection). Kept as a named function so existing callers (e.g. the dashboard Connectivity tile) still work.
function openDevices() { if (window.showSection) window.showSection('devices'); }
function initDevices() {
	var check = $('#devicesCheckAll');
	if (check) check.addEventListener('click', guarded(function () {
		var rows = Array.prototype.slice.call(document.querySelectorAll('#devicesList .dev-row')).filter(function (r) { return r.querySelector('[data-test]'); });
		if (!rows.length) return Promise.resolve();
		var msg = $('#devicesCheckMsg'); if (msg) msg.textContent = 'Checking ' + rows.length + '…';
		rows.forEach(function (r) { var dot = r.querySelector('[data-devdot]'); if (dot) dot.className = 'dev-dot dev-dot-testing'; });
		// Bounded fan-out (4 at a time) so many connections never open an unbounded burst of engine probes.
		return window.VaultDevices.mapLimit(rows, 4, function (row) { return testDeviceRow(row); }).then(function (results) {
			var okCount = results.filter(function (v) { return v && v.reachable; }).length;
			if (msg) msg.textContent = okCount + ' of ' + rows.length + ' reachable';
		});
	}));
	var listEl = $('#devicesList');
	if (listEl) listEl.addEventListener('click', function (e) {
		var row = e.target.closest && e.target.closest('.dev-row'); if (!row) return;
		if (e.target.closest('[data-test]')) { guarded(function () { return testDeviceRow(row); })(); return; }
		if (e.target.closest('[data-remove]')) { removeDeviceRow(row); }
	});
}

// ---- Fleet (multi-node hub) ----
// Watch other Vaultonaut nodes from one place. The server polls each node's /health in the background and puts the
// cached snapshot in state.fleet; this only renders it and drives add/remove. All list/rollup logic is in the shared,
// unit-tested fleet model. Enrolling a node reaches out once to verify it before saving (server-side).
var FLEET_DOT = { online: 'ok', degraded: 'bad', unreachable: 'warn', unknown: 'unknown' };
function fleetRowHtml(n) {
	return '<div class="dev-row" data-id="' + esc(String(n.id)) + '">'
		+ '<span class="dev-ic" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">' + FLEET_ICON + '</svg>'
		+ '<span class="dev-dot dev-dot-' + (FLEET_DOT[n.status] || 'unknown') + '" title="' + esc(n.status) + '"></span></span>'
		+ '<div class="dev-main"><div class="dev-label">' + esc(n.label) + '</div>'
		+ '<div class="dev-sub">' + esc(n.sub) + '</div>'
		+ '<div class="dev-note">' + esc(n.detail) + '</div></div>'
		+ '<div class="dev-actions">'
		+ '<button type="button" class="ghost-btn fleet-act" data-fleet-action="refresh" title="Re-run this node\'s health check">Refresh</button>'
		+ '<button type="button" class="ghost-btn fleet-act" data-fleet-action="lock-all" title="Lock (unmount) every vault on this node now">Lock</button>'
		+ '<button type="button" class="link-btn danger fleet-remove" data-remove>Remove</button></div></div>';
}
function renderFleet() {
	var list = (window.VaultFleet ? window.VaultFleet.nodeList(lastState || {}) : []);
	var host = $('#fleetList'); if (!host) return;
	host.innerHTML = list.map(fleetRowHtml).join('');
	var empty = $('#fleetEmpty'); if (empty) empty.hidden = list.length > 0;
}
// Fleet is now an in-page section the rail switches to; render + message-clear run in the section's show hook.
function openFleet() { if (window.showSection) window.showSection('fleet'); }
function initFleet() {
	var add = $('#fleetAdd');
	if (add) add.addEventListener('click', guarded(function () {
		var label = ($('#fleetLabel') || {}).value, url = ($('#fleetUrl') || {}).value, token = ($('#fleetToken') || {}).value;
		var msg = $('#fleetAddMsg');
		if (!url || !token) { if (msg) msg.textContent = 'Enter the node address and a token.'; return Promise.resolve(); }
		if (msg) msg.textContent = 'Checking…';
		return withBusy(function () { return api('/api/fleet-add', { label: label, url: url, token: token }); }).then(function () {
			if (msg) msg.textContent = 'Added.';
			var l = $('#fleetLabel'), u = $('#fleetUrl'), t = $('#fleetToken'); if (l) l.value = ''; if (u) u.value = ''; if (t) t.value = '';
			refresh(); setTimeout(renderFleet, 300);
		}).catch(function (e) { if (msg) msg.textContent = (e && e.message) || 'Could not add that node.'; });
	}));
	var listEl = $('#fleetList');
	if (listEl) listEl.addEventListener('click', function (e) {
		var row = e.target.closest && e.target.closest('.dev-row'); if (!row) return;
		var id = row.getAttribute('data-id');
		// A safe cross-node action (refresh its health, or lock it). Lock asks first — it unmounts the node's vaults.
		var actBtn = e.target.closest && e.target.closest('[data-fleet-action]');
		if (actBtn) {
			var action = actBtn.getAttribute('data-fleet-action');
			var run = function () { withBusy(function () { return api('/api/fleet-action', { id: id, action: action }); }).then(function () { toast(action === 'lock-all' ? 'Locked that node' : 'Refreshed'); refresh(); setTimeout(renderFleet, 300); }).catch(function (err) { toast((err && err.message) || 'The action did not complete', true); }); };
			if (action === 'lock-all') { uiConfirm({ title: 'Lock node', message: 'Lock every vault on this node now? It flushes first; a vault with a file open stays unlocked.', confirmLabel: 'Lock node', danger: true }).then(function (yes) { if (yes) run(); }); }
			else { run(); }
			return;
		}
		if (!e.target.closest('[data-remove]')) return;
		uiConfirm({ title: 'Remove node', message: 'Stop watching this node? It keeps running and is unaffected; you can add it again anytime.', confirmLabel: 'Remove', danger: true }).then(function (yes) {
			if (!yes) return;
			withBusy(function () { return api('/api/fleet-remove', { id: id }); }).then(function () { toast('Removed'); renderFleet(); refresh(); }).catch(function (err) { toast((err && err.message) || 'Could not remove', true); });
		});
	});
}

// Remember whether the overview is expanded, per browser. Wrapped in try/catch so a private window or blocked storage
// never breaks the page; the panel just defaults to open.
function initDashboardPanel() {
	// One delegated click handler for every dashboard tile action, so re-renders never need to rebind.
	var host = $('#dashboard');
	if (host) host.addEventListener('click', function (e) { var b = e.target.closest && e.target.closest('.dtile-action'); if (b) dashboardAction(b.getAttribute('data-action')); });
	// The header status pill opens the Overview section (where the dashboard tiles live).
	var pill = $('#statusPill');
	if (pill) pill.addEventListener('click', function () { if (window.showSection) window.showSection('overview'); });
}

// Reflect the integrity status in the notification bell. The panel always lists the current findings (the integrity
// section, rendered above, lives inside the dropdown), and the "all clear" line shows when there are none. The BADGE,
// though, is an "unseen" marker: it shows the count only while the current finding-set has not been dismissed. Opening
// the bell dismisses it (marks the current set seen), so the badge clears once you have looked — and returns on its own
// if the findings later CHANGE (a new signature). The environment banner is separate and deliberately not counted.
const NOTIF_SEEN_KEY = 'vdisk-notif-seen';
function currentNotifSig() {
	const integrityEl = $('#integrity');
	if (!integrityEl || integrityEl.hidden) return '';
	const findings = ((lastSelfCheck && lastSelfCheck.findings) || []).filter(f => f.check !== 'engine' && f.check !== 'driver');
	return findings.length ? integritySig(findings) : '';
}
function updateNotifBadge() {
	const integrityEl = $('#integrity');
	const showing = integrityEl && !integrityEl.hidden;
	const findings = ((lastSelfCheck && lastSelfCheck.findings) || []).filter(f => f.check !== 'engine' && f.check !== 'driver');
	const n = showing ? findings.length : 0;
	const sig = n ? integritySig(findings) : '';
	let seen = ''; try { seen = localStorage.getItem(NOTIF_SEEN_KEY) || ''; } catch (_) {}
	const unseen = n > 0 && sig !== seen;
	const badge = $('#notifBadge'); if (badge) { badge.hidden = !unseen; badge.textContent = unseen ? String(n) : ''; }
	const clear = $('#notifClear'); if (clear) clear.hidden = n > 0;
	// Announce new findings to assistive tech: #integrity sits inside the panel, so while the panel is closed it is out
	// of the a11y tree and never spoken. Mirror the count into this always-present live region instead — but only while
	// the panel is closed, so an open panel (whose #integrity announces the detail) is not read out twice. Write only on
	// change so polling does not re-announce the same message.
	const panel = $('#notifPanel');
	const panelOpen = !!(panel && !panel.hidden);
	const announce = $('#notifAnnounce');
	if (announce) {
		const msg = (unseen && !panelOpen) ? ('System check found ' + n + ' item' + (n === 1 ? '' : 's') + ' to review. Open notifications from the bell.') : '';
		if (announce.textContent !== msg) announce.textContent = msg;
	}
}
// Dismiss the current findings: remember their signature so the badge stays clear until the findings change.
function markNotifSeen() { try { localStorage.setItem(NOTIF_SEEN_KEY, currentNotifSig()); } catch (_) {} updateNotifBadge(); }
// The bell toggles its dropdown; a click outside or Escape closes it. Opening it dismisses the badge (you've looked).
(function () {
	const btn = $('#notifBtn'), panel = $('#notifPanel');
	if (!btn || !panel) return;
	const setOpen = (open) => { panel.hidden = !open; btn.setAttribute('aria-expanded', String(open)); if (open) markNotifSeen(); };
	btn.addEventListener('click', (e) => { e.stopPropagation(); setOpen(panel.hidden); });
	document.addEventListener('click', (e) => { if (!panel.hidden && !panel.contains(e.target) && !btn.contains(e.target)) setOpen(false); });
	// Escape closes the dropdown and returns focus to the bell, so a keyboard user is not dropped onto <body>.
	document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !panel.hidden) { setOpen(false); btn.focus(); } });
})();

// The small self-heal badge on a vault's name: a live "updating" state while recovery data is being rebuilt in the
// background; a brief "just updated" confirmation right after; otherwise a quiet marker that protection is present. The
// recovery index is rewritten on every refresh, so its createdAt is the last-updated time. Showing a short "just
// updated" window makes the signal durable: the live "updating" pill is easy to miss because the list polls every few
// seconds and only while the window is focused, so a background refresh often finishes before the user looks back.
function recoveryBadge(v) {
	const r = v.recovery;
	if (!r) return '';
	if (r.refreshing) return ` <span class="badge updating" title="Rebuilding recovery data after your changes">updating ${r.refreshPercent != null ? Number(r.refreshPercent) + '%' : '…'}</span>`;
	if (r.protected) {
		const when = r.createdAt ? Date.parse(r.createdAt) : NaN;
		const title = isFinite(when) ? 'Self-healing recovery data last updated ' + new Date(when).toLocaleString() : 'Self-healing recovery data is present';
		const justUpdated = isFinite(when) && (Date.now() - when) < 120000; // 2 minutes — long enough to survive the poll/focus gap
		return justUpdated
			? ` <span class="badge protected" title="${esc(title)}">self-heal ✓ updated</span>`
			: ` <span class="badge protected" title="${esc(title)}">self-heal</span>`;
	}
	return '';
}
// The mirror badge: a live "syncing" state during a background sync, otherwise a quiet marker that a
// two-way mirror is set up (with a dot when the last sync left conflicts to resolve).
function mirrorBadge(v) {
	const m = v.mirror;
	if (!m || !m.configured) return '';
	if (m.syncing) return ' <span class="badge updating" title="Syncing the mirror">syncing…</span>';
	const warn = m.lastConflicts ? ' •' : '';
	return ` <span class="badge mirror" title="Two-way mirror is set up">mirror${warn}</span>`;
}
// The node/serve badge: shown when this machine is serving the vault so another can mirror to it.
function servingBadge(v) { return (v.serving && v.serving.serving) ? ' <span class="badge serving" title="Serving as a node for another machine to mirror to">serving</span>' : ''; }
// The vault's LIVE status badges — the ones with a moving state a background task drives: the self-heal "updating"
// pill, the mirror "syncing" pill, and the serving marker. Grouped so they can be refreshed in place (see renderVaults)
// even while a "More" menu or a dialog is open and the full card list must not be rebuilt — otherwise opening More
// would freeze the very self-heal signal the user opened it to act on.
function liveBadgesHtml(v) { return recoveryBadge(v) + mirrorBadge(v) + servingBadge(v); }
// ---- Manage surface: the grouped home for every advanced per-vault action (replaces the old "More" dropdown) ----
// Each row carries the same data-act as before, so the existing handlers run unchanged. The same gating the old menu
// used is applied here: an action tagged { needsUnmount } is shown DISABLED with an "unmount first" hint while the
// vault is mounted (the delegated handler turns a click into that hint; the server is the real guard via
// assertUnmounted), and a { needsLocal } action is omitted for a cloud vault (its data lives at the provider).
const MANAGE_ICON = {
	rename: '<path d="M20.6 13.4 12 22l-9-9V4a1 1 0 0 1 1-1h8l8.6 8.6a1 1 0 0 1 0 1.4Z"/><circle cx="7.5" cy="7.5" r="1.5"/>',
	keys: '<circle cx="8" cy="15" r="3"/><path d="M10 13l6-6 3 3-2 2"/>',
	passwd: '<rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
	consent: '<path d="M12 3l7 3v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3Z"/><path d="m9 12 2 2 4-4"/>',
	members: '<circle cx="9" cy="8" r="3"/><path d="M3 20c0-3 2.7-5 6-5s6 2 6 5"/><path d="M16 8a3 3 0 0 1 0 6"/>',
	tamper: '<path d="M12 3l7 3v5c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3Z"/><path d="m9 12 2 2 4-4"/>',
	protect: '<path d="M20 12a8 8 0 1 1-2.3-5.6M20 4v4h-4"/>',
	share: '<circle cx="7" cy="12" r="2.5"/><circle cx="17" cy="6" r="2.5"/><circle cx="17" cy="18" r="2.5"/><path d="M9.2 11 15 7M9.2 13 15 17"/>',
	emergency: '<circle cx="12" cy="12" r="9"/><path d="M12 8v4l3 2"/>',
	serve: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
	mirror: '<path d="M4 8h12l-3-3M20 16H8l3 3"/>',
	'move-to-node': '<rect x="3" y="4" width="7" height="16" rx="1.5"/><rect x="14" y="4" width="7" height="16" rx="1.5"/><path d="M10 12h4M13 10l2 2-2 2"/>',
	mobile: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
	'notes-mode': '<path d="M6 3h11a2 2 0 0 1 2 2v16H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Z"/><path d="M8 7h7M8 11h7M8 15h4"/>', // notes/password book
	backup: '<path d="M12 3v12M8 11l4 4 4-4"/><path d="M5 21h14"/>',
	'restore-from-backup': '<path d="M12 3v9M8.5 8.5 12 12l3.5-3.5"/><path d="M5 14v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3"/>', // download the backup copy back down INTO the vault
	versions: '<path d="M3 12a9 9 0 1 0 3-6.7M3 4v4h4"/><path d="M12 8v4l3 2"/>',
	disperse: '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.6 7.6 11 15M16.4 7.6 13 15"/>',
	remove: '<path d="M5 7h14M9 7V5h6v2M6 7l1 13h10l1-13"/>',
	destroy: '<path d="M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>'
};
// [act, label, description, opts] — opts mirrors the old moreBtn gating, plus notServing (hide "Serve" while serving).
const MANAGE_GROUPS = [
	['Security', [
		['rename', 'Name & description', 'Set the vault’s encrypted name and description', {}],
		['keys', 'Keys & rotation', 'Rotate encryption keys, manage key slots', {}],
		['passwd', 'Change password', 'Update the vault password', {}],
		['consent', 'Require approval on unlock', 'Ask before each unlock and record it in the ledger', {}],
		['members', 'Members', 'Who can open this shared vault', { needsUnmount: true }],
		['tamper', 'Tamper check', 'Verify nothing has been altered', { needsUnmount: true }],
		['protect', 'Self-healing', 'Auto-repair from built-in redundancy', { needsUnmount: true, needsLocal: true }]
	]],
	['Sharing & access', [
		['share', 'Share with a group', 'Give people read or write access', {}],
		['emergency', 'Emergency access', 'A trusted contact after inactivity', { needsUnmount: true, needsLocal: true }],
		['serve', 'Serve as a node', 'Offer this vault to your other devices', { needsUnmount: true, needsLocal: true, notServing: true }],
		['move-to-node', 'Move to another node', 'Copy it to a fleet node and retire it here', { needsUnmount: true, needsLocal: true, needsFleet: true }],
		['mirror', 'Mirror', 'Two-way sync to another location', { needsUnmount: true, needsLocal: true }],
		['mobile', 'View files & notes', 'Read the contents without mounting', {}],
		['notes-mode', 'Password manager', 'Open secure items without mounting a drive', {}]
	]],
	['Storage & backups', [
		['backup', 'Back up', 'Copy the encrypted store off-site', { needsUnmount: true, needsLocal: true }],
		['restore-from-backup', 'Restore from backup', 'Replace this vault with its backup copy', { needsUnmount: true, needsLocal: true, needsBackup: true }],
		['versions', 'Version history', 'Restore an earlier snapshot', { needsUnmount: true }],
		['disperse', 'Split across places', 'Shard across multiple locations', { needsUnmount: true, needsLocal: true }]
	]],
	['Danger zone', [
		['remove', 'Remove from list', 'Forget it here — your files are kept', {}],
		['destroy', 'Delete permanently', 'Erase the keys and data for good', { needsUnmount: true, danger: true }]
	]]
];
function manageRow(v, spec) {
	let [act, label, desc, opts] = spec;
	// The consent toggle shows its current state in the row (it flips on tap rather than opening a dialog).
	if (act === 'consent') desc = v.consentOnUse ? 'On — every unlock asks for approval and is recorded. Tap to turn off.' : 'Off — tap to require approval on each unlock and record it in the ledger.';
	if (opts.needsLocal && v.cloud) return '';                          // local-only action: never valid for a cloud vault
	if (opts.needsBackup && !v.backupDest) return '';                   // "Restore from backup" only once a backup has actually been made (v.backupDest is the recorded copy)
	if (opts.notServing && v.serving && v.serving.serving) return '';   // "Serve" is hidden while the vault is already serving
	if (opts.needsFleet && !(lastState && lastState.fleet && lastState.fleet.length)) return ''; // "Move to a node" only shows once a fleet node is enrolled
	const blocked = !!opts.needsUnmount && v.mounted;
	const cls = 'arow' + (opts.danger ? ' danger' : '') + (blocked ? ' disabled' : '');
	const extra = blocked ? ' data-blocked="unmount" aria-disabled="true" title="Lock this vault first to use this"' : '';
	return `<button type="button" class="${cls}" data-act="${act}" data-path="${esc(v.path)}" data-name="${esc(v.name)}"${extra}>`
		+ `<span class="ai"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${MANAGE_ICON[act] || ''}</svg></span>`
		+ `<span class="arow-t"><b>${esc(label)}</b><span class="arow-d">${esc(desc)}</span></span>`
		+ `<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m9 6 6 6-6 6"/></svg></button>`;
}
function openManage(path, name) {
	const v = vaultsByPath[path]; if (!v) return;
	setName($('#manageVaultName'), name || v.name || '');
	// Carry the vault's identity tile into the header, tinted by its real state (vaultStatus) and reusing the same icon
	// constants as the card — so Manage continues visually from the card, with no second copy of the glyph or the state
	// rule to drift.
	const mi = $('#manageIcon');
	if (mi) { mi.className = 'vault-icon st-' + vaultStatus(v) + ' ' + (v.cloud ? 'cloud' : 'local'); mi.innerHTML = v.cloud ? VAULT_ICON_CLOUD : VAULT_ICON_LOCAL; }
	const wrap = $('#manageGroups');
	if (wrap) {
		wrap.innerHTML = MANAGE_GROUPS.map(([title, rows]) => {
			const html = rows.map((r) => manageRow(v, r)).filter(Boolean).join('');
			if (!html) return '';
			const danger = title === 'Danger zone' ? ' danger' : '';
			return `<div class="manage-group${danger}"><div class="manage-group-label">${esc(title)}</div><div class="alist">${html}</div></div>`;
		}).join('');
	}
	const d = $('#manageDialog'); if (d && d.showModal) d.showModal();
}
// The card's leading identity icon: a lock for a local vault (its ciphertext lives on this machine) and a cloud
// for a cloud vault (its ciphertext lives at the provider). Purely a visual cue for where the data sits — the
// authoritative local/cloud handling is elsewhere (v.cloud drives which actions are offered). Marked aria-hidden
// because the same distinction is already in the text ("Cloud" path / the cloud-only action set), so a screen
// reader is not read a redundant glyph. Inline SVG (currentColor) so it themes for free and loads nothing.
const VAULT_ICON_LOCAL = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>';
const VAULT_ICON_CLOUD = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18a4 4 0 0 1-.5-8A6 6 0 0 1 18 9.5a3.5 3.5 0 0 1-.5 8.5Z"/><path d="M12 12v3.5M10.3 13.7 12 12l1.7 1.7"/></svg>';
// One source of truth for a vault's at-a-glance state, used by BOTH the status badge and the identity-icon tint below,
// so the two can never drift. 'invalid' = the folder can't be read; 'notresponding' = mounted but the drive wedged;
// 'mounted' = open; 'idle' = present and locked. Pure and synchronous — safe to call on every card render.
function vaultStatus(v) {
	if (!v.valid) return 'invalid';
	if (v.mounted && v.responsive === false) return 'notresponding';
	if (v.mounted) return 'mounted';
	return 'idle';
}
// The identity tile. The lock-vs-cloud GLYPH says where the ciphertext lives; the TINT (st-<status>) encodes the
// vault's state, the same rule the dashboard tiles follow (badge tint = state). Neither is color-alone — the status
// badge beside the name states the state in words, and the glyph shape carries the type.
function vaultIcon(v) {
	return `<div class="vault-icon st-${vaultStatus(v)} ${v.cloud ? 'cloud' : 'local'}" aria-hidden="true">${v.cloud ? VAULT_ICON_CLOUD : VAULT_ICON_LOCAL}</div>`;
}
// Small inline icons for the per-card path tools (currentColor, so they theme for free and load nothing).
const COPY_ICON = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>';
const EYE_ICON = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF_ICON = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 3l18 18M10.6 10.6a3 3 0 0 0 4.2 4.2M9.9 5.2A9.8 9.8 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3 3.7M6.1 6.1A17 17 0 0 0 2 12s3.5 7 10 7a9.7 9.7 0 0 0 3.9-.8"/></svg>';
// Privacy screen: when on, vault names and paths render blurred until the user reveals a card. `revealedPaths` holds
// the paths the user has deliberately shown; it is cleared when the window loses focus so a walk-away re-hides them.
let privacyScreen = false;
let undercoverActive = false; // true while the full-screen disguise is up; suppresses status popovers so nothing peeks through
const revealedPaths = new Set();
// The per-vault color tag picker: a small dot showing the current color that opens a swatch popover. A color is an
// at-a-glance trust / sensitivity signal (assign red to your most sensitive vault, and so on). The names are a fixed
// palette mapped to theme tokens in CSS, so a color is never a raw value and always fits every theme. Keyboard-native
// (real buttons); the popover closes on a click elsewhere (wired once in initColorPickers).
var VAULT_COLOR_NAMES = ['red', 'amber', 'green', 'blue', 'purple', 'slate'];
function colorPicker(v) {
	var cur = v.color || 'none';
	var swatches = VAULT_COLOR_NAMES.concat(['none']).map(function (c) {
		var on = (v.color === c || (!v.color && c === 'none')) ? ' on' : '';
		return '<button type="button" class="color-sw color-sw-' + c + on + '" data-act="set-color" data-color="' + c + '" data-path="' + esc(v.path) + '" title="' + c + '" aria-label="' + (c === 'none' ? 'No color' : c) + '"></button>';
	}).join('');
	return '<span class="color-wrap"><button type="button" class="color-btn" data-act="color-toggle" title="Set a color tag" aria-label="Set a color tag" aria-haspopup="true" aria-expanded="false"><span class="color-dot color-dot-' + esc(cur) + '"></span></button>'
		+ '<span class="color-pop" data-color-pop hidden>' + swatches + '</span></span>';
}
function initColorPickers() {
	// Close any open color popover on a click that is not inside one (or on its toggle). Wired once.
	document.addEventListener('click', function (e) {
		var inWrap = e.target.closest && e.target.closest('.color-wrap');
		document.querySelectorAll('.color-pop:not([hidden])').forEach(function (p) {
			if (!inWrap || !p.parentNode.contains(e.target) || e.target.closest('[data-act="set-color"]')) { p.hidden = true; var btn = p.parentNode.querySelector('.color-btn'); if (btn) btn.setAttribute('aria-expanded', 'false'); }
		});
	}, true);
}
function vaultCard(v) {
	const status = vaultStatus(v); // single source for both the badge (below) and the identity-icon tint (vaultIcon)
	const stuck = status === 'notresponding'; // wedged or engine-dead but still mounted
	const isServing = !!(v.serving && v.serving.serving);
	const hidden = privacyScreen && !revealedPaths.has(v.path); // blur this card's name + path until the user reveals it
	const badge = status === 'invalid' ? '<span class="badge invalid" title="The vault folder can’t be read right now — it may have been moved or renamed, or its drive isn’t connected">unreachable</span>'
		: status === 'notresponding' ? '<span class="badge notresponding">not responding</span>'
			: status === 'mounted' ? '<span class="badge mounted">mounted</span>'
				: '<span class="badge idle">idle</span>';
	// Two tiers keep the card uncluttered: the handful of actions people reach for daily stay in view, while
	// key management, sharing, storage, and the destructive actions live in the Manage surface (one grouped
	// dialog). Every button still routes through the same delegated click handler.
	const actions = [];
	if (v.valid && stuck) {
		// Recovery is one click and needs no reboot: force-release the wedged drive.
		actions.push(`<button class="primary-btn" data-act="force-unmount" data-target="${esc(v.mountpoint)}" data-name="${esc(v.name)}">Force lock</button>`);
	} else if (v.valid && v.mounted) {
		actions.push(`<button class="ghost-btn" data-act="reveal" data-path="${esc(v.mountpoint)}">Reveal</button>`);
		actions.push(`<button class="ghost-btn" data-act="add-files" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Add files</button>`);
		actions.push(`<button class="ghost-btn" data-act="notes" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Passwords</button>`);
		actions.push(`<button class="ghost-btn" data-act="search" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Search</button>`);
		actions.push(`<button class="ghost-btn danger" data-act="unmount" data-target="${esc(v.mountpoint)}" data-name="${esc(v.name)}">Lock</button>`);
	} else if (v.valid && isServing) {
		// While serving, the vault is offered to other machines, not mounted here — offer to stop.
		actions.push(`<button class="primary-btn danger" data-act="serve" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Stop serving</button>`);
	} else if (v.valid) {
		// A favorite with a device key (Touch ID / Windows Hello / a security key) enrolled opens in one tap.
		const oneTap = v.favorite && v.biometric && v.biometric.length && secKeyOK;
		if (oneTap) actions.push(`<button class="primary-btn" data-act="bio-mount" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Unlock with ${deviceUnlockLabel()}</button>`);
		actions.push(`<button class="${oneTap ? 'ghost-btn' : 'primary-btn'}" data-act="mount" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Unlock</button>`);
	}
	// One "Manage" button opens the grouped Manage surface (Keys, Password, Sharing, Storage, Remove, Delete…).
	// It is populated on open (openManage), reusing the same data-act values, with the "needs an unmounted vault"
	// gating applied there — so the card stays to the daily actions plus this single entry point.
	if (v.valid) actions.push(`<button class="ghost-btn" data-act="manage" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Manage</button>`);
	// An unreachable vault (moved, renamed, or on a disconnected drive) cannot be mounted or managed, so it would
	// otherwise show no actions at all — leaving the user unable to act on the "Remove only forgets it here" note.
	// Offer Remove directly on the card so a stale entry is never stuck on the list; it forgets the entry only and
	// never deletes files, using the same confirm-guarded action the Manage surface exposes.
	else actions.push(`<button class="ghost-btn danger" data-act="remove" data-path="${esc(v.path)}" data-name="${esc(v.name)}">Remove</button>`);
	const note = stuck ? `<div class="path stuck-note">This vault stopped responding. Click “Force lock” to recover it — no reboot needed.</div>`
		: (!v.valid ? `<div class="path invalid-note">This vault can’t be read right now. Its folder may have been moved or renamed, or its drive may be disconnected — reconnect it, or add the vault again from its new location. “Remove” only forgets it here; your files are not deleted.</div>` : '');
	return `<div class="card${stuck ? ' card-stuck' : ''}" data-key="${esc(v.path)}"${v.color ? ` data-color="${esc(v.color)}"` : ''} role="listitem">
			${vaultIcon(v)}
		<div class="info">
			<div class="name"><button class="star-btn${v.favorite ? ' on' : ''}" data-act="favorite" data-path="${esc(v.path)}" data-on="${v.favorite ? '0' : '1'}" aria-pressed="${v.favorite ? 'true' : 'false'}" title="${v.favorite ? 'Remove from favorites' : 'Add to favorites'}" aria-label="${v.favorite ? 'Remove from favorites' : 'Add to favorites'}">${v.favorite ? '★' : '☆'}</button>${colorPicker(v)} <span dir="auto"${hidden ? ' class="blurred"' : ''}>${esc(v.name)}</span> ${badge}${v.sealed ? ' <span class="badge sealed" title="Strict tamper tripwire is active">sealed</span>' : ''}${v.worm ? ` <span class="badge" title="Tamper-proof: every saved version is locked for ${esc(String(v.worm.retainDays))} days and cannot be deleted or overwritten (Object Lock)">tamper-proof</span>` : ''} <span class="live-badges" data-live-path="${esc(v.path)}">${liveBadgesHtml(v)}</span></div>
			<div class="path-line">
				<span class="path${hidden ? ' blurred' : ''}" dir="auto">${esc(v.mounted ? (v.mountpointDisplay || v.mountpoint) + '  ←  ' + (v.pathDisplay || v.path) : (v.pathDisplay || v.path))}</span>
				<span class="path-tools">
					<button type="button" class="path-tool" data-act="copy-path" data-path="${esc(v.path)}" title="Copy the full folder path" aria-label="Copy the full folder path">${COPY_ICON}</button>
					${privacyScreen ? `<button type="button" class="path-tool" data-act="toggle-priv" data-path="${esc(v.path)}" title="${hidden ? 'Show the name and path' : 'Hide the name and path'}" aria-label="${hidden ? 'Show the name and path' : 'Hide the name and path'}" aria-pressed="${hidden ? 'false' : 'true'}">${hidden ? EYE_ICON : EYE_OFF_ICON}</button>` : ''}
				</span>
			</div>
			${v.description ? `<div class="vault-desc${hidden ? ' blurred' : ''}" dir="auto">${esc(v.description)}</div>` : ''}
			${sizeCell(v)}
			${note}
		</div>
		<div class="actions">${actions.join('')}</div>
	</div>`;
}

// The "storage used" line under a vault's path. Offered ONLY while the vault is mounted, which keeps decoys
// deniable: an unmounted vault never shows a footprint. When the decoy feature is in use the server measures the
// MOUNTED contents, so a decoy unlock reports the decoy's size; otherwise, for a local vault, it measures the
// on-disk ciphertext store (the same size, but reliable on every platform — a mount walk can read 0 B on Windows).
// On-demand: a full walk, so it never runs on
// the status poll. The figure it shows is a snapshot from the last click; the shown value stays clickable so it can
// be rechecked after files change (with a ↻ cue), rather than silently going stale.
function sizeCell(v) {
	if (!v.valid || !v.mounted) return '';
	const s = vaultSizes[v.path];
	if (s === '…') return '<div class="path vault-size">Storage used: calculating…</div>';
	const p = esc(v.path);
	if (s) return '<div class="path vault-size"><button type="button" class="link-btn size-btn" data-act="size" data-path="' + p + '" title="Recheck — this is a snapshot, not live">Storage used: ' + esc(s) + ' <span class="size-recheck" aria-hidden="true">↻</span></button></div>';
	return '<div class="path vault-size"><button type="button" class="link-btn size-btn" data-act="size" data-path="' + p + '">Show storage used</button></div>';
}

// Parse one vaultCard() HTML string into its single root element. A <template> parses any card markup without
// running scripts, and returns null rather than throwing on malformed input, so a bad card can never abort the poll.
function cardEl(html) {
	try { const t = document.createElement('template'); t.innerHTML = html; return t.content.firstElementChild; } catch (_) { return null; }
}
// Refresh only the per-vault live-status badges inside `root`, in place. The badges carry the self-heal "updating"
// and mirror "syncing" pills, which must keep moving even when the card around them is deliberately left untouched
// (a card with its menu open, or the whole list while a dialog is open). Matched by dataset — not a CSS selector —
// so an arbitrary vault path can never break the lookup, and written only when the badge HTML actually changed.
// Guarded so a DOM hiccup can never throw into the poll loop.
function refreshLiveBadges(root) {
	try {
		root.querySelectorAll('.live-badges').forEach(span => {
			const v = vaultsByPath[span.dataset.livePath];
			if (!v) return;
			const h = liveBadgesHtml(v);
			if (span.innerHTML !== h) span.innerHTML = h;
		});
	} catch (_) {}
}
// Render the vault list from the latest state. Factored out of refresh() so an in-place update (e.g. a computed
// storage size) can redraw the cards without a fresh network poll. Favorites first.
//
// The list is reconciled per card, not rebuilt wholesale: each card is keyed by its vault path (data-key) and
// carries a signature — the exact HTML vaultCard() produced for it (kept in lastCardSig). On every render we add
// cards that are new, remove cards whose vault is gone, reorder to the favorites-first order, and replace ONLY the
// cards whose signature changed. A card that did not change keeps its live DOM node, so focus, scroll, text
// selection, and any open per-card control are never disturbed, and the work stays O(number of vaults) per poll
// with no wholesale relayout.
//
// Two focus-safety rules are preserved. A card with its "More" menu open is not replaced while open — swapping it
// would detach the summary its menu returns focus to — so just that one card is deferred (its live badges still
// refresh) and its stale signature is kept, so the next unobstructed render replaces it once the menu closes. And
// while any dialog is open the whole list is left in place (only live badges refresh), because a card-opened dialog
// (Manage) returns focus to a card button, and reordering or replacing cards beneath it could detach that target;
// lastCardSig is left stale so the next unobstructed render does a full keyed reconciliation. `force` overrides the
// dialog hold: it is passed only by the Settings privacy-screen toggle, a global control whose own dialog keeps its
// focus and is unaffected by the cards being reconciled beneath it.
function renderVaults(force) {
	const vaults = (lastState && lastState.vaults) || [];
	vaultsByPath = {};
	vaults.forEach(v => { vaultsByPath[v.path] = v; });
	// Privacy screen state, read fresh each render. When off, forget any reveals; and drop reveals for vaults that are
	// gone, so the set never grows or leaks a stale path.
	privacyScreen = !!(lastState && lastState.settings && lastState.settings.privacyScreen);
	if (!privacyScreen) revealedPaths.clear();
	else for (const p of [...revealedPaths]) if (!vaultsByPath[p]) revealedPaths.delete(p);
	// Drop a cached storage size once its vault is unmounted or gone, so a re-mount recomputes rather than showing a
	// stale figure (and nothing lingers for a removed vault).
	for (const p of Object.keys(vaultSizes)) { const v = vaultsByPath[p]; if (!v || !v.mounted) delete vaultSizes[p]; }
	const list = $('#vaults'); if (!list) return;
	const ordered = vaults.slice().sort((a, b) => (Number(!!b.favorite) - Number(!!a.favorite)));
	if (!force && document.querySelector('dialog[open]')) {
		// A dialog is open: leave every card node in place (a card-opened dialog returns focus to one of them) and
		// refresh only the live badges, so progress pills keep moving. lastCardSig is left stale on purpose, so the
		// next unobstructed render reconciles the list fully. Remember that a reconciliation is owed: the close
		// listener below fetches fresh state the moment the last dialog closes, so a just-mounted vault's new
		// actions (Reveal, Add files, Unmount…) appear immediately instead of waiting for a poll or the next action.
		renderDeferred = true;
		refreshLiveBadges(list);
	} else {
		renderDeferred = false;
		// Keyed, per-card reconciliation. Index the current card nodes by their vault key, then walk the desired
		// (favorites-first) order deciding for each vault whether to keep, replace, or create its card; anything left
		// over is a gone vault and is removed. A fresh signature map is built from scratch each render, so it can never
		// grow beyond the current vault count or retain a removed vault.
		const nextSig = {};
		const keep = new Set();
		const focusRestore = []; // cards replaced while they held focus: refocus the same (or first) action after insertion
		const byKey = new Map();
		for (const el of Array.from(list.children)) { const k = el.dataset && el.dataset.key; if (k != null && !byKey.has(k)) byKey.set(k, el); }
		const desired = [];
		for (const v of ordered) {
			// Key on the SAME value the DOM carries: data-key is esc(v.path), and reading it back as el.dataset.key
			// yields stripUnsafe(v.path) (HTML entities round-trip on parse, but the control/bidi strip does not). Keying
			// the diff on the raw path would miss the node for a path containing a stripped character and rebuild that
			// card every poll. strip() mirrors VaultSafe.stripUnsafe (the same neutralizer esc uses).
			const key = strip(v.path);
			let html; try { html = vaultCard(v); } catch (_) { continue; } // a bad card is skipped, never thrown into the poll
			const cur = byKey.get(key);
			let el;
			const hasOpenPopover = !!(cur && cur.querySelector('.color-pop:not([hidden])'));
			const holdsFocus = !!(cur && cur.contains(document.activeElement));
			if (cur && hasOpenPopover) {
				// This card has an OPEN control (the color popover): keep its node so a replace cannot close the popover.
				// Refresh only its live badges so a progress pill keeps moving, and keep the stale signature so the next
				// render (once the popover is closed) reconciles it fully. (Replaces a stale guard that looked for a menu
				// the card no longer has, so a badge flip while the picker was open used to destroy the picker.)
				el = cur; refreshLiveBadges(el);
				nextSig[key] = Object.prototype.hasOwnProperty.call(lastCardSig, key) ? lastCardSig[key] : html;
			} else if (cur && holdsFocus && lastCardSig[key] === html) {
				el = cur; nextSig[key] = html; // unchanged — reuse the live node as-is (no focus loss)
			} else if (cur && holdsFocus) {
				// The card CHANGED while it held keyboard focus. This is the normal post-mount case: the native dialog
				// closes and returns focus to the Mount button, which would otherwise pin the stale card (still showing
				// Mount/Manage) forever. Replace it so the new actions appear, and refocus the equivalent control — or the
				// first action — once the fresh node is in the document, so keyboard focus is never dropped to the body.
				const act = (document.activeElement && document.activeElement.dataset && document.activeElement.dataset.act) || null;
				const fresh = cardEl(html);
				if (fresh) { el = fresh; nextSig[key] = html; focusRestore.push({ el, act }); }
				else { el = cur; nextSig[key] = lastCardSig[key]; }
			} else if (cur && lastCardSig[key] === html) {
				el = cur; nextSig[key] = html; // unchanged — reuse the live node as-is
			} else {
				// New vault, or a changed card: build a fresh node. If parsing ever fails, keep the old node (when any)
				// rather than dropping the vault from the list.
				el = cardEl(html);
				if (el) { nextSig[key] = html; } else if (cur) { el = cur; nextSig[key] = lastCardSig[key]; } else { continue; }
			}
			keep.add(el); desired.push(el);
		}
		// Remove gone vaults and the superseded nodes of replaced cards (any child not in the keep set).
		for (const el of Array.from(list.children)) if (!keep.has(el)) { try { el.remove(); } catch (_) {} }
		// Put the kept/new nodes into the desired order with the fewest moves: each node is placed right after the
		// previous one only when it is not already there, so unchanged, correctly-ordered cards are never touched.
		let prev = null;
		for (const el of desired) { const after = prev ? prev.nextSibling : list.firstChild; if (el !== after) list.insertBefore(el, after); prev = el; }
		// Now that the replacements are connected, restore focus. Prefer the same action the user had focused; when it
		// no longer exists (Mount becomes Reveal/Add files after a mount), land on the card's first action.
		for (const f of focusRestore) {
			try {
				const same = f.act ? Array.from(f.el.querySelectorAll('[data-act]')).find(b => b.dataset.act === f.act) : null;
				const target = same || f.el.querySelector('.actions button');
				if (target) target.focus();
			} catch (_) {}
		}
		lastCardSig = nextSig;
	}
	const nv = $('#noVaults'); if (nv) nv.hidden = vaults.length > 0;
	const count = $('#vaultCount'); if (count) count.textContent = vaults.length ? String(vaults.length) : '';
	// Bulk-remove affordance: when two or more vaults are unreachable, offer one control to forget them all at once.
	// Below two, the per-card Remove button is enough, so the bar stays hidden. Updated on every poll so it appears and
	// disappears as vaults come and go, and always outside the card-list rebuild guard so it stays current.
	const ubar = $('#unreachableBar');
	if (ubar) {
		const unreachable = vaults.filter(v => !v.valid).length;
		ubar.hidden = unreachable < 2;
		if (!ubar.hidden) { const um = $('#unreachableMsg'); if (um) um.textContent = unreachable + ' vaults can’t be read right now.'; }
	}
}

let refreshing = false;
let refreshQueued = false; // a refresh arrived while one was in flight; run once more after it settles (never drop it)
let renderDeferred = false; // a dialog was open when the list tried to reconcile; owed a fresh render on close
let lastPollError = null; // the last poll-failure message shown, so a briefly-unreachable service is announced ONCE, not every 5s
async function refresh() {
	if (isBusy()) return; // an action is in flight and will refresh when it finishes
	if (refreshing) { refreshQueued = true; return; } // coalesce, but do not lose, a request made during a slow poll
	refreshing = true;
	try {
		const { state } = await api('/api/state', null, { timeoutMs: 15000 });
		lastState = state;
		// The focused password-manager page reuses this one state poll but hides the entire app shell. Render only what
		// that page can show (the vault picker) and skip the dashboard, settings controls, vault cards, and search
		// restoration, so a focused session does no work for invisible UI. The normal page runs the full render below.
		if (NOTES_MODE) {
			renderNotesModeVaults();
			lastPollError = null;
			return;
		}
		renderEnv(state.doctor);
		renderIntegrity(state.selfCheck);
		updateNotifBadge();
		renderDashboard(state);
		try { renderCloudSelect(); } catch (_) {}
		// Per-vault decoy protection needs no session gate: the vault list is always the real list, and a decoy
		// is resolved only at mount time when a vault's own unlock fails. Which vaults are protected is hidden.
		const logout = $('#logoutBtn'); if (logout) logout.hidden = !(state.auth && state.auth.enabled); // shown only when a login is in force
		renderVaults();
		try { maybeRestoreSearchReturn(); } catch (_) {} // returning from a search-opened file: re-open the search on its results
		if (NOTES_MODE) renderNotesModeVaults();
		const al = $('#autoLock');
		if (al && document.activeElement !== al) al.value = String((state.settings && state.settings.autoLockMinutes) || 0);
		const aa = $('#autoAttest');
		if (aa && document.activeElement !== aa) aa.checked = !!(state.settings && state.settings.autoAttest);
		const los = $('#lockOnSleep');
		if (los && document.activeElement !== los) los.checked = !!(state.settings && state.settings.lockOnSleep);
		const aan = $('#autoAnonymize');
		if (aan && document.activeElement !== aan) aan.checked = (state.settings && state.settings.autoAnonymize) !== false; // on by default
		const psw = $('#privacyScreen');
		if (psw && document.activeElement !== psw) psw.checked = !!(state.settings && state.settings.privacyScreen);
		const ssd = $('#strictSecretDisplay');
		if (ssd && document.activeElement !== ssd) ssd.checked = !!(state.settings && state.settings.strictSecretDisplay);
		const exs = $('#exposureScan');
		if (exs && document.activeElement !== exs) exs.checked = (state.settings && state.settings.exposureScan) !== false; // on by default
		const auc = $('#autoUpdateCheck');
		if (auc && document.activeElement !== auc) auc.checked = !!(state.settings && state.settings.autoUpdateCheck);
		const ocrT = $('#ocrToggle');
		if (ocrT && document.activeElement !== ocrT) ocrT.checked = !!(state.settings && state.settings.ocr);
		const kdl = $('#keepDiagnosticLog');
		if (kdl && document.activeElement !== kdl) kdl.checked = !!(state.settings && state.settings.keepDiagnosticLog);
		// Only overwrite the version line from the poll when the user is not mid-manual-check and a stored status
		// exists; a null status leaves the default prompt (or a just-shown manual result) in place. The in-flight
		// manual check sets a dataset latch (see the Check-now handler), which is language- and wording-independent
		// where the previous exact-text compare was not.
		const ust = $('#updateStatusText');
		if (state.settings && state.settings.updateStatus && ust && ust.dataset.checking !== '1') renderUpdateStatus(state.settings.updateStatus);
		const bw = $('#bwLimit'), bwp = $('#bwPreset');
		if (bw && bwp && document.activeElement !== bw && document.activeElement !== bwp) applyBwToUI((state.settings && state.settings.bwlimit) || '');
		const p2p = $('#p2pMode');
		if (p2p && document.activeElement !== p2p) p2p.value = (state.settings && state.settings.p2pMode) || 'auto';
		// File-version retention and wedged-drive auto-restart: reflect the saved values, but never yank a control the
		// user is actively changing. A select whose saved value is not one of its presets falls back to its first option
		// via a guarded set (setSelect only assigns when the value exists), so a power-user's custom number is not misread.
		setSelect('#versionsKeep', state.settings && state.settings.versionsKeep, 10);
		setSelect('#versionsMaxAgeDays', state.settings && state.settings.versionsMaxAgeDays, 0);
		setSelect('#versionsMaxSizeMB', state.settings && state.settings.versionsMaxSizeMB, 0);
		const wr = $('#wedgeRestart');
		if (wr && document.activeElement !== wr) wr.checked = !!(state.settings && state.settings.wedgeRestart);
		const arm = $('#autoRecoverMount');
		if (arm && document.activeElement !== arm) arm.checked = !!(state.settings && state.settings.autoRecoverMount);
		const arc = $('#autoReconnect');
		if (arc && document.activeElement !== arc) arc.checked = !(state.settings && state.settings.autoReconnect === false); // ON by default
		const hint = $('#createHint');
		if (hint && state.vaultsDir) hint.textContent = 'Type a name to keep it in ' + state.vaultsDir + ', or Browse to put it on an external drive or any other folder. Copy a vault folder to any machine to take it with you.';
		lastPollError = null; // a successful poll clears the "announced" latch, so a later, genuinely new failure is shown again
	} catch (e) {
		// The background poll runs every 5 seconds. When the local service is briefly unreachable — which the app
		// itself can trigger by installing start-at-login or updating — an unconditional toast would fire every 5s
		// and, because an error toast is an assertive live region, interrupt a screen reader each time with a cryptic
		// "Failed to fetch." Announce a given failure only ONCE (until it changes or a poll succeeds), and phrase a
		// connection loss plainly. A user-initiated action still surfaces its own errors through its own handler.
		const raw = (e && e.message) || 'Something went wrong.';
		const connLost = /failed to fetch|networkerror|load failed|did not respond in time|fetch/i.test(raw);
		const msg = connLost ? 'Lost contact with the app — it may be restarting. Retrying…' : raw;
		if (msg !== lastPollError) { lastPollError = msg; toast(msg, true); }
	}
	finally {
		refreshing = false;
		if (refreshQueued) { refreshQueued = false; setTimeout(() => { refresh(); }, 0); }
	}
}

// Force-release a mount to recover a stuck or wedged drive (no reboot). Shared by the
// "not responding" card action and the fallback offered when a normal unmount fails.
// Returns 'ok', 'declined', or 'failed'.
async function forceUnmount(target, name, { message, success = 'Recovered', btn } = {}) {
	const okd = await uiConfirm({ title: 'Force lock', message, confirmLabel: 'Force lock', danger: true });
	if (!okd) return 'declined';
	try {
		if (btn) btn.disabled = true;
		const r = await withBusy(() => api('/api/unmount', { target, force: true }));
		// A force unmount usually succeeds. If the drive is STILL mounted (r.ok === false) it is wedged — on macOS a
		// file server that stopped responding. Offer the explicit last-resort recovery, which stops the drive's
		// process and releases it, usually avoiding a restart.
		if (r && r.ok === false) { if (btn) btn.disabled = false; return await recoverWedged(target, name, btn); }
		toast(success); refresh(); return 'ok';
	} catch (e) { toast(e.message, true); if (btn) btn.disabled = false; return 'failed'; }
}
// The last resort for a wedged drive a plain force could not release. Confirmed separately because it forcibly stops
// the drive's file-server process; on the rare occasion even this cannot free it, the app says a restart is the last
// option. Nothing in the vault is lost either way (a wedged drive holds no un-flushed writes this can save).
async function recoverWedged(target, name, btn) {
	const okd = await uiConfirm({ title: 'Recover wedged drive', message: 'The drive "' + name + '" is stuck and a normal force could not release it. Recovery will stop its file-server process and release it, usually without a restart. Nothing in the vault is lost. Continue?', confirmLabel: 'Recover', danger: true }); // message is set via textContent (uiConfirm), which escapes on its own — passing esc(name) here would double-escape
	if (!okd) return 'declined';
	try {
		if (btn) btn.disabled = true;
		const r = await withBusy(() => api('/api/unmount', { target, recover: true }));
		if (r && r.stuck) { toast('The drive is wedged and could not be released — restarting the computer is the last option. Nothing in the vault is lost.', true); refresh(); return 'failed'; }
		toast(r && r.recovered ? 'Recovered the wedged drive — no restart needed.' : 'Recovered'); refresh(); return 'ok';
	} catch (e) { toast(e.message, true); if (btn) btn.disabled = false; return 'failed'; }
}

// Cancel buttons are plain (non-submit) buttons so that pressing Enter in a dialog triggers the
// PRIMARY action (Mount, Change password, Confirm) instead of Cancel. Close the dialog here, with
// returnValue 'cancel' so confirm()/submit handlers still see it as a cancel.
document.addEventListener('click', (ev) => {
	const cancel = ev.target.closest('button[value="cancel"]');
	if (cancel) { const dlg = cancel.closest('dialog'); if (dlg) dlg.close('cancel'); }
});

// ---- Actions (event delegation) ----
document.addEventListener('click', async (ev) => {
	const btn = ev.target.closest('button[data-act]');
	if (!btn) return;
	// A More-menu action that needs a settled vault is shown disabled while mounted; a click just explains why,
	// so the hint reaches touch users too (no hover tooltip there) without ever starting the action.
	if (btn.dataset.blocked === 'unmount') { toast('Lock this vault first to use this.', true); return; }
	const act = btn.dataset.act;
	// Copy the REAL full folder path (not the ~-collapsed display) so it can be pasted straight into a file manager or a
	// terminal — a quiet way to reach a vault's folder even while the privacy screen keeps it blurred on screen.
	if (act === 'copy-path') {
		const p = btn.dataset.path || '';
		let done = false;
		try { if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(p); done = true; } } catch (_) {}
		if (!done) { try { const ta = document.createElement('textarea'); ta.value = p; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); done = document.execCommand('copy'); ta.remove(); } catch (_) {} }
		toast(done ? 'Full path copied' : 'Could not copy the path', !done);
		return;
	}
	// Privacy screen: reveal or re-hide this one card's name and path. A deliberate click, so a glance never exposes it.
	if (act === 'toggle-priv') {
		const p = btn.dataset.path || '';
		if (revealedPaths.has(p)) revealedPaths.delete(p); else revealedPaths.add(p);
		renderVaults();
		return;
	}
	if (act === 'manage') { openManage(btn.dataset.path, btn.dataset.name); return; }
	// A Manage-surface row (the blocked ones already returned above) closes the Manage dialog first, so its target
	// dialog opens cleanly instead of stacking on top of Manage.
	if (btn.closest('#manageDialog')) { const md = $('#manageDialog'); if (md && md.open) md.close(); }
	if (act === 'mount') { openMount(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'add-files') { openImport(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'rename') { openRename(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'notes') { openNotes(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'notes-mode') { location.href = '/notes?path=' + encodeURIComponent(btn.dataset.path || ''); return; }
	if (act === 'search') { openSearch(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'versions') { openVersions(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'members') { openMembers(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'emergency') { openEmergency(btn.dataset.path); return; }
	if (act === 'favorite') { toggleFavorite(btn.dataset.path, btn.dataset.on === '1'); return; }
	// Color tag: the dot toggles the swatch popover; a swatch sets (or clears) this vault's color and refreshes.
	if (act === 'color-toggle') { const pop = btn.parentNode.querySelector('[data-color-pop]'); if (pop) { const show = pop.hidden; pop.hidden = !show; btn.setAttribute('aria-expanded', show ? 'true' : 'false'); } return; }
	if (act === 'set-color') {
		const c = btn.dataset.color === 'none' ? '' : btn.dataset.color;
		try { await withBusy(() => api('/api/vault-color', { path: btn.dataset.path, color: c })); refresh(); } catch (e) { toast((e && e.message) || 'Could not set the color', true); }
		return;
	}
	if (act === 'bio-mount') { quickBioMount(btn.dataset.path); return; }
	if (act === 'passwd') { openPasswd(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'consent') { const cv = vaultsByPath[btn.dataset.path] || {}; const on = !cv.consentOnUse; try { await withBusy(() => api('/api/consent-on-use', { path: btn.dataset.path, on })); toast(on ? 'Approval now required on unlock — each unlock is recorded in the ledger' : 'Approval on unlock turned off'); refresh(); if ($('#manageDialog').open) openManage(btn.dataset.path, btn.dataset.name); } catch (e) { toast(e.message, true); } return; }
	if (act === 'tamper') { openTamper(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'protect') { openProtect(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'mirror') { openMirror(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'serve') { openServe(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'move-to-node') { openMove(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'keys') { openKeys(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'share') { openShare(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'mobile') { openMobile(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'disperse') { openDisperse(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'destroy') { openDestroy(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'size') {
		const p = btn.dataset.path;
		vaultSizes[p] = '…'; renderVaults(); // show "calculating…" at once
		try { const r = await api('/api/vault-size', { path: p }); vaultSizes[p] = fmtBytes(r.bytes) + (r.truncated ? ' or more' : ''); }
		catch (e) { vaultSizes[p] = undefined; toast(e.message, true); }
		renderVaults();
		return;
	}
		if (act === 'backup') { openBackup(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'restore-from-backup') { restoreFromBackup(btn.dataset.path, btn.dataset.name); return; }
	if (act === 'remove') {
		const rv = vaultsByPath[btn.dataset.path] || {};
		let message = 'Remove "' + btn.dataset.name + '" from this list? This only forgets it here — your encrypted files are NOT deleted, and you can add it back anytime by its folder.';
		message += rv.cloud
			? ' Its encrypted data stays in the cloud, and the provider may keep versions or backups even after a later delete. To make it truly unrecoverable, use “Delete permanently” in this vault’s Manage panel instead — that destroys the keys, so the cloud data can never be decrypted again.'
			: ' To permanently destroy the keys so this copy can never be opened again, use “Delete permanently” in this vault’s Manage panel instead.';
		message += ' Either way, any Recovery Kit, recovery key, threshold shares, or emergency seal you exported still holds a working key — destroy those too, or the data can be brought back.';
		const okd = await uiConfirm({ title: 'Remove vault', message, confirmLabel: 'Remove', danger: true });
		if (!okd) return;
		try { await withBusy(() => api('/api/remove-vault', { path: btn.dataset.path })); toast('Removed from the list'); refresh(); }
		catch (e) { toast(e.message, true); }
		return;
	}
	if (act === 'force-unmount') {
		await forceUnmount(btn.dataset.target, btn.dataset.name, {
			message: 'Force-release “' + btn.dataset.name + '”? This recovers a drive that stopped responding immediately — no reboot needed. Any writes still in progress may be lost.',
			btn
		});
		return;
	}
	if (act === 'unmount') {
		const okd = await uiConfirm({
			title: 'Lock vault',
			message: 'Lock "' + btn.dataset.name + '"? Make sure no apps are still using its drive. Any writes are flushed before it locks.',
			confirmLabel: 'Lock', danger: true
		});
		if (!okd) return;
		try { btn.disabled = true; await withBusy(() => api('/api/unmount', { target: btn.dataset.target })); toast('Locked'); refresh(); }
		catch (e) {
			btn.disabled = false;
			// "flushing" means the vault is still safely saving buffered changes and was left mounted so nothing is
			// lost — NOT a stuck drive. Tell the user to wait and retry, and never offer force here (force would
			// discard the very writes still being saved).
			if (e.flushing) { toast('Still saving buffered changes — nothing is lost. Wait a moment, then unmount again.', true); refresh(); return; }
			// A normal unmount can fail if the drive is stuck (an app still holding it, or a
			// stale mount left by a crashed engine). Offer a force-release as an override.
			const r = await forceUnmount(btn.dataset.target, btn.dataset.name, {
				message: '“' + btn.dataset.name + '” did not unmount (' + e.message + '). Force-release it now? This skips the flush, so writes still in progress may be lost.',
				success: 'Force-unmounted', btn
			});
			if (r === 'declined') toast(e.message, true); // keep the original reason visible if they don't force
		}
		return;
	}
	try {
		await withBusy(async () => {
			if (act === 'reveal') { await api('/api/reveal', { path: btn.dataset.path }); }
			else if (act === 'install-driver') {
				btn.disabled = true; toast('Downloading the driver installer…');
				const r = await api('/api/install-driver', {});
				if (r.launched) toast('Installer opened — complete it, then click Refresh.');
				// A command the user has to read and run — keep it up (dismiss by clicking) instead of on a timer.
				else if (r.instructions) toast('Run this to install the driver: ' + r.instructions + '  (click to dismiss)', false, { sticky: true });
				btn.disabled = false;
			}
		});
		refresh();
	} catch (e) { toast(e.message, true); btn.disabled = false; }
});

// ---- Mount dialog ----
let mountTarget = null, mountBiometric = [];
function openMount(path, name) {
	mountTarget = path;
	const mv = vaultsByPath[path] || {};
	mountBiometric = mv.biometric || [];
	setName($('#mountName'), name);
	// Echo the vault's identity tile in the dialog header, so unlocking visually continues from the card you clicked.
	// The vault is idle here (about to be opened), so the tile keeps the idle tint; only the lock-vs-cloud glyph varies.
	// Reuses the same icon constants as the card, so there is no second copy of the glyph to drift.
	const mi = $('#mountIcon');
	if (mi) { mi.className = 'vault-icon st-idle ' + (mv.cloud ? 'cloud' : 'local'); mi.innerHTML = mv.cloud ? VAULT_ICON_CLOUD : VAULT_ICON_LOCAL; }
	$('#mountPass').value = '';
	if (window.hidePwReveals) window.hidePwReveals($('#mountDialog')); // a reveal left on from a previous unlock must not show the next password
	if ($('#mountReadCap')) $('#mountReadCap').value = '';
	// Prefill the mount options this vault was last mounted with (favorites), so a repeat mount is
	// one click with your preferred settings. Defaults to all-off for a vault mounted here before.
	const prefs = (vaultsByPath[path] && vaultsByPath[path].mountPrefs) || {};
	$('#mountReadOnly').checked = !!prefs.readOnly;
	if ($('#mountWorkingDisk')) $('#mountWorkingDisk').checked = !!prefs.workingDisk;
	if ($('#mountStreaming')) $('#mountStreaming').checked = !!prefs.streaming;
	// "Full working disk" and "Streaming" are opposites (one caches everything, the other nothing), so ticking one
	// clears the other — the UI should never show both selected even though the backend resolves a conflict on its own.
	// onchange (not addEventListener) so re-opening the dialog never stacks duplicate handlers.
	if ($('#mountWorkingDisk') && $('#mountStreaming')) {
		$('#mountWorkingDisk').onchange = function () { if (this.checked) $('#mountStreaming').checked = false; };
		$('#mountStreaming').onchange = function () { if (this.checked) $('#mountWorkingDisk').checked = false; };
	}
	if ($('#mountFuseBackend')) $('#mountFuseBackend').checked = prefs.fuseBackend === 'smb';
	// Offer device-key unlock (Touch ID / Windows Hello / a security key) only when this vault is enrolled and the
	// browser can do WebAuthn on localhost. Gated on secKeyOK (the broader capability) so a security key works even
	// on a machine with no platform authenticator; the label adapts to what this machine has.
	const bioBtn = $('#mountBio');
	if (bioBtn) { bioBtn.hidden = !(secKeyOK && mountBiometric.length); bioBtn.textContent = 'Unlock with ' + deviceUnlockLabel(); }
	// Offer keyfile unlock only when this vault has a keyfile slot.
	const kfBtn = $('#mountKeyfileBtn');
	const hasKeyfile = !!(vaultsByPath[path] && vaultsByPath[path].keyfile);
	if (kfBtn) kfBtn.hidden = !hasKeyfile || !secureContext(); // a keyfile unlock needs a secure context; hide it on plain http rather than fail after the file is picked
	// A threshold key is stored as a keyfile slot, so offer share-unlock whenever the vault has one.
	const sw = $('#mountSharesWrap'); if (sw) { sw.hidden = !hasKeyfile; sw.open = false; if ($('#mountShares')) $('#mountShares').value = ''; }
	$('#mountDialog').showModal();
	setTimeout(() => $('#mountPass').focus(), 50);
}
// Mark or unmark a vault as a favorite (surfaced first, one-tap unlock).
async function toggleFavorite(path, on) {
	try { await api('/api/favorite', { path, on }); refresh(); }
	catch (e) { toast(e.message, true); }
}
// One-tap unlock for a favorite with biometric enrolled: derive the device key from the platform
// authenticator and mount directly, no dialog and no typed password. Reuses the same WebAuthn path the
// mount dialog uses; the tool still stores no password — the device authenticator releases the key.
async function quickBioMount(path) {
	const descriptors = (vaultsByPath[path] && vaultsByPath[path].biometric) || [];
	if (!descriptors.length) return toast('No device unlock is set up for this vault yet — open Keys to add Touch ID or a security key.', true);
	try {
		toast('Waiting for your device — touch your key or sensor…');
		const deviceKey = await bioDerive(descriptors);
		toast(((vaultsByPath[path] || {}).cloud) ? 'Unlocking… cloud storage can take a moment.' : 'Unlocking…', false, ((vaultsByPath[path] || {}).cloud) ? { sticky: true } : {});
		const r = await withBusy(() => api('/api/mount', { path, password: deviceKey }));
		toast('Unlocked at ' + r.mountpoint);
		refresh();
	} catch (e) { toast(e.message || 'Biometric unlock failed', true); }
}
// Perform the mount with a given secret (a typed password or a biometric device key).
async function doMount(password, over = {}) {
	// Consent-on-use: if this vault requires explicit approval on each unlock, confirm before proceeding. The server
	// then records this unlock in the vault's tamper-evident ledger, so the ledger becomes a signed history of every
	// use of the key. Skipped on a force re-attempt (the same unlock the user already approved).
	if (!over.force) {
		const cv = vaultsByPath[mountTarget] || {};
		if (cv.consentOnUse && !(await uiConfirm({ title: 'Approve this unlock', message: 'This vault requires your approval each time it is unlocked, and every unlock is recorded in its tamper-evident ledger. Unlock “' + (cv.name || 'this vault') + '” now?', confirmLabel: 'Approve & unlock', danger: false }))) return;
	}
	const readOnly = over.readOnly != null ? over.readOnly : $('#mountReadOnly').checked;
	const force = !!over.force;
	const workingDisk = $('#mountWorkingDisk') ? $('#mountWorkingDisk').checked : false;
	const streaming = $('#mountStreaming') ? $('#mountStreaming').checked : false;
	// A view-only link (read capability) or threshold-key shares can stand in for a typed password.
	const readCap = $('#mountReadCap') ? $('#mountReadCap').value.trim() : '';
	const sharesRaw = $('#mountShares') ? $('#mountShares').value.trim() : '';
	const keyShares = sharesRaw ? sharesRaw.split(/[\n,]+/).map(s => s.trim()).filter(Boolean) : null;
	if (!password && !keyShares && !readCap) { toast('Enter the password, paste threshold-key shares, or a view-only link.', true); return; }
	// Read the wait on the button itself too, so the feedback is impossible to miss even if the toast is dismissed.
	const goBtn = $('#mountGo');
	const goLabel = goBtn ? goBtn.textContent : '';
	if (goBtn) goBtn.textContent = 'Unlocking…';
	try {
		// Sticky + cloud-aware while it runs: a cloud mount can take several seconds (and longer on a slow link), so a
		// timed toast would vanish and leave the user guessing. The success/error toast below replaces it; the submit
		// button stays disabled by onDialogSubmit meanwhile, so it always reads as working.
		const isCloudTarget = !!(vaultsByPath[mountTarget] || {}).cloud;
		// Keep the progress line up for the whole mount. A short timed toast could vanish before a slow key derivation
		// or a big vault finishes, leaving a disabled button as the only cue. The success/error toast replaces it.
		toast(isCloudTarget ? 'Unlocking… cloud storage can take a moment.' : 'Unlocking…', false, isCloudTarget ? { sticky: true } : { duration: 60000 });
		const body = { path: mountTarget, readOnly, workingDisk, streaming, force };
		if ($('#mountFuseBackend') && $('#mountFuseBackend').checked) body.fuseBackend = 'smb'; // macOS: SMB transport
		if (readCap) body.readCap = readCap; else if (keyShares) body.keyShares = keyShares; else body.password = password;
		const r = await withBusy(() => api('/api/mount', body));
		$('#mountDialog').close();
		// Surface read-only up front: a share recipient (or anyone who unlocked with a read-only key) otherwise sees an
		// ordinary mounted drive and only discovers the limit when their first save fails with a bare OS write error.
		const cacheNote = r.mode === 'off' ? ' (streaming — no cache)' : (r.inRam ? ' (buffer in memory)' : '');
		const note = (r.readOnly ? ' — read-only' : '') + cacheNote;
		toast('Unlocked at ' + r.mountpoint + note);
		if (r.ramDowngraded) toast('You asked for a working disk, but no in-memory RAM disk could be set up, so it fell back to streaming (in-place editing is off). On Windows, install the ImDisk driver to enable it.', true);
		refresh();
		// Automatic tamper detection. An interrupted-session change is the owner's own writes from a
		// session that ended abnormally (crash / hard kill / power loss); they have already been accepted
		// into the baseline, so present it as a plain, non-alarming notice rather than a tamper warning.
		if (r.tamper && r.tamper.kind === 'interrupted') {
			await uiConfirm({
				title: 'Vault wasn’t closed cleanly last time',
				message: 'Changes from that interrupted session (' + changeCounts(r.tamper).join(' · ') + ') have been accepted into the baseline. Nothing to do — this is expected after a crash or power loss.',
				confirmLabel: 'OK'
			});
		} else if (r.tamper) {
			const t = r.tamper, parts = [];
			if (t.tamper && t.tamper.length) parts.push(t.tamper.join(' '));
			parts.push(...changeCounts(t));
			await uiConfirm({
				title: '⚠ This vault changed since it was last used',
				message: parts.join(' · ') + '. Unmount, then use “Tamper check” to see the full list. If the change was intentional, take a snapshot there to accept it as the new baseline — otherwise this warning keeps showing.',
				confirmLabel: 'OK', danger: true
			});
		}
	} catch (e) {
		// The vault is mounted for writing on another machine. Offer a safe read-only mount or a forced
		// writable one (which may create sync-conflict copies), rather than just failing.
		if (e.locked && !force) {
			const go = await uiConfirm({ title: 'In use on another machine', message: e.message + '  Tip: you can also tick “Read only” to view it safely without any risk of conflicts.', confirmLabel: 'Force a writable mount', cancelLabel: 'Cancel', danger: true });
			if (go) return doMount(password, { force: true });
			hideToast(); // clear the sticky "Unlocking…" cloud toast — cancelling here would otherwise leave it up until manually dismissed
			return;
		}
		toast(e.message, true);
	} finally {
		if (goBtn) goBtn.textContent = goLabel || 'Unlock';
	}
}
// The form only submits via the primary button or Enter (Cancel is a plain button that closes the
// dialog); onDialogSubmit handles that guard.
onDialogSubmit('#mountForm', () => doMount($('#mountPass').value));
// Unlock with Touch ID / Windows Hello: derive the device key from the platform authenticator,
// then mount with it as the password.
$('#mountBio').addEventListener('click', async () => {
	try {
		toast('Waiting for your device — touch your key or sensor…');
		const deviceKey = await bioDerive(mountBiometric);
		await doMount(deviceKey);
	} catch (e) { toast(e.message || 'Biometric unlock failed', true); }
});
$('#mountKeyfileBtn').addEventListener('click', async () => {
	const file = await pickFile('mountKeyfile');
	if (!file) return;
	try {
		toast('Unlocking with the keyfile…');
		await doMount(await keyfileDigest(file)); // the keyfile's digest is the unlock secret
	} catch (e) { toast(e.message || 'Keyfile unlock failed', true); }
});

// ---- Change-password dialog ----
let passwdTarget = null;
function openPasswd(path, name) {
	passwdTarget = path;
	setName($('#passwdName'), name);
	$('#passwdOld').value = '';
	$('#passwdNew').value = '';
	$('#passwdNew2').value = '';
	$('#passwdDialog').showModal();
	setTimeout(() => $('#passwdOld').focus(), 50);
}
onDialogSubmit('#passwdForm', async () => {
	const oldPassword = $('#passwdOld').value;
	const newPassword = $('#passwdNew').value;
	if (newPassword !== $('#passwdNew2').value) return toast('New passwords do not match', true);
	try {
		await withBusy(() => api('/api/change-password', { path: passwdTarget, oldPassword, newPassword }));
		$('#passwdDialog').close();
		toast('Password changed');
	} catch (e) { toast(e.message, true); }
});

// ---- Version history dialog (prior file versions kept at the backup destination) ----
let versionsTarget = null, versionsSnapshots = [];
function openVersions(path, name) {
	versionsTarget = path; versionsSnapshots = [];
	setName($('#versionsName'), name);
	$('#versionsPw').value = '';
	$('#versionsFilterRow').hidden = true; $('#versionsFilter').value = '';
	$('#versionsList').innerHTML = '<div class="muted">Enter your password and load the history.</div>';
	$('#versionsResult').hidden = true;
	$('#versionsDialog').showModal();
	setTimeout(() => $('#versionsPw').focus(), 50);
}
// A relative-time label ("2 hours ago") from a timestamp, computed against now. Server timestamps are UTC; the browser's
// Date does the local conversion, so the label is correct in the viewer's own timezone.
function relTime(then, now) {
	if (now === undefined || now === null) now = Date.now(); // called with one arg (a timestamp against now) or two
	if (!isFinite(then) || !isFinite(now)) return ''; // a missing/unparsable time shows nothing, never "NaN … ago"
	const s = Math.max(0, Math.round((now - then) / 1000));
	if (s < 45) return 'just now';
	const m = Math.round(s / 60); if (m < 60) return m + (m === 1 ? ' min ago' : ' min ago');
	const h = Math.round(m / 60); if (h < 24) return h + (h === 1 ? ' hour ago' : ' hours ago');
	const d = Math.round(h / 24); if (d < 30) return d + (d === 1 ? ' day ago' : ' days ago');
	const mo = Math.round(d / 30); if (mo < 12) return mo + (mo === 1 ? ' month ago' : ' months ago');
	const y = Math.round(mo / 12); return y + (y === 1 ? ' yr ago' : ' yrs ago');
}
// Format a server timestamp in the VIEWER's own local time (server times are UTC; the browser converts). Returns
// `fallback` (default '') for a missing or unparsable value, so a bad time never renders as a raw ISO string or
// "Invalid Date". Single-sourced so every place that shows an absolute time does it the same, local way.
function localTime(iso, fallback) {
	if (iso == null || iso === '') return fallback || '';
	const d = new Date(iso);
	return isFinite(d.getTime()) ? d.toLocaleString() : (fallback || '');
}
// A local day-bucket label: Today / Yesterday / a local date. Buckets are by the viewer's local calendar day.
function dayLabel(d, nowD) {
	const startOf = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
	const days = Math.round((startOf(nowD) - startOf(d)) / 86400000);
	if (days === 0) return 'Today'; if (days === 1) return 'Yesterday';
	return d.toLocaleDateString(undefined, { weekday: 'short', year: 'numeric', month: 'short', day: 'numeric' });
}
// Render the loaded snapshots as a chronological timeline: newest-first, grouped into local day buckets, each snapshot a
// node on a spine that expands to its files. A non-empty filter narrows to snapshots touching a matching file and shows
// only those files (a per-file history lens). Pure front-end regrouping of the data /api/versions already returned; a
// restore reuses the existing per-file handler (the data-restore-* attributes are unchanged).
function renderVersionsTimeline() {
	const list = $('#versionsList');
	const filter = ($('#versionsFilter') && $('#versionsFilter').value || '').trim().toLowerCase();
	const now = Date.now(), nowD = new Date();
	const buckets = []; let curKey = null, cur = null, shown = 0;
	for (const s of versionsSnapshots) {
		let files = s.files || [];
		if (filter) { files = files.filter((f) => f.toLowerCase().includes(filter)); if (!files.length) continue; }
		shown++;
		const at = s.at ? Date.parse(s.at) : 0, d = at ? new Date(at) : null;
		const key = d ? d.toDateString() : (s.timestamp || 'unknown');
		if (key !== curKey) { curKey = key; cur = { label: d ? dayLabel(d, nowD) : (s.timestamp || 'Unknown'), items: [] }; buckets.push(cur); }
		const time = d ? d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' }) : (s.timestamp || '');
		const rel = d ? relTime(d.getTime(), now) : '';
		const badge = s.originLabel ? '<span class="badge">' + esc(s.originLabel) + '</span>' : '';
		const n = files.length;
		const fileItems = files.map((f) => '<li>' + esc(f) + ' <button type="button" class="link-btn" data-restore-ts="' + esc(s.timestamp) + '" data-restore-origin="' + esc(s.origin || '') + '" data-restore-file="' + esc(f) + '">Restore</button></li>').join('') || '<li class="muted">(no files)</li>';
		cur.items.push('<details class="tl-snap"' + (filter ? ' open' : '') + '><summary class="tl-snap-head"><span class="tl-time">' + esc(time) + '</span> ' + badge + ' <span class="tl-rel">' + esc(rel) + '</span><span class="tl-count">' + n + (n === 1 ? ' file' : ' files') + '</span></summary><ul class="tl-files">' + fileItems + '</ul></details>');
	}
	if (!shown) { list.innerHTML = '<div class="muted">' + (filter ? 'No versions match that file name.' : 'No prior versions yet.') + '</div>'; return; }
	list.innerHTML = buckets.map((b) => '<div class="tl-day"><div class="tl-day-head">' + esc(b.label) + '</div><div class="tl-snaps">' + b.items.join('') + '</div></div>').join('');
}
onDialogSubmit('#versionsForm', async () => {
	const password = $('#versionsPw').value;
	if (!password) return toast('Enter your password', true);
	$('#versionsList').innerHTML = '<div class="muted">Loading…</div>'; $('#versionsResult').hidden = true;
	try {
		const rep = await withBusy(() => api('/api/versions', { path: versionsTarget, password }));
		if (!rep.hasStore) { $('#versionsFilterRow').hidden = true; $('#versionsList').innerHTML = '<div class="muted">This vault has no backup or mirror yet, so it has no version history. Back it up or set up a mirror first.</div>'; return; }
		versionsSnapshots = rep.snapshots || [];
		if (!versionsSnapshots.length) { $('#versionsFilterRow').hidden = true; $('#versionsList').innerHTML = '<div class="muted">No prior versions yet — they are captured each time a backup or mirror runs after a file changes.</div>'; return; }
		$('#versionsFilterRow').hidden = false;
		renderVersionsTimeline();
	} catch (e) { $('#versionsFilterRow').hidden = true; $('#versionsList').innerHTML = '<div class="muted">' + esc(e.message) + '</div>'; }
});
if ($('#versionsFilter')) $('#versionsFilter').addEventListener('input', renderVersionsTimeline);
document.addEventListener('click', async (e) => {
	const btn = e.target.closest('#versionsList [data-restore-ts]');
	if (!btn) return;
	const password = $('#versionsPw').value;
	if (!password) return toast('Enter your password', true);
	try {
		const r = await withBusy(() => api('/api/restore-version', { path: versionsTarget, password, origin: btn.dataset.restoreOrigin || undefined, timestamp: btn.dataset.restoreTs, file: btn.dataset.restoreFile }));
		showResult($('#versionsResult'), 'ok', 'Restored as <code>' + esc(r.restoredAs) + '</code> inside the vault — the current file was not touched. Open the vault to find it.');
	} catch (err) { showResult($('#versionsResult'), 'bad', esc(err.message)); }
});

// ---- Members dialog (team / multi-user vaults) ----
let membersTarget = null;
const membersShow = makeShow('#membersResult');
function openMembers(path, name) {
	membersTarget = path;
	setName($('#membersName'), name);
	$('#membersResult').hidden = true;
	$('#membersBody').innerHTML = '<div class="muted">Loading…</div>';
	$('#membersDialog').showModal();
	loadMembers().catch(e => { $('#membersBody').innerHTML = '<div class="muted">' + esc(e.message) + '</div>'; });
}
async function loadMembers() {
	const target = membersTarget; // capture so a late response for a vault the dialog moved on from does not render into it
	const r = await api('/api/members', { path: target });
	if (membersTarget !== target) return;
	if (!r.team) {
		$('#membersBody').innerHTML =
			'<p class="hint">This vault is not a team vault yet. Enter your password to enable team access — you become the owner.</p>' +
			'<label class="field"><span>Your password</span><input type="text" class="mask" id="teamEnablePw" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" data-1p-ignore data-lpignore="true"></label>' +
			'<div class="key-actions-close actions-left"><button type="button" class="primary-btn" id="teamEnableBtn">Enable team access</button></div>';
		return;
	}
	const rows = r.members.map(m => {
		const devs = (m.deviceCount > 1) ? ('<ul class="device-list">' + m.devices.map(d => '<li class="muted fs-12">' + esc(d.label || 'device') + ' · ' + esc(d.fingerprint) + ' <button type="button" class="link-btn danger" data-remove-device="' + esc(d.slotId) + '">revoke device</button></li>').join('') + '</ul>') : '';
		const idLine = (m.deviceCount > 1) ? ('<span class="muted fs-12">' + m.deviceCount + ' devices</span>') : ('<span class="muted fs-12">' + esc(m.fingerprint) + '</span>');
		return '<li><span class="nm" dir="auto">' + esc(m.label || 'Member') + '</span> <span class="badge">' + (m.owner ? 'owner' : (m.role === 'write' ? 'read-write' : 'read-only')) + '</span> ' + idLine +
			' <button type="button" class="link-btn" data-member-owner="' + esc(m.memberId) + '" data-make="' + (m.owner ? '0' : '1') + '">' + (m.owner ? 'Demote' : 'Make owner') + '</button>' +
			' <button type="button" class="link-btn" data-add-device="' + esc(m.memberId) + '">Add device</button>' +
			' <button type="button" class="link-btn danger" data-member-remove="' + esc(m.memberId) + '">Remove</button>' + devs + '</li>';
	}).join('');
	const recText = r.recovery ? ('Owner recovery: any ' + r.recovery.k + ' of ' + r.recovery.n + ' trustees can restore owner access.' + (r.recovery.stale ? ' <strong>It was set up before the last key rotation and no longer works — set it up again below.</strong>' : '')) : 'Owner recovery is not set up yet, so no trusted people can restore a lost owner.';
	const rec = recText + ' <button type="button" class="link-btn" id="ownerRecoveryOpen">' + (r.recovery ? 'Manage owner recovery…' : 'Set up owner recovery…') + '</button>';
	$('#membersBody').innerHTML =
		'<p class="hint">Owner ' + esc(r.ownerFingerprint) + ' · roster ' + (r.rosterValid ? 'signed and valid' : '<strong>INVALID — the member list was altered</strong>') + ' · ' + rec + '</p>' +
		'<ul class="scroll-list short">' + (rows || '<li class="muted">No members yet.</li>') + '</ul>' +
		'<hr><p class="hint">Add a member by their public key (verify its fingerprint with them first):</p>' +
		'<label class="field"><span>Member public key</span><textarea id="memberPub" rows="2" spellcheck="false" class="w-full"></textarea></label>' +
		'<label class="field"><span>Name (optional)</span><input type="text" id="memberLabel"></label>' +
		'<label class="radio-row"><input type="checkbox" id="memberWrite"> <span><strong>Read-write</strong> — can change files. Leave off for read-only (recommended).</span></label>' +
		'<label class="field"><span>Your owner password</span><input type="text" class="mask" id="memberOwnerPw" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" data-1p-ignore data-lpignore="true"></label>' +
		'<div class="key-actions-close actions-left"><button type="button" class="primary-btn" id="memberAddBtn">Add member</button></div>';
}
document.addEventListener('click', async (e) => {
	if (!$('#membersDialog') || !$('#membersDialog').open) return;
	if (e.target.id === 'teamEnableBtn') {
		const password = $('#teamEnablePw').value; if (!password) return toast('Enter your password', true);
		try { await withBusy(() => api('/api/team-enable', { path: membersTarget, password })); membersShow('ok', 'Team access enabled — you are the owner.'); await loadMembers(); }
		catch (err) { membersShow('bad', esc(err.message)); }
		return;
	}
	if (e.target.id === 'ownerRecoveryOpen') { openOwnerRecovery(membersTarget); return; }
	if (e.target.id === 'memberAddBtn') {
		const memberPub = $('#memberPub').value.trim(); const password = $('#memberOwnerPw').value;
		if (!memberPub) return toast('Paste the member\'s public key', true);
		if (!password) return toast('Enter your owner password', true);
		try { const r = await withBusy(() => api('/api/member-add', { path: membersTarget, password, memberPub, role: $('#memberWrite').checked ? 'write' : 'read', label: $('#memberLabel').value.trim() })); membersShow('ok', 'Added member (fingerprint ' + esc(r.fingerprint) + ').'); await loadMembers(); }
		catch (err) { membersShow('bad', esc(err.message)); }
		return;
	}
	const ad = e.target.closest('[data-add-device]');
	if (ad) {
		const memberId = ad.dataset.addDevice;
		const devicePub = ($('#memberPub') && $('#memberPub').value.trim()) || '';
		const password = ($('#memberOwnerPw') && $('#memberOwnerPw').value) || '';
		if (!devicePub) { membersShow('bad', 'Paste the new device\'s public key in the "Member public key" field below, then click Add device.'); return; }
		if (!password) { membersShow('bad', 'Enter your owner password in the field below first.'); return; }
		try { await withBusy(() => api('/api/member-add-device', { path: membersTarget, password, memberId, devicePub })); membersShow('ok', 'Device enrolled for this member.'); await loadMembers(); }
		catch (err) { membersShow('bad', esc(err.message)); }
		return;
	}
	const rd = e.target.closest('[data-remove-device]');
	if (rd) {
		const slotId = rd.dataset.removeDevice;
		const pwEl = $('#memberOwnerPw'); const password = (pwEl && pwEl.value) || '';
		if (!password) { membersShow('bad', 'Enter your owner password in the field below, then revoke the device.'); return; }
		const okd = await uiConfirm({ title: 'Revoke device', message: 'Revoking this device re-encrypts the vault so it can never open future content; the member\'s other devices keep working. It also invalidates every other password, view-only link, recovery key, keyfile, and security-key sign-in — re-add the ones you still need afterward. Continue?', confirmLabel: 'Revoke and re-encrypt', danger: true });
		if (!okd) return;
		if (vaultReencrypting) { membersShow('bad', 'A re-encryption is already running — let it finish before starting another.'); return; }
		vaultReencrypting = true;
		try { await apiStream('/api/member-remove-device', { path: membersTarget, password, slotId, rotate: true }, (p) => { if (p && (p.label || p.percent != null)) membersShow('', esc((p.percent != null ? p.percent + '% — ' : '') + (p.label || 'Re-encrypting…'))); }); membersShow('ok', 'Device revoked — the vault was re-encrypted.'); await loadMembers(); }
		catch (err) { membersShow('bad', esc(err.message)); }
		finally { vaultReencrypting = false; }
		return;
	}
	const own = e.target.closest('[data-member-owner]');
	if (own) {
		const memberId = own.dataset.memberOwner; const makeOwner = own.dataset.make === '1';
		const pwEl = $('#memberOwnerPw'); const password = (pwEl && pwEl.value) || '';
		if (!password) { membersShow('bad', 'Enter your owner password in the field below, then change the role.'); return; }
		if (!makeOwner) { const okd = await uiConfirm({ title: 'Demote owner', message: 'Demote this owner to a plain member? They lose the ability to manage membership going forward. Note: because they held the owner key, being fully certain they can no longer manage membership means rotating owner access (remove and re-add owners).', confirmLabel: 'Demote', danger: true }); if (!okd) return; }
		try { await withBusy(() => api('/api/member-owner', { path: membersTarget, password, memberId, owner: makeOwner })); membersShow('ok', makeOwner ? 'Promoted to owner.' : 'Demoted to a plain member.'); await loadMembers(); }
		catch (err) { membersShow('bad', esc(err.message)); }
		return;
	}
	const rm = e.target.closest('[data-member-remove]');
	if (rm) {
		const memberId = rm.dataset.memberRemove;
		const pwEl = $('#memberOwnerPw'); const password = (pwEl && pwEl.value) || '';
		if (!password) { membersShow('bad', 'Enter your owner password in the field below, then remove.'); return; }
		const okd = await uiConfirm({ title: 'Remove member', message: 'Fully removing a member re-encrypts the whole vault under a new key (this needs about twice the vault size in free space), so the removed member can never open future content. It also invalidates every other password, view-only link, recovery key, keyfile, and security-key sign-in — re-add the ones you still need afterward. The rest of the team keeps working. Continue?', confirmLabel: 'Remove and re-encrypt', danger: true });
		if (!okd) return;
		if (vaultReencrypting) { membersShow('bad', 'A re-encryption is already running — let it finish before starting another.'); return; }
		vaultReencrypting = true;
		try { await apiStream('/api/member-remove', { path: membersTarget, password, memberId, rotate: true }, (p) => { if (p && (p.label || p.percent != null)) membersShow('', esc((p.percent != null ? p.percent + '% — ' : '') + (p.label || 'Re-encrypting…'))); }); membersShow('ok', 'Member removed and revoked — the vault was re-encrypted.'); await loadMembers(); }
		catch (err) { membersShow('bad', esc(err.message)); }
		finally { vaultReencrypting = false; }
		return;
	}
});

// ---- Secure notes dialog (encrypted notes stored inside the open vault) ----
let notesTarget = null, notesCurrentId = null;
let notesReadOnly = false; // the OPEN notes view is read-only (a read-only key/read cap): Save stays disabled and Delete stays hidden
// A mount-free password-manager session. When set, every note request carries its opaque id instead of a vault path;
// the server uses the same note functions either way. Cleared when the focused mode locks.
let notesSession = null;
const NOTES_MODE = !!(document.body && document.body.dataset.notesMode === '1');
// The focused-mode labels are shared with the server-rendered page (shared/notes-mode-text.js). The fallback keeps a
// missing asset from blanking the mode; the note data, types, and field kinds stay language-neutral slugs.
const NOTES_TEXT = window.VaultNotesText || {
	noVaults: 'No vaults found — open the full interface to create one', chooseVault: 'Choose a vault to open.',
	enterPassword: 'Enter the vault password.', opening: 'Opening…', couldNotOpen: 'Could not open the vault.',
	dialogTitle: 'Password manager', lock: 'Lock', vaults: 'Vaults', backToVaultsLabel: 'Back to the vault list', readOnlyTitle: 'This vault is open read-only', readOnlyNotice: 'This vault is open read-only, so items can be viewed but not changed. Reopen it with a read-write password to edit.',
	sectionItems: 'Items', sectionWatchtower: 'Watchtower', allItems: 'All items', passwordHealth: 'Password health', searchVault: 'Search this vault', newItemShort: 'New', selectItemHint: 'Select an item to view it, or start a new one.', allVaultsNav: 'All vaults', categories: { logins: 'Logins', finance: 'Finance', identity: 'Identity', keys: 'Keys & tech', notes: 'Secure notes' }
};
// A category's human label from the shared string catalog, with the slug itself as a last-resort fallback so an
// untranslated or future category never renders blank. 'all' is the special "All items" bucket.
function notesCatLabel(cat) { if (cat === 'all') return NOTES_TEXT.allItems || 'All items'; return (NOTES_TEXT.categories && NOTES_TEXT.categories[cat]) || cat; }
const notesScope = () => notesSession ? { notesSession: notesSession.id } : { path: notesTarget };
const notesShow = makeShow('#notesResult');
// One place that applies the read-only presentation (Save disabled, Delete/New/Import hidden, top notice). Used by
// BOTH the mounted notes dialog and the focused mount-free session, so the two can never disagree. `notesCurrentId`
// decides Delete when writable: it is offered only for a saved item.
function applyNotesReadOnlyUI(readOnly) {
	notesReadOnly = !!readOnly;
	const save = $('#noteSave');
	if (save) { save.disabled = notesReadOnly; if (notesReadOnly) save.title = NOTES_TEXT.readOnlyTitle; else save.removeAttribute('title'); }
	const del = $('#noteDelete'); if (del) del.hidden = notesReadOnly || !notesCurrentId;
	const imp = $('#notesImportBar'); if (imp) imp.hidden = notesReadOnly;
	const newBtn = $('#noteNew'); if (newBtn) newBtn.hidden = notesReadOnly;
	const ro = $('#notesReadOnly');
	if (ro) { ro.textContent = notesReadOnly ? NOTES_TEXT.readOnlyNotice : ''; ro.hidden = !notesReadOnly; }
}
let notesAll = [];       // the latest listing, so the filter box can narrow it without re-fetching
let notesCat = 'all';    // the selected category rail filter; 'all' or a slug from VS.CATEGORY_ORDER (metadata-only)
const VS = window.VaultSecret || null; // the shared typed-secret schema (templates, field kinds, TOTP, clipboard)
async function loadNotesList() {
	const target = notesTarget;
	const scopeKey = notesSession ? notesSession.id : ('path:' + target);
	const { notes } = await api('/api/notes-list', notesScope());
	// A late response for a vault the user navigated away from must not paint its item titles into another vault's
	// Notes dialog. Compare the SESSION too: locking and reopening the same path gives a new session id, so a stale
	// response from the old session cannot repopulate the new one (mirrors the members/keys/share loaders).
	if (scopeKey !== (notesSession ? notesSession.id : ('path:' + notesTarget))) return;
	// Precompute each note's normalized search string ONCE here, rather than re-normalizing every title + type on every
	// (debounced) keystroke in renderNotesList — so filtering a large list stays cheap.
	notesAll = (notes || []).map(n => Object.assign({}, n, { _search: ((n.title || '') + '\n' + (n.type || '')).normalize('NFC').toLowerCase() }));
	if ($('#notesFilter')) $('#notesFilter').hidden = false; // the search sits in the list header and stays visible
	if ($('#notesHealthBar')) $('#notesHealthBar').hidden = notesAll.length < 1; // health check is offered as soon as there is anything to check
	renderNotesCats();
	renderNotesList();
}
function renderNotesList() {
	const el = $('#notesList');
	// Normalize to NFC before comparing, matching the server-side search: a title stored decomposed (NFD, as macOS
	// produces) must still match an accented query typed in the browser (NFC), so the filter never misses a note.
	const q = (($('#notesFilter') && $('#notesFilter').value) || '').trim().normalize('NFC').toLowerCase();
	const icon = (t) => VS && VS.iconSvg ? VS.iconSvg(t) : ''; // our own SVG (uniform on every platform), not an emoji
	const label = (t) => VS ? VS.labelFor(t) : (t || '');
	const cat = (t) => VS ? VS.categoryFor(t) : 'keys';
	// Category + text filter. Category comes from the item TYPE only (metadata), never from content, so filtering stays
	// non-blocking and never decrypts an item to place it.
	let shown = notesCat === 'all' ? notesAll : notesAll.filter(n => cat(n.type) === notesCat);
	if (q) shown = shown.filter(n => (n._search || '').indexOf(q) >= 0);
	if (!notesAll.length) { el.innerHTML = '<div class="muted notes-list-empty">No items yet. Choose + to add your first.</div>'; return; }
	el.innerHTML = shown.length
		? shown.map(n => `<button type="button" class="note-item${n.id === notesCurrentId ? ' active' : ''}" data-note-id="${esc(n.id)}"><span class="note-badge" aria-hidden="true">${icon(n.type)}</span><span class="note-rmain"><span class="note-nm" dir="auto">${esc(n.title || '(untitled)')}</span><span class="note-sub">${esc(label(n.type))}</span></span></button>`).join('')
		: '<div class="muted notes-list-empty">No items match.</div>';
}
// The category rail: one section built from the single-source item schema (VS.CATEGORY_ORDER). Shows "All items" plus
// each category that currently has items, with a count. The icons come from the schema too, so there is no second list.
// A representative item type per category, so the rail icon comes from the SAME single-source SVG set as the item
// badges (no second icon list). "All items" uses a grid glyph. Everything is our own SVG, uniform on every platform.
var CAT_REP_TYPE = { logins: 'login', finance: 'card', identity: 'identity', keys: 'server', notes: 'note' };
function catIconFor(c) {
	if (c === 'all') return '<svg class="vs-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>';
	return (VS && VS.iconSvg) ? VS.iconSvg(CAT_REP_TYPE[c] || '') : '';
}
function renderNotesCats() {
	const el = $('#notesCats'); if (!el) return;
	const order = VS ? VS.CATEGORY_ORDER : [];
	const counts = {};
	for (const n of notesAll) { const c = VS ? VS.categoryFor(n.type) : 'keys'; counts[c] = (counts[c] || 0) + 1; }
	const chip = (c, n) => `<button type="button" class="notes-pm-navitem${c === notesCat ? ' on' : ''}" data-cat="${esc(c)}" aria-pressed="${c === notesCat}"><span class="notes-pm-ic" aria-hidden="true">${catIconFor(c)}</span><span dir="auto">${esc(notesCatLabel(c))}</span><span class="notes-pm-count">${n}</span></button>`;
	let html = `<div class="notes-pm-seclabel">${esc(NOTES_TEXT.sectionItems || 'Items')}</div>`;
	html += chip('all', notesAll.length);
	for (const c of order) if (counts[c]) html += chip(c, counts[c]);
	el.innerHTML = html;
}
// Render the password-health report. Shows only item titles and their issue tags — never any password value — and
// each row opens that item. All checks run on this computer; the optional breach check sends only a short hash prefix.
function renderHealthPanel(r) {
	const p = $('#notesHealthPanel'); if (!p) return;
	if (!r) { p.hidden = true; p.innerHTML = ''; return; }
	const c = r.counts || {}, clean = !r.items || !r.items.length;
	const tag = (kind, txt) => `<span class="hb hb-${kind}">${txt}</span>`;
	const head = clean
		? '<span class="hb hb-ok">✓ No password issues found</span>'
		: [c.exposed ? tag('bad', c.exposed + ' exposed') : '', c.weak ? tag('warn', c.weak + ' weak') : '', c.reused ? tag('warn', c.reused + ' reused') : ''].filter(Boolean).join(' ');
	let html = `<div class="health-head">${head} <span class="fine">${r.scanned} login${r.scanned === 1 ? '' : 's'} checked${r.breachChecked ? ', incl. breaches' : ''}</span></div>`;
	if (!clean) {
		html += '<ul class="health-items">' + r.items.map(it => {
			const tags = [it.issues.exposed ? tag('bad', 'exposed') : '', it.issues.weak ? tag('warn', 'weak') : '', it.issues.reused ? tag('warn', 'reused') : ''].filter(Boolean).join(' ');
			return `<li><button type="button" class="note-item health-open" data-note-id="${esc(it.id)}"><span class="note-nm" dir="auto">${esc(it.title || '(untitled)')}</span></button> ${tags}</li>`;
		}).join('') + '</ul>';
	}
	html += '<p class="fine">Every check runs on this computer. Following NIST guidance, weak means easy to guess and we never nag you to rotate on a timer.' + (r.breachChecked ? ' “Exposed” means the password appears in a public breach list, not that your account was hacked.' : ' Tick “also check for breaches online” to compare against known breach lists — only a short, anonymized hash prefix ever leaves this computer, never your password.') + '</p>';
	if (r.breachIncomplete) html += '<p class="fine hb-bad-note">The breach check could not reach the service for some passwords, so those were not checked. Try again when you are online.</p>';
	p.innerHTML = html; p.hidden = false;
}
// Populate the template picker once, from the shared schema, so the desktop editor and the viewer share one list.
function fillNoteTypeOptions() {
	const sel = $('#noteType'); if (!sel || sel.dataset.filled) return;
	const tpls = VS ? VS.TEMPLATES : [{ type: 'note', label: 'Secure note', icon: '🗒️' }];
	// A native <option> can hold text but not an inline SVG, so the dropdown shows the type's label alone (no emoji),
	// which also renders uniformly on every platform. The rich SVG glyph appears on the item badge and the rail.
	sel.innerHTML = tpls.map(t => `<option value="${esc(t.type)}">${esc(t.label)}</option>`).join('');
	sel.dataset.filled = '1';
}
// A friendly name for each field kind in the per-field kind picker — resolved from the shared UI-strings catalog
// (one source, translation-ready), with a defensive fallback to the kind token if that script somehow did not load.
function uiKindLabel(k) { return (window.VaultUIStrings && window.VaultUIStrings.fieldKindLabel) ? window.VaultUIStrings.fieldKindLabel(k) : String(k == null ? '' : k); }
let totpTimers = []; // live-code refresh intervals for any TOTP fields on screen; cleared on rebuild and on close
function clearTotpTimers() { totpTimers.forEach(t => clearInterval(t)); totpTimers = []; }
// SEC-17: auto-re-conceal timers for revealed secret fields. A field revealed with the eye reverts to masked after
// an idle window (REVEAL_HIDE_MS, the shared single source), so plaintext does not sit on screen or in the
// accessibility tree until the whole editor idle-closes. Tracked like the TOTP timers so a rebuild/close clears them.
let revealTimers = [];
function clearRevealTimers() { revealTimers.forEach(t => clearTimeout(t)); revealTimers = []; }
// SEC-17: is the user's strict "hide revealed secrets from the accessibility tree" opt-in on? One read of the shared
// setting, so every surface agrees.
function strictSecrets() { return !!(lastState && lastState.settings && lastState.settings.strictSecretDisplay); }
// Apply the single-source accessibility-tree policy to a shown secret VALUE node (a span/code — never a focusable
// input): hide it from assistive tech, and from the automation that reads the same OS APIs, per surface + strict mode,
// or announce it. The matching Copy control stays accessible, so a screen-reader user still reaches a hidden value.
function applySecretAx(el, surface) {
	if (!el) return;
	const hide = VS ? VS.hideSecretFromAx(surface, strictSecrets()) : false;
	if (hide) el.setAttribute('aria-hidden', 'true'); else el.removeAttribute('aria-hidden');
}

// Build one editable field row. Uniform model — every field has a kind, an editable label, and a value control
// appropriate to its kind — so template fields and custom fields share one code path and stay consistent.
function buildFieldRow(field) {
	const f = field || { id: (VS ? VS.genId() : String(Math.random()).slice(2)), kind: 'text', label: '', value: '' };
	const secret = VS ? VS.isSecret(f) : !!f.secret;
	const row = document.createElement('div'); row.className = 'secret-field'; row.dataset.fid = f.id; row.dataset.kind = f.kind;
	// Head: editable label + kind picker + remove.
	const head = document.createElement('div'); head.className = 'sf-head';
	const label = document.createElement('input'); label.className = 'sf-label'; label.type = 'text'; label.maxLength = 200; label.value = f.label || ''; label.placeholder = 'Label'; label.setAttribute('aria-label', 'Field label');
	const kindSel = document.createElement('select'); kindSel.className = 'sf-kind'; kindSel.setAttribute('aria-label', 'Field type');
	const kinds = VS ? Object.keys(VS.KINDS) : ['text'];
	// Preserve an unknown (forward-compatible) kind rather than silently narrowing it to "text" on save: if the stored
	// field's kind is not one this build knows, include it as its own selected option so an editor round-trip keeps it.
	// The typed-secret schema is forward-compatible by design (a newer field must survive an older client), and the
	// value is escaped because an unknown kind is untrusted stored data, not a fixed vocabulary key.
	if (f.kind && !kinds.includes(f.kind)) kinds.push(f.kind);
	kindSel.innerHTML = kinds.map(k => `<option value="${esc(k)}"${k === f.kind ? ' selected' : ''}>${esc(uiKindLabel(k))}</option>`).join('');
	const rm = document.createElement('button'); rm.type = 'button'; rm.className = 'sf-remove'; rm.title = 'Remove field'; rm.setAttribute('aria-label', 'Remove field'); rm.textContent = '✕';
	rm.addEventListener('click', () => { clearRowTotp(row); row.remove(); }); // stop any live 2FA timer before dropping the row
	head.appendChild(label); head.appendChild(kindSel); head.appendChild(rm);
	// Value area, rebuilt when the kind changes.
	const valWrap = document.createElement('div'); valWrap.className = 'sf-value';
	// The value control's accessible name mirrors the field's editable label (or its kind when the label is still
	// blank), so a screen reader announces "Username, edit text" rather than a bare "edit text" with no field identity.
	const fieldName = () => ((label.value || '').trim() || uiKindLabel(row.dataset.kind) || 'Value');
	function paintValue(kind, value) {
		clearRowTotp(row);
		clearRowReveal(row); // a rebuild (kind change) drops the old input; never leave its auto-conceal timer armed
		valWrap.innerHTML = '';
		const info = VS ? VS.kindInfo(kind) : {};
		const isSec = VS ? VS.isSecret({ kind, secret: f.secret }) : false;
		let input;
		if (info.multiline) { input = document.createElement('textarea'); input.rows = 3; }
		else { input = document.createElement('input'); input.type = isSec ? 'password' : (info.email ? 'email' : info.tel ? 'tel' : info.date ? 'date' : info.month ? 'month' : info.numeric ? 'text' : info.link ? 'url' : 'text'); }
		input.className = 'sf-input' + (isSec ? ' masked' : ''); input.value = value || ''; input.setAttribute('autocomplete', 'off'); input.setAttribute('autocorrect', 'off'); input.setAttribute('autocapitalize', 'off'); input.setAttribute('spellcheck', 'false');
		input.setAttribute('aria-label', fieldName());
		if (isSec && !info.multiline) input.dataset.secret = '1'; // marks a secret field so a strict-mode toggle can re-mask any that is open
		valWrap.appendChild(input);
		const tools = document.createElement('div'); tools.className = 'sf-tools';
		if (isSec && !info.multiline) {
			// SEC-17: reveal auto-re-conceals after an idle window so a browsed secret does not linger visible (on
			// screen and in the accessibility tree) until the whole editor idle-closes. Active use (typing or focusing
			// the field) resets the window; a second click (manual hide) or a rebuild clears it immediately.
			// In STRICT mode the revealed field is also marked aria-hidden, so its value is shown to the eye but kept
			// OUT of the accessibility tree that on-device malware and automation read (the field stays focusable and
			// editable); in the default mode it is announced so a screen reader can read it. At rest it is a real
			// password input, so the value is masked and already absent from the accessibility tree in both modes.
			const revealMs = (VS && VS.REVEAL_HIDE_MS) || 20000;
			const isShown = () => input.type === 'text';
			const conceal = () => { clearRowReveal(row); input.removeAttribute('aria-hidden'); if (input.type !== 'password') input.type = 'password'; };
			const armHide = () => { clearRowReveal(row); if (isShown() && revealMs > 0) { row._revealTimer = setTimeout(conceal, revealMs); revealTimers.push(row._revealTimer); } };
			const reveal = () => { input.type = 'text'; if (strictSecrets()) input.setAttribute('aria-hidden', 'true'); armHide(); };
			const eye = mkBtn('👁', 'Show or hide', () => { if (isShown()) conceal(); else reveal(); });
			input.addEventListener('input', () => { if (isShown()) armHide(); });
			input.addEventListener('focus', () => { if (isShown()) armHide(); });
			tools.appendChild(eye);
		}
		const copy = mkBtn('Copy', 'Copy to clipboard', () => copySecretValue(input.value)); copy.classList.add('sf-copy'); tools.appendChild(copy);
		valWrap.appendChild(tools);
		if (info.totp) { const t = document.createElement('div'); t.className = 'sf-totp'; valWrap.appendChild(t); wireTotp(row, () => input.value, t); input.addEventListener('input', () => wireTotp(row, () => input.value, t)); }
	}
	paintValue(f.kind, f.value);
	// Keep the value control's accessible name in step as the user types the label.
	label.addEventListener('input', () => { const cur = valWrap.querySelector('.sf-input'); if (cur) cur.setAttribute('aria-label', fieldName()); });
	kindSel.addEventListener('change', () => { row.dataset.kind = kindSel.value; f.secret = undefined; paintValue(kindSel.value, currentRowValue(row)); });
	row.appendChild(head); row.appendChild(valWrap);
	return row;
}
function mkBtn(text, title, onclick) { const b = document.createElement('button'); b.type = 'button'; b.className = 'sf-btn'; b.textContent = text; b.title = title; b.setAttribute('aria-label', title); b.addEventListener('click', onclick); return b; }
function currentRowValue(row) { const el = row.querySelector('.sf-input'); return el ? el.value : ''; }
function clearRowTotp(row) { if (row._totpTimer) { clearInterval(row._totpTimer); const i = totpTimers.indexOf(row._totpTimer); if (i >= 0) totpTimers.splice(i, 1); row._totpTimer = null; } }
function clearRowReveal(row) { if (row._revealTimer) { clearTimeout(row._revealTimer); const i = revealTimers.indexOf(row._revealTimer); if (i >= 0) revealTimers.splice(i, 1); row._revealTimer = null; } }
// Show a live rolling 2FA code for a TOTP field, refreshed each second. Derived on the device (Web Crypto); the
// stored value is the otpauth secret, never the momentary code.
function wireTotp(row, getValue, box) {
	clearRowTotp(row); box.innerHTML = ''; // never stack timers; re-wiring (on input) always replaces the prior one
	// No secret yet (an empty or not-yet-filled 2FA field): show nothing and start NO interval, so an empty field —
	// including the blank editor shown when the dialog is closed/reset — never leaves a timer ticking.
	if (!VS || !VS.parseTotp(getValue()).secret) { return; }
	// Build the code, seconds, and Copy nodes ONCE and only UPDATE their text each tick, so focus on the Copy button
	// is never thrown away by a per-second DOM rebuild (a keyboard/screen-reader user can actually use it).
	let cur = '';
	const code = document.createElement('span'); code.className = 'totp-code';
	applySecretAx(code, VS.SECRET_AX.REVEAL); // SEC-17: a live 2FA code is announced by default, hidden from the a11y tree in strict mode (the Copy button stays reachable)
	const ring = document.createElement('span'); ring.className = 'totp-secs';
	const cp = mkBtn('Copy', 'Copy code', () => copySecretValue(cur));
	box.appendChild(code); box.appendChild(ring); box.appendChild(cp);
	async function tick() {
		try { const r = await VS.totpCode(VS.parseTotp(getValue())); cur = r.code; code.textContent = r.code.replace(/(\d{3})(\d+)/, '$1 $2'); ring.textContent = r.secondsRemaining + 's'; }
		catch (_) { /* unusable secret or no secure context — leave the last shown code rather than thrash the DOM */ }
	}
	tick(); row._totpTimer = setInterval(tick, 1000); totpTimers.push(row._totpTimer);
}
// Copy a value, then auto-clear the clipboard (via the shared helper) so a secret does not linger.
function copySecretValue(v) {
	if (!v) return;
	if (VS && VS.copyToClipboard) { VS.copyToClipboard(v).then(() => toast('Copied — clipboard clears shortly')).catch(() => toast('Could not copy', true)); return; }
	try { navigator.clipboard.writeText(v).then(() => toast('Copied'), () => toast('Could not copy', true)); } catch (_) {}
}
// Load an item into the editor. `item` is null (or a type string) for a new item.
function noteEditor(item) {
	fillNoteTypeOptions();
	clearTotpTimers(); clearRevealTimers();
	const it = (item && typeof item === 'object') ? item : (VS ? VS.blankItem(typeof item === 'string' ? item : 'login') : { id: null, title: '', type: 'note', fields: [], note: '' });
	notesCurrentId = it.id || null;
	if ($('#noteType')) $('#noteType').value = it.type || 'note';
	$('#noteTitle').value = it.title || '';
	$('#noteBody').value = it.note || '';
	$('#noteDelete').hidden = !it.id || notesReadOnly; // a read-only view can never delete, even after selecting an item
	if ($('#noteSend')) $('#noteSend').hidden = !it.id; // Send is offered only for a saved item (it needs an id to seal)
	const box = $('#noteFields'); box.innerHTML = '';
	(it.fields || []).forEach(f => box.appendChild(buildFieldRow(f)));
	const m = $('#noteMeta');
	if (m) {
		const fmt = (t) => { try { return new Date(t).toLocaleString(); } catch (_) { return ''; } };
		const parts = [];
		if (it.createdAt) parts.push('Created ' + fmt(it.createdAt));
		if (it.updatedAt) parts.push('Updated ' + fmt(it.updatedAt));
		m.textContent = parts.join(' · ');
		m.hidden = parts.length === 0;
	}
}
// Read the editor back into an item object for saving.
function collectNote() {
	const fields = [];
	$('#noteFields').querySelectorAll('.secret-field').forEach(row => {
		const label = row.querySelector('.sf-label'), kind = row.querySelector('.sf-kind'), val = row.querySelector('.sf-input');
		const f = { id: row.dataset.fid, kind: kind ? kind.value : 'text', label: label ? label.value : '', value: val ? val.value : '' };
		if (!f.label && !f.value) return; // drop a wholly empty field
		fields.push(f);
	});
	return { id: notesCurrentId, type: ($('#noteType') && $('#noteType').value) || 'note', title: $('#noteTitle').value, fields, note: $('#noteBody').value };
}
// Auto-close the notes dialog after a stretch of no interaction, so a note left open on screen (a password, a
// secret) does not stay revealed if you walk away. Any typing or clicking inside the dialog resets the timer.
let notesIdleTimer = null;
let notesIdleGen = 0; // bumped on every reset; the timer captures its generation so a save-await that overlaps fresh user activity aborts the close
const NOTES_IDLE_MS = 3 * 60 * 1000;
function notesResetIdle() {
	if (notesIdleTimer) { clearTimeout(notesIdleTimer); notesIdleTimer = null; }
	const dlg = $('#notesDialog'); if (!dlg || !dlg.open) return;
	const gen = ++notesIdleGen; // this armed timer's generation; any later reset (a keystroke or click) makes gen stale
	notesIdleTimer = setTimeout(async () => {
		try {
			const d = $('#notesDialog'); if (!d || !d.open) return;
			// The close below wipes the editor (so a secret is never left revealed). Before it does, PRESERVE any
			// unsaved work: if there is content, save it first — saving is non-destructive (it creates or updates the
			// note), so an idle timeout while a note is being composed can never silently lose it.
			const it = collectNote();
			const hasContent = it.title || it.note || (it.fields && it.fields.length);
			if (hasContent) {
				try { const r = await api('/api/note-save', { ...notesScope(), id: it.id, type: it.type, title: it.title, fields: it.fields, note: it.note }); notesCurrentId = r.id; }
				catch (_) { toast('An item in progress could not be auto-saved', true); return; } // save failed — leave the dialog open so the user can retry rather than lose the text
			}
			// The save may have taken a moment. If the user came back and interacted during it, notesResetIdle armed a
			// newer timer (a newer generation), so this stale one must NOT yank the dialog closed and wipe what they are
			// now typing — bail out and let the fresh timer own the idle close. Re-check open state too.
			if (gen !== notesIdleGen || !d.open) return;
			noteEditor(null); d.close();
			toast(hasContent ? 'Items closed after inactivity — your changes were saved' : 'Items closed after inactivity');
		} catch (_) {}
	}, NOTES_IDLE_MS);
}
// ---- Name & description (the vault's encrypted metadata) ----
let renameTarget = null;
const renameShow = makeShow('#renameResult');
// The folder's own name (basename minus the .vault suffix), split on either separator so it is correct on every OS.
function vaultFolderName(p) { return String(p || '').split(/[\\/]/).pop().replace(/\.vault$/i, ''); }
function openRename(path, name) {
	renameTarget = path;
	const folder = vaultFolderName(path);
	setName($('#renameName'), name);
	const v = vaultsByPath[path] || {};
	// Prefill from the local cache the list already shows: the title only when it differs from the folder name, and the
	// cached description. The password is needed only to save (it re-seals the metadata under the vault key).
	$('#renameTitle').value = (v.name && v.name !== folder) ? v.name : '';
	$('#renameTitle').placeholder = folder + ' (the folder name)';
	$('#renameDescription').value = v.description || '';
	$('#renamePassword').value = '';
	// Offer "hide the folder name" only when the folder is still a real name (not already an opaque id) and the vault
	// is unmounted (a rename needs the folder free).
	const isOpaque = /^[0-9a-f]{32}$/.test(folder);
	if ($('#anonymizeRow')) { $('#anonymizeRow').hidden = isOpaque || !!(v && v.mounted); $('#anonymizeRow').open = false; }
	const r = $('#renameResult'); r.hidden = true; r.textContent = '';
	$('#renameDialog').showModal();
	setTimeout(() => $('#renameTitle').focus(), 50);
}
if ($('#anonymizeBtn')) $('#anonymizeBtn').addEventListener('click', guarded(async () => {
	const password = $('#renamePassword').value;
	if (!password) return renameShow('bad', 'Enter the vault password first.');
	const okd = await uiConfirm({ title: 'Hide folder name', message: 'Rename this vault’s folder to an opaque id? Your files, keys, and password are unchanged — only the name on disk changes, and the name you set stays visible here. Important: if you have paired a decoy with this vault, the pairing will stop working and you must set it up again afterward.', confirmLabel: 'Hide it', danger: true });
	if (!okd) return;
	try {
		// Save the typed name/description first, so it is kept as the encrypted name once the folder loses its name.
		await withBusy(() => api('/api/vault-meta-set', { path: renameTarget, password, fields: { title: $('#renameTitle').value, description: $('#renameDescription').value } }));
		await withBusy(() => api('/api/vault-anonymize', { path: renameTarget, password }));
		await refresh();
		$('#renameDialog').close();
		toast('The folder name is now hidden on disk');
	} catch (e) { renameShow('bad', esc(e.message)); }
}));
// Save is a submit button (value="ok"), so Enter in the name or password field saves too — matching every other dialog.
onDialogSubmit('#renameForm', async () => {
	const password = $('#renamePassword').value;
	if (!password) return renameShow('bad', 'Enter the vault password to save the name and description.');
	const fields = { title: $('#renameTitle').value, description: $('#renameDescription').value };
	try {
		await withBusy(() => api('/api/vault-meta-set', { path: renameTarget, password, fields }));
		await refresh();
		$('#renameDialog').close();
		toast('Saved the vault name and description');
	} catch (e) { renameShow('bad', esc(e.message)); }
});

async function openNotes(path, name) {
	notesTarget = path;
	if ($('#notesDialog-title')) $('#notesDialog-title').textContent = NOTES_TEXT.dialogTitle; // one source for the name, same as the focused page
	notesCat = 'all'; // every fresh open starts on the full list, not a stale category from a previous vault
	applyNotesReadOnlyUI(false); // every fresh open starts writable; the focused caller sets this after the server replies
	// A mounted vault can itself be read-only (a read-only key or a view-only link). Match that state in the notes dialog,
	// using the same helper and notice as the focused session.
	const mounted = vaultsByPath[path];
	if (mounted && mounted.readOnly) applyNotesReadOnlyUI(true);
	setName($('#notesName'), name);
	const r = $('#notesResult'); r.hidden = true; r.innerHTML = '';
	noteEditor(null);
	if ($('#notesFilter')) { $('#notesFilter').value = ''; $('#notesFilter').hidden = true; }
	renderHealthPanel(null); if ($('#notesHealthBar')) $('#notesHealthBar').hidden = true; if ($('#notesHealthBreach')) $('#notesHealthBreach').checked = false;
	$('#notesList').innerHTML = '<div class="muted">Loading…</div>';
	const dlg = $('#notesDialog');
	dlg.showModal();
	notesResetIdle();
	try { await loadNotesList(); } catch (e) { $('#notesList').innerHTML = '<div class="muted">' + esc(e.message) + '</div>'; }
	setTimeout(() => { const d = $('#notesDialog'); if (d && d.open) $('#noteTitle').focus(); }, 50);
}

// ---- Focused password-manager mode ---------------------------------------------------------
let notesPingTimer = null;
function notesModeShow(msg, bad) {
	const el = $('#notesModeResult');
	if (!el) return;
	el.hidden = !msg;
	el.textContent = msg || '';
	el.className = 'notes-mode-result' + (bad ? ' bad' : '');
}
function renderNotesModeVaults() {
	const sel = $('#notesModeVault');
	if (!sel) return;
	// Do not rebuild the list while the user is choosing from it — but DO populate it first. A browser that restores
	// focus to the select on load must not leave it stuck on the "Loading vaults…" placeholder.
	if (document.activeElement === sel && sel.options.length > 1) return;
	const all = (lastState && lastState.vaults) || [];
	const wanted = sel.value || (document.body && document.body.dataset.notesVault) || '';
	const vaults = all.filter(v => v && v.valid !== false);
	sel.textContent = '';
	for (const v of vaults) {
		const o = document.createElement('option');
		o.value = String(v.path || '');
		o.textContent = String(v.name || v.path || '');
		sel.appendChild(o);
	}
	if (!vaults.length) {
		const o = document.createElement('option');
		o.value = '';
		o.textContent = NOTES_TEXT.noVaults;
		sel.appendChild(o);
	} else if (wanted && !vaults.some(v => v.path === wanted)) {
		// Keep a path passed by `vdisk notes <vault>` selectable even before the state poll learns about it.
		const o = document.createElement('option');
		o.value = wanted;
		o.textContent = wanted.split(/[\\/]/).pop().replace(/\.vault$/i, '');
		sel.appendChild(o);
	}
	sel.value = wanted || (vaults[0] ? String(vaults[0].path) : '');
}
function stopNotesPing() { if (notesPingTimer) { clearInterval(notesPingTimer); notesPingTimer = null; } }
function startNotesPing() {
	stopNotesPing();
	notesPingTimer = setInterval(async () => {
		if (!notesSession) return;
		// A hidden tab (or a closed dialog) must not extend the server's idle deadline. The dialog's own idle timer
		// closes and locks on walk-away; pausing here lets the 15-minute server sweep do the same for a background tab.
		if (document.hidden) return;
		const dlg = $('#notesDialog'); if (!dlg || !dlg.open) return;
		try { await api('/api/notes-session-ping', { notesSession: notesSession.id }, { timeoutMs: 15000 }); }
		catch (e) {
			if (e && e.locked) { try { $('#notesDialog').close(); } catch (_) {} }
		}
	}, 30000);
}
function notesModeLock(closeDialog = true) {
	stopNotesPing();
	const s = notesSession;
	notesSession = null;
	if (s) { try { api('/api/notes-session-close', { notesSession: s.id }).catch(() => {}); } catch (_) {} }
	notesTarget = null;
	notesCurrentId = null;
	applyNotesReadOnlyUI(false);
	notesAll = [];
	clearTotpTimers(); clearRevealTimers();
	// Wipe the hidden dialog's HTML too. Clearing the arrays alone would leave item titles (and any rendered fields)
	// sitting in the DOM after Lock, which is exactly the residue a walk-away lock must remove.
	try { const l = $('#notesList'); if (l) l.innerHTML = ''; } catch (_) {}
	try { const h = $('#notesHealthPanel'); if (h) { h.hidden = true; h.innerHTML = ''; } } catch (_) {}
	try { const r = $('#notesResult'); if (r) { r.hidden = true; r.innerHTML = ''; } } catch (_) {}
	try { const f = $('#notesFilter'); if (f) f.value = ''; } catch (_) {}
	try { const hb = $('#notesHealthBreach'); if (hb) hb.checked = false; } catch (_) {}
	if (closeDialog) { try { $('#notesDialog').close(); } catch (_) {} }
	const start = $('#notesModeStart');
	if (start) start.hidden = false;
	const pw = $('#notesModePassword'); if (pw) pw.value = '';
	notesModeShow('');
	renderNotesModeVaults();
	const sel = $('#notesModeVault'); if (sel) { try { sel.focus(); } catch (_) {} }
}
let notesOpening = false; // a second submit while the KDF runs must not open (and orphan) a duplicate session
async function openNotesMode() {
	if (notesOpening) return;
	const sel = $('#notesModeVault');
	const pw = $('#notesModePassword');
	const btn = $('#notesModeOpen');
	const path = sel ? sel.value : '';
	if (!path) return notesModeShow(NOTES_TEXT.chooseVault, true);
	if (!pw || !pw.value) return notesModeShow(NOTES_TEXT.enterPassword, true);
	notesModeShow(NOTES_TEXT.opening, false);
	notesOpening = true;
	if (btn) btn.disabled = true;
	try {
		const r = await api('/api/notes-session', { path, password: pw.value }, { timeoutMs: 120000 });
		notesSession = r;
		notesTarget = path;
		if (pw) pw.value = '';
		const start = $('#notesModeStart'); if (start) start.hidden = true;
		await openNotes(path, r.name || (sel && sel.options[sel.selectedIndex] && sel.options[sel.selectedIndex].textContent) || path);
		notesModeShow(''); // the vault is open; the transient "Opening…" line is no longer useful
		if (NOTES_MODE && $('#notesDialog-title')) $('#notesDialog-title').textContent = NOTES_TEXT.dialogTitle;
		if (NOTES_MODE) {
			const closeBtn = document.querySelector('#notesDialog .dialog-actions button[value="cancel"]'); if (closeBtn) closeBtn.textContent = NOTES_TEXT.lock;
			const home = $('#notesModeHome'); if (home) home.hidden = false;
		}
		if (r.readOnly) applyNotesReadOnlyUI(true); // shared with the mounted dialog: Save off, Delete/New/Import hidden, top notice
		startNotesPing();
	} catch (e) {
		if (notesSession) notesModeLock(true); // never leave a session key alive if the focused dialog failed to open
		notesModeShow((e && e.message) || NOTES_TEXT.couldNotOpen, true);
	} finally { notesOpening = false; if (btn) btn.disabled = false; }
}
function initNotesMode() {
	if (!NOTES_MODE) return;
	const form = $('#notesModeForm');
	if (form) form.addEventListener('submit', (e) => { e.preventDefault(); openNotesMode(); });
	const theme = $('#notesModeTheme');
	if (theme) theme.addEventListener('click', () => { const t = window.VaultTheme; if (!t) return; const next = t.cycle(); toast((t.LABELS && t.LABELS[next]) || ('Theme: ' + next)); });
	const home = $('#notesModeHome');
	if (home) { home.textContent = NOTES_TEXT.vaults; home.setAttribute('aria-label', NOTES_TEXT.backToVaultsLabel); home.addEventListener('click', () => { location.href = '/'; }); } // pagehide closes the session
	const dlg = $('#notesDialog');
	if (dlg) dlg.addEventListener('close', () => { if (notesSession) notesModeLock(false); });
	// A closed tab must not leave the notes key alive on the service until the idle sweep. sendBeacon cannot set the
	// CSRF header, so use a keepalive fetch with the same header as every other API call.
	try {
		window.addEventListener('pagehide', () => {
			const s = notesSession; if (!s) return;
			try { fetch('/api/notes-session-close', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Vdisk': '1' }, body: JSON.stringify({ notesSession: s.id }), keepalive: true }).catch(() => {}); } catch (_) {}
		});
		// If the page comes back from the back/forward cache, the session it closed on pagehide is gone; lock the
		// focused view rather than leaving an editor that can only fail on its next request.
		window.addEventListener('pageshow', (ev) => { if (ev.persisted && notesSession) notesModeLock(true); });
	} catch (_) {}
}

// Keep the note editor from lingering: reset the idle timer on interaction, and clear it (and the editor) on close.
(function wireNotesIdle() {
	const dlg = document.getElementById('notesDialog'); if (!dlg) return;
	['input', 'keydown', 'click'].forEach(t => dlg.addEventListener(t, notesResetIdle));
	dlg.addEventListener('close', () => { if (notesIdleTimer) { clearTimeout(notesIdleTimer); notesIdleTimer = null; } clearTotpTimers(); clearRevealTimers(); noteEditor(null); });
	// Filter the item list as you type (client-side over the already-loaded titles/types — no re-fetch, no plaintext).
	// Debounced so a very large list is re-rendered at most every ~120ms rather than on every keystroke.
	if ($('#notesFilter')) { let ft = null; $('#notesFilter').addEventListener('input', () => { clearTimeout(ft); ft = setTimeout(renderNotesList, 120); }); }
	// Category rail: one delegated click picks the active category and re-renders. Metadata-only (no content read).
	if ($('#notesCats')) $('#notesCats').addEventListener('click', (e) => { const b = e.target.closest('[data-cat]'); if (!b) return; notesCat = b.dataset.cat; renderNotesCats(); renderNotesList(); });
	// Populate the password-manager chrome labels from the shared, translatable string catalog.
	(function setNotesPmLabels() { const set = (id, t) => { const el = document.getElementById(id); if (el) el.textContent = t; }; set('notesWatchLabel', NOTES_TEXT.sectionWatchtower || 'Watchtower'); set('notesHealthLabel', NOTES_TEXT.passwordHealth || 'Password health'); set('notesHomeLabel', NOTES_TEXT.allVaultsNav || NOTES_TEXT.vaults || 'Vaults'); })();
	// Changing the type on a NEW, still-empty item swaps in that template's starter fields; on a saved item it just
	// retags the type, so existing fields are never wiped.
	if ($('#noteType')) $('#noteType').addEventListener('change', () => {
		if (notesCurrentId) return; // editing a saved item — leave its fields alone
		const box = $('#noteFields');
		const untouched = [...box.querySelectorAll('.secret-field')].every(r => !currentRowValue(r));
		if (untouched && VS) { const it = VS.blankItem($('#noteType').value); it.title = $('#noteTitle').value; noteEditor(it); }
	});
	// Run the password-health report on demand (opt-in breach check via the checkbox).
	if ($('#notesHealthBtn')) $('#notesHealthBtn').addEventListener('click', async () => {
		const breach = !!($('#notesHealthBreach') && $('#notesHealthBreach').checked);
		const p = $('#notesHealthPanel'); if (p) { p.hidden = false; p.innerHTML = '<div class="muted">' + (breach ? 'Checking passwords and breach lists…' : 'Checking passwords…') + '</div>'; }
		try { const r = await withBusy(() => api('/api/notes-health', { ...notesScope(), breach })); renderHealthPanel(r); }
		catch (err) { if (p) { p.innerHTML = '<div class="muted">' + esc(err.message) + '</div>'; } }
	});
	// Import logins/notes from another password manager's export. Pick a file, preview the count with a dry run, then
	// import on confirm. The file is sent as raw bytes so a binary .1pux survives; parsing/writing happen server-side.
	if ($('#notesImportBtn') && $('#notesImportFile')) {
		$('#notesImportBtn').addEventListener('click', () => $('#notesImportFile').click());
		$('#notesImportFile').addEventListener('change', async (ev) => {
			const file = ev.target.files && ev.target.files[0];
			ev.target.value = ''; // reset so choosing the same file again re-fires change
			if (!file) return;
			const target = notesTarget, name = ($('#notesName') && $('#notesName').textContent) || 'this vault';
			const scope = notesSession ? { notesSession: notesSession.id } : { path: target };
			try {
				notesShow('', 'Reading “' + file.name + '”…');
				const preview = await apiUpload('/api/notes-import', await file.arrayBuffer(), { ...scope, filename: file.name, dry: '1' });
				if (!preview.total) return notesShow('bad', 'No items were found in that file. Make sure it is an unencrypted .csv, or a .json or .1pux export from another password manager.');
				const types = Object.keys(preview.byType || {}).sort().map((t) => preview.byType[t] + ' ' + t).join(', ');
				const go = await uiConfirm({ title: 'Import items', message: 'Found ' + preview.total + ' item' + (preview.total === 1 ? '' : 's') + ' in this ' + preview.format + ' export' + (types ? ' (' + types + ')' : '') + '. Import them into “' + name + '”? Items already present (matched by title and type) are skipped.', confirmLabel: 'Import' });
				if (!go) return notesShow('', 'Import canceled.');
				notesShow('', 'Importing ' + preview.total + ' item' + (preview.total === 1 ? '' : 's') + '…');
				const r = await apiUpload('/api/notes-import', await file.arrayBuffer(), { ...scope, filename: file.name, dedupe: '1' });
				if (notesTarget === target) await loadNotesList();
				notesShow('ok', 'Imported ' + r.imported + ' item' + (r.imported === 1 ? '' : 's') + (r.skipped ? ', skipped ' + r.skipped + ' already present' : '') + '. Your export file still holds these secrets in the clear — delete it now.');
			} catch (err) { notesShow('bad', err.message); }
		});
	}
	// Add a custom field (defaults to a plain text field; change its type with the per-row picker).
	if ($('#noteAddField')) $('#noteAddField').addEventListener('click', () => {
		const row = buildFieldRow(VS ? { id: VS.genId(), kind: 'text', label: '', value: '' } : null);
		$('#noteFields').appendChild(row);
		const lbl = row.querySelector('.sf-label'); if (lbl) lbl.focus();
	});
})();

// ---- Send this item (an expiring, view-limited link) ----
const sendShow = makeShow('#sendResult');
let lastSendId = null; // the id of the just-created Send link, so it can be revoked from the done view
function openSend() {
	if (!notesCurrentId) return toast('Save the item first', true);
	$('#sendName').textContent = $('#noteTitle').value || '(untitled)';
	$('#sendStart').hidden = false; $('#sendDone').hidden = true; $('#sendResult').hidden = true;
	if ($('#sendPassword')) $('#sendPassword').value = '';
	if ($('#sendRevokedNote')) $('#sendRevokedNote').hidden = true;
	lastSendId = null;
	// Pause the Notes dialog's idle auto-save/close while the Send dialog is stacked on top, so the Notes dialog
	// cannot auto-close underneath while the user is composing a link. It re-arms when the Send dialog closes.
	if (notesIdleTimer) { clearTimeout(notesIdleTimer); notesIdleTimer = null; }
	$('#sendDialog').showModal();
}
if ($('#sendDialog')) $('#sendDialog').addEventListener('close', () => { if ($('#notesDialog') && $('#notesDialog').open) notesResetIdle(); }); // re-arm the Notes idle timer once Send closes
if ($('#noteSend')) $('#noteSend').addEventListener('click', openSend);
// guarded so a fast double-click can't mint two share links: the second would overwrite lastSendId/#sendUrl and
// orphan the first (a still-valid capability link the user can no longer see or revoke). Same hazard, and the same
// guard, as mobileStart minting two one-time phone sessions.
if ($('#sendCreate')) $('#sendCreate').addEventListener('click', guarded(async () => {
	try {
		const ttlMinutes = Number($('#sendTtl').value) || 10080, maxViews = Number($('#sendViews').value) || 1;
		const linkPassword = ($('#sendPassword') && $('#sendPassword').value) || '';
		const r = await withBusy(() => api('/api/send-create', { ...notesScope(), id: notesCurrentId, ttlMinutes, maxViews, linkPassword }));
		lastSendId = r.id;
		const url = location.origin + '/s/' + r.id + '#' + r.key; // the key rides in the fragment — it never went to the server and never will
		$('#sendUrl').value = url;
		const when = (() => { try { return new Date(r.expiresAt).toLocaleString(); } catch (_) { return ''; } })();
		$('#sendDoneNote').textContent = 'Opens ' + (maxViews === 1 ? 'once' : 'up to ' + maxViews + ' times') + ', expires ' + when + (linkPassword ? '. Send the password separately.' : '.') + ' Anyone with this exact link can open it, so share it carefully.';
		$('#sendStart').hidden = true; $('#sendDone').hidden = false;
		setTimeout(() => { try { $('#sendUrl').focus(); $('#sendUrl').select(); } catch (_) {} }, 50);
	} catch (e) { sendShow('bad', esc(e.message)); }
}));
// The Send dialog has no submit button (its actions are all type="button"), so wire Enter in the optional
// link-password field to the primary "Create link" action — a keyboard user can complete the flow without tabbing.
if ($('#sendPassword')) $('#sendPassword').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); $('#sendCreate').click(); } });
if ($('#sendCopy')) $('#sendCopy').addEventListener('click', () => {
	const v = $('#sendUrl').value; if (!v) return;
	if (window.VaultSecret && window.VaultSecret.copyToClipboard) window.VaultSecret.copyToClipboard(v, { clearMs: 0 }).then(() => toast('Link copied'), () => toast('Could not copy', true));
	else try { navigator.clipboard.writeText(v).then(() => toast('Link copied'), () => toast('Could not copy', true)); } catch (_) {}
});
// Cancel a just-created link (a mis-send). The link stops working at once; the recipient sees "expired or used".
if ($('#sendRevoke')) $('#sendRevoke').addEventListener('click', async () => {
	if (!lastSendId) return;
	try { await api('/api/send-revoke', { id: lastSendId }); $('#sendUrl').value = ''; showResult($('#sendRevokedNote'), 'ok', 'This link has been revoked — it will no longer open.'); lastSendId = null; }
	catch (e) { showResult($('#sendRevokedNote'), 'bad', esc(e.message)); }
});

// ---- Search: by file name (no password when mounted) or INSIDE files (an encrypted in-vault index) ----
let searchTarget = null;
const searchProgress = stepProgress('#searchProgress', '#searchBarFill', '#searchBarText');
function searchScope() { const el = document.querySelector('input[name="searchScope"]:checked'); return el ? el.value : 'names'; }
function updateSearchScope() {
	const content = searchScope() === 'content';
	$('#searchHintNames').hidden = content; $('#searchHintContent').hidden = !content; $('#searchIndexBtn').hidden = !content;
	$('#searchQuery').placeholder = content ? 'a word inside your files' : 'part of a file or folder name';
	$('#searchResults').innerHTML = ''; $('#searchResult').hidden = true;
}
function openSearch(path, name) {
	searchTarget = path;
	setName($('#searchName'), name);
	$('#searchQuery').value = '';
	$('#searchResults').innerHTML = '';
	const r = $('#searchResult'); r.hidden = true; r.innerHTML = '';
	const names = document.querySelector('input[name="searchScope"][value="names"]'); if (names) names.checked = true;
	$('#searchProgress').hidden = true; updateSearchScope();
	$('#searchDialog').showModal();
	setTimeout(() => $('#searchQuery').focus(), 50);
}
// Bring the content index up to date before an inside-files search, so a file you just added is searchable without a
// manual "Update index" — even when you add it while the search window is already open. This is cheap: indexing is
// incremental, so when nothing changed the refresh reads no files (only genuinely new or changed files are read, and
// only new scans are OCR'd). It streams the same progress bar as the manual button, and it is best-effort — a failure
// (a read-only or wedged mount) is swallowed and the search proceeds against whatever index exists, so the refresh can
// never block or break a search. A concurrent refresh is deduped on the server, so a rapid second search never starts a
// second index run.
let lastSearchRefreshAt = 0, lastSearchRefreshTarget = null;
async function ensureContentIndexFresh() {
	// Coalesce only RAPID repeat searches of the SAME vault — refining a query, or a double submit. When we refreshed
	// this vault a couple of seconds ago, skip the re-walk. The window is far shorter than the time it takes to add a
	// file and start a search, so it never hides a just-added file; a genuinely new file is still caught by the next
	// search after the window, when the vault is opened, and by the background watcher.
	if (lastSearchRefreshTarget === searchTarget && Date.now() - lastSearchRefreshAt < 2000) return;
	$('#searchProgress').hidden = false; searchProgress({ indeterminate: true, label: 'Updating index' });
	try { await withBusy(() => apiStream('/api/content-reindex', { path: searchTarget }, searchProgress)); lastSearchRefreshAt = Date.now(); lastSearchRefreshTarget = searchTarget; }
	catch (_) { /* keep the current index; the search below still runs */ }
	finally { $('#searchProgress').hidden = true; }
}
document.querySelectorAll('input[name="searchScope"]').forEach(el => el.addEventListener('change', updateSearchScope));
$('#searchIndexBtn').addEventListener('click', guarded(async (ev) => {
	// Confirm first: a manual rebuild reads every file in the vault (and runs text recognition when it is on), so it can
	// take a while on a large vault, and it rewrites the in-vault index, which then wants a fresh tamper snapshot.
	const go = await uiConfirm({ title: 'Update the search index', message: 'This reads every file in the vault to build the words-inside-files index, and can take a while on a large vault or with text recognition turned on. The index is stored inside the vault, so take a fresh tamper snapshot afterward. Update it now?', confirmLabel: 'Update index' });
	if (!go) return;
	$('#searchResults').innerHTML = ''; $('#searchProgress').hidden = false; searchProgress({ indeterminate: true, label: 'Indexing' });
	try {
		const r = await withBusy(() => apiStream('/api/content-reindex', { path: searchTarget }, searchProgress));
		$('#searchProgress').hidden = true;
		showResult($('#searchResult'), 'ok', 'Indexed ' + r.indexed + ' file' + (r.indexed === 1 ? '' : 's') + '. The index is stored inside the vault, so take a new tamper snapshot afterward.');
	} catch (e) { $('#searchProgress').hidden = true; showResult($('#searchResult'), 'bad', esc(e.message)); }
}));
onDialogSubmit('#searchForm', async () => {
	const query = $('#searchQuery').value.trim();
	if (!query) return;
	const results = $('#searchResults');
	results.innerHTML = '<div class="muted">Searching…</div>';
	try {
		if (searchScope() === 'names') {
			const { matches, mounted } = await api('/api/search-names', { path: searchTarget, query });
			if (!matches.length) { results.innerHTML = '<div class="muted">No matches.</div>'; $('#searchResult').hidden = true; return; }
			results.innerHTML = matches.map(m => '<div class="search-hit search-hit-open" role="button" tabindex="0" dir="auto" data-rel="' + esc(m) + '" title="Open ' + esc(m) + '">' + esc(m) + '</div>').join('');
			showResult($('#searchResult'), 'ok', matches.length + ' match' + (matches.length === 1 ? '' : 'es') + (mounted ? '' : ' (unmounted)') + '.');
		} else {
			await ensureContentIndexFresh(); // pick up files added since the last index before searching (once per dialog)
			results.innerHTML = '<div class="muted">Searching…</div>';
			const res = await api('/api/content-search', { path: searchTarget, query });
			if (res.noIndex) { results.innerHTML = '<div class="muted">No search index yet — choose “Update index” to build one.</div>'; $('#searchResult').hidden = true; return; }
			if (res.stale) { results.innerHTML = '<div class="muted">The index needs rebuilding — choose “Update index”.</div>'; $('#searchResult').hidden = true; return; }
			if (!res.results.length) { results.innerHTML = '<div class="muted">No matches.</div>'; $('#searchResult').hidden = true; return; }
			results.innerHTML = res.results.map(m => '<div class="search-hit search-hit-open" role="button" tabindex="0" dir="auto" data-rel="' + esc(m.path) + '" title="Open ' + esc(m.path) + '">' + esc(m.path) + '</div>').join('');
			showResult($('#searchResult'), 'ok', res.results.length + ' file' + (res.results.length === 1 ? '' : 's') + ' matched. Click a result to open it.');
		}
	} catch (e) { results.innerHTML = ''; showResult($('#searchResult'), 'bad', esc(e.message)); }
});
// Opening a search result in the viewer navigates away (the desktop app reuses its single window), so leave a short-
// lived note of the search — the vault, the query, and the "inside files" scope — in per-tab sessionStorage. When the
// viewer's Back returns to the app, maybeRestoreSearchReturn (called after each state render) re-opens the Search
// window on that vault and re-runs the query, so the user lands back on their results instead of the vault dashboard.
function rememberSearchReturn() {
	try { sessionStorage.setItem('vdisk-search-return', JSON.stringify({ path: searchTarget, name: $('#searchName').textContent || 'Vault', scope: searchScope(), query: $('#searchQuery').value || '', ts: Date.now() })); } catch (_) {}
}
let searchReturnChecked = false; // one-shot: consume the note once the target vault is in the rendered list
function maybeRestoreSearchReturn() {
	if (searchReturnChecked) return;
	let ctx = null;
	try { const raw = sessionStorage.getItem('vdisk-search-return'); ctx = raw ? JSON.parse(raw) : null; } catch (_) {}
	// No note, malformed, or stale (a minute is far longer than a look at one file) — discard and never check again.
	if (!ctx || !ctx.path || (Date.now() - (ctx.ts || 0)) > 60000) { try { sessionStorage.removeItem('vdisk-search-return'); } catch (_) {} searchReturnChecked = true; return; }
	if (!vaultsByPath[ctx.path]) return; // the vault is not in the list yet — wait for a later render, then restore
	try { sessionStorage.removeItem('vdisk-search-return'); } catch (_) {}
	searchReturnChecked = true;
	openSearch(ctx.path, ctx.name);
	if (ctx.scope === 'content') { const c = document.querySelector('input[name="searchScope"][value="content"]'); if (c) { c.checked = true; updateSearchScope(); } }
	$('#searchQuery').value = ctx.query;
	if (ctx.query) { try { $('#searchForm').requestSubmit(); } catch (_) {} }
}
// Open a search result in the built-in, zero-residue viewer — the file decrypts in THIS browser, with no external app
// and no OS preview cache, reusing the same "View files & notes" flow as the viewer button. It prompts for the vault
// password once, then opens straight to this one file. This works whether or not the vault is mounted (the viewer needs
// no drive), so a name search on a locked vault can open a result too.
$('#searchResults').addEventListener('click', async (e) => {
	const hit = e.target.closest('.search-hit-open'); if (!hit) return;
	const rel = hit.dataset.rel; if (rel == null) return;
	rememberSearchReturn(); // so "Back" from the opened file returns to these results (see maybeRestoreSearchReturn)
	const v = vaultsByPath[searchTarget];
	if (v && v.mounted) {
		// The vault is already unlocked on this machine, so open the viewer reusing the key the mounted session holds —
		// no password prompt. The blank tab opens synchronously on the click so a pop-up blocker cannot swallow it.
		viewerFileTarget = rel;
		const tab = window.open('', VIEWER_WINDOW);
		let r; try { r = await withBusy(() => api('/api/mobile-start', { path: searchTarget, local: true })); }
		catch (err) { if (tab && !tab.closed) tab.close(); viewerFileTarget = null; return toast(err.message, true); }
		if (!r) { if (tab && !tab.closed) tab.close(); viewerFileTarget = null; return; }
		launchViewer(r, tab);
		return;
	}
	// A locked vault: authorize once with the password (the viewer needs no drive), pre-set to open this file.
	$('#searchDialog').close();
	openMobile(searchTarget, $('#searchName').textContent || 'Vault', rel);
});
// Keyboard activation for a focused result (each is role="button" tabindex="0"): Enter or Space opens it, exactly as a
// click does, so results are reachable and usable without a mouse.
$('#searchResults').addEventListener('keydown', (e) => {
	if (e.key !== 'Enter' && e.key !== ' ') return;
	const hit = e.target.closest('.search-hit-open'); if (!hit) return;
	e.preventDefault(); hit.click();
});
// Open a saved note into the editor.
document.addEventListener('click', async (e) => {
	const item = e.target.closest('#notesList .note-item, #notesHealthPanel .health-open');
	if (!item) return;
	try { const { note } = await api('/api/note-get', { ...notesScope(), id: item.dataset.noteId }); noteEditor(note); $('#notesResult').hidden = true; renderNotesList(); }
	catch (err) { notesShow('bad', esc(err.message)); }
});
$('#noteNew').addEventListener('click', () => { noteEditor('login'); renderNotesList(); $('#noteTitle').focus(); });
onDialogSubmit('#notesForm', async () => {
	const it = collectNote();
	if (!it.title && !it.note && !it.fields.length) return toast('Add a title, a field, or some text first', true);
	try {
		const r = await withBusy(() => api('/api/note-save', { ...notesScope(), id: it.id, type: it.type, title: it.title, fields: it.fields, note: it.note }));
		notesCurrentId = r.id; $('#noteDelete').hidden = false;
		// Re-fetch the saved item so the editor reflects exactly what was stored (sanitized fields, fresh timestamps).
		try { const { note } = await api('/api/note-get', { ...notesScope(), id: r.id }); noteEditor(note); } catch (_) {}
		notesShow('ok', 'Saved.');
		await loadNotesList();
	} catch (err) { notesShow('bad', esc(err.message)); }
});
$('#noteDelete').addEventListener('click', async () => {
	if (!notesCurrentId) return;
	// Deleting a note is permanent and has no undo, so confirm first (the project's standard for consequential,
	// irreversible actions), rather than removing it on a single click.
	const okd = await uiConfirm({ title: 'Delete item', message: 'Permanently delete this item? This cannot be undone.', confirmLabel: 'Delete', danger: true });
	if (!okd) return;
	try { await withBusy(() => api('/api/note-delete', { ...notesScope(), id: notesCurrentId })); noteEditor(null); notesShow('ok', 'Deleted.'); await loadNotesList(); }
	catch (err) { notesShow('bad', esc(err.message)); }
});

// ---- Keys dialog (multiple passwords + recovery key) ----
let keysTarget = null;
const keysShow = makeShow('#keysResult');
async function loadKeys() {
	const target = keysTarget; // capture: if a slow response resolves after the dialog was reopened for a different vault, bail rather than write the wrong vault's slots into the live dialog
	const { slots, level, recoveryReminder } = await api('/api/keys', { path: target });
	if (keysTarget !== target) return;
	// Class token (a CSS binding, not translatable) stays here; the badge WORD comes from the shared UI-strings catalog.
	const KIND_CLASS = { recovery: 'recovery', device: 'device', keyfile: 'keyfile', readonly: 'read-only' };
	const rows = slots.map((s) => {
		const kind = window.VaultUIStrings ? window.VaultUIStrings.keyKindLabel(s.kind) : (KIND_CLASS[s.kind] || 'password');
		const badge = '<span class="key-kind ' + (KIND_CLASS[s.kind] || '') + '">' + esc(kind) + '</span>';
		const label = s.kind === 'keyfile' ? (s.keyfileName || s.label || 'keyfile') : (s.label || '');
		const rm = slots.length > 1 ? `<button type="button" class="link-btn danger" aria-label="Remove ${esc((kind + ' ' + (label || '')).trim())}" data-remove-key="${esc(s.id)}">Remove</button>` : ''; // aria-label names WHICH key, so a screen reader hears "Remove recovery key …", not a row of identical "Remove"s
		return `<div class="key-row"><span class="key-info">${badge} ${esc(label)} <span class="key-id">${esc(s.id)}</span></span>${rm}</div>`;
	}).join('');
	const levelNote = level ? `<div class="hint key-level">Security level: <strong>${esc(level)}</strong> (set when the vault was created).</div>` : '';
	// After a rotation drops the recovery key, nudge the user to add a fresh one so a forgotten password is not a lockout.
	const reminder = recoveryReminder ? '<div class="banner warn key-recovery-reminder">This vault has no recovery key since it was last rotated. If you forget its password, there is no way back in — add a recovery key below and store it safely.</div>' : '';
	$('#keysList').innerHTML = reminder + levelNote + (rows || '<div class="muted">No key slots.</div>');
}
async function openKeys(path, name) {
	keysTarget = path;
	setName($('#keysName'), name);
	// A cloud vault CAN rotate now — it re-encrypts and re-uploads the whole store — so the rotate action is shown; the
	// note below explains that for a cloud vault it re-uploads everything (slower) and the tamper-proof (WORM) caveat.
	const keysCloud = !!(vaultsByPath[path] || {}).cloud;
	if ($('#keysRotate')) $('#keysRotate').hidden = false;
	if ($('#keysRotateCloudNote')) $('#keysRotateCloudNote').hidden = !keysCloud;
	const r = $('#keysResult'); r.hidden = true; r.innerHTML = ''; r.className = 'tamper-result';
	$('#keysList').innerHTML = '<div class="muted">Loading…</div>';
	if ($('#keysBio')) $('#keysBio').hidden = !bioOK;       // Touch ID / Windows Hello enrollment — needs a platform authenticator
	if ($('#keysSecKey')) $('#keysSecKey').hidden = !secKeyOK; // security-key enrollment — needs only WebAuthn on localhost
	renderKeyfileControls();                               // hide "Add keyfile" on a plain-http origin, where a keyfile cannot be read
	$('#keysDialog').showModal();
	try { await loadKeys(); } catch (e) { $('#keysList').innerHTML = '<div class="muted">' + esc(e.message) + '</div>'; }
}
// Enroll THIS device for Touch ID / Windows Hello unlock of the current vault.
$('#keysBio').addEventListener('click', async () => {
	const password = await uiConfirm({ title: 'Set up Touch ID / Windows Hello', message: 'Enter this vault’s password to authorize enrolling this device for unlock.', confirmLabel: 'Continue', requirePassword: true });
	if (!password) return;
	try {
		keysShow('', 'Follow the Touch ID / Windows Hello prompt…');
		await bioEnroll(keysTarget, $('#keysName').textContent || 'Vault', password);
		keysShow('ok', 'This device is set up — you can now unlock this vault with Touch ID / Windows Hello.');
		await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message || 'Enrollment failed')); }
});
// Enroll a roaming SECURITY KEY (YubiKey and the like) for unlock of the current vault.
$('#keysSecKey').addEventListener('click', async () => {
	const password = await uiConfirm({ title: 'Add a security key', message: 'Enter this vault’s password to authorize enrolling a roaming security key (YubiKey and the like).', confirmLabel: 'Continue', requirePassword: true });
	if (!password) return;
	try {
		keysShow('', 'Insert your security key and follow the browser prompt (touch the key, enter its PIN)…');
		await securityKeyEnroll(keysTarget, $('#keysName').textContent || 'Vault', password);
		keysShow('ok', 'Your security key is set up — you can now unlock this vault by inserting it. Keep a password or recovery key as a backup, so a lost key never locks you out.');
		await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message || 'Enrollment failed. On Safari and iOS, roaming security keys are not supported for this — use Chrome, Edge, or Firefox on a computer.')); }
});
$('#keysAdd').addEventListener('click', async () => {
	const r = await uiConfirm({ title: 'Add a password', message: 'The vault will open with either password. Enter your current password to authorize, then the new one to add.', confirmLabel: 'Add password', requirePassword: true, passwordLabel: 'Current password', second: { label: 'New password to add' } });
	if (!r) return;
	try {
		await withBusy(() => api('/api/add-key', { path: keysTarget, password: r.password, newPassword: r.second }));
		keysShow('ok', 'Added — the vault now opens with this password too.');
		await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message)); }
});
$('#keysAddRecovery').addEventListener('click', guarded(async (ev) => {
	const password = await uiConfirm({ title: 'Add a recovery key', message: 'A new one-time recovery key will be generated and shown once — store it somewhere safe and separate. Enter your current password to authorize it.', confirmLabel: 'Generate recovery key', requirePassword: true });
	if (!password) return;
	try {
		const r = await withBusy(() => api('/api/add-recovery', { path: keysTarget, password }));
		keysShow('ok', 'Recovery key — store it safely, it is shown once:<div class="tamper-fp"><code>' + esc(r.recoveryKey) + '</code></div>');
		await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message)); }
}));
// Recovery Kit: shows the vault's recovery VALUES natively in the app (reliable in every WebView, cross-browser, and
// in the desktop app, and it keeps the app's own feel), and prints the full one-page kit through a REAL browser — the
// one dependable way to print, since a desktop WebView has no working in-place print. "Recovery Kit" includes a spare
// recovery key and needs the current password; "Identity-only kit" records just the identity and fingerprint.
let kitToken = null, kitDesktop = false; // the current kit's print token, and whether we are running as the desktop app
async function openRecoveryKit(addKey) {
	let password = '';
	if (addKey) {
		password = await uiConfirm({ title: 'Recovery Kit', message: 'The kit includes a spare recovery key, so it needs your current password to authorize it. (Use “Identity‑only kit” for a no‑key record.)', confirmLabel: 'Create kit', requirePassword: true });
		if (!password) return;
	}
	try {
		const r = await withBusy(() => api('/api/recovery-kit', { path: keysTarget, password, addKey }));
		renderKitDialog(r);
		keysShow('ok', addKey
			? 'Recovery Kit ready — record the recovery key shown, then use Print or save as PDF to keep a copy somewhere safe and private.'
			: 'Identity‑only Recovery Kit ready — it records the vault’s identity and fingerprint but no key, so it changes nothing.');
		if (addKey) await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message)); }
}
// First-run safety net: a vault created with only a password has NO way back in if that password is forgotten. Offer
// — never force — to set up a Recovery Kit (a spare recovery key) right after creation, while the user is here and
// still knows the password. Declining is fine; the vault is created either way. Re-entering the password to authorize
// the kit also gently confirms the user actually remembers it, while recovery is still possible if they do not.
async function offerRecoveryKit(vaultPath, vaultName) {
	const go = await uiConfirm({
		title: 'Set up a Recovery Kit?',
		message: 'Your vault is protected by this password alone. If you ever forget it, there is no way back in unless you set up a recovery method now. A Recovery Kit gives you a spare recovery key to use in place of the password. Set one up now? You can also do this any time from the vault’s Keys.',
		confirmLabel: 'Set up Recovery Kit',
		cancelLabel: 'Not now',
	});
	if (!go) return;
	keysTarget = vaultPath;
	if ($('#keysName')) setName($('#keysName'), vaultName || 'Vault');
	await openRecoveryKit(true);
}
// Build the kit view from its values with the app's own styling, so it renders reliably everywhere (no iframe, no
// external window). Every value is set via textContent (never innerHTML), so a key or identity can never inject markup.
function renderKitDialog(r) {
	const dlg = $('#kitDialog'), body = $('#kitBody'), note = $('#kitNote');
	if (!dlg || !body) return;
	kitToken = r.token || null; kitDesktop = !!r.desktop;
	if (note) note.textContent = r.addKey
		? 'This kit includes a spare recovery key. Note it or save a copy now, then store it somewhere safe and private. It is shown only here — closing this clears it.'
		: 'This records the vault’s identity and fingerprint only — no key. Save a copy for your records.';
	body.textContent = '';
	const field = (label, value, extraClass) => {
		const wrap = document.createElement('div'); wrap.className = 'kit-field' + (extraClass ? ' ' + extraClass : '');
		const l = document.createElement('div'); l.className = 'kit-label'; l.textContent = label;
		const v = document.createElement('div'); v.className = 'kit-value'; v.textContent = value == null ? '' : value;
		wrap.append(l, v); return wrap;
	};
	if (r.addKey && r.recoveryKey) body.append(field('Recovery key', r.recoveryKey, 'kit-key'));
	if (r.identity) body.append(field('Vault identity', r.identity));
	if (r.fingerprint) body.append(field('Content fingerprint', r.fingerprint));
	const steps = document.createElement('ul'); steps.className = 'kit-steps';
	const step = (t) => { const li = document.createElement('li'); li.textContent = t; steps.append(li); };
	if (r.addKey) { step('Keep the recovery key somewhere safe and private, separate from the vault.'); step('To recover access, open the vault and enter the recovery key in place of the password.'); }
	else { step('Record the identity above from a source you trust — it never changes.'); step('Later, use it to confirm that a copy is genuinely this vault.'); }
	body.append(steps);
	dlg.showModal(); // consistent with every other dialog open (all shipped WebViews support <dialog>.showModal)
}
function closeKitDialog() {
	const dlg = $('#kitDialog'), body = $('#kitBody');
	if (body) body.textContent = ''; // drop the values (and any recovery key) from the page the moment it is closed
	kitToken = null;
	if (dlg) { if (typeof dlg.close === 'function') dlg.close(); else dlg.removeAttribute('open'); }
}
// Print or save the FULL printable kit. A WebView cannot print in place, so open the kit in the user's REAL browser:
// in the desktop app the backend launches it (the WebView cannot open a window); in a normal browser we open a tab.
// The app window is untouched either way, so the kit dialog and the main app are still right there to return to.
if ($('#kitPrint')) $('#kitPrint').addEventListener('click', async () => {
	if (!kitToken) return;
	if (kitDesktop) {
		try { await api('/api/recovery-kit-open', { token: kitToken }); toast('Opening the kit in your browser to print…'); }
		catch (e) { toast((e && e.message) || 'Could not open the browser to print.', true); }
	} else if (!window.open(location.origin + '/kit-view?token=' + encodeURIComponent(kitToken), '_blank', 'noopener')) {
		toast('Your browser blocked the print window — allow pop-ups for this page, then try again.', true);
	}
});
if ($('#kitClose')) $('#kitClose').addEventListener('click', closeKitDialog);
if ($('#kitDialog')) $('#kitDialog').addEventListener('cancel', (ev) => { ev.preventDefault(); closeKitDialog(); }); // Escape closes and clears the values too
$('#keysKit').addEventListener('click', () => openRecoveryKit(true));
if ($('#keysKitId')) $('#keysKitId').addEventListener('click', () => openRecoveryKit(false));
// Add a read-only password: the current (read-write) password authorizes it; the "new password" field
// becomes the read-only password. Someone who unlocks with it can read the vault but never change it.
$('#keysAddReadOnly').addEventListener('click', guarded(async (ev) => {
	const r = await uiConfirm({ title: 'Add a read-only password', message: 'Someone unlocking with it can read the vault but never change it, add keys, or take snapshots. Enter your current read-write password to authorize, then the new read-only password.', confirmLabel: 'Add read-only password', requirePassword: true, passwordLabel: 'Current read-write password', second: { label: 'New read-only password' } });
	if (!r) return;
	try {
		await withBusy(() => api('/api/add-readonly', { path: keysTarget, password: r.password, readOnlyPassword: r.second }));
		keysShow('ok', 'Read-only password added. Unlocking with it opens the vault read-only — it can read the contents but cannot change them, add keys, or take snapshots.');
		await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message)); }
}));
// Mint a shareable read capability (a token that opens a copy of the vault read-only, no password).
$('#keysReadCap').addEventListener('click', async () => {
	const expiryDays = parseInt($('#keysReadCapExpiry') && $('#keysReadCapExpiry').value, 10) || 0;
	const password = await uiConfirm({ title: 'Create a view-only link', message: 'A view-only link opens a copy of the vault read-only, with no password. Enter your current password to authorize it.', confirmLabel: 'Create view-only link', requirePassword: true });
	if (!password) return;
	try {
		const r = await withBusy(() => api('/api/read-cap', { path: keysTarget, password, expiryDays }));
		const expNote = r.exp ? ' It expires on ' + new Date(r.exp).toLocaleString() + '.' : '';
		keysShow('ok', 'View-only link — share it with a <em>copy</em> of the vault folder. The recipient opens it read-only (Mount → “Unlock with a view-only link”). It carries the read key, so treat it like a password.' + esc(expNote)
			+ '<div class="conn-row mt-1"><code class="conn-val" id="keysReadCapVal" aria-hidden="true">' + esc(r.token) + '</code><button type="button" class="copy-btn" data-copy="#keysReadCapVal">Copy</button></div>' /* SEC-17: copy-only secret — hidden from the a11y tree, Copy stays reachable */
			+ '<p class="hint">Share id <code>' + esc(r.sid) + '</code>. Revoking ends any live in-app viewer session and marks the share revoked, but it cannot stop a node already serving the vault or recall a link someone already holds. To cut off a leaked read key for good, re-encrypt the vault.</p>');
		loadShares().catch(() => {});
	} catch (e) { keysShow('bad', esc(e.message)); }
});
// Who has access: the signed roster of view-only links handed out, with expiry and a revoke button each.
async function loadShares() {
	const target = keysTarget; // capture so a slow response can't populate a different vault's reopened dialog
	let rep; try { rep = await api('/api/shares', { path: target }); } catch (_) { return; }
	if (keysTarget !== target) return;
	const shares = (rep && rep.shares) || [];
	if (!shares.length) { keysShow('ok', 'No view-only links have been handed out for this vault yet.'); return; }
	const rows = shares.map(s => {
		const state = s.revoked ? '<span class="share-key-caution">revoked</span>' : s.expired ? '<span class="muted">expired</span>' : '<span class="txt-good">active</span>';
		const exp = s.exp ? ' · expires ' + esc(new Date(Number(s.exp)).toLocaleDateString()) : '';
		const rm = (!s.revoked) ? '<button type="button" class="link-btn danger" aria-label="Revoke ' + esc(s.label || 'view-only link') + '" data-revoke-sid="' + esc(s.sid) + '">Revoke</button>' : ''; // name WHICH link, so a screen reader does not hear a row of identical "Revoke"s
		return '<div class="key-row"><span class="key-info">' + state + ' ' + esc(s.label || '(view-only link)') + ' <span class="key-id">' + esc(s.sid) + '</span>' + exp + '</span>' + rm + '</div>';
	}).join('');
	const sigWarn = rep.rolledBack ? '<p class="share-key-caution">⚠ This access list is an older version than this device last saw — it may have been rolled back to undo a revocation.</p>'
		: (rep.sigOk ? '' : '<p class="share-key-caution">⚠ The access list signature did not verify — it may have been altered.</p>');
	// Revoked/expired entries stay in the list until cleaned up (they document what was cut off). Offer to remove
	// the dead ones so the list does not grow without bound — it only tidies, never changes who can open the vault.
	const dead = shares.filter(s => s.revoked || s.expired).length;
	const cleanup = dead ? '<div class="key-row"><button type="button" class="link-btn" data-prune-shares="1">Remove ' + dead + ' revoked/expired entr' + (dead === 1 ? 'y' : 'ies') + '</button></div>' : '';
	keysShow('ok', '<div class="tamper-group"><strong>Who has access (' + shares.length + ')</strong>' + rows + cleanup + '</div>' + sigWarn
		+ 'Revoking blocks a share on a served node and marks it here; it cannot recall a copy someone already downloaded.');
}
$('#keysShares').addEventListener('click', () => { loadShares().catch(e => keysShow('bad', esc(e.message))); });
// Rotate keys + re-encrypt the whole vault — true, cryptographic revocation of a leaked view-only link.
$('#keysRotate').addEventListener('click', async () => {
	const password = await uiConfirm({
		title: 'Rotate keys and re-encrypt everything?',
		message: 'This re-encrypts EVERY file under a new key and changes the vault’s identity — the way to cut off a leaked view-only link for good. Every OTHER password, key, and view-only link is invalidated (you re-add the ones you keep). It needs about double the vault size in free space temporarily, can take a while, and is safe to interrupt — the vault is untouched unless it finishes. A mirror or backup still holds old-key data until you re-encrypt or delete it.',
		confirmLabel: 'Rotate and re-encrypt', danger: true, requirePassword: true
	});
	if (!password) return;
	if (vaultReencrypting) { keysShow('bad', 'A re-encryption is already running — let it finish before starting another.'); return; }
	vaultReencrypting = true;
	try {
		keysShow('', 'Re-encrypting… this can take a while.');
		const r = await apiStream('/api/rotate', { path: keysTarget, password }, (p) => { if (p && p.label) keysShow('', esc((p.percent != null ? p.percent + '% — ' : '') + p.label)); });
		keysShow('ok', 'Done — the vault was re-encrypted and its identity rotated to <code>' + esc(r.newIdentity) + '</code>. Record the new identity (or make a fresh Recovery Kit), and re-add any keys or view-only links you want to keep.' + (r.recoveryDropped ? ' <strong>This vault no longer has a recovery key — add one below so a forgotten password is not a lockout.</strong>' : ''));
		try { await loadKeys(); } catch (_) {} // refresh the slot list and surface the no-recovery-key reminder banner
		refresh();
	} catch (e) { keysShow('bad', esc(e.message)); }
	finally { vaultReencrypting = false; }
});
document.addEventListener('click', async (e) => {
	const btn = e.target.closest('#keysResult [data-revoke-sid]');
	if (!btn) return;
	// Revoking cuts off access — confirm it (reusing the shared modal, which also collects the authorizing password) so a stray click can't do it by accident.
	const password = await uiConfirm({ title: 'Revoke access', message: 'Revoke this access going forward? The link or mobile session using it stops working, and a served node refuses it. It cannot recall a copy someone already downloaded — to cut off a leaked key for good, rotate the vault’s keys. Enter your current password to authorize.', confirmLabel: 'Revoke', danger: true, requirePassword: true });
	if (!password) return;
	try { await withBusy(() => api('/api/revoke-share', { path: keysTarget, password, sid: btn.dataset.revokeSid })); toast('Share revoked'); await loadShares(); }
	catch (err) { keysShow('bad', esc(err.message)); }
});
// Clean up the access list: permanently remove the revoked and expired (dead) entries. Same password gate and
// confirm as revoke; it only tidies the list and never changes who can open the vault.
document.addEventListener('click', async (e) => {
	const btn = e.target.closest('#keysResult [data-prune-shares]');
	if (!btn) return;
	const password = await uiConfirm({ title: 'Remove revoked & expired', message: 'Permanently remove the revoked and expired entries from this vault’s access list? Active access is untouched — this only tidies the list and does not change who can open the vault. Enter your current password to authorize.', confirmLabel: 'Remove', danger: true, requirePassword: true });
	if (!password) return;
	try { const r = await withBusy(() => api('/api/prune-shares', { path: keysTarget, password })); toast('Removed ' + r.removed + ' entr' + (r.removed === 1 ? 'y' : 'ies')); await loadShares(); }
	catch (err) { keysShow('bad', esc(err.message)); }
});
$('#keysAddKeyfile').addEventListener('click', guarded(async (ev) => {
	const file = await pickFile('keysKeyfile'); // opens the file picker on the click gesture (a file dialog needs that gesture)
	if (!file) return;
	const password = await uiConfirm({ title: 'Add a keyfile', message: 'Use the file “' + file.name + '” as a key that unlocks the vault on its own. Enter your current password to authorize.', confirmLabel: 'Add keyfile', requirePassword: true });
	if (!password) return;
	try {
		keysShow('', 'Fingerprinting the keyfile…');
		const digest = await keyfileDigest(file);
		await withBusy(() => api('/api/add-keyfile', { path: keysTarget, password, keyfileDigest: digest, keyfileName: file.name }));
		keysShow('ok', 'Added — this vault now opens with the keyfile "' + esc(file.name) + '" as well. Keep that file safe; anyone who has it can unlock the vault.');
		await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message)); }
}));
$('#keysList').addEventListener('click', async (ev) => {
	const btn = ev.target.closest('button[data-remove-key]');
	if (!btn) return;
	// You must authorize with a DIFFERENT key than the one being removed — a vault always keeps at least one way in.
	const password = await uiConfirm({ title: 'Remove key', message: 'Remove this key? The vault will no longer open with it. Enter a DIFFERENT password or key that still opens the vault to authorize.', confirmLabel: 'Remove', danger: true, requirePassword: true, passwordLabel: 'A different password that still opens the vault' });
	if (!password) return;
	try {
		await withBusy(() => api('/api/remove-key', { path: keysTarget, password, slotId: btn.dataset.removeKey }));
		keysShow('ok', 'Key removed.');
		await loadKeys();
	} catch (e) { keysShow('bad', esc(e.message)); }
});

// ---- Share dialog (group password + hand-off) ----
// A guided layer over the same building blocks as Keys: it adds a read-only OR read-write password for a
// group (reusing /api/add-readonly and /api/add-key), then helps hand the vault over — packed into one file,
// or via a shared folder. No new sharing mechanism; just a simple flow for "share this with a group."
let shareTarget = null, shareGroupSlotId = null, shareCloud = false;
const shareShow = makeShow('#shareResult');
function shareAccess() { const el = document.querySelector('input[name="shareAccess"]:checked'); return el ? el.value : 'ro'; }
// ---- Mobile access: mint a one-time code + QR so a phone can open the vault and decrypt locally ----
// The phone dialog's fixed labels come from the shared UI catalog (translation-ready, one source with the rest of
// the interface). The address values and interface names are data and stay as-is.
function mobileText(key, fallback) { const U = window.VaultUIStrings; return (U && U.text) ? U.text(key) : fallback; }
function initMobileText() {
	const l = $('#mobileHostLabel'); if (l) l.textContent = mobileText('mobileNetworkAddress', 'Network address');
	const h = $('#mobileHostHint'); if (h) h.textContent = mobileText('mobileAddressHint', 'Choose the address for the network your phone is on.');
	const oh = $('#mobileOutsideHint'); if (oh) oh.textContent = mobileText('mobileOutsideHint', 'From outside this network, use a VPN, tunnel, or reverse proxy you run. To share a vault with family, use a team vault or a view-only link.');
	const ob = $('#mobileOutsideHelp'); if (ob) ob.textContent = mobileText('mobileOutsideHelp', 'Open the guide for remote access');
}
initMobileText();
let mobileTarget = null;
let viewerFileTarget = null; // when set, "Open in this browser" deep-links straight to this file (a search-result open)
function openMobile(path, name, fileTarget) {
	mobileTarget = path;
	viewerFileTarget = fileTarget || null;
	if ($('#mobileVaultWrap')) $('#mobileVaultWrap').hidden = true; // per-vault entry: the vault is known, so no picker
	setName($('#mobileName'), name);
	$('#mobilePassword').value = '';
	$('#mobileStart').hidden = false; $('#mobilePaired').hidden = true;
	$('#mobileQr').innerHTML = ''; $('#mobileCode').textContent = ''; $('#mobileUrl').value = ''; $('#mobileReach').hidden = true;
	renderMobileNet(); // reflect current network reachability + offer the "allow other devices" toggle
	$('#mobileDialog').showModal();
	setTimeout(() => $('#mobilePassword').focus(), 50);
}
// Discoverable, top-level entry point: open the SAME pairing dialog but let the user pick which vault first, so
// connecting a phone no longer means digging into a vault's file view. Reuses the one mobile dialog (single source of
// truth for the viewer/QR/code UI); only the vault selector differs.
function openMobilePicker() {
	const vaults = ((lastState && lastState.vaults) || []).filter(v => v && v.path);
	if (!vaults.length) { toast('Add a vault first, then connect a phone.', true); return; }
	const sel = $('#mobileVaultSelect');
	sel.innerHTML = vaults.map(v => '<option value="' + esc(v.path) + '">' + esc(v.name || v.label || v.path) + '</option>').join('');
	mobileTarget = vaults[0].path;
	viewerFileTarget = null;
	setName($('#mobileName'), '');
	$('#mobilePassword').value = '';
	$('#mobileVaultWrap').hidden = false;
	$('#mobileStart').hidden = false; $('#mobilePaired').hidden = true;
	$('#mobileQr').innerHTML = ''; $('#mobileCode').textContent = ''; $('#mobileUrl').value = ''; $('#mobileReach').hidden = true;
	renderMobileNet(); // reflect current network reachability + offer the "allow other devices" toggle
	$('#mobileDialog').showModal();
	setTimeout(() => $('#mobilePassword').focus(), 50);
}
if ($('#mobileVaultSelect')) $('#mobileVaultSelect').addEventListener('change', (e) => { mobileTarget = e.target.value; });
if ($('#connectPhoneBtn')) $('#connectPhoneBtn').addEventListener('click', openMobilePicker);

// ---- Network door: let other devices on THIS network reach the running app, WITHOUT turning on start-at-login --------
// One toggle. Server-side it opens/closes an extra HTTPS listener in the SAME backend process (pairing state shared with
// this window), cross-platform and with no reboot. The control's state comes from the live poll (lastState.networkDoor /
// lastState.exposed / lastState.auth), so it always reflects reality; start-at-login stays a separate, optional choice.
function renderMobileNet() {
	const wrap = $('#mobileNet'); if (!wrap) return;
	const st = lastState || {};
	const exposed = !!st.exposed;                                   // already on the network via start-at-login
	const doorOpen = !!(st.networkDoor && st.networkDoor.open);
	const hasPw = !!(st.auth && st.auth.enabled);
	const elState = $('#mobileNetState'), on = $('#mobileNetOn'), off = $('#mobileNetOff'), pwWrap = $('#mobileNetPwWrap');
	wrap.hidden = false;
	if (exposed) { // reachable via the start-at-login service — the door is not needed, so don't offer it
		elState.textContent = 'Other devices on your network can already reach this computer (Start at login is set to “my other devices”).';
		on.hidden = true; off.hidden = true; pwWrap.hidden = true; return;
	}
	if (doorOpen) {
		elState.textContent = 'Other devices on your network can reach this computer now — get a code above and scan it from your phone.';
		on.hidden = true; off.hidden = false; pwWrap.hidden = true; return;
	}
	elState.textContent = 'Only this computer can reach it right now, so a phone can’t connect. Allow other devices on this network to connect a phone — no restart, and this does not turn on start-at-login.';
	on.hidden = false; off.hidden = true; pwWrap.hidden = hasPw; // ask for a web password only if none is set yet
	if ($('#mobileNetPwLabel')) $('#mobileNetPwLabel').textContent = hasPw ? 'Web password' : 'Set a web password';
}
async function mobileNetEnable() {
	const hasPw = !!(lastState && lastState.auth && lastState.auth.enabled);
	const body = { enable: true };
	if (!hasPw) {
		const pw = ($('#mobileNetPw') && $('#mobileNetPw').value) || '';
		if (pw.length < 8) return toast('Enter a web password of at least 8 characters — your phone uses it to connect.', true);
		body.password = pw;
	}
	try { await withBusy(() => api('/api/network-expose', body)); if ($('#mobileNetPw')) $('#mobileNetPw').value = ''; toast('Other devices on your network can now reach this computer.'); await refresh(); renderMobileNet(); }
	catch (e) { toast(e.message, true); }
}
async function mobileNetDisable() {
	try { await withBusy(() => api('/api/network-expose', { enable: false })); toast('Network access turned off — only this computer can reach it now.'); await refresh(); renderMobileNet(); }
	catch (e) { toast(e.message, true); }
}
if ($('#mobileNetOn')) $('#mobileNetOn').addEventListener('click', mobileNetEnable);
if ($('#mobileNetOff')) $('#mobileNetOff').addEventListener('click', mobileNetDisable);
function renderQr(box, text) {
	box.innerHTML = '';
	try { const q = window.qrcode(0, 'M'); q.addData(text); q.make(); box.innerHTML = q.createSvgTag({ cellSize: 4, margin: 2, scalable: true }); }
	catch (e) { box.textContent = 'QR unavailable — use the address below.'; }
}
// Mint a one-time read-only access session for the target vault from the typed password. Shared by both
// ways to open the viewer — in this browser, or via a code/QR on a phone — so the two paths stay in step.
// `local` true is the in-app viewer opened in this browser: an ephemeral session that leaves no entry in the
// vault's access list. The phone path (local false) records a revocable grant, as a handed-out device should.
async function mobileMintSession(local) {
	const password = $('#mobilePassword').value;
	if (!password) { toast('Enter the vault password', true); return null; }
	return withBusy(() => api('/api/mobile-start', { path: mobileTarget, password, local: !!local }));
}
// Open the vault in the built-in viewer in THIS browser — the low-residue path: files decrypt in the page,
// with no mount, no external app, and no OS preview cache. The viewer auto-pairs from the code in the URL
// hash. The blank tab is opened synchronously, before the await, so the click still counts as a user
// gesture and a pop-up blocker cannot swallow it; on failure the stray tab is closed.
// Open the built-in viewer for a freshly minted session `r`, optionally deep-linked to one file. Shared by the password
// dialog and the mounted-vault search open so both handle the fragment, the desktop in-app WebView, and pop-up blockers
// the same way. The target file rides in the FRAGMENT, so its path is never sent to the server and is scrubbed from the
// viewer's address bar on arrival, exactly like the pairing code. `tab` is a blank tab opened synchronously on the click
// (so a pop-up blocker cannot swallow it); in the desktop app the single WebView has no second tab, so r.inApp navigates
// this window instead. Clears viewerFileTarget so it never leaks into a later open.
// A stable window name so a plain browser REUSES one viewer tab instead of piling up a new window per file opened.
// Reusing a named target needs no `noopener`, and the viewer is our own same-origin page, so nothing is exposed by the
// window.opener link. The desktop app never uses this — its r.inApp branch navigates the single WebView in place.
const VIEWER_WINDOW = 'vaultonaut-viewer';
function launchViewer(r, tab) {
	const url = location.origin + r.path + '#' + r.code + (viewerFileTarget ? '&f=' + encodeURIComponent(viewerFileTarget) : '');
	viewerFileTarget = null;
	if (r.inApp) { if (tab && !tab.closed) tab.close(); $('#mobileDialog').close(); location.href = url; return; }
	// Reuse the pre-opened named tab, or (if a pop-up blocker swallowed it) open/reuse the viewer window by name, so a
	// second file replaces the same tab rather than spawning another.
	if (tab && !tab.closed) tab.location = url; else if (!window.open(url, VIEWER_WINDOW)) location.href = url;
	$('#mobileDialog').close();
}
async function mobileOpenHere() {
	if (!$('#mobilePassword').value) return toast('Enter the vault password', true);
	const tab = window.open('', VIEWER_WINDOW);
	let r; try { r = await mobileMintSession(true); } catch (e) { if (tab && !tab.closed) tab.close(); return toast(e.message, true); }
	if (!r) { if (tab && !tab.closed) tab.close(); return; }
	launchViewer(r, tab);
}
// Get a one-time code + QR to open the vault on a phone instead (files decrypt on the phone there).
async function mobileStart() {
	let r; try { r = await mobileMintSession(); } catch (e) { return toast(e.message, true); }
	if (!r) return;
	// Build the pairing URL on a host the PHONE can reach. The page's own origin is not always such a host: when the
	// interface is network-exposed the server reports the reachable LAN address(es) in r.hosts (the desktop WebView is
	// always localhost even then, since a wildcard bind includes loopback). If the page is on a loopback host and we have
	// a reachable address, swap the host in while keeping the current protocol and port; otherwise the page's own origin
	// is already reachable, so use it unchanged.
	const pageHost = location.hostname.replace(/^\[|\]$/g, '');
	const pageLoopback = pageHost === 'localhost' || /^127\./.test(pageHost) || pageHost === '::1';
	const reachHosts = Array.isArray(r.hosts) ? r.hosts.filter(Boolean) : [];
	// The server ranks reachable addresses (physical Wi-Fi/Ethernet first, VM/VPN/container addresses after) and
	// returns their interface names. Offer every reachable address, not just the first: a multi-homed machine can have
	// the phone on a different network from the computer's primary one. The page's own host is offered first when the
	// page is already on a network address.
	const details = Array.isArray(r.hostDetails) ? r.hostDetails : reachHosts.map(h => ({ address: h, iface: '' }));
	const ifaceOf = (h) => { const d = details.find(x => x && x.address === h); return (d && d.iface) || ''; };
	const labelOf = (h) => ifaceOf(h) ? h + ' (' + ifaceOf(h) + ')' : h;
	const choices = [];
	if (!pageLoopback) choices.push(pageHost);
	for (const h of reachHosts) if (!choices.includes(h)) choices.push(h);
	const best = pageLoopback ? (reachHosts[0] || pageHost) : pageHost;
	// The on-demand network door listens over HTTPS on its OWN dedicated port (r.port); a start-at-login network bind
	// reuses the page's own port. When the server hands back a door port, every reachable host uses https on that port.
	const doorPort = (pageLoopback && r.port) ? r.port : null;
	const scheme = doorPort ? 'https:' : location.protocol;
	const portPart = doorPort ? (':' + doorPort) : (location.port ? ':' + location.port : '');
	const urlFor = (h) => {
		const hostForUrl = h.includes(':') ? '[' + h + ']' : h; // bracket an IPv6 literal for the URL authority
		const origin = (h === pageHost && !pageLoopback) ? location.origin : (scheme + '//' + hostForUrl + portPart);
		return origin + r.path + '#' + r.code;
	};
	const showUrl = (h) => { const u = urlFor(h); $('#mobileUrl').value = u; renderQr($('#mobileQr'), u); return u; };
	let chosen = best;
	const url = showUrl(chosen);
	$('#mobileCode').textContent = r.code;
	// Address chooser: shown only when more than one reachable address exists. Labels carry the interface name, so the
	// user can pick the network the phone is actually on instead of guessing between bare IP numbers.
	const hostSel = $('#mobileHost'), hostWrap = $('#mobileHostWrap');
	if (hostSel && hostWrap) {
		hostSel.textContent = '';
		for (const h of choices) { const o = document.createElement('option'); o.value = h; o.textContent = labelOf(h); hostSel.appendChild(o); }
		hostWrap.hidden = choices.length < 2;
		if (choices.length) hostSel.value = chosen;
		hostSel.onchange = () => { chosen = hostSel.value || best; showUrl(chosen); };
	}
	// Honest reach note, three cases. (1) The interface is phone-reachable — either the page is already on a network
	// address, or a ranked LAN address was swapped in — so tell the user the phone can open it. If more than one address
	// exists, point at the chooser (the first is the main Wi-Fi/Ethernet; VM, VPN, and container addresses follow).
	// (2) Loopback-only with no reachable address: a phone can never open it, so give the exact steps. (3) Exposed over
	// plain http: works while connected but cannot install offline.
	const reachable = !pageLoopback || choices.length > 0;
	const secure = url.indexOf('https:') === 0;
	const reach = $('#mobileReach'); reach.hidden = false;
	reach.className = 'tamper-result ' + (!reachable ? 'bad' : (secure ? 'ok' : 'warn'));
	if (reachable) {
		const altLine = choices.length > 1 ? '<br><br>' + mobileText('mobileReachAlt', 'If the phone can’t connect, choose the address for the network it is on above.') : '';
		reach.innerHTML = (secure
			? mobileText('mobileReachSecure', 'Your phone can open this over your network — scan the code or enter the address above.')
			: mobileText('mobileReachPlain', 'Your phone can open this over your network while connected — scan the code or enter the address above.'))
			+ altLine;
	} else {
		reach.innerHTML = 'This address works only on this computer, so no phone or other device can open it.'
			+ '<br><br>To open a vault on your phone, first put the interface on your network:'
			+ '<br>1. Set a login: <code>' + esc(APP_CLI) + ' web-password set</code>'
			+ '<br>2. Restart it on your network: <code>' + esc(APP_CLI) + ' ui --bind 0.0.0.0</code>'
			+ '<br>3. On this computer, open the <strong>https</strong> address it prints, then get a phone code again from there.'
			+ '<br>Your phone then opens that same https address.'
			+ '<br><br>To have it start this way every time, turn on <strong>Start at login</strong> in Settings and choose <strong>my other devices</strong> — then quit and reopen ' + esc(APP_NAME) + '.';
	}
	$('#mobileStart').hidden = true; $('#mobilePaired').hidden = false;
}
onDialogSubmit('#mobileForm', mobileOpenHere);
if ($('#mobileGetCode')) $('#mobileGetCode').addEventListener('click', guarded(mobileStart)); // guarded so a fast double-click can't mint two one-time phone sessions (two revocable grants to clean up)
if ($('#mobileAnother')) $('#mobileAnother').addEventListener('click', () => { $('#mobileStart').hidden = false; $('#mobilePaired').hidden = true; setTimeout(() => $('#mobilePassword').focus(), 50); });

function openShare(path, name) {
	shareTarget = path; shareGroupSlotId = null;
	shareCloud = !!(vaultsByPath[path] || {}).cloud; // a cloud vault can't be packed or shared as a folder — the delivery step below shows cloud-specific guidance instead
	setName($('#shareName'), name);
	$('#shareCurrent').value = ''; $('#sharePassword').value = ''; $('#shareConfirm').value = '';
	const ro = document.querySelector('input[name="shareAccess"][value="ro"]'); if (ro) ro.checked = true;
	const r = $('#shareResult'); r.hidden = true; r.innerHTML = ''; r.className = 'tamper-result';
	$('#shareDeliver').hidden = true; $('#shareKeyList').innerHTML = ''; $('#shareCreate').hidden = false;
	$('#shareDialog').showModal();
	setTimeout(() => $('#shareCurrent').focus(), 50);
}
// List the vault's keys as checkboxes so the sharer chooses which ones go into the packed file. The group
// key just created is ticked; every other key (the owner's own password, other keys) starts unticked, so by
// default the shared copy opens ONLY with the group password. Device (biometric) keys are machine-bound and
// cannot open a copy elsewhere, so they are never offered.
async function loadShareKeys() {
	const box = $('#shareKeyList'); if (!box) return;
	box.innerHTML = '<div class="muted">Loading…</div>';
	const target = shareTarget; // capture so a late response can't render into a reopened dialog for another vault
	let data; try { data = await api('/api/keys', { path: target }); } catch (e) { box.innerHTML = '<div class="muted">' + esc(e.message) + '</div>'; return; }
	if (shareTarget !== target) return;
	// Device (biometric) keys are machine-bound and can't open a copy elsewhere, so they are never offered.
	const slots = (data.slots || []).filter(s => s.kind !== 'device');
	if (!slots.length) { box.innerHTML = '<div class="muted">This vault has no shareable keys.</div>'; return; }
	box.innerHTML = slots.map(s => {
		const isGroup = s.id === shareGroupSlotId;
		const tag = (s.kind && s.kind !== 'password') ? ' <span class="key-kind ' + esc(s.kind) + '">' + esc(s.kind) + '</span>' : '';
		// Spell out what each key IS so the user can tell their own password apart from the group's.
		const note = isGroup ? ' <span class="mine">— the group password (tick this)</span>'
			: s.kind === 'recovery' ? ' <span class="mine">— your recovery key (best left out)</span>'
			: s.kind === 'readonly' ? ' <span class="mine">— an existing read‑only password</span>'
			: ' <span class="mine">— your own password (leave unticked to keep it out)</span>';
		return '<label class="radio-row"><input type="checkbox" class="share-key-cb" data-kind="' + esc(s.kind || 'password') + '" value="' + esc(s.id) + '"' + (isGroup ? ' checked' : '') + '> <span>' + esc(s.label || 'Password') + tag + note + '</span></label>';
	}).join('') + '<div id="shareKeyCaution" class="share-key-caution" hidden></div>';
	updateShareKeyCaution();
}
// Warn if the user ticks something risky to hand out: a recovery key, or a read‑write password other than the
// group one (which would let it open the shared copy too).
function updateShareKeyCaution() {
	const c = $('#shareKeyCaution'); if (!c) return;
	const ticked = [...document.querySelectorAll('.share-key-cb:checked')];
	const rec = ticked.some(cb => cb.dataset.kind === 'recovery');
	const ownRw = ticked.some(cb => cb.dataset.kind === 'password' && cb.value !== shareGroupSlotId);
	if (rec) { c.hidden = false; c.textContent = '⚠ A recovery key is ticked — including it gives the group your recovery ability. Untick it unless you mean to.'; }
	else if (ownRw) { c.hidden = false; c.textContent = '⚠ A read‑write password other than the group’s is ticked — the shared copy will also open with it.'; }
	else c.hidden = true;
}
document.addEventListener('change', (e) => { if (e.target && e.target.classList && e.target.classList.contains('share-key-cb')) updateShareKeyCaution(); });
// Digit-only inputs (marked data-digits) and select-all-on-focus fields (data-selectall), bound by delegation
// here instead of inline on* attributes — the app's Content-Security-Policy forbids inline handlers, which
// silently disabled the old attribute versions. Stripping non-digits on 'input' also covers paste, which the
// former keypress guard did not.
document.addEventListener('input', (e) => { const t = e.target; if (t && t.dataset && t.dataset.digits) { const c = t.value.replace(/\D+/g, ''); if (c !== t.value) t.value = c; } });
function selectAllField(e) { const t = e.target; if (t && t.dataset && t.dataset.selectall) { try { t.select(); } catch (_) {} } }
document.addEventListener('focusin', selectAllField);
document.addEventListener('click', selectAllField);
onDialogSubmit('#shareForm', async () => {
	const password = $('#shareCurrent').value, group = $('#sharePassword').value, confirm = $('#shareConfirm').value;
	if (!password) return toast('Enter your current password', true);
	if (!group) return toast('Enter a group password', true);
	if (group !== confirm) return shareShow('bad', 'The two group passwords do not match.');
	const ro = shareAccess() === 'ro';
	try {
		const res = ro
			? await withBusy(() => api('/api/add-readonly', { path: shareTarget, password, readOnlyPassword: group, label: 'Group share (read-only)' }))
			: await withBusy(() => api('/api/add-key', { path: shareTarget, password, newPassword: group, label: 'Group share' }));
		shareGroupSlotId = (res && res.slotId) || null;
		shareShow('ok', 'Group password created — the vault now also opens with it, '
			+ (ro ? '<strong>read-only</strong> (the group can view but not change it).' : '<strong>read-write</strong> (the group can view and change it).')
			+ ' You can change or remove it any time from <strong>Keys</strong>, instantly and without re‑encrypting.');
		$('#shareDeliver').hidden = false;
		$('#shareCreate').hidden = true; // password made — the next step is now delivery (pack/folder, or cloud guidance)
		// A cloud vault has no file to pack and no folder to share, so show the cloud guidance and skip the pack key list.
		if ($('#shareDeliverLocal')) $('#shareDeliverLocal').hidden = shareCloud;
		if ($('#shareDeliverCloud')) $('#shareDeliverCloud').hidden = !shareCloud;
		if (!shareCloud) await loadShareKeys();
	} catch (e) { shareShow('bad', esc(e.message)); }
});
// Pack the vault to one portable file inside a folder the user picks, to hand to the group.
const shareProgress = stepProgress('#shareProgress', '#shareBarFill', '#shareBarText');
function shareSelectedKeys() { return [...document.querySelectorAll('.share-key-cb:checked')].map(cb => cb.value); }
async function sharePackTo(folder, overwrite, keepSlots) {
	shareShow('', 'Packing the vault into one file. This can take a moment for a large vault — keep ' + APP_NAME + ' running.');
	shareProgress({ indeterminate: true, label: 'Starting' });
	try {
		const r = await withBusy(() => apiStream('/api/pack', { path: shareTarget, destFolder: folder, overwrite, keepSlots }, shareProgress));
		shareShow('ok', 'Saved a single shareable file:<div class="tamper-fp"><code>' + esc(r.file) + '</code></div>'
			+ 'It opens only with the ' + keepSlots.length + ' key' + (keepSlots.length === 1 ? '' : 's') + ' you chose. Send this file and the group password. Each member opens it in one step with <strong>Open a shared file…</strong> above the vault list (or <code>vdisk unpack</code>), then mounts it with the group password.');
	} finally { shareProgress(null); }
}
$('#sharePack').addEventListener('click', () => {
	const keepSlots = shareSelectedKeys();
	if (!keepSlots.length) return shareShow('bad', 'Tick at least one password that should open the shared file (otherwise no one could open it).');
	openBrowse({ title: 'Choose where to save the file', useLabel: 'Save here', onChoose: async (folder) => {
		try { await sharePackTo(folder, false, keepSlots); }
		catch (e) {
			if (/already exists/i.test(e.message)) {
				if (await uiConfirm({ title: 'Overwrite?', message: 'A file with that name is already in that folder. Overwrite it?', confirmLabel: 'Overwrite', danger: true })) {
					try { await sharePackTo(folder, true, keepSlots); } catch (e2) { shareShow('bad', esc(e2.message)); }
				}
			} else shareShow('bad', esc(e.message));
		}
	} });
});

// ---- Tamper-check dialog ----
let tamperTarget = null;
function openTamper(path, name) {
	tamperTarget = path;
	setName($('#tamperName'), name);
	$('#tamperPass').value = '';
	const res = $('#tamperResult');
	res.hidden = true; res.innerHTML = ''; res.className = 'tamper-result';
	// The Seal button doubles as Unseal when the vault is already sealed.
	const sealed = !!(vaultsByPath[path] && vaultsByPath[path].sealed);
	const sealBtn = $('#tamperSeal');
	sealBtn.textContent = sealed ? 'Unseal' : 'Seal';
	sealBtn.dataset.mode = sealed ? 'unseal' : 'seal';
	$('#tamperDialog').showModal();
	setTimeout(() => $('#tamperPass').focus(), 50);
}
const tamperShow = makeShow('#tamperResult');

// Permanent delete (crypto-erase). The Delete button unlocks only when the typed text is the vault's
// exact name, so this can never fire on a stray click — the same absolute confirmation the command line asks for.
let destroyTarget = null;
function openDestroy(path, name) {
	destroyTarget = path;
	setName($('#destroyName'), name);
	setName($('#destroyExpect'), name);
	const rv = vaultsByPath[path] || {};
	// A cloud vault keeps its ciphertext at the provider; destroying the local keys makes it undecryptable,
	// but the provider may still hold the data and old versions, so surface that caveat.
	$('#destroyCloudNote').hidden = !rv.cloud;
	const input = $('#destroyConfirm');
	const pw = $('#destroyPassword');
	const go = $('#destroyGo');
	input.value = '';
	pw.value = '';
	go.disabled = true;
	// Both are required: the typed name guards against erasing the wrong vault, and the password proves the person can
	// actually open this one. The server verifies the password regardless, so this only gates the button.
	const sync = () => { go.disabled = input.value.trim() !== name || !pw.value; };
	input.oninput = sync;
	pw.oninput = sync;
	$('#destroyDialog').showModal();
	setTimeout(() => input.focus(), 50);
}
onDialogSubmit('#destroyForm', async () => {
	const name = $('#destroyName').textContent;
	const password = $('#destroyPassword').value;
	// Never erase on a mismatch, even though the button is disabled until the name matches — defense in depth.
	if ($('#destroyConfirm').value.trim() !== name || !password) return;
	const path = destroyTarget;
	try {
		const res = await withBusy(() => api('/api/secure-remove', { path, confirmName: name, password }));
		$('#destroyDialog').close();
		// On rare partial cleanup (a lock on Windows kept a now-meaningless file) the keys are still destroyed —
		// say so plainly rather than implying failure, and note the harmless leftover the user can delete by hand.
		// Make that leftover case sticky (dismiss by clicking): it asks the user to do something, so it should not
		// vanish on a timer; the clean case is a brief confirmation.
		if (res && res.leftover) toast('Deleted “' + name + '” — its keys are destroyed; a few now-unreadable leftover files could not be removed and can be deleted by hand. Click to dismiss.', false, { sticky: true });
		else toast('Permanently deleted “' + name + '”');
		refresh();
	} catch (e) { toast(e.message, true); }
});
function fileList(label, arr) {
	if (!arr.length) return '';
	return '<div class="tamper-group"><strong>' + label + ' (' + arr.length + ')</strong><ul>' +
		arr.slice(0, 200).map(p => '<li>' + esc(p) + '</li>').join('') +
		(arr.length > 200 ? '<li>… and ' + (arr.length - 200) + ' more</li>' : '') + '</ul></div>';
}
// The "Tampering" block (rollback / forged-or-removed baseline notes) — like fileList but unnumbered.
function tamperGroup(items) {
	if (!items || !items.length) return '';
	return '<div class="tamper-group"><strong>Tampering</strong><ul>' + items.map(t => '<li>' + esc(t) + '</li>').join('') + '</ul></div>';
}
// Cloud-sync leftovers (conflicted copies, partial uploads) found in the store — shown so a sync
// artifact reads as a sync issue to resolve, not as tampering. Groups by the plain-language reason.
function syncGroup(issues) {
	if (!issues || !issues.length) return '';
	const byWhy = {};
	for (const s of issues) (byWhy[s.why] = byWhy[s.why] || []).push(s.file);
	const groups = Object.keys(byWhy).map(why => '<div><em>' + esc(why) + '</em><ul>' +
		byWhy[why].slice(0, 50).map(f => '<li>' + esc(f) + '</li>').join('') +
		(byWhy[why].length > 50 ? '<li>… and ' + (byWhy[why].length - 50) + ' more</li>' : '') + '</ul></div>').join('');
	return '<div class="tamper-group"><strong>Cloud-sync leftovers (' + issues.length + ') — not tampering</strong>' + groups + '</div>';
}
// A compact "N modified · N removed · N added" summary of a change set (shared by the mount warning
// and the tamper-history rows).
function changeCounts(e) {
	const parts = [];
	if (e.modified && e.modified.length) parts.push(e.modified.length + ' modified');
	if (e.removed && e.removed.length) parts.push(e.removed.length + ' removed');
	if (e.added && e.added.length) parts.push(e.added.length + ' added');
	// Foreign/undecryptable files sitting in the encrypted store — added from outside without the password.
	if (e.foreign && e.foreign.length) parts.push(e.foreign.length + ' unrecognized');
	// Files present with a valid name but unreadable content — a damaged/corrupt blob, or a loss beyond self-healing.
	if (e.damaged && e.damaged.length) parts.push(e.damaged.length + ' damaged');
	return parts;
}
// The vault's version + short fingerprint, shown so a user can record it and later confirm the
// vault is the exact version they left (a rollback anchor that works across machines).
function fingerprintLine(r) {
	if (!r || !r.fingerprint) return '';
	return '<div class="tamper-fp">Version ' + esc(String(r.seq)) + ' · fingerprint <code>' + esc(r.fingerprint) + '</code></div>';
}
// The vault's STABLE identity, plus a paste-to-verify box. The identity is the fingerprint of the vault's
// write‑authority key — it never changes as you edit, and a hacker's recreation has a different one they
// cannot reproduce. The user records it once; to confirm a vault is genuinely theirs they paste that value
// and the COMPUTER compares it exactly (people miss look‑alike fingerprints, and attackers exploit that).
function identityBlock(r) {
	if (!r || !r.identity) return '';
	return '<div class="identity-box">'
		+ '<div class="identity-head">Vault identity <span class="muted">— which vault this is (stays the same as you edit)</span></div>'
		+ '<div class="conn-row"><code class="conn-val" id="vaultIdentityVal">' + esc(r.identity) + '</code><button type="button" class="copy-btn" data-copy="#vaultIdentityVal">Copy</button></div>'
		+ '<div class="identity-verify"><input type="text" id="identityCheck" placeholder="Paste the identity you recorded to confirm this is your vault" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false"><button type="button" class="ghost-btn" id="identityCheckBtn">Check</button></div>'
		+ '<div id="identityCheckResult" class="identity-result hint"></div>'
		+ '</div>';
}
// Compare the pasted identity to the vault's, ignoring spacing/case/hyphens (so a value copied by hand still
// matches). Done for the user so a near‑match a hacker crafted can't slip past the eye.
function normId(s) { return String(s || '').replace(/[^a-z0-9]/gi, '').toUpperCase(); }
document.addEventListener('click', (e) => {
	if (!e.target.closest('#identityCheckBtn')) return;
	const res = $('#identityCheckResult'), valEl = $('#vaultIdentityVal'), inEl = $('#identityCheck');
	if (!res || !valEl || !inEl) return;
	const got = normId(inEl.value);
	if (!got) { res.className = 'identity-result hint'; res.textContent = 'Paste the identity you recorded above, then Check.'; return; }
	if (got === normId(valEl.textContent)) { res.className = 'identity-result ok'; res.innerHTML = '✓ Match — this is the vault you recorded. (Make sure the check above also reports no tampering.)'; }
	else { res.className = 'identity-result bad'; res.innerHTML = '✗ Does NOT match — this is not the vault you recorded. Treat it as a different or recreated vault and do not trust it.'; }
});
// Establish a new baseline — a plain snapshot or a strict seal — always as a REVIEWED, deliberate
// act. First audits the vault: if changes are outstanding, it shows exactly what would be accepted
// and requires an explicit confirmation; if the vault is already clean, it still confirms, because
// writing a baseline redefines "trusted" and should never be a stray click. `opts` supplies the
// endpoint and the wording for each surface; both Take snapshot and Seal go through here.
async function writeBaselineReviewed(opts) {
	const password = $('#tamperPass').value;
	if (!password) return toast('Enter the password', true);
	try {
		tamperShow('', 'Checking what would be recorded…');
		const chk = await withBusy(() => api('/api/audit', { path: tamperTarget, password }));
		// A vault with no baseline yet is not an error here — it is the normal first-time case, so
		// fall through to the plain confirmation. Any other error (wrong password, unreadable) stops.
		if (chk.errors && chk.errors.length && !chk.noSnapshot) { tamperShow('bad', esc(chk.errors.join(' '))); return; }
		let accept = null, okd;
		if (!chk.clean && !chk.noSnapshot) {
			accept = { modified: chk.modified || [], removed: chk.removed || [], added: chk.added || [] };
			const n = accept.modified.length + accept.removed.length + accept.added.length;
			const tamper = tamperGroup(chk.tamper);
			// A tamper-only report (n === 0 but a note present) means the baseline record itself was
			// removed or forged — describe that, not "0 changes".
			const lead = (n === 0 && chk.tamper && chk.tamper.length)
				? 'The baseline record itself is missing or altered. Continuing writes a fresh ' + opts.noun + ' from the current contents:'
				: 'These ' + n + ' change' + (n === 1 ? '' : 's') + ' would be accepted as the new ' + opts.noun + ':';
			tamperShow('bad', lead + tamper +
				fileList('Modified', accept.modified) + fileList('Removed', accept.removed) + fileList('Added', accept.added));
			okd = await uiConfirm({
				title: opts.dirtyTitle,
				message: (n === 0 && chk.tamper && chk.tamper.length)
					? 'This vault’s baseline record is missing or altered. Continuing writes a fresh ' + opts.noun + ' from the current contents — review the note behind this dialog first. Continue?' + (opts.dirtySuffix || '')
					: 'This vault has ' + n + ' change' + (n === 1 ? '' : 's') + ' since its last trusted state. Continuing accepts the current contents as the new ' + opts.noun + ' — review the list behind this dialog first. Continue?' + (opts.dirtySuffix || ''),
				confirmLabel: opts.dirtyConfirm, danger: true
			});
		} else {
			okd = await uiConfirm({ title: opts.cleanTitle, message: opts.cleanMessage, confirmLabel: opts.cleanConfirm, danger: !!opts.cleanDanger });
		}
		if (!okd) { tamperShow('', opts.canceled); return; }
		tamperShow('', opts.working);
		// The user has confirmed; `force` authorizes the server-side sealed-vault gate (snapshot only).
		const r = await withBusy(() => api(opts.endpoint, { path: tamperTarget, password, accept, force: !!opts.force }));
		tamperShow('ok', opts.success(r) + fingerprintLine(r));
		refresh(); // update the sealed badge and the Seal/Unseal button on next open
	} catch (e) { tamperShow('bad', esc(e.message)); }
}
$('#tamperSnapshot').addEventListener('click', () => {
	// A snapshot writes an unsealed baseline. If the vault is currently sealed, taking one removes
	// the tripwire, so say so plainly and require the user to accept that before it happens.
	const sealed = !!(vaultsByPath[tamperTarget] && vaultsByPath[tamperTarget].sealed);
	const warn = sealed ? ' This vault is sealed — taking a snapshot removes the seal and returns it to automatic tracking.' : '';
	writeBaselineReviewed({
		endpoint: '/api/snapshot', noun: 'baseline', force: sealed, // authorize the server-side seal-removal gate once confirmed
		cleanTitle: sealed ? 'Remove seal and snapshot' : 'Take snapshot', cleanConfirm: sealed ? 'Remove seal and snapshot' : 'Take snapshot', cleanDanger: sealed,
		cleanMessage: 'Record the vault’s current contents as its trusted baseline? Any file added, removed, or changed after this is then reported by an audit.' + warn,
		dirtyTitle: sealed ? 'Remove seal and snapshot' : 'Accept changes and snapshot', dirtyConfirm: sealed ? 'Remove seal and snapshot' : 'Accept and snapshot',
		dirtySuffix: warn,
		working: 'Recording the snapshot…', canceled: 'Snapshot canceled — nothing was changed.',
		success: (r) => 'Snapshot recorded — ' + r.count + ' file' + (r.count === 1 ? '' : 's') + ' fingerprinted. Run an audit later to detect any changes.'
	});
});
onDialogSubmit('#tamperForm', async () => {
	const password = $('#tamperPass').value;
	if (!password) return toast('Enter the password', true);
	try {
		tamperShow('', 'Comparing the vault to its baseline…');
		const r = await withBusy(() => api('/api/audit', { path: tamperTarget, password }));
		if (r.errors && r.errors.length) { tamperShow('bad', esc(r.errors.join(' '))); return; }
		const sync = syncGroup(r.syncIssues);
		if (r.clean) { tamperShow(sync ? 'warn' : 'ok', 'No changes — the vault matches its baseline from ' + esc(localTime(r.snapshotAt, 'its last snapshot')) + '.' + fingerprintLine(r) + identityBlock(r) + sync); return; }
		const tamper = tamperGroup(r.tamper);
		const noFileDiff = !(r.modified.length || r.removed.length || r.added.length);
		// Damaged files (corrupt content) get their OWN group with a plain caption — they are an integrity problem to
		// fix, not an attack, so they are NOT shown under "Tampering". The caption carries the actionable guidance.
		const damaged = (r.damaged && r.damaged.length)
			? fileList('Damaged — present, but their content could not be read', r.damaged)
				+ '<div class="fine">Restore these from a backup or a saved version. If a file is gone for good, delete it, then take a new snapshot.</div>'
			: '';
		// When there is no ordinary add/remove/modify but there IS a tamper note or a damaged file, lead with the
		// integrity-problem wording rather than "Changes detected since <date>", which would read as an ordinary edit.
		const lead = (noFileDiff && (((r.tamper && r.tamper.length)) || (r.damaged && r.damaged.length)))
			? 'The vault’s integrity check found a problem:'
			: 'Changes detected since ' + esc(localTime(r.snapshotAt, 'the last snapshot')) + ':';
		tamperShow('bad', lead + tamper +
			fileList('Modified', r.modified) + fileList('Removed', r.removed) + fileList('Added', r.added) + fileList('Unrecognized — added from outside the vault', r.foreign) + damaged + fingerprintLine(r) + identityBlock(r) + sync);
	} catch (e) { tamperShow('bad', esc(e.message)); }
});
// Seal / Unseal. Sealing writes a strict deep baseline that is never auto-refreshed, so any later
// change is flagged until the user seals again; unsealing returns to automatic tracking.
$('#tamperSeal').addEventListener('click', async () => {
	if (($('#tamperSeal').dataset.mode || 'seal') === 'unseal') {
		const password = $('#tamperPass').value;
		if (!password) return toast('Enter the password', true);
		try {
			tamperShow('', 'Removing the seal…');
			await withBusy(() => api('/api/unseal', { path: tamperTarget, password }));
			tamperShow('ok', 'Unsealed — this vault is back to automatic tracking.');
			refresh();
		} catch (e) { tamperShow('bad', esc(e.message)); }
		return;
	}
	writeBaselineReviewed({
		endpoint: '/api/seal', noun: 'sealed baseline',
		cleanTitle: 'Seal vault', cleanConfirm: 'Seal',
		cleanMessage: 'Seal the vault at its current contents? Any file added, removed, or changed after this is flagged on every mount and audit until you seal again.',
		dirtyTitle: 'Accept changes and seal', dirtyConfirm: 'Accept and seal',
		working: 'Sealing the vault…', canceled: 'Sealing canceled — nothing was changed.',
		success: (r) => 'Sealed — ' + r.count + ' file' + (r.count === 1 ? '' : 's') + ' locked in. Any added, removed, or changed file is now flagged until you seal again — on every mount, and (for a same-size content swap) on a deep audit.'
	});
});
// Timestamp proof (RFC 3161 attestation) — no password; only a hash of the vault's state is sent to a
// trusted authority, which signs it together with the time. Proof that this exact state existed by then.
$('#tamperAttest').addEventListener('click', async () => {
	// Creating a proof reaches out to a public authority and appends a permanent entry to this vault's proof
	// chain, so confirm first (and show what it does) rather than firing on every click.
	const okd = await uiConfirm({ title: 'Create a timestamp proof', message: 'This sends a hash of the vault’s recorded state (its identity, content fingerprint, and version) to a public timestamp authority, which signs it with the current time. Only the hash is sent — your files, their names, and your password never leave this computer. The signed proof is saved beside the vault as evidence this exact state existed by then.', confirmLabel: 'Create proof' });
	if (!okd) return;
	try {
		tamperShow('', 'Requesting a trusted timestamp…');
		const r = await withBusy(() => api('/api/attest', { path: tamperTarget }));
		tamperShow('ok', 'Timestamp proof created for version ' + esc(String(r.seq)) + '.<div class="tamper-fp">Certified time <code>' + esc(r.genTime || '(unknown)') + '</code> · via ' + esc(r.tsaUrl) + '</div>It proves this exact state existed at the certified time. Stored beside the vault, it travels with your backups, and anyone can verify it.');
	} catch (e) { tamperShow('bad', esc(e.message)); }
});
// List and verify a vault's timestamp proofs — no password. Each token is re-checked and the certified
// time is read back out of the signed proof itself.
$('#tamperAttestList').addEventListener('click', async () => {
	try {
		tamperShow('', 'Loading timestamp proofs…');
		const r = await withBusy(() => api('/api/attestations', { path: tamperTarget }));
		const items = (r && r.items) || [];
		if (!items.length) { tamperShow('ok', 'No timestamp proofs yet. Use “Timestamp proof” to create one (take a snapshot first).'); return; }
		const rows = items.slice().reverse().map(it => {
			const badge = it.verified ? (it.matchesCurrent ? '✓ verified · current state' : '✓ verified') : '⚠ ' + esc(it.reason || 'unverified');
			const link = it.chained ? '' : ' <span class="share-key-caution">⚠ chain break</span>';
			return '<li>Version ' + esc(String(it.seq)) + ' — <code>' + esc(it.genTime || it.at) + '</code> <span class="muted">(' + badge + ')</span>' + link + '</li>';
		}).join('');
		const chainNote = r.chainOk ? '<p class="muted">✓ Proof chain intact — tamper-evident as a whole.</p>'
			: '<p class="share-key-caution"><strong>⚠ The proof chain is broken</strong> — a proof was reordered, inserted, or altered.</p>';
		const rollNote = r.rolledBack ? '<p class="share-key-caution"><strong>⚠ Possible rollback</strong> — this vault presents an older version (' + esc(String(r.currentSeq)) + ') than its own attested history (up to ' + esc(String(r.maxAttestedSeq)) + ').</p>' : '';
		const headNote = r.head ? '<p class="muted">Chain head (record it out of band, or keep the Recovery Kit, to detect a rollback later): version ' + esc(String(r.head.seq)) + ' · <code>' + esc(String(r.head.chain).slice(0, 16)) + '…</code></p>' : '';
		tamperShow(r.chainOk && !r.rolledBack ? 'ok' : 'bad', '<div class="tamper-group"><strong>Timestamp proofs (' + items.length + ')</strong><ul>' + rows + '</ul></div>' + chainNote + rollNote + headNote + 'Each proof certifies the vault’s exact state at the signed time, and anyone can verify it.');
	} catch (e) { tamperShow('bad', esc(e.message)); }
});
// Tamper history — the local, persistent record of every detection (survives even if the vault or
// its baseline is deleted). No password: the log holds no secrets.
$('#tamperLogBtn').addEventListener('click', async () => {
	try {
		tamperShow('', 'Loading tamper history…');
		const r = await withBusy(() => api('/api/tamper-log', { path: tamperTarget }));
		const events = (r && r.events) || [];
		const history = r && r.history;
		if (!events.length) { tamperShow('ok', 'No tampering has been recorded for this vault.'); return; }
		// Whether the history RECORD itself is intact: it is hash-chained and anchored (and signed by a
		// read-write session), so an altered record is reported before the entries are listed.
		let histNote = ''; // verdict decided once server-side (history.verdict); this only maps it to markup
		if (history && history.verdict === 'altered') histNote = '<p class="share-key-caution"><strong>⚠ This history has itself been altered</strong> (' + esc(history.reason || 'inconsistent') + ') — the entries below cannot be fully trusted.</p>';
		else if (history && history.verdict === 'signed') histNote = '<p class="muted">✓ History verified — hash-chained and signed by the vault’s write key.</p>';
		else if (history && history.verdict === 'chained') histNote = '<p class="muted">✓ History verified — hash-chained.</p>';
		const sevLabel = { critical: 'critical', high: 'high', medium: 'medium', info: 'note' };
		const rows = events.map(e => {
			const parts = [];
			if (e.notes && e.notes.length) parts.push(esc(e.notes.join('; ')));
			parts.push(...changeCounts(e));
			const when = e.at ? new Date(e.at).toLocaleString() : '';
			const sev = e.severity || 'info';
			const chip = '<span class="sev sev-' + esc(sev) + '">' + esc(sevLabel[sev] || sev) + '</span> ';
			return '<li>' + chip + '<strong>' + esc(when) + '</strong> — ' + esc(e.kind || 'change') + (parts.length ? ': ' + parts.join(' · ') : '') + '</li>';
		}).join('');
		tamperShow('bad', '<div class="tamper-group"><strong>Tamper history (' + events.length + ')</strong>' + histNote + '<ul class="tamper-history">' + rows + '</ul></div>');
	} catch (e) { tamperShow('bad', esc(e.message)); }
});

// ---- Self-healing dialog ----
let protectTarget = null;
const protectShow = makeShow('#protectResult');
function openProtect(path, name) {
	protectTarget = path;
	setName($('#protectName'), name);
	const rec = (vaultsByPath[path] && vaultsByPath[path].recovery) || { protected: false };
	const statusEl = $('#protectStatus');
	if (rec.unreadable) {
		statusEl.textContent = rec.message || 'This vault has recovery data this version cannot read.';
		$('#protectTier').value = 'medium';
		$('#protectHeal').hidden = true;
		$('#protectRemove').hidden = false;
		$('#protectGo').textContent = 'Rebuild protection';
	} else if (rec.protected) {
		const pctClause = (rec.redundancyPercent != null && isFinite(rec.redundancyPercent)) ? ' (about ' + rec.redundancyPercent + '% recovery data)' : '';
			const addedClause = rec.createdAt ? ', added ' + localTime(rec.createdAt) : '';
			statusEl.textContent = 'Protected at the ' + (rec.tier || 'medium') + ' level' + pctClause + addedClause + '.';
		$('#protectTier').value = rec.tier || 'medium';
		$('#protectHeal').hidden = false;
		$('#protectRemove').hidden = false;
		$('#protectGo').textContent = 'Update protection';
	} else {
		statusEl.textContent = 'This vault has no recovery data yet.';
		$('#protectTier').value = 'medium';
		$('#protectHeal').hidden = true;
		$('#protectRemove').hidden = true;
		$('#protectGo').textContent = 'Add protection';
	}
	$('#protectThorough').checked = !!rec.thorough;
	// Scheduled integrity scrub — only meaningful once the vault has recovery data to check. Hide the control
	// until then; otherwise load and reflect the current schedule.
	const scrubProtected = rec.protected && !rec.unreadable;
	const scrubField = $('#scrubMode').closest('.field');
	if (scrubField) scrubField.hidden = !scrubProtected;
	$('#scrubHealRow').hidden = true;
	if ($('#scrubNowRow')) { $('#scrubNowRow').hidden = !scrubProtected; if ($('#scrubNowResult')) $('#scrubNowResult').textContent = ''; }
	if (scrubProtected) api('/api/scrub-schedule', { path }).then(r => {
		if (protectTarget !== path) return; // a late response for a vault the user already navigated away from must not populate another vault's (shared) controls
		const s = (r && r.schedule) || { mode: 'off' };
		$('#scrubMode').value = s.mode === 'daily' ? 'daily' : (s.mode === 'interval' ? 'weekly' : 'off');
		$('#scrubHeal').checked = !!s.autoHeal;
		$('#scrubHealRow').hidden = $('#scrubMode').value === 'off';
	}).catch(() => {});
	// If a background refresh is running on this vault, say so — an action here will queue behind it.
	if (rec.refreshing) statusEl.textContent += ' Its recovery data is updating in the background right now (' + (rec.refreshPercent != null ? rec.refreshPercent + '%' : 'in progress') + ') — an action will start once that finishes.';
	const res = $('#protectResult'); res.hidden = true; res.innerHTML = '';
	protectProgress(null); protectBusy(false);
	$('#protectDialog').showModal();
}
// Drive the dialog's progress bar (shared factory; passing null hides it when the operation finishes).
const protectProgress = stepProgress('#protectProgress', '#protectBarFill', '#protectBarText');
// Disable the dialog's action buttons while an operation runs (so it can't be double-fired or the
// vault touched mid-write), then restore them.
function protectBusy(on) {
	['#protectGo', '#protectHeal', '#protectRemove'].forEach(sel => { const b = $(sel); if (b) b.disabled = on; });
}
// Save the scheduled-scrub choice. Daily maps to a set time; Weekly to a 7-day interval; Off clears it.
function saveScrubSchedule() {
	const m = $('#scrubMode').value;
	$('#scrubHealRow').hidden = m === 'off';
	let schedule = { mode: 'off' };
	if (m === 'daily') { const st = localHmToUtc(3, 0); schedule = { mode: 'daily', hour: st.hour, minute: st.minute, localHour: 3, localMinute: 0, tz: schedTz(), autoHeal: $('#scrubHeal').checked }; } // 3am local, daylight-saving-correct via the stored zone (UTC hour/minute kept for older clients)
	else if (m === 'weekly') schedule = { mode: 'interval', intervalHours: 168, autoHeal: $('#scrubHeal').checked };
	api('/api/scrub-schedule', { path: protectTarget, schedule })
		.then(() => toast(m === 'off' ? 'Scheduled check off' : 'Scheduled check: ' + m + ($('#scrubHeal').checked ? ', auto-repair' : ', check only')))
		.catch(e => toast(e.message, true));
}
if ($('#scrubMode')) $('#scrubMode').addEventListener('change', saveScrubSchedule);
if ($('#scrubHeal')) $('#scrubHeal').addEventListener('change', saveScrubSchedule);
// Run one integrity scrub right now — the same password-less check (and optional repair) the schedule runs,
// giving the web interface the CLI's on-demand `scrub`. Best-effort and self-contained: it reports its verdict
// in place and never disturbs the rest of the dialog.
if ($('#scrubNow')) $('#scrubNow').addEventListener('click', async () => {
	const btn = $('#scrubNow'), out = $('#scrubNowResult');
	btn.disabled = true; if (out) out.textContent = 'Checking…';
	try {
		const r = await api('/api/scrub-now', { path: protectTarget });
		const repaired = r && r.healed ? ', repaired' : '';
		if (out) out.textContent = r && r.clean === false ? 'Damage found' + (r.healed ? ' and repaired.' : ' — click “Check & repair” below to fix it now from the recovery data.') : 'No damage found' + repaired + '.';
	} catch (e) { if (out) out.textContent = e.message; }
	finally { btn.disabled = false; }
});
$('#protectGo').addEventListener('click', async () => {
	const tier = $('#protectTier').value;
	const thorough = $('#protectThorough').checked;
	// Rebuilding existing protection replaces the current recovery data with a fresh set over the
	// vault's CURRENT contents — so confirm first (a first-time "Add protection" needs no confirmation).
	const rec = (vaultsByPath[protectTarget] && vaultsByPath[protectTarget].recovery) || {};
	if (rec.protected || rec.unreadable) {
		const go = await uiConfirm({
			title: 'Update recovery protection',
			message: 'This rebuilds the self-healing recovery data over the vault’s current contents, replacing the existing set. It reads the whole vault, so it can take a while on a large one — and it re-bases recovery on the vault as it is now. Continue?',
			confirmLabel: 'Update protection', cancelLabel: 'Cancel'
		});
		if (!go) return;
	}
	try {
		protectBusy(true); protectShow('', 'Building recovery data. Keep ' + APP_NAME + ' running until this finishes.'); protectProgress({ percent: 0, label: 'Starting' });
		const r = await withBusy(() => apiStream('/api/protect', { path: protectTarget, tier, thorough }, protectProgress));
		protectProgress(null);
		if (r.deferred) { protectShow('warn', esc(r.message)); refresh(); return; } // signed vault, no unlocked session to re-sign — left signed rather than downgraded
		protectShow('ok', 'Protected — ' + r.parityBlocks + ' recovery blocks over ' + r.dataBlocks + ' data blocks (' + r.stripes + ' stripe' + (r.stripes === 1 ? '' : 's') + '). Use "Check &amp; repair" any time to detect and fix corruption.');
		$('#protectHeal').hidden = false; $('#protectRemove').hidden = false; $('#protectGo').textContent = 'Update protection';
		refresh();
	} catch (e) { protectProgress(null); protectShow('bad', esc(e.message)); }
	finally { protectBusy(false); }
});
// Run a check-and-repair. allowUnverified is the explicit "repair anyway" override, offered only after the server
// has refused an unverified (possibly-forged) recovery signature — so the default stays fail-closed. force is the
// explicit "repair the same-size changes anyway" override, offered only after a run reported same-size changes it
// preserved (they could be edits) — so an edit is never silently reverted unless the user asks for it.
async function runHeal(allowUnverified, force) {
	try {
		protectBusy(true); protectShow('', 'Checking every block against the recovery data. Keep ' + APP_NAME + ' running until this finishes.'); protectProgress({ percent: 0, label: 'Starting' });
		const r = await withBusy(() => apiStream('/api/heal', { path: protectTarget, allowUnverified: !!allowUnverified, force: !!force }, protectProgress));
		protectProgress(null);
		const v = r.verify || {};
		if (!v.protected) { protectShow('bad', 'This vault has no recovery data.'); return; }
		const auth = v.authenticity || {};
		// Recovery data whose signature is present but invalid may have been forged — repairing from it could
		// corrupt files, so the server refuses by default and returns refused:'authenticity'. Gate on THAT signal
		// alone (not auth.state): a forced "Repair anyway" run still reports state 'tampered' because a passwordless
		// heal never re-signs the index, so also checking auth.state here would wrongly re-refuse the override.
		if (r.refused === 'authenticity') {
			protectShow('bad', '<strong>Repair refused — the recovery data may have been tampered with.</strong> Its authenticity signature did not verify. Rebuild the recovery data from a trusted read-write session (unlock the vault, then “Update protection”), or remove its recovery folder and rebuild. <button type="button" id="healAnyway" class="link-btn danger">Repair anyway</button>');
			const b = $('#healAnyway'); if (b) b.addEventListener('click', () => runHeal(true));
			return;
		}
		const authNote = auth.state === 'downgrade' ? ' <span class="share-key-caution">The recovery data is not signed, though a signed version was seen before — if you did not just rebuild it without unlocking, treat it with suspicion.</span>'
			: auth.state === 'verified' ? ' <span class="muted">✓ Recovery data signed by the vault’s write key and verified.</span>' : '';
		if (!r.heal) { protectShow('ok', 'No corruption found — every block matches the recovery data.' + authNote); return; }
		const h = r.heal;
		const nFiles = (h.repairedFiles || []).length;
		const filesNote = nFiles ? ' Across ' + nFiles + ' encrypted file' + (nFiles === 1 ? '' : 's') + '.' : '';
		const sizeNote = h.repairedSize ? ' and trimmed ' + h.repairedSize + ' over-long file' + (h.repairedSize === 1 ? '' : 's') : '';
		const writeNote = h.writeErrors ? ' ' + h.writeErrors + ' repair' + (h.writeErrors === 1 ? '' : 's') + ' could not be written — check free space and that the files are not read-only or locked, then heal again.' : '';
		const unverifiedNote = h.repairedUnverified ? ' <span class="share-key-caution">Repaired despite an unverified recovery signature — rebuild the recovery data from a read-write session to restore trust.</span>' : '';
		const changedNote = h.changedSkipped ? ' <span class="share-key-caution">' + h.changedSkipped + ' file' + (h.changedSkipped === 1 ? '' : 's') + ' changed since protection was last updated and ' + (h.changedSkipped === 1 ? 'was' : 'were') + ' left exactly as ' + (h.changedSkipped === 1 ? 'it is' : 'they are') + ' — those changes are your data, not damage. Use "Update protection" to record the current contents.</span>' : '';
		// Same-size changes were PRESERVED, not repaired: a same-length change is indistinguishable from a same-length
		// edit without opening the vault, so it is never reverted by default. Offer an explicit repair for the case
		// where it truly is bit-rot; if it is an edit, "Update protection" records it.
		const inPlaceNote = (h.inPlaceDeferred && !force) ? ' <span class="share-key-caution">' + h.inPlaceDeferred + ' file' + (h.inPlaceDeferred === 1 ? '' : 's') + ' changed at the same size and ' + (h.inPlaceDeferred === 1 ? 'was' : 'were') + ' left exactly as ' + (h.inPlaceDeferred === 1 ? 'it is' : 'they are') + '. A same-size change can be your edit or corruption, and the two cannot be told apart without opening the vault, so it is preserved. If it is your edit, use "Update protection"; if you are sure it is damage, <button type="button" id="healSameSize" class="link-btn danger">repair it anyway</button>.</span>' : '';
		// A genuine DATA loss larger than the recovery budget (h.unrecoverable) cannot be healed — say so and point at a
		// backup. A parity-only shortfall (h.unrecoverableStripes with no lost data file) leaves the files intact but
		// reduces protection, so steer to "Update protection" instead of alarming about a restore.
		const tail = h.unrecoverable
			? ' ' + h.unrecoverable + ' file' + (h.unrecoverable === 1 ? '' : 's') + ' could not be fully recovered — the loss is larger than the recovery data can rebuild. Restore ' + (h.unrecoverable === 1 ? 'it' : 'them') + ' from a backup or a saved version; a tamper check will name ' + (h.unrecoverable === 1 ? 'it' : 'them') + '.'
			: (h.unrecoverableStripes ? ' Your files are intact, but some recovery data could not be rebuilt, so protection is reduced — use "Update protection" to refresh it.' : (h.writeErrors ? '' : ' Open the vault to confirm.'));
		protectShow((h.unrecoverable || h.writeErrors) ? 'bad' : 'ok', 'Repaired ' + h.repairedData + ' data block' + (h.repairedData === 1 ? '' : 's') + (h.repairedParity ? ' and ' + h.repairedParity + ' recovery block' + (h.repairedParity === 1 ? '' : 's') : '') + sizeNote + '.' + filesNote + writeNote + changedNote + inPlaceNote + tail + authNote + unverifiedNote);
		const bss = $('#healSameSize'); if (bss) bss.addEventListener('click', () => runHeal(allowUnverified, true)); // "repair it anyway" -> force the same-size repair
	} catch (e) { protectProgress(null); protectShow('bad', esc(e.message)); }
	finally { protectBusy(false); }
}
$('#protectHeal').addEventListener('click', () => runHeal(false));
$('#protectRemove').addEventListener('click', async () => {
	const password = await uiConfirm({ title: 'Remove protection', message: 'Remove this vault’s recovery data? It will no longer be able to repair corruption until you add protection again. Your files are not affected. Enter the vault password to confirm.', confirmLabel: 'Remove', danger: true, requirePassword: true });
	if (!password) return;
	try {
		await withBusy(() => api('/api/unprotect', { path: protectTarget, password }));
		protectShow('', 'Recovery data removed.');
		$('#protectHeal').hidden = true; $('#protectRemove').hidden = true; $('#protectGo').textContent = 'Add protection';
		$('#protectStatus').textContent = 'This vault has no recovery data yet.';
		refresh();
	} catch (e) { protectShow('bad', esc(e.message)); }
});

// ---- Create / Add forms ----
// Use onDialogSubmit (not a raw listener): it ignores a second submit while the first is still running AND disables
// the Create button meanwhile, so an impatient double-click on a slow cloud create can't launch two concurrent
// creations against the same target (a real data hazard). withBusy still pauses the background poll underneath it.
onDialogSubmit('#createForm', async (ev) => {
	const path = $('#createPath').value.trim();
	const password = $('#createPass').value;
	const password2 = $('#createPass2').value;
	const level = $('#createLevel') ? $('#createLevel').value : undefined;
	const sourceDir = $('#createImport') ? $('#createImport').value.trim() : '';
	const cloudId = $('#createCloud') ? $('#createCloud').value : '';
	const cloud = cloudId ? { remoteId: cloudId, remotePath: ($('#createCloudPath') ? $('#createCloudPath').value.trim() : '') } : undefined;
	if (password !== password2) return toast('Passwords do not match', true);
	if (cloud && sourceDir) return toast('Importing into a cloud vault is not supported yet — create the cloud vault, then add files after mounting it.', true);
	try {
		const newName = String(path).split(/[\\/]/).filter(Boolean).pop() || 'Vault';
		// The created vault's REAL folder — for an opaque vault this is an opaque <id>.vault path the server chose, not
		// the name the user typed — so the follow-up recovery-kit offer acts on the right vault.
		let createdPath = path;
		if (sourceDir) {
			// Sticky, because importing can run well past a timed toast; the success/error toast below replaces it (one
			// shared toast element). With the Create button disabled meanwhile, the user always sees it is working.
			toast('Creating the vault and importing…', false, { sticky: true });
			const r = await withBusy(() => api('/api/import', { path, password, level, sourceDir }));
			if (r && r.vault) createdPath = r.vault;
			resetCreateForm();
			toast('Imported ' + r.count + ' file' + (r.count === 1 ? '' : 's') + ' — your originals are unchanged');
		} else {
			const worm = (cloud && $('#createWorm') && $('#createWorm').checked) ? { mode: 'governance', retainDays: Math.max(1, parseInt(($('#createWormDays') && $('#createWormDays').value) || '30', 10) || 30) } : undefined;
			// Sticky while it runs — a cloud create can take many seconds — and worded so the user knows a pause is normal.
			// The success/error toast below replaces it (one shared toast element); the Create button stays disabled too.
			toast(cloud ? (worm ? 'Creating the tamper-proof cloud vault… cloud storage can take a moment.' : 'Creating the cloud vault… cloud storage can take a moment.') : 'Creating…', false, cloud ? { sticky: true } : {});
			const cr = await withBusy(() => api('/api/create', { path, password, level, cloud, worm }));
			if (cr && cr.vault) createdPath = cr.vault;
			resetCreateForm();
			// One sticky toast (dismiss by clicking it), so the identity to write down stays up until the user has it,
			// instead of vanishing on a timer. If there is no identity to record, a brief confirmation is enough.
			if (cr && cr.identity) toast('Vault created. Identity: ' + cr.identity + ' — record it somewhere safe (it never changes; a Recovery Kit saves it for you). It confirms a copy is genuinely this vault. Click to dismiss.', false, { sticky: true });
			else toast('Vault created');
		}
		refresh();
		// Nudge toward a recovery method now, so a forgotten password never becomes an unrecoverable lockout. Offered
		// once, right after creation; the vault is already made and listed whether or not the user sets one up.
		await offerRecoveryKit(createdPath, newName);
	} catch (e) { toast(e.message, true); }
});
// Reset the create form fully, including the import field and its Clear button.
function resetCreateForm() {
	$('#createForm').reset();
	if ($('#createImport')) $('#createImport').value = '';
	if ($('#createImportClear')) $('#createImportClear').hidden = true;
	if ($('#createPassMeter')) $('#createPassMeter').hidden = true;
	if ($('#createCloudPathRow')) $('#createCloudPathRow').hidden = true;
	if ($('#createWormRow')) $('#createWormRow').hidden = true;
	if ($('#createWormDaysRow')) $('#createWormDaysRow').hidden = true;
}

// ---- Cloud storage (backends for cloud-backed vaults) ----
let lastCloudSig = null; // signature of the last cloud-remote list rendered, so an unchanged 5s poll skips the rebuild
function renderCloudSelect() {
	const sel = $('#createCloud'); if (!sel) return;
	const remotes = (lastState && lastState.cloudRemotes) || [];
	// The cloud-remote list almost never changes, so only rebuild the <select> when it actually did — otherwise the
	// poll churns the options (and re-runs updateCreateCloudRows) every 5s for no reason.
	const sig = JSON.stringify(remotes.map(r => [r.id, r.type, r.label]));
	if (sig === lastCloudSig) return;
	lastCloudSig = sig;
	const cur = sel.value;
	sel.innerHTML = '<option value="">This computer (a normal local vault)</option>' +
		remotes.map(r => '<option value="' + esc(r.id) + '" data-type="' + esc(r.type) + '">' + esc(r.label || r.type) + ' (' + esc(r.type) + ')</option>').join('');
	if (remotes.some(r => r.id === cur)) sel.value = cur;
	updateCreateCloudRows();
}
// Show the cloud folder row when a remote is chosen, and the tamper-proof (Object Lock) rows only for an S3 or
// S3-compatible remote (the only backend that supports it). Governance mode is the safe default; compliance
// (irreversible) is left to the deliberate command-line path.
function updateCreateCloudRows() {
	const sel = $('#createCloud'); if (!sel) return;
	const opt = sel.selectedOptions && sel.selectedOptions[0];
	const isS3 = !!(opt && opt.getAttribute('data-type') === 's3');
	if ($('#createCloudPathRow')) $('#createCloudPathRow').hidden = !sel.value;
	if ($('#createWormRow')) $('#createWormRow').hidden = !isS3;
	if (!isS3 && $('#createWorm')) $('#createWorm').checked = false;
	if ($('#createWormDaysRow')) $('#createWormDaysRow').hidden = !(isS3 && $('#createWorm') && $('#createWorm').checked);
}
document.addEventListener('change', (e) => { if (e.target && (e.target.id === 'createCloud' || e.target.id === 'createWorm')) updateCreateCloudRows(); });
if ($('#createCloudManage')) $('#createCloudManage').addEventListener('click', openCloud);
// The cloud-storage dialog shows one guided field group per storage type (S3, B2, WebDAV, SFTP), plus an Advanced
// key=value box for anything else. The fields below are cleared and the right group shown each time it opens.
const CLOUD_FIELD_IDS = ['cloudLabel', 'cloudOpts', 's3Key', 's3Secret', 's3Region', 's3Endpoint', 'b2Account', 'b2Key', 'davUrl', 'davUser', 'davPass', 'sftpHost', 'sftpPort', 'sftpUser', 'sftpPass', 'cloudSftpKeyFile', 'cloudSftpKeyPass'];
function resetCloudForm() {
	CLOUD_FIELD_IDS.forEach((id) => { const el = $('#' + id); if (el) el.value = ''; });
	const auth = $('#cloudSftpAuth'); if (auth) auth.value = 'password'; // SFTP defaults to password auth; the key fields stay hidden until chosen
	updateCloudSftpAuth();
}
// SFTP can sign in with a password OR an SSH key. Show only the chosen method's fields so the form stays simple, and so
// the collector gathers just that method (an empty hidden field is skipped by `put`, but hiding keeps the intent clear).
function updateCloudSftpAuth() {
	const key = $('#cloudSftpAuth') && $('#cloudSftpAuth').value === 'key';
	const pw = $('#cloudSftpPwRow'); if (pw) pw.hidden = key;
	const kr = $('#cloudSftpKeyRows'); if (kr) kr.hidden = !key;
}
function updateCloudType() {
	const t = $('#cloudType') ? $('#cloudType').value : '';
	[['cloudS3', 's3'], ['cloudB2', 'b2'], ['cloudWebdav', 'webdav'], ['cloudSftp', 'sftp']].forEach(([id, type]) => { const g = $('#' + id); if (g) g.hidden = (t !== type); });
}
if ($('#cloudSftpAuth')) $('#cloudSftpAuth').addEventListener('change', updateCloudSftpAuth);
// Collect the guided fields for the selected type as { settingName: value }, skipping blanks. A sensible default is
// supplied where the backend needs one, unless the user set it themselves under Advanced: a generic WebDAV vendor, and
// a generic S3 provider when a custom endpoint (an S3-compatible service) is given. The submit handler then routes each
// pair to the right place (plain option, plain secret, or obscured secret) through the SAME classifier the Advanced box
// uses, so the fields and the raw box can never drift apart.
function cloudFieldPairs(type) {
	const val = (id) => { const el = $('#' + id); return el ? el.value.trim() : ''; };
	const advHas = (k) => new RegExp('^\\s*' + k + '\\s*=', 'm').test($('#cloudOpts') ? $('#cloudOpts').value : '');
	const pairs = {};
	if (type === 's3') {
		pairs.access_key_id = val('s3Key'); pairs.secret_access_key = val('s3Secret');
		pairs.region = val('s3Region'); pairs.endpoint = val('s3Endpoint');
		if (pairs.endpoint && !advHas('provider')) pairs.provider = 'Other';
	} else if (type === 'b2') {
		pairs.account = val('b2Account'); pairs.key = val('b2Key');
	} else if (type === 'webdav') {
		pairs.url = val('davUrl'); pairs.user = val('davUser'); pairs.pass = val('davPass');
		if (pairs.url && !advHas('vendor')) pairs.vendor = 'other'; // only when there is actually a server address, so an empty form stays empty
	} else if (type === 'sftp') {
		pairs.host = val('sftpHost'); pairs.port = val('sftpPort'); pairs.user = val('sftpUser');
		if ($('#cloudSftpAuth') && $('#cloudSftpAuth').value === 'key') {
			// SSH key: key_file is a path on this computer (a plain option, not a secret); key_file_pass is the key's
			// optional passphrase (classified as an obscured secret, so it is encrypted at rest and engine-obscured).
			pairs.key_file = val('cloudSftpKeyFile'); pairs.key_file_pass = val('cloudSftpKeyPass');
		} else {
			pairs.pass = val('sftpPass');
		}
	}
	return pairs;
}
if ($('#cloudType')) $('#cloudType').addEventListener('change', updateCloudType);
// Edit/rename an existing remote. A saved secret is never read back, so the secret inputs stay blank and "leave blank
// to keep the saved one" applies — the backend MERGES, so an untouched secret is preserved and an entered one replaces
// it. The non-secret options (address, host, region) ARE returned, so they are pre-filled and editable. The Type is
// fixed while editing (changing the backend kind is a remove-and-add, not an edit), so its secrets never cross over.
const CLOUD_SECRET_FIELD_IDS = ['s3Secret', 'b2Account', 'b2Key', 'davPass', 'sftpPass', 'cloudSftpKeyPass'];
let cloudEditId = null;
function exitCloudEdit() {
	cloudEditId = null;
	const t = $('#cloudType'); if (t) t.disabled = false;
	const add = $('#cloudAddBtn'); if (add) add.textContent = 'Add';
	const banner = $('#cloudEditBanner'); if (banner) banner.hidden = true;
	CLOUD_SECRET_FIELD_IDS.forEach((id) => { const el = $('#' + id); if (el) el.placeholder = ''; });
}
function fillCloudFields(type, opts) {
	opts = opts || {};
	const set = (id, v) => { const el = $('#' + id); if (el) el.value = v || ''; };
	if (type === 's3') { set('s3Key', opts.access_key_id); set('s3Region', opts.region); set('s3Endpoint', opts.endpoint); }
	else if (type === 'webdav') { set('davUrl', opts.url); set('davUser', opts.user); }
	else if (type === 'sftp') {
		set('sftpHost', opts.host); set('sftpPort', opts.port); set('sftpUser', opts.user);
		// key_file is a plain option, so it is returned and pre-filled; its presence means the remote uses key auth, so
		// select that method (the passphrase is a secret and never read back — blank-to-keep applies, as for a password).
		set('cloudSftpKeyFile', opts.key_file);
		const auth = $('#cloudSftpAuth'); if (auth) auth.value = opts.key_file ? 'key' : 'password';
		updateCloudSftpAuth();
	}
	// b2: the Key ID and application key are both secrets (never returned), so there is nothing to pre-fill.
}
function startCloudEdit(id) {
	const rem = ((lastState && lastState.cloudRemotes) || []).find((r) => r.id === id);
	if (!rem) return;
	$('#cloudResult').hidden = true;
	resetCloudForm();
	$('#cloudType').value = rem.type; $('#cloudType').disabled = true; updateCloudType();
	$('#cloudLabel').value = rem.label || '';
	fillCloudFields(rem.type, rem.opts);
	cloudEditId = id;
	const add = $('#cloudAddBtn'); if (add) add.textContent = 'Save changes';
	const banner = $('#cloudEditBanner'); if (banner) { banner.hidden = false; $('#cloudEditName').textContent = rem.label || rem.type; }
	CLOUD_SECRET_FIELD_IDS.forEach((fid) => { const el = $('#' + fid); if (el) el.placeholder = 'Leave blank to keep the saved one'; });
	try { $('#cloudType').scrollIntoView({ block: 'center', behavior: scrollBehavior() }); } catch (_) {}
	$('#cloudLabel').focus();
}
if ($('#cloudEditCancel')) $('#cloudEditCancel').addEventListener('click', () => { exitCloudEdit(); resetCloudForm(); updateCloudType(); });
function openCloud() {
	$('#cloudResult').hidden = true; exitCloudEdit(); resetCloudForm(); updateCloudType();
	renderCloudList();
	$('#cloudDialog').showModal();
}
function renderCloudList() {
	const el = $('#cloudList'); const remotes = (lastState && lastState.cloudRemotes) || [];
	if (!remotes.length) { el.innerHTML = '<p class="hint">No cloud storage saved yet.</p>'; return; }
	el.innerHTML = remotes.map(r => '<div class="row-between">'
		+ '<span>' + esc(r.label || r.type) + ' <span class="muted">(' + esc(r.type) + ')</span></span>'
		+ '<span><button type="button" class="ghost-btn" data-cloud-test="' + esc(r.id) + '">Test</button> '
		+ '<button type="button" class="ghost-btn" data-cloud-edit="' + esc(r.id) + '">Edit</button> '
		+ '<button type="button" class="ghost-btn danger" data-cloud-remove="' + esc(r.id) + '">Remove</button></span></div>').join('');
	el.querySelectorAll('[data-cloud-edit]').forEach(b => b.addEventListener('click', () => startCloudEdit(b.getAttribute('data-cloud-edit'))));
	el.querySelectorAll('[data-cloud-test]').forEach(b => b.addEventListener('click', async () => {
		// probeApi (not api): an unreachable remote is a successful test with a not-ok verdict, so read its { ok, detail }
		// body instead of throwing — otherwise the reason (wrong host, bad credentials) is lost behind a generic error.
		const r = await withBusy(() => probeApi('/api/cloud-test', { id: b.getAttribute('data-cloud-test') }));
		showResult($('#cloudResult'), r.ok ? 'ok' : 'bad', (r.ok ? 'Reachable — ' : 'Not reachable — ') + esc(r.detail || r.error || 'unknown error'));
	}));
	el.querySelectorAll('[data-cloud-remove]').forEach(b => b.addEventListener('click', async () => {
		// Confirm first: removing the storage deletes its saved address and credentials from this computer, so a vault
		// whose encrypted data lives there can no longer be opened until it is added again. The storage itself is untouched.
		const id = b.getAttribute('data-cloud-remove');
		const rem = remotes.find(r => r.id === id);
		const name = rem ? (rem.label || rem.type) : 'this cloud storage';
		const yes = await uiConfirm({ title: 'Remove cloud storage', message: 'Remove “' + name + '”? Its saved address and credentials are deleted from this computer. A vault whose encrypted data is kept here will not open until you add the storage again. The data on the storage itself is not touched.', confirmLabel: 'Remove', cancelLabel: 'Keep it', danger: true });
		if (!yes) return;
		try { await withBusy(() => api('/api/cloud-remote-remove', { id })); await refresh(); renderCloudList(); }
		catch (e) { showResult($('#cloudResult'), 'bad', esc(e.message)); }
	}));
}
// Gather the remote from the form: the guided fields for the selected type, then the Advanced key=value lines (which
// add to or override them). A setting is a plain option, a plain secret (kept raw for the backend but encrypted at
// rest), or a password-type secret (also engine-obscured); one classifier decides. Shared by Add and Test, so the two
// can never build the remote differently. Returns null when nothing is filled in.
function collectCloudRemote() {
	const type = $('#cloudType').value, label = $('#cloudLabel').value.trim();
	const OBSCURE = new Set(['pass', 'password', 'key_file_pass']);
	const PLAINSEC = new Set(['secret_access_key', 'key', 'token', 'sas_url', 'client_secret', 'account']);
	const opts = {}, secretsPlain = {}, secretsObscure = {};
	const put = (k, v) => { k = String(k || '').trim(); v = String(v == null ? '' : v).trim(); if (!k || !v) return; if (OBSCURE.has(k)) secretsObscure[k] = v; else if (PLAINSEC.has(k)) secretsPlain[k] = v; else opts[k] = v; };
	const fields = cloudFieldPairs(type);
	for (const k in fields) put(k, fields[k]);
	for (const line of ($('#cloudOpts') ? $('#cloudOpts').value : '').split(/\r?\n/)) {
		const t = line.trim(); if (!t) continue; const i = t.indexOf('='); if (i < 0) continue;
		put(t.slice(0, i), t.slice(i + 1));
	}
	if (!Object.keys(opts).length && !Object.keys(secretsPlain).length && !Object.keys(secretsObscure).length) return null;
	return { type, label, opts, secretsPlain, secretsObscure };
}
// Test the ENTERED settings before saving, so a typo is caught without having to save, fail, remove, and re-enter.
// Uses probeApi (like the Devices reachability probes), not api, because a reachability result is a SUCCESSFUL test
// whose verdict may be "not reachable" — it must read the body's { ok, detail } rather than throw on a not-ok result.
if ($('#cloudTestBtn')) $('#cloudTestBtn').addEventListener('click', async () => {
	const remote = collectCloudRemote();
	if (!remote) return showResult($('#cloudResult'), 'bad', 'Fill in the fields for this storage type first.');
	showResult($('#cloudResult'), '', 'Testing the connection…');
	const t = await withBusy(() => probeApi('/api/cloud-test-config', { remote }));
	showResult($('#cloudResult'), t.ok ? 'ok' : 'bad', (t.ok ? 'Reachable — ' : 'Not reachable — ') + esc(t.detail || t.error || 'unknown error'));
});
onDialogSubmit('#cloudForm', async () => {
	let remote = collectCloudRemote();
	if (cloudEditId) {
		// Editing: a label-only change is valid, so fall back to just the type and label when no fields were entered.
		// Carrying the id makes the backend UPDATE in place and merge secrets (blank fields keep the saved ones).
		remote = remote || { type: $('#cloudType').value, label: $('#cloudLabel').value.trim() };
		remote.id = cloudEditId;
		if (remote.opts && !Object.keys(remote.opts).length) delete remote.opts; // no non-secret fields re-entered → keep the saved options
	} else if (!remote) {
		return showResult($('#cloudResult'), 'bad', 'Fill in the fields for this storage type.');
	}
	try {
		await withBusy(() => api('/api/cloud-remote', { remote }));
		showResult($('#cloudResult'), 'ok', cloudEditId ? 'Cloud storage updated.' : 'Cloud storage added. Choose it under “Store on cloud storage” when you create a vault.');
		exitCloudEdit(); resetCloudForm();
		await refresh(); renderCloudList(); renderCloudSelect();
	} catch (e) { showResult($('#cloudResult'), 'bad', esc(e.message)); }
});
// Connect a browser-OAuth account (Google Drive / Dropbox): the engine opens its sign-in page, we open the
// URL it hands back, and it captures the token once the user consents.
// The built-in OAuth sign-in uses one app key shared across everyone, which the provider rate-limits — so a large
// transfer (Google Drive especially) can crawl or drop the connection. Explain that in plain language right where the
// account is connected, and offer an optional "your own app key" so a user never has to dig through a log to learn why
// a copy stalled. The backend already accepts clientId/clientSecret; leaving them blank keeps the one-click shared-key path.
function updateCloudOAuthHint() {
	const el = $('#cloudOAuthHint'); if (!el) return;
	const t = $('#cloudOAuthType') ? $('#cloudOAuthType').value : '';
	el.textContent = (t === 'drive')
		? 'Heads-up: Google Drive’s built-in sign-in uses one key shared by everyone, which Google heavily rate-limits, so a large copy can be slow or drop the connection. For reliable speed, add your own free key below before connecting.'
		: 'The built-in sign-in uses a key shared by everyone, which the provider rate-limits. For large or frequent transfers, add your own free key below before connecting.';
}
if ($('#cloudOAuthType')) { $('#cloudOAuthType').addEventListener('change', updateCloudOAuthHint); updateCloudOAuthHint(); }
if ($('#cloudConnectBtn')) $('#cloudConnectBtn').addEventListener('click', async () => {
	const type = $('#cloudOAuthType').value, label = $('#cloudOAuthLabel').value.trim();
	const clientId = $('#cloudOAuthClientId') ? $('#cloudOAuthClientId').value.trim() : '';
	const clientSecret = $('#cloudOAuthClientSecret') ? $('#cloudOAuthClientSecret').value.trim() : '';
	const status = $('#cloudConnectStatus'); status.hidden = false; status.textContent = 'Opening the sign-in page…';
	$('#cloudResult').hidden = true;
	try {
		await withBusy(() => apiStream('/api/cloud-connect', { type, label, clientId, clientSecret }, (p) => {
			if (p && p.url) {
				// In the desktop app the server already opened the sign-in page in the real browser (p.opened), because
				// the WebView cannot. Do NOT call window.open there — it would fail and the fallback link would navigate
				// the whole app window away. On the web, open the URL ourselves as before.
				if (p.opened) { status.textContent = 'Finish signing in in your browser, then come back here.'; return; }
				let opened = null; try { opened = window.open(p.url, '_blank', 'noopener'); } catch (_) {}
				if (opened) { status.textContent = 'Finish signing in on the new browser tab, then come back here…'; }
				else {
					// Some embedded windows block window.open, so surface the URL as a visible, selectable link the
					// user can open or copy — otherwise the sign-in page would silently never appear. Only an
					// http(s) link is made clickable; anything else is shown as plain text.
					const safe = /^https?:\/\//i.test(p.url);
					status.innerHTML = 'Open this sign-in link in your browser, finish signing in, then return here: ' +
						(safe ? '<a href="' + esc(p.url) + '" target="_blank" rel="noopener" class="conn-val">' + esc(p.url) + '</a>' : '<span class="conn-val">' + esc(p.url) + '</span>');
				}
			}
		}));
		status.hidden = true; $('#cloudOAuthLabel').value = '';
		if ($('#cloudOAuthClientId')) $('#cloudOAuthClientId').value = ''; // keys are now saved with the remote; clear them from the form
		if ($('#cloudOAuthClientSecret')) $('#cloudOAuthClientSecret').value = '';
		showResult($('#cloudResult'), 'ok', 'Account connected. Choose it under “Store on cloud storage” when you create a vault.');
		await refresh(); renderCloudList(); if (typeof renderCloudSelect === 'function') renderCloudSelect();
	} catch (e) { status.hidden = true; showResult($('#cloudResult'), 'bad', esc(e.message)); }
});
// Pick WHERE the new vault goes, reusing the same cross-platform folder browser (external drives show up as quick
// places). It fills the location field with "<chosen folder>/<name>" — keeping any name already typed, else a default
// — so creating a vault on an external drive is a two-click choice instead of typing a full path by hand. The backend
// already treats a value with a path separator as a full location, so nothing changes server-side.
$('#createPathBrowse').addEventListener('click', () => {
	const cur = $('#createPath').value.trim();
	// Open at the current location's folder only when it is a full ABSOLUTE path (begins with "/", a drive letter, or a
	// UNC prefix); a bare name would resolve against the server's working directory, land outside the browsable area,
	// and open the picker on an error. Anything else starts at the default (home).
	const startDir = /^(\/|[A-Za-z]:|\\\\)/.test(cur) ? cur.replace(/[\\/][^\\/]*$/, '') : '';
	openBrowse({
		title: 'Choose where to create the vault', useLabel: 'Create it here', start: startDir, pickVaults: false,
		onChoose: (folder) => {
			const name = cur.split(/[\\/]/).filter(Boolean).pop() || 'Vault'; // keep the name the user already typed, or a sensible default
			// Join with the chosen path's own separator. Detect a Windows path by its drive-letter or UNC prefix rather
			// than by "contains a backslash", so a folder name that legitimately contains a backslash on macOS or Linux
			// still joins with "/" and the vault lands in the folder the user actually chose.
			const sep = /^[A-Za-z]:|^\\\\/.test(folder) ? '\\' : '/';
			const input = $('#createPath');
			input.value = folder.replace(/[\\/]+$/, '') + sep + name;
			input.focus();
			try { input.setSelectionRange(input.value.length - name.length, input.value.length); } catch (_) {} // select the name so it is easy to rename
		}
	});
});
$('#createImportBrowse').addEventListener('click', () => openBrowse({
	title: 'Choose a folder to import', useLabel: 'Import this folder', start: $('#createImport').value || '', pickVaults: false,
	onChoose: (p) => { $('#createImport').value = p; $('#createImportClear').hidden = false; }
}));
$('#createImportClear').addEventListener('click', () => { $('#createImport').value = ''; $('#createImportClear').hidden = true; });

async function addVaultPath(p) {
	p = (p || '').trim();
	if (!p) return;
	try { await withBusy(() => api('/api/add-vault', { path: p })); $('#addForm').reset(); toast('Added'); refresh(); }
	catch (e) { toast(e.message, true); }
}

$('#addForm').addEventListener('submit', (ev) => { ev.preventDefault(); addVaultPath($('#addPath').value); });

// ---- In-page folder browser (pick a folder; no native dialog) ----
// Generic: the caller passes an onChoose(path) callback, so it serves both "add a vault" and
// "choose a backup folder". pickVaults=true makes clicking a vault folder select it directly.
let browseCur = null, browseOnChoose = null, browsePickVaults = false, browsePickFileExt = null;
// pickFileExt (e.g. '.vdisk') switches the picker to choosing a FILE with that extension instead of a folder —
// files are listed and selectable, and the "Use this folder" button is hidden. Reuses the same dialog.
function openBrowse({ title = 'Choose a vault folder', useLabel = 'Use this folder', start = '', pickVaults = false, pickFileExt = null, onChoose } = {}) {
	browseOnChoose = onChoose || null;
	browsePickVaults = !!pickVaults;
	browsePickFileExt = pickFileExt ? String(pickFileExt).toLowerCase() : null;
	if ($('#browseTitle')) $('#browseTitle').textContent = title;
	$('#browseUse').textContent = useLabel;
	$('#browseUse').hidden = !!browsePickFileExt; // in file mode you pick a file, not "this folder"
	loadBrowse(start);
	$('#browseDialog').showModal();
}
function addVaultBrowse() { openBrowse({ pickVaults: true, onChoose: (p) => { $('#addPath').value = p; addVaultPath(p); } }); }
$('#browseBtn').addEventListener('click', addVaultBrowse);

// Open a shared packed file in one step: pick the file, then unpack-and-register it into the vaults folder.
const PACK_EXT = (document.body && document.body.dataset.packExt) || '.vdisk';
const openSharedProgress = stepProgress('#openSharedProgress', '#openSharedBarFill', '#openSharedBarText');
if ($('#openSharedBtn')) $('#openSharedBtn').addEventListener('click', () => {
	openBrowse({ title: 'Choose a shared vault file', pickFileExt: PACK_EXT, onChoose: async (file) => {
		const res = $('#openSharedResult');
		showResult(res, '', 'Opening the shared file — this can take a moment for a large vault.');
		openSharedProgress({ indeterminate: true, label: 'Starting' });
		try {
			await withBusy(() => apiStream('/api/unpack', { file }, openSharedProgress));
			openSharedProgress(null);
			showResult(res, 'ok', 'Imported — the vault is now in your list. Open it with the group password.');
			refresh();
		} catch (e) { openSharedProgress(null); showResult(res, 'bad', esc(e.message)); }
	} });
});

async function loadBrowse(p) {
	let data;
	try { data = await api('/api/browse', { path: p || '', includeFiles: !!browsePickFileExt }); }
	catch (e) { toast(e.message, true); return; }
	browseCur = data.path;
	$('#browsePath').textContent = data.path;
	$('#browseUp').disabled = !data.parent;
	$('#browseUp').dataset.path = data.parent || '';
	// Quick places: Home + mounted volumes / external drives.
	$('#browsePlaces').innerHTML = (data.places || [])
		.map(pl => `<button type="button" class="ghost-btn" data-path="${esc(pl.path)}">${esc(pl.name)}</button>`).join('');
	// Sub-folders; a vault folder is selectable directly, a normal folder opens.
	const folderHtml = data.folders.map(f => `<button type="button" class="browse-item${f.isVault ? ' vault' : ''}" data-path="${esc(f.path)}" data-vault="${f.isVault ? 1 : 0}"><span class="bi-name" dir="auto">${esc(f.name)}</span>${f.isVault ? '<span class="vault-tag">vault</span>' : ''}</button>`).join('');
	// In file-pick mode, list files with the wanted extension as selectable items.
	const wantFiles = browsePickFileExt ? (data.files || []).filter(f => f.name.toLowerCase().endsWith(browsePickFileExt)) : [];
	const fileHtml = wantFiles.map(f => `<button type="button" class="browse-item file" data-file="${esc(f.path)}"><span class="bi-name" dir="auto">${esc(f.name)}</span><span class="vault-tag file">file</span></button>`).join('');
	$('#browseList').innerHTML = (folderHtml + fileHtml) || `<p class="muted browse-empty">${browsePickFileExt ? 'No matching files or sub-folders here.' : 'No sub-folders here.'}</p>`;
}
$('#browseUp').addEventListener('click', () => loadBrowse($('#browseUp').dataset.path));
$('#browsePlaces').addEventListener('click', (e) => { const b = e.target.closest('[data-path]'); if (b) loadBrowse(b.dataset.path); });
$('#browseList').addEventListener('click', (e) => {
	const item = e.target.closest('.browse-item'); if (!item) return;
	if (browsePickFileExt && item.dataset.file) return browseSelect(item.dataset.file);   // a matching file → choose it
	if (browsePickVaults && item.dataset.vault === '1') return browseSelect(item.dataset.path); // a vault → choose it
	if (item.dataset.path) loadBrowse(item.dataset.path);                                  // otherwise → open the folder
});
$('#browseUse').addEventListener('click', () => browseSelect(browseCur));
function browseSelect(p) { $('#browseDialog').close(); if (browseOnChoose) browseOnChoose(p); }

// ---- Restore a vault from a backup copy ----
// The backup is already encrypted, so this is a copy plus a list entry — no password. Reuses the in-page folder
// picker for both the source (a .vault folder) and the destination (any folder), and the same /api/restore the
// backend gates to this computer only.
function openRestore() {
	$('#restoreSource').value = ''; $('#restoreDest').value = '';
	$('#restoreOverwrite').checked = false;
	const res = $('#restoreResult'); if (res) res.hidden = true;
	$('#restoreDialog').showModal();
}
if ($('#restoreOpen')) $('#restoreOpen').addEventListener('click', openRestore);
if ($('#restoreSourceBrowse')) $('#restoreSourceBrowse').addEventListener('click', () => openBrowse({ title: 'Choose the backed-up vault folder', pickVaults: true, onChoose: (p) => { $('#restoreSource').value = p; reopen('#restoreDialog'); } }));
if ($('#restoreDestBrowse')) $('#restoreDestBrowse').addEventListener('click', () => openBrowse({ title: 'Choose where to restore', useLabel: 'Restore here', pickVaults: false, onChoose: (p) => { $('#restoreDest').value = p; reopen('#restoreDialog'); } }));
if ($('#restoreGo')) $('#restoreGo').addEventListener('click', async () => {
	const source = $('#restoreSource').value.trim(), dest = $('#restoreDest').value.trim();
	const res = $('#restoreResult');
	if (!source || !dest) { showResult(res, 'bad', 'Choose both the backup vault folder and where to restore it.'); return; }
	showResult(res, '', 'Restoring — this can take a moment for a large vault.');
	try {
		const r = await withBusy(() => api('/api/restore', { source, dest, overwrite: $('#restoreOverwrite').checked }));
		showResult(res, 'ok', 'Restored to <code>' + esc(r.vault) + '</code>. It is now in your list — unlock it with its own password.');
		refresh();
	} catch (e) { showResult(res, 'bad', esc(e.message)); }
});

// Restore a KNOWN vault IN PLACE from its OWN configured backup — the Manage "Restore from backup" action. The server
// resolves the vault's recorded backup (so nothing is chosen here; the client sends only the path) and overwrites the
// live copy, setting the current files aside in version history FIRST — so this replaces the contents but never loses
// them. It is reachable only when the vault has a backup on record (manageRow hides it otherwise) and only while the
// vault is locked (the row is disabled while mounted). A plain confirm, not the typed-name danger gate, because the
// prior state stays restorable.
async function restoreFromBackup(path, name) {
	const v = vaultsByPath[path] || {};
	if (!v.backupDest) { toast('This vault has no backup on record yet — back it up first.', true); return; }
	const offsite = /^(sftp|webdav):/.test(String(v.backupDest));
	const who = name || v.name || 'this vault';
	const ok = await uiConfirm({
		title: 'Restore “' + who + '” from its backup?',
		message: 'This replaces the vault’s current contents with its most recent backup copy.'
			+ (offsite ? ' The off-site backup is downloaded first, which can take a while for a large vault.' : '')
			+ ' Anything you changed since that backup is set aside in this vault’s version history, so nothing is lost — you can bring it back from Version history afterward.',
		confirmLabel: 'Restore from backup'
	});
	if (!ok) return;
	try {
		await withBusy(() => api('/api/restore-from-backup', { path }));
		toast('Restored “' + who + '” from its backup. Unlock it to check your files — anything newer is kept in Version history.');
		refresh();
	} catch (e) { toast(e.message, true); }
}

// ---- Receive a vault from another machine (the destination side of moving a vault between machines) ----
// Paste the connect code the other machine's Serve window shows; only the encrypted store is copied here, and the
// received vault opens with its own password. Guarded against a double-click: receiving ADDS a vault, and a blank
// name would otherwise create a second copy on a fast second click.
function openReceive() {
	$('#receiveCode').value = ''; $('#receiveName').value = '';
	const res = $('#receiveResult'); if (res) res.hidden = true;
	$('#receiveDialog').showModal();
}
if ($('#receiveOpen')) $('#receiveOpen').addEventListener('click', openReceive);
if ($('#receiveGo')) $('#receiveGo').addEventListener('click', guarded(async () => {
	const code = $('#receiveCode').value.trim(), name = $('#receiveName').value.trim();
	const res = $('#receiveResult');
	if (!code) { showResult(res, 'bad', 'Paste the connect code from the other machine first.'); return; }
	showResult(res, '', 'Receiving — copying the encrypted vault, then checking it is complete. This can take a while for a large vault.');
	try {
		const r = await withBusy(() => api('/api/receive-vault', { code, name: name || undefined }));
		showResult(res, 'ok', 'Received to <code>' + esc(r.vault) + '</code>. It is now in your list — unlock it with its own password.');
		refresh();
	} catch (e) { showResult(res, 'bad', esc(e.message)); }
}));

// ---- Move a vault to another fleet node (the common "push my vault to a node" direction) ----
// This machine serves the vault read-only, the chosen node pulls and verifies it, and only then is the source retired
// here (forgotten from the list; its files stay on disk). Guarded against a double-click since it ends by retiring.
let moveTarget = null;
function openMove(path, name) {
	moveTarget = path;
	const v = vaultsByPath[path] || {};
	setName($('#moveVaultName'), name || v.name || 'this vault');
	const sel = $('#moveDest');
	const nodes = (lastState && lastState.fleet) || [];
	sel.innerHTML = nodes.map((n) => '<option value="' + esc(n.id) + '">' + esc(n.label || n.url || n.id) + (n.status ? ' — ' + esc(n.status) : '') + '</option>').join('');
	$('#moveName').value = ''; $('#movePassword').value = '';
	const res = $('#moveResult'); if (res) res.hidden = true;
	$('#moveDialog').showModal();
}
if ($('#moveGo')) $('#moveGo').addEventListener('click', guarded(async () => {
	const res = $('#moveResult');
	const destId = $('#moveDest').value;
	if (!destId) { showResult(res, 'bad', 'Enrol a fleet node first, then choose it here.'); return; }
	const destLabel = $('#moveDest').selectedOptions[0] ? $('#moveDest').selectedOptions[0].textContent : 'the node';
	if (!(await uiConfirm({ title: 'Move this vault', message: 'Copy this vault to “' + destLabel + '” and then retire it from this machine? The copy is verified first, and your files stay on this disk until you delete them.', confirmLabel: 'Move', danger: false }))) return;
	showResult(res, '', 'Moving — serving the vault, copying it to the node, and verifying it is complete. This can take a while for a large vault.');
	try {
		const r = await withBusy(() => api('/api/fleet-push', { destId: destId, path: moveTarget, name: $('#moveName').value.trim() || undefined, password: $('#movePassword').value || undefined }));
		if (r.ok === false) { showResult(res, 'bad', 'The move did not complete' + (r.stage ? ' (' + esc(r.stage) + ')' : '') + ': ' + esc(r.error || 'unknown error') + '. Nothing was removed from this machine.'); return; }
		const note = r.retired ? 'This machine’s copy has been retired (its files remain on disk until you delete them).' : 'This machine’s copy could NOT be retired automatically' + (r.retireError ? ' (' + esc(r.retireError) + ')' : '') + ' — remove it from your list when ready.';
		showResult(res, 'ok', 'Moved to <code>' + esc(r.vault || 'the node') + '</code> on the destination. ' + note);
		refresh();
	} catch (e) { showResult(res, 'bad', esc(e.message) + ' — nothing was removed from this machine.'); }
}));

// ---- Owner recovery (team vaults): set up / get a trustee share / reconstruct a lost owner ----
// Opened from the Members dialog (per-vault, so it operates on that vault — no vault picker). Each action reuses the
// same Vault functions the CLI uses, and the credential gates each: setup needs the owner password, a share needs the
// trustee's private key, and reconstruction needs a quorum of shares plus a new password. parseTrusteeLines is the
// same "Name = public key" parser the emergency backstop uses.
let ownerRecoveryTarget = null;
function openOwnerRecovery(path) {
	ownerRecoveryTarget = path;
	const v = ((lastState && lastState.vaults) || []).find(x => x.path === path);
	setName($('#ownerRecoveryName'), v ? (v.name || v.path) : '');
	$('#orTrustees').value = ''; $('#orK').value = '2'; $('#orPw').value = '';
	$('#orTrusteeKey').value = ''; $('#orShareOut').value = ''; $('#orShareOutRow').hidden = true;
	$('#orShares').value = ''; $('#orNewPw').value = '';
	$('#orResult').hidden = true;
	$('#ownerRecoveryDialog').showModal();
}
if ($('#orSetupBtn')) $('#orSetupBtn').addEventListener('click', async () => {
	const trustees = parseTrusteeLines($('#orTrustees').value);
	const k = Number($('#orK').value) || 0;
	const password = $('#orPw').value;
	const res = $('#orResult');
	if (trustees.length < 2) return showResult(res, 'bad', 'Enter at least two trustees, one per line, as “Name = public key”.');
	if (!(k >= 2 && k <= trustees.length)) return showResult(res, 'bad', 'The number needed must be between 2 and ' + trustees.length + '.');
	if (!password) return showResult(res, 'bad', 'Enter your owner password.');
	try { const r = await withBusy(() => api('/api/owner-recovery-setup', { path: ownerRecoveryTarget, password, trustees, k })); showResult(res, 'ok', 'Owner recovery set up: any ' + esc(String(r.k)) + ' of ' + esc(String(r.n)) + ' trustees can restore owner access. Each trustee can now reveal their share below.'); }
	catch (e) { showResult(res, 'bad', esc(e.message)); }
});
if ($('#orShareBtn')) $('#orShareBtn').addEventListener('click', async () => {
	const key = $('#orTrusteeKey').value.trim();
	const res = $('#orResult');
	if (!key) return showResult(res, 'bad', 'Paste your trustee private key.');
	try {
		const r = await withBusy(() => api('/api/recovery-share', { path: ownerRecoveryTarget, key }));
		if (!r.share) { $('#orShareOutRow').hidden = true; return showResult(res, 'bad', 'This key holds no recovery share for this vault.'); }
		$('#orShareOut').value = r.share; $('#orShareOutRow').hidden = false;
		showResult(res, 'ok', 'Your share is shown below — send it to whoever is recovering owner access.');
	} catch (e) { showResult(res, 'bad', esc(e.message)); }
});
if ($('#orRecoverBtn')) $('#orRecoverBtn').addEventListener('click', async () => {
	const shares = $('#orShares').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
	const newPassword = $('#orNewPw').value;
	const res = $('#orResult');
	if (shares.length < 2) return showResult(res, 'bad', 'Paste at least the required number of trustee shares, one per line.');
	if (!newPassword) return showResult(res, 'bad', 'Choose a new owner password to regain access with.');
	try { await withBusy(() => api('/api/owner-recover', { path: ownerRecoveryTarget, shares, newPassword })); showResult(res, 'ok', 'Owner access recovered — open the vault with your new owner password.'); refresh(); }
	catch (e) { showResult(res, 'bad', esc(e.message)); }
});

// ---- Critical-event notifications ----
// Config is loaded and saved through the dedicated, local-only /api/notify-* routes (the webhook URL is sensitive, so
// it is never exposed over a network bind). The event list is rendered from the server's catalog so a new event type
// appears automatically.
let notifyCatalog = [];
async function openNotify() {
	const res = $('#notifyResult'); if (res) res.hidden = true;
	try {
		const c = await api('/api/notify-get', {});
		notifyCatalog = c.catalog || [];
		$('#notifyEnabled').checked = !!c.enabled;
		$('#notifyWebhook').value = c.webhookUrl || '';
		$('#notifyGeneric').checked = !!c.generic;
		$('#notifyEvents').innerHTML = notifyCatalog.map(ev => {
			const on = (c.events && (ev.type in c.events)) ? !!c.events[ev.type] : !!ev.defaultOn;
			return '<label class="checkfield"><input type="checkbox" class="notify-ev" data-ev="' + esc(ev.type) + '"' + (on ? ' checked' : '') + '><span>' + esc(ev.title) + '</span></label>';
		}).join('');
		$('#notifyDialog').showModal();
	} catch (e) { toast(e.message, true); }
}
if ($('#notifyBtn')) $('#notifyBtn').addEventListener('click', openNotify);
function notifyFormValues() {
	const events = {};
	document.querySelectorAll('#notifyEvents .notify-ev').forEach(cb => { events[cb.dataset.ev] = cb.checked; });
	return { enabled: $('#notifyEnabled').checked, webhookUrl: $('#notifyWebhook').value.trim(), generic: $('#notifyGeneric').checked, events };
}
if ($('#notifySave')) $('#notifySave').addEventListener('click', async () => {
	const res = $('#notifyResult');
	try { await withBusy(() => api('/api/notify-set', notifyFormValues())); showResult(res, 'ok', 'Saved.'); }
	catch (e) { showResult(res, 'bad', esc(e.message)); }
});
if ($('#notifyTest')) $('#notifyTest').addEventListener('click', async () => {
	const res = $('#notifyResult');
	const url = $('#notifyWebhook').value.trim();
	if (!url) return showResult(res, 'bad', 'Add a webhook URL first.');
	showResult(res, '', 'Sending a test…');
	try { await withBusy(() => api('/api/notify-test', { webhookUrl: url })); showResult(res, 'ok', 'Test sent — check that it arrived at your endpoint.'); }
	catch (e) { showResult(res, 'bad', esc(e.message)); }
});

// ---- Add files to a mounted vault (streaming import) ----
// Streams the chosen files into the mounted vault via the server, which copies with plain read/write
// (no OS copy call), so a large file lands reliably even where the macOS Finder hits the FUSE-T "-36"
// bug. Reuses the in-page browser (folders to navigate, files to tick).
let importVaultPath = null;
const importSel = new Map(); // full path -> name of each ticked file/folder to add
function openImport(vaultPath, name) {
	importVaultPath = vaultPath;
	importSel.clear();
	setName($('#importName'), name || '');
	importProgress(null);
	setImportRunning(false); // start in the idle state (Close shown, Cancel hidden), even after a prior canceled import
	updateImportCount();
	loadImportBrowse('');
	$('#importDialog').showModal();
}
async function loadImportBrowse(p) {
	let data;
	try { data = await api('/api/browse', { path: p || '', includeFiles: true }); }
	catch (e) { toast(e.message, true); return; }
	$('#importPath').textContent = data.path;
	$('#importUp').disabled = !data.parent;
	$('#importUp').dataset.path = data.parent || '';
	$('#importPlaces').innerHTML = (data.places || []).map(pl => `<button type="button" class="ghost-btn" data-path="${esc(pl.path)}">${esc(pl.name)}</button>`).join('');
	const rows = [];
	for (const f of (data.folders || [])) {
		const on = importSel.has(f.path) ? ' checked' : '';
		rows.push(`<div class="pick-row"><input type="checkbox" class="pick-box" aria-label="Select ${esc(f.name)}" data-path="${esc(f.path)}" data-name="${esc(f.name)}"${on}><button type="button" class="pick-open" data-open="${esc(f.path)}"><span class="pick-folder">${esc(f.name)}</span><span class="pick-hint">open</span></button></div>`);
	}
	for (const f of (data.files || [])) {
		const on = importSel.has(f.path) ? ' checked' : '';
		rows.push(`<label class="pick-row"><input type="checkbox" class="pick-box" data-path="${esc(f.path)}" data-name="${esc(f.name)}"${on}><span class="pick-file"><span class="pick-fname">${esc(f.name)}</span><span class="pick-size">${esc(f.size == null ? '' : fmtBytes(f.size))}</span></span></label>`);
	}
	$('#importList').innerHTML = rows.length ? rows.join('') : '<p class="muted browse-empty">This folder is empty.</p>';
}
function updateImportCount() {
	const n = importSel.size;
	$('#importCount').textContent = n ? (n + ' selected') : '';
	$('#importGo').disabled = importing || !n; // never re-enable Start while a copy is running (a checkbox change must not override setImportRunning)
}
// While a copy is running the selection and browsing are frozen, so the running copy's snapshot cannot diverge from
// what the list shows and Start stays disabled. Each navigation/selection handler bails out while importing.
$('#importUp').addEventListener('click', () => { if (importing) return; loadImportBrowse($('#importUp').dataset.path); });
$('#importPlaces').addEventListener('click', (e) => { if (importing) return; const b = e.target.closest('[data-path]'); if (b) loadImportBrowse(b.dataset.path); });
$('#importList').addEventListener('click', (e) => { if (importing) return; const open = e.target.closest('[data-open]'); if (open) loadImportBrowse(open.dataset.open); });
$('#importList').addEventListener('change', (e) => {
	const box = e.target.closest('.pick-box'); if (!box) return;
	if (importing) { box.checked = !box.checked; return; } // revert the toggle so the selection cannot change under a running copy
	if (box.checked) importSel.set(box.dataset.path, box.dataset.name); else importSel.delete(box.dataset.path);
	updateImportCount();
});
const importProgress = stepProgress('#importProgress', '#importBarFill', '#importBarText');
let importing = false;        // an add-files operation is in flight
let importAbort = null;       // its AbortController, so Cancel/Escape can stop it
// While an import runs, hide the plain Close and show Cancel (mirrors the serve dialog), and disable Start/Up so the
// selection cannot change under a running copy. On end, restore the idle buttons (Start enabled only with a selection).
function setImportRunning(on) {
	importing = on;
	const c = $('#importClose'), x = $('#importCancel');
	const cancelHadFocus = !on && x && document.activeElement === x; // hiding a focused Cancel would drop focus to <body>
	if (c) c.hidden = on;
	if (x) { x.hidden = !on; if (on) x.disabled = false; } // Cancel starts enabled each run (a stop disables it — below)
	if (cancelHadFocus && c) { try { c.focus(); } catch (_) {} } // move focus to Close so a keyboard user keeps their place
	$('#importGo').disabled = on || importSel.size === 0;
	$('#importUp').disabled = on || !$('#importUp').dataset.path;
	// Visually freeze browsing and selection while a copy runs, so the list looks non-interactive and a checkbox can
	// never flicker (its handler also reverts a toggle). Purely an affordance — the handlers already enforce the freeze.
	const list = $('#importList'), places = $('#importPlaces');
	if (list) list.classList.toggle('browse-frozen', on);
	if (places) places.classList.toggle('browse-frozen', on);
}
async function runImport(force) {
	const sources = [...importSel.keys()];
	if (!sources.length) return;
	importAbort = new AbortController();
	setImportRunning(true);
	importProgress({ percent: 0, label: 'Starting' });
	try {
		const r = await apiStream('/api/import-files', { path: importVaultPath, sources, force: !!force }, importProgress, { signal: importAbort.signal });
		importProgress(null);
		const n = (r && r.added != null) ? r.added : sources.length;
		toast('Added ' + n + (n === 1 ? ' file' : ' files') + ' to the vault.');
		$('#importDialog').close();
		refresh();
	} catch (e) {
		importProgress(null);
		// A cancel aborts the fetch (AbortError) — treat it as a quiet, expected stop, not an error. Files already added
		// before the cancel stay in the vault (a partial copy, like canceling an OS file copy); refresh to show them.
		if (e && (e.name === 'AbortError' || /aborted/i.test(e.message || ''))) { toast('Stopped adding files.'); refresh(); }
		// AWAIT the replace retry so the outer finally does not reset importAbort/idle-state while the replace copy is
		// still streaming — otherwise Cancel/Escape could no longer stop it and Start would re-enable mid-copy.
		else if (e.clash) { const go = await uiConfirm({ title: 'Some files already exist', message: e.message + ' Replace them?', confirmLabel: 'Replace', cancelLabel: 'Cancel', danger: true }); if (go) return await runImport(true); }
		else toast(e.message, true);
	} finally {
		importAbort = null;
		setImportRunning(false);
	}
}
// guarded() so a double-click (or a re-enabled Start during an odd state) cannot launch a second concurrent import
// against the same vault, matching the serve dialog's Start button.
$('#importGo').addEventListener('click', guarded(() => runImport(false)));
// Cancel a running import, with a confirmation so a stray click never stops it. Aborting the fetch closes the request,
// and the server stops the copy promptly instead of finishing every file in the background.
$('#importCancel').addEventListener('click', guarded(async () => {
	if (!importing) return;
	const ok = await uiConfirm({ title: 'Stop adding files?', message: 'Files already added will stay in the vault. Stop adding the rest?', confirmLabel: 'Stop', cancelLabel: 'Keep adding', danger: true });
	if (!ok || !importing || !importAbort) return;
	$('#importCancel').disabled = true; // a stop is already underway — no second confirm (re-enabled on the next run)
	importProgress({ indeterminate: true, label: 'Stopping' });
	try { importAbort.abort(); } catch (_) {}
}));
// While an import is in flight, Escape must confirm too — otherwise it would close the dialog and leave the copy running.
$('#importDialog').addEventListener('cancel', (e) => { if (importing) { e.preventDefault(); $('#importCancel').click(); } });

// Drag-and-drop a .vault folder onto the add box. Browsers do NOT expose a dropped
// folder's path via the File API, but the OS also puts a file:// URL on the drop, which
// we can decode into a real path.
const addZone = $('#addForm');
['dragenter', 'dragover'].forEach(ev => addZone.addEventListener(ev, (e) => { e.preventDefault(); addZone.classList.add('dragging'); }));
['dragleave', 'dragend'].forEach(ev => addZone.addEventListener(ev, () => addZone.classList.remove('dragging')));
addZone.addEventListener('drop', (e) => {
	e.preventDefault();
	addZone.classList.remove('dragging');
	// Reference the dropped vault IN PLACE if the environment reveals its real path — some
	// (Electron / native webviews) expose it on the File, and the OS sometimes attaches a
	// file:// URL. Vaults always run from where they live; they are never copied here.
	let p = null;
	const f0 = e.dataTransfer.files && e.dataTransfer.files[0];
	if (f0 && f0.path) p = f0.path;
	if (!p) for (const type of ['text/uri-list', 'text/plain']) {
		const raw = e.dataTransfer.getData(type);
		if (!raw) continue;
		for (const line of raw.split(/[\r\n]+/).map(s => s.trim()).filter(Boolean)) {
			if (line.indexOf('file://') === 0) { try { p = decodeURIComponent(new URL(line).pathname); } catch (_) {} }
			else if (line.charAt(0) === '/' || /^[A-Za-z]:[\\/]/.test(line)) p = line;
			if (p) break;
		}
		if (p) break;
	}
	if (p) { p = p.replace(/\/+$/, ''); $('#addPath').value = p; addVaultPath(p); return; }
	// A standard browser hides a dropped folder's real location, so we cannot reference it
	// from the drop. Open the picker (which reaches external drives) to choose it in place.
	addVaultBrowse();
});

// ---- Backup dialog (destination + back up now + automatic schedule) ----
// Wire a destination <select> that mixes real destinations with "＋ add…" ACTION rows. A native <select> fires
// 'change' ONLY when the value changes, so an action row must never be the resting value — otherwise re-picking the
// already-selected action does nothing and its picker never opens (a real bug when no destination is saved yet). This
// puts a disabled placeholder first, and after an action fires resets the select to the previously-committed value so
// the action can always be re-triggered. `actions` maps an action value (for example '__folder__') to its handler.
// Returns { fill(rows, selected), value() }: rows are { v, t } option objects, and value() is the committed real
// destination or '' for none. Shared by the backup and mirror dialogs so the two behave identically.
function destSelect(selectId, actions) {
	const sel = $('#' + selectId);
	let committed = '';
	function fill(rows, selected) {
		const opts = [{ v: '', t: 'Choose a destination…', ph: true }, ...rows];
		sel.innerHTML = opts.map(o => `<option value="${esc(o.v)}"${o.ph ? ' disabled' : ''}>${esc(o.t)}</option>`).join('');
		sel.value = (selected && opts.some(o => o.v === selected)) ? selected : '';
		committed = sel.value;
	}
	sel.addEventListener('change', () => {
		const v = sel.value;
		if (actions[v]) { sel.value = committed; actions[v](); return; } // reset first, so an action row is never the resting value
		committed = v;
	});
	return { fill: fill, value: () => committed };
}

let backupTarget = null, backupExtraFolder = null;
function tzLabel() { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time'; } catch (_) { return 'local time'; } }
function pad2(n) { return String(n == null ? 0 : n).padStart(2, '0'); }
// A daily schedule's hour/minute are stored in UTC on the backend, so it fires at the same absolute moment on every
// machine (uniform for sync and mirror, and stable if a vault moves timezones). The UI captures and shows LOCAL time
// and converts at these edges, using today's offset so it tracks the current daylight-saving state.
function localHmToUtc(hour, minute) { const d = new Date(); d.setHours(Number(hour) || 0, Number(minute) || 0, 0, 0); return { hour: d.getUTCHours(), minute: d.getUTCMinutes() }; }
function utcHmToLocal(hour, minute) { const d = new Date(); d.setUTCHours(Number(hour) || 0, Number(minute) || 0, 0, 0); return { hour: d.getHours(), minute: d.getMinutes() }; }
// This machine's IANA zone (e.g. "America/New_York"), stored with a daily schedule so the backend fires it at the same
// LOCAL wall-clock time every day — it does not drift by an hour across a daylight-saving change. '' if unavailable.
function schedTz() { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { return ''; } }
// The local time to show for a stored daily schedule: prefer the intended local time saved with a zone-aware schedule,
// and fall back to converting the legacy UTC hour/minute for a schedule saved before zones were recorded.
function scheduleLocalHm(sch) { return (sch && Number.isFinite(sch.localHour)) ? { hour: sch.localHour, minute: sch.localMinute } : utcHmToLocal(sch.hour, sch.minute); }
function backupFreqChanged() { $('#backupTimeRow').hidden = $('#backupFreq').value !== 'daily'; }
const backupDest = destSelect('backupDest', {
	__folder__: () => openBrowse({ title: 'Choose a backup folder', useLabel: 'Use this folder', start: backupExtraFolder || '', pickVaults: false, onChoose: (p) => { backupExtraFolder = p; fillBackupDest(p); reopen('#backupDialog'); } }),
	__sftp__: () => openSftp(null, (id) => { fillBackupDest('sftp:' + id); reopen('#backupDialog'); }),
});
// Rebuild the destination dropdown: a remembered/just-picked folder, every saved SFTP server, and two "add" actions.
function fillBackupDest(selected) {
	const rows = [];
	if (backupExtraFolder) rows.push({ v: backupExtraFolder, t: 'Folder: ' + backupExtraFolder });
	(lastState.sftpDests || []).forEach(d => rows.push({ v: 'sftp:' + d.id, t: 'SFTP: ' + (d.label || d.host) }));
	rows.push({ v: '__folder__', t: '＋ Choose a folder…' });
	rows.push({ v: '__sftp__', t: '＋ Add an SFTP server…' });
	backupDest.fill(rows, selected);
}
function openBackup(path, name) {
	backupTarget = path;
	const v = vaultsByPath[path] || {};
	const sch = v.backupSchedule || { mode: 'off' };
	const remembered = sch.dest || v.backupDest || null;
	backupExtraFolder = (remembered && !String(remembered).startsWith('sftp:')) ? remembered : null;
	setName($('#backupName'), name);
	fillBackupDest(remembered);
	$('#backupFreq').value = sch.mode === 'daily' ? 'daily' : sch.mode === 'interval' ? String(sch.intervalHours || 24) : 'off';
	if (sch.mode === 'daily') { const lt = scheduleLocalHm(sch); $('#backupTime').value = pad2(lt.hour) + ':' + pad2(lt.minute); } else { $('#backupTime').value = '02:00'; }
	$('#backupTz').textContent = (sch.mode === 'daily' && sch.tz) ? sch.tz : tzLabel();
	backupFreqChanged();
	const res = $('#backupResult'); res.hidden = true; res.textContent = ''; res.className = 'tamper-result';
	if (sch.lastRunAt) { res.hidden = false; res.className = 'tamper-result ' + (String(sch.lastResult).startsWith('error') ? 'bad' : 'ok'); res.textContent = 'Last backup: ' + new Date(sch.lastRunAt).toLocaleString() + (String(sch.lastResult).startsWith('error') ? ' — failed' : ''); }
	// The restore drill only makes sense once a backup actually exists; show it (and never carry over a typed password).
	const hasBackup = !!v.backupDest;
	if ($('#backupDrillRow')) $('#backupDrillRow').hidden = !hasBackup;
	if ($('#backupDrillHint')) $('#backupDrillHint').hidden = !hasBackup;
	if ($('#backupDrill')) $('#backupDrill').hidden = !hasBackup;
	if ($('#backupDrillPw')) $('#backupDrillPw').value = '';
	$('#backupDialog').showModal();
}
// The chosen destination string (a folder path or "sftp:<id>"), or null for none.
function backupDestValue() { return backupDest.value() || null; }
$('#backupFreq').addEventListener('change', backupFreqChanged);
$('#backupNow').addEventListener('click', guarded(async (ev) => {
	const dest = backupDestValue();
	if (!dest) return toast('Choose a destination first', true);
	try { toast('Backing up (encrypted)…'); const r = await withBusy(() => api('/api/backup', { path: backupTarget, dest })); toast('Backed up' + (String(r.dest).startsWith('sftp:') ? ' off-site' : ' to ' + r.dest)); refresh(); $('#backupDialog').close(); }
	catch (e) { toast(e.message, true); }
}));
// Restorability check: confirm the backup destination holds a complete copy of this vault (no password).
if ($('#backupCheck')) $('#backupCheck').addEventListener('click', async () => {
	const dest = backupDestValue() || undefined;
	const res = $('#backupResult'); res.hidden = false; res.className = 'tamper-result'; res.textContent = 'Checking the backup…';
	try {
		const r = await withBusy(() => api('/api/verify-backup', { path: backupTarget, dest }));
		const kind = r.verdict === 'RESTORABLE' ? 'ok' : 'bad';
		const head = { RESTORABLE: 'Backup is complete and restorable', INCOMPLETE: 'Backup is INCOMPLETE', DIFFERENT: 'That destination holds a DIFFERENT vault', UNREADABLE: 'Backup could not be read' }[r.verdict] || r.verdict;
		showResult(res, kind, '<strong>' + head + '.</strong> ' + esc(r.reason) + (r.total != null ? ' (' + r.present + ' of ' + r.total + ' files present)' : ''));
	} catch (e) { showResult(res, 'bad', esc(e.message)); }
});
// Restore drill: prove the backup actually RESTORES AND OPENS (not just that it is complete). Restores a throwaway
// copy and opens it with the password; the live vault and the backup are untouched. The typed password is used once
// and then cleared — it is never retained in the field.
if ($('#backupDrill')) $('#backupDrill').addEventListener('click', async () => {
	const pwEl = $('#backupDrillPw');
	const pw = (pwEl && pwEl.value) || '';
	const res = $('#backupResult'); res.hidden = false; res.className = 'tamper-result';
	if (!pw) { showResult(res, 'bad', 'Enter this vault’s password so the test can prove the backup opens.'); if (pwEl) try { pwEl.focus(); } catch (_) {} return; }
	res.textContent = 'Restoring a throwaway copy and opening it — this can take a moment for a large or off-site backup…';
	try {
		const r = await withBusy(() => api('/api/restore-drill', { path: backupTarget, password: pw }));
		const map = {
			OPENS: ['ok', 'Backup restores and opens', 'A throwaway copy restored and opened with your password' + (r.files != null ? ' (' + r.files + ' files)' : '') + '. This proves your key still opens this backup — use Check backup to confirm every file is present.'],
			WRONG_PASSWORD: ['bad', 'That password did not open the restored copy', 'The copy restored, but the password did not open it — try the password you use to unlock this vault.'],
			DAMAGED: ['bad', 'The copy opened but some content is damaged', 'It opened, but reading the files found corruption. Make a fresh backup from this vault.'],
			INCONCLUSIVE: ['warn', 'The backup opened, but the test did not finish', 'It restored and your password opened it, but reading it did not complete (often a slow or interrupted off-site connection). Try again — if it keeps happening, make a fresh backup.'],
			NEWER_FORMAT: ['warn', 'The backup is from a newer version', 'It was written by a newer build of this app. Update to the latest version, then test it again.'],
			UNREADABLE: ['bad', 'The backup could not be restored', 'The backup copy could not be fetched or read. Check the destination is connected and reachable.']
		};
		const m = map[r.verdict] || ['bad', String(r.verdict || 'Unknown result'), ''];
		showResult(res, m[0], '<strong>' + m[1] + '.</strong> ' + esc(m[2]));
	} catch (e) { showResult(res, 'bad', esc(e.message)); }
	finally { if (pwEl) pwEl.value = ''; } // never retain the typed password after the test
});
$('#backupSave').addEventListener('click', async () => {
	const f = $('#backupFreq').value;
	let schedule;
	if (f === 'off') schedule = { mode: 'off' };
	else {
		const dest = backupDestValue();
		if (!dest) return toast('Choose a destination first', true);
		if (f === 'daily') { const [h, m] = ($('#backupTime').value || '02:00').split(':').map(Number); const ut = localHmToUtc(h, m); schedule = { mode: 'daily', hour: ut.hour, minute: ut.minute, localHour: h, localMinute: m, tz: schedTz(), dest }; }
		else schedule = { mode: 'interval', intervalHours: parseInt(f, 10), dest };
	}
	try { await withBusy(() => api('/api/backup-schedule', { path: backupTarget, schedule })); toast(f === 'off' ? 'Automatic backup turned off' : 'Automatic backup saved'); refresh(); $('#backupDialog').close(); }
	catch (e) { toast(e.message, true); }
});

// ---- Mirror dialog (Tier-1 two-way sync) ----
let mirrorTarget = null, mirrorExtraFolder = null;
const mirrorShow = makeShow('#mirrorResult');
const mirrorDest = destSelect('mirrorDest', {
	__folder__: () => openBrowse({ title: 'Choose a mirror folder', useLabel: 'Use this folder', start: mirrorExtraFolder || '', pickVaults: false, onChoose: (p) => { mirrorExtraFolder = p; fillMirrorDest(p); reopen('#mirrorDialog'); } }),
	__sftp__: () => openSftp(null, (id) => { fillMirrorDest('sftp:' + id); reopen('#mirrorDialog'); }),
	__peer__: () => openPeer(null, (id) => { fillMirrorDest('webdav:' + id); reopen('#mirrorDialog'); }),
});
// The destination dropdown mirrors the backup one: a picked folder, every saved SFTP server and peer, and the
// "add" actions — reusing the same folder browser, SFTP dialog, and peer dialog.
function fillMirrorDest(selected) {
	const rows = [];
	if (mirrorExtraFolder) rows.push({ v: mirrorExtraFolder, t: 'Folder: ' + mirrorExtraFolder });
	(lastState.sftpDests || []).forEach(d => rows.push({ v: 'sftp:' + d.id, t: 'SFTP: ' + (d.label || d.host) }));
	(lastState.peers || []).forEach(d => rows.push({ v: 'webdav:' + d.id, t: 'Peer: ' + (d.label || d.url) }));
	rows.push({ v: '__folder__', t: '＋ Choose a folder…' });
	rows.push({ v: '__sftp__', t: '＋ Add an SFTP server…' });
	rows.push({ v: '__peer__', t: '＋ Add a peer node…' });
	mirrorDest.fill(rows, selected);
}
function mirrorDestValue() { return mirrorDest.value() || null; }
function openMirror(path, name) {
	mirrorTarget = path;
	setName($('#mirrorName'), name);
	const m = (vaultsByPath[path] && vaultsByPath[path].mirror) || { configured: false };
	mirrorExtraFolder = (m.dest && !String(m.dest).startsWith('sftp:')) ? m.dest : null;
	fillMirrorDest(m.dest || null);
	const statusEl = $('#mirrorStatus');
	if (m.configured && m.primed) {
		statusEl.textContent = 'Mirroring to ' + m.dest + (m.lastSyncAt ? ' — last synced ' + new Date(m.lastSyncAt).toLocaleString() : '') + (m.lastConflicts ? '. Some files differ on both sides; run a Tamper check to review the “sync‑conflict” copies.' : '.');
		$('#mirrorGo').textContent = 'Re-prime'; $('#mirrorSync').hidden = false; $('#mirrorRemove').hidden = false;
	} else if (m.configured) {
		statusEl.textContent = 'A destination is chosen but not primed yet. Set up the mirror to make the first copy.';
		$('#mirrorGo').textContent = 'Set up mirror'; $('#mirrorSync').hidden = true; $('#mirrorRemove').hidden = false;
	} else {
		statusEl.textContent = 'No mirror yet. Choose where to keep the two-way copy.';
		$('#mirrorGo').textContent = 'Set up mirror'; $('#mirrorSync').hidden = true; $('#mirrorRemove').hidden = true;
	}
	const res = $('#mirrorResult'); res.hidden = true; res.innerHTML = '';
	$('#mirrorDialog').showModal();
}
// ---- Peer node dialog (Tier-2 anywhere access, client side) ----
let peerOnSaved = null;
const peerMsg = makeShow('#peerResult');
function openPeer(id, onSaved) {
	peerOnSaved = onSaved || null;
	const d = id ? (lastState.peers || []).find(x => x.id === id) : null;
	$('#peerCode').value = '';
	$('#peerLabel').value = d ? (d.label || '') : '';
	$('#peerUrl').value = d ? d.url : '';
	$('#peerUser').value = d ? d.user : 'vd';
	$('#peerPass').value = '';
	const res = $('#peerResult'); res.hidden = true; res.textContent = ''; res.className = 'tamper-result';
	renderPeerList();
	$('#peerDialog').showModal();
}
// Saved peers, shown at the top of the peer dialog so they can be tested, edited, or removed (not only added).
// Mirrors the cloud-storage manage list; reads the peers already in the poll state and calls the peer routes.
function renderPeerList() {
	const el = $('#peerList'); if (!el) return;
	const peers = (lastState && lastState.peers) || [];
	if (!peers.length) { el.innerHTML = '<p class="hint">No peers saved yet.</p>'; return; }
	el.innerHTML = peers.map(p => '<div class="row-between">'
		+ '<span>' + esc(p.label || p.url) + ' <span class="muted">(' + esc(p.user || 'vd') + ')</span></span>'
		+ '<span><button type="button" class="ghost-btn" data-peer-test="' + esc(p.id) + '">Test</button> '
		+ '<button type="button" class="ghost-btn" data-peer-edit="' + esc(p.id) + '">Edit</button> '
		+ '<button type="button" class="ghost-btn danger" data-peer-remove="' + esc(p.id) + '">Remove</button></span></div>').join('');
	el.querySelectorAll('[data-peer-test]').forEach(b => b.addEventListener('click', async () => {
		try { const t = await withBusy(() => api('/api/peer-test', { id: b.getAttribute('data-peer-test') })); peerMsg(t.ok ? 'ok' : 'bad', t.ok ? 'Connected — the peer is reachable and the login works.' : 'Could not connect: ' + esc(t.error || 'unknown') + '.'); }
		catch (e) { peerMsg('bad', esc(e.message)); }
	}));
	el.querySelectorAll('[data-peer-edit]').forEach(b => b.addEventListener('click', () => openPeer(b.getAttribute('data-peer-edit'), peerOnSaved)));
	el.querySelectorAll('[data-peer-remove]').forEach(b => b.addEventListener('click', async () => {
		const okd = await uiConfirm({ title: 'Remove peer', message: 'Remove this peer? Any mirror pointed at it will stop until you add it again — nothing at the peer itself is deleted.', confirmLabel: 'Remove', danger: true });
		if (!okd) return;
		try { await withBusy(() => api('/api/peer-remove', { id: b.getAttribute('data-peer-remove') })); await refresh(); renderPeerList(); }
		catch (e) { peerMsg('bad', esc(e.message)); }
	}));
}
// A pasted connect code wins (it carries everything); otherwise the manual fields are used.
function peerFields() { const code = $('#peerCode').value.trim(); if (code) return { code, label: $('#peerLabel').value.trim() }; return { label: $('#peerLabel').value.trim(), url: $('#peerUrl').value.trim(), user: $('#peerUser').value.trim() || 'vd', password: $('#peerPass').value }; }
$('#peerSave').addEventListener('click', guarded(async (ev) => {
	const p = peerFields();
	if (!p.url && !p.code) return peerMsg('bad', 'Paste a connect code, or enter the address by hand.');
	try { const r = await withBusy(() => api('/api/peer', { peer: p })); await refresh(); $('#peerDialog').close(); if (peerOnSaved) peerOnSaved(r.id); }
	catch (e) { peerMsg('bad', esc(e.message)); }
}));
$('#peerTest').addEventListener('click', async () => {
	const p = peerFields();
	if (!p.url && !p.code) return peerMsg('bad', 'Paste a connect code, or enter the address first.');
	try {
		peerMsg('', 'Saving and testing the connection…');
		const r = await withBusy(() => api('/api/peer', { peer: p }));
		const t = await withBusy(() => api('/api/peer-test', { id: r.id }));
		peerMsg(t.ok ? 'ok' : 'bad', t.ok ? 'Connected — the peer is reachable and the login works.' : 'Could not connect: ' + esc(t.error || 'unknown') + '. Is the other machine serving this vault, and reachable?');
		await refresh();
	} catch (e) { peerMsg('bad', esc(e.message)); }
});
$('#mirrorGo').addEventListener('click', guarded(async (ev) => {
	const dest = mirrorDestValue();
	if (!dest) return toast('Choose a destination first', true);
	try {
		mirrorShow('', 'Setting up and priming the mirror… Keep ' + APP_NAME + ' running until this finishes.');
		await withBusy(() => api('/api/mirror-set', { path: mirrorTarget, dest }));
		const onProg = (p) => mirrorShow('', 'Priming the mirror' + (p && p.percent != null ? ' — ' + p.percent + '%' : '…') + ' Keep ' + APP_NAME + ' running until this finishes.');
		const r = await withBusy(() => apiStream('/api/mirror-sync', { path: mirrorTarget, prime: true }, onProg));
		mirrorShow(r.conflicts ? 'bad' : 'ok', r.conflicts ? 'Primed, but some files differed on both sides and were kept as “sync-conflict” copies — review them with a Tamper check.' : 'Mirror is set up and primed. It will sync both ways from now on, including automatically after you unmount.');
		$('#mirrorSync').hidden = false; $('#mirrorRemove').hidden = false; $('#mirrorGo').textContent = 'Re-prime';
		refresh();
	} catch (e) { mirrorShow('bad', esc(e.message)); }
}));
$('#mirrorSync').addEventListener('click', guarded(async (ev) => {
	try {
		mirrorShow('', 'Syncing both directions… Keep ' + APP_NAME + ' running until this finishes.');
		const onProg = (p) => mirrorShow('', 'Syncing both sides' + (p && p.percent != null ? ' — ' + p.percent + '%' : '…') + ' Keep ' + APP_NAME + ' running until this finishes.');
		const r = await withBusy(() => apiStream('/api/mirror-sync', { path: mirrorTarget }, onProg));
		mirrorShow(r.conflicts ? 'bad' : 'ok', r.conflicts ? 'Synced. Some files differed on both sides and were kept as “sync-conflict” copies — review them with a Tamper check.' : 'Synced both directions.');
		refresh();
	} catch (e) { mirrorShow('bad', esc(e.message)); }
}));
$('#mirrorRemove').addEventListener('click', guarded(async (ev) => {
	const okd = await uiConfirm({ title: 'Stop mirroring', message: 'Stop mirroring this vault? The copy already at the destination is left in place — nothing is deleted. You can set the mirror up again later.', confirmLabel: 'Stop mirroring', danger: true });
	if (!okd) return;
	try {
		await withBusy(() => api('/api/mirror-remove', { path: mirrorTarget }));
		mirrorShow('', 'Mirroring stopped. The copy at the destination was left in place.');
		$('#mirrorSync').hidden = true; $('#mirrorRemove').hidden = true; $('#mirrorGo').textContent = 'Set up mirror';
		refresh();
	} catch (e) { mirrorShow('bad', esc(e.message)); }
}));

// ---- Serve dialog (Tier-2: act as a node other machines mirror to) ----
let serveTarget = null;
const serveMsg = makeShow('#serveResult');
function serveShowConn(info) {
	$('#serveCode').textContent = info.code || '';
	$('#serveCodeRow').hidden = !info.code;
	$('#serveUrl').textContent = info.url || '';
	$('#serveUser').textContent = info.user || '';
	$('#servePass').textContent = info.pass || '';
	applySecretAx($('#servePass'), VS.SECRET_AX.COPY); // SEC-17: the served password is a copy-only value — keep it out of the a11y tree; Copy stays reachable
	$('#serveSecNote').textContent = info.bind === 'relay'
		? (info.secure ? '🔒 The relay hop is encrypted end to end — the other machine pins this node’s certificate, so the hub only ever relays scrambled data.'
			: '⚠ Serving without an encrypted connection: a security certificate could not be created, so the relay hop is not protected. The vault contents are encrypted either way; try serving again.')
		: info.bind === 'wan'
			? (info.secure ? (info.wan ? '🔒 Served over an encrypted connection — your router opened a port, so the other device can reach it directly from anywhere. The port is released when you stop.'
					: '🔒 Served over an encrypted connection on your local network — your router would not open a port, so it stays reachable on this network only.')
				: '⚠ Serving without an encrypted connection: a security certificate could not be created. The vault contents are encrypted either way; try serving again.')
			: info.bind === 'lan'
				? (info.secure ? '🔒 Served over an encrypted connection on your local network — the other device pins this node’s certificate and finds it automatically, with no server involved.'
					: '⚠ Serving without an encrypted connection on your network: a security certificate could not be created. The vault contents are encrypted either way; try serving again.')
				: '';
	$('#serveConn').hidden = !info.url;
	$('#serveBindRow').hidden = true;
	// Hide the mode-specific option rows too: with the "Reachable on" selector now gone, leaving the onion (single-hop,
	// stable, bridge) or relay (host/token) rows on screen would strand context-less controls above the connection panel.
	for (const id of ['#serveRelayRow', '#serveSingleHopRow', '#serveStableRow', '#serveBridgeRow']) { const el = $(id); if (el) el.hidden = true; }
	$('#serveStop').hidden = false;
	$('#serveGo').hidden = true;
}
async function openServe(path, name) {
	serveTarget = path;
	setName($('#serveName'), name);
	const res = $('#serveResult'); res.hidden = true; res.innerHTML = '';
	const v = vaultsByPath[path] || {};
	if (v.serving && v.serving.serving) {
		// Already serving — fetch the full details (including the password) to show.
		try { const info = await api('/api/serve-info', { path }); serveShowConn(info); }
		catch (e) { serveMsg('bad', esc(e.message)); }
	} else {
		$('#serveConn').hidden = true; $('#serveBindRow').hidden = false;
		$('#serveStop').hidden = true; $('#serveGo').hidden = false; $('#serveBind').value = 'lan';
		$('#serveRelayHost').value = ''; $('#serveRelayToken').value = ''; $('#serveRelayToken').placeholder = '';
		if ($('#serveRelayCode')) $('#serveRelayCode').value = '';
		if ($('#serveSingleHop')) $('#serveSingleHop').checked = false;
		if ($('#serveStable')) $('#serveStable').checked = false;
		serveBindChanged();
		// Offer onion mode only when a Tor is actually reachable, so the option never appears as a dead end.
		try { const t = await api('/api/tor-available', {}); if ($('#serveOnionOption')) $('#serveOnionOption').hidden = !(t && t.available); } catch (_) { if ($('#serveOnionOption')) $('#serveOnionOption').hidden = true; }
		// Reflect the current global Tor bridge setting, and build the options from the modes the bundle actually offers
		// (from pt_config) so a future bundle's transports appear automatically instead of a hardcoded list drifting. A
		// custom line, set from the CLI, leaves the select at its neutral position without disturbing the saved setting.
		try {
			const tb = await api('/api/tor-bridges', {});
			const sel = $('#serveBridge');
			if (sel) {
				const labels = { snowflake: 'Snowflake (good general choice)', obfs4: 'obfs4', meek: 'meek' };
				const modes = (tb && Array.isArray(tb.builtIn) && tb.builtIn.length) ? tb.builtIn : ['snowflake', 'obfs4', 'meek'];
				sel.textContent = '';
				const off = document.createElement('option'); off.value = 'off'; off.textContent = 'No bridge — connect to Tor directly'; sel.appendChild(off);
				for (const m of modes) { const o = document.createElement('option'); o.value = m; o.textContent = 'Use a bridge — ' + (labels[m] || m); sel.appendChild(o); }
				sel.value = (tb && modes.indexOf(tb.mode) >= 0) ? tb.mode : 'off';
			}
		} catch (_) {}
		// Prefill a remembered relay so the user rarely re-enters it (the token stays saved server-side).
		try { const rc = await api('/api/relay-config', {}); if (rc.host) $('#serveRelayHost').value = rc.host; if (rc.hasToken) $('#serveRelayToken').placeholder = '(saved — leave blank to reuse)'; } catch (_) {}
	}
	$('#serveDialog').showModal();
}
function serveBindChanged() { $('#serveRelayRow').hidden = $('#serveBind').value !== 'relay'; const onion = $('#serveBind').value === 'onion'; if ($('#serveSingleHopRow')) $('#serveSingleHopRow').hidden = !onion; if ($('#serveStableRow')) $('#serveStableRow').hidden = !onion; if ($('#serveBridgeRow')) $('#serveBridgeRow').hidden = !onion; }
// The Tor bridge is a GLOBAL setting (it applies to every Tor connection, not just this serve), so it is loaded from and
// saved to the server as soon as it changes — not bundled into the serve request. Built-in modes only here; a custom
// bridge line is set from the CLI (vdisk tor-bridge custom ...).
if ($('#serveBridge')) $('#serveBridge').addEventListener('change', guarded(async () => {
	try { const r = await api('/api/tor-bridges', { set: true, mode: $('#serveBridge').value }); if (r && r.mode) $('#serveBridge').value = (r.mode === 'custom' ? 'off' : r.mode); serveMsg('ok', r.mode === 'off' ? 'Connecting to Tor directly.' : 'Bridge set to ' + r.mode + '.'); }
	catch (e) { serveMsg('bad', esc(e.message)); }
}));
$('#serveBind').addEventListener('change', serveBindChanged);
// A relay INVITE code (from `vdisk relay --host …`) bundles the hub address and token — paste it once to fill both
// fields below. Decoded in the browser (base64 JSON, UTF-8-safe via TextDecoder), so nothing is sent until you start
// the node; the existing serve flow then uses the filled host + token. atob/TextDecoder/Uint8Array are cross-browser.
function decodeRelayCode(code) {
	try {
		const bytes = Uint8Array.from(atob(String(code || '').trim()), (c) => c.charCodeAt(0));
		const o = JSON.parse(new TextDecoder().decode(bytes));
		if (o && o.t === 'relay' && o.host && o.token) return { host: String(o.host), token: String(o.token) };
	} catch (_) {}
	return null;
}
if ($('#serveRelayCode')) $('#serveRelayCode').addEventListener('input', () => {
	const rc = decodeRelayCode($('#serveRelayCode').value);
	if (rc) { $('#serveRelayHost').value = rc.host; $('#serveRelayToken').value = rc.token; }
});
// Shared start-up state so the Cancel button and the Start handler agree. While a start is in flight the plain Close
// is hidden and a "Cancel start" button is shown, so closing can never silently leave a node starting in the background.
let serveStarting = false, serveCanceled = false, serveStopPoll = null;
function setServeStarting(on) {
	serveStarting = on;
	const c = $('#serveClose'), x = $('#serveCancel');
	if (c) c.hidden = on;               // hide the plain Close while starting
	if (x) x.hidden = !on;              // show "Cancel start" while starting
	if (on) { const g = $('#serveGo'); if (g) g.hidden = true; } // hide Start while starting; on END the outcome sets Start/Stop (serveShowConn on success, the catch on cancel/fail), so we never re-show Start next to Stop
}
$('#serveGo').addEventListener('click', guarded(async (ev) => {
	const bind = $('#serveBind').value;
	if (bind === 'relay' && !$('#serveRelayHost').value.trim()) return serveMsg('bad', 'Enter the relay hub address (run “vdisk relay” on a public machine to get it).');
	// Starting a node can take a while (Tor bootstrap, a router-port map, hub registration), so poll the server for
	// live progress and show each step instead of a frozen "starting…". The poll stops the moment the start settles.
	serveCanceled = false;
	let servePolling = true; serveStopPoll = () => { servePolling = false; };
	const pollServeStatus = async () => {
		while (servePolling) {
			await new Promise((r) => setTimeout(r, 1000));
			if (!servePolling) break;
			try { const pr = await api('/api/serve-progress', { path: serveTarget }); if (servePolling && pr && pr.progress && pr.progress.message) serveMsg('', esc(pr.progress.message)); } catch (_) {}
		}
	};
	setServeStarting(true);
	try {
		serveMsg('', bind === 'relay' ? 'Connecting to the relay and starting the node…' : 'Starting the node…');
		const body = { path: serveTarget, bind };
		if (bind === 'relay') { body.relayHost = $('#serveRelayHost').value.trim(); body.relayToken = $('#serveRelayToken').value; }
		if (bind === 'onion' && $('#serveSingleHop') && $('#serveSingleHop').checked) body.singleHop = true;
		if (bind === 'onion' && $('#serveStable') && $('#serveStable').checked) body.stableOnion = true;
		pollServeStatus();
		const info = await withBusy(() => api('/api/serve-start', body));
		servePolling = false;
		serveMsg('ok', 'Serving. Copy the details below to the other machine.');
		serveShowConn(info);
		refresh();
	} catch (e) { servePolling = false; if (serveCanceled) serveMsg('', 'Canceled.'); else serveMsg('bad', esc(e.message)); const g = $('#serveGo'), s = $('#serveStop'); if (g) g.hidden = false; if (s) s.hidden = true; } // canceled or failed → back to the idle state (Start shown, Stop hidden)
	finally { servePolling = false; serveStopPoll = null; setServeStarting(false); }
}));
// Cancel an in-flight start, with a confirmation so a stray click never stops it. The in-flight serve-start request
// then rejects and its handler shows "Canceled."; the server aborts the managed Tor and tears down any partial serve.
$('#serveCancel').addEventListener('click', guarded(async () => {
	if (!serveStarting) return;
	const ok = await uiConfirm({ title: 'Stop starting the node?', message: 'The node is still starting up. Stop it now?', confirmLabel: 'Stop', cancelLabel: 'Keep starting', danger: true });
	if (!ok || !serveStarting) return;
	serveCanceled = true; if (serveStopPoll) serveStopPoll(); serveMsg('', 'Canceling…');
	try { await api('/api/serve-cancel', { path: serveTarget }); } catch (_) {}
}));
// While a start is in flight, Escape must confirm too — otherwise it would close the dialog and leave the start running.
$('#serveDialog').addEventListener('cancel', (e) => { if (serveStarting) { e.preventDefault(); $('#serveCancel').click(); } });
$('#serveStop').addEventListener('click', guarded(async () => {
	// Stopping a live node cuts off anyone currently reaching it, so confirm first rather than on a single click.
	const ok = await uiConfirm({ title: 'Stop serving this node?', message: 'The other machine will no longer be able to reach it until you serve it again.', confirmLabel: 'Stop serving', cancelLabel: 'Keep serving', danger: true });
	if (!ok) return;
	try {
		await withBusy(() => api('/api/serve-stop', { path: serveTarget }));
		$('#serveDialog').close();
		toast('Stopped serving');
		refresh();
	} catch (e) { serveMsg('bad', esc(e.message)); }
}));
// Copy the text of a referenced element to the clipboard. Most copied values here are secrets (a recovery key,
// a view-only link, a share, an identity), so a short time after copying we clear the clipboard again, so a secret is
// not left sitting there. This is BEST-EFFORT: a browser may block a clipboard write that is not tied to a user
// gesture, so it is a convenience, not a guarantee. A newer copy cancels the pending clear.
let lastCopied = null, clipClearTimer = null;
const CLIP_CLEAR_MS = 45000;
document.addEventListener('click', async (ev) => {
	const btn = ev.target.closest('.copy-btn'); if (!btn) return;
	const el = $(btn.dataset.copy); if (!el) return;
	const text = el.textContent;
	try {
		await navigator.clipboard.writeText(text);
		const t = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = t; }, 1200);
		lastCopied = text;
		if (clipClearTimer) clearTimeout(clipClearTimer);
		clipClearTimer = setTimeout(async () => {
			if (lastCopied !== text) return; // a newer in-app copy already superseded this one
			// Only clear if the clipboard STILL holds exactly what we put there. If the user copied something else
			// meanwhile, or the browser won't let us read the clipboard, leave it alone — never wipe unrelated content.
			try { if ((await navigator.clipboard.readText()) === text) { await navigator.clipboard.writeText(''); lastCopied = null; } } catch (_) {}
		}, CLIP_CLEAR_MS);
	}
	catch (_) { toast('Could not copy — select and copy manually', true); }
});

// ---- SFTP server dialog (add / edit an off-site destination) ----
let sftpEditId = null, sftpOnSaved = null;
function sftpAuthChanged() {
	const key = $('#sftpAuth').value === 'key';
	$('#sftpPwRow').hidden = key; $('#sftpKeyRow').hidden = !key; $('#sftpPassphraseRow').hidden = !key;
}
function openSftp(id, onSaved) {
	sftpEditId = id || null; sftpOnSaved = onSaved || null;
	const d = id ? (lastState.sftpDests || []).find(x => x.id === id) : null;
	$('#sftpHost').value = d ? d.host : '';
	$('#sftpPort').value = d ? d.port : '22';
	$('#sftpUser').value = d ? d.user : '';
	$('#sftpAuth').value = d ? d.authType : 'password';
	$('#sftpPass').value = ''; $('#sftpPassphrase').value = '';
	$('#sftpKeyFile').value = d ? d.keyFile : '';
	$('#sftpRemote').value = d ? d.remotePath : '';
	$('#sftpLabel').value = d ? d.label : '';
	// The pinned host key is never echoed back; show whether one is set and keep it unless replaced.
	const hk = $('#sftpHostKey');
	if (hk) { hk.value = ''; hk.placeholder = (d && d.hasHostKey) ? 'A host key is pinned — leave blank to keep it, or paste a new one to replace it.' : 'Paste the output of:  ssh-keyscan your-host'; }
	if ($('#sftpUnpin')) $('#sftpUnpin').hidden = !(d && d.hasHostKey); // only offer un-pinning when one is set
	$('#sftpDelete').hidden = !id;
	const res = $('#sftpResult'); res.hidden = true; res.textContent = '';
	sftpAuthChanged();
	renderSftpList();
	$('#sftpDialog').showModal();
}
// Saved SFTP servers, shown at the top of the SFTP dialog so they can be tested, edited, or removed after they
// are first added. Mirrors the cloud-storage manage list; reads the destinations already in the poll state.
function renderSftpList() {
	const el = $('#sftpList'); if (!el) return;
	const dests = (lastState && lastState.sftpDests) || [];
	if (!dests.length) { el.innerHTML = '<p class="hint">No SFTP servers saved yet.</p>'; return; }
	el.innerHTML = dests.map(d => '<div class="row-between">'
		+ '<span>' + esc(d.label || d.host) + ' <span class="muted">(' + esc(d.user || '') + '@' + esc(d.host) + ')</span></span>'
		+ '<span><button type="button" class="ghost-btn" data-sftp-test="' + esc(d.id) + '">Test</button> '
		+ '<button type="button" class="ghost-btn" data-sftp-edit="' + esc(d.id) + '">Edit</button> '
		+ '<button type="button" class="ghost-btn danger" data-sftp-remove="' + esc(d.id) + '">Remove</button></span></div>').join('');
	el.querySelectorAll('[data-sftp-test]').forEach(b => b.addEventListener('click', async () => {
		try { const t = await withBusy(() => api('/api/sftp-test', { id: b.getAttribute('data-sftp-test') })); showResult($('#sftpResult'), t.ok ? 'ok' : 'bad', t.ok ? 'Connected — the server is reachable and the login works.' : 'Could not connect: ' + esc(t.error || 'unknown') + '.'); }
		catch (e) { showResult($('#sftpResult'), 'bad', esc(e.message)); }
	}));
	el.querySelectorAll('[data-sftp-edit]').forEach(b => b.addEventListener('click', () => openSftp(b.getAttribute('data-sftp-edit'), sftpOnSaved)));
	el.querySelectorAll('[data-sftp-remove]').forEach(b => b.addEventListener('click', async () => {
		const okd = await uiConfirm({ title: 'Remove SFTP server', message: 'Remove this SFTP server? Any backup pointed at it will stop until you add it again — nothing on the server itself is deleted.', confirmLabel: 'Remove', danger: true });
		if (!okd) return;
		try { await withBusy(() => api('/api/sftp-dest-remove', { id: b.getAttribute('data-sftp-remove') })); await refresh(); renderSftpList(); }
		catch (e) { showResult($('#sftpResult'), 'bad', esc(e.message)); }
	}));
}
function sftpFormValue() {
	return {
		id: sftpEditId || undefined, label: $('#sftpLabel').value.trim(),
		host: $('#sftpHost').value.trim(), port: parseInt($('#sftpPort').value, 10) || 22, user: $('#sftpUser').value.trim(),
		remotePath: $('#sftpRemote').value.trim(), authType: $('#sftpAuth').value,
		password: $('#sftpPass').value, keyFile: $('#sftpKeyFile').value.trim(), passphrase: $('#sftpPassphrase').value,
		// Send the host key only when the user typed one; omitting it keeps any already pinned.
		hostKey: ($('#sftpHostKey') && $('#sftpHostKey').value.trim()) ? $('#sftpHostKey').value.trim() : undefined
	};
}
$('#sftpAuth').addEventListener('change', sftpAuthChanged);
// Remove a pinned host key — a security downgrade, so require an explicit confirmation. Sends an
// empty hostKey (an explicit clear, distinct from "leave blank to keep") and saves the destination.
$('#sftpUnpin').addEventListener('click', async () => {
	const okd = await uiConfirm({
		title: 'Remove pinned host key',
		message: 'Remove the pinned server host key? Future backups to this destination will no longer verify the server’s identity, so an impersonating server on an untrusted network could capture your login. Your uploaded data stays encrypted either way.',
		confirmLabel: 'Remove pinned key', danger: true
	});
	if (!okd) return;
	try {
		await withBusy(() => api('/api/sftp-dest', { dest: { ...sftpFormValue(), hostKey: '' } })); // '' explicitly clears it
		await refresh();
		$('#sftpUnpin').hidden = true;
		$('#sftpHostKey').placeholder = 'Paste the output of:  ssh-keyscan your-host';
		toast('Pinned host key removed');
	} catch (e) { toast(e.message, true); }
});
$('#sftpSave').addEventListener('click', guarded(async (ev) => {
	const dest = sftpFormValue();
	if (!dest.host || !dest.user) return toast('Enter at least a host and username', true);
	try {
		const r = await withBusy(() => api('/api/sftp-dest', { dest }));
		await refresh(); // pick up the new/updated dest into lastState
		toast('SFTP server saved');
		$('#sftpDialog').close();
		if (sftpOnSaved) sftpOnSaved(sftpEditId || r.id);
	} catch (e) { toast(e.message, true); }
}));
$('#sftpTest').addEventListener('click', async () => {
	const res = $('#sftpResult');
	// Save first (so the test uses the current form), then test by id.
	const dest = sftpFormValue();
	if (!dest.host || !dest.user) return toast('Enter at least a host and username', true);
	try {
		res.hidden = false; res.className = 'tamper-result'; res.textContent = 'Connecting…';
		const saved = await withBusy(() => api('/api/sftp-dest', { dest }));
		sftpEditId = sftpEditId || saved.id; $('#sftpDelete').hidden = false;
		await refresh();
		const t = await withBusy(() => api('/api/sftp-test', { id: sftpEditId }));
		if (t.ok) { res.className = 'tamper-result ok'; res.textContent = 'Connected — the server and login work.'; }
		else { res.className = 'tamper-result bad'; res.textContent = 'Could not connect: ' + (t.error || 'check the host, login, and that the folder exists'); } // textContent renders literally — do NOT esc() here or an error with & < > shows the entities
	} catch (e) { res.className = 'tamper-result bad'; res.textContent = e.message; }
});
$('#sftpDelete').addEventListener('click', async () => {
	if (!sftpEditId) return;
	if (!(await uiConfirm({ title: 'Delete SFTP server', message: 'Remove this off-site destination? Vaults set to back up here will need a new destination.', confirmLabel: 'Delete', danger: true }))) return;
	try { await withBusy(() => api('/api/sftp-dest-remove', { id: sftpEditId })); await refresh(); toast('SFTP server removed'); $('#sftpDialog').close(); }
	catch (e) { toast(e.message, true); }
});

$('#refreshBtn').addEventListener('click', refresh);

// Auto-lock timeout: persist the chosen minutes (0 = off).
$('#autoLock').addEventListener('change', async (ev) => {
	const minutes = parseInt(ev.target.value, 10) || 0;
	try { await api('/api/settings', { autoLockMinutes: minutes }); toast(minutes ? 'Auto-lock: ' + minutes + ' min of inactivity' : 'Auto-lock off'); }
	catch (e) { toast(e.message, true); }
});
// Auto-timestamp (opt-in): timestamp each new snapshot/seal so the proof chain stays current.
$('#autoAttest').addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try { await api('/api/settings', { autoAttest: on }); toast(on ? 'Auto-timestamp on — each new snapshot and seal is timestamped' : 'Auto-timestamp off'); }
	catch (e) { toast(e.message, true); }
});
// Lock on sleep: lock open vaults when the machine wakes.
const losEl = $('#lockOnSleep');
if (losEl) losEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try { await api('/api/settings', { lockOnSleep: on }); toast(on ? 'Open vaults will lock when this computer wakes from sleep' : 'Lock on sleep off'); }
	catch (e) { toast(e.message, true); }
});
// Read text in scans and images (OCR): the language file downloads as soon as this is turned on, and once a vault has a
// content index, new scans and images are then read automatically each time it is opened.
const ocrEl = $('#ocrToggle');
if (ocrEl) ocrEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try { await api('/api/settings', { ocr: on }); toast(on ? 'Text recognition on — new scans and images are read automatically when you open a vault' : 'Text recognition off'); }
	catch (e) { toast(e.message, true); ev.target.checked = !on; }
});
// Hide folder names: convert an existing named vault to the opaque format on its next unlock.
const aanEl = $('#autoAnonymize');
if (aanEl) aanEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try { await api('/api/settings', { autoAnonymize: on }); toast(on ? 'Existing vaults will hide their folder name the next time you unlock them' : 'Folder names are left as they are — new vaults are still hidden'); }
	catch (e) { ev.target.checked = !on; toast(e.message, true); }
});
// Privacy screen: blur vault names and paths until deliberately revealed. Apply it to the cards at once (don't wait for
// the next poll), and forget any reveals when turning it off.
const psEl = $('#privacyScreen');
if (psEl) psEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try { await api('/api/settings', { privacyScreen: on }); if (lastState && lastState.settings) lastState.settings.privacyScreen = on; if (!on) revealedPaths.clear(); renderVaults(true); toast(on ? 'Privacy screen on — names and paths stay blurred until you reveal them' : 'Privacy screen off'); }
	catch (e) { toast(e.message, true); }
});
// SEC-17 strict mode: also keep revealed item fields and live 2FA codes out of the accessibility tree. Apply it to
// anything open right now — re-mask any revealed secret field so a value shown under the old policy cannot linger in
// the wrong mode, and update the 2FA codes' exposure — so the screen never lags the toggle.
const ssEl = $('#strictSecretDisplay');
if (ssEl) ssEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try {
		await api('/api/settings', { strictSecretDisplay: on });
		if (lastState && lastState.settings) lastState.settings.strictSecretDisplay = on;
		clearRevealTimers(); // the fields are re-masked below; drop any armed auto-conceal timer so none is left dangling
		document.querySelectorAll('.sf-input[data-secret="1"]').forEach(el => { el.removeAttribute('aria-hidden'); if (el.type === 'text') el.type = 'password'; });
		document.querySelectorAll('.totp-code').forEach(el => applySecretAx(el, VS.SECRET_AX.REVEAL));
		toast(on ? 'Strict mode on — revealed fields and 2FA codes are hidden from screen readers too' : 'Strict mode off — screen readers can read revealed fields and 2FA codes');
	} catch (e) { toast(e.message, true); }
});
// Local listener scan: the Security view's check of what else on this machine is listening. ON by default; turning it
// off stops both the on-demand scan and its live refresh, so the app runs no local network-enumeration command. Apply
// it at once (stop the timer; reflect the off-note or re-run the scan) so the pane never lags the toggle.
const exEl = $('#exposureScan');
if (exEl) exEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try {
		await api('/api/settings', { exposureScan: on });
		if (lastState && lastState.settings) lastState.settings.exposureScan = on;
		if (typeof stopSecListenersLive === 'function') stopSecListenersLive();
		if (typeof securityPaneVisible === 'function' && securityPaneVisible()) {
			if (on) { if (typeof renderSecurity === 'function') renderSecurity(); if (typeof startSecListenersLive === 'function') startSecListenersLive(); }
			else { _secLsnExpanded = false; _secLsnPrev = null; renderSecListeners({ supported: false, off: true }); }
		}
		toast(on ? 'Local listener scan on — the Security view checks what else on this machine is reachable' : 'Local listener scan off — the app no longer scans this machine’s listening ports');
	} catch (e) { ev.target.checked = !on; toast(e.message, true); }
});
// Re-hide any revealed cards when the window loses focus or the tab is hidden, so stepping away never leaves a name or
// path exposed. It only touches the DOM when something is actually revealed under the privacy screen.
function reHidePrivacy() { if (privacyScreen && revealedPaths.size) { revealedPaths.clear(); renderVaults(); } }
window.addEventListener('blur', reHidePrivacy);
document.addEventListener('visibilitychange', () => { if (document.hidden) reHidePrivacy(); });
// Automatic update check: opt-in, off by default (it makes an outbound request).
const aucEl = $('#autoUpdateCheck');
if (aucEl) aucEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try { await api('/api/settings', { autoUpdateCheck: on }); toast(on ? 'The app will check once a day for a newer version' : 'Automatic update checks off'); }
	catch (e) { toast(e.message, true); }
});
const kdlEl = $('#keepDiagnosticLog');
if (kdlEl) kdlEl.addEventListener('change', async (ev) => {
	const on = !!ev.target.checked;
	try { await api('/api/settings', { keepDiagnosticLog: on }); toast(on ? 'Diagnostic logs are on — a daily log file is kept for troubleshooting' : 'Diagnostic logs off — no activity is written to disk'); }
	catch (e) { toast(e.message, true); }
});
// Manual "Check now": a read-only version comparison. Never downloads; a failure is reported plainly and is harmless.
const ucBtn = $('#updateCheckBtn');
if (ucBtn) ucBtn.addEventListener('click', guarded(async () => {
	const out = $('#updateStatusText');
	// Latch a dataset flag while the manual check is in flight so the background state poll does not overwrite the
	// "Checking…" line (or the result) mid-request. A flag is robust where a text compare was not — it does not break
	// if the wording or language changes. Cleared in finally so the poll resumes ownership afterward.
	if (out) { out.dataset.checking = '1'; out.textContent = 'Checking…'; }
	try {
		const r = await api('/api/update-check', {});
		renderUpdateStatus(r && r.ok ? { current: r.current, latest: r.latest, updateAvailable: r.updateAvailable, ahead: r.ahead, releasesUrl: r.releasesUrl } : null, r && r.error);
	} catch (e) { if (out) out.textContent = 'Could not check for updates right now.'; }
	finally { if (out) delete out.dataset.checking; }
}));
// Render the version line from an update status (live from the state poll, or a just-run manual check). Kept in one
// place so the poll and the button show identical wording. `err` is only set on a failed manual check.
function renderUpdateStatus(st, err) {
	const out = $('#updateStatusText'); if (!out) return;
	if (err) { out.textContent = err + ' This check is optional — the app works normally without it.'; return; }
	if (!st) { out.textContent = 'Check whether a newer version has been published. Downloading stays your choice.'; return; }
	if (st.updateAvailable) {
		// Render the releases location as a real link so it is one click, not a copy-paste. Built with DOM nodes (not
		// innerHTML) so the URL and versions can never inject markup. Opens in a new tab; noopener/noreferrer keep the
		// opened page from reaching back into this one.
		out.textContent = 'Version ' + st.latest + ' is available (you have ' + st.current + '). Get it from ';
		if (st.releasesUrl && /^https?:\/\//i.test(st.releasesUrl)) {
			const a = document.createElement('a');
			a.href = st.releasesUrl; a.textContent = st.releasesUrl; a.target = '_blank'; a.rel = 'noopener noreferrer';
			// In the desktop app the WebView cannot open a window, so a plain link is a dead click. Open the releases
			// page through the backend in the user's real browser instead. A normal browser keeps the plain link.
			if (st.desktop) a.addEventListener('click', (ev) => { ev.preventDefault(); api('/api/open-releases').catch((e) => toast((e && e.message) || 'Could not open the releases page.', true)); });
			out.appendChild(a);
			out.appendChild(document.createTextNode(' — downloading is manual, and the download is verified before you trust it.'));
		} else {
			out.appendChild(document.createTextNode((st.releasesUrl || 'the releases page') + ' — downloading is manual, and the download is verified before you trust it.'));
		}
	} else if (st.ahead) {
		out.textContent = 'This build (' + st.current + ') is newer than the latest published version (' + st.latest + ') — nothing to do.';
	} else {
		out.textContent = 'You are on the latest version (' + st.current + ').';
	}
}
// Sync bandwidth limit: applied to off-site backups and mirrors. Common speeds are one click in the preset
// dropdown; "Custom…" reveals a free-text field for advanced values (asymmetric "10M:1M" or an off-peak
// timetable). The dropdown keeps the everyday case fool-proof — you cannot type a bad rate — while the advanced
// syntax stays available. The set of preset values here must match the <option>s in the page.
const BW_PRESETS = ['', '256k', '512k', '1M', '2M', '5M', '10M'];
function applyBwToUI(v) {
	const bw = $('#bwLimit'), bwp = $('#bwPreset'), row = $('#bwCustomRow');
	if (!bw || !bwp) return;
	const val = String(v || '').trim();
	const isPreset = BW_PRESETS.indexOf(val) >= 0;
	bwp.value = isPreset ? val : 'custom';
	if (row) row.hidden = isPreset;             // the free-text row only shows for a non-preset (custom) value
	bw.value = isPreset ? '' : val;
}
async function saveBwlimit(v) {
	const val = String(v || '').trim();
	try { const r = await api('/api/settings', { bwlimit: val }); const set = (r.settings && r.settings.bwlimit) || ''; applyBwToUI(set); toast(set ? 'Sync speed limited to ' + set : 'Sync speed: no limit'); }
	catch (e) { toast(e.message, true); }
}
const bwPresetEl = $('#bwPreset');
if (bwPresetEl) bwPresetEl.addEventListener('change', (ev) => {
	if (ev.target.value === 'custom') {                 // reveal the free-text field and let the user type; nothing saved yet
		const row = $('#bwCustomRow'), bw = $('#bwLimit');
		if (row) row.hidden = false;
		if (bw) { bw.value = ''; bw.focus(); }
		return;
	}
	saveBwlimit(ev.target.value);                        // a preset is a complete, valid value — save it straight away
});
const bwEl = $('#bwLimit');
if (bwEl) bwEl.addEventListener('change', (ev) => saveBwlimit(ev.target.value));

// Peer connection preference: Automatic / Relay only / Direct only.
const p2pModeEl = $('#p2pMode');
if (p2pModeEl) p2pModeEl.addEventListener('change', async (ev) => {
	const v = ev.target.value;
	try { const r = await api('/api/settings', { p2pMode: v }); const set = (r.settings && r.settings.p2pMode) || 'auto'; ev.target.value = set; toast(set === 'relay' ? 'Peers reached through the relay only' : set === 'direct' ? 'Peers reached directly only (no relay fallback)' : 'Peers reached directly when possible, relay otherwise'); }
	catch (e) { toast(e.message, true); }
});

// File-version retention: how many earlier snapshots to keep, plus two optional caps (age, total size). Each posts
// the one field it owns, echoes the server-confirmed value back into the control, and reports the outcome plainly.
const vkEl = $('#versionsKeep');
if (vkEl) vkEl.addEventListener('change', async (ev) => {
	const n = Number(ev.target.value);
	try { const r = await api('/api/settings', { versionsKeep: n }); const set = (r.settings && r.settings.versionsKeep); ev.target.value = String(set); toast(set ? 'Keeping the ' + set + ' most recent versions of a changed file' : 'Past versions off — a changed file keeps no earlier snapshots'); }
	catch (e) { toast(e.message, true); }
});
const vmaEl = $('#versionsMaxAgeDays');
if (vmaEl) vmaEl.addEventListener('change', async (ev) => {
	const n = Number(ev.target.value);
	try { const r = await api('/api/settings', { versionsMaxAgeDays: n }); const set = (r.settings && r.settings.versionsMaxAgeDays); ev.target.value = String(set); toast(set ? 'Also dropping versions older than ' + set + ' days' : 'No age limit on past versions'); }
	catch (e) { toast(e.message, true); }
});
const vmsEl = $('#versionsMaxSizeMB');
if (vmsEl) vmsEl.addEventListener('change', async (ev) => {
	const n = Number(ev.target.value);
	try { const r = await api('/api/settings', { versionsMaxSizeMB: n }); const set = (r.settings && r.settings.versionsMaxSizeMB); ev.target.value = String(set); toast(set ? 'Capping version history at ' + (set >= 1000 ? (set / 1000) + ' GB' : set + ' MB') : 'No size limit on past versions'); }
	catch (e) { toast(e.message, true); }
});

// Auto-restart a WEDGED (hung, not crashed) drive. Off by default: a wedged drive otherwise stays locked and
// secured until recovered by hand. Nothing in the vault is lost either way.
const wrEl = $('#wedgeRestart');
if (wrEl) wrEl.addEventListener('change', async (ev) => {
	const on = ev.target.checked;
	try { await api('/api/settings', { wedgeRestart: on }); toast(on ? 'A wedged drive will be stopped and restarted automatically' : 'Wedged-drive restart off — a hung drive stays locked until you recover it'); }
	catch (e) { ev.target.checked = !on; toast(e.message, true); }
});

const armEl = $('#autoRecoverMount');
if (armEl) armEl.addEventListener('change', async (ev) => {
	const on = ev.target.checked;
	try { await api('/api/settings', { autoRecoverMount: on }); toast(on ? 'A wedged mount will be recovered automatically — no reboot' : 'Auto-recover off — a wedged mount waits for you to click Force lock'); }
	catch (e) { ev.target.checked = !on; toast(e.message, true); }
});

const arcEl = $('#autoReconnect');
if (arcEl) arcEl.addEventListener('change', async (ev) => {
	const on = ev.target.checked;
	try { await api('/api/settings', { autoReconnect: on }); toast(on ? 'A dropped drive will reconnect automatically' : 'Auto-reconnect off — a dropped drive stays unmounted until you unlock it again'); }
	catch (e) { ev.target.checked = !on; toast(e.message, true); }
});

// ---- Passwordless web-interface sign-in (Touch ID / Windows Hello / a security key) ----
// Reuses the same WebAuthn PRF as vault unlock: enroll derives a per-credential secret (released only after the
// device's user check) and stores its hash server-side; the login page later re-derives it to sign in without
// the password. The relying-party id is the current hostname, so a credential works on the origin it was added on.
async function loadSigninKeys() {
	const list = $('#signinKeysList');
	try {
		const { credentials } = await api('/api/webauthn-list', {});
		list.innerHTML = credentials.length
			? credentials.map(c => '<div class="note-item static row-between"><span>' + esc(c.label) + (c.legacy ? ' <span class="muted">· older sign-in; remove and add again for stronger protection</span>' : '') + '</span><button type="button" class="link-btn danger" data-wa-remove="' + esc(c.id) + '">Remove</button></div>').join('')
			: '<div class="muted">No sign-in keys yet. Add this device to sign in without the password.</div>';
		const revokeAll = $('#signinKeyRevokeAll'); if (revokeAll) revokeAll.hidden = !credentials.length; // only offer "revoke all" when there is something to revoke
	} catch (e) { list.innerHTML = '<div class="muted">' + esc(e.message) + '</div>'; }
}
function openSigninKeys() {
	const r = $('#signinKeysResult'); r.hidden = true; r.innerHTML = '';
	$('#signinKeysList').innerHTML = '<div class="muted">Loading…</div>';
	$('#signinKeysDialog').showModal();
	loadSigninKeys();
}
if ($('#signinKeysBtn')) $('#signinKeysBtn').addEventListener('click', openSigninKeys);
if ($('#signinKeyAdd')) $('#signinKeyAdd').addEventListener('click', async () => {
	const res = $('#signinKeysResult');
	if (!window.PublicKeyCredential) { showResult(res, 'bad', 'This browser does not support Touch ID or security keys.'); return; }
	try {
		res.hidden = false; res.className = 'tamper-result'; res.textContent = 'Follow the prompt on your device…';
		const prfSalt = randBytes(32);
		const cred = await navigator.credentials.create({ publicKey: {
			rp: { name: APP_NAME, id: location.hostname },
			user: { id: randBytes(16), name: 'web-signin', displayName: 'Web sign-in' },
			challenge: randBytes(32), timeout: 60000,
			pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }, { type: 'public-key', alg: -8 }],
			authenticatorSelection: { userVerification: 'required' },
			extensions: { prf: { eval: { first: prfSalt } } } // requested only so a legacy fallback can derive a secret when the public key is unavailable
		} });
		const credentialId = b64uEncode(cred.rawId);
		// Prefer the STRONG assertion format: capture the credential's public key (SPKI) and algorithm so sign-in can
		// verify a real signature over a server challenge — a captured sign-in value is then worthless. getPublicKey()
		// is widely supported; only if it is unavailable do we fall back to the legacy PRF-secret format below, so
		// enrollment still works on an older browser.
		let pubKeyB64 = null, pubKeyAlg = null;
		try { const spki = cred.response.getPublicKey && cred.response.getPublicKey(); if (spki) { pubKeyB64 = b64uEncode(spki); pubKeyAlg = cred.response.getPublicKeyAlgorithm(); } } catch (_) {}
		const label = (bioOK ? 'Touch ID' : 'Security key') + ' · ' + new Date().toLocaleDateString();
		// Enrolling a passwordless sign-in method requires the current web password: it stores a credential, so a session
		// alone must not be enough to plant one (a hijacked session could otherwise create a lasting backdoor).
		const pw = await uiConfirm({ title: 'Confirm it\'s you', message: 'Enter your web password to add ' + label + ' as a passwordless sign-in.', confirmLabel: 'Add', requirePassword: true, passwordLabel: 'Web password' }); // uiConfirm sets message via textContent (auto-escaping); esc(label) here would double-escape
		if (!pw) { showResult(res, '', 'Canceled — nothing was added.'); return; }
		if (pubKeyB64) {
			await api('/api/webauthn-add', { credentialId, publicKey: pubKeyB64, alg: pubKeyAlg, label, password: pw });
		} else {
			// Legacy fallback: derive the PRF secret (create() may return it; if not, a get() re-derives the same value).
			let prf = cred.getClientExtensionResults().prf; let first = prf && prf.results && prf.results.first;
			if (!first) {
				const assertion = await navigator.credentials.get({ publicKey: {
					rpId: location.hostname, challenge: randBytes(32), timeout: 60000, userVerification: 'required',
					allowCredentials: [{ type: 'public-key', id: cred.rawId }],
					extensions: { prf: { evalByCredential: { [credentialId]: { first: prfSalt } } } }
				} });
				prf = assertion.getClientExtensionResults().prf; first = prf && prf.results && prf.results.first;
			}
			if (!first) throw new Error('This device does not support the required security-key extension, so it cannot be used for passwordless sign-in.');
			await api('/api/webauthn-add', { secret: b64uEncode(first), credentialId, prfSalt: b64uEncode(prfSalt), label, password: pw });
		}
		showResult(res, 'ok', 'Added. You can now sign in with ' + esc(label) + '.');
		loadSigninKeys();
	} catch (e) { showResult(res, 'bad', esc((e && e.message) || 'Could not add this device.')); }
});
if ($('#signinKeysList')) $('#signinKeysList').addEventListener('click', async (ev) => {
	const btn = ev.target.closest('[data-wa-remove]'); if (!btn) return;
	try { await api('/api/webauthn-remove', { id: btn.dataset.waRemove }); loadSigninKeys(); toast('Sign-in key removed'); }
	catch (e) { toast(e.message, true); }
});
if ($('#signinKeyRevokeAll')) $('#signinKeyRevokeAll').addEventListener('click', async () => {
	// Revoke EVERY enrolled sign-in key at once — for a lost device, or to force all sign-ins back to the password.
	// Confirm first (it is not reversible without re-enrolling each device), and leave the password untouched.
	if (!(await uiConfirm({ title: 'Revoke all sign-in keys?', message: 'Every Touch ID, Windows Hello, and security key is removed from this interface. You can still sign in with your web password, and you can add devices again afterward.', confirmLabel: 'Revoke all', danger: true }))) return;
	const res = $('#signinKeysResult');
	try { const r = await api('/api/webauthn-remove-all', {}); loadSigninKeys(); showResult(res, 'ok', r.removed ? ('Revoked ' + r.removed + ' sign-in ' + (r.removed === 1 ? 'key' : 'keys') + '. Sign in with your password.') : 'There were no sign-in keys to revoke.'); }
	catch (e) { showResult(res, 'bad', esc((e && e.message) || 'Could not revoke the sign-in keys.')); }
});

// ---- Web password: set, change, or remove the login this interface asks for (loopback-only to remove) ----
// Single source of truth for the web-password lifecycle in the UI: it reads whether a password is set from the shared
// app state (lastState.auth.enabled) and calls the same backend routes the Start-at-login dialog does, plus the new
// remove route. Setting/changing requires the current password when one exists (enforced server-side too). Removing is
// confirmed and refused by the server while a network start-at-login is on.
function openWebPasswordDialog() {
	const enabled = !!(lastState && lastState.auth && lastState.auth.enabled);
	const desc = $('#webPasswordDesc'), curWrap = $('#webPasswordCurrentWrap'), remove = $('#webPasswordRemove');
	const newLabel = $('#webPasswordNewLabel'), res = $('#webPasswordResult');
	$('#webPasswordCurrent').value = ''; $('#webPasswordNew').value = ''; $('#webPasswordMeter').hidden = true; res.hidden = true;
	curWrap.hidden = !enabled; remove.hidden = !enabled;
	newLabel.textContent = enabled ? 'New web password (at least 8 characters)' : 'Web password (at least 8 characters)';
	desc.textContent = enabled
		? 'A login is required to open this interface. Enter your current password, then change it below — or remove it to open without a login on this computer.'
		: 'No login is set — this interface opens without a password on this computer. Set one to require a login (and to allow reaching it from your other devices).';
	$('#webPasswordDialog').showModal();
	setTimeout(() => (enabled ? $('#webPasswordCurrent') : $('#webPasswordNew')).focus(), 50);
}
if ($('#webPasswordBtn')) $('#webPasswordBtn').addEventListener('click', openWebPasswordDialog);
if ($('#webPasswordForm')) onDialogSubmit('#webPasswordForm', async () => {
	const enabled = !!(lastState && lastState.auth && lastState.auth.enabled);
	const res = $('#webPasswordResult');
	const pw = $('#webPasswordNew').value;
	if (!pw || pw.length < 8) { showResult(res, 'bad', 'Enter a web password of at least 8 characters.'); return; }
	const body = enabled ? { password: pw, currentPassword: $('#webPasswordCurrent').value } : { password: pw };
	try { await api('/api/web-password-set', body); $('#webPasswordDialog').close(); toast('Web password ' + (enabled ? 'changed.' : 'set — a login is now required.')); refresh(); }
	catch (e) { showResult(res, 'bad', esc((e && e.message) || 'Could not save the web password.')); }
});
if ($('#webPasswordRemove')) $('#webPasswordRemove').addEventListener('click', async () => {
	const res = $('#webPasswordResult');
	const cur = $('#webPasswordCurrent').value;
	if (!cur) { showResult(res, 'bad', 'Enter your current web password above to remove it.'); $('#webPasswordCurrent').focus(); return; } // removing drops the login, so prove you know it first (the server re-checks)
	if (!(await uiConfirm({ title: 'Remove the web password?', message: 'This interface will open without a login on this computer. Anyone with access to this computer can open it. (A network-reachable Start-at-login needs a login, so turn that off first if it is on.)', confirmLabel: 'Remove', danger: true }))) return;
	try { await withBusy(() => api('/api/web-password-clear', { currentPassword: cur })); $('#webPasswordDialog').close(); toast('Web password removed.'); refresh(); }
	catch (e) { showResult(res, 'bad', esc((e && e.message) || 'Could not remove the web password.')); }
});
if (typeof attachStrength === 'function') attachStrength('webPasswordNew', 'webPasswordMeter');

// ---- Per-vault decoy (duress) protection (advanced) — hidden management ----
// A protected vault is paired with a separate decoy vault; opening the real vault with the decoy vault's
// password opens the decoy instead. Nothing marks a vault as protected; pairings are managed with a manager
// password. Both the pairing form and the reveal-existing section live in one dialog.
function decoyPwField(id, label, hint) { return '<label class="field"><span>' + label + '</span><input type="text" class="mask" id="' + id + '" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" data-1p-ignore data-lpignore="true">' + (hint ? '<span class="field-hint">' + hint + '</span>' : '') + '</label>'; }
// ---- Travel mode: hide all vaults under a travel password, restore with it ----
async function openTravel() {
	let active = false;
	try { active = (await api('/api/travel-status', {})).active; } catch (_) {}
	$('#travelEnable').hidden = active; $('#travelRestore').hidden = !active;
	$('#travelPassword').value = ''; $('#travelConfirm').value = ''; $('#travelRestorePassword').value = '';
	$('#travelResult').hidden = true; $('#travelRestoreResult').hidden = true;
	$('#travelDialog').showModal();
	setTimeout(() => (active ? $('#travelRestorePassword') : $('#travelPassword')).focus(), 50);
}
function travelShow(sel, kind, msg) { const r = $(sel); r.hidden = false; r.className = 'tamper-result ' + kind; r.innerHTML = msg; }
if ($('#travelBtn')) $('#travelBtn').addEventListener('click', openTravel);
onDialogSubmit('#travelForm', async () => {
	const pw = $('#travelPassword').value, confirm = $('#travelConfirm').value;
	if (!pw) return travelShow('#travelResult', 'bad', 'Enter a travel password.');
	if (pw !== confirm) return travelShow('#travelResult', 'bad', 'The two travel passwords do not match.');
	try { const r = await withBusy(() => api('/api/travel-start', { password: pw })); $('#travelDialog').close(); toast('Travel mode on — ' + r.hidden + ' vault' + (r.hidden === 1 ? '' : 's') + ' hidden and locked.'); refresh(); }
	catch (e) { travelShow('#travelResult', 'bad', esc(e.message)); }
});
if ($('#travelRestoreBtn')) $('#travelRestoreBtn').addEventListener('click', async () => {
	const pw = $('#travelRestorePassword').value;
	if (!pw) return travelShow('#travelRestoreResult', 'bad', 'Enter your travel password.');
	try { const r = await withBusy(() => api('/api/travel-restore', { password: pw })); $('#travelDialog').close(); toast('Restored ' + r.restored + ' vault' + (r.restored === 1 ? '' : 's') + '.'); refresh(); }
	catch (e) { travelShow('#travelRestoreResult', 'bad', esc(e.message)); }
});
// Enter in the restore field must trigger Restore. Its button is type="button", and the form's only submit button
// lives in the (hidden) enable panel, so without this an implicit submit would misfire the enable path into a hidden
// result element. preventDefault stops that; the keyboard restore path now matches the enable path.
if ($('#travelRestorePassword')) $('#travelRestorePassword').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); $('#travelRestoreBtn').click(); } });

// ---- Emergency / inheritance access (dead-man's switch) ----
async function openEmergency(preselectVaultPath) {
	emPreselectVault = preselectVaultPath || null; // applied once by renderEmergencyStatus, so it survives the first-time enroll
	$('#emEnrollResult').hidden = true; $('#emManageResult').hidden = true; $('#emKeyOut').hidden = true;
	$('#emContactKey').value = ''; $('#emContactLabel').value = ''; $('#emArmPassword').value = '';
	if ($('#emAddKey')) $('#emAddKey').value = ''; if ($('#emAddLabel')) $('#emAddLabel').value = ''; if ($('#emAddKeyOut')) $('#emAddKeyOut').hidden = true;
	// Start each open from a clean, valid state so a stale (now past) date or unsent trustees never linger.
	if ($('#emArmMode')) $('#emArmMode').value = 'inactivity';
	if ($('#emArmDate')) $('#emArmDate').value = '';
	if ($('#emArmDateEcho')) $('#emArmDateEcho').hidden = true;
	if ($('#emBsTrustees')) $('#emBsTrustees').value = ''; if ($('#emBsK')) $('#emBsK').value = '2'; if ($('#emBsResult')) $('#emBsResult').hidden = true;
	let s = { enrolled: false };
	try { s = await api('/api/emergency-status', {}); } catch (_) {}
	$('#emergencyEnroll').hidden = !!s.enrolled; $('#emergencyManage').hidden = !s.enrolled;
	if (s.enrolled) renderEmergencyStatus(s); // applies emPreselectVault; when NOT enrolled, the enroll step runs first and its handler renders (and pre-selects) afterward
	$('#emergencyDialog').showModal();
}
let emContacts = [];
let emPreselectVault = null; // a vault to pre-select in the "Route a vault" picker, carried from a vault's More menu through the first-time enroll
function renderEmergencyStatus(s) {
	emContacts = s.contacts || [];
	const phase = s.phase === 'released' ? '<strong>RELEASED</strong> on ' + esc(localTime(s.releasedAt)) + ' — check in to withdraw it'
		: s.phase === 'grace' ? '<strong>in the grace period</strong> — check in now to stop the release'
		: 'active — about ' + s.daysUntilRelease + ' day(s) of no check-in until release';
	showResult($('#emStatus'), s.phase === 'released' || s.phase === 'grace' ? 'bad' : 'ok',
		esc(String(emContacts.length)) + ' beneficiar' + (emContacts.length === 1 ? 'y' : 'ies') + '. Check in every ' + s.inactivityDays + ' days (+' + s.graceDays + ' day grace). Status: ' + phase + '.');
	// The beneficiaries list: each with the vaults routed to them and a Remove button.
	const list = $('#emContactsList');
	if (list) {
		const fmtLocal = (iso) => { try { return new Date(iso).toLocaleString(); } catch (_) { return ''; } };
		list.innerHTML = emContacts.length ? emContacts.map(c => {
			const vaults = (s.armed || []).filter(a => a.contactId === c.id).map(a => esc(a.name) + (a.mode === 'date' && a.opensAt ? ' <span class="fine">(unlocks ' + esc(fmtLocal(a.opensAt)) + ')</span>' : '')).join(', ') || 'no vaults yet';
			return '<div class="em-contact"><span class="nm" dir="auto"><strong>' + esc(c.label) + '</strong> — ' + vaults + '</span> <button type="button" class="link-btn danger" data-act="em-remove-contact" data-id="' + esc(c.id) + '" data-label="' + esc(c.label) + '">Remove</button></div>';
		}).join('') : '<div class="muted">None yet.</div>';
	}
	// Fill the vault picker with valid, unmounted vaults, and the beneficiary picker with the enrolled contacts.
	const sel = $('#emArmVault'); const prev = sel.value; const vaults = ((lastState && lastState.vaults) || []).filter(v => v.valid && !v.mounted);
	sel.innerHTML = vaults.length ? vaults.map(v => '<option value="' + esc(v.path) + '">' + esc(v.name || v.path) + '</option>').join('') : '<option value="">No closed vaults to protect</option>';
	// Keep the picker on the right vault across a refresh. A vault carried from its More menu (emPreselectVault) wins —
	// including after the first-time enroll — otherwise the current selection is preserved, so clicking Check in, Add,
	// or Set backstop never silently snaps the picker to a different vault (which could route the wrong one).
	const has = (val) => val && Array.from(sel.options).some(o => o.value === val);
	const want = has(emPreselectVault) ? emPreselectVault : (has(prev) ? prev : '');
	if (want) sel.value = want;
	emPreselectVault = null; // consumed
	const csel = $('#emArmContact');
	if (csel) csel.innerHTML = emContacts.length ? emContacts.map(c => '<option value="' + esc(c.id) + '">' + esc(c.label) + '</option>').join('') : '<option value="">Add a beneficiary first</option>';
	if (typeof emUpdateArmMode === 'function') emUpdateArmMode(); // set the unlock-date field's initial visibility/default
	const bsEl = $('#emBackstopStatus');
	if (bsEl) bsEl.textContent = s.backstop
		? ('Backstop on: any ' + s.backstop.k + ' of ' + s.backstop.n + ' trustees can recover access if the time-beacon is ever unreachable.')
		: 'Backstop off (optional).';
}
if ($('#emergencyBtn')) $('#emergencyBtn').addEventListener('click', () => openEmergency());
if ($('#emGenKey')) $('#emGenKey').addEventListener('click', async () => {
	try {
		const kp = await api('/api/emergency-keypair', {});
		$('#emContactKey').value = kp.publicKey; // convenience: the owner can generate on the contact's behalf
		showResult($('#emKeyOut'), 'ok', 'Give your contact BOTH of these; they keep the private key secret. The public key is filled in above.<br><br><strong>Public key:</strong><br><code class="break-all">' + esc(kp.publicKey) + '</code><br><br><strong>Private key (secret):</strong><br><code class="break-all">' + esc(kp.privateKey) + '</code>');
	} catch (e) { showResult($('#emKeyOut'), 'bad', esc(e.message)); }
});
onDialogSubmit('#emergencyForm', async () => {
	if (!$('#emergencyEnroll').hidden) {
		const contactPubKey = $('#emContactKey').value.trim();
		if (!contactPubKey) return showResult($('#emEnrollResult'), 'bad', 'Paste your contact\'s public key (or generate a keypair for them).');
		try {
			const r = await withBusy(() => api('/api/emergency-enroll', { contactPubKey, contactLabel: $('#emContactLabel').value.trim(), inactivityDays: Number($('#emInactive').value) || 30, graceDays: Number($('#emGrace').value) || 14 }));
			const s = await api('/api/emergency-status', {});
			$('#emergencyEnroll').hidden = true; $('#emergencyManage').hidden = false; renderEmergencyStatus(s);
			// The button that had focus (the now-hidden enroll "Set up") is gone, so move focus into the revealed manage
			// view rather than letting it fall to <body> — a keyboard or screen-reader user keeps their place in the dialog.
			try { const f = $('#emArmVault'); if (f) f.focus(); } catch (_) {}
			if (r && r.rearmNeeded) toast('Contact changed — ' + r.rearmNeeded + ' armed vault' + (r.rearmNeeded === 1 ? ' was' : 's were') + ' unarmed. Re-arm each one for the new contact.', true);
		} catch (e) { showResult($('#emEnrollResult'), 'bad', esc(e.message)); }
		return;
	}
	// Manage view: send an implicit submit (Enter in a field) to the primary "Route this vault" action — but ONLY when
	// the focus is in one of the arm fields, so pressing Enter inside the recovery-backstop or add-beneficiary
	// sub-sections never fires the arm by surprise. Without this branch, Enter in the manage view did nothing at all.
	if (!$('#emergencyManage').hidden) {
		const armFields = ['emArmVault', 'emArmContact', 'emArmMode', 'emArmDate', 'emArmPassword'];
		const active = document.activeElement;
		if (active && armFields.includes(active.id) && $('#emArmBtn')) $('#emArmBtn').click();
	}
});
// A local Date -> the value a <input type="datetime-local"> expects (local wall-clock, no zone). Reuses pad2.
function toLocalDatetimeValue(d) { return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + 'T' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }
// Show the release-date field only for the "date" mode, and default it to a month out with a floor of now (so a past
// moment can't be picked). The input is captured in the browser's LOCAL time and converted to an absolute instant on
// submit; the echo confirms the resolved moment so there is never an off-by-a-timezone surprise.
function emUpdateArmMode() {
	const mode = ($('#emArmMode') && $('#emArmMode').value) || 'inactivity';
	const field = $('#emArmDateField'), input = $('#emArmDate'), echo = $('#emArmDateEcho');
	if (!field || !input) return;
	field.hidden = mode !== 'date';
	if (mode === 'date') {
		input.min = toLocalDatetimeValue(new Date(Date.now() + 60000));
		if (!input.value) input.value = toLocalDatetimeValue(new Date(Date.now() + 30 * 86400000));
		emUpdateArmDateEcho();
	} else if (echo) { echo.hidden = true; }
}
function emUpdateArmDateEcho() {
	const input = $('#emArmDate'), echo = $('#emArmDateEcho'); if (!input || !echo) return;
	const t = input.value ? new Date(input.value).getTime() : NaN;
	if (!Number.isFinite(t)) { echo.hidden = true; return; }
	echo.hidden = false;
	echo.className = 'fine' + (t <= Date.now() ? ' bad-text' : '');
	echo.textContent = t <= Date.now() ? 'That moment is in the past — pick a future date.' : 'Unlocks ' + new Date(t).toLocaleString() + ' (your time). It cannot be opened before then, by anyone.';
}
if ($('#emArmMode')) $('#emArmMode').addEventListener('change', emUpdateArmMode);
if ($('#emArmDate')) $('#emArmDate').addEventListener('input', emUpdateArmDateEcho);
if ($('#emArmBtn')) $('#emArmBtn').addEventListener('click', guarded(async () => {
	const path = $('#emArmVault').value, password = $('#emArmPassword').value;
	const contactId = ($('#emArmContact') && $('#emArmContact').value) || '';
	if (!path) return showResult($('#emManageResult'), 'bad', 'There is no closed vault to protect. Close a vault first.');
	if (!contactId) return showResult($('#emManageResult'), 'bad', 'Add a beneficiary first, then choose who should receive this vault.');
	if (!password) return showResult($('#emManageResult'), 'bad', 'Enter the vault password.');
	// A scheduled-unlock date is captured in local time, validated as a real future moment, and sent as an absolute
	// instant (ms). The server validates it again before turning it into a beacon round, so a bad value cannot slip
	// through from any client.
	const mode = ($('#emArmMode') && $('#emArmMode').value) || 'inactivity';
	const extra = {};
	if (mode === 'date') {
		const v = $('#emArmDate').value;
		const dateMs = v ? new Date(v).getTime() : NaN;
		if (!Number.isFinite(dateMs)) return showResult($('#emManageResult'), 'bad', 'Choose a valid unlock date and time.');
		if (dateMs <= Date.now()) return showResult($('#emManageResult'), 'bad', 'The unlock date must be in the future.');
		extra.mode = 'date'; extra.dateMs = dateMs;
	}
	try {
		const r = await withBusy(() => api('/api/emergency-arm', { path, password, contactId, ...extra }));
		$('#emArmPassword').value = '';
		const s = await api('/api/emergency-status', {}); renderEmergencyStatus(s);
		const when = r.mode === 'date' ? ' It unlocks ' + new Date(r.opensAt).toLocaleString() + ', and cannot be opened before then.' : '';
		showResult($('#emManageResult'), 'ok', 'Routed. Its read access is sealed to ' + esc(r.contactLabel) + '.' + esc(when));
	}
	catch (e) { showResult($('#emManageResult'), 'bad', esc(e.message)); }
}));
// Generate a keypair for an additional beneficiary (in the manage view's Add section).
if ($('#emGenKey2')) $('#emGenKey2').addEventListener('click', async () => {
	try { const kp = await api('/api/emergency-keypair', {}); $('#emAddKey').value = kp.publicKey; showResult($('#emAddKeyOut'), 'ok', 'Give this beneficiary BOTH keys; they keep the private key secret. The public key is filled in above.<br><br><strong>Public key:</strong><br><code class="break-all">' + esc(kp.publicKey) + '</code><br><br><strong>Private key (secret):</strong><br><code class="break-all">' + esc(kp.privateKey) + '</code>'); }
	catch (e) { showResult($('#emAddKeyOut'), 'bad', esc(e.message)); }
});
if ($('#emAddBtn')) $('#emAddBtn').addEventListener('click', guarded(async () => {
	const pubKey = $('#emAddKey').value.trim(); if (!pubKey) return showResult($('#emManageResult'), 'bad', 'Paste the beneficiary\'s public key (or generate a keypair for them).');
	try { await withBusy(() => api('/api/emergency-add-contact', { pubKey, label: $('#emAddLabel').value.trim() })); $('#emAddKey').value = ''; $('#emAddLabel').value = ''; $('#emAddKeyOut').hidden = true; const s = await api('/api/emergency-status', {}); renderEmergencyStatus(s); showResult($('#emManageResult'), 'ok', 'Beneficiary added. Choose them when you route a vault.'); }
	catch (e) { showResult($('#emManageResult'), 'bad', esc(e.message)); }
}));
// Remove a beneficiary (delegated, since the list is re-rendered). Confirms, since it drops their sealed grants.
document.addEventListener('click', async (ev) => {
	const btn = ev.target.closest('[data-act="em-remove-contact"]'); if (!btn) return;
	if (!(await uiConfirm({ title: 'Remove beneficiary', message: 'Remove "' + btn.dataset.label + '"? Any vaults routed to them are unrouted (their sealed access could never be opened by anyone else anyway). This does not affect access already released or copied — rotate a vault\'s keys for that.', confirmLabel: 'Remove', danger: true }))) return;
	try { await withBusy(() => api('/api/emergency-remove-contact', { contactId: btn.dataset.id })); const s = await api('/api/emergency-status', {}); renderEmergencyStatus(s); showResult($('#emManageResult'), 'ok', 'Beneficiary removed.'); }
	catch (e) { showResult($('#emManageResult'), 'bad', esc(e.message)); }
});
if ($('#emCheckinBtn')) $('#emCheckinBtn').addEventListener('click', async () => {
	try { await api('/api/emergency-checkin', {}); const s = await api('/api/emergency-status', {}); renderEmergencyStatus(s); showResult($('#emManageResult'), 'ok', 'Checked in — the timer is reset.'); }
	catch (e) { showResult($('#emManageResult'), 'bad', esc(e.message)); }
});
if ($('#emDisarmBtn')) $('#emDisarmBtn').addEventListener('click', async () => {
	if (!(await uiConfirm({ title: 'Turn off emergency access', message: 'Turn off emergency access? To be certain a released or copied sealed blob can never open a vault, also rotate that vault\'s keys.', confirmLabel: 'Turn off', danger: true }))) return;
	try { await api('/api/emergency-disarm', {}); $('#emergencyDialog').close(); toast('Emergency access turned off.'); }
	catch (e) { showResult($('#emManageResult'), 'bad', esc(e.message)); }
});
// Optional recovery backstop: parse "Label = public key" lines into trustees, and set/clear a k-of-n quorum.
function parseTrusteeLines(text) {
	return String(text || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean).map((l, i) => {
		const eq = l.indexOf('=');
		return eq >= 0 ? { label: l.slice(0, eq).trim() || ('Trustee ' + (i + 1)), pub: l.slice(eq + 1).trim() } : { label: 'Trustee ' + (i + 1), pub: l };
	}).filter(t => t.pub);
}
if ($('#emBsSetBtn')) $('#emBsSetBtn').addEventListener('click', async () => {
	const trustees = parseTrusteeLines($('#emBsTrustees').value);
	const k = Number($('#emBsK').value) || 0;
	if (trustees.length < 2) return showResult($('#emBsResult'), 'bad', 'Enter at least two trustees, one per line, as "Label = public key".');
	if (!(k >= 2 && k <= trustees.length)) return showResult($('#emBsResult'), 'bad', 'The number needed must be between 2 and ' + trustees.length + '.');
	try { const r = await withBusy(() => api('/api/emergency-backstop-set', { trustees, k })); $('#emBsTrustees').value = ''; const s = await api('/api/emergency-status', {}); renderEmergencyStatus(s); showResult($('#emBsResult'), 'ok', 'Backstop set: any ' + esc(String(r.k)) + ' of ' + esc(String(r.n)) + ' trustees can recover access. Re-route a vault to apply it.'); }
	catch (e) { showResult($('#emBsResult'), 'bad', esc(e.message)); }
});
if ($('#emBsOffBtn')) $('#emBsOffBtn').addEventListener('click', async () => {
	if (!(await uiConfirm({ title: 'Turn off recovery backstop', message: 'Turn off the recovery backstop? Vaults already routed keep the backstop they were sealed with — re-route them to drop it.', confirmLabel: 'Turn off', danger: true }))) return;
	try { await api('/api/emergency-backstop-clear', {}); const s = await api('/api/emergency-status', {}); renderEmergencyStatus(s); showResult($('#emBsResult'), 'ok', 'Backstop turned off.'); }
	catch (e) { showResult($('#emBsResult'), 'bad', esc(e.message)); }
});

$('#decoyBtn').addEventListener('click', () => {
	const body = $('#decoyBody');
	$('#decoyResult').hidden = true;
	const vaults = (lastState && lastState.vaults) || [];
	const opts = vaults.map(v => '<option value="' + esc(v.path) + '">' + esc(v.name || v.path) + '</option>').join('');
	body.innerHTML =
		'<p class="hint">Pair a vault with a separate <strong>decoy</strong> vault. Opening the real vault with the <em>decoy vault\'s</em> own password then opens the decoy instead, so a forced unlock reveals only the decoy. Nothing marks a vault as protected.</p>'
		+ '<p class="share-key-caution">Read this first. This hides a vault\'s <em>contents</em> under a one-time compelled unlock. It does <em>not</em> hide:</p>'
		+ '<ul class="share-key-caution tight-list">'
			+ '<li>that the vault exists — its name stays in your list;</li>'
			+ '<li>that encrypted data exists, or your vault folders, file sizes, timestamps, backups, or OS indexes.</li>'
		+ '</ul>'
		+ '<details class="advanced"><summary>How it works, and its limits</summary>'
			+ '<p class="hint">The decoy is a real, separate vault, so give it believable contents. The trigger is the decoy vault\'s password as it is now — if you later change or rotate that password, re-pair so it matches. Someone who can watch your disk over time may still infer a hidden pairing, and in some places revealing a decoy can carry legal risk. Expert-only.</p>'
		+ '</details>'
		+ (vaults.length < 2 ? '<p class="hint">You need at least two vaults — one to protect and one to use as the decoy — before you can pair them.</p>' : '')
		+ '<label class="field"><span>Protect this vault</span><select id="decoyReal">' + opts + '</select></label>'
		+ '<label class="field"><span>Open this decoy instead</span><select id="decoyDecoy">' + opts + '</select></label>'
		+ decoyPwField('decoyPw', 'The decoy vault\'s password (this becomes the trigger)')
		+ decoyPwField('decoyMgr', 'Set a manager password (used only to manage decoys)', 'If you already have decoys, enter the same manager password you set before.')
		+ '<label class="checkfield"><input type="checkbox" id="decoyAck"> <span>I understand what this does and does not protect.</span></label>'
		+ '<details class="advanced mt-3"><summary>Manage existing pairings</summary>'
			+ '<p class="hint">Enter your manager password to reveal your pairings, then remove any you no longer want.</p>'
			+ decoyPwField('decoyMgrShow', 'Manager password (to view or remove pairings)')
			+ '<div class="my-1"><button type="button" id="decoyShowBtn" class="ghost-btn">Show pairings</button></div>'
			+ '<div id="decoyMappings"></div>'
		+ '</details>';
	$('#decoyShowBtn').addEventListener('click', decoyShowPairings);
	$('#decoyPrimary').disabled = vaults.length < 2; // can't pair without at least a real and a decoy vault
	$('#decoyDialog').showModal();
});
async function decoyShowPairings() {
	const managerPassword = $('#decoyMgrShow').value;
	if (!managerPassword) return;
	try {
		const { mappings } = await api('/api/decoy-list', { managerPassword });
		const el = $('#decoyMappings');
		const name = (p) => { const v = ((lastState && lastState.vaults) || []).find(x => x.path === p); return esc(v ? (v.name || p) : p); };
		if (!mappings.length) { el.innerHTML = '<p class="hint">No pairings yet.</p>'; return; }
		// A pairing can silently go stale (a vault moved or replaced, or the decoy's password changed) — its duress
		// redirect would then no longer trigger. The warning shows ONLY here, in this manager-password view, so it
		// never leaks that a pairing exists to anyone who has only a decoy password.
		el.innerHTML = mappings.map(m => '<div class="decoy-map">'
			+ '<div class="row-between"><span>' + name(m.realVault) + ' → decoy: ' + name(m.decoyVault) + '</span>'
			+ '<button type="button" class="ghost-btn danger" data-decoy-remove="' + esc(m.realVault) + '">Remove</button></div>'
			+ (m.warning ? '<div class="decoy-stale">⚠ ' + esc(m.warning) + '</div>' : '')
			+ '</div>').join('');
		el.querySelectorAll('[data-decoy-remove]').forEach(b => b.addEventListener('click', () => decoyRemovePairing(b.getAttribute('data-decoy-remove'), managerPassword)));
	} catch (e) { showResult($('#decoyResult'), 'bad', esc(e.message)); }
}
async function decoyRemovePairing(realVault, managerPassword) {
	// Removing a decoy pairing weakens this vault's duress protection, so confirm first — a consequential change,
	// not a one-click action.
	const okd = await uiConfirm({ title: 'Remove decoy pairing', message: 'Remove the decoy pairing for this vault? Its duress (decoy) protection will no longer apply until you pair one again.', confirmLabel: 'Remove pairing', danger: true });
	if (!okd) return;
	try { await withBusy(() => api('/api/decoy-remove', { realVault, managerPassword })); showResult($('#decoyResult'), 'ok', 'Pairing removed.'); decoyShowPairings(); refresh(); }
	catch (e) { showResult($('#decoyResult'), 'bad', esc(e.message)); }
}
onDialogSubmit('#decoyForm', async () => {
	if (!$('#decoyAck') || !$('#decoyAck').checked) return showResult($('#decoyResult'), 'bad', 'Please confirm you understand the limits first.');
	const realVault = ($('#decoyReal') || {}).value, decoyVault = ($('#decoyDecoy') || {}).value;
	const decoyPassword = $('#decoyPw').value, managerPassword = $('#decoyMgr').value;
	if (!realVault || !decoyVault) return showResult($('#decoyResult'), 'bad', 'Choose the vault to protect and a decoy vault.');
	if (realVault === decoyVault) return showResult($('#decoyResult'), 'bad', 'The decoy must be a different vault from the one you are protecting.');
	if (!decoyPassword || !managerPassword) return showResult($('#decoyResult'), 'bad', 'Enter the decoy vault’s password and a manager password.');
	try {
		await withBusy(() => api('/api/decoy-set', { realVault, decoyVault, decoyPassword, managerPassword }));
		// Clear the sensitive fields so the decoy and manager passwords do not linger on screen after pairing.
		$('#decoyPw').value = ''; $('#decoyMgr').value = ''; $('#decoyAck').checked = false;
		showResult($('#decoyResult'), 'ok', 'Paired. Opening the protected vault with the decoy password now opens the decoy.');
		refresh();
	} catch (e) { showResult($('#decoyResult'), 'bad', esc(e.message)); }
});

// Panic lock: unmount every mounted vault now (each is flushed first; any with a file open is
// left mounted and reported).
// Lock (unmount) every mounted vault. Each is flushed first, and unmounting evicts its keys from memory, so this
// is also the "panic" action. Shared by the button (which confirms) and the panic hotkey (which does not).
async function doLockAll() {
	const r = await withBusy(() => api('/api/lock-all', {}));
	toast(r.total === 0 ? 'No vaults were mounted' : 'Locked ' + r.locked + ' of ' + r.total + (r.busy ? ' — ' + r.busy + ' still in use' : ''), !!r.busy);
	refresh();
	return r;
}
$('#lockAllBtn').addEventListener('click', async () => {
	if (!(await uiConfirm({ title: 'Lock all', message: 'Lock every open vault now? Each is flushed first; a vault with a file still open stays unlocked.', confirmLabel: 'Lock all', danger: true }))) return;
	try { await doLockAll(); } catch (e) { toast(e.message, true); }
});
// Panic hotkey: Ctrl/Cmd + Shift + L locks everything INSTANTLY, with no confirmation — the point of a panic key
// is to slam the vault shut fast. It closes anything on screen (dialogs and menus) so a shoulder-surfer sees nothing,
// wipes clipboard and on-screen residue (a just-copied password, revealed names), then unmounts every vault (each
// flushed first; a vault with an open file is left mounted rather than risking data loss, exactly like Lock all).
// Cross-platform (metaKey on macOS, ctrlKey elsewhere) and layout-independent (ev.code). It never fires while typing a
// plain key, since it requires the modifier combo.
async function panicLock() {
	try { document.querySelectorAll('dialog[open]').forEach((d) => { try { d.close(); } catch (_) {} }); } catch (_) {}
	try { document.querySelectorAll('.color-pop:not([hidden])').forEach((p) => { p.hidden = true; }); } catch (_) {} // close any open card popover too
	// Amnesic: also wipe on-screen and clipboard residue, so a panic leaves nothing decrypted behind either. Clearing the
	// clipboard matters most — a password or a secure-note field copied a moment ago would otherwise still be pasteable.
	// Re-blur any revealed cards so names and paths are hidden again. Both are best-effort (a browser may refuse a
	// clipboard write) and never block the lock, which is the urgent part.
	try { if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText('').catch(() => {}); } catch (_) {}
	try { lastCopied = null; } catch (_) {}
	try { reHidePrivacy(); } catch (_) {}
	toast('Panic lock — locking every vault…');
	try { await doLockAll(); } catch (e) { toast(e.message, true); }
}
document.addEventListener('keydown', (ev) => {
	if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && (ev.code === 'KeyL' || (ev.key || '').toLowerCase() === 'l')) { ev.preventDefault(); panicLock(); }
});

// Undercover disguise: Ctrl/Cmd + Shift + H drops a full-screen innocuous cover (a dim idle clock, no branding) over the
// whole app so a passer-by sees nothing, and locks every vault first via the same panic path — so the disguise is not
// just cosmetic: the keys are already out of memory before the cover is even visible. The same combo toggles it back off,
// which reveals only the locked app. The browser tab title is swapped to a neutral word while it is up and restored after.
// Cross-platform (metaKey on macOS, ctrlKey elsewhere) and layout-independent (ev.code). Best-effort and never throws.
let undercoverTimer = null;
let undercoverPrevTitle = null;
function ucPad(n) { return (n < 10 ? '0' : '') + n; }
function undercoverTick() {
	const el = $('#ucClock'); if (!el) return;
	const d = new Date();
	el.textContent = ucPad(d.getHours()) + ':' + ucPad(d.getMinutes());
}
function undercoverOn() {
	if (undercoverActive) return;
	undercoverActive = true;
	// Lock and wipe first (same amnesic panic path), so nothing decrypted survives behind the cover. Fire-and-forget:
	// showing the cover must not wait on the network, and the toast it would raise is suppressed while undercover is up.
	try { panicLock(); } catch (_) {}
	try { hideToast(); } catch (_) {}
	const el = $('#undercover');
	if (el) { el.hidden = false; el.setAttribute('aria-hidden', 'false'); }
	undercoverTick();
	try { clearInterval(undercoverTimer); } catch (_) {}
	undercoverTimer = setInterval(undercoverTick, 15000); // HH:MM only, so a slow tick is plenty and stays off the hot path
	try { undercoverPrevTitle = document.title; document.title = 'Untitled'; } catch (_) {}
}
function undercoverOff() {
	if (!undercoverActive) return;
	undercoverActive = false;
	try { clearInterval(undercoverTimer); } catch (_) {} undercoverTimer = null;
	const el = $('#undercover');
	if (el) { el.hidden = true; el.setAttribute('aria-hidden', 'true'); }
	try { if (undercoverPrevTitle != null) document.title = undercoverPrevTitle; } catch (_) {}
	undercoverPrevTitle = null;
}
function undercoverToggle() { if (undercoverActive) undercoverOff(); else undercoverOn(); }
document.addEventListener('keydown', (ev) => {
	if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && (ev.code === 'KeyH' || (ev.key || '').toLowerCase() === 'h')) { ev.preventDefault(); undercoverToggle(); }
});

// Repair: a manual self-heal. Releases stale (crashed) mounts and cleans up leftovers,
// then refreshes the list. Safe to run anytime — it only touches mounts whose engine is gone.
$('#repairBtn').addEventListener('click', async () => {
	const okd = await uiConfirm({
		title: 'Repair',
		message: 'Release any stale (crashed) mounts and clean up leftover files? Vaults that are still working are left untouched.',
		confirmLabel: 'Repair'
	});
	if (!okd) return;
	try { await withBusy(() => api('/api/repair', {})); toast('Repair complete'); refresh(); }
	catch (e) { toast(e.message, true); }
});

// ---- Settings dialog ----
// It gathers the persistent preferences and the advanced/maintenance actions that used to crowd the vault bar. Most
// controls (auto-lock, lock-on-sleep, auto-timestamp, sync limit) keep their existing IDs and change handlers, so
// they need no new code — the live poll keeps them current whether the dialog is open or not. Only start-at-login is
// not part of the poll, so its toggle is read on demand each time the dialog opens.
async function autostartSyncToggle() {
	const t = $('#autostartToggle'); if (!t) return;
	const note = $('#autostartState');
	t.disabled = true;
	try {
		const s = await api('/api/autostart-status', {});
		t.checked = !!(s.supported && s.installed); t.disabled = !s.supported;
		// The note combines two INDEPENDENT facts: whether start-at-login is set to expose on the network (s.bind — this
		// applies at the NEXT launch), and whether the LIVE interface is actually reachable right now (lastState.exposed).
		// They can disagree, because enabling "my other devices" does not re-bind the already-running listener — so report
		// the running reality, not just the saved setting, or a freshly enabled option looks like it already took effect
		// (which is exactly what made an enabled setting seem broken when a phone still couldn't connect).
		if (note) {
			const configuredNet = !!(s.installed && s.bind);
			const liveNet = !!(lastState && lastState.exposed);
			let msg = '';
			if (configuredNet && liveNet) msg = 'Reachable from your other devices now, and every time ' + APP_NAME + ' starts.';
			else if (configuredNet && !liveNet) msg = 'Saved — reachable from your other devices the next time ' + APP_NAME + ' starts. Right now it is reachable on this computer only, so quit and reopen ' + APP_NAME + ' to connect a phone immediately.';
			else if (!configuredNet && liveNet) msg = 'Reachable from your other devices right now, but only until you quit — start-at-login would reopen it on this computer only. Turn it on with “my other devices” to keep it reachable.';
			note.hidden = !msg; if (msg) note.textContent = msg;
		}
	}
	catch (_) { t.disabled = false; } // leave the toggle as-is on a read error rather than misreport
}
// ---- Run a relay hub (start/stop the hub on this machine; show a one-paste invite code + QR) ----
// The invite code is built HERE in the browser from the host you type + the running hub's token, so it updates live
// and matches the CLI's makeRelayCode byte-for-byte (same shape). Base64 is UTF-8-safe and cross-browser.
let relayHubToken = ''; // the running hub's token (from the server)
let relayHubPort = 7443; // the running hub's control port (from the server)
function encodeRelayCode(host, token) {
	const json = JSON.stringify({ v: 1, t: 'relay', host: String(host || ''), token: String(token || '') });
	try { return btoa(unescape(encodeURIComponent(json))); } catch (_) { return ''; }
}
function relayHubMsg(kind, text) { const m = $('#relayHubMsg'); if (!m) return; if (!text) { m.hidden = true; m.textContent = ''; return; } m.hidden = false; m.className = 'tamper-result ' + (kind || ''); m.setAttribute('aria-live', 'polite'); m.textContent = text; } // textContent (not innerHTML) — the message is set safely regardless of source
function refreshRelayInvite() {
	const host = (($('#relayHubHost') && $('#relayHubHost').value) || '').trim();
	const hasHost = !!host && !!relayHubToken;
	if ($('#relayHubInviteBlock')) $('#relayHubInviteBlock').hidden = !hasHost;
	if ($('#relayHubNoHost')) $('#relayHubNoHost').hidden = hasHost;
	if (!hasHost) return;
	const hostPort = host.includes(':') ? host : host + ':' + relayHubPort;
	const code = encodeRelayCode(hostPort, relayHubToken);
	if ($('#relayHubCode')) $('#relayHubCode').value = code;
	if ($('#relayHubQr')) renderQr($('#relayHubQr'), code);
}
function renderRelayHub(info) {
	const running = !!(info && info.running);
	if ($('#relayHubIdle')) $('#relayHubIdle').hidden = running;
	if ($('#relayHubRunning')) $('#relayHubRunning').hidden = !running;
	if (running) {
		relayHubToken = info.token || '';
		relayHubPort = info.controlPort || 7443;
		if ($('#relayHubPort')) $('#relayHubPort').textContent = String(info.controlPort || '');
		if ($('#relayHubRange')) $('#relayHubRange').textContent = (info.portRange || []).join('–');
		if ($('#relayHubToken')) { $('#relayHubToken').textContent = info.token || ''; applySecretAx($('#relayHubToken'), VS.SECRET_AX.COPY); } // SEC-17: copy-only secret — keep out of the a11y tree
		refreshRelayInvite();
	} else { relayHubToken = ''; }
}
async function openRelayHub() {
	relayHubMsg('', ''); renderRelayHub({ running: false });
	$('#relayHubDialog').showModal();
	try { renderRelayHub(await api('/api/relay-hub-status', {})); } catch (e) { relayHubMsg('bad', e.message); }
}
if ($('#relayHubBtn')) $('#relayHubBtn').addEventListener('click', openRelayHub);
if ($('#relayHubHost')) $('#relayHubHost').addEventListener('input', refreshRelayInvite);
if ($('#relayHubStart')) $('#relayHubStart').addEventListener('click', guarded(async () => {
	relayHubMsg('', 'Starting the relay hub…');
	try { renderRelayHub(await api('/api/relay-hub-start', {})); relayHubMsg('ok', 'The hub is running. Open its ports in this machine’s firewall, then share the invite code.'); }
	catch (e) { relayHubMsg('bad', e.message); }
}));
if ($('#relayHubStop')) $('#relayHubStop').addEventListener('click', guarded(async () => {
	try { renderRelayHub(await api('/api/relay-hub-stop', {})); relayHubMsg('', ''); } catch (e) { relayHubMsg('bad', e.message); }
}));
if ($('#relayHubCopy')) $('#relayHubCopy').addEventListener('click', async () => {
	const code = $('#relayHubCode') && $('#relayHubCode').value; if (!code) return;
	try { await navigator.clipboard.writeText(code); toast('Copied'); } catch (_) { try { $('#relayHubCode').select(); } catch (_2) {} }
});

// ---- Storage node: offer this machine as encrypted off-site storage for other people ----
function storeNodeMsg(kind, text) { const m = $('#storeNodeMsg'); if (!m) return; if (!text) { m.hidden = true; m.textContent = ''; return; } m.hidden = false; m.className = 'tamper-result ' + (kind || ''); m.setAttribute('aria-live', 'polite'); m.textContent = text; }
function renderStoreNode(info) {
	const running = !!(info && info.serving);
	if ($('#storeNodeIdle')) $('#storeNodeIdle').hidden = running;
	if ($('#storeNodeRunning')) $('#storeNodeRunning').hidden = !running;
	if (running) {
		const bindMap = { lan: 'This network', wan: 'This network + the internet', relay: 'A relay hub' };
		if ($('#storeNodeBindLabel')) $('#storeNodeBindLabel').textContent = (bindMap[info.bind] || info.bind || '—') + (info.secure ? ' (encrypted)' : '');
		if ($('#storeNodeUsage')) $('#storeNodeUsage').textContent = fmtBytes(info.bytes || 0) + ' across ' + (info.slots || 0) + ' ' + (info.slots === 1 ? 'person' : 'people');
	}
	if ($('#storeNodeQuota') && document.activeElement !== $('#storeNodeQuota')) $('#storeNodeQuota').value = String((info && info.quotaMB) || 0);
}
function renderStoreSlots(slots) {
	const el = $('#storeNodeSlots'); if (!el) return;
	if (!slots || !slots.length) { el.innerHTML = '<div class="muted">No one is using your storage yet — invite someone above.</div>'; return; }
	el.innerHTML = slots.map((s) => '<div class="dev-row"><div class="dev-main"><div class="dev-label">' + esc(s.label || 'Unnamed') + '</div><div class="dev-sub">' + esc(fmtBytes(s.bytes || 0)) + (s.createdAt ? ' · since ' + esc(new Date(s.createdAt).toLocaleDateString()) : '') + '</div></div><button type="button" class="ghost-btn danger" data-store-remove="' + esc(s.slot) + '" aria-label="Remove ' + esc(s.label || 'this person') + '">Remove</button></div>').join('');
}
async function refreshStoreSlots() { try { renderStoreSlots((await api('/api/store-slots', {})).slots); } catch (_) {} }
async function openStoreNode() {
	storeNodeMsg('', ''); if ($('#storeNodeInviteBlock')) $('#storeNodeInviteBlock').hidden = true;
	renderStoreNode({ serving: false });
	$('#storeNodeDialog').showModal();
	try { renderStoreNode(await api('/api/store-status', {})); await refreshStoreSlots(); } catch (e) { storeNodeMsg('bad', e.message); }
}
if ($('#storeNodeBtn')) $('#storeNodeBtn').addEventListener('click', openStoreNode);
// Shared start-up state for the storage node, mirroring the serve dialog: while starting, hide the plain Close and
// show a "Cancel start" so closing can never silently leave it starting in the background.
let storeNodeStarting = false, storeNodeCanceled = false, storeNodeStopPoll = null;
function setStoreNodeStarting(on) {
	storeNodeStarting = on;
	const c = $('#storeNodeClose'), x = $('#storeNodeCancel');
	if (c) c.hidden = on;               // hide the plain Close while starting
	if (x) x.hidden = !on;              // show "Cancel start" while starting
	if (on) { const g = $('#storeNodeStart'); if (g) g.hidden = true; } // on END, renderStoreNode's idle/running sections own the Start/Stop state
}
if ($('#storeNodeStart')) $('#storeNodeStart').addEventListener('click', guarded(async () => {
	storeNodeMsg('', 'Starting the storage node…');
	// Poll for live start-up progress (Tor bootstrap, a router-port map, hub registration) so the storage node shows
	// what is happening too, exactly like the vault serve dialog. The poll stops the moment the start settles.
	storeNodeCanceled = false;
	let storePolling = true; storeNodeStopPoll = () => { storePolling = false; };
	const pollStore = async () => {
		while (storePolling) {
			await new Promise((r) => setTimeout(r, 1000));
			if (!storePolling) break;
			try { const pr = await api('/api/serve-progress', { store: true }); if (storePolling && pr && pr.progress && pr.progress.message) storeNodeMsg('', pr.progress.message); } catch (_) {}
		}
	};
	setStoreNodeStarting(true);
	try { pollStore(); renderStoreNode(await api('/api/store-serve-start', { bind: $('#storeNodeBind').value })); storePolling = false; await refreshStoreSlots(); storeNodeMsg('ok', 'Running. Invite someone to get their one-paste backup code.'); }
	catch (e) { storePolling = false; if (storeNodeCanceled) storeNodeMsg('', 'Canceled.'); else storeNodeMsg('bad', e.message); const g = $('#storeNodeStart'); if (g) g.hidden = false; } // canceled or failed → the idle section stays, so re-show its Start
	finally { storePolling = false; storeNodeStopPoll = null; setStoreNodeStarting(false); }
}));
if ($('#storeNodeCancel')) $('#storeNodeCancel').addEventListener('click', guarded(async () => {
	if (!storeNodeStarting) return;
	const ok = await uiConfirm({ title: 'Stop starting the storage node?', message: 'The storage node is still starting up. Stop it now?', confirmLabel: 'Stop', cancelLabel: 'Keep starting', danger: true });
	if (!ok || !storeNodeStarting) return;
	storeNodeCanceled = true; if (storeNodeStopPoll) storeNodeStopPoll(); storeNodeMsg('', 'Canceling…');
	try { await api('/api/serve-cancel', { store: true }); } catch (_) {}
}));
if ($('#storeNodeDialog')) $('#storeNodeDialog').addEventListener('cancel', (e) => { if (storeNodeStarting) { e.preventDefault(); $('#storeNodeCancel').click(); } });
if ($('#storeNodeStop')) $('#storeNodeStop').addEventListener('click', guarded(async () => {
	// Stopping cuts off anyone currently storing with you, so confirm first rather than on a single click.
	const ok = await uiConfirm({ title: 'Stop the storage node?', message: 'People currently storing with you will no longer be able to reach it until you start it again.', confirmLabel: 'Stop', cancelLabel: 'Keep running', danger: true });
	if (!ok) return;
	try { renderStoreNode(await api('/api/store-serve-stop', {})); if ($('#storeNodeInviteBlock')) $('#storeNodeInviteBlock').hidden = true; storeNodeMsg('', ''); } catch (e) { storeNodeMsg('bad', e.message); }
}));
if ($('#storeNodeInviteBtn')) $('#storeNodeInviteBtn').addEventListener('click', guarded(async () => {
	try {
		const r = await api('/api/store-invite', { label: ($('#storeNodeInviteLabel').value || '').trim() });
		$('#storeNodeInviteCode').value = r.code; $('#storeNodeInviteBlock').hidden = false; $('#storeNodeInviteLabel').value = '';
		await refreshStoreSlots(); renderStoreNode(await api('/api/store-status', {}));
	} catch (e) { storeNodeMsg('bad', e.message); }
}));
if ($('#storeNodeInviteCopy')) $('#storeNodeInviteCopy').addEventListener('click', async () => {
	const code = $('#storeNodeInviteCode') && $('#storeNodeInviteCode').value; if (!code) return;
	try { await navigator.clipboard.writeText(code); toast('Copied'); } catch (_) { try { $('#storeNodeInviteCode').select(); } catch (_2) {} }
});
if ($('#storeNodeQuotaSave')) $('#storeNodeQuotaSave').addEventListener('click', guarded(async () => {
	try { const r = await api('/api/store-quota', { quotaMB: Number($('#storeNodeQuota').value) || 0 }); toast(r.quotaMB ? 'Limit set to ' + r.quotaMB + ' MB' : 'No size limit'); renderStoreNode(await api('/api/store-status', {})); } catch (e) { storeNodeMsg('bad', e.message); }
}));
if ($('#storeNodeSlots')) $('#storeNodeSlots').addEventListener('click', async (e) => {
	const btn = e.target.closest('[data-store-remove]'); if (!btn) return;
	if (!(await uiConfirm({ title: 'Remove this person’s storage', message: 'Delete this person’s encrypted backup from your machine? They will need a new invite to back up here again. (You can never read it either way.)', confirmLabel: 'Remove', danger: true }))) return;
	try { await api('/api/store-slot-remove', { slot: btn.dataset.storeRemove }); await refreshStoreSlots(); renderStoreNode(await api('/api/store-status', {})); } catch (err) { storeNodeMsg('bad', err.message); }
});

// Settings is an in-page section; the top-bar button and the rail both route to it. The section's show hook syncs
// the autostart toggle.
if ($('#settingsBtn')) $('#settingsBtn').addEventListener('click', () => { if (window.showSection) window.showSection('settings'); });

// ---- In-app Help: the project README rendered in a searchable panel ------------------------------------------
// The guide is the SAME docs/README.md the project ships (served at /readme.md), rendered client-side with the
// vendored markdown library, so Help can never drift from the docs. Loaded once and cached. A simple client-side
// find highlights matches and jumps between them — no server round-trips, no AI, works offline.
let helpLoaded = false, helpBaseHTML = '', helpHits = [], helpHitIdx = -1;
// GitHub-style heading slug, so the README's own Table-of-Contents links resolve inside the panel.
function helpSlug(t) { return t.trim().toLowerCase().replace(/[^\w\s-]/g, '').replace(/\s+/g, '-'); }
// The Guide section's show hook: load the guide once into #helpBody and focus the search box. No modal — the rail
// (or the "/" shortcut) switches to the pane; this just fills and focuses it. Kept named openHelp so callers are stable.
async function openHelp() {
	const body = $('#helpBody'); if (!body) return;
	if (!helpLoaded) {
		try {
			let md = await (await fetch('/readme.md', { cache: 'no-cache' })).text(); // public guide: revalidate with the ETag instead of re-downloading it every time
			// The README opens with a centered banner image for the project's landing page. Strip that leading block
			// for the in-app guide: the app already shows its own branding, and the image is not served under the app
			// origin, so leaving it in would render a broken image at the top of Help.
			md = md.replace(/^\s*<p align="center">[\s\S]*?<\/p>\s*/i, '');
			helpBaseHTML = (window.marked && typeof window.marked.parse === 'function') ? window.marked.parse(md) : '<pre>' + esc(md) + '</pre>';
			body.innerHTML = helpBaseHTML;
			// Give headings ids (marked does not) so the in-doc TOC links jump, and keep those jumps inside the panel.
			body.querySelectorAll('h1,h2,h3,h4,h5,h6').forEach(h => { if (!h.id) h.id = helpSlug(h.textContent); });
			helpBaseHTML = body.innerHTML; // cache with ids in place
			helpLoaded = true;
		} catch (e) { body.innerHTML = '<p class="muted">Could not load the guide.</p>'; }
	}
	setTimeout(() => { const s = $('#helpSearch'); if (s) s.focus(); }, 50);
}
// Keep a TOC / anchor click scrolling WITHIN the panel instead of navigating the page URL.
if ($('#helpBody')) $('#helpBody').addEventListener('click', (ev) => {
	const a = ev.target.closest('a[href^="#"]'); if (!a) return;
	const id = decodeURIComponent(a.getAttribute('href').slice(1)); const target = id && document.getElementById(id);
	if (target && $('#helpBody').contains(target)) { ev.preventDefault(); target.scrollIntoView({ block: 'start', behavior: scrollBehavior() }); }
});
function helpJump(i) {
	if (!helpHits.length) return;
	if (helpHitIdx >= 0 && helpHits[helpHitIdx]) helpHits[helpHitIdx].classList.remove('help-hit-active');
	helpHitIdx = (i + helpHits.length) % helpHits.length;
	helpHits[helpHitIdx].classList.add('help-hit-active');
	helpHits[helpHitIdx].scrollIntoView({ block: 'center', behavior: scrollBehavior() });
	$('#helpSearchCount').textContent = (helpHitIdx + 1) + ' / ' + helpHits.length;
}
// Regex-safe pattern where any run of spaces/hyphens is interchangeable, so "read only" also finds "read-only"
// and vice versa — the wording a user types rarely matches the doc's hyphenation exactly.
function helpFlex(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/[-\s]+/g, '[\\s\\-]+'); }
// Highlight every match of a /g regex in the guide body, skipping the Table of Contents (it repeats every section
// title, so searching a topic would otherwise count and cycle its index entry before the real content). Returns
// the created <mark> elements in document order. Do NOT pre-filter with rx.test(): rx is global, so .test()
// advances rx.lastIndex and that position carries into the next node, silently under-counting; instead run the
// exec loop with a per-node lastIndex reset and only replace nodes that actually matched.
function helpHighlight(body, rx) {
	const tocHead = [...body.querySelectorAll('h1,h2,h3,h4')].find(h => /^table of contents$/i.test(h.textContent.trim()));
	const tocList = tocHead ? tocHead.nextElementSibling : null;
	const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT, null);
	const nodes = []; let n; while ((n = walker.nextNode())) { if (n.nodeValue && !(tocList && tocList.contains(n))) nodes.push(n); }
	const marks = [];
	nodes.forEach(node => {
		rx.lastIndex = 0; const s = node.nodeValue, frag = document.createDocumentFragment(); let last = 0, m, hit = false;
		while ((m = rx.exec(s))) {
			hit = true;
			if (m.index > last) frag.appendChild(document.createTextNode(s.slice(last, m.index)));
			const mark = document.createElement('mark'); mark.textContent = m[0]; frag.appendChild(mark); marks.push(mark);
			last = m.index + m[0].length; if (m.index === rx.lastIndex) rx.lastIndex++;
		}
		if (!hit) return; // no match in this text node — leave it untouched
		if (last < s.length) frag.appendChild(document.createTextNode(s.slice(last)));
		node.parentNode.replaceChild(frag, node);
	});
	return marks;
}
function helpSearch(q) {
	const body = $('#helpBody'); if (!helpLoaded) return;
	body.innerHTML = helpBaseHTML; helpHits = []; helpHitIdx = -1; // clear any prior marks
	const showNav = (on) => { if ($('#helpPrev')) $('#helpPrev').hidden = !on; if ($('#helpNext')) $('#helpNext').hidden = !on; };
	const clearChips = () => { const b = $('#helpMatches'); if (b) { b.hidden = true; b.innerHTML = ''; } };
	const query = (q || '').trim();
	if (!query) { $('#helpSearchCount').textContent = ''; showNav(false); clearChips(); return; }
	// First try the whole query as one phrase (the most precise result).
	let rx; try { rx = new RegExp(helpFlex(query), 'gi'); } catch (_) { $('#helpSearchCount').textContent = ''; showNav(false); clearChips(); return; } // never let an odd query throw
	helpHits = helpHighlight(body, rx);
	// If the exact phrase matched nothing but the query is several words, fall back to matching ANY of the words,
	// so a near miss (a different word order, an extra word, one mistyped word) still surfaces the relevant
	// sections instead of showing nothing.
	if (!helpHits.length && /\s/.test(query)) {
		body.innerHTML = helpBaseHTML;
		const terms = query.split(/\s+/).filter(Boolean).map(helpFlex);
		try { helpHits = helpHighlight(body, new RegExp(terms.join('|'), 'gi')); } catch (_) { helpHits = []; }
	}
	showNav(helpHits.length > 0);
	if (!helpHits.length) { $('#helpSearchCount').textContent = 'no matches'; clearChips(); return; }
	const ranked = helpRenderSections();
	// Land on the section that mentions the topic MOST (ranked first), not merely the earliest incidental mention.
	helpJump(ranked.length ? ranked[0].firstIdx : 0);
}
// Group the current matches by the section (nearest preceding heading) they fall in, and show a "Jump to:" bar of
// those sections RANKED by how many matches each holds (most first), each with its count — so a search shows WHERE
// a topic is covered most and one click goes straight there, instead of only cycling hit-by-hit. Hits and headings
// are both in document order, so one forward pass assigns each hit to a section. Returns the ranked list so the
// caller can land on the best section.
function helpRenderSections() {
	const bar = $('#helpMatches'); if (!bar) return [];
	const heads = [...$('#helpBody').querySelectorAll('h1,h2,h3,h4,h5,h6')];
	const sections = []; const byHead = []; let hi = 0;
	helpHits.forEach((mark, idx) => {
		while (hi + 1 < heads.length && (heads[hi + 1].compareDocumentPosition(mark) & Node.DOCUMENT_POSITION_FOLLOWING)) hi++;
		const head = heads[hi];
		if (!head || !(head.compareDocumentPosition(mark) & Node.DOCUMENT_POSITION_FOLLOWING)) return; // a hit before the first heading
		const pos = byHead.indexOf(head);
		if (pos === -1) { byHead.push(head); sections.push({ name: head.textContent, firstIdx: idx, count: 1 }); }
		else sections[pos].count++;
	});
	const ranked = sections.slice().sort((a, b) => b.count - a.count); // by match count desc; ties keep document order (stable sort)
	bar.innerHTML = ranked.map(c => `<button type="button" class="help-chip" data-hit="${c.firstIdx}" title="${esc(c.name)} — ${c.count} match${c.count === 1 ? '' : 'es'}">${esc(c.name)} <span class="help-chip-n">${c.count}</span></button>`).join('');
	bar.hidden = ranked.length === 0;
	return ranked;
}
if ($('#helpBtn')) $('#helpBtn').addEventListener('click', () => { if (window.showSection) window.showSection('guide'); });
// The phone dialog's reach helper points at the same built-in guide (the README), not a second guide. Close the
// dialog first so the guide pane is visible, then switch to it.
if ($('#mobileOutsideHelp')) $('#mobileOutsideHelp').addEventListener('click', () => { const d = $('#mobileDialog'); if (d && d.open) { try { d.close(); } catch (_) {} } if (window.showSection) window.showSection('guide'); });
if ($('#helpPrev')) $('#helpPrev').addEventListener('click', () => helpJump(helpHitIdx - 1));
if ($('#helpNext')) $('#helpNext').addEventListener('click', () => helpJump(helpHitIdx + 1));
if ($('#helpMatches')) $('#helpMatches').addEventListener('click', (e) => { const b = e.target.closest('[data-hit]'); if (b) helpJump(parseInt(b.dataset.hit, 10)); });
// Press "/" (when not typing in a field and no other dialog is open) to open Help and start searching — the
// common docs shortcut; if Help is already open it just refocuses the search box. Reuses openHelp().
document.addEventListener('keydown', (e) => {
	if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
	const el = document.activeElement, tag = el && el.tagName;
	if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (el && el.isContentEditable)) return;
	if (document.querySelector('dialog[open]')) return; // another dialog is up — leave "/" to normal typing
	e.preventDefault();
	if (window.showSection) window.showSection('guide'); // open the Guide section; its show hook focuses the search box
});
if ($('#helpSearch')) {
	let helpTimer = null;
	$('#helpSearch').addEventListener('input', (e) => { clearTimeout(helpTimer); const v = e.target.value; helpTimer = setTimeout(() => helpSearch(v), 140); });
	$('#helpSearch').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); if (helpHits.length) helpJump(helpHitIdx + (e.shiftKey ? -1 : 1)); } });
}

// "New vault" jumps to the create form and focuses its first field, so the primary action is one tap away no matter
// how far the vault list has grown. The form already lives on the page — no dialog, no duplicated markup.
// Open the (collapsible) create panel and focus its first field. Shared by the header "New vault" button and the
// first-run empty-state "Create your first vault" button, so both entry points behave identically.
function focusCreate() { if (window.showSection) window.showSection('create'); } // the Create section's show hook focuses the first field
if ($('#newVaultBtn')) $('#newVaultBtn').addEventListener('click', focusCreate);
if ($('#emptyCreateBtn')) $('#emptyCreateBtn').addEventListener('click', focusCreate);

// "Remove all unreachable": forget every vault that can't be read right now, in one confirmed action. It reuses the
// same per-vault /api/remove-vault call the single-card Remove uses, looped over the current unreachable set — so it
// forgets entries only and never deletes files. The list is recomputed from the latest state at click time (never a
// stale closure), removals run sequentially so one failure doesn't abandon the rest, and the list refreshes once at
// the end.
if ($('#removeUnreachableBtn')) $('#removeUnreachableBtn').addEventListener('click', async () => {
	const stale = ((lastState && lastState.vaults) || []).filter(v => !v.valid);
	if (!stale.length) return;
	const okd = await uiConfirm({
		title: 'Remove all unreachable',
		message: 'Remove all ' + stale.length + ' unreachable vaults from this list? This only forgets them here — your encrypted files are NOT deleted, and you can add any of them back later by its folder.',
		confirmLabel: 'Remove all', danger: true,
	});
	if (!okd) return;
	let removed = 0, failed = 0;
	await withBusy(async () => {
		for (const v of stale) {
			try { await api('/api/remove-vault', { path: v.path }); removed++; }
			catch (_) { failed++; }
		}
	});
	toast(failed ? ('Removed ' + removed + ', ' + failed + ' could not be removed') : ('Removed ' + removed + ' from the list'), !!failed);
	refresh();
});

// Start-at-login toggle. Turning ON opens a small dialog to choose the scope (this computer only, or reachable from
// other devices on the network — which needs a web login and serves over https); the dialog does the actual install,
// so the switch stays off until that succeeds. Turning OFF just confirms and uninstalls. A stray flip never changes
// anything on its own.
function autostartScope() { const r = document.querySelector('input[name="autostartScope"]:checked'); return r ? r.value : 'local'; }
function syncAutostartScope() {
	const network = autostartScope() === 'network';
	const hasPw = !!(lastState && lastState.auth && lastState.auth.enabled);
	const wantPass = network && !hasPw;
	const passWrap = $('#autostartPassWrap');
	const wasHidden = passWrap.hidden;
	passWrap.hidden = !wantPass;                          // ask for a login only when exposing and none is set yet
	$('#autostartPassHave').hidden = !(network && hasPw); // otherwise say the existing one will be used
	$('#autostartNetHint').hidden = !network;
	// When the password field first appears (network chosen, no login yet), move focus to it so the user can type
	// straight away rather than hunting for the newly revealed input.
	if (wantPass && wasHidden) setTimeout(() => $('#autostartPass').focus(), 50);
}
function openAutostartDialog() {
	const local = document.querySelector('input[name="autostartScope"][value="local"]'); if (local) local.checked = true;
	$('#autostartPass').value = ''; $('#autostartPassMeter').hidden = true;
	syncAutostartScope();
	$('#autostartDialog').showModal();
	if (local) setTimeout(() => local.focus(), 50); // match the other dialogs, which focus a sensible control on open
}
document.querySelectorAll('input[name="autostartScope"]').forEach(r => r.addEventListener('change', syncAutostartScope));
if ($('#autostartToggle')) $('#autostartToggle').addEventListener('change', async (ev) => {
	const t = ev.target, turnOn = t.checked;
	if (turnOn) { t.checked = false; openAutostartDialog(); return; } // the dialog turns it on only if the install succeeds
	const ok = await uiConfirm({ title: 'Turn off start at login?', message: 'Stop starting at login and remove the launcher icon? Your vaults, keys, and settings are untouched.', confirmLabel: 'Turn off', danger: true });
	if (!ok) { t.checked = true; return; } // reverted — still installed
	try { await withBusy(() => api('/api/autostart-uninstall', {})); toast('Start-at-login is off.'); }
	catch (e) { t.checked = true; toast(e.message, true); }
});
onDialogSubmit('#autostartForm', async () => {
	const network = autostartScope() === 'network';
	const hasPw = !!(lastState && lastState.auth && lastState.auth.enabled);
	try {
		if (network && !hasPw) {
			const pw = $('#autostartPass').value;
			if (!pw || pw.length < 8) return toast('Enter a web login password of at least 8 characters', true);
			await withBusy(() => api('/api/web-password-set', { password: pw }));
		}
		await withBusy(() => api('/api/autostart-install', network ? { bind: '0.0.0.0' } : {}));
		$('#autostartDialog').close();
		const toggle = $('#autostartToggle'); if (toggle) toggle.checked = true;
		toast(network
			? 'Start-at-login is on. At your next login, ' + APP_NAME + ' opens on your network at a secure address — get a phone code from this computer to connect.'
			: 'Start-at-login is on — ' + APP_NAME + ' will open when you log in.');
		if (network) refresh(); // a login is now set; refresh so the sign-out control and mobile note reflect it
	} catch (e) { toast(e.message, true); }
});
attachStrength('autostartPass', 'autostartPassMeter');

// Vault-password fields are REAL password inputs (type="password"), not type="text" masked with CSS. A type="text"
// field — even visually masked — is subject to the operating system's text input processing: on macOS that includes
// system text substitution (smart quotes ' → ', smart dashes - → –, and user text replacements), which can silently
// change a character as it is typed. When that happened in the CREATE field, the vault's key slot was sealed with a
// password the user could never reproduce by typing normally, presenting forever after as an invisible "wrong
// password" with no way in. A real password input is exempt from substitution, autocorrect and auto-capitalization on
// every browser and OS, so what is typed is exactly what is used — the one guarantee a password field must give. The
// data-1p-ignore / data-lpignore attributes already on these fields keep password managers from offering to save or
// generate, so the original reason for the text-mask hack no longer costs us anything.
//
// A show/hide (reveal) toggle is added to each so the user can VERIFY exactly what they entered — essential for a
// field that silently caused a lockout, and the quickest way to catch a stray character before it is sealed in.
// Applied to every input.mask, including the many injected into dialogs after load (watched via MutationObserver).
(function hardenPasswordFields() {
	// Inline SVG glyphs drawn in `currentColor`, so the CSS theme tokens (--muted / --text / --accent) actually recolor
	// them in every theme — an emoji would be an OS color glyph that ignores `color`. Two distinct shapes (a plain eye to
	// REVEAL, an eye-with-slash while REVEALED) so the state is shown by shape, not color alone.
	const SVG = (inner) => '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + inner + '</svg>';
	const PW_EYE = SVG('<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>');
	const PW_EYE_OFF = SVG('<path d="M9.9 4.2A11 11 0 0 1 12 4c6.4 0 10 7 10 7a18.6 18.6 0 0 1-3.1 4.1M6.6 6.6A18.5 18.5 0 0 0 2 11s3.6 7 10 7a10.9 10.9 0 0 0 4.1-.8"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/><path d="m2 2 20 20"/>');
	const harden = (el) => {
		if (!el || !el.matches || !el.matches('input.mask') || el.dataset.pwHardened === '1') return;
		el.dataset.pwHardened = '1';
		try { el.type = 'password'; } catch (_) {} // substitution-immune while typing (the critical fix)
		// Drop the CSS text-mask class: a real password input masks natively, and leaving `-webkit-text-security: disc`
		// on it would keep masking the text even after the reveal toggle switches the field to visible (type="text"),
		// so the eye would appear to do nothing. With the class gone, native masking is exactly what the toggle flips.
		try { el.classList.remove('mask'); } catch (_) {}
		// Reveal toggle: a relative wrapper holds the input and an absolutely-positioned eye button at the field's right
		// edge, so the field's own box (and the aligned input rows) are undisturbed. Toggling to type="text" shows the
		// text so the user can check it; because it is visible then, any substitution is now obvious rather than hidden.
		if (!el.parentNode) return;
		const wrap = document.createElement('span');
		wrap.className = 'pw-reveal-wrap';
		el.parentNode.insertBefore(wrap, el);
		wrap.appendChild(el);
		const btn = document.createElement('button');
		btn.type = 'button'; // never submits the form
		btn.className = 'pw-reveal';
		btn.setAttribute('aria-pressed', 'false');
		btn.setAttribute('aria-label', 'Show password');
		btn.title = 'Show password';
		// A real <button> is keyboard-focusable and Enter/Space fire its click, so the reveal is operable without a mouse
		// (it sits in the Tab order right after its field). The glyph is an inline SVG drawn in currentColor — NOT an
		// emoji, which would ignore the theme color tokens — so it recolors per theme and on the on/hover states, and the
		// icon itself changes (eye ↔ eye-with-slash) so the shown/hidden state is never conveyed by color alone.
		const setShown = (show) => {
			try { el.type = show ? 'text' : 'password'; } catch (_) {}
			btn.innerHTML = show ? PW_EYE_OFF : PW_EYE;
			btn.setAttribute('aria-pressed', show ? 'true' : 'false');
			btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
			btn.title = show ? 'Hide password' : 'Show password';
			btn.classList.toggle('on', show);
		};
		btn._hide = () => setShown(false); // used to force the field back to hidden on form reset / dialog reopen
		btn.innerHTML = PW_EYE;
		btn.addEventListener('click', () => { setShown(el.type === 'password'); try { el.focus(); } catch (_) {} });
		wrap.appendChild(btn);
	};
	const sweep = (root) => { if (!root) return; if (root.matches && root.matches('input.mask')) harden(root); if (root.querySelectorAll) root.querySelectorAll('input.mask').forEach(harden); };
	sweep(document);
	try { new MutationObserver((records) => { for (const r of records) for (const n of r.addedNodes) if (n.nodeType === 1) sweep(n); }).observe(document.documentElement, { childList: true, subtree: true }); } catch (_) {} // no MutationObserver (very old engine): the startup sweep still hardens the static fields
	// A toggle left ON (field visible) must NEVER carry over to the next use: form.reset() restores a field's value but
	// not its type or the button state, so without this the next password typed into a reset/reopened dialog would be
	// shown in the clear. Re-hide every reveal field on any form reset, and expose a helper so a dialog that clears its
	// fields by hand (e.g. the unlock dialog) can do the same when it opens.
	window.hidePwReveals = (root) => { try { (root || document).querySelectorAll('.pw-reveal').forEach((b) => b._hide && b._hide()); } catch (_) {} };
	document.addEventListener('reset', (ev) => window.hidePwReveals(ev.target), true); // capture: `reset` does not bubble
})();

// Live password-strength meter. Uses the shared estimator (served as /js/strength.js from the same
// lib/ module the CLI uses), so the browser and command line score a password identically. Attaches
// to each field where the user CHOOSES a password (create, change, add key) — not to unlock fields.
function attachStrength(inputId, meterId) {
	const input = $('#' + inputId), meter = $('#' + meterId);
	if (!input || !meter || !window.VdiskStrength) return;
	const barWrap = meter.querySelector('.strength-bar'), bar = meter.querySelector('.strength-bar i'), text = meter.querySelector('.strength-text');
	// Announce the strength to assistive tech: the bar is a progressbar (0–4) and the text is a polite live region, so
	// its label ("Fair — add another word") is read as the user types. Each of these password inputs carries an
	// aria-labelledby pointing at its own visible label span, so this meter — a sibling inside the same <label> — never
	// becomes part of the field's accessible name (which would otherwise mutate on every keystroke).
	if (barWrap) { barWrap.setAttribute('role', 'progressbar'); barWrap.setAttribute('aria-valuemin', '0'); barWrap.setAttribute('aria-valuemax', '4'); barWrap.setAttribute('aria-label', 'Password strength'); }
	if (text) text.setAttribute('aria-live', 'polite');
	const update = () => {
		const v = input.value;
		if (!v) { meter.hidden = true; return; }
		const r = window.VdiskStrength.estimate(v);
		meter.hidden = false;
		meter.dataset.score = r.score;
		bar.style.width = ((r.score / 4) * 100) + '%';
		const label = r.label + (r.hint ? ' — ' + r.hint : '');
		text.textContent = label;
		if (barWrap) { barWrap.setAttribute('aria-valuenow', String(r.score)); barWrap.setAttribute('aria-valuetext', label); }
	};
	input.addEventListener('input', update);
}
attachStrength('createPass', 'createPassMeter');
attachStrength('passwdNew', 'passwdNewMeter');
attachStrength('confirmPw2', 'confirmPw2Meter'); // the shared confirm modal's "new password" field

initTheme();
initNotesMode();      // focused password-manager mode: unlock form, theme control, and lock-on-close
initDashboardPanel(); // remember the overview's collapsed state and wire its tile actions
initDevices();        // wire the Devices & connections dialog (Check all, per-row test/remove)
initFleet();          // wire the Fleet dialog (add node, per-row remove)
initSecurity();       // wire the Security pane (refresh, posture fixes, session revoke, token create/revoke)
initColorPickers();   // close a vault's color-tag popover on an outside click
// Give every modal dialog an accessible name from its own heading. A native <dialog> does not derive its name from
// a child heading, so without this a screen reader announces a nameless "dialog"; aria-labelledby fixes that. Done
// once here and applied uniformly, so every current dialog — and any added later — is named without per-dialog markup.
function nameDialogs() {
	document.querySelectorAll('dialog').forEach((d, i) => {
		if (d.getAttribute('aria-label') || d.getAttribute('aria-labelledby')) return; // respect an explicit name (e.g. the Help dialog)
		const h = d.querySelector('h1, h2, h3, h4, legend'); if (!h) return;
		if (!h.id) h.id = 'dlgTitle' + i;
		d.setAttribute('aria-labelledby', h.id);
	});
}
nameDialogs();
// Give every labeled field a clean accessible NAME and, where present, a separate DESCRIPTION. In this UI the visible
// label, the control, and any explanatory hint all live inside one <label class="field">, so by default a control's
// accessible name becomes the label's ENTIRE text (label plus the whole hint sentence). Point each control's name at
// just its label <span> (aria-labelledby) and its hint at aria-describedby, so the name stays the short label and the
// hint is announced as a description instead of being read as part of the name. One helper covers every field, like
// nameDialogs above, and it respects a name already set in the markup (the password fields set their own).
function describeFieldHints() {
	let n = 0;
	document.querySelectorAll('label.field').forEach((lab) => {
		const ctrl = lab.querySelector('input:not([type=checkbox]):not([type=radio]), select, textarea');
		if (!ctrl) return;
		const span = lab.querySelector(':scope > span');
		if (span && !ctrl.getAttribute('aria-label') && !ctrl.getAttribute('aria-labelledby')) {
			if (!span.id) span.id = 'fldLbl' + (n++);
			ctrl.setAttribute('aria-labelledby', span.id);
		}
		const hint = lab.querySelector(':scope > .hint, :scope > .checkhint');
		if (hint && !ctrl.getAttribute('aria-describedby')) {
			if (!hint.id) hint.id = 'fldHint' + (n++);
			ctrl.setAttribute('aria-describedby', hint.id);
		}
	});
}
describeFieldHints();
// Hide purely-decorative inline SVG icons from assistive tech. Every SVG in this UI sits inside a control or element
// that already carries its own text or aria-label, so the icon is decoration; marking any SVG not explicitly given a
// role/label as aria-hidden means a screen reader announces the control's name once, not an unnamed graphic beside it.
try { document.querySelectorAll('svg:not([aria-hidden]):not([aria-label]):not([role])').forEach((s) => s.setAttribute('aria-hidden', 'true')); } catch (_) {}
secKeyOK = webauthnSupported(); // WebAuthn on a localhost origin — enough for a roaming security key, no platform authenticator required
bioSupported().then(v => { bioOK = v; if (v) { try { refresh(); } catch (_) {} } }); // detect a platform authenticator (Touch ID / Hello) on a localhost origin, then re-render so a favorite's one-tap unlock button reads "Touch ID" rather than the generic label it briefly showed while this resolved
// If opened on 127.0.0.1 with a platform authenticator present, hint that localhost enables Touch ID.
(async () => {
	try {
		if (location.hostname !== BIO_RP_ID && window.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()) {
			const url = 'http://localhost' + (location.port ? ':' + location.port : '');
			const h = $('#bioHint');
			h.textContent = '';
			h.append('Tip: open this app at ');
			const a = document.createElement('a'); a.href = url; a.textContent = url; h.append(a);
			h.append(' to unlock with Touch ID / Windows Hello.');
			h.hidden = false;
		}
	} catch (_) {}
})();
refresh();
// Poll only while the tab is actually visible — a backgrounded or minimized window does no server work for nobody,
// and every extra open tab would otherwise multiply the load. Refresh once immediately when the tab is shown again
// so it never displays stale state on return.
setInterval(() => { if (!document.hidden) refresh(); }, 5000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });

// ---- Tier 3: split across places, rebuild from shards, threshold key ----
// A reusable editable list of folder paths, rendered into a container with a Remove on each row.
function renderPathList(container, paths, onChange) {
	if (!paths.length) { container.innerHTML = '<p class="empty-note">No folders chosen yet.</p>'; return; }
	container.innerHTML = paths.map((p, i) => `<div class="dest-row"><code class="conn-val">${esc(p)}</code><button type="button" class="link-btn danger" data-rm="${i}">Remove</button></div>`).join('');
	container.querySelectorAll('[data-rm]').forEach(b => b.addEventListener('click', () => { paths.splice(Number(b.dataset.rm), 1); onChange(); }));
}
function stepProgress(barSel, fillSel, textSel) {
	return (p) => {
		const bar = $(barSel); if (!bar) return;
		// One seam for every progress bar, so ARIA is applied everywhere at once: mark it a live progressbar the first
		// time it is used, so a screen-reader user gets spoken feedback during long operations instead of silence.
		if (!bar.getAttribute('role')) { bar.setAttribute('role', 'progressbar'); bar.setAttribute('aria-live', 'polite'); bar.setAttribute('aria-valuemin', '0'); bar.setAttribute('aria-valuemax', '100'); }
		if (!p) { bar.hidden = true; bar.classList.remove('indeterminate'); bar.removeAttribute('aria-busy'); bar.removeAttribute('aria-valuenow'); bar.removeAttribute('aria-valuetext'); return; }
		bar.hidden = false;
		if (p.indeterminate) { // a phase with no measurable percent (pack/unpack) — animate instead of showing a stuck number
			bar.classList.add('indeterminate'); bar.setAttribute('aria-busy', 'true'); bar.removeAttribute('aria-valuenow'); bar.setAttribute('aria-valuetext', (p.label || 'Working') + '…'); $(fillSel).style.width = ''; $(textSel).textContent = (p.label || 'Working') + '…';
		} else {
			const pct = p.percent || 0;
			bar.classList.remove('indeterminate'); bar.removeAttribute('aria-busy'); bar.setAttribute('aria-valuenow', String(pct)); bar.setAttribute('aria-valuetext', (p.label ? p.label + ' — ' : '') + pct + '%'); $(fillSel).style.width = pct + '%'; $(textSel).textContent = (p.label ? p.label + ' — ' : '') + pct + '%';
		}
	};
}

// -- Split (disperse) --
let disperseTarget = null, disperseDests = [];
const disperseProgress = stepProgress('#disperseProgress', '#disperseBarFill', '#disperseBarText');
function disperseGuidance() {
	const n = disperseDests.length, k = parseInt($('#disperseK').value, 10) || 0, g = $('#disperseGuidance');
	if (n < 2) { g.textContent = 'Add at least two folders (one shard goes in each).'; return; }
	if (!(k >= 1 && k <= n)) { g.textContent = 'The threshold must be between 1 and ' + n + '.'; return; }
	g.textContent = 'Any ' + k + ' of ' + n + ' rebuild the vault. Survives losing ' + (n - k) + ' folder' + ((n - k) === 1 ? '' : 's') + '. About ' + (Math.round(n / k * 100) / 100) + '× total storage.';
}
function renderDisperseDests() { renderPathList($('#disperseDests'), disperseDests, () => { renderDisperseDests(); disperseGuidance(); }); disperseGuidance(); }
function openDisperse(path, name) {
	disperseTarget = path; disperseDests = [];
	setName($('#disperseName'), name); $('#disperseK').value = '2';
	renderDisperseDests();
	const r = $('#disperseResult'); r.hidden = true; r.innerHTML = ''; disperseProgress(null);
	$('#disperseDialog').showModal();
}
$('#disperseK').addEventListener('input', disperseGuidance);
$('#disperseAddDest').addEventListener('click', () => openBrowse({ title: 'Choose a destination folder', useLabel: 'Use this folder', onChoose: (p) => { if (!disperseDests.includes(p)) disperseDests.push(p); renderDisperseDests(); reopen('#disperseDialog'); } }));
async function runDisperse(force) {
	const n = disperseDests.length, k = parseInt($('#disperseK').value, 10);
	disperseProgress({ percent: 0, label: 'Starting' });
	showResult($('#disperseResult'), '', 'Splitting the vault. Keep ' + APP_NAME + ' running until this finishes.');
	const r = await withBusy(() => apiStream('/api/disperse', { path: disperseTarget, k, dests: disperseDests, force }, disperseProgress));
	disperseProgress(null);
	showResult($('#disperseResult'), 'ok', 'Split into ' + n + ' shards across your folders. Any ' + k + ' rebuild the vault — keep them in separate places. This is not a backup; keep one of those too.');
	return r;
}
$('#disperseGo').addEventListener('click', guarded(async (ev) => {
	const n = disperseDests.length, k = parseInt($('#disperseK').value, 10);
	if (n < 2) return showResult($('#disperseResult'), 'bad', 'Add at least two destination folders.');
	if (!(k >= 1 && k <= n)) return showResult($('#disperseResult'), 'bad', 'The threshold must be between 1 and ' + n + '.');
	try { await runDisperse(false); }
	catch (e) {
		disperseProgress(null);
		if (/already exists/i.test(e.message)) {
			const ok = await uiConfirm({ title: 'Overwrite shards?', message: 'Some destination folders already hold a shard for this vault. Overwrite them?', confirmLabel: 'Overwrite', danger: true });
			if (ok) { try { await runDisperse(true); } catch (e2) { disperseProgress(null); showResult($('#disperseResult'), 'bad', esc(e2.message)); } }
			return;
		}
		showResult($('#disperseResult'), 'bad', esc(e.message));
	}
}));

// -- Rebuild from shards --
let rebuildFolders = [];
const rebuildProgress = stepProgress('#rebuildProgress', '#rebuildBarFill', '#rebuildBarText');
function renderRebuildFolders() { renderPathList($('#rebuildFolders'), rebuildFolders, () => { renderRebuildFolders(); syncRebuildSchedule(); }); }
const sameFolders = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
// Reflect any existing repair schedule for the current folder set in the dropdown.
async function syncRebuildSchedule() {
	const sel = $('#rebuildSchedule'); if (!sel) return;
	sel.value = 'off';
	if (!rebuildFolders.length) return;
	try {
		const { schedules } = await api('/api/repair-schedules', {});
		const m = (schedules || []).find(s => sameFolders(s.folders || [], rebuildFolders));
		if (m && m.mode === 'interval') sel.value = 'interval:' + m.intervalHours;
	} catch (_) {}
}
function openRebuild() {
	rebuildFolders = []; $('#rebuildDest').value = '';
	renderRebuildFolders();
	['#rebuildStatus', '#rebuildResult'].forEach(s => { const el = $(s); el.hidden = true; el.innerHTML = ''; });
	$('#rebuildRepair').hidden = true; rebuildProgress(null); $('#rebuildSchedule').value = 'off';
	$('#rebuildDialog').showModal();
}
$('#rebuildOpen').addEventListener('click', openRebuild);
$('#rebuildAddFolder').addEventListener('click', () => openBrowse({ title: 'Choose a folder holding shards', useLabel: 'Use this folder', onChoose: (p) => { if (!rebuildFolders.includes(p)) rebuildFolders.push(p); renderRebuildFolders(); syncRebuildSchedule(); reopen('#rebuildDialog'); } }));
$('#rebuildSchedule').addEventListener('change', async () => {
	if (!rebuildFolders.length) { $('#rebuildSchedule').value = 'off'; return showResult($('#rebuildStatus'), 'bad', 'Add the shard folders first, then set a schedule.'); }
	const val = $('#rebuildSchedule').value;
	const body = val === 'off' ? { folders: rebuildFolders, mode: 'off' } : { folders: rebuildFolders, mode: 'interval', intervalHours: parseInt(val.split(':')[1], 10) };
	try { await withBusy(() => api('/api/repair-schedule', body)); showResult($('#rebuildStatus'), 'ok', val === 'off' ? 'Automatic checking turned off for these folders.' : 'These folders will be checked and repaired ' + $('#rebuildSchedule').selectedOptions[0].textContent.toLowerCase() + ', while the web interface is running.'); }
	catch (e) { showResult($('#rebuildStatus'), 'bad', esc(e.message)); }
});
$('#rebuildDestBrowse').addEventListener('click', () => openBrowse({ title: 'Choose where to rebuild', useLabel: 'Rebuild here', onChoose: (p) => { $('#rebuildDest').value = p; reopen('#rebuildDialog'); } }));
$('#rebuildCheck').addEventListener('click', async () => {
	if (!rebuildFolders.length) return showResult($('#rebuildStatus'), 'bad', 'Add at least one folder holding shards.');
	try {
		const s = await withBusy(() => api('/api/shards-inspect', { folders: rebuildFolders }));
		const msg = s.good + ' shard' + (s.good === 1 ? '' : 's') + ' found' + (s.k != null ? ' (need any ' + s.k + ' of ' + s.n + ')' : '') + '. ' + (s.recoverable ? 'Enough to rebuild.' : 'NOT enough — add more folders.');
		showResult($('#rebuildStatus'), s.recoverable ? 'ok' : 'bad', esc(msg));
		$('#rebuildRepair').hidden = !(s.recoverable && s.good < s.n);
	} catch (e) { showResult($('#rebuildStatus'), 'bad', esc(e.message)); }
});
$('#rebuildRepair').addEventListener('click', guarded(async () => {
	try {
		rebuildProgress({ percent: 0, label: 'Repairing' });
		const r = await withBusy(() => apiStream('/api/shards-repair', { folders: rebuildFolders }, rebuildProgress));
		rebuildProgress(null);
		showResult($('#rebuildStatus'), 'ok', 'Re-created ' + r.repaired + ' shard' + (r.repaired === 1 ? '' : 's') + '; the full set of ' + r.n + ' is restored.');
		$('#rebuildRepair').hidden = true;
	} catch (e) { rebuildProgress(null); showResult($('#rebuildStatus'), 'bad', esc(e.message)); }
})); // guarded: a shard repair rewrites files across the destination folders — never run two at once against the same set
$('#rebuildGo').addEventListener('click', guarded(async () => {
	if (!rebuildFolders.length) return showResult($('#rebuildResult'), 'bad', 'Add the folders holding the shards.');
	const dest = $('#rebuildDest').value.trim();
	try {
		rebuildProgress({ percent: 0, label: 'Starting' });
		showResult($('#rebuildResult'), '', 'Rebuilding the vault. Keep ' + APP_NAME + ' running until this finishes.');
		const r = await withBusy(() => apiStream('/api/reconstruct', { folders: rebuildFolders, destDir: dest || undefined }, rebuildProgress));
		rebuildProgress(null);
		showResult($('#rebuildResult'), 'ok', 'Rebuilt the vault at ' + esc(r.vault) + '. It has been added to your list — open it with your password.');
		refresh();
	} catch (e) { rebuildProgress(null); showResult($('#rebuildResult'), 'bad', esc(e.message)); }
})); // guarded: a reconstruction writes a whole rebuilt vault — never run two at once into the same destination

// -- Threshold key --
let thresholdTarget = null;
function openThreshold(path, name) {
	thresholdTarget = path;
	setName($('#thresholdName'), name);
	$('#thresholdN').value = '3'; $('#thresholdK').value = '2'; $('#thresholdPass').value = '';
	$('#thresholdReadOnly').checked = false;
	const sh = $('#thresholdShares'); sh.hidden = true; sh.innerHTML = '';
	const r = $('#thresholdResult'); r.hidden = true; r.innerHTML = '';
	$('#thresholdDialog').showModal();
}
$('#keysAddThreshold').addEventListener('click', () => { const name = $('#keysName').textContent || 'Vault'; $('#keysDialog').close(); openThreshold(keysTarget, name); });
$('#thresholdGo').addEventListener('click', guarded(async () => {
	const n = parseInt($('#thresholdN').value, 10), k = parseInt($('#thresholdK').value, 10), password = $('#thresholdPass').value;
		const readOnly = !!$('#thresholdReadOnly').checked;
	if (!(k >= 2 && n >= k)) return showResult($('#thresholdResult'), 'bad', 'Choose 2 ≤ needed ≤ total shares.');
	if (!password) return showResult($('#thresholdResult'), 'bad', 'Enter the current password.');
	try {
		const r = await withBusy(() => api('/api/threshold-key', { path: thresholdTarget, password, n, k, readOnly }));
		const sh = $('#thresholdShares'); sh.hidden = false;
		sh.innerHTML = '<p class="hint">Save these now — they are shown once. Give one to each ' + (readOnly ? 'trusted contact' : 'holder') + '; any ' + k + ' together open the vault' + (readOnly ? ' to READ it (they can never change it or lock you out).' : '.') + '</p>' +
			r.shares.map((s, i) => `<div class="conn-row"><span class="conn-label">Share ${i + 1}</span><code class="conn-val" id="thrShare${i}" aria-hidden="true">${esc(s)}</code><button type="button" class="copy-btn" data-copy="#thrShare${i}">Copy</button></div>`).join(''); /* SEC-17: each key share is a copy-only secret — hidden from the a11y tree, Copy stays reachable */
		showResult($('#thresholdResult'), 'ok', (readOnly ? 'Emergency (read-only) access added.' : 'Threshold key added.') + ' To unlock, choose Unlock and paste any ' + k + ' shares under “Unlock with threshold-key shares”.');
	} catch (e) { showResult($('#thresholdResult'), 'bad', esc(e.message)); }
})); // guarded: adding a threshold key rewrites the vault's key material — never run two at once

// ---- Dashboard shell: left-rail navigation, collapsible rail, mobile drawer ----
// One source of truth for the sections the rail exposes, keyed by the SAME stable key the nav links carry (never by
// label text, so a translation never changes behavior). A section is either an in-page PANE (hide the others, show
// this one, run its render hook) or still a DIALOG (open()), which is how a section behaves until it is converted to a
// pane. showSection is global so other callers (open functions, dashboard tiles) route through the one mechanism.
// Self-contained and guarded, so a missing element can never throw into page load.
var SECTIONS = {
	overview: { pane: 'pane-overview' },
	vaults:   { pane: 'pane-vaults' },
	create:   { pane: 'pane-create', show: function () { var i = document.getElementById('createPath'); if (i) { try { i.focus({ preventScroll: true }); } catch (e) {} } } },
	devices:  { pane: 'pane-devices', show: function () { if (window.VaultDevices && typeof renderDevices === 'function') renderDevices(); var m = document.getElementById('devicesCheckMsg'); if (m) m.textContent = ''; } },
	fleet:    { pane: 'pane-fleet', show: function () { if (typeof renderFleet === 'function') renderFleet(); var m = document.getElementById('fleetAddMsg'); if (m) m.textContent = ''; } },
	security: { pane: 'pane-security', show: function () { _secLsnExpanded = false; _secLsnPrev = null; if (typeof renderSecurity === 'function') renderSecurity(); if (typeof startSecListenersLive === 'function') startSecListenersLive(); } },
	settings: { pane: 'pane-settings', show: function () { if (typeof autostartSyncToggle === 'function') autostartSyncToggle(); } },
	guide:    { pane: 'pane-guide', show: function () { if (typeof openHelp === 'function') openHelp(); } }
};
function showSection(key) {
	var cfg = SECTIONS[key]; if (!cfg) return;
	if (typeof stopSecListenersLive === 'function') stopSecListenersLive(); // leaving any pane stops the listener live-refresh; the security show hook restarts it if we are entering it
	var app = document.querySelector('.app'); if (app) app.classList.remove('nav-open'); // close the mobile drawer
	if (cfg.open && !cfg.pane) { cfg.open(); return; } // still a dialog — overlays the current pane, nav state unchanged
	// Switch panes: show the target, hide the rest.
	var panes = document.querySelectorAll('.pane');
	for (var i = 0; i < panes.length; i++) panes[i].hidden = (panes[i].id !== cfg.pane);
	// Mark the active rail item.
	var links = document.querySelectorAll('[data-nav]');
	for (var j = 0; j < links.length; j++) links[j].classList.toggle('on', links[j].getAttribute('data-pane') === key);
	if (cfg.show) { try { cfg.show(); } catch (e) {} }
	// A section may name a within-pane anchor to scroll into view; otherwise the pane resets to the top on show.
	if (cfg.scrollTo) { var el = document.querySelector(cfg.scrollTo); if (el && el.scrollIntoView) { try { el.scrollIntoView({ behavior: (typeof scrollBehavior === 'function' ? scrollBehavior() : 'smooth'), block: 'start' }); } catch (e) {} } }
	else { var c = document.getElementById('main'); if (c) { try { c.scrollTop = 0; } catch (e) {} } }
}
window.showSection = showSection;
// Move a large section's authored content from its dialog into its in-page pane, then remove the empty dialog — so the
// markup is written once (no duplication to drift) and every wired id and its event listeners survive the move. Drops
// the modal-only close affordances a pane does not use. Runs at startup, after the whole document has parsed.
function reparentSectionToPane(dialogId, paneId, dropSelectors) {
	var dlg = document.getElementById(dialogId), pane = document.getElementById(paneId);
	if (!dlg || !pane) return;
	(dropSelectors || []).forEach(function (sel) { var e = dlg.querySelector(sel); if (e && e.parentNode) e.parentNode.removeChild(e); });
	var src = dlg.querySelector('form') || dlg; // Settings wraps its content in a <form>; the Guide does not
	while (src.firstChild) pane.appendChild(src.firstChild);
	if (dlg.parentNode) dlg.parentNode.removeChild(dlg);
}
(function initShell() {
	var app = document.querySelector('.app'); if (!app) return;
	var RAIL_KEY = 'vdisk-rail-collapsed';
	reparentSectionToPane('settingsDialog', 'pane-settings', ['.dialog-actions']); // drop the modal "Close" row
	reparentSectionToPane('helpDialog', 'pane-guide', ['#helpClose']);             // drop the modal "Close" button
	function measureTopbar() { try { var tb = document.querySelector('.topbar'); if (tb) document.documentElement.style.setProperty('--topbar-h', tb.offsetHeight + 'px'); } catch (e) {} }
	function setCollapsed(on) {
		app.classList.toggle('rail-collapsed', !!on);
		try { localStorage.setItem(RAIL_KEY, on ? '1' : '0'); } catch (e) {}
		var b = document.getElementById('sideCollapse'); if (b) { b.setAttribute('aria-label', on ? 'Expand the sidebar' : 'Collapse the sidebar'); b.setAttribute('title', on ? 'Expand the sidebar' : 'Collapse the sidebar'); }
	}
	try { if (localStorage.getItem(RAIL_KEY) === '1') app.classList.add('rail-collapsed'); } catch (e) {}
	measureTopbar();
	window.addEventListener('resize', measureTopbar);
	Array.prototype.slice.call(document.querySelectorAll('[data-nav]')).forEach(function (l) { l.addEventListener('click', function () { showSection(l.getAttribute('data-pane')); }); });
	var sc = document.getElementById('sideCollapse'); if (sc) sc.addEventListener('click', function () { setCollapsed(!app.classList.contains('rail-collapsed')); });
	var nt = document.getElementById('navToggle'); if (nt) nt.addEventListener('click', function () { var open = !app.classList.contains('nav-open'); app.classList.toggle('nav-open', open); nt.setAttribute('aria-expanded', open ? 'true' : 'false'); });
	var bd = document.getElementById('navBackdrop'); if (bd) bd.addEventListener('click', function () { app.classList.remove('nav-open'); var t = document.getElementById('navToggle'); if (t) t.setAttribute('aria-expanded', 'false'); });
	document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { app.classList.remove('nav-open'); var t = document.getElementById('navToggle'); if (t) t.setAttribute('aria-expanded', 'false'); } });
})();
