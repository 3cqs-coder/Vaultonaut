/* secret-schema.js — the single source of truth for TYPED SECRET ITEMS, shared by the desktop editor and the
 * read-only viewer (in-app and phone) so the two can never drift. It defines the field-kind vocabulary, the
 * built-in templates (as DATA, so a new template is a data entry, not code), the otpauth/TOTP code generator,
 * and the copy-to-clipboard-with-auto-clear helper.
 *
 * Design (matches how mature managers stay future-proof): an item is a small stable core plus an ORDERED list
 * of typed fields. The `type` and each field `kind` are RENDER HINTS with graceful fallback — an unknown type
 * renders its fields generically, and an unknown kind renders as text (masked if the field's `secret` flag is
 * set) — so a newer item never breaks an older client and fields are never silently dropped. Masking is a
 * per-field flag defaulted from the kind, so any custom field can be concealed. Dates, PINs, and card numbers
 * are stored as STRINGS to avoid lossy coercion (leading zeros, locale). TOTP stores the otpauth secret, never
 * the momentary code, and the code is derived on the device with the browser's own audited HMAC (Web Crypto).
 *
 * Pure browser code: no dependencies, no Node. Runs the same in the desktop page and the mobile viewer. */
(function (root) {
	'use strict';

	// ---- field-kind vocabulary ----
	// secretDefault: masked unless the field overrides. The other traits drive input type and rendering.
	var KINDS = {
		text: { secretDefault: false },
		secret: { secretDefault: true },
		password: { secretDefault: true },
		multiline: { secretDefault: false, multiline: true },
		pin: { secretDefault: true, numeric: true },
		totp: { secretDefault: true, totp: true },
		url: { secretDefault: false, link: true },
		email: { secretDefault: false, email: true },
		phone: { secretDefault: false, tel: true },
		date: { secretDefault: false, date: true },
		'month-year': { secretDefault: false, month: true },
		boolean: { secretDefault: false, bool: true },
		number: { secretDefault: false, numeric: true }
	};
	function kindInfo(kind) { if (kind === 'otp') kind = 'totp'; return KINDS[kind] || KINDS.text; } // 'otp' is a legacy alias for the canonical 'totp' (an early importer emitted 'otp'); map it so an already-imported one-time code still renders as a live rolling code. Any other unknown kind behaves as text (forward-compatible).
	// Strip characters that can hide or REORDER rendered text — C0/C1 controls, the Arabic letter mark, the LTR/RTL
	// marks, the bidi overrides/embeddings, and the isolates — before any stored value reaches the screen. Values are
	// placed with textContent (never innerHTML), so there is no markup-injection risk here; the risk is a right-to-left
	// override or an invisible control embedded in a value making the DISPLAYED text read differently from what it is —
	// most dangerously in a URL label, where a right-to-left override in the text could visually masquerade as a different address than
	// the link actually opens. Reuse the shared sanitizer's exact character class when the page has loaded safe-text.js,
	// else a byte-identical local copy so this shared module is self-sufficient wherever it runs.
	var DISPLAY_STRIP = (root.VaultSafe && root.VaultSafe.UNSAFE_DISPLAY) || new RegExp("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F\\u061C\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069]", "g");
	function displaySafe(s) { return String(s == null ? '' : s).replace(DISPLAY_STRIP, '�'); }
	// A field is masked when it explicitly says so, else by the kind's default. One place so the editor and the
	// viewer always agree on what to conceal.
	function isSecret(field) { if (!field) return false; if (field.secret === true) return true; if (field.secret === false) return false; return !!kindInfo(field.kind).secretDefault; }

	// SEC-17: the ONE place that decides whether a shown secret's VALUE is kept OUT of the accessibility tree
	// (aria-hidden), so the operating system's screen-reader APIs — which on-device malware and automation read the
	// same way — cannot scrape it. The decision is per SURFACE, not global, because a screen-reader user's needs
	// differ by surface:
	//   - COPY: a value shown only to be copied (a one-time token, a key share, a served password). The Copy button
	//     stays fully accessible, so a screen-reader user copies rather than reading each character — hiding the raw
	//     value costs them nothing and denies an automation the easy read. Hidden by default.
	//   - REVEAL: a value the user reveals to read or transcribe (an item field, a live 2FA code). Announced by
	//     default so a screen-reader user can hear it; hidden only when the user opts into STRICT mode.
	//   - RECOVERY: a shown-once recovery secret the user MUST be able to record. Always announced, even in strict
	//     mode — concealing it from assistive tech would deny a blind user their own recovery key.
	// Returns true when the value node should carry aria-hidden. Pure and total (an unknown surface announces, the
	// safe-for-accessibility default), so it is non-blocking and cannot throw.
	var SECRET_AX = { COPY: 'copy', REVEAL: 'reveal', RECOVERY: 'recovery' };
	function hideSecretFromAx(surface, strict) {
		if (surface === SECRET_AX.COPY) return true;        // copy is the accessible path; hide the raw value
		if (surface === SECRET_AX.RECOVERY) return false;   // must stay perceivable so it can be recorded
		return !!strict;                                     // REVEAL (fields, 2FA code): hide only in strict mode
	}

	// ---- templates (data, not code) ----
	// Each: { type, label, icon, fields: [ {kind, label, secret?} ] }. `note` (a free-text body) is always
	// available on every item, so it is not listed as a field. Ordering here is the on-screen order.
	var TEMPLATES = [
		{ type: 'login', label: 'Login', fields: [
			{ kind: 'text', label: 'Username' },
			{ kind: 'password', label: 'Password' },
			{ kind: 'totp', label: 'One-time code (2FA)' },
			{ kind: 'url', label: 'Website' } ] },
		{ type: 'note', label: 'Secure note', fields: [] },
		{ type: 'card', label: 'Payment card', fields: [
			{ kind: 'text', label: 'Cardholder name' },
			{ kind: 'secret', label: 'Card number' },
			{ kind: 'month-year', label: 'Expires' },
			{ kind: 'pin', label: 'Security code (CVV)' },
			{ kind: 'pin', label: 'Card PIN' } ] },
		{ type: 'identity', label: 'Identity', fields: [
			{ kind: 'text', label: 'Full name' },
			{ kind: 'email', label: 'Email' },
			{ kind: 'phone', label: 'Phone' },
			{ kind: 'text', label: 'Address' },
			{ kind: 'date', label: 'Date of birth' } ] },
		{ type: 'crypto', label: 'Crypto wallet', fields: [
			{ kind: 'text', label: 'Wallet address' },
			{ kind: 'multiline', label: 'Recovery phrase', secret: true },
			{ kind: 'pin', label: 'PIN' } ] },
		{ type: 'apikey', label: 'API credential', fields: [
			{ kind: 'text', label: 'Username / key ID' },
			{ kind: 'secret', label: 'API key / secret' },
			{ kind: 'url', label: 'Endpoint' },
			{ kind: 'date', label: 'Expires' } ] },
		{ type: 'ssh', label: 'SSH key', fields: [
			{ kind: 'multiline', label: 'Private key', secret: true },
			{ kind: 'multiline', label: 'Public key' },
			{ kind: 'text', label: 'Fingerprint' },
			{ kind: 'secret', label: 'Passphrase' } ] },
		{ type: 'wifi', label: 'Wi-Fi network', fields: [
			{ kind: 'text', label: 'Network name (SSID)' },
			{ kind: 'secret', label: 'Password' },
			{ kind: 'text', label: 'Security type' } ] },
		{ type: 'bank', label: 'Bank account', fields: [
			{ kind: 'text', label: 'Bank name' },
			{ kind: 'text', label: 'Account holder' },
			{ kind: 'text', label: 'Routing / sort code' },
			{ kind: 'secret', label: 'Account number' },
			{ kind: 'text', label: 'SWIFT / IBAN' },
			{ kind: 'pin', label: 'PIN' } ] },
		{ type: 'server', label: 'Server / database', fields: [
			{ kind: 'text', label: 'Host' },
			{ kind: 'text', label: 'Port' },
			{ kind: 'text', label: 'Username' },
			{ kind: 'password', label: 'Password' },
			{ kind: 'url', label: 'Connection URL' } ] },
		{ type: 'license', label: 'Software license', fields: [
			{ kind: 'secret', label: 'License key' },
			{ kind: 'text', label: 'Version' },
			{ kind: 'email', label: 'Registered email' },
			{ kind: 'url', label: 'Download' } ] },
		{ type: 'passport', label: 'Passport / ID', fields: [
			{ kind: 'secret', label: 'Document number' },
			{ kind: 'text', label: 'Full name' },
			{ kind: 'text', label: 'Nationality' },
			{ kind: 'date', label: 'Issued' },
			{ kind: 'date', label: 'Expires' } ] },
		{ type: 'membership', label: 'Membership', fields: [
			{ kind: 'text', label: 'Organization' },
			{ kind: 'text', label: 'Member ID' },
			{ kind: 'pin', label: 'PIN' } ] },
		{ type: 'medical', label: 'Medical record', fields: [
			{ kind: 'text', label: 'Provider' },
			{ kind: 'text', label: 'Policy / member number' },
			{ kind: 'multiline', label: 'Details', secret: true } ] }
	];
	var TEMPLATE_BY_TYPE = {}; for (var i = 0; i < TEMPLATES.length; i++) TEMPLATE_BY_TYPE[TEMPLATES[i].type] = TEMPLATES[i];
	function templateFor(type) { return TEMPLATE_BY_TYPE[type] || null; }
	function labelFor(type) { var t = TEMPLATE_BY_TYPE[type]; return t ? t.label : (type ? String(type) : 'Item'); }

	// Our own stroke icons for each item type — the single source for the glyph a type shows in every context (the item
	// badge, the category rail, the native <option> dropdown is text-only). They are plain inline SVG paths (currentColor),
	// so they render pixel-for-pixel the SAME on every platform and browser, unlike an emoji whose shape is the operating
	// system's font. Inner path markup only; iconSvg() wraps it in a sized <svg>. ES5 string map so it also runs in the
	// oldest supported browser.
	var ICON_PATHS = {
		login:      '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.6 12.4 20 3M15.5 7.5 19 11"/>',
		note:       '<path d="M5 3h9l5 5v13H5z"/><path d="M14 3v5h5M8 12h8M8 16h5"/>',
		card:       '<rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20M6 15h4"/>',
		identity:   '<rect x="2" y="4" width="20" height="16" rx="2"/><circle cx="8" cy="11" r="2.4"/><path d="M14 9.5h5M14 13h5M4.6 16.8c.5-1.7 1.9-2.6 3.4-2.6s2.9.9 3.4 2.6"/>',
		crypto:     '<circle cx="12" cy="12" r="9"/><path d="M9.5 8h4.2a2 2 0 0 1 0 4H9.5m0 0h4.4a2 2 0 0 1 0 4H9.5zM9.5 8v8M11 6.3v1.7M11 16v1.7M13 6.3v1.7M13 16v1.7"/>',
		apikey:     '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.6 12.4 19 4l1.6 1.6-2 2 1.6 1.6-2 2-1.6-1.6"/>',
		ssh:        '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M6 9l3 3-3 3M13 15h5"/>',
		wifi:       '<path d="M2 8.8a16 16 0 0 1 20 0M5 12.3a11 11 0 0 1 14 0M8.5 15.8a6 6 0 0 1 7 0"/><circle cx="12" cy="19.4" r="1"/>',
		bank:       '<path d="M3 10l9-6 9 6M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18M3 10h18"/>',
		server:     '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
		license:    '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/>',
		passport:   '<rect x="5" y="2.5" width="14" height="19" rx="2"/><circle cx="12" cy="9" r="3"/><path d="M8.5 15.5h7"/>',
		membership: '<path d="M3 8a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v2.2a2 2 0 0 0 0 3.6V16a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-2.2a2 2 0 0 0 0-3.6z"/><path d="M9 6v12"/>',
		medical:    '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M12 8v8M8 12h8"/>',
		_lock:      '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>'
	};
	function iconPath(type) { return ICON_PATHS[type] || ICON_PATHS._lock; }
	function iconSvg(type) {
		return '<svg class="vs-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + iconPath(type) + '</svg>';
	}

	// Item CATEGORIES — the single source for grouping item types into sidebar sections, used by the password-manager
	// view's category rail. Language-neutral slugs; human labels live in the UI string catalog (notes-mode-text) so a
	// locale can translate them. Derived from the item TYPE only (never from item CONTENT), so grouping and counting a
	// vault's items stays metadata-only: non-blocking, and it never decrypts or reads a secret to place an item.
	var CATEGORY_ORDER = ['logins', 'finance', 'identity', 'keys', 'notes'];
	var CATEGORY_BY_TYPE = {
		login: 'logins',
		card: 'finance', bank: 'finance',
		identity: 'identity', passport: 'identity', membership: 'identity', medical: 'identity',
		crypto: 'keys', apikey: 'keys', ssh: 'keys', wifi: 'keys', server: 'keys', license: 'keys',
		note: 'notes'
	};
	// Unknown/forward-compatible types group under 'keys' (the catch-all technical bucket) rather than vanishing, so a
	// newer item type made by a future client is still listed and counted by an older client.
	function categoryFor(type) { return CATEGORY_BY_TYPE[type] || 'keys'; }

	function genId() { // stable per-field id; hex from crypto when present, else a timestamped fallback
		try { var b = new Uint8Array(6); (root.crypto || {}).getRandomValues(b); return Array.prototype.map.call(b, function (x) { return ('0' + x.toString(16)).slice(-2); }).join(''); }
		catch (_) { return 'f' + Date.now().toString(16) + Math.floor(Math.random() * 1e6).toString(16); }
	}
	// A blank item for a chosen template: the template's field stubs expanded into empty, editable fields.
	function blankItem(type) {
		var tpl = templateFor(type) || templateFor('note');
		return {
			id: null, title: '', type: tpl.type, note: '',
			fields: (tpl.fields || []).map(function (f) { return { id: genId(), kind: f.kind, label: f.label, value: '', secret: f.secret === true ? true : (f.secret === false ? false : undefined) }; })
		};
	}

	// ---- base32 + TOTP (RFC 4226 / 6238), derived on the device ----
	function base32Decode(s) {
		var A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		var clean = String(s || '').toUpperCase().replace(/[=\s-]/g, '');
		var bits = 0, val = 0, out = [];
		for (var i = 0; i < clean.length; i++) { var idx = A.indexOf(clean[i]); if (idx < 0) continue; val = (val << 5) | idx; bits += 5; if (bits >= 8) { bits -= 8; out.push((val >>> bits) & 0xff); } }
		return new Uint8Array(out);
	}
	// Accept a full otpauth:// URI or a bare base32 secret. Returns the parameters needed to derive a code.
	function parseTotp(value) {
		var v = String(value || '').trim();
		var cfg = { secret: '', algorithm: 'SHA1', digits: 6, period: 30, issuer: '', account: '' };
		if (/^otpauth:\/\//i.test(v)) {
			try {
				var u = new URL(v);
				var label = decodeURIComponent((u.pathname || '').replace(/^\/+/, ''));
				if (label.indexOf(':') >= 0) { cfg.issuer = label.split(':')[0]; cfg.account = label.split(':').slice(1).join(':'); } else { cfg.account = label; }
				var q = u.searchParams;
				cfg.secret = q.get('secret') || '';
				if (q.get('issuer')) cfg.issuer = q.get('issuer');
				if (q.get('algorithm')) cfg.algorithm = q.get('algorithm').toUpperCase();
				if (q.get('digits')) cfg.digits = Math.max(6, Math.min(10, parseInt(q.get('digits'), 10) || 6));
				if (q.get('period')) cfg.period = Math.max(5, Math.min(300, parseInt(q.get('period'), 10) || 30));
			} catch (_) { cfg.secret = ''; }
		} else { cfg.secret = v; }
		return cfg;
	}
	var HMAC_HASH = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
	// Compute the current TOTP code and how many seconds remain in its window. Async (Web Crypto HMAC). Rejects
	// if the secret is unusable or Web Crypto is unavailable (a non-secure context) — the caller shows a hint.
	function totpCode(cfg, nowMs) {
		var subtle = (root.crypto || {}).subtle;
		if (!subtle) return Promise.reject(new Error('secure context needed'));
		var key = base32Decode(cfg.secret);
		if (!key.length) return Promise.reject(new Error('no secret'));
		var period = cfg.period || 30, digits = cfg.digits || 6;
		var now = Math.floor((nowMs != null ? nowMs : Date.now()) / 1000);
		var counter = Math.floor(now / period);
		var msg = new Uint8Array(8);
		var c = counter;
		for (var i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
		var hash = HMAC_HASH[cfg.algorithm] || 'SHA-1';
		return subtle.importKey('raw', key, { name: 'HMAC', hash: hash }, false, ['sign'])
			.then(function (k) { return subtle.sign('HMAC', k, msg); })
			.then(function (sig) {
				var h = new Uint8Array(sig);
				var offset = h[h.length - 1] & 0x0f;
				var bin = ((h[offset] & 0x7f) << 24) | (h[offset + 1] << 16) | (h[offset + 2] << 8) | h[offset + 3];
				var code = (bin % Math.pow(10, digits)).toString();
				while (code.length < digits) code = '0' + code;
				return { code: code, secondsRemaining: period - (now % period), period: period };
			});
	}

	// ---- copy to clipboard, then auto-clear ----
	// Copy a value and wipe the clipboard after a timeout so a secret does not linger. Best-effort: a browser
	// cannot read the clipboard back without a permission prompt, so it clears unconditionally after the delay;
	// and it cannot mark the entry "concealed" (macOS org.nspasteboard.ConcealedType) from a web page, so a
	// clipboard-history app may still capture it — a native path would be needed to prevent that.
	var CLIPBOARD_CLEAR_MS = 20000; // the single source for the auto-clear delay (also exported below)
	// The single source for how long a REVEALED secret stays visible before it auto-re-masks (SEC-17): the same
	// window as the clipboard clear, so "how long a secret lingers" has one value. A revealed field reverts to
	// masked after this idle window, shrinking how long the plaintext sits on screen and in the accessibility tree.
	var REVEAL_HIDE_MS = CLIPBOARD_CLEAR_MS;
	var clipboardClearTimer = null;
	function copyToClipboard(text, opts) {
		opts = opts || {};
		var clearMs = opts.clearMs == null ? CLIPBOARD_CLEAR_MS : opts.clearMs;
		if (!root.navigator || !navigator.clipboard || !navigator.clipboard.writeText) return Promise.reject(new Error('clipboard unavailable'));
		return navigator.clipboard.writeText(String(text == null ? '' : text)).then(function () {
			// Keep only ONE pending auto-clear: a new copy cancels the previous copy's timer. Without this the timers
			// stack, and an earlier secret's timer would wipe a value copied AFTER it (clearing it early, less than the
			// intended window after that later copy). The clear now always fires clearMs after the most recent copy.
			if (clipboardClearTimer) { clearTimeout(clipboardClearTimer); clipboardClearTimer = null; }
			if (clearMs > 0) clipboardClearTimer = setTimeout(function () { clipboardClearTimer = null; try { navigator.clipboard.writeText('').catch(function () {}); } catch (_) {} }, clearMs);
			return true;
		});
	}

	// ---- generic AES-GCM open (Web Crypto) ----
	// Decrypt base64/base64url of iv(12)|ciphertext|tag(16) — the layout Kdf.wrapSecret writes — with a raw key.
	// Shared so the notes viewer, the Send page, and anything else open the same sealed shape one way.
	function b64ToBytes(b64) { var s = atob(String(b64 || '').replace(/-/g, '+').replace(/_/g, '/')); var out = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i); return out; }
	function aesGcmOpen(sealedB64, keyBytes) {
		var subtle = (root.crypto || {}).subtle;
		if (!subtle) return Promise.reject(new Error('This browser needs Web Crypto over a secure connection.'));
		var blob = b64ToBytes(sealedB64);
		if (blob.length < 12 + 16) return Promise.reject(new Error('malformed'));
		return subtle.importKey('raw', keyBytes instanceof Uint8Array ? keyBytes : b64ToBytes(keyBytes), { name: 'AES-GCM' }, false, ['decrypt'])
			.then(function (k) { return subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12) }, k, blob.slice(12)); })
			.then(function (pt) { return new TextDecoder().decode(new Uint8Array(pt)); });
	}

	// ---- read-only item rendering (shared DOM) ----
	// One stylesheet, injected once, so every surface that renders an item (the Send page, and any other reader)
	// looks identical with no duplicated CSS. Theme-token driven with safe fallbacks.
	function injectStyleOnce() {
		if (typeof document === 'undefined' || document.getElementById('vs-item-css')) return;
		var css = '.vs-field{border:1px solid var(--border,#e2e6ef);border-radius:10px;padding:8px 10px;margin:0 0 8px;background:var(--panel,#fff)}'
			+ '.vs-label{font-size:12px;font-weight:700;color:var(--muted,#5b6475);margin-bottom:4px}'
			+ '.vs-value{display:flex;align-items:center;gap:8px}'
			+ '.vs-val{flex:1;min-width:0;overflow-wrap:anywhere;font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}'
			+ '.vs-val.vs-masked{letter-spacing:.1em}.vs-val a{color:var(--accent-ink,#1e56d6)}'
			+ '.vs-tools{display:flex;gap:4px;flex:0 0 auto}'
			+ '.vs-btn{min-height:40px;padding:8px 14px;background:var(--panel-2,#f0f2f8);color:var(--text,#1a2233);border:1px solid var(--border,#e2e6ef);border-radius:999px;font-size:13px;cursor:pointer}'
			+ '.vs-totp{display:flex;align-items:center;gap:10px}.vs-totp .vs-code{font:700 20px/1 ui-monospace,Menlo,monospace;letter-spacing:.1em;color:var(--accent,#2f6bff)}.vs-totp .vs-secs{font-size:12px;color:var(--muted,#5b6475)}'
			+ '.vs-note{white-space:pre-wrap;word-break:break-word;font:14px/1.6 ui-monospace,Menlo,monospace;margin:6px 0 0}';
		var el = document.createElement('style'); el.id = 'vs-item-css'; el.textContent = css; document.head.appendChild(el);
	}
	// Render an item ({ title, type, fields, note }) read-only into `container`. Masked secrets reveal on toggle,
	// every field copies (through the auto-clearing clipboard), URLs are launchable only when http(s), and a totp
	// field shows a live rolling code. Values go in via textContent, never innerHTML, so a value cannot inject markup.
	// Returns a cleanup function that stops any live TOTP timers — call it when the view closes.
	function renderItem(container, item, opts) {
		opts = opts || {}; injectStyleOnce();
		var timers = [];
		var toast = opts.toast || function () {};
		function copy(v) { if (!v) return; copyToClipboard(v).then(function () { toast('Copied — clipboard clears shortly'); }, function () { toast('Could not copy'); }); }
		function btn(txt, fn) { var b = document.createElement('button'); b.type = 'button'; b.className = 'vs-btn'; b.textContent = txt; b.addEventListener('click', fn); return b; }
		container.innerHTML = '';
		(item && item.fields || []).forEach(function (f) {
			if (!f) return;
			var info = kindInfo(f.kind), secret = isSecret(f);
			var wrap = document.createElement('div'); wrap.className = 'vs-field';
			var lab = document.createElement('div'); lab.className = 'vs-label'; lab.textContent = displaySafe(f.label || (f.kind || 'Field')); wrap.appendChild(lab);
			if (info.totp) {
				var box = document.createElement('div'); box.className = 'vs-totp'; wrap.appendChild(box);
				var cfg0 = parseTotp(f.value || '');
				if (cfg0.secret) {
					// Build the code, seconds, and Copy nodes ONCE and only UPDATE their text each tick — never rebuild
					// the DOM — so a keyboard or screen-reader user can actually focus and use the Copy button (a
					// per-second rebuild would throw focus away every tick). The Copy handler reads the latest code.
					var cur = '';
					var c = document.createElement('span'); c.className = 'vs-code';
					var s = document.createElement('span'); s.className = 'vs-secs';
					var cp = btn('Copy', function () { copy(cur); });
					box.appendChild(c); box.appendChild(s); box.appendChild(cp);
					var tick = function () { totpCode(parseTotp(f.value || '')).then(function (r) { cur = r.code; c.textContent = r.code.replace(/(\d{3})(\d+)/, '$1 $2'); s.textContent = r.secondsRemaining + 's'; }, function () {}); };
					tick(); timers.push(setInterval(tick, 1000));
				}
				container.appendChild(wrap); return;
			}
			var rowEl = document.createElement('div'); rowEl.className = 'vs-value';
			var val = document.createElement('span'); val.className = 'vs-val' + (secret ? ' vs-masked' : ''); val.setAttribute('dir', 'auto');
			var shown = false;
			function paint() { if (secret && !shown) { val.textContent = '••••••••'; } else if (info.link && f.value && /^https?:\/\//i.test(f.value)) { val.innerHTML = ''; var a = document.createElement('a'); a.href = f.value; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = displaySafe(f.value); val.appendChild(a); } else { val.textContent = displaySafe(f.value || ''); } }
			paint(); rowEl.appendChild(val);
			var tools = document.createElement('div'); tools.className = 'vs-tools';
			if (secret) tools.appendChild(btn('Show', function (e) { shown = !shown; e.target.textContent = shown ? 'Hide' : 'Show'; paint(); }));
			if (f.value) tools.appendChild(btn('Copy', function () { copy(f.value); }));
			rowEl.appendChild(tools); wrap.appendChild(rowEl); container.appendChild(wrap);
		});
		if (item && item.note) { var lab2 = document.createElement('div'); lab2.className = 'vs-label'; lab2.textContent = 'Note'; container.appendChild(lab2); var pre = document.createElement('div'); pre.className = 'vs-note'; pre.setAttribute('dir', 'auto'); pre.textContent = displaySafe(item.note); container.appendChild(pre); }
		return function cleanup() { timers.forEach(function (t) { clearInterval(t); }); timers = []; };
	}

	root.VaultSecret = {
		KINDS: KINDS, kindInfo: kindInfo, isSecret: isSecret,
		TEMPLATES: TEMPLATES, templateFor: templateFor, iconSvg: iconSvg, iconPath: iconPath, labelFor: labelFor,
		CATEGORY_ORDER: CATEGORY_ORDER, categoryFor: categoryFor,
		genId: genId, blankItem: blankItem,
		parseTotp: parseTotp, totpCode: totpCode, base32Decode: base32Decode,
		copyToClipboard: copyToClipboard, aesGcmOpen: aesGcmOpen, b64ToBytes: b64ToBytes, renderItem: renderItem, displaySafe: displaySafe,
		CLIPBOARD_CLEAR_MS: CLIPBOARD_CLEAR_MS,
		REVEAL_HIDE_MS: REVEAL_HIDE_MS,
		SECRET_AX: SECRET_AX, hideSecretFromAx: hideSecretFromAx
	};
})(typeof self !== 'undefined' ? self : this);
