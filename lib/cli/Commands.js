'use strict';
// lib/Commands.js — every command-line command lives here. The entry point (vaultonaut.js) is a
// slim launcher that parses arguments and hands off to dispatch(); all command logic, prompts, and
// help text are in this module. Options come from arguments only — never environment variables.

const vdisk = require('../index');
const prompt = require('./prompt');
const OwnerClient = require('../net/OwnerClient');
const State = require('../vault/State');
const Brand = require('../Brand');
const ProcRegistry = require('../ops/ProcRegistry');
const Common = require('../Common');
const path = require('path');
const fs = require('fs');
const { spawn } = require('child_process'); // core module; used by the Windows supervisor, the browser opener, and the detached-service launcher

// Format a timestamp for display. An expiry epoch can arrive as a number OR as a numeric string; coerce an
// all-digits value to a number first so it never renders as "Invalid Date", while leaving ISO date strings
// untouched. One helper so every displayed time is coerced the same way and cannot drift between call sites.
function fmtTime(x) {
	if (x == null || x === '') return '';
	const n = (typeof x === 'string' && /^\d+$/.test(x)) ? Number(x) : x;
	const d = new Date(n);
	return isNaN(d.getTime()) ? String(x) : d.toLocaleString();
}

// A compact one-line preview of a change list (added/removed/modified), capped so a huge set stays
// readable. Shared by the mount tamper warning and the seal preview; the audit report prints the
// full list instead (one per line) since the user asked to see everything there.
function changePreview(label, arr, max = 20) {
	if (!arr || !arr.length) return;
	console.log('  ' + label + ' (' + arr.length + '): ' + arr.slice(0, max).join(', ') + (arr.length > max ? ', …' : ''));
}

// A consequential-action gate for expert-only, hard-to-reverse changes (decoy, travel, emergency): require the
// user to type "I understand" before proceeding. Returns true to go ahead, false (after saying so) to cancel.
// Single-sourced so every such gate reads and behaves identically.
async function confirmUnderstand() {
	const ack = await prompt.line('Type "I understand" to continue: ');
	if (ack.toLowerCase() === 'i understand') return true;
	console.log('Canceled — nothing was changed.');
	return false;
}

// A typed-name gate for hard-to-reverse actions on a specific vault (rotate, remove a member or device with
// re-encryption, secure-remove): the user must type the vault's exact display name to proceed. Single-sourced so the
// compare behaves identically everywhere — trimmed, so stray trailing whitespace never silently defeats the gate.
// `buildPrompt(name)` returns the question to ask; on a mismatch this prints `cancelMsg` and returns false.
async function confirmVaultName(target, buildPrompt, cancelMsg) {
	// Prompt with the friendly title an opaque vault shows (folder name otherwise), and accept either that title or the
	// opaque folder name — so the confirmation matches what the user sees, however this machine labels the vault.
	const name = await vdisk.friendlyName(target);
	const folder = vdisk.displayName(target);
	const ans = (await prompt.line(buildPrompt(name))).trim();
	if (ans === name || ans === folder) return true;
	console.log(cancelMsg);
	return false;
}

// A single-line progress meter for long self-heal operations, so the terminal always shows work is
// happening (a TTY updates one line in place; a redirected stdout stays quiet to avoid log spam).
// Returns an onProgress callback with a .done() to finish the line.
function cliProgress(opts = {}) {
	const stream = opts.stream || process.stdout; // rotate reports on stderr so its result lines stay clean on stdout
	const tty = stream.isTTY;
	let active = false;
	const onProgress = (p) => {
		if (!p || !tty) return;
		active = true;
		// Redraw one line with \r; pad to a fixed width so a shorter label fully overwrites a longer
		// previous one (no ANSI codes, so it stays correct on every terminal).
		const line = (p.label ? p.label + ' ' : '') + (p.percent == null ? '' : p.percent + '%');
		stream.write('\r' + line.padEnd(42));
	};
	onProgress.done = () => { if (active && tty) stream.write('\n'); active = false; }; // keep the final line, move on
	return onProgress;
}

// Flags that take NO value — simple on/off switches. The parser must know these so a switch placed BEFORE a
// positional (for example `unmount --force /path`) does not swallow the path as its value and leave the command with
// no target. Value-taking flags are deliberately NOT listed and keep the `--flag value` and `--flag=value` forms;
// listing a value flag here by mistake would break its space-separated form, so a flag is added only once it is
// confirmed value-less. Kept in sync with the handlers by lib/test/cliparse.js.
const BOOLEAN_FLAGS = new Set([
	'force', 'yes', 'read-only', 'panic', 'thorough', 'soft', 'latest', 'supervised', 'child', 'quick', 'heal',
	'recover', 'streaming', 'working-disk', 'allow-other', 'no-keep', 'no-key', 'no-password', 'no-shortcut',
	'keep-cache', 'off', 'list', 'content', 'in', 'no-refresh', 'worm', 'write', 'desktop', 'diagnostic-log',
	'dry-run', 'skip-duplicates', 'json', 'lan', 'wan', 'onion', 'single-hop', 'stable-address', 'new-address', 'opaque', 'anonymize',
	'deep', 'never',
]);
// Value-taking flags (the `--flag value` / `--flag=value` forms). Kept complete so the unknown-flag warning below
// never fires on a real flag; lib/test/cliparse.js pins that every flag a handler reads appears here or in
// BOOLEAN_FLAGS. `data-dir` and `dns-order` are consumed upstream (vaultonaut.js / DnsOrder) before dispatch, so they
// are listed here too — otherwise the warning would flag them as unknown.
const VALUE_FLAGS = new Set([
	'allow-ip', 'bind', 'cache-dir', 'cache-size', 'client-id', 'client-secret', 'cloud', 'contact', 'contact-key',
	'daily', 'data-dir', 'date', 'deny-ip', 'dest', 'dns-order', 'every', 'expect', 'expires', 'folders', 'from',
	'fuse-backend', 'grace-days', 'inactive-days', 'k', 'kdf', 'keep', 'key', 'key-shares', 'keyfile', 'keys',
	'label', 'member-key', 'mountpoint', 'name', 'need', 'out', 'port', 'ports', 'read-cap', 'ready-token', 'shell-token', 'reason',
	'scope', 'days',
	'redundancy', 'relay', 'remote-path', 'retain-days', 'secrets-file', 'shards', 'shares', 'signature', 'threshold',
	'description', 'title',
	'to', 'token', 'token-file', 'trustees', 'trustees-file', 'tsa', 'type', 'url', 'user', 'vfs-cache-mode', 'volname',
	'worm-mode', 'format', 'host', 'relay-code',
]);
// Every flag this tool understands. A `--flag` NOT in here is a typo (or from a newer version) — warned about, not
// silently ignored. Silent-ignore was a real footgun: a misspelled security switch (e.g. "--reed-only") dropped the
// user's intent and mounted read-WRITE. The warning is non-fatal so a forward-compatible flag from a newer build
// still runs; it just tells the user their option was not applied.
const KNOWN_FLAGS = new Set([...BOOLEAN_FLAGS, ...VALUE_FLAGS]);

// ---- --json output mode ----
// A global --json flag makes the CLI print exactly ONE JSON object on stdout instead of human text, so scripts and
// other tools can consume it. The envelope is universal: { ok: true, ... } on success (with a command's structured
// data when it provides some via jsonData), or { ok: false, error: { code, message } } on failure, with the exit code
// preserved. Human console.log output is routed to stderr in this mode (see vaultonaut.js), keeping stdout clean.
// Additive and future-proof: a command that has not opted into structured data still returns a valid { ok: true }, and
// any command can attach data later by calling jsonData(). All of this is a tiny synchronous string op — non-blocking.
let _jsonData;
function jsonData(obj) { _jsonData = obj; } // a handler attaches its structured result; consumed only when --json is set
function takeJsonData() { const d = _jsonData; _jsonData = undefined; return d; }
// A STABLE error code so a script can branch without parsing prose. Prefer an explicit e.code (many Vault errors set
// one, e.g. MIRROR_IN_USE / VAULT_LOCKED); otherwise map a few common message shapes; else a generic ERROR.
function jsonErrorCode(e) {
	const code = e && e.code;
	if (typeof code === 'string' && /^[A-Z][A-Z0-9_]*$/.test(code)) return code;
	const m = String((e && e.message) || '');
	if (/password is incorrect|wrong password/i.test(m)) return 'WRONG_PASSWORD';
	if (/read-only/i.test(m)) return 'READ_ONLY';
	if (/not a vault|no such vault|unknown vault|no vault found|could not find the vault/i.test(m)) return 'NOT_A_VAULT';
	if (/in use|another machine|is busy|is locked/i.test(m)) return 'BUSY';
	if (/^usage:/i.test(m)) return 'USAGE';
	return 'ERROR';
}
function warnUnknownFlags(flags) {
	for (const k of Object.keys(flags)) {
		if (!KNOWN_FLAGS.has(k)) Common.warn('Ignoring unknown option "--' + k + '" — check the spelling. Run "' + Brand.cli + ' help" to see the options.');
	}
}

function parse(argv) {
	const positionals = [];
	const flags = {};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (a.startsWith('--')) {
			const body = a.slice(2);
			// Support BOTH "--flag value" and "--flag=value". Without the "=" form a value joined with "="
			// silently misfired: "--flag=value" set the bogus key "flag=value" to true and left the real flag
			// undefined, so a handler used its default — a silent, sometimes security-relevant wrong result
			// (e.g. "--kdf=high" quietly created a standard-strength vault; "--expires=7" minted a share with no
			// expiry). Splitting on the first "=" binds the value to the flag as the user intended.
			const eq = body.indexOf('=');
			if (eq >= 0) { flags[body.slice(0, eq)] = body.slice(eq + 1); continue; }
			const key = body;
			if (BOOLEAN_FLAGS.has(key)) { flags[key] = true; continue; } // a switch never consumes the next token, so it can precede a positional
			const next = argv[i + 1];
			if (next === undefined || next.startsWith('--')) { flags[key] = true; }
			else { flags[key] = next; i++; }
		} else positionals.push(a);
	}
	return { positionals, flags };
}

// Validate a --port value to a whole number in 1..65535, or return `dflt` when the flag is absent. Throws a
// clear usage line on a present-but-invalid value, so a typo (or a bare "--port" that parses as `true`, or a
// non-numeric value) is rejected up front instead of silently falling back to the default or handing NaN to the
// listener to fail later with an opaque bind error. One helper so every port flag is checked the same way.
function parsePort(flag, dflt) {
	if (flag === undefined) return dflt;
	// Require ALL digits: parseInt is lenient (it would turn "7420x" into 7420 or "74.9" into 74), which would
	// silently bind a surprising port on a typo. Reject anything that is not a plain whole number.
	const s = String(flag).trim();
	const n = /^\d+$/.test(s) ? parseInt(s, 10) : NaN;
	if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error('--port must be a whole number from 1 to 65535 (for example, --port ' + (dflt || Common.DEFAULT_UI_PORT) + ').');
	return n;
}

// Resolve a relay token from --token or --token-file, keeping the secret OFF the command line where argv is
// world-readable (via ps / /proc/<pid>/cmdline on a shared or public host). Returns { token, provided }; both the
// serve node and the relay hub use this so the two agree. A bare --token (no value) parses to boolean true and is
// rejected rather than used as the literal token.
async function resolveToken(flags, { required = false, what = 'the relay token' } = {}) {
	// A bare --token (no value) parses to boolean true. Reject it outright rather than silently treating it as absent:
	// on the hub that would quietly MINT A NEW token (invalidating every node already configured with the real one), and
	// on a node it would fall to the generic "required" error. Either way the user meant to pass a value and mistyped.
	if (flags.token === true || flags.token === '') throw new Error('--token needs a value (' + what + '). To keep it off the command line, pass --token-file <path> instead.'); // a bare --token (true) OR an empty --token= must be rejected, not silently treated as absent — on the hub that would mint a NEW token and invalidate every configured node
	let token = (typeof flags.token === 'string' && flags.token) ? flags.token : null;
	let provided = !!token;
	if (!token && flags['token-file']) {
		try { token = (await Common.readFileCapped(flags['token-file'], 64 * 1024, 'utf8')).trim(); } // a token is a short line; cap the read so a huge path can't be slurped into memory on a public relay/serve host
		catch (_) { throw new Error('Could not read the token file: ' + flags['token-file']); }
		if (!token) throw new Error('The token file is empty: ' + flags['token-file']);
		provided = true;
	}
	if (required && !token) throw new Error('A token is required — pass --token <value> or, to keep it off the command line, --token-file <path> (for ' + what + ').');
	return { token, provided };
}

let HELP_CACHE = null;
// The help copy lives in lib/templates/help.txt, written with the default names; the product identity is
// substituted in from Brand at print time, so a rename needs no edits to the copy. Command invocations, the
// pack extension, the mount-dir folder, and the banner name all follow Brand. Read once and cached (a one-shot
// CLI path over a local file, so a synchronous read is fine here).
function help() {
	if (HELP_CACHE === null) {
		try { HELP_CACHE = fs.readFileSync(path.join(__dirname, '..', 'templates', 'help.txt'), 'utf8').replace(/\n$/, ''); }
		catch (_) { HELP_CACHE = 'Virtual Disk — help is unavailable (lib/templates/help.txt is missing from this install).'; }
	}
	console.log(HELP_CACHE
		.replace(/^Virtual Disk —/, Brand.name + ' —')                 // banner
		.replace(/\bnode vaultonaut\.js\b/g, 'node ' + Brand.slug + '.js') // the "run from the folder" form (rename-safe)
		.replace(/^(\s*)vdisk /gm, `$1${Brand.cli} `)                  // command invocations
		.replace(/~\/Virtual Disks\//g, '~/' + Brand.mountDirName + '/') // default mount root
		.replace(/\.vdisk\b/g, Brand.packExt));                        // portable-container extension
}

let NOTICES_CACHE = null;
// Advisory blocks for expert / hard-to-reverse actions (decoy, travel, emergency, rotate) live in
// lib/templates/notices.txt, one [section] per block, so the copy is edited as text rather than as sequences of
// console.log calls — the same reason the help text is externalized. Product names are substituted at print time
// (rename-safe), like help(). Read once and parsed into sections; a one-shot CLI path over a local file.
function notice(key) {
	if (NOTICES_CACHE === null) {
		NOTICES_CACHE = {};
		try {
			const raw = fs.readFileSync(path.join(__dirname, '..', 'templates', 'notices.txt'), 'utf8');
			let cur = null, buf = [];
			for (const line of raw.split(/\r?\n/)) { // tolerate CRLF (a Windows checkout with autocrlf) so no line keeps a trailing carriage return
				const m = /^\[(.+)\]\s*$/.exec(line);
				if (m) { if (cur) NOTICES_CACHE[cur] = buf.join('\n').replace(/^\n+|\n+$/g, ''); cur = m[1]; buf = []; }
				else if (cur !== null) buf.push(line);
			}
			if (cur) NOTICES_CACHE[cur] = buf.join('\n').replace(/^\n+|\n+$/g, '');
		} catch (_) { /* a missing notices file just yields empty blocks; the action still proceeds */ }
	}
	return (NOTICES_CACHE[key] || '')
		.replace(/^(\s*)vdisk /gm, `$1${Brand.cli} `)   // any command reference stays rename-safe
		.replace(/\.vdisk\b/g, Brand.packExt);
}

// Validate an optional --kdf security level against the single source of truth (Kdf.LEVELS). Higher
// levels are costlier to brute-force, slightly slower to unlock, and need more RAM to open.
function requireKdfLevel(flags) {
	const level = flags.kdf;
	if (level && !vdisk.kdfLevels.includes(level)) throw new Error('Unknown --kdf level "' + level + '". Choose ' + vdisk.kdfLevels.join(', ') + '.');
	return level;
}

// Validate the optional --expires flag shared by read-cap and share-seal: absent means "never expires", otherwise it
// must be a positive number of days. One helper so both share-minting commands check and word it identically.
function requireExpiresDays(flags) {
	// A BARE `--expires` (no value) parses as the boolean true, and Number(true) === 1 would sneak past a plain
	// `> 0` check and silently mint a 1-day share. Reject the bare flag explicitly, alongside a non-positive value.
	if (flags.expires !== undefined && (flags.expires === true || !(Number(flags.expires) > 0))) {
		throw new Error('--expires needs a positive number of days, for example --expires 7. Omit it for a share that never expires.');
	}
}

async function cmdCreate(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' create <path> [--cloud <remote-id> --remote-path <folder>]');
	const level = requireKdfLevel(flags);
	// A cloud vault keeps its keys local but stores the encrypted data on a saved cloud remote (see `cloud add`).
	const cloud = flags.cloud ? { remoteId: flags.cloud, remotePath: flags['remote-path'] || '' } : undefined;
	// Tamper-proof (WORM) mode locks each uploaded version for a retention window (S3 / S3-compatible only).
	let worm;
	if (flags.worm || flags['retain-days']) {
		if (!cloud) throw new Error('--worm needs a cloud vault on S3 or S3-compatible storage (add --cloud <id> --remote-path <bucket/...>).');
		if (flags['retain-days'] === true) throw new Error('--retain-days needs a number of days, for example --retain-days 30 (a bare --retain-days is not a value).'); // a bare flag parses to true → Number(true) is 1, which would silently mean a 1-day lock
		const retainDays = Number(flags['retain-days']);
		if (!(Number.isFinite(retainDays) && retainDays > 0)) throw new Error('--worm needs --retain-days <N> (how many days each version stays locked, at least 1).'); // Number.isFinite rejects a non-finite value like "1e999" -> Infinity up front
		const mode = String(flags['worm-mode'] || 'governance').toLowerCase();
		if (mode === 'compliance') console.log('WARNING: compliance mode is irreversible — until each version\'s retention expires, NOBODY (not even you, not even the account owner) can delete or overwrite it. Storage keeps growing with every edit, and the only early-out is closing the cloud account. Use governance mode unless you specifically need this.');
		else console.log('Note: governance mode locks each version against ordinary changes, but the storage ACCOUNT OWNER (with bypass permission) can still delete a locked version before it expires. For a lock no one can bypass, use --worm-mode compliance (irreversible — read its warning first).');
		worm = { mode: mode === 'compliance' ? 'compliance' : 'governance', retainDays };
	}
	const password = await prompt.newPassword('Password');
	// --opaque stores the vault under a folder named by its own id (revealing nothing on disk); the name you typed is
	// kept encrypted and shown once you unlock it. Without the flag the folder keeps the name you gave (the default).
	const res = await vdisk.create(target, { password, level, cloud, worm, opaque: !!flags.opaque });
	console.log('Created ' + (worm ? 'tamper-proof ' : '') + (cloud ? 'cloud ' : '') + 'vault at ' + res.vault + (level && level !== 'standard' ? ' (security level: ' + level + ')' : ''));
	if (flags.opaque) console.log('The folder name is an opaque id; the name you typed is stored encrypted and appears once the vault is unlocked. View or change it with:  ' + Brand.cli + ' name "' + res.vault + '"');
	if (res.identity) console.log('Vault identity: ' + res.identity + '\n  Record this somewhere safe and separate (it never changes). It is how you — or anyone you give a proof to — later confirm a copy is genuinely this vault. A Recovery Kit ("' + Brand.cli + ' recovery-kit") saves it for you.');
	if (worm) console.log('Tamper-proof (' + worm.mode + ', ' + worm.retainDays + '-day lock): edits and deletes become new, locked versions — storage grows with churn, and locked versions cannot be reclaimed until they age out. Add a lifecycle rule at your provider to expire old versions after the lock window if you want that space back.');
	console.log('Mount it with:  ' + Brand.cli + ' mount "' + res.vault + '"');
}

// Cloud storage backends: saved, reusable references to a remote (s3, b2, webdav, …) a cloud vault stores on.
async function cmdCloud(pos, flags) {
	const sub = (pos[0] || 'list').toLowerCase();
	if (sub === 'list') {
		const remotes = await vdisk.listCloudRemotes();
		if (!remotes.length) { console.log('No cloud storage configured. Add one with:\n  ' + Brand.cli + ' cloud add --type <s3|b2|webdav|…> [--label <name>] key=value …'); return; }
		remotes.forEach(r => console.log('  ' + r.id + '   ' + r.type + '   ' + (r.label || '')));
		return;
	}
	if (sub === 'remove') { const id = pos[1]; if (!id) throw new Error('Usage: ' + Brand.cli + ' cloud remove <id>'); await vdisk.removeCloudRemote(id); console.log('Removed cloud storage ' + id + '.'); return; }
	if (sub === 'test') { const id = pos[1]; if (!id) throw new Error('Usage: ' + Brand.cli + ' cloud test <id> [remote-path]'); const r = await vdisk.testCloudRemote(id, pos[2] || ''); console.log(r.ok ? 'Reachable — ' + r.detail : 'Not reachable — ' + r.detail); if (!r.ok) process.exitCode = 1; return; } // non-zero on failure so a script can gate on reachability, matching peer-test
	if (sub === 'connect') {
		// A bare `--type` (no value) parses to boolean true; guard so it yields the clear usage line below, not a raw
		// "true.toLowerCase is not a function" crash. pos[1] is a positional, always a string or undefined.
		const type = (pos[1] || (typeof flags.type === 'string' ? flags.type : '') || '').toLowerCase();
		if (!type || !vdisk.isOAuthBackend(type)) throw new Error('Usage: ' + Brand.cli + ' cloud connect <drive|dropbox|onedrive> [--label <name>] [--client-id <id> --client-secret <secret>]');
		console.log('Signing in to ' + type + ' in your browser. If it does not open automatically, open the link below.');
		const res = await vdisk.cloudAuthorize(type, { clientId: flags['client-id'], clientSecret: flags['client-secret'], onUrl: (url) => { console.log('\n  ' + url + '\n'); openUrl(url); } });
		const r = await vdisk.saveCloudOAuth({ label: flags.label, type, token: res.token, clientId: flags['client-id'], clientSecret: flags['client-secret'] });
		console.log('Connected ' + type + ' (id ' + r.id + ').');
		console.log('Create a vault on it with:\n  ' + Brand.cli + ' create <path> --cloud ' + r.id + ' --remote-path <folder>');
		return;
	}
	if (sub === 'add') {
		const type = (typeof flags.type === 'string') ? flags.type : ''; // a bare `--type` parses to boolean true; treat it as missing so the usage line fires
		if (!type) throw new Error('Usage: ' + Brand.cli + ' cloud add --type <type> [--label <name>] [--secrets-file <path>] key=value …');
		// Auto-classify each key=value: password-type fields are engine-obscured, other known-secret fields are
		// stored encrypted and written verbatim, everything else is a plain option. Covers s3/b2/webdav directly.
		const OBSCURE = new Set(['pass', 'password', 'key_file_pass']);
		const PLAINSEC = new Set(['secret_access_key', 'key', 'token', 'sas_url', 'client_secret', 'account']);
		const opts = {}, secretsPlain = {}, secretsObscure = {};
		// Pairs may be given on the command line OR, to keep long-lived cloud secrets OFF argv (world-readable via
		// ps / /proc/<pid>/cmdline on a shared machine), in a --secrets-file: one key=value per line, with blank
		// lines and #-comments ignored. Both sources are classified identically.
		const pairs = pos.slice(1);
		if (flags['secrets-file']) {
			let text; try { text = await Common.readFileCapped(String(flags['secrets-file']), 100 * 1024 * 1024, 'utf8'); } catch (_) { throw new Error('Could not read the secrets file "' + flags['secrets-file'] + '". Check the path and that the file exists.'); }
			for (const line of text.split(/\r?\n/)) { const t = line.trim(); if (t && !t.startsWith('#')) pairs.push(t); }
		}
		for (const kv of pairs) { const i = kv.indexOf('='); if (i < 0) continue; const k = kv.slice(0, i).trim(), v = kv.slice(i + 1); if (OBSCURE.has(k)) secretsObscure[k] = v; else if (PLAINSEC.has(k)) secretsPlain[k] = v; else opts[k] = v; }
		const r = await vdisk.saveCloudRemote({ type, label: flags.label, opts, secretsPlain, secretsObscure });
		console.log('Added cloud storage "' + (flags.label || type) + '" (id ' + r.id + ').');
		console.log('Create a vault on it with:\n  ' + Brand.cli + ' create <path> --cloud ' + r.id + ' --remote-path <folder>');
		return;
	}
	throw new Error('Usage: ' + Brand.cli + ' cloud <list|connect|add|remove|test>');
}
// Best-effort open a URL in the user's browser (for the OAuth consent page). Never throws — the URL is also
// printed, so a headless machine can still copy it. Delegates to the one shared opener so Windows uses the
// reliable `cmd /c start` form rather than `explorer`, which can open a file window instead of the browser.
function openUrl(url) { openInBrowser(url); }

async function cmdImport(pos, flags) {
	const [source, target] = pos;
	if (!source) throw new Error('Usage: ' + Brand.cli + ' import <folder> [vault-path]   (creates a new vault from an existing folder)');
	const level = requireKdfLevel(flags);
	// Default the vault path to "<folder><vaultExt>" next to the source when not given.
	const dest = target || (path.resolve(source).replace(/[\\/]+$/, '') + Brand.vaultExt);
	const password = await prompt.newPassword('Password');
	const r = await vdisk.importFolder(dest, { password, sourceDir: source, level, opaque: !!flags.opaque });
	console.log('Imported ' + r.count + ' file' + (r.count === 1 ? '' : 's') + ' into a new vault at ' + r.vault + '.');
	console.log('Your original files at ' + r.source + ' are unchanged. Once you have confirmed the vault opens and');
	console.log('holds everything, delete the originals yourself (and keep your system disk encrypted so no plaintext');
	console.log('remnants remain). Mount it with:  ' + Brand.cli + ' mount "' + r.vault + '"');
}

async function cmdNotesImport(pos, flags) {
	const [file, target] = pos;
	if (!file || !target) throw new Error('Usage: ' + Brand.cli + ' notes-import <file> <vault>   (import logins and notes from a .csv, a Bitwarden .json, or a 1Password .1pux export into an OPEN vault; add --format csv|bitwarden|1pux|auto, --dry-run, or --skip-duplicates)');
	let text; // read as a Buffer: a .1pux is a binary ZIP, and NotesImport handles a Buffer or a text file the same way
	try { text = await Common.readFileCapped(file, 100 * 1024 * 1024); } catch (e) { throw new Error('Could not read the import file "' + file + '": ' + (e && e.message || e)); } // capped + async: stat-and-refuse an over-100MB file without reading it into memory or blocking the loop
	const r = await vdisk.notesImport(target, { text, format: flags.format, filename: file, skipDuplicates: !!flags['skip-duplicates'], dryRun: !!flags['dry-run'] });
	const types = Object.keys(r.byType || {}).sort().map((t) => r.byType[t] + ' ' + t).join(', ');
	if (r.dryRun) {
		console.log('Dry run — nothing was written. Detected ' + r.total + ' item' + (r.total === 1 ? '' : 's') + ' (' + r.format + ' export)' + (types ? ': ' + types : '') + '.');
		console.log('Run the same command without --dry-run to import them into the open vault.');
		return;
	}
	console.log('Imported ' + r.imported + ' item' + (r.imported === 1 ? '' : 's') + ' from a ' + r.format + ' export' + (types ? ' (' + types + ')' : '') + '.');
	if (r.skipped) console.log('Skipped ' + r.skipped + ' item' + (r.skipped === 1 ? '' : 's') + ' that already existed (matched by title and type).');
	console.log('Your export file at "' + file + '" still holds those secrets in the clear — delete it securely now that the import is done.');
}

async function cmdPasswd(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' passwd <path>');
	const oldPassword = await prompt.hidden('Current password: ');
	const newPassword = await prompt.newPassword('New password');
	await vdisk.changePassword(target, { oldPassword, newPassword });
	console.log('Password changed. Use the new password from now on — the old one no longer opens this vault.');
}

async function cmdKeys(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' keys <path>');
	const { slots, level } = await vdisk.listKeys(target);
	jsonData({ level, slots });
	if (!slots.length) { console.log('This vault has no key slots (it predates them).'); return; }
	console.log('Keys for this vault (' + slots.length + ', security level: ' + level + '):');
	for (const s of slots) console.log('  ' + s.id + '  [' + (s.kind || 'password') + ']  ' + (s.keyfileName || s.label || '') + (s.createdAt ? '  — added ' + s.createdAt : ''));
	console.log('\nAdd one with "' + Brand.cli + ' addkey", a recovery key with "' + Brand.cli + ' recovery", remove one with "' + Brand.cli + ' rmkey <path> <id>".');
}

// Show or change a vault's encrypted name (title) and description. The metadata is sealed with the vault key, so it
// needs the password: viewing needs any password that opens the vault; changing needs the read-write password. With
// no new value it prints the current metadata; a positional value or --title sets the title, --description the note.
async function cmdName(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' name <path> ["New title"] [--description "text"]');
	const password = await prompt.hidden('Password: ');
	const newTitle = (typeof flags.title === 'string') ? flags.title : (pos[1] != null ? String(pos[1]) : undefined);
	const newDesc = (typeof flags.description === 'string') ? flags.description : undefined;
	if (flags.anonymize) {
		// Save any name/description given first (so it is kept once the folder loses its name), then rename the folder
		// to an opaque id. The vault must be unmounted.
		if (newTitle !== undefined || newDesc !== undefined) {
			const f = {}; if (newTitle !== undefined) f.title = newTitle; if (newDesc !== undefined) f.description = newDesc;
			await vdisk.setVaultMeta(target, { password, fields: f });
		}
		const a = await vdisk.anonymizeVault(target, { password });
		console.log(a.alreadyOpaque ? 'This vault\'s folder name is already hidden.' : ('The folder name is now hidden. The vault is at ' + a.vault + ' and shows as "' + (a.title || '(no name)') + '" in the app.'));
		return;
	}
	if (newTitle === undefined && newDesc === undefined) {
		const r = await vdisk.getVaultMeta(target, password);
		console.log('Title:       ' + (r.meta.title || '(none — the list shows the folder name)'));
		console.log('Description: ' + (r.meta.description || '(none)'));
		return;
	}
	const fields = {};
	if (newTitle !== undefined) fields.title = newTitle;
	if (newDesc !== undefined) fields.description = newDesc;
	const r = await vdisk.setVaultMeta(target, { password, fields });
	console.log('Updated. Title: ' + (r.meta.title || '(none)') + (r.meta.description ? ' — Description: ' + r.meta.description : ''));
}

async function cmdAddKey(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' addkey <path>');
	const password = await prompt.hidden('Current password: ');
	const newPassword = await prompt.newPassword('New password to add');
	const r = await vdisk.addKey(target, { password, newPassword, label: flags.label });
	console.log('Added. This vault now opens with ' + r.count + ' keys. Any of them unlocks it; none re-encrypts your files.');
}

async function cmdAddKeyfile(pos, flags) {
	const [target, keyfile] = pos;
	if (!target || !keyfile) throw new Error('Usage: ' + Brand.cli + ' addkeyfile <path> <keyfile>');
	const password = await prompt.hidden('Current password: ');
	const keyfileDigest = await vdisk.keyfileDigestFromFile(keyfile);
	const r = await vdisk.addKeyfile(target, { password, keyfileDigest, keyfileName: path.basename(keyfile), label: flags.label });
	console.log('Added a keyfile. This vault now opens with ' + r.count + ' keys — the keyfile unlocks it on its own:');
	console.log('    ' + Brand.cli + ' mount "' + target + '" --keyfile "' + keyfile + '"');
	console.log('Keep the keyfile safe and separate (e.g. on a USB stick). Anyone with the file can unlock the vault,');
	console.log('and losing it removes that way in — your password still works unless you remove its key.');
}

async function cmdRecovery(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' recovery <path>');
	const password = await prompt.hidden('Current password: ');
	const r = await vdisk.addRecoveryKey(target, { password });
	console.log('\nRecovery key (store it safely — it is shown ONCE and opens this vault):\n');
	console.log('    ' + r.recoveryKey + '\n');
	console.log('Keep it somewhere separate from the vault. Enter it like a password to recover access.');
}

// Add a read-only password: opens the vault for reading but can never change it. Authorizing it needs
// a read-write password (only an owner can hand out read access).
async function cmdReadOnly(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' read-only <path>');
	const password = await prompt.hidden('Current read-write password: ');
	const readOnlyPassword = await prompt.newPassword('New read-only password');
	await vdisk.addReadOnlyKey(target, { password, readOnlyPassword });
	console.log('Read-only password added. Someone who unlocks with it can read the vault but cannot change it — it mounts read-only, and cannot add keys or take snapshots.');
}

// Mint a shareable read capability: a token that opens a COPY of the vault read-only, with no password.
// Optional --expires <days> sets a client-enforced expiry; --label names it in the "who has access" list.
async function cmdReadCap(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' read-cap <path> [--expires <days>] [--label <name>]');
	requireExpiresDays(flags);
	const password = await prompt.hidden('Password: ');
	const { token, sid, exp } = await vdisk.makeReadCap(target, { password, label: flags.label, expiryDays: flags.expires });
	console.log('\nRead capability (grants READ-ONLY access to a copy of this vault):\n');
	console.log('    ' + token + '\n');
	console.log('Share id: ' + sid + (exp ? '   expires ' + fmtTime(exp) : '   no expiry'));
	console.log('\nShare it together with a copy of the ' + Brand.vaultExt + ' folder. The recipient opens it with:');
	console.log('    ' + Brand.cli + ' mount <copy> --read-cap <token>');
	console.log('It carries the read key, so treat it like a password — anyone with it can read the contents.');
	console.log('See who has access with "' + Brand.cli + ' shares ' + target + '"; revoke with "' + Brand.cli + ' revoke-share ' + target + ' ' + sid + '".');
	console.log('Note: expiry and revocation apply going forward and to a served node; they cannot recall a');
	console.log('copy someone already downloaded. To cut off a leaked read key for good, re-encrypt the vault.');
}

// Portable, offline sharing to a recipient's public key. Three steps: the recipient makes a keypair and sends
// their public key; the sender seals a read cap to it; the recipient opens the bundle with their private key.
// Reuses the same contact keypair and post-quantum seal as emergency access — here the payload is a read cap.
async function cmdShareKeypair() {
	const kp = vdisk.emergencyKeypair(); // the very keypair the seal/open below use
	console.log('The RECIPIENT runs this and keeps it safe. Send the sender ONLY the public key; never share the private key.\n');
	console.log('PUBLIC key (give this to whoever is sharing the vault with you):\n  ' + kp.publicKey + '\n');
	console.log('PRIVATE key (keep this secret — it is how you open a sealed share):\n  ' + kp.privateKey);
}

async function cmdShareSeal(pos, flags) {
	requireStringFlag(flags, 'out', '--out share.json'); // a bare --out would otherwise write to a file literally named "true"
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' share-seal <path> --to <public-key|file> [--expires <days>] [--label <name>] [--out <file>]');
	const recipientPub = readKeyArg(flags.to);
	if (!recipientPub) throw new Error('Provide the recipient\'s public key with --to <public-key|file> (they make one with "' + Brand.cli + ' share-keypair").');
	requireExpiresDays(flags);
	const password = await prompt.hidden('Password: ');
	const { bundle, exp, pq } = await vdisk.shareSeal(target, { password, recipientPub, label: flags.label, expiryDays: flags.expires });
	const json = JSON.stringify(bundle, null, 2);
	if (flags.out) {
		try { fs.writeFileSync(String(flags.out), json, { mode: 0o600 }); } catch (_) { throw new Error('Could not write the sealed share to "' + flags.out + '". Check the folder exists and is writable.'); }
		console.log('Sealed share written to ' + String(flags.out) + (pq ? '  (post-quantum)' : '  (classical)') + '.');
	} else {
		console.log(json);
	}
	console.log('\nGive the recipient this bundle AND a copy of the ' + Brand.vaultExt + ' folder (or the cloud location).');
	console.log('Only their private key can open it. They read it with:');
	console.log('    ' + Brand.cli + ' share-open <bundle> --key <their-private-key>');
	if (exp) console.log('The read access inside expires ' + fmtTime(exp) + '.');
	console.log('Honest limit: once opened, a recipient who keeps the copy and the read key can ignore an expiry — to cut off a leaked key for good, re-encrypt the vault.');
}

async function cmdShareOpen(pos, flags) {
	const bundleFile = pos[0];
	if (!bundleFile) throw new Error('Usage: ' + Brand.cli + ' share-open <bundle-file> --key <private-key|file>');
	const priv = readKeyArg(flags.key);
	if (!priv) throw new Error('Provide your private key with --key <private-key|file> (the one from "' + Brand.cli + ' share-keypair").');
	let raw; try { raw = await Common.readFileCapped(String(bundleFile), 50 * 1024 * 1024, 'utf8'); } catch (_) { throw new Error('Could not read the shared file "' + bundleFile + '". Check the path and that the file exists.'); }
	const { token, vault, exp } = vdisk.shareOpen(raw, priv);
	console.log('Opened a sealed share' + (vault ? ' for "' + vault + '"' : '') + '. Read capability:\n');
	console.log('    ' + token + '\n');
	if (exp) console.log('Expires ' + fmtTime(exp) + '.');
	console.log('Mount your copy of the vault read-only with:');
	console.log('    ' + Brand.cli + ' mount <copy> --read-cap <the token above>');
}

// --- Team / multi-user vaults ---------------------------------------------------------------------
async function cmdTeamEnable(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' team-enable <path>');
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.enableTeam(target, { password });
	console.log('Team access enabled. You are the owner (owner fingerprint ' + r.ownerFingerprint + ').');
	console.log('Add members with "' + Brand.cli + ' member-add ' + target + ' --to <their public key>". Each member makes a keypair with "' + Brand.cli + ' share-keypair" and sends you the PUBLIC key; verify its fingerprint over a channel you trust before adding.');
}
async function cmdMemberAdd(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' member-add <path> --to <public-key|file> [--write] [--label <name>]');
	const memberPub = readKeyArg(flags.to);
	if (!memberPub) throw new Error('Provide the member\'s public key with --to <public-key|file> (they make one with "' + Brand.cli + ' share-keypair").');
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.addMember(target, { password, memberPub, role: flags.write ? 'write' : 'read', label: flags.label });
	console.log('Added a ' + (r.role === 'write' ? 'read-write' : 'read-only') + ' member (id ' + r.memberId + ', fingerprint ' + r.fingerprint + ').');
	console.log('Give them a copy of the ' + Brand.vaultExt + ' folder (or the shared location). They open it with their private key: "' + Brand.cli + ' mount <copy> --member-key <their private key>".');
}
async function cmdMembers(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' members <path>');
	const r = await vdisk.listMembers(target);
	if (!r.team) { console.log('This vault is not a team vault. Enable it with "' + Brand.cli + ' team-enable ' + target + '".'); return; }
	console.log('Team vault (epoch ' + r.epoch + ', key generation ' + r.keyGeneration + ', owner ' + r.ownerFingerprint + ').');
	console.log('Roster signature: ' + (r.rosterValid ? 'valid' : 'INVALID — the membership list has been altered'));
	if (!r.members.length) { console.log('No members yet.'); return; }
	console.log('Members (' + r.members.length + '):');
	for (const m of r.members) {
		console.log('  ' + (m.owner ? 'owner' : (m.role === 'write' ? 'rw' : 'ro')) + '  ' + (m.label || 'Member') + '   id ' + m.memberId + (m.deviceCount > 1 ? '   (' + m.deviceCount + ' devices)' : '   fp ' + m.fingerprint));
		if (m.deviceCount > 1) for (const d of m.devices) console.log('        device ' + d.slotId + '   fp ' + d.fingerprint + (d.label && d.label !== m.label ? '   ' + d.label : ''));
	}
	if (r.recovery) console.log('Owner recovery: any ' + r.recovery.k + ' of ' + r.recovery.n + ' trustees can restore owner access.' + (r.recovery.stale ? ' WARNING: it was set up before the last key rotation and no longer works — re-run "' + Brand.cli + ' owner-recovery".' : ''));
}
async function cmdMemberAddDevice(pos, flags) {
	const [target, memberId] = pos;
	if (!target || !memberId) throw new Error('Usage: ' + Brand.cli + ' member-add-device <path> <member-id> --to <device-public-key|file>');
	const devicePub = readKeyArg(flags.to);
	if (!devicePub) throw new Error('Provide the new device\'s public key with --to <public-key|file>.');
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.addDevice(target, { password, memberId, devicePub, label: flags.label });
	console.log('Enrolled a device (id ' + r.slotId + ', fingerprint ' + r.fingerprint + ') for member ' + memberId + '. They open the vault with that device\'s private key.');
}
async function cmdMemberRemoveDevice(pos, flags) {
	const [target, slotId] = pos;
	if (!target || !slotId) throw new Error('Usage: ' + Brand.cli + ' member-remove-device <path> <device-id> [--soft] [--yes]');
	const soft = !!flags.soft;
	if (!soft) {
		console.log('Removing this device re-encrypts the vault under a fresh key so the device can never open future content; the member\'s other devices keep working. It also invalidates every OTHER password, view-only link, recovery key, keyfile, and security-key/Touch ID sign-in on the vault — re-add the ones you still need afterward (especially a recovery key). Use --soft to only drop it from the roster.');
		// A full re-encryption is consequential, so confirm first — the same gate as rotate and as the web UI's
		// "Revoke and re-encrypt". --yes skips it for scripts; --soft avoids the re-encryption entirely.
		if (!flags.yes && !(await confirmVaultName(target, n => 'Type the vault name ("' + n + '") to confirm re-encrypting it: ', 'Canceled — nothing was changed.'))) return;
	}
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.removeDevice(target, { password, slotId, rotate: !soft });
	console.log(r.revoked ? 'Device removed and revoked (vault re-encrypted).' : 'Device dropped from the roster (not yet revoked — rotate to fully cut it off).');
}
async function cmdMemberRemove(pos, flags) {
	const [target, memberId] = pos;
	if (!target || !memberId) throw new Error('Usage: ' + Brand.cli + ' member-remove <path> <member-id> [--soft] [--yes]');
	const soft = !!flags.soft;
	if (!soft) {
		console.log('Removing this member re-encrypts the whole vault under a fresh key (needs ~2x free space) so the member can never open future content. It also invalidates every OTHER password, view-only link, recovery key, keyfile, and security-key/Touch ID sign-in — re-add the ones you still need afterward (especially a recovery key). Use --soft to only drop them from the roster now and rotate later.');
		// A full re-encryption is consequential, so confirm first — the same gate as rotate and as the web UI's
		// "Remove and re-encrypt". --yes skips it for scripts; --soft avoids the re-encryption entirely.
		if (!flags.yes && !(await confirmVaultName(target, n => 'Type the vault name ("' + n + '") to confirm re-encrypting it: ', 'Canceled — nothing was changed.'))) return;
	}
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.removeMember(target, { password, memberId, rotate: !soft });
	if (r.revoked) console.log('Removed and revoked member ' + r.removed + ' — the vault was re-encrypted; their key can no longer open new content.');
	else console.log('Dropped member ' + r.removed + ' from the roster. NOT yet revoked: the vault key is unchanged, so a copy they already kept still opens this data. Run "' + Brand.cli + ' member-remove ' + target + ' ' + memberId + '" without --soft (or "' + Brand.cli + ' rotate ' + target + '") to fully revoke.');
}

async function cmdMemberPromote(pos, flags, demote) {
	const [target, memberId] = pos;
	if (!target || !memberId) throw new Error('Usage: ' + Brand.cli + ' member-' + (demote ? 'demote' : 'promote') + ' <path> <member-id>');
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.setMemberOwner(target, { password, memberId, owner: !demote });
	if (demote) console.log('Demoted member ' + r.memberId + ' to a plain member. They held the owner key, so to TRULY cut off their ability to manage membership, run "' + Brand.cli + ' rotate-owner-key ' + target + '".');
	else console.log('Promoted member ' + r.memberId + ' to owner — they can now manage membership.');
}
// Rotate the owner key: the true revocation step after demoting or removing an owner. Mints a fresh owner seed, keeps
// every current owner (re-sealing to them), and makes any old copy of the owner seed worthless. No re-encryption.
async function cmdRotateOwnerKey(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' rotate-owner-key <path>');
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.rotateOwnerKey(target, { password });
	console.log('Rotated the owner key — any copy of the old owner key is now revoked. ' + r.ownersKept + ' owner(s) kept access; new owner fingerprint ' + r.ownerFingerprint + ' (generation ' + r.keyGeneration + ').');
	if (r.passwordOwnersDowngraded) console.log(r.passwordOwnersDowngraded + ' other password-owner(s) could not be re-sealed without their password and were downgraded to read-write — re-grant them if they should stay owners.');
	if (r.recoveryInvalidated) console.log('Owner recovery used the old owner key and is now stale — run "owner-recovery" again to refresh it.');
}
function readKeyList(v) { return splitList(v).map(readKeyArg).filter(Boolean); }
async function cmdOwnerRecovery(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' owner-recovery <path> --trustees <pub1,pub2,…> --threshold <k>');
	const pubs = readKeyList(flags.trustees);
	if (pubs.length < 2) throw new Error('Provide at least two trustee public keys with --trustees <pub1,pub2,…> (each a key or a file).');
	const k = parseInt(flags.threshold || flags.k, 10);
	if (!Number.isInteger(k)) throw new Error('Set the threshold with --threshold <k> — how many trustees are needed to recover.');
	const password = await prompt.hidden('Owner password: ');
	const r = await vdisk.setupOwnerRecovery(target, { password, k, trustees: pubs.map((pub, i) => ({ pub, label: 'Trustee ' + (i + 1) })) });
	console.log('Owner recovery set up: any ' + r.k + ' of ' + r.n + ' trustees can restore owner access.');
	console.log('Each trustee later runs "' + Brand.cli + ' recovery-share ' + target + ' --key <their private key>" to get their share, and any ' + r.k + ' shares recover with "' + Brand.cli + ' owner-recover ' + target + ' --shares <share1,share2,…>".');
}
async function cmdRecoveryShare(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' recovery-share <path> --key <private-key|file>');
	const priv = readKeyArg(flags.key);
	if (!priv) throw new Error('Provide your trustee private key with --key <private-key|file>.');
	const r = await vdisk.getRecoveryShare(target, priv);
	if (!r) { console.log('This key holds no recovery share for that vault.'); return; }
	console.log('Your recovery share (give it to whoever is recovering owner access; ' + r.k + ' of ' + r.n + ' are needed):\n');
	console.log('    ' + r.share);
}
async function cmdOwnerRecover(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' owner-recover <path> --shares <share1,share2,…>');
	const shares = splitList(flags.shares);
	if (shares.length < 2) throw new Error('Provide the trustee shares with --shares <share1,share2,…>.');
	const newPassword = await prompt.hidden('Choose a new owner password: ');
	await vdisk.recoverOwner(target, { shares, newPassword, label: 'Recovered owner' });
	console.log('Owner access recovered. Open the vault with your new password — you are an owner and can manage membership again.');
}

// Show the roster of who has access (view-only links / read-only keys handed out), with expiry and revoke state.
async function cmdShares(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' shares <path>');
	const rep = await vdisk.listShares(target);
	if (!rep.shares.length) { console.log('No shares have been handed out for this vault.'); return; }
	const rosterWarn = rep.rolledBack ? '   ⚠ this access list is an OLDER version than this computer last saw — it may have been rolled back to undo a revocation'
		: (rep.sigOk ? '' : '   ⚠ the roster signature did NOT verify — it may have been altered');
	console.log('Who has access (' + rep.shares.length + '):' + rosterWarn);
	for (const s of rep.shares) {
		const state = s.revoked ? 'REVOKED' : s.expired ? 'expired' : 'active';
		console.log('  [' + state + '] ' + s.sid + '  ' + (s.label || '') + (s.exp ? '  (expires ' + fmtTime(s.exp) + ')' : '') + '  ' + (s.perm || 'read'));
	}
	console.log('\nRevoke one with "' + Brand.cli + ' revoke-share ' + target + ' <share-id>".');
}

// Per-vault decoy (duress) protection (advanced). A protected vault is paired with a separate DECOY vault;
// opening the protected vault with the decoy vault's password opens the decoy instead. Pairings live in a
// uniform encrypted registry (their existence is invisible) and are managed with a MANAGER password.
async function cmdDecoy(pos) {
	const sub = (pos[0] || 'status').toLowerCase();
	if (sub === 'status') { console.log('Per-vault decoy protection is ' + (vdisk.decoyProtected() ? 'configured' : 'not configured') + '.'); return; }
	if (sub === 'set' || sub === 'add') {
		const realVault = pos[1], decoyVault = pos[2];
		if (!realVault || !decoyVault) throw new Error('Usage: ' + Brand.cli + ' decoy set <real-vault> <decoy-vault>');
		console.log('Pairing "' + vdisk.displayName(realVault) + '" with the decoy "' + vdisk.displayName(decoyVault) + '".');
		console.log('Afterward, opening the real vault with the DECOY vault\'s password opens the decoy instead.');
		console.log(notice('decoy-limits'));
		if (!(await confirmUnderstand())) return;
		const decoyPassword = await prompt.hidden('The DECOY vault\'s password (this becomes the duress trigger): ');
		const managerPassword = await prompt.hidden('A manager password (used only to manage decoys): ');
		await vdisk.decoySet({ realVault, decoyVault, decoyPassword, managerPassword });
		console.log('Paired. Opening "' + vdisk.displayName(realVault) + '" with the decoy password now opens the decoy.');
		return;
	}
	if (sub === 'list') {
		if (!vdisk.decoyProtected()) { console.log('No decoy pairings are configured.'); return; }
		const managerPassword = await prompt.hidden('Manager password: ');
		const mappings = await vdisk.decoyList(managerPassword);
		if (mappings == null) { console.log('The manager password is incorrect.'); process.exitCode = 1; return; } // nonzero so a script can tell the wrong-password case from an empty list
		if (!mappings.length) { console.log('No decoy pairings.'); return; }
		for (const m of mappings) {
			// Show the friendly titles an opaque vault carries, not the hex folder ids; resolve both together (I/O-bound, bounded pair).
			const [realName, decoyName] = await Promise.all([vdisk.friendlyName(m.realVault), vdisk.friendlyName(m.decoyVault)]);
			console.log('  ' + realName + '  →  decoy: ' + decoyName);
		}
		return;
	}
	if (sub === 'remove' || sub === 'off') {
		const realVault = pos[1];
		if (!realVault) throw new Error('Usage: ' + Brand.cli + ' decoy remove <real-vault>');
		const managerPassword = await prompt.hidden('Manager password: ');
		const r = await vdisk.decoyRemove({ realVault, managerPassword });
		console.log(r.removed ? ('Removed the decoy pairing for "' + vdisk.displayName(realVault) + '".' + (r.empty ? ' No pairings remain.' : '')) : 'No decoy pairing was set for that vault.');
		return;
	}
	throw new Error('Usage: ' + Brand.cli + ' decoy <status|set|list|remove>');
}

// Travel mode: hide every vault from this app and lock them, restorable with a travel password.
async function cmdTravel(pos) {
	const sub = (pos[0] || 'status').toLowerCase();
	if (sub === 'status') { console.log('Travel mode is ' + (vdisk.travelStatus().active ? 'ON — your vaults are hidden. Restore with "' + Brand.cli + ' travel off".' : 'off.')); return; }
	if (sub === 'on' || sub === 'enable') {
		console.log(notice('travel-limits'));
		if (!(await confirmUnderstand())) return;
		const password = await prompt.newPassword('Travel password (you will need it to restore)');
		// Route through the running service if there is one, so it ALSO stops any live serve, mobile, and lease
		// sessions it is holding for these vaults before hiding them. Those sessions live only in the service's
		// memory, so a separate CLI process cannot stop them — doing the hide directly would leave a "hidden" vault
		// still reachable over the network, breaking travel mode's guarantee. Fall back to a direct hide only when no
		// service is running, where there are no such live sessions to stop.
		let r = null;
		const ownerOn = await OwnerClient.find();
		if (ownerOn) {
			const resp = await OwnerClient.post(ownerOn.url, '/api/travel-start', { password }).catch(() => null);
			if (resp && OwnerClient.isUsable(resp)) { if (!resp.ok) throw new Error((resp.body && resp.body.error) || 'Travel mode could not be turned on.'); r = resp.body; }
		}
		if (!r) r = await vdisk.travelEnable({ travelPassword: password });
		console.log('Travel mode on — ' + r.hidden + ' vault' + (r.hidden === 1 ? '' : 's') + ' hidden and locked. Restore with "' + Brand.cli + ' travel off".');
		return;
	}
	if (sub === 'off' || sub === 'restore') {
		const password = await prompt.hidden('Travel password: ');
		// Route restore through the running service too, so it re-applies the vaults' settings and resumes its
		// scheduled work with the correct in-memory state; fall back to a direct restore when no service is running.
		let r = null;
		const ownerOff = await OwnerClient.find();
		if (ownerOff) {
			const resp = await OwnerClient.post(ownerOff.url, '/api/travel-restore', { password }).catch(() => null);
			if (resp && OwnerClient.isUsable(resp)) { if (!resp.ok) throw new Error((resp.body && resp.body.error) || 'Travel mode could not be turned off.'); r = resp.body; }
		}
		if (!r) r = await vdisk.travelRestore({ travelPassword: password });
		console.log('Restored ' + r.restored + ' vault' + (r.restored === 1 ? '' : 's') + '.');
		return;
	}
	throw new Error('Usage: ' + Brand.cli + ' travel <on|off|status>');
}

// Health-based restart: let the guardian kill a WEDGED (hung) service so the system relaunches it. Off by
// default; the drain-progress interlock guarantees it never kills a service that is cleanly shutting down.
async function cmdWedgeRestart(pos) {
	const sub = (pos[0] || 'status').toLowerCase();
	if (sub === 'status') { const on = (await vdisk.getSettings()).wedgeRestart === true; console.log('Health-based restart (kill + relaunch a WEDGED service) is ' + (on ? 'ON.' : 'off.')); return; }
	if (sub === 'on' || sub === 'enable') {
		console.log('This lets the background guardian kill a WEDGED (hung, not merely crashed) service so the');
		console.log('system relaunches it — health-based restart, not just crash restart. It never kills a service');
		console.log('that is cleanly shutting down or still flushing data to disk; only a genuinely hung one, whose');
		console.log('un-flushed data is already unrecoverable. It works with the login/boot service you installed.');
		await vdisk.setSettings({ wedgeRestart: true });
		console.log('Health-based restart is ON.');
		return;
	}
	if (sub === 'off' || sub === 'disable') { await vdisk.setSettings({ wedgeRestart: false }); console.log('Health-based restart is off — a wedged service is locked (vaults secured) but not restarted.'); return; }
	throw new Error('Usage: ' + Brand.cli + ' wedge-restart <on|off|status>');
}

// Emergency / inheritance access — a dead-man's switch. Seals a vault's READ access to a trusted contact; if
// you stop checking in, it is released to them. Read-only; the vault itself is never at risk.
function readKeyArg(v) { // a base64 key, or a path to a file containing it
	// A value-flag passed with NO value parses to boolean `true`; treat that as absent so the caller's `if (!key)`
	// guard prints its "provide the key" usage line, rather than falling through to the literal string 'true' (which
	// would slip past that guard, waste a password prompt, and fail later with a cryptic key-format error).
	if (!v || v === true) return '';
	// If the value names a file, bound how much is read: a key is a short line, so a file over 64 KB is not a key.
	// Refuse it outright rather than reading an unbounded (or /dev/zero-like) file into memory. Kept synchronous so
	// callers need no change; the stat-first check means a huge file is never slurped.
	let isFile = false; try { isFile = fs.existsSync(v); } catch (_) {}
	if (isFile) {
		let size = -1; try { size = fs.statSync(v).size; } catch (_) {}
		if (size > 64 * 1024) throw new Error('That key file is too large (' + v + ') — a key is a short line, not a large file.');
		try { return fs.readFileSync(v, 'utf8').trim(); } catch (_) {}
	}
	return String(v).trim();
}
async function cmdEmergency(pos, flags) {
	const sub = (pos[0] || 'status').toLowerCase();
	if (sub === 'keypair') {
		const kp = vdisk.emergencyKeypair();
		console.log('A trusted contact runs this and keeps it safe. Give the OWNER only the public key; never share the private key.\n');
		console.log('PUBLIC key (give this to the vault owner):\n  ' + kp.publicKey + '\n');
		console.log('PRIVATE key (keep this secret — it is how you will open access later):\n  ' + kp.privateKey);
		return;
	}
	if (sub === 'enroll') {
		const contactPubKey = readKeyArg(flags['contact-key']);
		if (!contactPubKey) throw new Error('Usage: ' + Brand.cli + ' emergency enroll --contact-key <public-key|file> [--label <name>] [--inactive-days 30] [--grace-days 14]');
		// Validate the timer inputs up front — a non-numeric value would otherwise become NaN and poison the release
		// schedule of a data-access safety feature, and "0" inactivity must be refused rather than silently defaulted.
		// A bare --inactive-days / --grace-days (no value) parses to boolean true, and Number(true) is 1, which would
		// slip these >=1 / >=0 checks and be forwarded as a nonsense value — reject it explicitly, like --expires does.
		if (flags['inactive-days'] === true || (flags['inactive-days'] !== undefined && !(Number(flags['inactive-days']) >= 1))) throw new Error('--inactive-days needs a positive number of days (at least 1), for example --inactive-days 30.');
		if (flags['grace-days'] === true || (flags['grace-days'] !== undefined && !(Number(flags['grace-days']) >= 0))) throw new Error('--grace-days needs a number of days that is 0 or more, for example --grace-days 14.');
		console.log(notice('emergency-limits'));
		if (!(await confirmUnderstand())) return;
		const r = await vdisk.emergencyEnroll({ contactPubKey, contactLabel: flags.label, inactivityDays: flags['inactive-days'], graceDays: flags['grace-days'] });
		console.log('Enrolled "' + (flags.label || 'Trusted contact') + '" (id ' + r.contactId + '). Add more beneficiaries with:  ' + Brand.cli + ' emergency add-contact --contact-key <key> --label <name>');
		console.log('Then route a vault to one with:  ' + Brand.cli + ' emergency arm <vault> --contact <id-or-label>');
		return;
	}
	if (sub === 'add-contact') {
		const pubKey = readKeyArg(flags['contact-key']);
		if (!pubKey) throw new Error('Usage: ' + Brand.cli + ' emergency add-contact --contact-key <public-key|file> [--label <name>]');
		const r = await vdisk.emergencyAddContact({ label: flags.label, pubKey });
		console.log('Added beneficiary "' + (flags.label || 'Trusted contact') + '" (id ' + r.contactId + '). Route a vault to them:  ' + Brand.cli + ' emergency arm <vault> --contact ' + r.contactId);
		return;
	}
	if (sub === 'remove-contact') {
		const who = pos[1]; if (!who) throw new Error('Usage: ' + Brand.cli + ' emergency remove-contact <id-or-label>');
		const id = await resolveContactId(who);
		const r = await vdisk.emergencyRemoveContact(id);
		console.log(r.removed ? 'Removed. ' + r.droppedGrants + ' sealed grant' + (r.droppedGrants === 1 ? '' : 's') + ' for that beneficiary ' + (r.droppedGrants === 1 ? 'was' : 'were') + ' dropped.' : 'No such beneficiary.');
		return;
	}
	if (sub === 'contacts') {
		const s = await vdisk.emergencyStatus();
		if (!s.enrolled || !s.contacts.length) { console.log('No beneficiaries are enrolled.'); return; }
		console.log('Beneficiaries:'); for (const c of s.contacts) { const vaults = s.armed.filter(a => a.contactId === c.id).map(a => a.name); console.log('  ' + c.id + '  "' + c.label + '"' + (vaults.length ? '  → ' + vaults.join(', ') : '  (no vaults routed yet)')); }
		return;
	}
	if (sub === 'arm') {
		const target = pos[1]; if (!target) throw new Error('Usage: ' + Brand.cli + ' emergency arm <vault> [--contact <id-or-label>] [--date <when>]');
		const contactId = flags.contact ? await resolveContactId(flags.contact) : undefined;
		// Optional scheduled-unlock date: a grant that opens on an absolute moment rather than on inactivity. Parsed
		// strictly and refused if it is not a real, future time, so an invalid value can never create a past-dated
		// (already-open) or malformed grant.
		let mode, dateMs;
		if (flags.date != null) { dateMs = parseUnlockDate(flags.date); mode = 'date'; }
		const password = await prompt.hidden('Vault password: ');
		const r = await vdisk.emergencyArm(target, { password, contactId, mode, dateMs });
			const armedName = await vdisk.friendlyName(target); // match the title the arm record and status listing show, not the opaque folder
		if (r.mode === 'date') console.log('Armed "' + armedName + '" for "' + r.contactLabel + '". It is delivered if you go inactive, and then cannot be opened before ' + new Date(r.opensAt).toLocaleString() + ' (' + r.opensAt + ').');
		else console.log('Armed "' + armedName + '" for "' + r.contactLabel + '". Re-arm periodically to stay protected:  ' + Brand.cli + ' emergency arm ' + target);
		return;
	}
	if (sub === 'check-in' || sub === 'checkin') { await vdisk.emergencyCheckIn(); console.log('Checked in — the timer is reset and any pending release is withdrawn.'); return; }
	if (sub === 'status') {
		const s = await vdisk.emergencyStatus();
		if (!s.enrolled) { console.log('Emergency access is not set up.'); return; }
		console.log('Emergency access: ' + s.phase.toUpperCase() + ' — ' + s.contacts.length + ' beneficiar' + (s.contacts.length === 1 ? 'y' : 'ies') + ', ' + s.inactivityDays + '-day inactivity + ' + s.graceDays + '-day grace.');
		console.log('  Last check-in: ' + s.lastCheckIn + (s.phase === 'released' ? '' : '  (about ' + s.daysUntilRelease + ' day(s) until release without a check-in)'));
		for (const c of s.contacts) { const vaults = s.armed.filter(a => a.contactId === c.id).map(a => a.name); console.log('  ' + c.label + ' (' + c.id + '): ' + (vaults.length ? vaults.join(', ') : 'no vaults routed')); }
		if (s.phase === 'released') console.log('  RELEASED on ' + s.releasedAt + ' — check in to withdraw it.');
		return;
	}
	if (sub === 'disarm') { await vdisk.emergencyDisarm(); console.log('Disarmed. Note: to be certain a released or copied blob can never open the vault, rotate its keys.'); return; }
	// The OPTIONAL trustee-quorum backstop: a beacon-free recovery path (a quorum of trustees can reconstruct a
	// released read cap if the time-lock beacon is ever unreachable). Off unless set up.
	if (sub === 'backstop') {
		const action = pos[1] || 'status';
		if (action === 'status') {
			const s = await vdisk.emergencyStatus();
			if (!s.enrolled) { console.log('Emergency access is not set up.'); return; }
			if (!s.backstop) { console.log('No recovery backstop is set. It is optional: a quorum of trustees who can recover access if the time-lock beacon is ever unreachable.'); return; }
			console.log('Recovery backstop: any ' + s.backstop.k + ' of ' + s.backstop.n + ' trustees can recover access. Trustees:');
			for (const t of s.backstop.trustees) console.log('  ' + t.label);
			return;
		}
		if (action === 'off' || action === 'clear') { await vdisk.emergencyClearBackstop(); console.log('Recovery backstop turned off. Already-armed vaults keep the backstop they were sealed with — re-arm them to drop it.'); return; }
		if (action === 'set') {
			// Reject a bare "--trustees-file" (parses to boolean true) with a usage line, instead of letting
			// fs.readFileSync(true) throw a cryptic Node type error; and validate --need at the edge like the other
			// numeric flags, so a bare/missing/invalid value gets a clear example rather than a downstream message.
			if (typeof flags['trustees-file'] !== 'string') throw new Error('Usage: ' + Brand.cli + ' emergency backstop set --trustees-file <file.json> --need <k>\nThe file is a JSON array of { "label": "...", "pub": "<their public key>" }.');
			const need = Number(flags.need);
			if (!Number.isInteger(need) || need < 2) throw new Error('--need must be a whole number of at least 2 (how many trustees must cooperate to recover), for example --need 3.');
			let list; try { list = JSON.parse(await Common.readFileCapped(flags['trustees-file'], 1024 * 1024, 'utf8')); } catch (e) { throw new Error('Could not read the trustees file: ' + e.message); } // capped + async: never block the loop or spike memory on a huge/wrong file
			const r = await vdisk.emergencySetBackstop({ trustees: list, k: need });
			console.log('Recovery backstop set: any ' + r.k + ' of ' + r.n + ' trustees can recover access if the beacon is unreachable. Re-arm a vault to apply it.');
			return;
		}
		throw new Error('Usage: ' + Brand.cli + ' emergency backstop <status|set|off>');
	}
	// A trustee opens their sealed backstop share; whoever coordinates recovery then combines a quorum of them.
	if (sub === 'trustee-open') {
		const file = pos[1]; const priv = readKeyArg(flags.key);
		if (!file || !priv) throw new Error('Usage: ' + Brand.cli + ' emergency trustee-open <backstop-file> --key <your-private-key|file>');
		let doc; try { doc = (await Common.readFileCapped(file, 4 * 1024 * 1024, 'utf8')).trim(); } catch (_) { throw new Error('Could not read the backstop file "' + file + '".'); }
		let sealedShares; try { const j = JSON.parse(doc); sealedShares = Array.isArray(j.shares) ? j.shares.map(s => s.sealed) : [doc]; } catch (_) { sealedShares = [doc]; }
		let share = null; for (const s of sealedShares) { share = vdisk.emergencyTrusteeShare(s, priv); if (share) break; }
		if (!share) throw new Error('Your key did not open any share in this file. Check that you are using the right private key for this backstop.');
		console.log('Your recovery share (give this to whoever is reconstructing access):\n\n' + share + '\n');
		return;
	}
	if (sub === 'recover') {
		const shares = pos.slice(1);
		if (shares.length < 2) throw new Error('Usage: ' + Brand.cli + ' emergency recover <share1> <share2> [...]\nCollect each trustee\'s share (each runs "' + Brand.cli + ' emergency trustee-open").');
		const link = vdisk.emergencyRecoverToken({ shares });
		console.log('View-only link recovered from the trustee shares. Open a copy of the vault with it:\n');
		console.log('  ' + Brand.cli + ' mount <vault-folder> --read-cap ' + link);
		return;
	}
	throw new Error('Usage: ' + Brand.cli + ' emergency <keypair|enroll|add-contact|remove-contact|contacts|arm|check-in|status|disarm|backstop|trustee-open|recover>');
}
// Resolve a beneficiary reference (an id, or a case-insensitive label) to a contact id, erroring helpfully if it is
// ambiguous or unknown — so a CLI user never seals a vault to the wrong person.
async function resolveContactId(ref) {
	const s = await vdisk.emergencyStatus();
	const contacts = (s && s.contacts) || [];
	const r = String(ref || '').trim();
	if (contacts.some(c => c.id === r)) return r;
	const byLabel = contacts.filter(c => c.label.toLowerCase() === r.toLowerCase());
	if (byLabel.length === 1) return byLabel[0].id;
	if (byLabel.length > 1) throw new Error('More than one beneficiary is labeled "' + r + '". Use the id instead (see "' + Brand.cli + ' emergency contacts").');
	throw new Error('No beneficiary "' + r + '". See "' + Brand.cli + ' emergency contacts" for the enrolled ones.');
}
// Parse a scheduled-unlock time strictly, returning an absolute epoch (ms). Accepts a relative form (+30d, +12h,
// +45m) or any date/date-time Date can parse (an ISO string with a Z or offset is unambiguous; a bare date-time is
// read in this machine's local time). Refuses anything unparseable or not strictly in the future, so a scheduled
// grant can never be created for an invalid or past moment.
function parseUnlockDate(s) {
	const v = String(s == null ? '' : s).trim();
	if (!v) throw new Error('An unlock date is required (for example --date 2035-01-01T09:00, or --date +30d).');
	const rel = /^\+(\d+)\s*([dhm])$/i.exec(v);
	let ms;
	if (rel) { const per = rel[2].toLowerCase() === 'd' ? 86400000 : rel[2].toLowerCase() === 'h' ? 3600000 : 60000; ms = Date.now() + Number(rel[1]) * per; }
	else { ms = Date.parse(v); if (!Number.isFinite(ms)) throw new Error('That unlock date is not a valid date or time. Use for example 2035-01-01T09:00, an ISO time with a zone, or a relative +30d / +12h.'); }
	if (ms <= Date.now()) throw new Error('The unlock date must be in the future.');
	return ms;
}

// The CONTACT side: open a released sealed blob with their private key, recovering the view-only link.
async function cmdEmergencyOpen(pos, flags) {
	const file = pos[0]; const priv = readKeyArg(flags.key);
	if (!file || !priv) throw new Error('Usage: ' + Brand.cli + ' emergency-open <sealed-file> --key <your-private-key|file>');
	let sealed; try { sealed = (await Common.readFileCapped(file, 4 * 1024 * 1024, 'utf8')).trim(); } catch (_) { throw new Error('Could not read the sealed inheritance file "' + file + '". Check the path and that the file exists.'); }
	// A grant is time-locked: opening it fetches the beacon signature for its round. On a machine with no network,
	// pass --signature <hex> to open offline (the value is verified against the pinned key before use).
	const signature = typeof flags.signature === 'string' ? flags.signature.trim() : undefined;
	const link = await vdisk.emergencyOpen(priv, sealed, { signature });
	console.log('View-only link recovered. Open a copy of the vault with it:\n');
	console.log('  ' + Brand.cli + ' mount <vault-folder> --read-cap ' + link);
	return;
}

// Rotate the vault's keys and re-encrypt the whole store — true, cryptographic revocation of a leaked key.
async function cmdRotate(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' rotate <path> [--reason <text>] [--yes]');
	console.log(notice('rotate-limits'));
	if (!flags.yes && !(await confirmVaultName(target, n => 'Type the vault name ("' + n + '") to confirm: ', 'Rotation canceled — nothing was changed.'))) return;
	const password = await prompt.hidden('Password: ');
	console.log('Re-encrypting… this can take a while for a large vault.');
	const prog = cliProgress({ stream: process.stderr }); // report on stderr so the result lines below stay clean on stdout
	const r = await vdisk.rotate(target, { password, reason: flags.reason || 'manual rotation', onProgress: prog });
	prog.done();
	console.log('Done. The vault was re-encrypted and its identity rotated.');
	console.log('  New identity:     ' + r.newIdentity);
	console.log('  New fingerprint:  ' + r.fingerprint);
	console.log('Record the new identity (or make a fresh Recovery Kit with "' + Brand.cli + ' recovery-kit ' + target + '"),');
	console.log('and re-add any keys or view-only links you want to keep.');
	if (r.recoveryDropped) console.log('\n⚠ This vault no longer has a recovery key. If you forget its password there is no way back in — add one now with "' + Brand.cli + ' recovery ' + target + '".');
}

async function cmdRevokeShare(pos) {
	const target = pos[0], sid = pos[1];
	if (!target || !sid) throw new Error('Usage: ' + Brand.cli + ' revoke-share <path> <share-id>');
	const password = await prompt.hidden('Password: ');
	await vdisk.revokeShare(target, { password, sid });
	console.log('Share ' + sid + ' marked revoked in the vault\'s access list, and any live in-app viewer session it');
	console.log('started on this machine was ended. This does not recall a copy someone already downloaded, nor stop a');
	console.log('view-only link they still hold — re-encrypt the vault ("' + Brand.cli + ' rotate ' + target + '") to truly cut off a leaked read key.');
}

async function cmdPruneShares(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' prune-shares <path>');
	const password = await prompt.hidden('Password: ');
	const r = await vdisk.pruneShares(target, { password });
	console.log(r.removed ? ('Removed ' + r.removed + ' revoked/expired entr' + (r.removed === 1 ? 'y' : 'ies') + '; ' + r.remaining + ' remain.') : 'Nothing to remove — no revoked or expired entries.');
}

async function cmdRmKey(pos) {
	const [target, slotId] = pos;
	if (!target || !slotId) throw new Error('Usage: ' + Brand.cli + ' rmkey <path> <key-id>   (see "' + Brand.cli + ' keys <path>")');
	const password = await prompt.hidden('Password (must be a DIFFERENT key than the one removed): ');
	const r = await vdisk.removeKey(target, { password, slotId });
	console.log('Removed. This vault now opens with ' + r.count + ' key' + (r.count === 1 ? '' : 's') + '.');
}

// Mount through a RUNNING local owner (the web / background service) when one is up, so the mount is owned by a
// long-lived process that holds the key in memory and finalizes cleanly on unmount — unifying the CLI with the
// web app. Falls back to a direct in-process mount on ANY problem (no owner, unreachable, login-gated), so the
// mount path never depends on the owner. Returns a result shaped like Vault.mount's so the caller prints it the
// same way either path.
async function mountVia(target, opts) {
	try {
		const own = await OwnerClient.find();
		if (own) {
			const resp = await OwnerClient.post(own.url, '/api/mount', {
				path: target, password: opts.password, readCap: opts.readCap, memberKey: opts.memberKey, readOnly: opts.readOnly, force: opts.force,
				streaming: opts.streaming, workingDisk: opts.workingDisk, fuseBackend: opts.fuseBackend,
				mountpoint: opts.mountpoint, volname: opts.volname, cacheSizeMB: opts.cacheSizeMB,
				vfsCacheMode: opts.vfsCacheMode, cacheDir: opts.cacheDir, allowOther: opts.allowOther,
				rememberPrefs: opts.rememberPrefs // record this vault's mode preference only if the user explicitly chose one (mirrors the standalone CLI)
			}, 5 * 60 * 1000); // a mount is quick; bound it so a wedged owner can't hang the CLI for the long default (that budget is for unmount's flush wait)
			if (OwnerClient.isUsable(resp)) {
				// The owner definitively handled it: use its answer (do NOT also mount locally). A reported failure
				// is the real reason, so surface it rather than silently retrying a direct mount.
				if (!resp.ok) throw Object.assign(new Error((resp.body && resp.body.error) || 'The vault could not be mounted.'), { viaOwnerFatal: true });
				const b = resp.body || {};
				return { mountpoint: b.mountpoint, cacheMode: b.mode, inRam: !!b.inRam, ramDowngraded: !!b.ramDowngraded, tamper: b.tamper || null, viaOwner: true };
			}
			// 401 / 403 / login-gated owner — cannot drive it; fall through to a direct mount.
		}
	} catch (e) {
		if (e && e.viaOwnerFatal) throw e; // a real owner-side mount failure — do not mask it with a local retry
	}
	return vdisk.mount(target, opts);
}

// A value-expecting flag given with NO value parses to boolean `true`. Reject that up front with a clear,
// example-bearing message, rather than letting it flow on as `true`/"true" and fail later as a raw type error
// (e.g. fsp.readFile(true) → ERR_INVALID_ARG_TYPE). The string-valued counterpart to the numeric-flag guards.
function requireStringFlag(flags, key, example) {
	if (flags[key] === true) throw new Error('--' + key + ' needs a value' + (example ? ', for example ' + example : '') + '.');
}
// Turn "approval required on unlock" on or off for a vault (or show its state). When on, each unlock asks for
// approval and is recorded in the vault's tamper-evident ledger, so the ledger becomes a signed history of every use.
async function cmdConsentOnUse(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' consent-on-use <vault> [on|off]');
	const arg = String(pos[1] || '').toLowerCase();
	if (arg === 'on' || arg === 'off') {
		const r = await vdisk.setConsentOnUse(target, arg === 'on');
		console.log('Approval on unlock is now ' + (r.consentOnUse ? 'ON — each unlock asks for approval and is recorded in the ledger.' : 'OFF.'));
	} else if (!arg) {
		console.log('Approval on unlock is ' + ((await vdisk.isConsentOnUse(target)) ? 'ON.' : 'OFF.') + ' Change it with "' + Brand.cli + ' consent-on-use ' + target + ' on|off".');
	} else throw new Error('Usage: ' + Brand.cli + ' consent-on-use <vault> [on|off]');
}

async function cmdMount(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' mount <path>');
	// Reject a bare (value-less) string flag before prompting for a password, so a typo fails clearly and instantly.
	for (const [k, ex] of [['keyfile', '--keyfile /path/to/keyfile'], ['read-cap', '--read-cap <token>'], ['member-key', '--member-key /path/to/key'], ['key-shares', '--key-shares "share1,share2"'], ['mountpoint', '--mountpoint /path'], ['volname', '--volname MyVault'], ['cache-dir', '--cache-dir /path']]) requireStringFlag(flags, k, ex);
	// Validate the mount flags up front — BEFORE prompting for a password — with the valid values, rather than
	// asking for a password only to fail on a typo, silently falling back to a default, or failing later as a raw
	// engine error (matching how --redundancy and --kdf are checked).
	if (flags['fuse-backend'] != null && String(flags['fuse-backend']).toLowerCase() !== 'smb') {
		throw new Error('Unknown --fuse-backend "' + flags['fuse-backend'] + '". Use "smb" for the SMB transport (macOS/FUSE-T), or omit it for the default.');
	}
	if (flags['vfs-cache-mode'] != null && !['off', 'minimal', 'writes', 'full'].includes(String(flags['vfs-cache-mode']))) {
		throw new Error('Unknown --vfs-cache-mode "' + flags['vfs-cache-mode'] + '". Use one of: off, minimal, writes, full (or omit it — most vaults want the default).');
	}
	if (flags['cache-size'] != null && !(parseInt(flags['cache-size'], 10) > 0)) {
		throw new Error('--cache-size must be a positive number of megabytes (for example, --cache-size 4096).');
	}
	// Consent-on-use: if this vault requires explicit approval on each unlock, confirm before proceeding. The unlock is
	// recorded in the vault's tamper-evident ledger by the mount itself. --yes approves non-interactively (automation).
	if (!flags.yes && await vdisk.isConsentOnUse(target).catch(() => false)) {
		const ans = (await prompt.line('This vault requires approval to unlock, and each unlock is recorded in its ledger. Continue? [y/N] ')).trim();
		if (!/^y(es)?$/i.test(ans)) { console.log('Canceled.'); return; }
	}
	// Ways to unlock: a read capability (read-only, no password), threshold-key shares, a keyfile, or a
	// typed password. A read capability always mounts read-only.
	const readCap = flags['read-cap'];
	const memberKey = readKeyArg(flags['member-key']); // a team member unlocks with their own private key
	let password;
	if (!readCap && !memberKey) {
		if (flags['key-shares']) {
			password = vdisk.unlockSecretFromShares(splitList(flags['key-shares'])); // throws if fewer than k shares
		} else if (flags.keyfile) { password = await vdisk.keyfileDigestFromFile(flags.keyfile); }
		else { password = await prompt.hidden('Password: '); }
	}
	const opts = {
		password, readCap, memberKey: memberKey || undefined,
		mountpoint: flags.mountpoint,
		volname: flags.volname,
		readOnly: !!flags['read-only'],
		force: !!flags.force, // override a cross-machine write lease (may create sync-conflict copies)
		// Pass a cache-mode flag only when actually given (undefined, not false), so that a plain
		// "vdisk mount" falls back to this vault's remembered preference instead of forcing the default.
		streaming: flags.streaming ? true : undefined,
		workingDisk: flags['working-disk'] ? true : undefined,
		fuseBackend: flags['fuse-backend'], // macOS/FUSE-T: 'smb' to use the SMB transport (large-write reliability)
		cacheSizeMB: flags['cache-size'] ? parseInt(flags['cache-size'], 10) : undefined,
		vfsCacheMode: flags['vfs-cache-mode'],
		cacheDir: flags['cache-dir'],
		allowOther: !!flags['allow-other'],
		// Remember this vault's mode ONLY when the user explicitly chose one — so a later plain "vdisk mount"
		// reuses it, but a plain mount never overwrites a remembered choice with the defaults. Carried to the
		// owner so a delegated mount records prefs on the same condition.
		rememberPrefs: !!(flags['working-disk'] || flags.streaming || flags['fuse-backend'])
	};
	const res = await mountVia(target, opts);
	// Record the chosen mode as this vault's preference. Skipped when the owner handled the mount — it recorded
	// them itself — and only when the user actually chose a mode (see rememberPrefs above).
	if (!res.viaOwner && opts.rememberPrefs) {
		try { await vdisk.recordMountPrefs(res.vault || target, { readOnly: !!flags['read-only'], workingDisk: !!flags['working-disk'], streaming: !!flags.streaming, fuseBackend: flags['fuse-backend'] }); } catch (_) {}
	}
	// Report the mode and — the important part — that nothing decrypted touched the disk.
	if (res.cacheMode === 'off') {
		if (res.ramDowngraded) console.log('Note: you asked for a working disk, but no in-memory RAM disk could be set up on this machine, so it fell back to streaming. On Windows, install the ImDisk virtual-disk driver to enable in-place editing; macOS and Linux have it built in.');
		console.log('Mounted in streaming mode — nothing is cached. In-place writes (databases, and smooth media on macOS) are not available in this mode.');
	} else if (res.inRam) {
		console.log('Mounted' + (res.cacheMode === 'full' ? ' as a full working disk' : '') + ' — files play and edit normally. The write buffer is kept in RAM, so nothing decrypted is ever written to disk.');
	} else {
		console.log('Mounted' + (res.cacheMode === 'full' ? ' as a full working disk' : '') + ' — using the cache directory you specified (on disk).');
	}
	console.log('Mounted "' + path.basename(res.mountpoint) + '" at ' + res.mountpoint);
	// Automatic tamper detection. The "interrupted" kind is the owner's own edits from a session that was
	// not finalized in this process — the normal case when you mount and unmount with separate `vdisk`
	// commands (the unmount command holds no key, so the baseline is caught up here, at the next mount),
	// and also after a genuine crash / hard kill / power loss. Either way the changes are the owner's, so
	// report them plainly rather than as a tamper warning. (For strict at-rest verification between
	// sessions, seal the vault or run it through the always-on background service, which finalizes live.)
	if (res.tamper && res.tamper.kind === 'interrupted') {
		const t = res.tamper;
		console.log('\nℹ  Changes from your last session have been saved to this vault:');
		changePreview('modified', t.modified); changePreview('removed', t.removed); changePreview('added', t.added);
		console.log('  This is normal after editing the vault. If you did not make these changes, run "' + Brand.cli + ' audit ' + target + '".');
	} else if (res.tamper) {
		const t = res.tamper;
		console.log('\n⚠  This vault changed since it was last used:');
		if (t.tamper && t.tamper.length) console.log('  ' + t.tamper.join('\n  '));
		changePreview('modified', t.modified); changePreview('removed', t.removed); changePreview('added', t.added); changePreview('foreign', t.foreign);
		console.log('  Unmount, then "' + Brand.cli + ' audit ' + target + '" for the full list. If the change was');
		console.log('  intentional, "' + Brand.cli + ' snapshot ' + target + '" accepts it as the new baseline.');
	}
	console.log('\nUnmount with:  ' + Brand.cli + ' unmount "' + res.mountpoint + '"');
}

// Unmount through the owner when the mount is owned by a running service — only that long-lived process holds
// the key to finalize the session cleanly (re-sign the baseline, clear the marker). A mount this CLI made on its
// own, or any owner problem, tears down directly. Returns the unmount result shape either way.
async function unmountVia(target, uopts) {
	// The stuck-mount escape hatch must act promptly and never wait on a possibly-wedged owner, so --force always
	// tears down directly. A write-lease left behind by a service-owned mount is then self-corrected by the
	// service's own health tick, so nothing is leaked.
	if (uopts.force) return vdisk.unmount(target, uopts);
	try {
		const own = await OwnerClient.find();
		if (own) {
			// Decide ownership with the SAME resolver the unmount itself uses (State.find matches a mountpoint, a
			// full vault path, or a bare name, case-folded on Windows), so a service-owned mount is never missed and
			// torn down directly — which would skip the owner's finalization and leave its write-lease refreshing.
			const entry = await State.find(target).catch(() => null);
			if (entry && /^ui:/.test(String(entry.owner || ''))) {
				const resp = await OwnerClient.post(own.url, '/api/unmount', { target, wipeCache: uopts.wipeCache });
				// The owner already runs the post-unmount recovery refresh + mirror sync (schedulePostUnmount) and,
				// holding the key, it is the one that finalized the session — so mark the result to skip the CLI's
				// own post-unmount work below. Includes the {ok:false, flushing} deferral shape unchanged.
				if (OwnerClient.isUsable(resp) && resp.body) return { ...resp.body, viaOwner: true };
			}
		}
	} catch (_) { /* fall through to a direct unmount */ }
	return vdisk.unmount(target, uopts);
}

async function cmdUnmount(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' unmount <path|mountpoint>');
	// Clear the decrypted working cache by default for privacy; --keep-cache opts out.
	// --force overrides a stuck/stale mount (skips the flush; may discard unflushed writes). --recover is the
	// explicit last resort for a wedged drive that --force could not release (see the not-ok branch below).
	const res = await unmountVia(target, { wipeCache: !flags['keep-cache'], force: !!flags.force || !!flags.recover, recover: !!flags.recover });
	if (!res.ok) {
		// "flushing" is not a failure: the vault is still safely saving buffered changes and was left mounted so
		// nothing is lost. Tell the user to simply wait and retry — NOT to force, which would discard those writes.
		if (res.flushing) console.log('Still saving buffered changes to ' + res.mountpoint + ' — nothing is lost. Wait a moment, then run unmount again. (A large just-written file can take a while to finish saving.)');
		else if (res.stuck) console.log('The drive at ' + res.mountpoint + ' is wedged and could not be released even by recovery — its file server has stopped responding. Restarting the computer is the last option; nothing in the vault is lost.');
		else console.log('Could not fully unmount ' + res.mountpoint + ' (it may be busy). Try again with --force, or "' + Brand.cli + ' unmount ' + JSON.stringify(target) + ' --recover" as a last resort for a wedged drive.');
		process.exitCode = 1; return;
	}
	if (res.recovered) { console.log('Recovered the wedged drive at ' + res.mountpoint + ' without a restart.'); }
	console.log('Unmounted ' + res.mountpoint);
	// If the vault has self-healing recovery data and its contents changed, refresh it so it stays
	// current. Best-effort — a hiccup here never fails the unmount that already succeeded. The
	// preamble prints only once an actual rebuild starts (an unchanged vault does no work here).
	// Skipped when the owner handled the unmount — it already schedules this refresh (and the mirror sync).
	if (!res.forced && !res.viaOwner && res.vault) {
		try {
			const prog = cliProgress();
			let announced = false;
			const onProgress = (p) => { if (!announced) { announced = true; console.log('Refreshing self-healing recovery data for your changes…'); } prog(p); };
			const r = await vdisk.refreshRecoveryIfStale(res.vault, { onProgress }); prog.done();
			if (r.refreshed) console.log('Recovery data is up to date.');
		} catch (e) { console.log('Note: could not refresh recovery data (' + e.message + '). Run "' + Brand.cli + ' protect" when convenient.'); }
	}
}

async function cmdRepair() {
	console.log('Checking for stale mounts and leftovers…');
	await vdisk.sweep();
	console.log('Done. Released any stale (crashed) mounts and cleaned up leftover files.');
}

async function cmdLock() {
	const r = await vdisk.lockAll();
	if (r.total === 0) { console.log('No vaults are mounted.'); return; }
	console.log('Locked ' + r.locked + ' of ' + r.total + ' vault' + (r.total === 1 ? '' : 's') + '.');
	if (r.busy) console.log(r.busy + ' still in use (a file is open) — close it and run "' + Brand.cli + ' lock" again.');
}

async function cmdAutolock(pos) {
	const arg = pos[0];
	if (arg === undefined) { const s = await vdisk.getSettings(); const mins = vdisk.effectiveAutoLockMinutes(s); console.log('Auto-lock: ' + (mins ? mins + ' minutes of inactivity' : 'off')); return; }
	const min = parseInt(arg, 10);
	if (!Number.isFinite(min) || min < 0) throw new Error('Usage: ' + Brand.cli + ' autolock <minutes>   (0 to turn off)');
	await vdisk.setSettings({ autoLockMinutes: min });
	console.log(min ? 'Auto-lock set: vaults lock after ' + min + ' minutes of inactivity (while the web app is running).' : 'Auto-lock turned off.');
}

async function cmdBandwidth(pos) {
	const arg = pos.join(' ').trim();
	if (arg === '') { const s = await vdisk.getSettings(); console.log('Sync bandwidth limit: ' + (s.bwlimit ? s.bwlimit : 'unlimited')); return; }
	if (/^(off|none|unlimited|0)$/i.test(arg)) { await vdisk.setSettings({ bwlimit: '' }); console.log('Sync bandwidth limit removed (unlimited).'); return; }
	const bw = Common.validateBwlimit(arg); // shared with the web interface, so both harden AND validate the engine input identically — a bad rate fails here with an example, not opaquely at sync time
	await vdisk.setSettings({ bwlimit: bw });
	console.log('Sync bandwidth limit set: ' + bw + ' (applies to off-site backups and mirrors). Use a timetable like "08:00,512k 23:00,off" for off-peak windows.');
}

// Show or set how a peer node is reached: auto (direct when possible, relay fallback — the default), relay (relay
// only), or direct (require a direct hop, no relay fallback). The same preference the web interface exposes.
async function cmdPeerMode(pos) {
	const arg = String(pos[0] || '').trim().toLowerCase();
	if (arg === '') { const s = await vdisk.getSettings(); const m = (s.p2pMode === 'relay' || s.p2pMode === 'direct') ? s.p2pMode : 'auto'; console.log('Peer connections: ' + (m === 'relay' ? 'relay only' : m === 'direct' ? 'direct only (no relay fallback)' : 'automatic (direct when possible, relay otherwise)')); return; }
	if (!/^(auto|relay|direct)$/.test(arg)) throw new Error('Usage: ' + Brand.cli + ' peer-mode [auto|relay|direct]');
	await vdisk.setSettings({ p2pMode: arg });
	console.log('Peer connections: ' + (arg === 'relay' ? 'relay only.' : arg === 'direct' ? 'direct only — a sync fails if no direct connection can be made.' : 'automatic — connects directly when possible and falls back to a relay otherwise.'));
}

// Show or set a boolean setting from an [on|off] argument. Shared by the simple on/off toggles so the CLI and
// the web interface stay at parity without each toggle re-implementing the same parse-and-report dance.
async function cmdBoolSetting(pos, { key, label, onText, offText }) {
	const arg = String(pos[0] || '').trim().toLowerCase();
	if (arg === '') { const s = await vdisk.getSettings(); console.log(label + ': ' + (s[key] ? 'on' : 'off')); return; }
	if (!/^(on|off|true|false|yes|no|1|0)$/.test(arg)) throw new Error('Usage: ' + label.toLowerCase().replace(/\s+/g, '-') + ' [on|off]');
	const on = /^(on|true|yes|1)$/.test(arg);
	await vdisk.setSettings({ [key]: on });
	console.log(on ? onText : offText);
}
const cmdLockOnSleep = (pos) => cmdBoolSetting(pos, { key: 'lockOnSleep', label: 'Lock on sleep',
	onText: 'Lock on sleep is on — mounted vaults lock when the computer sleeps (while the web app is running).',
	offText: 'Lock on sleep is off.' });
const cmdAutoTimestamp = (pos) => cmdBoolSetting(pos, { key: 'autoAttest', label: 'Auto-timestamp',
	onText: 'Auto-timestamp is on — a trusted timestamp is recorded automatically after changes.',
	offText: 'Auto-timestamp is off.' });

async function cmdStatus() {
	const rows = await vdisk.status();
	if (!rows.length) { jsonData({ mounts: [] }); console.log('No vaults are mounted.'); return; }
	const health = await vdisk.mountHealth(rows); // { <mountpoint>: 'healthy'|'unresponsive'|'dead' }
	jsonData({ mounts: rows, health });
	let anyStuck = false, anyStale = false;
	for (const r of rows) {
		let state = r.mounted && r.alive ? 'mounted' : (r.alive ? 'starting' : 'stale');
		if (state === 'stale') anyStale = true;
		if (health[r.mountpoint] === 'unresponsive') { state = 'stuck'; anyStuck = true; } // wedged: engine alive, drive not answering
		console.log([state.padEnd(8), r.mountpoint, '←', r.vault, '(pid ' + r.pid + ')'].join(' '));
	}
	if (anyStuck) console.log('\nA "stuck" vault stopped responding. Recover it now (no reboot):  ' + Brand.cli + ' unmount <path> --force');
	if (anyStale) console.log('\nA "stale" vault was left by a crashed engine (the drive is already gone). Clear it with:  ' + Brand.cli + ' repair');
}

async function cmdList(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' list <path>');
	const password = await prompt.hidden('Password: ');
	const files = await vdisk.list(target, { password });
	jsonData({ files });
	if (!files.length) console.log('(vault is empty)');
	else files.forEach(f => console.log(f));
}

async function cmdSearch(pos, flags = {}) {
	const target = pos[0], query = pos.slice(1).join(' ');
	if (!target || !query) throw new Error('Usage: ' + Brand.cli + ' search <path> <query> [--in]');
	// --in searches INSIDE files via the encrypted in-vault index (the vault must be mounted).
	if (flags.in || flags.content) {
		// Refresh the index first (incremental — only files added or changed since the last index are read, with OCR when
		// it is on) so a file added since the last index is found without a separate "reindex". --no-refresh skips it to
		// search the existing index as-is. Best-effort: an unmounted/read-only/wedged vault falls through to the search,
		// which then reports the honest noIndex/stale state below.
		if (!flags['no-refresh']) {
			const prog = cliProgress();
			try { await vdisk.contentReindex(target, { onProgress: prog, allowOcr: true }); } catch (_) {} finally { prog.done(); }
		}
		const res = await vdisk.contentSearch(target, { query });
		if (res.noIndex) { console.log('No content index yet — build one with "' + Brand.cli + ' reindex ' + target + '".'); return; }
		if (res.stale) { console.log('The content index needs rebuilding — run "' + Brand.cli + ' reindex ' + target + '".'); return; }
		if (!res.results.length) { console.log('No files contain "' + query + '".'); return; }
		res.results.forEach(m => console.log('  ' + m.path));
		console.log('\n' + res.results.length + ' file' + (res.results.length === 1 ? '' : 's') + ' matched.');
		return;
	}
	// A mounted vault searches with no password; only prompt when it turns out to be unmounted.
	let res;
	try { res = await vdisk.searchNames(target, { query }); }
	catch (e) {
		if (/not mounted/i.test(e.message)) { const password = await prompt.hidden('Password: '); res = await vdisk.searchNames(target, { query, password }); }
		else throw e;
	}
	if (!res.matches.length) { console.log('No matches for "' + query + '".'); return; }
	res.matches.forEach(m => console.log('  ' + m));
	console.log('\n' + res.matches.length + ' match' + (res.matches.length === 1 ? '' : 'es') + (res.mounted ? '' : ' (searched unmounted)') + '.');
}

// Build or refresh the content-search index for a mounted vault (incremental; the index lives in the vault).
async function cmdReindex(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' reindex <path>');
	const prog = cliProgress();
	const r = await vdisk.contentReindex(target, { onProgress: prog, allowOcr: true });
	prog.done();
	console.log('Indexed ' + r.indexed + ' file' + (r.indexed === 1 ? '' : 's') + ' (' + r.added + ' added, ' + r.changed + ' changed, ' + r.removed + ' removed).');
	console.log('The index is stored inside the vault, so take a new tamper snapshot with "' + Brand.cli + ' snapshot ' + target + '".');
}

async function cmdVerify(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' verify <path>');
	requireStringFlag(flags, 'keyfile', '--keyfile /path/to/keyfile'); // a bare --keyfile must fail clearly, not as a raw fsp.readFile(true) error
	const password = flags['no-password'] ? undefined
		: flags.keyfile ? await vdisk.keyfileDigestFromFile(flags.keyfile)
		: await prompt.hidden('Password (blank to check the manifest only): ');
	const rep = await vdisk.verify(target, { password: password || undefined, deep: !flags.quick });
	console.log('Vault:      ' + rep.vault);
	console.log('Manifest:   ' + rep.manifest);
	if (rep.password) console.log('Password:   ' + rep.password);
	if (rep.integrity) console.log('Integrity:  ' + rep.integrity + ' (' + rep.files + ' files read)');
	if (rep.errors.length) console.log('\nIssues:\n  ' + rep.errors.join('\n  '));
	printSyncIssues(rep.syncIssues);
	const rs = await vdisk.recoveryStatus(target);
	console.log('Recovery:   ' + (rs.unreadable ? 'present, but ' + rs.message
		: rs.protected ? 'protected (' + rs.tier + ' level, ~' + rs.redundancyPercent + '%) — "' + Brand.cli + ' heal" repairs corruption'
		: 'not protected (run "' + Brand.cli + ' protect" to add self-healing)'));
	const ms = await vdisk.mirrorStatus(target);
	console.log('Mirror:     ' + (!ms.configured ? 'none (set one up with "' + Brand.cli + ' mirror")'
		: (ms.primed ? 'to ' + ms.dest + (ms.lastSyncAt ? ' (last synced ' + fmtTime(ms.lastSyncAt) + ')' : '') + (ms.lastConflicts ? ' — conflicts to resolve' : '') : 'to ' + ms.dest + ' (not primed yet — run "' + Brand.cli + ' sync")')));
	console.log('\n' + (rep.ok ? 'Vault is healthy.' : 'Problems were found — see above.'));
	if (!rep.ok) process.exitCode = 1;
}

async function cmdProtect(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' protect <path> [--redundancy low|medium|high] [--thorough]');
	const tier = flags.redundancy || 'medium';
	if (!['low', 'medium', 'high'].includes(tier)) throw new Error('Unknown --redundancy "' + tier + '". Choose low, medium, or high.');
	const thorough = !!flags.thorough;
	console.log('Building recovery data (no password needed — it works over the encrypted files)…');
	const prog = cliProgress();
	const r = await vdisk.protect(target, { tier, thorough, onProgress: prog }); prog.done();
	if (r.deferred) { console.log(r.message); return; } // signed vault, no unlocked session to re-sign — deferred rather than silently stripping the signature
	console.log('Protected ' + r.vault + ' at the ' + r.tier + ' level (about ' + r.redundancyPercent + '% recovery).');
	console.log(r.dataBlocks + ' data blocks, ' + r.parityBlocks + ' recovery blocks, ' + r.stripes + ' stripe(s).');
	if (thorough) console.log('Thorough change detection is on: the recovery data refreshes even after an in-place edit that keeps a file the same size (at the cost of re-reading the vault on each unmount).');
	console.log('\nRun "' + Brand.cli + ' heal ' + target + '" any time to detect and repair corruption. It refreshes on its own');
	console.log('after you change the vault\'s contents. Recovery is NOT a backup — keep an off-site copy too.');
}

// Print the cloud-sync leftovers (conflicted copies, half-finished uploads) a verify/audit found — one shared
// helper so both commands render them identically, always with a truncation tail rather than a silent cut-off.
function printSyncIssues(list) {
	if (!list || !list.length) return;
	console.log('\nSync leftovers (' + list.length + ') — these are from your cloud-sync tool, not tampering:');
	for (const s of list.slice(0, 20)) console.log('  [' + s.kind + '] ' + s.file + ' — ' + s.why);
	if (list.length > 20) console.log('  … and ' + (list.length - 20) + ' more');
}

// A short line about the recovery data's authenticity signature (present on a verify/heal result). The
// precedence lives once in Vault (res.authenticity.state); this only maps that state to plain-language text.
function recoveryAuthLine(res) {
	const a = res && res.authenticity;
	if (!a) return null;
	switch (a.state) {
		case 'tampered': return '⚠ Authenticity: the recovery data is signed but the signature did NOT verify — it may have been altered or forged.';
		case 'downgrade': return '⚠ Authenticity: this recovery data is not signed, though a signed version was seen before — if you did not just rebuild it without unlocking, treat it with suspicion.';
		case 'verified': return '✓ Authenticity: signed by the vault\'s write key and verified.';
		default: return 'Authenticity: not signed (weaker trust) — it will be signed after the next read-write unlock and unmount.';
	}
}

async function cmdHeal(pos, flags = {}) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' heal <path> [--force]');
	const prog = cliProgress();
	const rep = await vdisk.verifyRecovery(target, { onProgress: prog }); prog.done();
	if (!rep.protected) { console.log('This vault has no recovery data. Run "' + Brand.cli + ' protect ' + target + '" first.'); process.exitCode = 1; return; }
	const authLine = recoveryAuthLine(rep); if (authLine) console.log(authLine);
	// Refuse to repair from recovery data whose signature is present but invalid: reconstructing from a forged
	// index could corrupt files. --force is the explicit "repair anyway" override so a rare multi-fault (real
	// damage AND a bit-rotten signature) can never leave a vault permanently unrepairable.
	if (rep.authenticity && rep.authenticity.state === 'tampered' && !flags.force) { console.log('Repair was not attempted. Rebuild the recovery data from a trusted read-write session ("' + Brand.cli + ' protect ' + target + '" while unlocked), delete the .recovery folder and rebuild it, or repair anyway with --force if you trust this vault.'); process.exitCode = 1; return; }
	if (rep.clean) { console.log('No corruption found — the vault matches its recovery data.'); return; }
	console.log('Damage found: ' + rep.damagedData + ' data block(s) and ' + rep.damagedParity + ' recovery block(s)' + (rep.oversizeFiles ? ' and ' + rep.oversizeFiles + ' over-long file(s)' : '') + '.');
	if (!rep.fullyRecoverable) console.log('Warning: ' + rep.unrecoverableStripes + ' area(s) have more damage than the recovery data can repair — restore those from a backup.');
	const prog2 = cliProgress();
	// preserveInPlaceEdits: a SAME-SIZE mismatch cannot be told apart from a same-length edit without the key, so
	// never silently revert it — report it and leave the file as-is unless the user explicitly forces the repair.
	// --force (already passed below) overrides this and rebuilds the block from parity for genuine same-size bit-rot.
	const h = await vdisk.heal(target, { allowUnverified: !!flags.force, force: !!flags.force, preserveInPlaceEdits: true, onProgress: prog2 }); prog2.done();
	if (h.repairedUnverified) console.log('Note: repaired despite an unverified recovery signature (--force). Re-establish trust by rebuilding the recovery data from a read-write session.');
	const nFiles = (h.repairedFiles || []).length;
	console.log('Repaired ' + h.repairedData + ' data block(s) and ' + h.repairedParity + ' recovery block(s)' + (h.repairedSize ? ' and trimmed ' + h.repairedSize + ' over-long file(s)' : '') + (nFiles ? ', across ' + nFiles + ' encrypted file(s)' : '') + '.');
	if (h.changedSkipped) console.log(h.changedSkipped + ' file(s) changed since protection was last updated and were left exactly as they are — those changes are your data, not damage. Run "protect" again to update the recovery data to match the current contents. (If you are certain the change is corruption, not an edit, re-run with --force to repair it from the recovery data.)');
	if (h.inPlaceDeferred) console.log(h.inPlaceDeferred + ' file(s) changed at the SAME size since protection and were left exactly as they are — a same-size change cannot be told apart from bit-rot without opening the vault, so it is preserved by default rather than risk reverting an edit. Run "protect" again to record them if they are your edits, or re-run with --force to repair them from the recovery data if you are certain they are corruption.');
	if (h.writeErrors) { console.log(h.writeErrors + ' repair(s) could not be written — check that the disk has free space and the files are not read-only or locked, then run heal again.'); process.exitCode = 1; }
	if (h.unrecoverable) {
		// A genuine DATA loss larger than the recovery data can rebuild (e.g. a whole large file was deleted). Recovery
		// parity only ever recovers up to its redundancy budget, so this cannot be healed — say so plainly and point at
		// the real fix. A tamper check (which can decrypt names) will name the files; heal only sees encrypted names.
		console.log(h.unrecoverable + ' file(s) could not be fully recovered — the loss is larger than the recovery data can rebuild, so self-healing cannot restore them. Restore them from a backup or a saved version. Run "' + Brand.cli + ' audit ' + target + '" to see which files are affected.');
		process.exitCode = 1;
	} else if (h.unrecoverableStripes) {
		// No data file was lost, only some recovery (parity) blocks beyond the budget — protection is reduced but the
		// files themselves are intact. Refresh the recovery data rather than alarming about a restore.
		console.log('Your files are intact, but some recovery data could not be rebuilt, so protection is reduced — run "' + Brand.cli + ' protect ' + target + '" again to refresh it.');
	} else if (!h.writeErrors) console.log('The vault is repaired — open it to confirm.');
}

// --- Tier 3: disperse across nodes + threshold key ---------------------------------------------
function splitList(v) { return String(v || '').split(',').map(s => s.trim()).filter(Boolean); }

async function cmdDisperse(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' disperse <path> --to <dir1,dir2,...> --threshold <k> [--force]');
	const dests = splitList(flags.to);
	if (dests.length < 2) throw new Error('Provide at least two destination folders with --to <dir1,dir2,...> (one per shard).');
	const n = dests.length;
	const k = parseInt(flags.threshold, 10);
	if (!(k >= 1 && k <= n)) throw new Error('--threshold must be between 1 and the number of destinations (' + n + ').');
	const g = vdisk.dispersalGuidance(n, k);
	console.log('Dispersing into ' + n + ' shards — any ' + k + ' rebuild the vault (survives losing ' + g.tolerate + ' node' + (g.tolerate === 1 ? '' : 's') + '; about ' + g.expansionFactor + '× total storage). Each node holds only opaque, incomplete ciphertext.');
	const prog = cliProgress();
	const r = await vdisk.disperse(target, { n, k, dests, force: !!flags.force, onProgress: prog }); prog.done();
	console.log('Done. Shards written:');
	r.shards.forEach(f => console.log('  ' + f));
	console.log('\nTo use the vault again, gather any ' + k + ' shards and run "' + Brand.cli + ' reconstruct --shards <s1,...> --to <folder>".');
	console.log('Dispersal is for durability, not a live drive — it is not a substitute for a backup of a vault you use day to day.');
}

async function cmdReconstruct(pos, flags) {
	if (flags.shards === true) throw new Error('--shards needs one or more folder paths, for example --shards "folderA,folderB".');
	const shards = splitList(flags.shards).concat(pos);
	if (!shards.length) throw new Error('Usage: ' + Brand.cli + ' reconstruct --shards <s1,s2,...> --to <folder>');
	if (flags.to === true) throw new Error('--to needs a folder path, for example --to ./RebuiltVault.');
	const dest = flags.to ? String(flags.to) : process.cwd();
	if (!flags.to) console.log('No --to folder given — rebuilding into the current folder: ' + dest);
	const prog = cliProgress();
	const r = await vdisk.reconstructFromShards(shards, dest, { onProgress: prog }); prog.done();
	console.log('Rebuilt the vault at ' + r.vault + '. Open it with your password (or its keyfile / threshold key) as usual.');
}

async function cmdShards(pos) {
	if (!pos.length) throw new Error('Usage: ' + Brand.cli + ' shards <shard-file> [more…]');
	const s = await vdisk.inspectShards(pos);
	console.log(s.good + ' of ' + s.total + ' shard(s) readable' + (s.k != null ? ' (need any ' + s.k + ' of ' + s.n + ')' : '') + '.');
	s.shards.forEach(i => console.log('  ' + (i.ok ? 'ok  ' : 'BAD ') + (i.idx != null ? '#' + i.idx + ' ' : '') + i.path));
	console.log(s.recoverable ? 'Recoverable: yes.' : 'Recoverable: NO — too many shards are missing or corrupt.');
	if (!s.recoverable) process.exitCode = 1;
}

async function cmdRepairShards(pos) {
	if (!pos.length) throw new Error('Usage: ' + Brand.cli + ' repair-shards <shard-file> [more…]');
	const prog = cliProgress();
	const r = await vdisk.repairDispersal(pos, { onProgress: prog }); prog.done();
	console.log('Repaired ' + r.repaired + ' shard(s); the full set of ' + r.n + ' is restored.');
}

async function cmdVerifyBackup(pos, flags) {
	const vault = pos[0];
	if (!vault) throw new Error('Usage: ' + Brand.cli + ' verify-backup <vault> [--dest <folder|sftp:id>]   (check a backup is complete and restorable)');
	requireStringFlag(flags, 'dest', '--dest <folder|sftp:id>');
	const r = await vdisk.verifyBackup(vault, { dest: flags.dest });
	const label = { RESTORABLE: 'RESTORABLE', INCOMPLETE: 'INCOMPLETE', DIFFERENT: 'DIFFERENT VAULT', UNREADABLE: 'UNREADABLE' }[r.verdict] || r.verdict;
	console.log('Backup check: ' + label);
	if (r.total != null) console.log('  ' + r.present + ' of ' + r.total + ' encrypted files present at ' + r.dest + '.');
	console.log('  ' + r.reason);
	if (r.verdict !== 'RESTORABLE') process.exitCode = 1;
}

async function cmdScrub(pos, flags) {
	const vault = pos[0];
	if (!vault) throw new Error('Usage: ' + Brand.cli + ' scrub <vault> [--heal]   (check the recovery data for bit-rot; --heal repairs any damage from it)');
	const prog = cliProgress();
	const r = await vdisk.runScrub(vault, { autoHeal: !!flags.heal, onProgress: prog }); prog.done();
	if (r.skipped) { console.log('Nothing to scrub: ' + r.skipped + '.'); return; }
	if (r.clean) console.log('Integrity scrub: clean — the recovery data verifies and no damage was found.');
	else if (r.healed) {
		// Report every outcome honestly, not just the repaired count: a deferred possible-edit, a loss beyond the recovery
		// budget, and a block that rebuilt but could not be written back all mean the vault is NOT fully clean. The last two
		// are real unrepaired damage, so set a non-zero exit code (matching the "damage found" branch below) so a scripted
		// or scheduled scrub never reads remaining corruption as success.
		const notes = ['repaired ' + r.repaired + ' damaged area(s) from the recovery data'];
		if (r.deferredEdits) notes.push('left ' + r.deferredEdits + ' possibly-edited file(s) unchanged for review — run "' + Brand.cli + ' protect ' + vault + '" if the changes are yours, or scrub --heal again if not');
		if (r.unrecoverable) notes.push(r.unrecoverable + ' file(s) could NOT be fully recovered (the loss is larger than the recovery data can rebuild) — restore them from a backup or a saved version');
		if (r.writeErrors) notes.push(r.writeErrors + ' rebuilt block(s) could NOT be written back (a read-only file, a full disk, or a lock) — free space or clear the lock and run scrub --heal again');
		console.log('Integrity scrub: ' + notes.join('; ') + '.');
		if (r.unrecoverable || r.writeErrors) process.exitCode = 1; // real damage remains, so a scripted scrub can detect it
	}
	else { console.log('Integrity scrub: DAMAGE FOUND. Run "' + Brand.cli + ' scrub ' + vault + ' --heal" to repair it from the recovery data.'); process.exitCode = 1; } // non-zero so a scheduled/scripted scrub can detect unrepaired corruption, matching heal/verify-backup/shards
}
// Parse the shared "--daily HH:MM | --every <hours>" scheduling flags into a timing object, so the backup,
// scrub, and repair schedule commands can never drift on how a time is read.
// A daily schedule's hour/minute are stored in UTC on the backend, so a daily job fires at the same absolute moment
// on every machine (uniform for sync and mirror, stable across a timezone move). The CLI takes and shows this
// machine's LOCAL time and converts at these edges, matching the web interface. Uses today's offset (current DST).
function localHmToUtc(hour, minute) { const d = new Date(); d.setHours(Number(hour) || 0, Number(minute) || 0, 0, 0); return { hour: d.getUTCHours(), minute: d.getUTCMinutes() }; }
function utcHmToLocal(hour, minute) { const d = new Date(); d.setUTCHours(Number(hour) || 0, Number(minute) || 0, 0, 0); return { hour: d.getHours(), minute: d.getMinutes() }; }
function schedTz() { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) { return ''; } }
function scheduleTimingFromFlags(flags) {
	if (flags.daily) {
		// Validate up front rather than storing a NaN or out-of-range time that would later fire wrong or print "NaN".
		const m = /^(\d{1,2}):(\d{1,2})$/.exec(String(flags.daily).trim());
		const hour = m ? parseInt(m[1], 10) : NaN, minute = m ? parseInt(m[2], 10) : NaN;
		if (!m || hour > 23 || minute > 59) throw new Error('--daily takes a 24-hour time as HH:MM, from 00:00 to 23:59 (for example, --daily 03:00).');
		const ut = localHmToUtc(hour, minute); // local input -> UTC storage (kept for older clients)
		// Also store this machine's zone and the intended local time, so the job fires at the same wall-clock time every
		// day and does not drift across a daylight-saving change; the backend prefers these when present.
		return { mode: 'daily', hour: ut.hour, minute: ut.minute, localHour: hour, localMinute: minute, tz: schedTz() };
	}
	const hours = parseInt(flags.every, 10);
	if (flags.every != null && (!Number.isFinite(hours) || hours < 1)) throw new Error('--every takes a whole number of hours, at least 1 (for example, --every 24).');
	return { mode: 'interval', intervalHours: Number.isFinite(hours) && hours >= 1 ? hours : 24 };
}
// A one-line human summary of a stored schedule's timing ("every 24h" / "daily at 03:00" / "off").
function describeScheduleWhen(s) {
	if (s.mode === 'interval') return 'every ' + s.intervalHours + 'h';
	if (s.mode === 'daily') { const lt = Number.isFinite(s.localHour) ? { hour: s.localHour, minute: s.localMinute } : utcHmToLocal(s.hour, s.minute); return 'daily at ' + String(lt.hour).padStart(2, '0') + ':' + String(lt.minute).padStart(2, '0') + (s.tz ? ' ' + s.tz : ' local'); }
	return 'off';
}

// Both schedule commands clear the schedule when given "off"/"none" as the first positional or a bare --off flag; one
// helper so they read that request identically. (repair-schedule uses a "remove" subcommand shape instead, by design.)
function scheduleOffRequested(pos, flags) {
	return !!(flags.off || (pos[1] && /^(off|none)$/i.test(pos[1])));
}

async function cmdBackupSchedule(pos, flags) {
	const vault = pos[0];
	if (!vault) throw new Error('Usage: ' + Brand.cli + ' backup-schedule <vault> <off | --dest <folder|sftp:id> [--every <hours> | --daily HH:MM]>');
	if (scheduleOffRequested(pos, flags)) { await vdisk.setBackupSchedule(vault, { mode: 'off' }); console.log('Scheduled backup turned off.'); return; }
	requireStringFlag(flags, 'dest', '--dest <folder|sftp:id>'); // a bare --dest (no value) parses to true; reject it before the !flags.dest check, which true would slip past
	if (!flags.dest) throw new Error('A backup destination is required: --dest <folder|sftp:id>.');
	const s = (await vdisk.setBackupSchedule(vault, { dest: String(flags.dest), ...scheduleTimingFromFlags(flags) })).schedule;
	console.log('Scheduled backup set (' + describeScheduleWhen(s) + ') to ' + s.dest + '. It runs while the web interface is running.');
}

async function cmdScrubSchedule(pos, flags) {
	const vault = pos[0];
	if (!vault) throw new Error('Usage: ' + Brand.cli + ' scrub-schedule <vault> <off | --every <hours> | --daily HH:MM> [--heal]');
	if (scheduleOffRequested(pos, flags)) { await vdisk.setScrubSchedule(vault, { mode: 'off' }); console.log('Integrity scrub schedule turned off.'); return; }
	const s = (await vdisk.setScrubSchedule(vault, { autoHeal: !!flags.heal, ...scheduleTimingFromFlags(flags) })).schedule;
	console.log('Integrity scrub scheduled (' + describeScheduleWhen(s) + (s.autoHeal ? ', auto-repair on' : ', check only') + '). It runs while the web interface is running.');
}

async function cmdRepairSchedule(pos, flags) {
	const sub = (pos[0] || 'list').toLowerCase();
	if (sub === 'list') {
		const list = await vdisk.listRepairSchedules();
		if (!list.length) { console.log('No repair schedules. Add one with "' + Brand.cli + ' repair-schedule add --folders <f1,f2,...> --every <hours>" (or --daily HH:MM).'); return; }
		for (const s of list) {
			console.log(s.id + '  ' + describeScheduleWhen(s) + '  [' + s.folders.length + ' folder(s)]' + (s.lastResult ? '  last: ' + s.lastResult : ''));
			s.folders.forEach(f => console.log('     ' + f));
		}
		return;
	}
	if (sub === 'add' || sub === 'set') {
		const folders = splitList(flags.folders);
		if (!folders.length) throw new Error('Usage: ' + Brand.cli + ' repair-schedule add --folders <f1,f2,...> [--every <hours> | --daily HH:MM]');
		const r = await vdisk.saveRepairSchedule({ folders, ...scheduleTimingFromFlags(flags), label: flags.label });
		console.log('Repair schedule saved (' + r.id + '). It runs while the web interface is running.');
		return;
	}
	if (sub === 'remove' || sub === 'off') {
		const id = pos[1];
		if (!id) throw new Error('Usage: ' + Brand.cli + ' repair-schedule remove <id>');
		await vdisk.removeRepairSchedule(id);
		console.log('Repair schedule removed.');
		return;
	}
	throw new Error('Usage: ' + Brand.cli + ' repair-schedule <list | add --folders <…> [--every <h>|--daily HH:MM] | remove <id>>');
}

async function cmdThresholdKey(pos, flags, { emergency = false } = {}) {
	const target = pos[0];
	const cmd = emergency ? 'emergency-access' : 'threshold-key';
	if (!target) throw new Error('Usage: ' + Brand.cli + ' ' + cmd + ' <path> --shares <n> --threshold <k>' + (emergency ? '' : ' [--read-only]'));
	const n = parseInt(flags.shares, 10), k = parseInt(flags.threshold, 10);
	if (!(k >= 2 && n >= k)) throw new Error('Choose --shares <n> and --threshold <k> with 2 ≤ k ≤ n.');
	const readOnly = emergency || !!flags['read-only'];
	const password = await prompt.hidden('Current password: ');
	const r = await vdisk.addThresholdKey(target, { password, n, k, readOnly });
	if (readOnly) {
		console.log('Added ' + k + '-of-' + n + ' emergency access (READ-ONLY). Give ONE share to each trusted');
		console.log('contact — any ' + k + ' together can open the vault to READ it, but can never change it or lock');
		console.log('you out. They cannot act until ' + k + ' of them cooperate, so keep the shares apart. Shown once:');
	} else {
		console.log('Added a ' + k + '-of-' + n + ' threshold key. Give ONE share to each holder — any ' + k + ' together unlock the vault. Shown once:');
	}
	r.shares.forEach((s, i) => console.log('  share ' + (i + 1) + ': ' + s));
	console.log('\nUnlock with: ' + Brand.cli + ' mount <path> --key-shares <share,share,...>');
}

async function cmdUnprotect(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' unprotect <path> [--yes]');
	// Removing the recovery data is not catastrophic — the vault still opens — but it silently discards the vault's
	// self-heal protection, so confirm first (like the other data-affecting commands), with --yes to skip the prompt.
	if (!flags || !flags.yes) {
		console.log('This removes the recovery data from "' + (await vdisk.friendlyName(target)) + '". The vault will still open, but it can no longer self-heal from corruption or bit-rot until you run "' + Brand.cli + ' protect" again.');
		const ans = await prompt.line('Remove it? (y/N): ');
		if (!/^y(es)?$/i.test(ans.trim())) { console.log('Canceled — the recovery data was left in place.'); return; }
	}
	// Require the vault's read-write password: removing self-heal protection is a standing-security change, so a path
	// alone is not enough (mirrors permanent delete).
	const password = await prompt.hidden('Vault password: ');
	await vdisk.unprotect(target, { password });
	console.log('Removed the recovery data for ' + target + '.');
}

// Crypto-erase a vault: destroy its keys so this copy can never be opened again. Irreversible, so the default
// path forces an explicit safety-copy choice and a typed confirmation; --panic erases immediately for a duress
// emergency. Only the keys are destroyed (fast and effective); the ciphertext, without them, is meaningless.
async function cmdSecureRemove(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' secure-remove <vault> [--keep <file' + Brand.packExt + '> | --no-keep] [--panic]');
	const manifest = await vdisk.readManifest(target).catch(() => null);
	if (!manifest) throw new Error('That is not a vault (no readable manifest at ' + target + ').');
	const name = await vdisk.friendlyName(target); // the friendly title an opaque vault shows (folder name otherwise), so messages match the confirmation prompt
		const fileBase = String(name).replace(/[^\p{L}\p{N} ._-]/gu, '_').trim() || 'vault'; // filesystem-safe stem for the --keep example (same sanitize as the pack/recovery-kit filenames)
	const backend = (manifest.crypt && manifest.crypt.backend) || {};
	const cloud = !!backend.remoteId;   // a cloud vault keeps its ciphertext at a provider
	const worm = !!backend.worm;        // tamper-proof (WORM) locks each uploaded version for a retention window
	const panic = !!flags.panic;
	let keepPath;
	if (panic) {
		console.log('PANIC: erasing "' + name + '" immediately, with no safety copy.');
	} else {
		if (flags.keep === undefined && !flags['no-keep']) throw new Error('Choose a safety copy first: --keep <file> saves a portable, still-encrypted copy before erasing, or --no-keep erases without one. (For a real emergency, --panic erases immediately with no copy and no prompt.)');
		if (flags.keep === true) throw new Error('--keep needs a filename, for example --keep "' + fileBase + Brand.packExt + '". Use --no-keep to erase without a safety copy. (Nothing was destroyed.)');
		keepPath = flags.keep ? String(flags.keep) : undefined;
		console.log('This PERMANENTLY destroys the keys for the vault "' + name + '". Afterward this copy can NEVER be opened again — not with your password, not with a recovery key.');
		console.log('Backups, mirrors, and other copies keep their own keys and are unaffected. If this is your ONLY copy, the data is gone forever.');
		console.log('Anything you exported that still carries a working key — a Recovery Kit, a recovery key, threshold (Shamir) shares, or an emergency-access seal — can bring this data back. Destroy those too if you want it truly gone.');
		if (cloud) console.log('The encrypted data already in the cloud stays there, and your provider may keep prior or soft-deleted versions of it. That is harmless once the keys are gone — the ciphertext can no longer be decrypted — but it lingers, and costs storage, until you delete those versions or they age out.');
		if (cloud && worm) console.log('This vault used tamper-proof (WORM) mode, so those uploaded versions are locked at the provider and cannot be deleted until their retention window expires — the encrypted data stays there, undecryptable but present, until then.');
		console.log('(On flash storage some encrypted remnants may linger physically, but without the keys they are meaningless.)');
		if (!(await confirmVaultName(target, n => 'Type the vault name (' + n + ') to confirm, or anything else to cancel: ', 'Did not match — nothing was destroyed.'))) return;
	}
	// Require the vault's own read-write password before erasing — even in a panic. The name alone is no secret, so
	// this proves the person destroying the vault can actually open it; secureRemove verifies it before touching anything.
	const password = await prompt.hidden('Vault password (required to erase): ');
	const res = await vdisk.secureRemove(target, { password, keepPath });
	if (res.kept) console.log('Saved a portable encrypted copy to: ' + res.kept + ' (open it later with the vault password).');
	console.log('Securely removed "' + name + '". Its keys are destroyed' + (res.cloud ? ', so the cloud store is left but can no longer be decrypted' : '') + '.');
	// Be honest about copies this erase did NOT touch: a mirror or backup destination still holds an openable copy.
	if (res.survivingCopies && res.survivingCopies.length) {
		console.log('\nNote: this erased only the local copy. These copies still exist and can still be opened with the same password — destroy them separately:');
		for (const c of res.survivingCopies) console.log('  - ' + c.kind + ': ' + c.dest);
		console.log('If you ever dispersed this vault into shares, destroy those shares too (their location is not recorded here).');
	}
}

async function cmdSnapshot(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' snapshot <path>');
	// Taking a snapshot writes an UNSEALED baseline, so on a sealed vault it removes the tripwire.
	// Never do that silently: refuse unless the user confirms with --force, and point at "unseal".
	const sealed = await vdisk.readManifest(target).then(m => m.snapshot && m.snapshot.sealed).catch(() => false);
	if (sealed && !flags.force) {
		console.log('This vault is sealed. Taking a snapshot would remove the seal (the tamper tripwire) and');
		console.log('return it to automatic tracking. If that is what you want, re-run with --force, or use');
		console.log('"' + Brand.cli + ' unseal ' + target + '" instead. To keep the seal and accept new contents, use "' + Brand.cli + ' seal".');
		process.exitCode = 1;
		return;
	}
	const password = await prompt.hidden('Password: ');
	const rep = await vdisk.snapshot(target, { password, force: !!flags.force }); // the gate above already confirmed a sealed removal
	console.log('Vault:        ' + rep.vault);
	console.log('Snapshot:     recorded ' + rep.count + ' file' + (rep.count === 1 ? '' : 's') + ' at ' + rep.createdAt);
	console.log('Version:      ' + rep.seq);
	console.log('Fingerprint:  ' + rep.fingerprint);
	if (sealed) console.log('The seal was removed — this vault is now on automatic tracking again.');
	console.log('\nRecord the fingerprint somewhere safe — later you can confirm the vault is this exact');
	console.log('version. Run "' + Brand.cli + ' audit ' + target + '" to detect anything added, removed, or modified.');
}

async function cmdFingerprint(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' fingerprint <path>');
	const rep = await vdisk.fingerprint(target); // no password needed — neither value is secret
	jsonData(rep);
	console.log('Vault:        ' + rep.vault);
	if (rep.identity) console.log('Identity:     ' + rep.identity + '   (stable — this is which vault it is)');
	if (!rep.fingerprint) { console.log('No snapshot has been taken yet — mount the vault once, or run "' + Brand.cli + ' snapshot".'); return; }
	console.log('Version:      ' + rep.seq);
	console.log('Fingerprint:  ' + rep.fingerprint + '   (changes as you edit — this is the exact state)');
	console.log('Recorded at:  ' + rep.at);
	console.log('\nRecord the IDENTITY once, out of band. Any vault whose identity matches — and whose baseline still');
	console.log('verifies (run "' + Brand.cli + ' audit") — is genuinely yours; a hacker\'s recreation has a different identity.');
}

// Package a portable, third-party-verifiable proof bundle from a vault.
async function cmdMakeBundle(pos, flags) {
	requireStringFlag(flags, 'out', '--out ./bundle-dir'); // fail fast on a bare --out instead of passing `true` down as a path
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' make-bundle <path> [--out <folder>]');
	const password = await prompt.hidden('Password: ');
	const r = await vdisk.makeBundle(target, { password, outDir: flags.out });
	console.log('Proof bundle written to ' + r.bundle);
	console.log('Identity ' + r.identity + ', fingerprint ' + r.fingerprint + ', version ' + r.seq + '.');
	console.log('Anyone can verify it offline with:  ' + Brand.cli + ' verify-bundle "' + r.bundle + '"');
}
// Verify a proof bundle offline — no vault, no password needed.
async function cmdVerifyBundle(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' verify-bundle <bundle-folder> [--expect <recorded-origin-identity>]');
	const r = await vdisk.verifyBundle(target, { expectIdentity: flags.expect });
	console.log('Verdict:   ' + r.verdict);
	if (r.identity) console.log('Identity:  ' + r.identity + (r.seq != null ? '   (version ' + r.seq + ')' : ''));
	if (r.originIdentity) console.log('Origin:    ' + r.originIdentity + '   (the vault\'s ORIGINAL identity)');
	if (r.asOf) console.log('As of:     ' + r.asOf + (r.timestamped ? '   (trusted timestamp)' : ''));
	else if (r.verdict === 'GENUINE') console.log('As of:     (no timestamp proof in this bundle)');
	console.log('\nChecks:');
	for (const c of r.checks) console.log('  ' + (c.ok ? 'ok  ' : 'FAIL') + '  ' + c.name + (c.detail ? '  — ' + c.detail : ''));
	// Honest limits — a stateless offline check cannot answer these two on its own; the reader must.
	if (!flags.expect && r.originIdentity) console.log('\nConfirm the Origin identity above matches the value the vault owner gave you separately (their Recovery Kit, website, or a value they told you). The math proves the lineage is self-consistent, not that this origin is the right one — pass it with --expect to have this check it for you.');
	if (r.verdict === 'GENUINE' && !r.timestamped) console.log('Note: with no trusted-timestamp proof in this bundle, "GENUINE" cannot prove this is the LATEST version — only that it is internally authentic and untampered.');
	if (r.verdict === 'GENUINE' && !r.anchored) console.log('Note: no recorded origin identity was provided, so "GENUINE" means this bundle is internally self-consistent — it does not prove it is the same vault you recorded. Pass --expect <origin-identity> to anchor the check to a known genesis.');
	process.exitCode = r.verdict === 'GENUINE' ? 0 : 1;
}

// Prove ONE file is in the vault's signed state — a small, shareable proof anyone can verify offline.
async function cmdProveFile(pos, flags) {
	requireStringFlag(flags, 'out', '--out proof.json'); // fail fast on a bare --out, before the password prompt and the proof work, not with a path.resolve(true) crash after
	const target = pos[0], rel = pos[1];
	if (!target || !rel) throw new Error('Usage: ' + Brand.cli + ' prove-file <path> <file-in-vault> [--out <file>]');
	const password = await prompt.hidden('Password: ');
	const proof = await vdisk.fileProof(target, { password, path: rel });
	const out = flags.out ? path.resolve(flags.out) : path.resolve(path.basename(String(rel)).replace(/[^A-Za-z0-9._-]/g, '_') + '.proof.json');
	await require('fs').promises.writeFile(out, JSON.stringify(proof, null, 2));
	console.log('File proof written to ' + out);
	console.log('File ' + proof.file.path + (proof.hasContentHash ? '' : '  (size-only — take a deep snapshot to bind the content)') + ', origin ' + proof.originIdentity + '.');
	console.log('Anyone can verify it offline with:  ' + Brand.cli + ' verify-file "' + out + '"   (or: node verify.js "' + out + '")');
}
// Verify a single-file proof offline — no vault, no password.
async function cmdVerifyFile(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' verify-file <proof.json> [--expect <recorded-origin-identity>]');
	// A proof file is an untrusted, shareable artifact, so read it through the capped helper (stat-and-refuse an
	// oversized file without reading it whole into memory), matching every other untrusted-input command here.
	let proof; try { proof = JSON.parse(await Common.readFileCapped(path.resolve(target), 8 * 1024 * 1024, 'utf8')); } catch (_) { throw new Error('That proof file could not be read.'); }
	const r = vdisk.verifyFileProof(proof, { expectIdentity: flags.expect });
	console.log('Verdict:   ' + r.verdict);
	if (r.identity) console.log('Identity:  ' + r.identity + (r.seq != null ? '   (version ' + r.seq + ')' : ''));
	if (r.originIdentity) console.log('Origin:    ' + r.originIdentity + '   (the vault\'s ORIGINAL identity)');
	if (r.file) console.log('File:      ' + r.file.path + (r.file.size != null ? '   (' + r.file.size + ' bytes)' : ''));
	console.log('\nChecks:');
	for (const c of r.checks) console.log('  ' + (c.ok ? 'ok  ' : 'FAIL') + '  ' + c.name + (c.detail ? '  — ' + c.detail : ''));
	if (!flags.expect && r.originIdentity) console.log('\nConfirm the Origin identity matches a value the owner gave you separately, then pass it with --expect to have this check it.');
	if (r.verdict === 'GENUINE' && !r.hasContentHash) console.log('WARNING: this proof binds only the file NAME and SIZE, not its contents (it was made from a size-only snapshot). A different file of the same size would also verify. Ask for a proof made from a deep snapshot to bind the content.');
	if (r.verdict === 'GENUINE') console.log('Note: a file proof shows the file is in a signed set; with no timestamp it does not prove that set is the latest.');
	if (r.verdict === 'GENUINE' && !r.anchored) console.log('Note: no recorded origin identity was provided, so "GENUINE" means this proof is internally self-consistent — it does not prove it is from the vault you recorded. Pass --expect <origin-identity> to anchor it.');
	process.exitCode = r.verdict === 'GENUINE' ? 0 : 1;
}

// Verify this installation's own files against the maintainer-signed release manifest — the same check the app runs
// at boot, on demand. Needs no vault and no password. GENUINE / ALTERED / UNSIGNED / NEWER, mirroring the bundle verdicts.
async function cmdVerifySelf() {
	const r = await vdisk.verifySelf();
	if (!r.present) { console.log('UNSIGNED — this build has no signed release manifest (normally a from-source checkout).'); console.log('Verify your download against the maintainer\'s public key instead — see "Verifying your download" in the README.'); return; }
	if (r.pubkey === false) { console.log('UNSIGNED — no verification key is embedded in this build, so its files cannot be checked here.'); return; }
	if (r.signatureValid === false) { console.log('ALTERED — the signed manifest\'s signature does not verify: the manifest or the embedded key was changed. Re-download ' + Brand.name + ' from the official source.'); process.exitCode = 1; return; }
	if (r.unknownFormat) { console.log('NEWER — this build has a signed manifest in a newer format; update ' + Brand.name + ' to verify it.'); return; }
	const modified = [...(r.mismatches || []), ...(r.missing || [])];
	if (modified.length) {
		// On the maintainer's own checkout (the private signing key is present), a mismatch is just their own edits not
		// yet re-signed — never a tamper alarm. This mirrors the boot self-check, which skips the alarm on that machine.
		if (r.maintainer) { console.log('You have local, not-yet-signed changes to ' + modified.length + ' file(s). Run "npm run sign" to sign the current files.'); return; }
		console.log('ALTERED — ' + modified.length + ' application file(s) do not match the signed release:');
		for (const f of modified.slice(0, 20)) console.log('  ' + f);
		if (modified.length > 20) console.log('  … and ' + (modified.length - 20) + ' more');
		console.log('Re-download ' + Brand.name + ' from the official source and verify it before using it with real vaults.');
		process.exitCode = 1; return;
	}
	console.log('GENUINE — all ' + r.count + ' signed application file(s) match the release signed by the maintainer\'s key' + (r.version ? ' (version ' + r.version + ')' : '') + '.');
	if (r.extraneous && r.extraneous.length) console.log('Note: ' + r.extraneous.length + ' extra file(s) are present that are not part of the signed set — normal for a from-source checkout; a downloaded release has none.');
}

async function cmdAttest(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' attest <path> [--tsa <url>]   |   ' + Brand.cli + ' attest <path> --list');
	if (flags.list) {
		const rep = await vdisk.attestations(target);
		console.log('Vault:     ' + rep.vault);
		console.log('Identity:  ' + rep.identity + (rep.currentSeq != null ? '   (current version ' + rep.currentSeq + ')' : ''));
		if (!rep.items.length) { console.log('\nNo timestamp proofs yet. Create one with "' + Brand.cli + ' attest ' + target + '".'); return; }
		console.log('\nTimestamp proofs (' + rep.items.length + '):');
		for (const it of rep.items) {
			const mark = it.verified ? (it.matchesCurrent ? '✓ current' : '✓') : '⚠ ' + (it.reason || 'unverified');
			const link = it.chained ? '' : '  ⚠ chain break';
			console.log('  [' + mark + '] version ' + it.seq + '  at ' + (it.genTime || it.at) + '  via ' + it.tsaUrl + link);
		}
		console.log(rep.chainOk ? '\n✓ Proof chain intact (tamper-evident as a whole).' : '\n⚠ The proof chain is BROKEN — a proof was reordered, inserted, or altered.');
		if (rep.rolledBack) console.log('⚠ ROLLBACK: this vault presents an OLDER version (' + rep.currentSeq + ') than its own attested history (up to ' + rep.maxAttestedSeq + ') — it may have been rolled back to an earlier state.');
		if (rep.head) console.log('\nChain head — record it out of band (or keep the Recovery Kit) to detect a rollback later:\n    version ' + rep.head.seq + '  ·  ' + (rep.head.genTime || '(time in token)') + '  ·  head ' + String(rep.head.chain).slice(0, 16) + '…');
		console.log('\nEach proof certifies the vault\'s exact state at the signed time, verifiable by anyone.');
		return;
	}
	console.log('Requesting a trusted timestamp…');
	const r = await vdisk.attest(target, { tsaUrl: flags.tsa });
	console.log('\nTimestamp proof created for version ' + r.seq + ':');
	console.log('  Certified time:  ' + (r.genTime || '(unknown)'));
	console.log('  Authority:       ' + r.tsaUrl);
	console.log('  Total proofs:    ' + r.count);
	console.log('\nThe proof is stored beside the vault (attestations.json) and travels with your backups.');
	// A default authority is fully verified before the proof is returned; a custom --tsa whose certificate does not
	// chain to a trusted root is recorded but NOT independently trusted, so say so plainly rather than presenting it
	// as proven time.
	if (r.verified === false) console.log('Note: this authority\'s certificate could not be verified to a trusted root' + (r.verifyReason ? ' (' + r.verifyReason + ')' : '') + ', so the recorded time is not independently trusted. Use a default authority for a trusted timestamp.');
	else console.log('It proves this exact state existed at the certified time, and anyone can verify it.');
}

async function cmdRecoveryKit(pos, flags) {
	requireStringFlag(flags, 'out', '--out kit.html'); // fail fast on a bare --out, before the password prompt, not with a path.resolve(true) crash after
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' recovery-kit <path> [output.html]  [--no-key]');
	// By default the kit includes a freshly generated recovery key (needs the current password to add
	// the key slot). --no-key makes an identity-only kit that changes nothing and needs no password.
	const addKey = !flags['no-key'];
	const password = addKey ? await prompt.hidden('Current password: ') : undefined;
	const r = await vdisk.recoveryKit(target, { password, addKey });
	const outArg = pos[1] || flags.out;
	// Name the file by the vault's readable name (an opaque vault would otherwise name it by its hex id). The title can
	// hold characters a folder name never would, so sanitize it to a safe, cross-platform file name.
	const kitName = String(await vdisk.friendlyName(r.vault)).replace(/[^\p{L}\p{N} ._-]/gu, '_').trim() || 'vault';
	const outFile = path.resolve(outArg || (kitName + '-recovery-kit.html'));
	try { fs.writeFileSync(outFile, r.html, { mode: 0o600 }); } catch (_) { throw new Error('Could not write the Recovery Kit to "' + outFile + '". Check the folder exists and is writable.'); } // owner-only: it can carry a recovery key
	console.log('Recovery Kit written to:\n    ' + outFile + '\n');
	console.log('Open it in a browser and print it or save the PDF, then store it somewhere safe and');
	console.log('separate from the vault.');
	if (r.recoveryKey) console.log('\nIt contains a recovery key, shown only in this file — keep the file private.');
}

async function cmdAudit(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' audit <path>');
	const password = await prompt.hidden('Password: ');
	const rep = await vdisk.audit(target, { password });
	console.log('Vault:        ' + rep.vault);
	if (rep.errors.length) { console.log('\n' + rep.errors.join('\n')); process.exitCode = 1; return; }
	if (rep.snapshotAt) console.log('Baseline:     ' + rep.snapshotAt + (rep.sealed ? '  (SEALED)' : ''));
	if (rep.seq != null) console.log('Version:      ' + rep.seq);
	if (rep.fingerprint) console.log('Fingerprint:  ' + rep.fingerprint);
	const list = (label, arr) => { if (arr.length) console.log('\n' + label + ' (' + arr.length + '):\n  ' + arr.join('\n  ')); };
	if (rep.tamper.length) console.log('\nTampering:\n  ' + rep.tamper.join('\n  '));
	list('Modified', rep.modified);
	list('Removed', rep.removed);
	list('Added', rep.added);
		list('Foreign (undecryptable, added from outside the vault or corrupted)', rep.foreign);
	list('Damaged (present, but their content could not be read — restore from a backup or a saved version)', rep.damaged);
	printSyncIssues(rep.syncIssues);
	console.log('\n' + (rep.clean ? 'No changes — the vault matches its baseline.'
		: (rep.sealed ? 'Changes detected against the SEAL — see above. Re-seal to accept them.' : 'Changes were detected — see above.')));
	if (!rep.clean) process.exitCode = 1;
}

async function cmdSeal(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' seal <path>');
	const password = await prompt.hidden('Password: ');
	// Reviewed seal: if the vault already has outstanding changes against its baseline, show exactly
	// what sealing will accept before writing the new trusted state — a seal is a deliberate act.
	let accept = null;
	const chk = await vdisk.audit(target, { password });
	// A vault with no baseline yet is the normal first-seal case, not an error; any other error stops.
	if (chk.errors && chk.errors.length && !chk.noSnapshot) { console.log('\n' + chk.errors.join('\n')); process.exitCode = 1; return; }
	if (!chk.clean && !chk.noSnapshot) {
		accept = { modified: chk.modified || [], removed: chk.removed || [], added: chk.added || [] };
		const n = accept.modified.length + accept.removed.length + accept.added.length;
		console.log('\nSealing will accept these ' + n + ' change' + (n === 1 ? '' : 's') + ' as the new trusted baseline:');
		changePreview('Modified', accept.modified); changePreview('Removed', accept.removed); changePreview('Added', accept.added);
	}
	const rep = await vdisk.seal(target, { password, accept });
	console.log('\nSealed ' + rep.vault + ' at version ' + rep.seq + ' (fingerprint ' + rep.fingerprint + ').');
	console.log('Any added, removed, or changed file is now flagged until you accept it by sealing');
	console.log('again — on every mount, and (for a same-size content swap) on a deep audit.');
	console.log('Run "' + Brand.cli + ' unseal ' + target + '" to stop.');
}

async function cmdUnseal(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' unseal <path>');
	const password = await prompt.hidden('Password: ');
	await vdisk.unseal(target, { password });
	console.log('Unsealed. This vault is back to automatic tracking (changes made while it is in use are accepted).');
}

async function cmdTamperLog(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' tamper-log <path>');
	const { events, history } = await vdisk.tamperLog(target); // no password — the log holds no secrets
	if (!events.length) { console.log('No tampering has been recorded for this vault.'); return; }
	// The history is itself hash-chained and anchored; report whether that record is intact before listing it.
	// The verdict is decided once in Integrity.verifyTamperLog (history.verdict); this only maps it to text.
	if (history && history.verdict === 'altered') console.log('⚠ WARNING: this tamper history has itself been altered (' + (history.reason || 'inconsistent') + ') — the record below cannot be fully trusted.');
	else if (history && history.verdict === 'signed') console.log('✓ History verified (hash-chained and signed by the vault\'s write key).');
	else if (history && history.verdict === 'chained') console.log('History verified (hash-chained).');
	console.log('Tamper history (newest first):');
	for (const e of events) {
		const parts = [];
		if (e.notes && e.notes.length) parts.push(e.notes.join('; '));
		if (e.modified && e.modified.length) parts.push(e.modified.length + ' modified');
		if (e.removed && e.removed.length) parts.push(e.removed.length + ' removed');
		if (e.added && e.added.length) parts.push(e.added.length + ' added');
		const sev = (e.severity || 'info').toUpperCase().padEnd(8);
		console.log('  ' + sev + e.at + '  [' + e.kind + ']  ' + parts.join(' · '));
	}
}

async function cmdPack(pos, flags) {
	const [target, out] = pos;
	if (!target) throw new Error('Usage: ' + Brand.cli + ' pack <path> [output.vdisk]');
	// --keys <id1,id2>: share with only these key slots (from "vdisk keys"), so a password left out cannot
	// open the packed copy. Omit to include every key, as before.
	const keepSlots = flags.keys ? splitList(flags.keys) : undefined;
	console.log('Packing…');
	const r = await vdisk.pack(target, out, { overwrite: !!flags.force, keepSlots });
	console.log('Packed to ' + r.file + (keepSlots ? ' (opens with ' + keepSlots.length + ' selected key' + (keepSlots.length === 1 ? '' : 's') + ' only)' : ''));
}

async function cmdUnpack(pos) {
	const [file, dest] = pos;
	if (!file) throw new Error('Usage: ' + Brand.cli + ' unpack <file.vdisk> [destination]');
	console.log('Unpacking…');
	const r = await vdisk.unpack(file, dest);
	console.log('Unpacked to ' + r.vault);
}

// Browse the prior versions of files kept at the vault's backup destination.
async function cmdVersions(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' versions <path>');
	const password = await prompt.hidden('Password: ');
	const rep = await vdisk.listVersions(target, { password });
	if (!rep.hasStore) { console.log('This vault has no backup or mirror, so it has no version history. Back it up ("' + Brand.cli + ' backup") or mirror it ("' + Brand.cli + ' mirror") first.'); return; }
	if (!rep.snapshots.length) { console.log('No prior versions yet — they are captured each time a backup or mirror runs after a file changes.'); return; }
	console.log('Version history (' + rep.snapshots.length + ' snapshot' + (rep.snapshots.length === 1 ? '' : 's') + ', newest first):');
	for (const s of rep.snapshots) {
		console.log('\n  [' + (s.originLabel || s.origin) + ']  ' + s.timestamp + '   (' + (s.at ? fmtTime(s.at) : '?') + ')');
		for (const f of (s.files || []).slice(0, 50)) console.log('      ' + f);
		if ((s.files || []).length > 50) console.log('      … and ' + (s.files.length - 50) + ' more');
	}
	console.log('\nRestore a file with "' + Brand.cli + ' restore-version ' + target + ' <timestamp> <file>" (add --from <backup|mirror-dest|mirror-local> to pick a store).');
}
async function cmdRestoreVersion(pos, flags) {
	const [target, timestamp, ...fileParts] = pos;
	const file = fileParts.join(' ');
	if (!target || !timestamp || !file) throw new Error('Usage: ' + Brand.cli + ' restore-version <path> <timestamp> <file> [--from <backup|mirror-dest|mirror-local>]');
	const password = await prompt.hidden('Password: ');
	const r = await vdisk.restoreVersion(target, { password, origin: flags && flags.from, timestamp, file });
	console.log('Restored as "' + r.restoredAs + '" inside the vault — the current file was left untouched. Open the vault to find it.');
}

async function cmdBackup(pos) {
	const [target, dest] = pos;
	if (!target || !dest) throw new Error('Usage: ' + Brand.cli + ' backup <path> <destination-folder>');
	console.log('Backing up (encrypted)…');
	const r = await vdisk.backup(target, dest);
	console.log('Backed up to ' + r.dest + '. The backup is encrypted; restore it with "' + Brand.cli + ' restore".');
}

async function cmdMirror(pos) {
	const [target, dest] = pos;
	if (!target || !dest) throw new Error('Usage: ' + Brand.cli + ' mirror <path> <folder | sftp:<id> | webdav:<id>>');
	await vdisk.setMirrorDest(target, dest);
	console.log('Mirror set to ' + dest + '. Priming (making the destination match this vault)…');
	const prog = cliProgress();
	const r = await vdisk.syncMirror(target, { prime: true, onProgress: prog }); prog.done();
	console.log('Primed. The mirror is two-way from now on — "' + Brand.cli + ' sync ' + target + '" (or unmounting the vault) syncs both sides.');
	if (r.conflicts) console.log('Note: some files differed on both sides and were kept as ".sync-conflict" copies — run "' + Brand.cli + ' verify" to review them.');
}

async function cmdSync(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' sync <path>');
	const dest = await vdisk.mirrorDestFor(target);
	if (!dest) { console.log('This vault has no mirror. Set one up with "' + Brand.cli + ' mirror ' + target + ' <folder>".'); process.exitCode = 1; return; }
	console.log('Syncing the mirror with ' + dest + ' (both directions)…');
	const prog = cliProgress();
	const r = await vdisk.syncMirror(target, { onProgress: prog }); prog.done();
	console.log(r.primed ? 'Primed and synced.' : 'Synced.');
	if (r.conflicts) console.log('Some files differed on both sides and were kept as ".sync-conflict" copies — run "' + Brand.cli + ' verify" to review them.');
}

async function cmdUnmirror(pos) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' unmirror <path>');
	await vdisk.removeMirror(target);
	console.log('Stopped mirroring ' + target + '. The copy at the destination was left untouched.');
}

// Tier 2 "Anywhere access": serve a vault's ciphertext as a node another machine can mirror against.
async function cmdServe(pos, flags) {
	const target = pos[0];
	if (!target) throw new Error('Usage: ' + Brand.cli + ' serve <path> [--lan | --wan | --bind <ip> | --relay <hub> --token <t>] [--port <n>] [--read-only]');
	ProcRegistry.beResilient(); // a stray error must never take the node down while it is serving
	// --relay <host[:port]> reaches this node from anywhere through a self-hosted hub (no port
	// forwarding); it needs --token (the hub's token).
	let relay = null;
	if (flags['relay-code'] !== undefined && flags['relay-code'] !== true) {
		// One paste carries the address AND the token (see "relay --host"), so a node needs neither --relay nor --token.
		const rc = vdisk.parseRelayCode(flags['relay-code']);
		if (!rc) throw new Error('That relay code is not valid. Copy the exact "relay invite code" printed by "' + Brand.cli + ' relay --host <public-host>".');
		const { host: rh, port: rp } = Common.splitHostPort(rc.host, Common.DEFAULT_RELAY_PORT);
		relay = { host: rh, port: rp, token: rc.token };
	} else if (flags.relay) {
		const { host: rh, port: rp } = Common.splitHostPort(flags.relay, Common.DEFAULT_RELAY_PORT); // bracket-aware, so an IPv6 hub literal ([::1]:7443) is parsed correctly
		const { token } = await resolveToken(flags, { required: true, what: 'the relay hub token, needed with --relay' }); // --token or --token-file, off the command line
		relay = { host: rh, port: rp, token };
	}
	console.log('Starting a node for this vault — only the encrypted files are served; the password and contents never leave this machine…');
	const onEvent = (e) => {
		if (e.type === 'down') console.error('\nThe server stopped unexpectedly — recovering…');
		else if (e.type === 'restarting') console.error('Restarting in ' + Math.round(e.delay / 1000) + 's (attempt ' + e.attempt + ')…');
		else if (e.type === 'reconnecting') console.error('Relay link lost — reconnecting in ' + Math.round(e.delay / 1000) + 's (attempt ' + e.attempt + ')…');
		else if (e.type === 'up') console.log('Connected — reachable on the same address.');
		else if (e.type === 'error') console.error('Relay issue: ' + e.error);
		else if (e.type === 'gaveup') { console.error('The server could not be kept running after repeated attempts. Exiting.'); ProcRegistry.gracefulExit(1); } // run the registered cleanup (mark the stop intentional, stop the node) rather than a bare exit
	};
	requireStringFlag(flags, 'bind', '--bind 0.0.0.0');
	// --lan: a direct, same-network serve — binds all interfaces, serves over TLS, and announces itself so an
	// authorized peer on this network finds it automatically (no relay, no port forwarding, nothing to configure).
	// --wan: the same direct same-network serve, but also asks the router to open a port automatically (NAT-PMP/PCP).
	// If the router obliges the vault is reachable directly from anywhere; otherwise it degrades to LAN-only. The port
	// is released when the node stops.
	// --onion: publish an ephemeral onion through a running Tor and serve behind it — an anonymizing overlay reach with
	// no exposed IP and no forwarded port. Needs a Tor already running (a system tor, or the Tor Browser); if none is
	// found it fails with a clear message and nothing else is affected.
	if ((flags.lan || flags.wan || flags.onion) && flags.bind) throw new Error('Use --lan (this network), --wan (this network + the internet), --onion (an anonymizing overlay network), or --bind <ip> — not more than one.');
	if ([flags.lan, flags.wan, flags.onion].filter(Boolean).length > 1) throw new Error('Choose only one of --lan, --wan, or --onion.');
	const wan = !!flags.wan && !relay;
	const lan = !!flags.lan && !relay && !wan;
	const onion = !!flags.onion && !relay && !lan && !wan;
	// --single-hop (only with --onion): publish a faster SINGLE onion service — one hop instead of three. This machine's
	// location is no longer hidden from the network, but the client still connects anonymously and the address + connect
	// code still gate access. Opt-in; ignored without --onion.
	const singleHop = onion && !!flags['single-hop'];
	// --stable-address (only with --onion): keep the SAME .onion and connect code across serves (persisted, encrypted, on
	// this machine). --new-address forgets any saved stable identity first, so this serve mints a fresh one to hand out.
	const stableOnion = onion && !!flags['stable-address'];
	if (onion && flags['new-address']) { try { await vdisk.clearOnionIdentity(target); } catch (_) {} }
	const h = await vdisk.serveVault(target, { bind: (relay || lan || wan || onion) ? undefined : flags.bind, lan, wan, onion, singleHop, stableOnion, port: parsePort(flags.port, undefined), readOnly: !!flags['read-only'], onEvent, relay });
	// Stop the node cleanly on shutdown — and mark the stop intentional BEFORE the tracked engine
	// process is killed, so the supervisor does not treat Ctrl+C as a crash and try to restart it.
	ProcRegistry.onShutdown(() => h.stop());
	const bind = relay ? 'relay' : (wan ? 'wan' : (lan ? 'lan' : (onion ? 'onion' : (flags.bind || '127.0.0.1'))));
	console.log('\n  Address:   ' + h.url);
	console.log('  Username:  ' + h.user);
	console.log('  Password:  ' + h.pass + '\n');
	if (bind === 'relay' || bind === 'lan' || bind === 'wan' || bind === 'onion') {
		console.log('One-paste connection code for the other machine:\n  ' + vdisk.makePeerCode({ url: h.url, user: h.user, pass: h.pass, ca: h.ca, cand: h.candidates, sig: h.sig, oca: h.onionAuth }) + '\n');
		console.log('On the other machine: "' + Brand.cli + ' peer-add <that-code>", then "' + Brand.cli + ' mirror <vault> webdav:<id>".');
		if (bind === 'onion') {
			console.log('Reachable over Tor with no exposed address or forwarded port. The connect code carries a client-authorization key, so the onion is invisible to anyone without the code — a leaked address alone cannot connect. The other machine needs Tor too (it sets itself up automatically).');
			if (singleHop) console.log('Single-hop mode: faster (one hop instead of three), but this machine\'s location is no longer hidden from the network. The other machine still connects anonymously, and the connect code still gates access.');
			if (stableOnion) console.log('Stable address: this .onion and connect code stay the same every time you serve this vault, so you can share the code once. The keys are stored encrypted on this machine; run again with --new-address to change them.');
		} else if (bind === 'wan') {
			console.log(h.secure
				? (h.wan
					? 'Your router opened a port, so this node is reachable directly from anywhere over an encrypted connection — the other device pins this node\'s certificate. The port is released when you stop.'
					: 'Your router would not open a port, so this stays reachable on your local network only, over an encrypted connection — the other device discovers it automatically. Add "--relay <hub-host> --token <token>" to reach it from anywhere with no port forwarding.')
				: 'Serving. NOTE: plain HTTP (a TLS certificate could not be made), so the connection is not encrypted. The vault contents are encrypted either way; serve again to retry the certificate.');
		} else if (bind === 'lan') {
			console.log(h.secure
				? 'Served on your local network over an encrypted connection — the other device pins this node\'s certificate and discovers this node automatically, with no server involved. If its address changes, discovery keeps it reachable.'
				: 'Served on your local network. NOTE: plain HTTP (a TLS certificate could not be made), so the connection is not encrypted. The vault contents are encrypted either way; serve again to retry the certificate.');
		} else {
			console.log(h.secure
				? 'Reachable from anywhere through the relay — no port forwarding. The hop is encrypted end to end (the client pins this node\'s certificate), so the hub only ever relays scrambled data.'
				: 'Reachable through the relay — no port forwarding. NOTE: serving over plain HTTP (a TLS certificate could not be made), so the hop is not encrypted. The vault contents are encrypted either way; serve again to retry the certificate.');
		}
	} else {
		console.log('On the other machine: "' + Brand.cli + ' peer-add ' + h.url + ' --user ' + h.user + '", then "' + Brand.cli + ' mirror <vault> webdav:<id>".');
		if (bind === '127.0.0.1' || bind === 'localhost') console.log('Bound to this machine only — reach it from elsewhere through a tunnel or VPN you run (which also encrypts the connection), or add "--relay <hub-host> --token <token>" to reach it through a relay with no port forwarding.');
		else console.log('Bound to ' + bind + ' — anyone who can reach that address and has the password above can fetch the (encrypted) files. Prefer a tunnel/VPN or a private network.');
	}
	console.log('\nServing. Press Ctrl+C to stop.');
	await new Promise(() => {}); // run until interrupted; the shutdown handler stops the server
}

// Run the relay hub (on a machine with a public address, e.g. a small VPS) so nodes behind NAT are
// reachable without port forwarding. Nodes and clients both reach it outbound.
async function cmdRelay(pos, flags) {
	const Relay = require('../net/Relay');
	ProcRegistry.beResilient();
	// The hub runs on a public/shared host, where argv is world-readable via /proc/<pid>/cmdline, so offer
	// --token-file to keep the token off the command line (a file, not an env var). A token the user
	// SUPPLIED is never echoed below — it would otherwise leak into captured logs; a generated one is shown
	// once so it can be recorded.
	let { token, provided } = await resolveToken(flags); // --token or --token-file (kept off argv); a generated one is minted below
	if (!token) token = Relay.nodeId() + Relay.nodeId();
	const port = parsePort(flags.port, Common.DEFAULT_RELAY_PORT);
	let range = [...Common.DEFAULT_RELAY_DATA_PORT_RANGE];
	if (flags.ports !== undefined && flags.ports !== true) {
		const m = /^(\d+)\s*-\s*(\d+)$/.exec(String(flags.ports));
		if (!m) throw new Error('--ports must be a range like 20000-20099 (a hyphen between two port numbers).');
		const lo = parseInt(m[1], 10), hi = parseInt(m[2], 10);
		if (lo < 1 || hi > 65535 || lo > hi) throw new Error('--ports must be a range within 1-65535 with the low port first, for example 20000-20099.');
		range = [lo, hi];
	}
	console.log('Relay hub — give this machine a public address (a VPS) and open these ports in its firewall:');
	console.log('  Control port:  ' + port);
	console.log('  Public ports:  ' + range[0] + '-' + range[1]);
	console.log('  Token:         ' + (provided ? '(as supplied — keep it secret)' : token + '   (generated — save it and reuse it with --token-file so nodes stay valid)'));
	const hub = Relay.runHub({ controlPort: port, token, portRange: range, onLog: (l) => console.log('  ' + l) });
	ProcRegistry.onShutdown(() => { try { hub.close(); } catch (_) {} });
	// The relay TOKEN travels in the clear on the node<->hub control link (the vault data and the serve login are
	// TLS-encrypted end to end when a certificate is in use, which is the default). So the hub itself, or anyone on
	// the network path to it, can read the token. Say so plainly here, not only in the docs, so an operator putting a
	// bare hub on the public internet knows to run it on a trusted host or behind a VPN/TLS terminator.
	console.log('\nNote: the token is sent in the clear to this hub (your vault data and serve login stay encrypted end to end).');
	console.log('      Run the hub on a host you trust, or reach it over a VPN/TLS terminator, on an untrusted network.');
	console.log('\nOn each node:  ' + Brand.cli + ' serve <vault> --relay <this-host>:' + port + ' --token ' + (provided ? '<your-token>' : token));
	// Effortless setup: with --host <public-host>, print a single "relay invite code" that carries the address AND the
	// token, so a node joins with one paste instead of typing both. The code holds the token, so it is as secret as the
	// token — share it privately. The host is combined with the control port when it carries no explicit port.
	if (flags.host !== undefined && flags.host !== true) {
		const h = String(flags.host).trim();
		const hostPort = h.includes(':') ? h : h + ':' + port; // a bare host (no port) gets this hub's control port
		console.log('\nRelay invite code — one paste sets up each node (it carries the address AND the token, so share it privately):');
		console.log('  ' + vdisk.makeRelayCode({ host: hostPort, token }));
		console.log('On each node:  ' + Brand.cli + ' serve <vault> --relay-code <code>');
	} else {
		console.log('\nTip: pass --host <public-host> to also print a single "relay invite code" a node joins with one paste ("' + Brand.cli + ' serve <vault> --relay-code <code>").');
	}
	console.log('Press Ctrl+C to stop.');
	await new Promise(() => {});
}

async function cmdPeers() {
	const peers = await vdisk.listPeers();
	if (!peers.length) { console.log('No peers yet. Add one with "' + Brand.cli + ' peer-add <address> --user <user>".'); return; }
	for (const p of peers) console.log(p.id + '  ' + (p.label || p.url) + '  (' + p.url + ', user ' + p.user + ')');
}

async function cmdPeerAdd(pos, flags) {
	const arg = pos[0];
	if (!arg) throw new Error('Usage: ' + Brand.cli + ' peer-add <connection-code | address> [--label <name>] [--user <user>]');
	// A connection code (printed by "serve --relay") carries the address, login, and pinned cert in one
	// string — one paste, no prompts. Otherwise treat the argument as a plain address and prompt.
	const code = vdisk.parsePeerCode(arg);
	const { id } = code
		? await vdisk.savePeer({ label: flags.label, url: code.url, user: code.user, password: code.password, ca: code.ca, cand: code.cand, sig: code.sig })
		: await vdisk.savePeer({ label: flags.label, url: arg, user: flags.user || 'vd', password: await prompt.hidden('Peer password: ') });
	console.log('Added peer ' + id + (code ? ' (from a connection code).' : '.') + ' Test it with "' + Brand.cli + ' peer-test ' + id + '", then mirror a vault to it with "' + Brand.cli + ' mirror <vault> webdav:' + id + '".');
}

async function cmdPeerRemove(pos) {
	const id = pos[0];
	if (!id) throw new Error('Usage: ' + Brand.cli + ' peer-remove <id>');
	await vdisk.removePeer(id);
	console.log('Removed peer ' + id + '.');
}

async function cmdPeerTest(pos) {
	const id = pos[0];
	if (!id) throw new Error('Usage: ' + Brand.cli + ' peer-test <id>');
	const r = await vdisk.testPeer(id);
	console.log(r.ok ? 'Peer is reachable and the login works.' : 'Could not connect: ' + (r.error || 'unknown error') + ' (is the other machine serving, and reachable?)');
	if (!r.ok) process.exitCode = 1;
}

async function cmdRestore(pos, flags) {
	const [src, dest] = pos;
	if (!src || !dest) throw new Error('Usage: ' + Brand.cli + ' restore <backup.vault> <destination-folder>');
	console.log('Restoring…');
	const r = await vdisk.restore(src, dest, { overwrite: !!flags.force });
	console.log('Restored to ' + r.vault + '. Mount it with:  ' + Brand.cli + ' mount "' + r.vault + '"');
}

// Recover a vault IN PLACE from its OWN recorded backup (local or off-site), the headless twin of the GUI's
// "Restore from backup". Resolves the backup destination from the vault's settings, so you name only the vault.
async function cmdRestoreFromBackup(pos) {
	const [target] = pos;
	if (!target) throw new Error('Usage: ' + Brand.cli + ' restore-from-backup <vault>  (restores it in place from the backup it is configured with)');
	console.log('Restoring from the backup on record (this replaces the vault; anything newer is kept in its version history)…');
	const r = await vdisk.restoreFromBackup(target);
	console.log('Restored ' + r.vault + ' from its backup. Open it with its password:  ' + Brand.cli + ' mount "' + r.vault + '"');
}

// Restore drill: prove the vault's backup actually RESTORES AND OPENS, against a throwaway copy. The headless twin of
// the GUI's "Test restore". --deep also reads every file to prove the content decrypts (slower). Read-only toward the
// live vault and the backup; the password is prompted (hidden) unless given.
async function cmdRestoreDrill(pos, flags) {
	const [target] = pos;
	if (!target) throw new Error('Usage: ' + Brand.cli + ' restore-drill <vault> [--deep]   (prove its backup restores and opens, against a throwaway copy)');
	const password = await prompt.hidden('Vault password (to prove the backup opens): ');
	console.log('Restoring a throwaway copy of the backup and opening it…');
	const r = await vdisk.restoreDrill(target, { password: password, deep: !!flags.deep });
	const label = { OPENS: 'OPENS', WRONG_PASSWORD: 'WRONG PASSWORD', DAMAGED: 'DAMAGED', INCONCLUSIVE: 'INCONCLUSIVE', NEWER_FORMAT: 'NEWER FORMAT', UNREADABLE: 'UNREADABLE' }[r.verdict] || r.verdict;
	// "every file decrypted" only when the deep scan actually COMPLETED cleanly (integrity 'ok'); a timed-out deep scan
	// comes back as INCONCLUSIVE, not OPENS, so this never claims a check that did not finish.
	const everyFile = r.deep && r.report && r.report.integrity === 'ok';
	console.log('Restore drill: ' + label + (r.verdict === 'OPENS' && r.files != null ? ' (' + r.files + ' files' + (everyFile ? ', every file decrypted' : '') + ')' : ''));
	if (r.verdict === 'INCONCLUSIVE') console.log('  It restored and your password opened it, but the read did not finish (a deep scan timed out or the listing failed). Try again, or on a faster connection.');
	else if (r.verdict === 'NEWER_FORMAT') console.log('  The backup was written by a newer version of this tool. Update, then test it again.');
	if (r.verdict !== 'OPENS') process.exitCode = 1;
}

// Receive (pull) a vault from another machine by its connect code — the destination side of moving a vault between
// machines. Get the code from "<cli> serve <vault>" on the other machine; only the encrypted store is copied, and the
// same password opens the received vault here (the key derives from the password + the copied manifest's salt).
async function cmdReceiveVault(pos, flags) {
	const code = pos[0];
	if (!code) throw new Error('Usage: ' + Brand.cli + ' receive-vault <connect-code> [--name <name>]  (get the code from "' + Brand.cli + ' serve <vault>" on the other machine)');
	console.log('Receiving the vault (copying the encrypted store, then verifying it is complete)…');
	const r = await vdisk.receiveVaultFromCode(code, { toRoot: vdisk.vaultsDir(), name: flags.name });
	console.log('Received to ' + r.vault + '. Open it with your password:  ' + Brand.cli + ' mount "' + r.vault + '"');
}

async function cmdDoctor() {
	const d = await vdisk.doctor();
	jsonData({ platform: d.platform, arch: d.arch, engine: d.engine, driver: d.driver, ready: !!(d.engine.ok && d.driver.ok) });
	console.log('Platform:      ' + d.platform + '/' + d.arch);
	console.log('Engine:        ' + (d.engine.ok ? 'ready' : 'NOT available — run "' + Brand.cli + ' setup" while online'));
	console.log('Mount driver:  ' + (d.driver.ok ? d.driver.name + ' — ' + d.driver.detail : 'MISSING — ' + d.driver.detail));
	if (d.driver.warn) console.log('\nHeads up: ' + d.driver.warn);
	if (d.driver.install && (!d.driver.ok || d.driver.warn)) console.log('\n' + d.driver.install);
	const ready = d.engine.ok && d.driver.ok;
	console.log('\n' + (ready ? 'Ready to create and mount vaults.' : 'Not ready yet — address the items above.'));
	// Run the integrity self-check too, so "doctor" is one place to confirm the whole install is sound.
	// Reuses the precomputed doctor snapshot so the engine/driver are not probed twice.
	const findings = await vdisk.selfCheck({ doctor: d, label: 'doctor', quiet: true });
	console.log('\nIntegrity self-check: ' + (findings.length ? findings.length + ' finding(s):' : 'all checks passed.'));
	for (const f of findings) console.log('  [' + f.level + '] ' + f.message + (f.fix ? '\n         ' + f.fix : ''));
	// Security posture checkup (SEC-05). The scoring and shaping are the shared single source (lib/ops/Posture,
	// lib/ops/Exposure); only the INPUT gather differs here, because the CLI has no running listener — so this reports
	// the CONFIGURATION posture (web password, auto-lock, backup + last restore, token hygiene, engine), and the live
	// network-exposure part is whatever the running app reports. Best-effort: a gather error never breaks doctor.
	try {
		const Posture = require('../ops/Posture');
		const Exposure = require('../ops/Exposure');
		const settings = await vdisk.getSettings();
		const auth = await vdisk.getUiAuth();
		const known = await vdisk.listKnownVaults();
		const tokens = await vdisk.listApiTokens().catch(() => []);
		// View-only links across known vaults, bounded and best-effort (skip a wedged/unreadable one).
		let shares = [];
		for (const entry of known) { const dir = entry && entry.path ? entry.path : entry; if (!dir) continue; try { const r = await vdisk.listShares(dir); if (r && Array.isArray(r.shares)) shares = shares.concat(r.shares); } catch (_) {} }
		const exposure = Exposure.build({ exposed: false, door: { open: false }, authEnabled: !!auth.enabled, serves: [], vaults: known.map(() => ({ hasBackup: false })), shares, tokens });
		const inputs = {
			exposure,
			auth: { enabled: !!auth.enabled, webauthn: !!(Array.isArray(auth.webauthn) && auth.webauthn.length) },
			autoLockMinutes: vdisk.effectiveAutoLockMinutes(settings),
			vaultCount: known.length,
			backup: { anyConfigured: Object.keys(settings.backupDests || {}).length > 0 || Object.values(settings.backupSchedules || {}).some(s => s && s.mode && s.mode !== 'off'), everRestored: Object.keys(settings.backupVerifiedAt || {}).length > 0 },
			engine: { known: !findings.some(f => f.check === 'engine' && f.level === 'error'), current: !findings.some(f => f.check === 'engine_version') },
			tls: { applies: false, daysToExpiry: null },
			selfCheck: { errors: findings.filter(f => f.level === 'error').length, warnings: findings.filter(f => f.level === 'warn').length },
		};
		const checkup = Posture.score(inputs);
		console.log('\nSecurity posture: ' + checkup.score + '/100 (' + checkup.grade + ')' + (checkup.fixes.length ? '  — top fixes:' : '  — no fixes needed.'));
		for (const fx of checkup.fixes) console.log('  • ' + fx.id.replace(/_/g, ' '));
		console.log('  (Open the app’s Security card for live network exposure and one-click fixes.)');
	} catch (_) { /* posture is advisory; never break doctor */ }
	if (!ready) process.exitCode = 1;
}

// A monitoring-friendly health check: run the integrity self-check and exit 0 (OK), 1 (warnings), or 2 (errors), so a
// monitoring plugin, a cron job, a container health check, or an orchestration probe can gate on the exit code. With
// --json it prints one machine-readable object; otherwise a short human summary. Mirrors the web /health endpoint's verdict
// (both use Metrics.healthVerdict) so the CLI and the endpoint always agree.
async function cmdHealthcheck() {
	const findings = await vdisk.selfCheck({ label: 'healthcheck', quiet: true });
	const Metrics = require('../ops/Metrics');
	const v = Metrics.healthVerdict(findings);
	const checks = require('../ops/SelfCheck').list().length; // total checks run, matching the /health endpoint's "checks"
	jsonData({ status: v.status, checks: checks, warnings: v.warn, errors: v.error, findings: findings.map(f => ({ check: f.check, level: f.level, message: f.message })) });
	console.log('Status: ' + v.status.toUpperCase() + (findings.length ? '  (' + v.error + ' error(s), ' + v.warn + ' warning(s))' : '  (all checks passed)'));
	for (const f of findings) console.log('  [' + f.level + '] ' + f.message + (f.fix ? '\n         ' + f.fix : ''));
	process.exitCode = v.code; // 0 ok, 1 warnings, 2 errors
}

// Manually check whether a newer release has been published. Read-only: it compares version numbers and prints the
// result — it never downloads or installs anything (that stays your deliberate choice, and a download is still
// verified by the signed verifier). `--url` overrides the source, so the check is not locked to one host.
async function cmdUpdateCheck(pos, flags) {
	const UpdateCheck = require('../notify/UpdateCheck');
	const r = await UpdateCheck.checkForUpdate({ url: (typeof flags.url === 'string' && flags.url) ? flags.url : undefined });
	jsonData(r);
	console.log('Installed version: ' + r.current);
	if (!r.ok) {
		console.log('Could not check for updates: ' + (r.error || 'unknown error') + '\nThis check is best-effort and never required — ' + Brand.name + ' works normally without it.');
		process.exitCode = 1;
		return;
	}
	console.log('Latest published:  ' + r.latest);
	if (r.updateAvailable) {
		console.log('\nAn update is available. Get it from:\n  ' + r.releasesUrl + '\nDownloading is manual on purpose, and the download is verified by "' + Brand.cli + ' verify" before you trust it.');
	} else if (r.ahead) {
		console.log('\nThis build is newer than the latest published release (expected for a pre-release) — nothing to do.');
	} else {
		console.log('\nYou are on the latest version.');
	}
}

// Start the web UI. Returns true when a server was actually started (the process must stay alive for it), false when
// one was already running (nothing started — the process should exit). Reused by the launcher via dispatch's keepAlive.
async function cmdUi(pos, flags) {
	const port = parsePort(flags.port, Common.DEFAULT_UI_PORT);
	requireStringFlag(flags, 'bind', '--bind 0.0.0.0');
	const bind = flags.bind ? String(flags.bind) : undefined; // omit -> loopback only (no login needed)
	// Persistent diagnostic log FILES stay OFF unless the operator opts in — the default leaves no on-disk record of
	// which vault opened or changed and when. Enable them for this long-running service from a saved setting or a
	// one-run --diagnostic-log flag; short one-shot CLI commands never persist a trail regardless.
	try { if (flags['diagnostic-log'] || (await vdisk.getSettings()).keepDiagnosticLog) Common.setDiagnosticLogging(true); } catch (_) {}
	// If a Vaultonaut is ALREADY serving this port, don't fail with a port-in-use error (or start a duplicate) —
	// say where it is and how to reach or stop it. Only for the default loopback interface; an explicit --bind is a
	// deliberate (re)configuration the user is driving. Both probes are bounded and spawn-free (non-blocking).
	if (!bind) {
		const runningOwner = await OwnerClient.find();
		// An instance counts as "already running" ONLY when it actually ANSWERS — the recorded owner proves itself
		// with its owner-check, or something is genuinely serving the port. A pidfile whose process is alive but WEDGED
		// (stuck in an uninterruptible syscall on a dead network mount, as a frozen cloud copy can cause) serves nothing,
		// so it must NOT lock out a fresh start forever on a mere PID-is-alive test. When no one answers, a leftover
		// pidfile is stale: clear it and start cleanly, instead of refusing with "already running" until a reboot.
		const ownerAnswers = runningOwner ? await OwnerClient.verifyOwner(runningOwner.url, runningOwner.token) : false;
		// The packaged desktop app launches this same `ui` backend on the shared loopback port. When a TRUSTED instance
		// already answers, the app must show THAT instance rather than fail on the busy port — signal the shell with a
		// distinct exit code so it attaches. Only a verified owner qualifies, so a squatter is never shown as trusted.
		if (ownerAnswers && Common.isDesktopApp()) {
			console.log(Brand.name + ' is already running; the app will show that instance.');
			process.exit(Common.DESKTOP_ATTACH_EXIT_CODE);
		}
		if (ownerAnswers || await serviceResponding(port)) {
			console.log(Brand.name + ' is already running at http://localhost:' + port + '.');
			console.log('Open it with "' + Brand.cli + ' open", or stop it with "' + Brand.cli + ' stop".');
			return false; // nothing started — let the process exit rather than fight for the port
		}
		await OwnerClient.clearStalePid(); // a leftover pidfile pointed at a dead or wedged instance — don't let it block the start
	}
	// Crash-restart. On macOS and Linux the OS supervisor (launchd KeepAlive / systemd Restart=on-failure)
	// relaunches the service after a crash, so --supervised is a no-op there. Windows has no such mechanism,
	// so under --supervised this process becomes a tiny supervisor that forks the real server and respawns it
	// on an unclean exit (a clean stop or Ctrl+C does NOT respawn). The --child marker runs the actual server.
	if (flags.supervised && !flags.child && process.platform === 'win32') return runWindowsSupervisor(port, bind, { allowIp: flags['allow-ip'], denyIp: flags['deny-ip'] });
	const { start } = require('../webserver');
	// Optional access list for an exposed interface (--bind). Restricts which client addresses may reach it, on top
	// of the mandatory password and TLS. Comma-separated exact addresses, CIDR ranges, or IPv4 wildcards; loopback
	// is always allowed. Ignored on the default loopback interface.
	// A per-launch readiness token, passed only by the packaged desktop shell. The shell confirms the backend echoes
	// it at /__ready before navigating the trusted window, so it never shows a foreign process that grabbed the port
	// first. A bare (value-less) flag is ignored. Absent for the headless service.
	const readyToken = (typeof flags['ready-token'] === 'string' && flags['ready-token']) ? flags['ready-token'] : undefined;
	// The desktop shell that starts this backend passes its own token so the backend knows its rightful primary window
	// (single-window coordination); a headless CLI server passes none and never owns a window.
	const shellToken = (typeof flags['shell-token'] === 'string' && flags['shell-token']) ? flags['shell-token'] : undefined;
	await start(port, { bind, allowIp: flags['allow-ip'], denyIp: flags['deny-ip'], readyToken, shellToken });
	// The server logs its own address (scheme, host, and whether a login is required); no need to repeat it.
	console.log('Press Ctrl+C to stop.');
	return true; // server running — keep the process alive
}

// Contain everything at once from the terminal — the CLI peer of the app's one-click Lockdown (SEC-04). It DELEGATES
// to a running local service's single lockdown implementation (so there is no second copy of the containment sequence
// to drift from the route), and whether or not a service is running it also revokes every API token DIRECTLY — the one
// attack surface that persists on disk and outlives the process. Loopback/local only, exactly like the app button: a
// network-exposed or password-gated service cannot be driven from here, so you lock it down from the app on that
// machine; the direct token revocation still runs. Non-blocking throughout and never leaves the terminal wedged.
async function cmdLockdown(pos, flags) {
	if (!flags.yes) {
		console.log('Lockdown locks every vault, stops all sharing (serves, the storage node, the relay hub, the onion service, and the network door), signs out every session, and revokes every API token. You will need to sign in again.');
		if (!(await confirmUnderstand())) return;
	}
	// 1) Delegate to a running loopback service — the SAME containment the app button runs. A login-gated or
	// network-exposed service answers 401/403 (isUsable false) and cannot be driven from here; a transport error throws.
	let delegated = false, presentButUndrivable = false;
	try {
		const own = await OwnerClient.find();
		if (own) {
			const resp = await OwnerClient.post(own.url, '/api/security/lockdown', {}, 60000);
			if (OwnerClient.isUsable(resp) && resp.ok) delegated = true; else presentButUndrivable = true;
		}
	} catch (_) { presentButUndrivable = true; } // unreachable / crashed mid-reply — the direct revocation below still runs
	// 2) Always cut the persistent surface: revoke every API token directly (store-direct). Safe after a successful
	// delegate too — the route already revoked them, so this finds none and is a harmless no-op — and it is the
	// critical step when no service could be driven.
	let revoked = 0, tokenCount = 0;
	try { const tokens = await vdisk.listApiTokens(); tokenCount = tokens.length; for (const t of tokens) { try { await vdisk.revokeApiToken(t.id); revoked++; } catch (_) {} } } catch (_) {}
	jsonData({ delegated, revokedTokens: revoked });
	if (delegated) { console.log('Lockdown complete — every vault locked, all sharing stopped, every session signed out, and every API token revoked.'); return; }
	if (presentButUndrivable) console.log('A running service is present but could not be driven from here (it is password-gated or network-exposed). Lock it down from the app on that machine to stop its sharing and sign out its sessions.');
	else console.log('No running service was found, so there was nothing serving or signed in to stop.');
	console.log(revoked ? ('Revoked ' + revoked + ' API token' + (revoked === 1 ? '' : 's') + ' directly.') : (tokenCount ? 'Could not revoke the API tokens — run "' + Brand.cli + ' api-token list" to check.' : 'There were no API tokens to revoke.'));
}

// Stop the running background service cleanly. Refuses if any vault is open (unless --force, which stops and lets the
// crash-safety guardian drain and lock them). Non-blocking throughout: a bounded async probe finds the service, a
// signal asks it to shut down gracefully (it drains writes and locks its own vaults on the way out — see the
// webserver's shutdown handler), and a bounded poll waits for the port to free. Cross-platform: POSIX SIGTERM runs
// that graceful handler; Windows has no graceful signal, so the terminate is safe because the idle case has nothing
// to drain, and with --force the separate guardian drains and locks any open vault when the service exits.
async function cmdStop(pos, flags) {
	const port = parsePort(flags.port, Common.DEFAULT_UI_PORT);
	const pid = await OwnerClient.servicePid();
	if (!pid && !(await serviceResponding(port))) { console.log(Brand.name + ' is not running.'); return; }
	const mounts = await vdisk.listMounts().catch(() => []);
	if (mounts.length && !flags.force) {
		const n = mounts.length, it = n === 1 ? 'it' : 'them';
		console.log(n + ' vault' + (n === 1 ? ' is' : 's are') + ' open. Unmount ' + it + ' first, or run "' + Brand.cli + ' stop --force" to stop and lock ' + it + '.');
		process.exitCode = 1;
		return;
	}
	if (!pid) { console.log(Brand.name + ' appears to be running but its process record is missing — stop it from the terminal it was started in.'); process.exitCode = 1; return; }
	// Prefer the cooperative HTTP stop channel over a signal: it runs the SAME graceful drain-and-lock on EVERY
	// platform, which closes the Windows gap where a SIGTERM is an uncatchable terminate that skips the flush. Fall
	// back to SIGTERM only if the loopback control API is unreachable (an older service, or a network-bound instance
	// whose advertised URL is not loopback). On POSIX the fallback is fully graceful; on Windows it terminates and the
	// guardian then locks any open vault when the process exits.
	let signaled = false;
	try {
		const own = await OwnerClient.find();
		if (own) { const resp = await OwnerClient.post(own.url, '/api/service-stop', { force: !!flags.force }, 30000); if (OwnerClient.isUsable(resp) && resp.ok) signaled = true; }
	} catch (_) {}
	if (!signaled) {
		// On Windows the service may run under the crash supervisor (vdisk start --supervised). A SIGTERM there is an
		// uncatchable terminate the supervisor would otherwise read as a crash and respawn, defeating the stop. Drop a
		// stop marker the supervisor checks on the child's exit, so it treats this as an intentional stop. Best-effort.
		if (process.platform === 'win32') { try { fs.writeFileSync(path.join(Common.runDir(), 'supervisor-stop'), String(Date.now())); } catch (_) {} }
		try { process.kill(pid, 'SIGTERM'); } // POSIX: runs the graceful drain-and-lock shutdown. Windows: terminates (safe — the guardian locks open vaults on exit).
		catch (e) { if (e && e.code === 'ESRCH') { console.log(Brand.name + ' has already stopped.'); return; } throw e; }
	}
	console.log('Stopping ' + Brand.name + '…' + (mounts.length ? ' (locking open vaults first)' : ''));
	const stopped = await Common.pollUntil(async () => !Common.isProcessAlive(pid) && !(await serviceResponding(port)), { timeoutMs: 60000, stepMs: 300 }).then(() => true).catch(() => false);
	console.log(stopped ? Brand.name + ' stopped.' : Brand.name + ' is still finishing (draining writes) and will stop shortly in the background.');
}

// Windows-only crash supervisor: fork the server child and respawn it on an unclean exit, with exponential
// backoff and a crash-loop ceiling. Never respawns on a clean exit or a stop signal. Kept tiny so its own
// crash surface is minimal. macOS/Linux never reach this (the OS supervisor is strictly better).
function runWindowsSupervisor(port, bind, { allowIp, denyIp } = {}) {
	const node = require('../platform/Launcher').ensure();
	const script = path.resolve(__dirname, '..', '..', 'vaultonaut.js');
	const args = serviceLaunchArgs(script, { port, child: true, bind, allowIp, denyIp });
	let backoff = 1000, fastCrashes = 0, stopping = false;
	const stop = () => { stopping = true; };
	process.on('SIGINT', stop); process.on('SIGTERM', stop);
	const stopMarker = path.join(Common.runDir(), 'supervisor-stop'); // written by `vdisk stop` when it must force-terminate the child (no cooperative channel)
	const spawnChild = () => {
		if (stopping) return process.exit(0);
		try { fs.rmSync(stopMarker, { force: true }); } catch (_) {} // a fresh child start means no stop is pending yet; clear any stale marker
		const startedAt = Date.now();
		const child = spawn(node, args, { stdio: 'inherit', windowsHide: true }); // windowsHide for consistency with every other background spawn: never pop a console window if this is ever launched console-less
		// Both a spawn 'error' (bad path / permissions / locked image) and an unclean 'exit' are crashes and MUST go
		// through the SAME backoff + crash-loop ceiling — a spawn that keeps erroring (e.g. the branded launcher was
		// renamed) never reaches 'exit', so handling only 'exit' would leave 'error' respawning every second forever
		// with no escalation. A per-child `settled` guard makes exactly one of error/exit drive the next attempt, so
		// a child that emits both cannot double-respawn or double-count.
		let settled = false;
		const onDone = (cleanStop) => {
			if (settled) return; settled = true;
			// `vdisk stop` on Windows force-terminates the child (exit code 1, no signal), which looks like a crash. The
			// stop marker it leaves tells us the exit was intentional, so we do not respawn. Clear it as we exit.
			let markedStop = false; try { markedStop = fs.existsSync(stopMarker); } catch (_) {}
			if (stopping || cleanStop || markedStop) { try { fs.rmSync(stopMarker, { force: true }); } catch (_) {} return process.exit(0); } // clean/intentional stop -> do not respawn
			const ranMs = Date.now() - startedAt;
			if (ranMs < 60000) { fastCrashes++; backoff = Math.min(backoff * 2, 30000); } else { fastCrashes = 0; backoff = 1000; } // reset after a stable run
			if (fastCrashes > 8) { console.error('The service crashed repeatedly and is not restarting. Check the logs and run "' + Brand.cli + ' doctor".'); return process.exit(1); }
			setTimeout(spawnChild, backoff);
		};
		child.on('error', () => onDone(false)); // could not spawn — a crash, not a clean stop
		child.on('exit', (code, signal) => onDone(code === 0 || signal === 'SIGINT' || signal === 'SIGTERM'));
	};
	spawnChild();
	return new Promise(() => {}); // keep the supervisor alive
}

// Open the app in the default browser — the one-click way to reach it without remembering a URL.
// If the background service is already running, we open the address it advertises; otherwise we start
// it (detached, so it keeps running after this command returns) and open it once it is ready. This is
// the lightweight quick-access path: it drives the existing local service and never handles passwords.
function openInBrowser(url) { return Common.openExternal(url); } // single cross-platform opener lives in Common (shared with the desktop app's Recovery Kit)
// Build the argv for (re)launching the UI service. Shared by the detached-service starter and the Windows crash
// supervisor so both always forward the SAME base — above all the resolved --data-dir, so a --data-dir override is
// never dropped when the service is auto-started (the guardian forwards it the same way). Exported (underscored) so a
// test can assert the propagation without spawning anything.
function serviceLaunchArgs(script, { port, child = false, bind = null, allowIp = null, denyIp = null } = {}) {
	const args = [script, 'ui', '--port', String(port)];
	if (child) args.push('--child'); // Windows: run as the tiny crash-restart supervisor's server child
	args.push('--data-dir', Common.dataDir()); // always forward the resolved data dir (default when no override)
	if (bind) args.push('--bind', bind);
	if (allowIp) args.push('--allow-ip', String(allowIp)); // forward the access list to the real server child
	if (denyIp) args.push('--deny-ip', String(denyIp));
	return args;
}
function startDetachedService(port) {
	const node = require('../platform/Launcher').ensure(); // the branded binary, so the service shows under the product name
	const script = path.resolve(__dirname, '..', '..', 'vaultonaut.js');
	const child = spawn(node, serviceLaunchArgs(script, { port }), { detached: true, stdio: 'ignore', windowsHide: true });
	child.on('error', () => {});
	child.unref();
}
// Is a loopback service already answering on this port? A quick, bounded HTTP probe (cross-platform, no spawn).
// Used so `open` never starts a SECOND instance when one is already running but its pidfile is momentarily missing,
// url-less, or stale — the case that otherwise made every launch fight for the port and wait out the startup poll.
function serviceResponding(port, timeoutMs = 1500) {
	return new Promise((resolve) => {
		const http = require('http');
		const req = http.get({ hostname: '127.0.0.1', port, path: '/', family: 4, timeout: timeoutMs }, (res) => { res.resume(); resolve(true); });
		req.on('timeout', () => { req.destroy(); resolve(false); });
		req.on('error', () => resolve(false));
	});
}

// Find or start the loopback UI and return its base URL. Shared by `open` and `notes`, so both commands use exactly the
// same service discovery, startup, and bounded wait.
async function ensureUiUrl(flags) {
	const port = parsePort(flags.port, Common.DEFAULT_UI_PORT);
	let owner = await OwnerClient.find();
	// Even without a usable owner record, a service may already be serving this port (e.g. one started at login whose
	// pidfile is stale or url-less). Probe it before starting another, so we never spawn a doomed duplicate that
	// fights for the port and forces a needless startup wait — the cause of the multi-second launch delay.
	if (!owner && await serviceResponding(port)) owner = { url: 'http://127.0.0.1:' + port };
	if (!owner) {
		console.log('Starting ' + Brand.name + '…');
		startDetachedService(port);
		// Wait until the freshly started service is reachable — either it advertises its loopback address (a usable
		// owner record) OR it simply answers on the port. Bounded, so this never hangs, and it returns as soon as the
		// service is actually up rather than always running out the clock.
		await Common.pollUntil(async () => !!(owner = await OwnerClient.find()) || await serviceResponding(port), { timeoutMs: 15000, stepMs: 300 }).catch(() => {});
	}
	return (owner && owner.url) || ('http://localhost:' + port);
}
async function cmdOpen(pos, flags) {
	const url = await ensureUiUrl(flags);
	if (!openInBrowser(url)) { console.log('Open ' + Brand.name + ' in your browser at: ' + url); return; }
	console.log(Brand.name + ' is open in your browser at ' + url + '.');
}
// The focused, mount-free password-manager view. It shares the running service with the normal UI, opens one vault's
// notes with its password, and never mounts a drive. Optional <vault> preselects the vault in the unlock form.
async function cmdNotes(pos, flags) {
	// Resolve a bare vault name with the same rule every command uses (data/vaults/<name>.vault), so the UI receives
	// an absolute path the server process can open regardless of its own working directory.
	const vault = pos && pos[0] ? vdisk.resolveVaultDir(String(pos[0])) : '';
	const base = await ensureUiUrl(flags);
	const url = base.replace(/\/$/, '') + '/notes' + (vault ? '?path=' + encodeURIComponent(vault) : '');
	if (!openInBrowser(url)) { console.log('Open ' + Brand.name + ' password manager in your browser at: ' + url); return; }
	console.log(Brand.name + ' password manager is open in your browser at ' + url + '.');
}

// A platform-tailored tip for keeping the launcher one click away, shown right after it is created. This is the
// reliable, dependency-free stand-in for a system-tray icon: the OS's own dock/taskbar pins the branded launcher.
function pinHint(platform) {
	if (platform === 'macos') return 'Tip: keep it one click away in your Dock — drag it there from Applications, or right-click its Dock icon while open and choose Options → Keep in Dock.';
	if (platform === 'windows') return 'Tip: keep it one click away — right-click it and choose "Pin to taskbar" (or "Pin to Start").';
	return 'Tip: keep it one click away by adding it to your dock or favorites (right-click it in the app menu).';
}

// Create or remove a clickable desktop/menu launcher that opens the app (runs "open"). The one-click,
// no-terminal way in for everyday use. Best-effort and cross-platform.
async function cmdShortcut(pos) {
	const Shortcut = require('../platform/Shortcut');
	// Default to create ONLY when no subcommand is given; a present-but-unrecognized one (a typo like
	// "instal") must not silently fall through to create — reject it with a usage line, like the other
	// subcommand dispatchers.
	const sub = pos[0] === undefined ? 'create' : String(pos[0]).toLowerCase();
	if (sub === 'remove' || sub === 'uninstall' || sub === 'delete') {
		await Shortcut.remove();
		console.log('Desktop launcher removed.');
		return;
	}
	if (sub === 'status') {
		const s = await Shortcut.status();
		if (!s.supported) console.log('A desktop launcher is not supported on this platform.');
		else console.log('Desktop launcher is ' + (s.installed ? 'installed' : 'not installed') + (s.path ? ' (' + s.path + ')' : ''));
		return;
	}
	if (sub !== 'create') throw new Error('Usage: ' + Brand.cli + ' shortcut [create | remove | status]   (no subcommand creates one)');
	const r = await Shortcut.create();
	console.log('Desktop launcher created: ' + r.path);
	console.log('Open it any time to launch ' + Brand.name + ' in your browser — no terminal needed.');
	console.log(pinHint(r.platform));
}

// Set, change, or clear the web-interface password. Off by default (the loopback UI needs no login),
// but required before the UI may bind to a network address with `ui --bind <address>`.
async function cmdWebPassword(pos) {
	const sub = (pos[0] || 'set').toLowerCase();
	if (sub === 'clear' || sub === 'off' || sub === 'remove') {
		await vdisk.clearUiPassword();
		console.log('Web-interface password cleared. The interface now opens without a login (loopback only).');
		return;
	}
	if (sub !== 'set') throw new Error('Usage: ' + Brand.cli + ' web-password [set|clear]');
	const pw = await prompt.newPassword('Web-interface password (min 8 chars)');
	await vdisk.setUiPassword(pw);
	console.log('Web-interface password set. A login is now required whenever the interface runs, and it may be exposed with "' + Brand.cli + ' ui --bind <address>".');
}

async function cmdSigninKeys(pos) {
	const sub = (pos[0] || 'list').toLowerCase();
	const auth = await vdisk.getUiAuth();
	if (sub === 'revoke-all' || sub === 'revokeall' || sub === 'clear') {
		if (!auth.enabled) throw new Error('No web-interface password is set, so there are no sign-in keys.');
		const r = await vdisk.removeAllUiWebauthn();
		console.log(r.removed ? ('Revoked ' + r.removed + ' sign-in ' + (r.removed === 1 ? 'key' : 'keys') + '. Sign in with your web password; add devices again when you want to.') : 'There were no sign-in keys to revoke.');
		return;
	}
	if (sub !== 'list') throw new Error('Usage: ' + Brand.cli + ' sign-in-keys [list|revoke-all]');
	const keys = vdisk.listUiWebauthn(auth);
	if (!keys.length) { console.log('No passwordless sign-in keys are enrolled.'); return; }
	for (const k of keys) console.log('  ' + k.label + (k.legacy ? '  (older sign-in — remove and add again for stronger protection)' : ''));
}

async function cmdApiToken(pos, flags) {
	const sub = (pos[0] || '').toLowerCase();
	if (sub === 'create' || sub === 'new' || sub === 'add') {
		// SEC-03: least privilege by default. --scope read|write|admin (default read), --days N for the expiry window
		// (default 90), --never for a non-expiring token (flagged in the exposure summary). An unknown --scope is
		// rejected up front rather than silently downgraded, so a typo never quietly weakens or strengthens access.
		if (flags.scope != null && vdisk.API_TOKEN_SCOPES.indexOf(String(flags.scope).toLowerCase()) < 0) throw new Error('--scope must be one of: ' + vdisk.API_TOKEN_SCOPES.join(', ') + ' (default read).');
		let days;
		if (flags.never) days = undefined; // handled via never below
		else if (flags.days != null) { const s = String(flags.days).trim(); if (!/^\d+$/.test(s)) throw new Error('--days must be a whole number of days (for example, --days 90), or use --never for no expiry.'); days = parseInt(s, 10); }
		const r = await vdisk.createApiToken(typeof flags.label === 'string' ? flags.label : undefined, { scope: flags.scope ? String(flags.scope).toLowerCase() : undefined, days: flags.never ? 0 : days, never: !!flags.never });
		jsonData(r);
		console.log('API token created (' + r.label + ', scope: ' + r.scope + (r.expiresAt ? ', expires ' + r.expiresAt.slice(0, 10) : ', no expiry') + '). It is shown ONCE — copy it now:\n');
		console.log('  ' + r.token + '\n');
		console.log('Use it as a bearer header on the local API:  Authorization: Bearer ' + r.token);
		console.log('A ' + r.scope + '-scoped token can call ' + (r.scope === 'read' ? 'read-only endpoints' : r.scope === 'write' ? 'read and ordinary write endpoints' : 'every endpoint') + '. Create a narrower one with --scope read|write|admin and --days N (or --never). Revoke it with "' + Brand.cli + ' api-token revoke ' + r.id + '".');
		return;
	}
	if (sub === 'list' || sub === 'ls' || sub === '') {
		const list = await vdisk.listApiTokens();
		jsonData({ tokens: list });
		if (!list.length) { console.log('No API tokens. Create one with "' + Brand.cli + ' api-token create".'); return; }
		console.log('API tokens (' + list.length + '):');
		for (const t of list) {
			const bits = [t.scope || 'admin'];
			if (t.legacy) bits.push('legacy — re-create to scope it');
			if (t.expired) bits.push('EXPIRED'); else if (t.expiresAt) bits.push('expires ' + String(t.expiresAt).slice(0, 10)); else bits.push('no expiry');
			if (t.lastUsedAt) bits.push('last used ' + String(t.lastUsedAt).slice(0, 10));
			console.log('  ' + t.id + '  ' + (t.label || '') + '  [' + bits.join(', ') + ']' + (t.createdAt ? '  — created ' + String(t.createdAt).slice(0, 10) : ''));
		}
		return;
	}
	if (sub === 'revoke' || sub === 'remove' || sub === 'rm') {
		const id = pos[1];
		if (!id) throw new Error('Usage: ' + Brand.cli + ' api-token revoke <id>   (see "' + Brand.cli + ' api-token list")');
		const r = await vdisk.revokeApiToken(id);
		jsonData(r);
		console.log(r.removed ? 'Revoked API token ' + id + '.' : 'No API token with id ' + id + '.');
		return;
	}
	throw new Error('Usage: ' + Brand.cli + ' api-token <create|list|revoke <id>>   (create: --label <name> --scope read|write|admin --days <n> | --never)');
}

async function cmdAutostart(pos, flags) {
	const Autostart = require('../platform/Autostart');
	const Shortcut = require('../platform/Shortcut');
	const sub = (pos[0] || 'status').toLowerCase();
	if (sub === 'install') {
		// --bind makes the auto-started interface reachable from other devices (a phone on the same network). Like a
		// live `ui --bind`, an exposed interface always requires a login, so refuse until a web password is set —
		// with the same guidance the live server gives, rather than installing a service that would fail to start.
		requireStringFlag(flags, 'bind', '--bind 0.0.0.0');
		const bind = flags.bind ? String(flags.bind).trim() : null;
		if (bind && !Common.isLoopbackHost(bind) && !(await vdisk.getUiAuth()).enabled) {
			throw new Error('Set a web-interface password first with "' + Brand.cli + ' web-password set" before starting on a network address — a network-reachable interface always requires a login.');
		}
		const r = await Autostart.install(parsePort(flags.port, Common.DEFAULT_UI_PORT), { bind });
		console.log('Autostart installed (' + r.platform + '). The UI will start at login on port ' + r.port + (r.bind ? ', reachable on your network at ' + r.bind + ' over a secure https address (login required).' : ' (this computer only).'));
		console.log('Service: ' + r.servicePath);
		// Also add the clickable launcher, so a single "install" gives a one-click icon as most people expect.
		// Best-effort: a launcher problem must never fail the autostart install (the login service is the point).
		// Opt out with --no-shortcut for a headless/service-only setup, and skip it automatically when running as
		// the packaged desktop app (which is already that clickable app — a second one would collide with it).
		if (!flags['no-shortcut'] && !Common.isDesktopApp()) {
			try { const s = await Shortcut.create(); console.log('Launcher added: ' + s.path + ' — open it any time to launch ' + Brand.name + ' in your browser.'); console.log(pinHint(s.platform)); }
			catch (_) { console.log('(Could not add the clickable launcher on this platform; run "' + Brand.cli + ' shortcut create" to try again.)'); }
		}
	} else if (sub === 'uninstall' || sub === 'remove') {
		// Undo both halves so "uninstall" is the inverse of "install" and never leaves a stray launcher behind.
		await Autostart.uninstall();
		try { await Shortcut.remove(); } catch (_) {}
		console.log('Autostart and the launcher removed.');
	} else {
		const s = await Autostart.status();
		if (!s.supported) console.log('Autostart is not supported on this platform.');
		else {
			let line = 'Autostart is ' + (s.installed ? 'installed' : 'not installed');
			if (s.installed) line += s.bind ? ', reachable on your network at ' + s.bind + ' over a secure https address (login required)' : ' (this computer only)';
			if (s.servicePath) line += '\nService: ' + s.servicePath;
			console.log(line);
		}
	}
}

// Cleanly undo what install created: the login/autostart entry and the app shortcut. Never touches vaults. This
// exists so a user does not just delete the program folder and leave an orphaned autostart entry behind — on macOS
// that entry would otherwise keep trying to relaunch the now-missing program every few seconds.
async function cmdUninstall() {
	const Autostart = require('../platform/Autostart');
	const Shortcut = require('../platform/Shortcut');
	console.log('Removing ' + Brand.name + '\'s startup and shortcut entries. Your vaults are NOT touched.');
	try { await Autostart.uninstall(); console.log('  • Removed the login/autostart entry (and stopped the background service where the system supports it).'); } catch (_) { console.log('  • Autostart: nothing to remove.'); }
	try { await Shortcut.remove(); console.log('  • Removed the app shortcut.'); } catch (_) { console.log('  • Shortcut: nothing to remove.'); }
	console.log('\nIf the web interface is still running, stop it (Ctrl+C in its window).');
	const C = require('../Common');
	let ddir = '', vdir = ''; try { ddir = C.dataDir(); vdir = C.vaultsDir(); } catch (_) {}
	console.log('\nYour data lives OUTSIDE the program folder, so deleting the program does not touch it:');
	if (ddir) console.log('  data and settings:  ' + ddir);
	if (vdir) console.log('  plain-name vaults:  ' + vdir);
	console.log('To remove everything, delete that data folder too (back up any vaults you want to keep first).\nVaults you created at their own path (an external drive, another folder) are separate and unaffected.');
}

async function cmdInstallDriver() {
	const DriverInstall = require('../platform/DriverInstall');
	console.log('Setting up the mount driver for this system…');
	const r = await DriverInstall.install();
	if (r.launched) console.log('The ' + r.driver + ' installer is now open. Complete it, then run "' + Brand.cli + ' doctor" to confirm.');
	else if (r.instructions) { console.log('Install the mount driver with your package manager:\n\n' + r.instructions); }
}

async function cmdSetup(pos, flags) {
	console.log('Setting up the bundled engine…');
	const r = await vdisk.setup({ latest: !!flags.latest });
	console.log(r.ok ? 'Engine ready.' : 'Setup failed — check your connection and try again.');
	if (!r.ok) process.exitCode = 1;
}

// Show or set the global Tor bridge (for reaching Tor from a network that blocks it). No argument shows the current
// setting; `off` disables it; `snowflake`/`obfs4`/`meek` use built-in bridges; `custom <line>…` takes your own.
async function cmdTorBridge(pos, _flags) {
	const mode = String(pos[0] || '').toLowerCase();
	if (!mode) {
		const cur = await vdisk.getTorBridges();
		console.log('Tor bridge: ' + cur.mode + (cur.lines && cur.lines.length ? ' (' + cur.lines.length + ' custom line(s))' : ''));
		console.log('A bridge helps reach Tor from a network that blocks it. Set one with:');
		console.log('  ' + Brand.cli + ' tor-bridge <off | snowflake | obfs4 | meek | custom "<bridge line>" ...>');
		return;
	}
	const lines = mode === 'custom' ? pos.slice(1) : [];
	const saved = await vdisk.setTorBridges({ mode: mode, lines: lines });
	if (saved.mode === 'off') console.log('Tor bridges are off (connecting to Tor directly).');
	else console.log('Tor bridge set to "' + saved.mode + '"' + (saved.lines.length ? ' with ' + saved.lines.length + ' custom line(s)' : '') + '. It applies to Vaultonaut\'s own Tor for onion connections.');
}

// Run one command. Returns { keepAlive } — true for the long-running commands (the web UI, a served
// node, the guardian) so the launcher does not exit the process after they start.
async function dispatch(cmd, positionals, flags) {
	let keepAlive = false;
	warnUnknownFlags(flags); // surface a misspelled option (e.g. "--reed-only") instead of silently dropping the user's intent
	switch (cmd) {
		case '_guard': await require('../ops/Guardian').watch(parseInt(positionals[0], 10), positionals[1] || 'ui'); process.exit(0); break; // watch() only resolves once the owner is gone and its vaults are locked — the guardian's whole job — so exit deterministically here rather than relying on natural event-loop drain (defense-in-depth against a future stray open handle keeping the guardian process alive)
		case 'create': await cmdCreate(positionals, flags); break;
		case 'name': case 'describe': await cmdName(positionals, flags); break;
		case 'cloud': await cmdCloud(positionals, flags); break;
		case 'import': await cmdImport(positionals, flags); break;
		case 'notes-import': case 'notesimport': await cmdNotesImport(positionals, flags); break;
		case 'passwd': case 'password': await cmdPasswd(positionals); break;
		case 'keys': await cmdKeys(positionals); break;
		case 'addkey': await cmdAddKey(positionals, flags); break;
		case 'read-only': case 'readonly': await cmdReadOnly(positionals); break;
		case 'read-cap': case 'readcap': await cmdReadCap(positionals, flags); break;
		case 'share-keypair': case 'sharekeypair': await cmdShareKeypair(); break;
		case 'share-seal': case 'shareseal': await cmdShareSeal(positionals, flags); break;
		case 'share-open': case 'shareopen': await cmdShareOpen(positionals, flags); break;
		case 'team-enable': case 'teamenable': await cmdTeamEnable(positionals); break;
		case 'member-add': case 'memberadd': await cmdMemberAdd(positionals, flags); break;
		case 'members': await cmdMembers(positionals); break;
		case 'member-remove': case 'memberremove': await cmdMemberRemove(positionals, flags); break;
		case 'member-promote': case 'memberpromote': await cmdMemberPromote(positionals, flags, false); break;
		case 'member-demote': case 'memberdemote': await cmdMemberPromote(positionals, flags, true); break;
		case 'rotate-owner-key': case 'rotateownerkey': await cmdRotateOwnerKey(positionals); break;
		case 'member-add-device': case 'memberadddevice': await cmdMemberAddDevice(positionals, flags); break;
		case 'member-remove-device': case 'memberremovedevice': await cmdMemberRemoveDevice(positionals, flags); break;
		case 'owner-recovery': case 'ownerrecovery': await cmdOwnerRecovery(positionals, flags); break;
		case 'recovery-share': case 'recoveryshare': await cmdRecoveryShare(positionals, flags); break;
		case 'owner-recover': case 'ownerrecover': await cmdOwnerRecover(positionals, flags); break;
		case 'shares': await cmdShares(positionals); break;
		case 'revoke-share': case 'revokeshare': await cmdRevokeShare(positionals); break;
		case 'prune-shares': case 'pruneshares': await cmdPruneShares(positionals); break;
		case 'rotate': case 're-encrypt': case 'reencrypt': await cmdRotate(positionals, flags); break;
		case 'decoy': await cmdDecoy(positionals); break;
		case 'travel': await cmdTravel(positionals); break;
		case 'wedge-restart': await cmdWedgeRestart(positionals); break;
		case 'emergency': await cmdEmergency(positionals, flags); break;
		case 'emergency-open': await cmdEmergencyOpen(positionals, flags); break;
		case 'addkeyfile': await cmdAddKeyfile(positionals, flags); break;
		case 'recovery': await cmdRecovery(positionals); break;
		case 'rmkey': case 'removekey': await cmdRmKey(positionals); break;
		case 'mount': await cmdMount(positionals, flags); break;
		case 'consent-on-use': case 'consent': await cmdConsentOnUse(positionals, flags); break;
		case 'unmount': case 'umount': await cmdUnmount(positionals, flags); break;
		case 'repair': await cmdRepair(); break;
		case 'lock': await cmdLock(); break;
		case 'autolock': await cmdAutolock(positionals); break;
		case 'lock-on-sleep': await cmdLockOnSleep(positionals); break;
		case 'auto-timestamp': await cmdAutoTimestamp(positionals); break;
		case 'bandwidth': await cmdBandwidth(positionals); break;
		case 'peer-mode': await cmdPeerMode(positionals); break;
		case 'status': await cmdStatus(); break;
		case 'list': case 'ls': await cmdList(positionals); break;
		case 'search': case 'find': await cmdSearch(positionals, flags); break;
		case 'reindex': await cmdReindex(positionals); break;
		case 'verify': case 'check': await cmdVerify(positionals, flags); break;
		case 'protect': await cmdProtect(positionals, flags); break;
		case 'heal': await cmdHeal(positionals, flags); break;
		case 'unprotect': await cmdUnprotect(positionals, flags); break;
		case 'secure-remove': await cmdSecureRemove(positionals, flags); break;
		case 'snapshot': await cmdSnapshot(positionals, flags); break;
		case 'seal': await cmdSeal(positionals); break;
		case 'unseal': await cmdUnseal(positionals); break;
		case 'audit': await cmdAudit(positionals); break;
		case 'tamper-log': case 'tamperlog': await cmdTamperLog(positionals); break;
		case 'fingerprint': await cmdFingerprint(positionals); break;
		case 'recovery-kit': case 'recoverykit': case 'kit': await cmdRecoveryKit(positionals, flags); break;
		case 'attest': case 'timestamp': await cmdAttest(positionals, flags); break;
		case 'make-bundle': await cmdMakeBundle(positionals, flags); break;
		case 'verify-bundle': await cmdVerifyBundle(positionals, flags); break;
		case 'prove-file': await cmdProveFile(positionals, flags); break;
		case 'verify-file': await cmdVerifyFile(positionals, flags); break;
		case 'verify-self': await cmdVerifySelf(); break;
		case 'pack': await cmdPack(positionals, flags); break;
		case 'unpack': await cmdUnpack(positionals); break;
		case 'backup': await cmdBackup(positionals); break;
		case 'versions': case 'history': await cmdVersions(positionals); break;
		case 'restore-version': case 'restoreversion': await cmdRestoreVersion(positionals, flags); break;
		case 'mirror': await cmdMirror(positionals); break;
		case 'sync': await cmdSync(positionals); break;
		case 'unmirror': await cmdUnmirror(positionals); break;
		case 'serve': keepAlive = true; await cmdServe(positionals, flags); break;
		case 'relay': keepAlive = true; await cmdRelay(positionals, flags); break;
		case 'peers': await cmdPeers(); break;
		case 'peer-add': await cmdPeerAdd(positionals, flags); break;
		case 'peer-remove': await cmdPeerRemove(positionals); break;
		case 'peer-test': await cmdPeerTest(positionals); break;
		case 'tor-bridge': case 'tor-bridges': await cmdTorBridge(positionals, flags); break;
		case 'restore': await cmdRestore(positionals, flags); break;
		case 'restore-from-backup': case 'restorefrombackup': await cmdRestoreFromBackup(positionals); break;
		case 'restore-drill': case 'restoredrill': await cmdRestoreDrill(positionals, flags); break;
		case 'receive-vault': case 'receive': await cmdReceiveVault(positionals, flags); break;
		case 'doctor': await cmdDoctor(); break;
		case 'healthcheck': case 'health': await cmdHealthcheck(); break;
		case 'disperse': await cmdDisperse(positionals, flags); break;
		case 'reconstruct': await cmdReconstruct(positionals, flags); break;
		case 'shards': await cmdShards(positionals); break;
		case 'repair-shards': await cmdRepairShards(positionals); break;
		case 'verify-backup': await cmdVerifyBackup(positionals, flags); break;
		case 'scrub': await cmdScrub(positionals, flags); break;
		case 'backup-schedule': await cmdBackupSchedule(positionals, flags); break;
		case 'scrub-schedule': await cmdScrubSchedule(positionals, flags); break;
		case 'repair-schedule': await cmdRepairSchedule(positionals, flags); break;
		case 'threshold-key': await cmdThresholdKey(positionals, flags); break;
		case 'emergency-access': await cmdThresholdKey(positionals, flags, { emergency: true }); break;
		case 'ui': case 'web': keepAlive = await cmdUi(positionals, flags); break; // true only if a server actually started
		case 'open': await cmdOpen(positionals, flags); break;
		case 'notes': case 'passwords': await cmdNotes(positionals, flags); break;
		case 'stop': await cmdStop(positionals, flags); break;
		case 'lockdown': case 'panic-lock': await cmdLockdown(positionals, flags); break;
		case 'shortcut': case 'launcher': await cmdShortcut(positionals); break;
		case 'web-password': case 'webpassword': await cmdWebPassword(positionals); break;
		case 'api-token': case 'apitoken': await cmdApiToken(positionals, flags); break;
		case 'sign-in-keys': case 'signinkeys': case 'signin-keys': await cmdSigninKeys(positionals); break;
		case 'autostart': await cmdAutostart(positionals, flags); break;
		case 'uninstall': await cmdUninstall(); break;
		case 'install-driver': await cmdInstallDriver(); break;
		case 'setup': await cmdSetup(positionals, flags); break;
		case 'update-check': case 'check-update': await cmdUpdateCheck(positionals, flags); break;
		case 'help': case '--help': case '-h': case undefined: help(); break;
		default: console.error('Unknown command: ' + cmd + '\n'); help(); process.exitCode = 1;
	}
	return { keepAlive };
}

module.exports = { parse, dispatch, help, takeJsonData, jsonErrorCode, _serviceLaunchArgs: serviceLaunchArgs };
module.exports._flagSets = { BOOLEAN_FLAGS, VALUE_FLAGS, KNOWN_FLAGS }; // test-only: cliparse.js pins KNOWN_FLAGS complete (so the unknown-flag warning never fires on a real flag) and BOOLEAN/VALUE disjoint
