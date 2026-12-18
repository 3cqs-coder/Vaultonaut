'use strict';
// lib/webserver/index.js — a small local web UI for the encrypted disks. It binds
// to 127.0.0.1 only by default (never the network); it exposes a network address
// only via an explicit `--bind`, which is refused unless a login password is set
// and is then served over HTTPS. It renders one EJS page and exposes a thin JSON
// API that calls the same async library the CLI uses. Passwords are entered in the
// browser and posted to the server; they are used to derive the key and are never stored.
//
//   start(port) -> { server, port }

const express = require('express');
const crypto = require('crypto'); // owner-identity token for the desktop attach handshake (proof of possession)
const http = require('http');
const https = require('https');
const net = require('net'); // net.isIP — validate a network bind address before installing autostart with it
const { AsyncLocalStorage } = require('async_hooks'); // carries the per-request "exposed" decision through async handlers (the on-demand network door)
const path = require('path');
const { performance } = require('perf_hooks'); // monotonic clock, to tell a forward clock jump from ordinary sleep
const os = require('os');
const fsp = require('fs/promises');
const Vault = require('../vault/Vault');
const UiAuth = require('./UiAuth');
const { SessionRegistry, ipHash } = require('./SessionRegistry'); // SEC-03: bounded, in-memory registry of active sign-in sessions (list/revoke; no disk). ipHash: the one-way, per-process IP→tag used for privacy-safe source display (SEC-07 throttle list)
const RouteScopes = require('./RouteScopes'); // SEC-03/SEC-14: the one route→required-scope classification (least-privilege token enforcement + the coverage audit)
const Throttle = require('./Throttle'); // SEC-02: global failed-login sliding window + per-source request budget (both in-memory, bounded)
const Cert = require('../net/Cert');
const SelfCheck = require('../ops/SelfCheck');
const Redact = require('../ops/Redact'); // the one shared secret scrubber — error bodies and security state scrub through the same single source as logs and notifications
const Exposure = require('../ops/Exposure'); // SEC-01 exposure summary (pure shaping of live reach/serve/share/token signals)
const Listeners = require('../ops/Listeners'); // SEC-16 host listener check (on-demand, bounded, cross-platform; answers "what on THIS machine is listening off-box")
const Posture = require('../ops/Posture'); // SEC-05 posture checkup (pure deterministic 0–100 score + top fixes)
const CheckupInputs = require('../ops/CheckupInputs'); // pure, testable assembly of the posture scorer's inputs from live context
const { SecurityState } = require('../ops/SecurityState'); // SEC-01b: bounded, in-memory event ring + counters for the Security Center (no disk; monotonic time only)
const { Anomaly } = require('./Anomaly'); // SEC-07: deterministic behavioral anomaly scoring on exposed binds (bounded, in-memory, no-trace)
const UpdateCheck = require('../notify/UpdateCheck');
const ReleaseIntegrity = require('../release/ReleaseIntegrity');
const Metrics = require('../ops/Metrics');
const PerfHistory = require('../ops/PerfHistory');
const Fleet = require('../net/Fleet');
const v8 = require('v8');
const Rclone = require('../storage/Rclone');
const Mobile = require('../vault/Mobile');
const MobileRoutes = require('./mobileRoutes');
const Watchdog = require('../ops/Watchdog');
const ProcRegistry = require('../ops/ProcRegistry');
const Guardian = require('../ops/Guardian');
const Common = require('../Common');
const Brand = require('../Brand');
const IpMatch = require('../net/IpMatch');
const SdNotify = require('../ops/SdNotify');
const Phase = require('../ops/Phase');

const PKG = require('../../package.json');
const ApiV1 = require('./apiV1'); // the curated, versioned public API surface (shared with the drift test and docs)
const NotesText = require('./public/shared/notes-mode-text'); // the focused password-manager UI strings (one source, frontend and backend)
const NotesLimits = require('../vault/notesLimits'); // one source for the note item body cap, shared with the HTTP ingress limit below
const ROOT = path.join(__dirname);

// The short-lived, in-memory holder + endpoint for a just-generated Recovery Kit (see kitView.js). Never written to disk.
const { createKitView } = require('./kitView');
const kitView = createKitView();
const { createSendStore } = require('./sendLinks');
const sendStore = createSendStore();

// A bind address that stays on this machine only. Anything else is "exposed" and triggers the mandatory
// login + TLS below. The one shared, DNS-safe predicate lives in Common so every security gate agrees.
const isLoopbackAddr = Common.isLoopbackHost;

// The CURRENT web-interface auth config, re-read (briefly cached) rather than captured once at startup,
// so changing or clearing the password — which mints a fresh signing secret — takes effect on a running
// server: old sessions stop verifying and the new password is accepted, without a restart.
let _uiAuthCache = { at: 0, val: null };
async function currentUiAuth() {
	const now = Date.now();
	if (_uiAuthCache.val && now - _uiAuthCache.at < 1000) return _uiAuthCache.val;
	const val = await Vault.getUiAuth();
	_uiAuthCache = { at: now, val };
	return val;
}
// Drop the 1-second auth cache immediately, so a secret rotation done in THIS process (logout, or setting/changing
// the web password) takes effect at once. Without this, a signed-out or just-changed session's OLD cookie would
// keep validating against the cached old secret for up to a second — exactly the window a "sign out to kill a
// stolen token" or a "lock everyone out" password change is meant to close.
function invalidateUiAuthCache() { _uiAuthCache = { at: 0, val: null }; }

// Background recovery refreshes in flight (keyed by resolved vault path). After a vault is unmounted
// with changes, its recovery data is rebuilt off to the side; this lets the vault list show a quiet
// "updating protection" indicator while it runs, without blocking anything.
const refreshingRecovery = new Map(); // vaultPath -> { percent, label }

// The per-vault reads for the poll: the manifest, self-heal status, and mirror status. These touch the
// vault's BACKING store (where the vault folder lives, which may be a removable or network drive), so any
// of them can hang if that drive wedges. Kept together so one cache entry covers all three.
// A single global cap on how many vaults' backing-store probes run at once, across ALL vaults. freshCache dedups to
// one in-flight compute per vault, but launches those detached, so without this a large vault list on several
// independently-wedged drives could pin one slow syscall each and swamp libuv's file thread pool, starving every
// other file operation (mounts, note reads, settings writes). Keeping the cap well below the pool size guarantees
// some threads always remain for that other work, even if every gated probe is stuck; a wedged drive holds one slot
// until its own per-op timeouts fire, never the whole pool. The pool itself is enlarged at startup (see vaultonaut.js).
const pollProbeGate = Common.semaphore(6);
async function computeVaultState(dir) {
	return pollProbeGate(async () => {
		let manifest = null, ok = true;
		try { manifest = await Vault.readManifestForPoll(dir); } catch (_) { ok = false; } // stat-keyed and per-op time-bounded: a single stat when unchanged, not a full read+parse every poll
		let recovery = { protected: false };
		try { recovery = await Vault.recoveryStatus(dir); } catch (_) {} // reads only the small index meta (off the event loop in the recovery worker on a change)
		let mirror = { configured: false };
		try { mirror = await Vault.mirrorStatus(dir); } catch (_) {}
		return { manifest, recovery, mirror, ok };
	});
}

// Stale-while-revalidate cache for those reads (Common.freshCache): /api/state is polled every few seconds,
// so a vault on a wedged drive must not hang the poll or start a fresh (thread-pinning) read on every poll.
// It returns the last-known value immediately, refreshes in the background, and keeps at most one read per
// vault outstanding — so a wedged drive pins a single operation, not one per poll. A pending vault (first
// read not yet back) reads as undefined and is shown optimistically. computeVaultState always resolves (a
// broken vault resolves to { ok:false }), so an undefined value means genuinely-slow I/O, not a bad vault.
const readVaultState = Common.freshCache(computeVaultState, { firstWaitMs: 2500 });

// Gather everything the page needs in one call: environment readiness, known
// vaults with their details, and which are currently mounted.
// The exact settings shape the client sees — built in ONE place so the initial state poll and the
// /api/settings save response can never drift (a field returned by one but not the other would silently
// fail to restore in the UI on the next load). Every user-facing setting the interface reads belongs here.
// Turn the stored last-check record into a live status against the CURRENT running version. Recomputing here (rather
// than trusting a stored updateAvailable flag) means that after the user updates, an old "update available" record
// resolves to up-to-date on its own, without another network call.
function updateStatusFrom(last) {
	if (!last || !last.latest) return null;
	const current = ReleaseIntegrity.appVersion() || '0.0.0';
	return { current, latest: last.latest, at: last.at || null, updateAvailable: UpdateCheck.compareVersions(last.latest, current) > 0, ahead: UpdateCheck.isAhead(current, last.latest), releasesUrl: UpdateCheck.RELEASES_URL, desktop: Common.isDesktopApp() };
}
const effectiveAutoLockMinutes = Vault.effectiveAutoLockMinutes; // single source for the auto-lock default (service + CLI + UI agree)
function publicSettings(s) {
	s = s || {};
	return {
		autoLockMinutes: effectiveAutoLockMinutes(s),
		autoAttest: !!s.autoAttest,
		lockOnSleep: !!s.lockOnSleep,
		autoUpdateCheck: !!s.autoUpdateCheck,
		keepDiagnosticLog: !!s.keepDiagnosticLog, // persistent diagnostic log files; OFF by default so no vault-activity trail is written to disk
		privacyScreen: !!s.privacyScreen, // blur vault names and paths in the UI until revealed; OFF by default (a display-only convenience for screen sharing)
		strictSecretDisplay: !!s.strictSecretDisplay, // SEC-17: hide revealed secrets (item fields, 2FA codes) from the accessibility tree too, not just copy-only values; OFF by default so screen readers can still read them

		// The last successful update check, evaluated LIVE against the running version: after the user updates, the
		// stored `latest` no longer exceeds the current version, so the banner clears with no re-fetch. Null until a
		// check has run. Only a version number and a timestamp are stored — never anything about the machine.
		updateStatus: updateStatusFrom(s.lastUpdateCheck),
		versionsKeep: (s.versionsKeep == null ? 10 : s.versionsKeep),
		versionsMaxAgeDays: s.versionsMaxAgeDays || 0,
		versionsMaxSizeMB: s.versionsMaxSizeMB || 0,
		wedgeRestart: !!s.wedgeRestart, // auto-restart a WEDGED (hung, not crashed) service; OFF by default (a wedged drive stays locked and secured, not restarted)
		autoRecoverMount: !!s.autoRecoverMount, // auto-recover a WEDGED mount in place (force-release + kill the stuck backend) instead of only warning; OFF by default
		autoReconnect: s.autoReconnect !== false, // re-mount a vault that dropped unexpectedly, from the live session; ON by default so a vault is never left inaccessible
		autoAnonymize: s.autoAnonymize !== false, // convert an existing named vault to the opaque-folder format on its next unlock; ON by default (new vaults are always opaque)
		exposureScan: s.exposureScan !== false, // the Security pane's local listener check (reads this machine's own listening ports, on demand, count-only, nothing kept); ON by default, opt-out — off stops the app running any local network-enumeration command
		ocr: !!(s.ocr && s.ocr.enabled), // recognize text in scanned PDFs and images so they are searchable; OFF by default (recognition is heavy and downloads a one-time language file when first enabled)
		bwlimit: s.bwlimit || '',
		// How a peer node is reached: 'auto' (direct when possible, silent relay fallback — the default), 'relay' (never
		// try a direct hop), or 'direct' (require a direct hop, no relay fallback).
		p2pMode: (s.p2pMode === 'relay' || s.p2pMode === 'direct') ? s.p2pMode : 'auto',
	};
}

// A LIGHT exposure summary for the Overview Security tile, computed from in-memory serve state only (no per-vault
// share read, no token sidecar I/O — those stay on the on-demand /api/security/* routes). It surfaces the reachability,
// serving, and no-backup highlights that are worth an at-a-glance glance; the numeric posture SCORE lives only in the
// on-demand checkup card, so the tile and the card can never show two different scores. Pure and synchronous over data
// the poll already holds, so it adds no I/O to the hot path. Never throws — a summary must never break the state poll.
function cheapSecuritySummary(vaults, uiAuth) {
	try {
		const serves = [];
		for (const e of servedVaults.values()) serves.push({ kind: 'vault', bind: e.onion ? 'onion' : e.bind, readOnly: !!e.readOnly });
		if (storeServe) serves.push({ kind: 'store', bind: storeServe.bind, readOnly: false });
		const exposure = Exposure.build({
			exposed: interfaceExposed,
			door: networkDoor ? { open: true, port: networkDoor.port } : { open: false },
			secure: !!serverSecure,
			authEnabled: !!(uiAuth && uiAuth.enabled),
			serves,
			relayHubRunning: !!relayHub,
			vaults: (vaults || []).map(v => ({ hasBackup: !!(v.backupDest || (v.backupSchedule && v.backupSchedule.mode && v.backupSchedule.mode !== 'off')), mounted: v.mounted })),
			shares: [],            // deliberately omitted on the poll (per-vault I/O) — the card reads them on demand
			tokens: [],            // same: token hygiene is shown accurately in the on-demand card
			sessions: sessionRegistry.list(),
		});
		// Only the at-a-glance fields, scrubbed as a backstop. No score here by design.
		return Redact.scrub({ reachable: exposure.reachable, serves: { total: exposure.serves.total, byKind: exposure.serves.byKind, relayHubRunning: exposure.serves.relayHubRunning }, vaultsWithoutBackup: exposure.vaultsWithoutBackup, sessions: { total: exposure.sessions.total }, highlights: exposure.highlights });
	} catch (_) { return null; } // advisory only
}

async function buildState() {
	// Read the tracked mounts WITHOUT statting them (listMounts, not status): this runs on every
	// UI poll, and statting a wedged mount here could tie up worker threads. Responsiveness comes
	// from the Watchdog's cached, de-duplicated probe instead.
	const [doctor, mv] = await Promise.all([Vault.doctor(), Vault.listMountsAndVaults()]); // mounts + known vaults from ONE state read, not two
	const mounts = mv.mounts, known = mv.vaults;
	const healthMap = Watchdog.snapshot(); // cached; instant; { <mountpoint>: 'healthy'|'unresponsive'|'dead' }
	const settings = await Vault.getSettings();
	const backupDests = settings.backupDests || {};
	const backupSchedules = settings.backupSchedules || {};
	// Read every vault's bundle CONCURRENTLY (readVaultState is in-flight-deduped), so a poll's worst case is
	// ONE stale-while-revalidate window, not that window stacked once per vault — otherwise several wedged
	// drives would serialize their wait times onto a single request.
	// Look up a vault's mount by its folded resolved path in O(1), instead of a linear samePath scan per vault
	// (O(vaults x mounts)). foldPath(resolve(...)) is the same case-aware key samePath compares on.
	const mountByVault = new Map(mounts.map(m => [Common.foldPath(path.resolve(m.vault)), m]));
	// Bound the fan-out: on a cold cache (first poll) a large vault list would otherwise launch every per-vault
	// compute (stat + settings + baseline probe) at once, a threadpool burst. mapLimit keeps at most a handful in
	// flight while preserving order; the per-vault reads are still in-flight-deduped by freshCache.
	const vaults = await Common.mapLimit(known, 12, async (dir) => {
		const abs = path.resolve(dir); // resolve ONCE per vault, not ~7x below (known-vault paths are stored resolved, but this stays correct if one isn't)
		// Stale-while-revalidate: never let a vault on a wedged drive hang the poll. A pending bundle
		// (first read not back yet) is treated optimistically as valid, so a healthy vault never flashes as
		// broken; if the read then fails, the next poll corrects it.
		const st = await readVaultState(abs);
		const pending = st === undefined;
		const manifest = st ? st.manifest : null;
		const valid = st ? st.ok : true;
		const m = mountByVault.get(Common.foldPath(abs)) || null;
		const mountpoint = m ? m.mountpoint : null;
		const health = mountpoint ? (healthMap[mountpoint] || 'healthy') : null;
		let recovery = st ? st.recovery : { protected: false };
		const refreshing = refreshingRecovery.get(abs);
		if (refreshing) recovery = { ...recovery, refreshing: true, refreshPercent: refreshing.percent, refreshLabel: refreshing.label };
		let mirror = st ? st.mirror : { configured: false };
		if (mirroringNow.has(abs)) mirror = { ...mirror, syncing: true };
		// Whether this server is serving the vault as a node (no password in the broad poll — the
		// serve dialog fetches it on demand from /api/serve-info).
		const se = servedVaults.get(abs);
		const serving = se ? { serving: true, url: se.url, user: se.user, bind: se.bind } : { serving: false };
		// The display name is the vault's encrypted title once THIS machine has decrypted it (from the local name
		// cache, seeded at unlock/create), else the folder name. The description comes from the same local cache. Both
		// are the vault's own label, not contents metadata, so showing them for a locked vault is intended and safe.
		const cachedMeta = manifest ? Vault.cachedVaultName(manifest, settings) : null;
		return {
			path: dir,
			pathDisplay: Common.tildePath(dir),       // home collapsed to ~ for display only; `path` stays real for actions
			name: Vault.vaultTitle(dir, cachedMeta && cachedMeta.title),
			description: (cachedMeta && cachedMeta.description) || '', // local per-machine cache; empty until this machine unlocks the vault
			valid,
			checking: pending,                        // first read not back yet (e.g. a slow/wedged backing drive)
			createdAt: manifest ? manifest.createdAt : null,
			mounted: !!m,
			readOnly: !!(m && m.readOnly), // the mount's effective read-only state, so the notes dialog can match it
			mountpoint,
			mountpointDisplay: mountpoint ? Common.tildePath(mountpoint) : null, // home collapsed to ~ for display only
			health,                                  // null when not mounted
			responsive: !mountpoint || health === 'healthy',
			sealed: !!(manifest && manifest.snapshot && manifest.snapshot.sealed), // strict tamper tripwire active
			hasBaseline: !!(manifest && manifest.snapshot),                        // a tamper baseline has been recorded
			biometric: manifest ? Vault.deviceDescriptors(manifest) : [], // enrolled device-unlock credentials
			keyfile: !!(manifest && manifest.crypt && Array.isArray(manifest.crypt.keySlots) && manifest.crypt.keySlots.some(s => s.kind === 'keyfile')), // a keyfile slot exists
			cloud: !!(manifest && manifest.crypt && manifest.crypt.backend && manifest.crypt.backend.remoteId), // stored on a cloud remote
			worm: (manifest && manifest.crypt && manifest.crypt.backend && manifest.crypt.backend.worm) || null, // tamper-proof (Object Lock) mode + retention, if any

			backupDest: backupDests[abs] || null,           // last backup destination, for one-click repeat
			backupSchedule: backupSchedules[abs] || { mode: 'off' },
			mountPrefs: (settings.mountPrefs || {})[abs] || null, // remembered mount options
			favorite: !!((settings.favorites || {})[abs]),         // surfaced first, one-tap unlock
			color: (settings.vaultColors || {})[abs] || null,     // a per-vault color tag (trust / sensitivity signal)
			consentOnUse: !!((settings.consentOnUse || {})[abs]), // require explicit approval on each unlock (recorded in the ledger) — the vault's OWN flag; a decoy is never listed here, so this never reveals a pairing
			recovery,                                                      // self-healing status ({ protected, tier, ... })
			mirror,                                                        // Tier-1 mirror status ({ configured, dest, primed, ... })
			serving                                                        // node/serve status ({ serving, url, user, bind })
		};
	});
	// These four are independent reads; run them together (not one awaited after another) since buildState is on
	// the frequent /api/state poll.
	const [sftpDests, cloudRemotes, peers, uiAuth] = await Promise.all([Vault.listSftpDests(), Vault.listCloudRemotes(), Vault.listPeers(), currentUiAuth()]);
	// Deliberately NOT reporting whether per-vault decoy protection is configured. The client never used that
	// field, and broadcasting it on the frequent poll would disclose that a decoy pairing exists — defeating the
	// deniability the feature exists for. Decoy state is revealed only to a caller that holds the manager password.
	// `disk` is the cached per-volume free-space snapshot captured by the periodic disk_space self-check (OFF this
	// hot path), so the dashboard's disk gauge reads a value here instead of re-stat-ing the disks on every poll.
	// `perf` is the in-memory sample ring for the Performance tile's sparklines (also non-blocking, read from memory).
	// `fleet` is the cached fleet-node snapshot (background-polled, read from memory here — no network I/O on a page poll).
	return { doctor, vaults, mounts, settings: publicSettings(settings), sftpDests, cloudRemotes, peers, auth: { enabled: uiAuth.enabled }, exposed: interfaceExposed, networkDoor: (networkDoor ? { open: true, port: networkDoor.port, hosts: networkDoor.hosts } : { open: false }), security: cheapSecuritySummary(vaults, uiAuth), selfCheck: SelfCheck.last(), disk: SelfCheck.diskSnapshot(), perf: PerfHistory.series(), fleet: Fleet.snapshot(), vaultsDir: Vault.vaultsDir(), defaultRoot: Vault.defaultMountRoot(), home: os.homedir() };
}

// One health-watch pass: refresh each mount's responsiveness, report any change in plain language,
// and auto-recover a stale mount (engine gone, still mounted) so the user never has to. A mount
// that is wedged with its engine still alive is reported but NOT torn down here — recovery is left
// to the explicit one-click Force unmount, so a healthy-but-busy drive is never disrupted. Never
// throws, so the watch can never disturb a mount.
let watchBusy = false; // guard so a slow tick can't overlap the next one
let autoLockRunning = false; // guard so the detached auto-lock pass can't overlap itself across ticks
let sweepRunning = false;    // same, for the detached housekeeping sweep (force-unmount stale mounts, resume a rekey)
let sleepLockRunning = false; // same, for the detached lock-on-sleep pass (a gentle unmount of every open vault drains)
let autoUpdateRunning = false; // guard for the detached opt-in update check
let lastAutoUpdateAt = 0;      // throttle the opt-in update check to roughly once a day
const AUTO_UPDATE_INTERVAL_MS = 24 * 60 * 60 * 1000;
// The monotonic time the last health tick COMPLETED its work. The systemd watchdog pings only while this is
// recent, so a wedged tick (this never advances) stops the pings and systemd restarts us. Seeded so an early
// ping before the first tick is not a false "healthy".
let lastHealthyMono = SdNotify.monoMs();
let stopWatchdog = () => {}; // set once the health loop is running (systemd watchdog); a no-op off systemd

// The external crash-safety guardian (locks vaults if THIS service is hard-killed). We keep its owner tag and
// pid so the health tick can confirm it is still alive and RE-LAUNCH it if it died — otherwise a guardian that
// failed to start, or was itself killed, would silently void the "even on a crash it unmounts" guarantee and
// leave a decrypted vault mounted. Best-effort, warn-once.
let guardianOwner = null, guardianPid = null, guardianWarned = false;
// Periodically re-run the self-check so its findings (shown in the UI from the cached last sweep) reflect
// conditions that change WITHOUT a restart or an explicit re-check — e.g. the disk filling up or being freed,
// or a registered vault's drive reconnecting. Time-gated so the cheap checks don't run on every 12s tick.
let lastSelfCheckAt = 0;
const SELFCHECK_REFRESH_MS = 5 * 60 * 1000;
// Push a notification when the periodic self-check WORSENS (ok -> warn/error, or warn -> error), so a problem that
// appears while no one is looking reaches the user through the webhook they configured. Only a worsening fires, so a
// steady warning does not re-alert every five minutes; the level is remembered so a return to healthy re-arms it. The
// payload carries only counts and the severity — never a finding's message (which can contain a path). Reuses the same
// Notify path the backup-failed and check-in reminders use, and never throws on this hot tick.
let lastSelfCheckAlertLevel = 'ok';
async function maybeAlertSelfCheck(findings) {
	try {
		const Metrics = require('../ops/Metrics');
		const v = Metrics.healthVerdict(findings);
		const rank = { ok: 0, warn: 1, error: 2 };
		if (rank[v.status] > rank[lastSelfCheckAlertLevel]) {
			const n = v.error || v.warn;
			const Notify = require('../notify/Notify');
			await Notify.emit({ type: 'system-check', message: 'The system check found ' + n + ' ' + (v.status === 'error' ? 'issue' : 'warning') + (n === 1 ? '' : 's') + ' that need' + (n === 1 ? 's' : '') + ' attention. Open the app to see the details.' }, await Vault.getSettings());
		}
		lastSelfCheckAlertLevel = v.status;
	} catch (_) {}
}
function ensureGuardian() {
	if (!guardianOwner) return;
	if (guardianPid && Common.isProcessAlive(guardianPid)) return; // still watching
	try {
		guardianPid = Guardian.launch(guardianOwner);
		// Clear the "guardian down" self-check flag on ANY confirmed (re)launch, not only when THIS process had warned.
		// guardianWarned resets per process, so a healthy new process must still clear a stale flag a PRIOR process left
		// after a transient launch failure — otherwise the self-check shows a false "crash-safety net is down" alarm for
		// up to 24h even though the guardian is running. This only runs on an actual (re)launch (the alive check returns
		// above), so it is not a per-tick write.
		Vault.setSettings({ guardianDownAt: null }).catch(() => {});
		if (guardianWarned) { Common.log('Crash-safety guardian re-launched.'); guardianWarned = false; }
	} catch (e) {
		if (!guardianWarned) { Common.warn('Could not launch the crash-safety guardian — open vaults could stay mounted if this service is killed. ' + ((e && e.message) || e)); guardianWarned = true; Vault.setSettings({ guardianDownAt: new Date().toISOString() }).catch(() => {}); } // also surface it in the self-check banner
	}
}
// Detect a resume from system SLEEP/SUSPEND without any OS event hook: while the machine sleeps this 12s timer
// does not fire, so a gap far larger than the interval means we just woke. Spawn-free and cross-platform. On
// resume, if lock-on-sleep is on, lock every open vault — the "walk-away" protection for closing the laptop.
const SLEEP_RESUME_GAP_MS = 90 * 1000;
const WATCH_TICK_MS = 12 * 1000;              // how often watchTick runs; also the yardstick for the clock-jump test below
const CLOCK_FORWARD_JUMP_MS = 5 * 60 * 1000;  // a wall-vs-monotonic gap beyond this, while running, is a forward clock jump
let lastWatchAt = Date.now();
let lastWatchMono = performance.now();        // monotonic companion to lastWatchAt; suspended during sleep, so it separates a sleep from a real clock jump
async function watchTick() {
	if (watchBusy) return;
	watchBusy = true;
	try {
		try { Vault.sweepNotesSessions(); } catch (_) {} // close idle mount-free password-manager sessions; cheap and synchronous
		// Everything from here to the finally runs INSIDE the try, so a synchronous throw anywhere is caught and the
		// finally still clears watchBusy — otherwise a throw in this prologue would latch watchBusy true and silently
		// stop the health watch (and the guardian supervision, auto-lock, and systemd ping it drives) forever.
		// Measure the gap from the PREVIOUS tick's END (stamped in the finally), not this tick's start — otherwise a
		// single slow health pass (many unresponsive mounts, a debugger pause) would look like a sleep gap on the
		// next tick and spuriously lock the vaults. A real sleep still shows a large gap because no tick ran meanwhile.
		const wokeFromSleep = (Date.now() - lastWatchAt) > SLEEP_RESUME_GAP_MS;
		// Detect a forward CLOCK jump WHILE running (an NTP correction of a badly-wrong clock, or a manual change), which
		// can prematurely expire write leases, the dead-man timer, and skew tamper timestamps. It is told apart from
		// ordinary sleep by the monotonic clock: during sleep the monotonic clock is suspended (a near-zero mono gap),
		// whereas a jump-while-running fires this tick roughly on schedule (a normal mono gap) yet shows the wall clock
		// far ahead of the elapsed monotonic time. The bands keep a merely delayed tick from being mistaken for a jump.
		const monoGap = performance.now() - lastWatchMono, wallGap = Date.now() - lastWatchAt;
		if (monoGap >= WATCH_TICK_MS * 0.5 && monoGap <= WATCH_TICK_MS * 4 && (wallGap - monoGap) > CLOCK_FORWARD_JUMP_MS) {
			const jumpMin = Math.round((wallGap - monoGap) / 60000);
			Common.log('The system clock appears to have jumped forward about ' + jumpMin + ' minute(s) while running — write leases, the dead-man timer, and tamper timestamps use the clock, so any that were pending may have advanced. Check the system date and time.');
			Vault.setSettings({ clockAnomalyAt: new Date().toISOString(), clockAnomalyJumpMin: jumpMin }).catch(() => {}); // best-effort; surfaced by the clock_forward_jump self-check for a day
			// Discount the spurious advance from the dead-man timer so a forward jump cannot fire it early (genuine
			// time away, on or off, still counts — the monotonic clock above told this apart from ordinary sleep).
			Vault.emergencyNoteClockDrift(wallGap - monoGap).catch(() => {});
		}
		// Bound the two data-directory reads on this hot tick: the data dir can now be a per-user home that, on a
		// network/NFS mount, could wedge — an unbounded read here would pin a thread and stall the health watch (and
		// the guardian supervision it drives) indefinitely. A timeout degrades ONE cycle (treat as no mounts / default
		// settings) rather than hanging; the next tick recovers. Reads elsewhere (mutations) keep their own handling.
		const mounts = await Common.withTimeout(Vault.listMounts(), 5000).catch(() => []);
		// Lock-on-sleep: gently lock open vaults after the machine wakes (never forces, so unsaved work and a
		// vault with an open file are safe — the same semantics as Lock all / idle auto-lock).
		if (wokeFromSleep && mounts.length && !sleepLockRunning && (await Common.withTimeout(Vault.getSettings(), 5000).catch(() => ({}))).lockOnSleep) {
			// Run DETACHED behind a guard, exactly like the auto-lock and schedule ticks below. lockAll gently
			// unmounts every open vault, and a gentle unmount DRAINS its write-back cache (bounded per vault, but the
			// aggregate over several vaults is not) — awaiting it here would park the hot tick for the whole drain, so
			// the health stamp that gates the systemd watchdog ping would stall and the service could be killed
			// MID-FLUSH (losing undrained writes). afterLock runs the same lease/viewer teardown and mirror/recovery
			// refresh as every other lock. The guard stops a slow drain from overlapping the next wake check.
			sleepLockRunning = true;
			Vault.lockAll()
				.then(r => { afterLock(r.vaults, r.redirected); if (r.locked) Common.log('Resumed from sleep — locked ' + r.locked + ' open vault' + (r.locked === 1 ? '' : 's') + ' (lock-on-sleep).'); })
				.catch(() => {})
				.finally(() => { sleepLockRunning = false; });
		}
		// While we hold any open vault, make sure the crash-safety guardian is still alive — re-launch it if it
		// died, so the "even on a crash it unmounts" net is never silently down while a decrypted vault is open.
		if (mounts.length > 0) ensureGuardian();
		if (guardianOwner) Vault.touchOwnerAlive(guardianOwner).catch(() => {}); // refresh our liveness heartbeat so a later instance's orphan sweep never mistakes a recycled pid for us
		checkLeaseStaleness(); // warn if a writable mirrored vault's write-lease is silently going stale
		// Self-correct a leaked write-lease: if we are still refreshing a lease for a vault we no longer have
		// mounted — e.g. it was torn down directly by a separate `vdisk unmount --force`, bypassing our
		// /api/unmount — stop the heartbeat so it stops re-publishing the lease and never blocks another machine
		// from taking the write. (A normal delegated unmount already stops it via stopLeaseHeartbeat.)
		if (leaseHeartbeats.size) {
			const ownedNow = new Set(mounts.filter(m => m.owner === guardianOwner && m.vault).map(m => path.resolve(m.vault)));
			for (const key of [...leaseHeartbeats.keys()]) if (!ownedNow.has(key)) stopLeaseHeartbeat(key);
		}
		if (Date.now() - lastSelfCheckAt > SELFCHECK_REFRESH_MS) { lastSelfCheckAt = Date.now(); SelfCheck.run({ label: 'periodic' }).then(maybeAlertSelfCheck).catch(() => {}); } // keep the self-check findings fresh (disk space, reconnected drives) without a restart, and alert on a worsening
		// Keep each live mount's control socket from being reaped by an OS temp-file cleaner: touch its
		// mtime every tick so a long-running healthy mount is never mistaken for a dead one. Bounded like the
		// other awaits on this hot tick, so it can never pin the health watch even in a pathological case.
		await Common.withTimeout(Rclone.touchSockets(mounts), 5000).catch(() => {});
		// Best-effort: capture a rotating cloud sign-in token (OneDrive) that changed mid-session, so a hard crash
		// before a clean unmount does not leave the saved token stale. Throttled internally; never blocks this tick.
		Vault.cloudTokenTick(mounts).catch(() => {});
		// Bounded like the other awaits on this hot tick: refresh probes each mount's engine liveness (a per-mount
		// socket connect), and although each probe is itself bounded, a very large mount set makes the aggregate wall
		// time worth capping so it can never delay the health stamp. A timed-out cycle simply reports no changes and
		// recovers next tick.
		const { changes } = await Common.withTimeout(Watchdog.refresh(mounts), 8000).catch(() => ({ changes: [] }));
		// Opt-in: when a mount goes wedged (engine alive but the drive will not answer), recover it in place on the
		// user's behalf instead of only warning. Read once per tick (memoized, cheap) and default OFF. Reading it is
		// best-effort — a failed read simply falls back to the warn-only behavior.
		// Bounded like every other await on this tick: `.catch` handles a REJECTED read but NOT a HUNG one. If the data
		// dir sits on a network/removable drive that wedges, an unbounded settings read here would never resolve, so the
		// tick never reaches its health stamp and never runs its finally — latching `watchBusy` true forever and silently
		// freezing the whole health watch (and on macOS/Windows there is no systemd to restart it). A timeout keeps the
		// tick non-blocking; a slow/failed read simply falls back to the warn-only default.
		const autoRecoverMount = await Common.withTimeout(Vault.getSettings(), 5000).then(s => s && s.autoRecoverMount === true).catch(() => false);
		let sawDead = false;
		for (const c of changes) {
			if (Vault.isUnmounting(c.mountpoint)) continue; // a normal unmount is already handling this one
			const name = c.name || path.basename(c.mountpoint);
			if (c.to === 'unresponsive') {
				if (autoRecoverMount) {
					// Recover DETACHED (not awaited) — the recover path force-releases the mount and SIGKILLs the stuck
					// per-mount backend, which is bounded but not instant, and must never delay the health stamp that
					// gates the systemd watchdog ping. Vault.unmount sets isUnmounting, so later ticks skip this mount
					// while it runs; a transition only re-fires after it returns to healthy, so this never spams.
					Common.warn('Vault "' + name + '" stopped responding; recovering it automatically (no reboot needed).');
					Promise.resolve().then(() => Vault.unmount(c.mountpoint, { recover: true })).catch(() => {});
				} else {
					Common.warn('Vault "' + name + '" stopped responding. Open ' + Brand.name + ' and click "Force unmount" to recover it — no reboot is needed.');
				}
			} else if (c.to === 'dead') {
				sawDead = true;
				Common.warn('Vault "' + name + '" was left mounted by a stopped engine; recovering it automatically.');
			} else if (c.to === 'healthy' && (c.from === 'unresponsive' || c.from === 'dead')) {
				Common.log('Vault "' + name + '" is responding again.');
			}
		}
		// Stale mounts (engine dead) are safe to clear on their own — do it promptly. Run it DETACHED (not awaited),
		// like the auto-lock and schedule ticks below: sweep force-unmounts each dead mount (each bounded, but the
		// aggregate over several is not) and can resume a heavy in-place rekey, so awaiting it on the hot tick could
		// delay the health stamp that gates the systemd watchdog ping — a stalled ping would let systemd kill the
		// service. A self-guard stops it overlapping itself across ticks; its internal steps are all bounded/idempotent.
		if (!sweepRunning && (sawDead || Object.values(Watchdog.snapshot()).some(h => h === 'dead'))) {
			sweepRunning = true;
			Promise.resolve().then(() => Vault.sweep()).catch(() => {}).finally(() => { sweepRunning = false; });
		}
		// Auto-reconnect: after the sweep reaps a dropped mount, re-establish it from the still-live session so a vault
		// is never left inaccessible (default ON; the driver reads the setting and self-guards against overlap). Run it
		// DETACHED and never awaited, like the sweep — it is capped/backed-off and bounded, so it can never delay the
		// health stamp. It no-ops instantly when there is nothing pending, so it is safe to poke on every tick.
		Promise.resolve().then(() => Vault.reconnectDueMounts()).catch(() => {});
		// Auto-lock: gently unmount vaults left idle past the configured timeout (best-effort; never forces, so
		// active use is never interrupted). Off unless the user set a timeout. Run it DETACHED (not awaited), like
		// the backup/scrub/repair ticks below: it makes per-mount activity probes (bounded rclone rc calls) and a
		// gentle-unmount drain, and awaiting several briefly-slow mounts here could delay the health stamp that
		// gates the systemd watchdog ping — a stalled ping would let systemd kill the service and the guardian then
		// unmount every live vault. A self-guard stops it overlapping itself across ticks.
		// Bounded like the other data-dir reads on this hot tick (listMounts above): the data dir can be a per-user
		// home that wedges on a network/NFS mount, and an unbounded read here would pin the tick's thread so watchBusy
		// never clears — silently stopping the health watch, guardian supervision, and schedule ticks (unrecoverable
		// on macOS/Windows, which have no systemd watchdog to restart the process). Fall back to empty settings.
		const s = await Common.withTimeout(Vault.getSettings(), 5000).catch(() => ({}));
		const autoLockMin = effectiveAutoLockMinutes(s); // same default the UI shows (never-set -> default; explicit 0 -> off)
		if (autoLockMin > 0 && !autoLockRunning) {
			autoLockRunning = true;
			Vault.autoLockTick(mounts, autoLockMin * 60 * 1000)
				.then(r => {
					for (const mp of r.locked) Common.log('Auto-locked "' + path.basename(mp) + '" after ' + autoLockMin + ' min idle.');
					// Keep an auto-locked vault current in the background, exactly like a manual unmount, via the one
					// shared follow-up (lease + viewer teardown + recovery/mirror refresh). Fire-and-forget.
					afterLock(r.vaults, r.redirected);
				})
				.catch(() => {})
				.finally(() => { autoLockRunning = false; });
		}
		// Automatic update check — ONLY when the user opted in (off by default, since it makes an outbound request).
		// Throttled to roughly once a day and run DETACHED and best-effort, so it never blocks the tick and a slow or
		// unreachable host is harmless. It only records the latest published version; the interface computes "update
		// available" live against the running version, and nothing is ever downloaded automatically.
		if (s.autoUpdateCheck && !autoUpdateRunning && (Date.now() - lastAutoUpdateAt > AUTO_UPDATE_INTERVAL_MS)) {
			autoUpdateRunning = true; lastAutoUpdateAt = Date.now();
			UpdateCheck.checkForUpdate()
				.then(r => { if (r && r.ok) return Vault.setSettings({ lastUpdateCheck: { at: r.checkedAt, latest: r.latest } }); })
				.catch(() => {})
				.finally(() => { autoUpdateRunning = false; });
		}
		// Drop expired mobile sessions and pairing codes promptly, rather than only when the next mobile request
		// happens to sweep them — so bearer material for a finished session does not linger on a quiet service.
		try { Mobile.sweep(); } catch (_) {}
		// Same reasoning for the other in-memory holders of sensitive material: expired Send links (which hold item
		// ciphertext) and expired Recovery Kit views (which can hold a one-time recovery key) are otherwise pruned only
		// on the next create/stash, so sweep them on the tick too — nothing sensitive lingers on a quiet service.
		try { sendStore.sweep(); } catch (_) {}
		try { kitView.sweep(); } catch (_) {}
		// Scheduled backups run DETACHED (not awaited) so a long transfer can never delay health
		// checks or auto-lock; it is best-effort, self-guards against overlap, and never throws.
		Vault.backupScheduleTick()
			.then(bk => { for (const abs of bk.ran) Common.log('Backed up "' + path.basename(abs) + '" on schedule.'); })
			.catch(() => {});
		// Scheduled integrity scrub runs the same way — detached, best-effort — so an idle vault is proactively
		// checked for bit-rot (and optionally repaired from its recovery data) without a password and without ever
		// delaying the health watch.
		Vault.scrubScheduleTick()
			.then(sc => { for (const r of sc.ran) Common.log('Integrity scrub of "' + path.basename(r.abs) + '" on schedule: ' + r.result + '.'); })
			.catch(() => {});
		// Scheduled shard repair runs the same way — detached, best-effort — so a dispersed vault's shards
		// are kept whole as nodes churn, without ever delaying the health watch.
		Vault.dispersalRepairTick()
			.then(rp => { for (const id of rp.ran) Common.log('Repaired dispersed shards on schedule (' + id + ').'); })
			.catch(() => {});
		// The emergency dead-man's switch: detached, best-effort. Releases sealed read access only after the
		// owner has missed the whole inactivity + grace window; a check-in vetoes it. Never throws or blocks.
		Vault.emergencyTick()
			.then(e => { if (e && e.released) Common.warn('Emergency access released to your trusted contact (' + e.count + ' vault(s)) — no check-in within the window. Check in to withdraw it.'); })
			.catch(() => {});
		// First-run engine setup: only the long-running service downloads the engine in the background, so a fresh
		// user never faces a blocked page. Fire-and-forget and self-guarding — it dedupes, backs off on failure, and
		// no-ops instantly once the engine is installed — so it never blocks the tick (no awaited probe) and never
		// re-downloads once ready. A real operation still waits on its own ensureEngine().
		Promise.resolve(Vault.startEngineSetup()).catch(() => {}); // detached like the other tick calls; startEngineSetup may return null (already installed / backing off) or a promise — wrap so a rejection never surfaces as an unhandled rejection
		// Reaching here means this tick's awaited health work completed without wedging — stamp progress so the
		// systemd watchdog keeps pinging. A tick that hangs earlier never updates this, and the pings stop.
		lastHealthyMono = SdNotify.monoMs();
	} catch (_) {}
	finally { lastWatchAt = Date.now(); lastWatchMono = performance.now(); watchBusy = false; } // stamp the END (both clocks), so the next tick measures the true idle gap
}

// Every filesystem probe here is ASYNC and time-bounded: the folder picker can point at a mounted
// but unresponsive network volume or an ejecting drive, and a synchronous stat on one of those
// would block the whole event loop (stalling every mount's health watch). fsp runs on the libuv
// threadpool and the timeout skips a wedged path instead of waiting on it.
const FS_PROBE_TIMEOUT_MS = 2000;
const FS_FANOUT_LIMIT = 8; // max concurrent directory-entry probes — bounds the fan-out so a wedged drive can't pin the whole libuv threadpool
async function isDirBounded(abs) {
	try { return (await Common.withTimeout(fsp.stat(abs), FS_PROBE_TIMEOUT_MS)).isDirectory(); } catch (_) { return false; }
}
const fileExistsBounded = (abs) => Common.pathExistsBounded(abs, FS_PROBE_TIMEOUT_MS); // single-sourced bounded exists probe

// Browsable roots for the folder picker: the home folder plus every mounted volume / external
// drive. No child processes. macOS mounts volumes under /Volumes, Linux under /media·/run/media·
// /mnt, and Windows exposes drive letters. A volume that has been ejected or is unresponsive is
// skipped by the bounded stat rather than allowed to stall the request.
async function listVolumes() {
	const home = os.homedir();
	const vols = [{ name: 'Home', path: home, kind: 'home' }];
	const seen = new Set([path.resolve(home)]);
	// Gather every candidate root first, then probe them IN PARALLEL — each stat is individually bounded, so one
	// ejected or unresponsive drive can no longer serialize its timeout onto the request. In sequence, 24 Windows
	// drive letters at up to FS_PROBE_TIMEOUT_MS each would be ~48s; in parallel the whole scan costs one timeout.
	const candidates = []; // { p, name, kind }
	if (process.platform === 'win32') {
		for (const L of 'ABCDEFGHIJKLMNOPQRSTUVWXYZ') candidates.push({ p: L + ':\\', name: L + ':', kind: 'drive' }); // include A:/B: too (network shares are sometimes mapped there); absent letters fail the bounded stat
	} else {
		const user = (() => { try { return os.userInfo().username; } catch (_) { return ''; } })();
		const parents = process.platform === 'darwin' ? ['/Volumes'] : ['/media/' + user, '/run/media/' + user, '/media', '/mnt'];
		for (const parent of parents) {
			let entries = [];
			try { entries = await Common.withTimeout(fsp.readdir(parent, { withFileTypes: true }), FS_PROBE_TIMEOUT_MS); } catch (_) { continue; }
			for (const e of entries) { if (e.isDirectory() && !e.name.startsWith('.')) candidates.push({ p: path.join(parent, e.name), name: e.name, kind: 'drive' }); }
		}
	}
	// Promise.all preserves candidate order, so volumes are still added deterministically (drive letters A→Z).
	const probed = await Promise.all(candidates.map(async c => ({ c, abs: path.resolve(c.p), ok: await isDirBounded(path.resolve(c.p)) })));
	for (const { c, abs, ok } of probed) {
		if (!ok || seen.has(abs)) continue;
		seen.add(abs);
		vols.push({ name: c.name || path.basename(abs) || abs, path: abs, kind: c.kind });
	}
	return vols;
}

// List the sub-folders of a directory for the in-page folder picker. Works the same on every
// platform, no external commands. Confined to the home folder and mounted volumes so the loopback
// UI can't enumerate the whole disk (paths outside are reachable by pasting them). Hidden
// dot-folders are omitted; a folder that contains a vault.json is marked isVault so it can be
// chosen directly. Defaults to the home directory.
async function browseDir(reqPath, { includeFiles = false } = {}) {
	const home = os.homedir();
	let dir = reqPath && String(reqPath).trim() ? String(reqPath) : home;
	if (dir.startsWith('~')) dir = path.join(home, dir.slice(1));
	dir = path.resolve(dir);
	const vols = await listVolumes(); // computed once, used for both the containment check and `places`
	const within = (p) => vols.some(v => Common.pathWithin(p, v.path)); // case-aware on Windows; boundary-aware
	if (!within(dir)) throw new Error('That folder is outside the browsable area — paste its full path to add a vault there.');
	const dirents = await Common.withTimeout(fsp.readdir(dir, { withFileTypes: true }), FS_PROBE_TIMEOUT_MS); // errors reported by handle()
	// Bucket entries first (skipping dot-folders BEFORE any stat, so a dot-symlink costs nothing), then probe each
	// bucket IN PARALLEL — the per-folder vault.json check and per-file size stat are independent and each bounded,
	// so a directory of many entries on a slow drive no longer serializes one bounded stat after another.
	const folderEnts = [], fileEnts = [];
	for (const e of dirents) {
		if (e.name.startsWith('.')) continue;
		const full = path.join(dir, e.name);
		let isDir = e.isDirectory();
		if (!isDir && e.isSymbolicLink()) isDir = await isDirBounded(full);
		if (isDir) folderEnts.push({ name: e.name, full });
		else if (includeFiles && e.isFile()) fileEnts.push({ name: e.name, full });
	}
	// Probe entries with BOUNDED CONCURRENCY, not a full Promise.all: a directory can hold thousands of entries, and
	// a per-call timeout cannot free a wedged stat's libuv threadpool thread — so the fan-out itself is capped to
	// keep the small pool available for the mount health-watch and everything else in the long-running service.
	const folders = await Common.mapLimit(folderEnts, FS_FANOUT_LIMIT, async fe => ({ name: fe.name, path: fe.full, isVault: await fileExistsBounded(path.join(fe.full, 'vault.json')) }));
	const files = await Common.mapLimit(fileEnts, FS_FANOUT_LIMIT, async fe => { let size = null; try { size = (await Common.withTimeout(fsp.stat(fe.full), FS_PROBE_TIMEOUT_MS)).size; } catch (_) {} return { name: fe.name, path: fe.full, size }; });
	folders.sort((a, b) => (Number(b.isVault) - Number(a.isVault)) || a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
	files.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
	const parent = path.dirname(dir);
	return { path: dir, home, parent: (parent !== dir && within(parent)) ? parent : null, places: vols, folders, files, isVault: await fileExistsBounded(path.join(dir, 'vault.json')) };
}

// Small helper so each route reports errors uniformly as JSON.
// When the interface is exposed to the network, scrub absolute filesystem paths out of an error before it is sent
// to a remote caller, so a provoked error cannot disclose where vaults, keys, or the install live. Messages stay
// verbatim on the loopback default (same machine, one owner), where they are actionable. Precise by design: it
// redacts only the known sensitive roots (the data dir, the install dir, the home dir), leaving the rest of the
// message intact so the error still explains itself. Set once at startup from the bind address.
let redactErrorPaths = false;
// Whether the RUNNING interface is bound to a network address (not loopback). Reported on /api/state so the UI can tell
// "reachable from other devices right now" from "configured to be reachable at the next launch" — a start-at-login bind
// change does not re-bind the live listener, so the two can disagree, and conflating them is what made a freshly enabled
// "my other devices" setting look like it should already work. Set once at startup from the bind address (mirrors redactErrorPaths).
let interfaceExposed = false;
let serverSecure = false; // whether the live listener is HTTPS (set at start); read by buildState's cheap exposure summary
// The on-demand "network door": the extra 0.0.0.0 HTTPS listener (and its port + reachable LAN hosts) opened so a phone can
// reach THIS running instance without the start-at-login service, or null when closed. Module-scoped so /api/state (via
// buildState, defined above start()) can report it; there is one server per process. See the fuller note in start().
let networkDoor = null;
function errorRedactRoots() {
	const roots = [];
	try { roots.push(Common.dataDir()); } catch (_) {}
	try { roots.push(path.join(ROOT, '..', '..')); } catch (_) {} // the app install root (lib/webserver -> project root)
	try { roots.push(os.homedir()); } catch (_) {}
	return roots.filter(Boolean).sort((a, b) => b.length - a.length); // longest first, so a nested root is redacted before its parent
}
function safeError(msg, fallback) {
	let s = String(msg == null ? '' : msg) || (fallback || 'The operation failed.');
	// Always scrub secret SHAPES (a bearer/basic/URL credential, a vdt_ token, a JWT, a long key run) out of an error
	// body, on every bind including loopback — an error that echoes a credential back to any caller is a leak, and the
	// scrubber is cheap (a single gate test skips the ordinary error with no secret in it). Path redaction stays
	// exposed-bind-only, because an absolute path is actionable on the same machine but disclosive to a remote caller.
	s = Redact.redact(s);
	return redactErrorPaths ? Common.redactPaths(s, errorRedactRoots()) : s;
}

function handle(fn) {
	return async (req, res) => {
		try {
			// `res` is passed as an optional second argument for the rare handler that must set a response header
			// itself (e.g. re-issuing the session cookie after rotating the login secret). Handlers that only
			// return a body ignore it. A handler that writes to `res` and also returns an object is fine — the
			// header is set before the JSON body is sent below.
			const r = await fn(req, res);
			// A library call that reports its own failure (e.g. an unmount that could not
			// complete because the volume is busy) returns { ok: false }. Surface that as
			// a real error instead of letting a blanket ok:true flatten it — otherwise the
			// client sees ok:false with no message.
			if (r && r.ok === false) return res.status(409).json({ ...r, ok: false, error: safeError(r.error, 'The operation could not be completed.') });
			res.json({ ok: true, ...r });
		}
		catch (e) {
			if (!(e instanceof Error)) e = new Error(typeof e === 'string' ? e : 'The operation failed.'); // a non-Error throw (string/null/undefined) must not make e.message below throw again and drop the structured error contract
			// Record handled failures in the diagnostic log (redacted; written to a file only when the user has
			// diagnostics ON, console-only otherwise), so a problem like a mount that won't open is DIAGNOSABLE from the
			// log instead of vanishing into the browser's response. Never fatal to the response.
			try { Common.warn('[api] ' + (req.method || 'POST') + ' ' + (req.path || req.url || '') + ' failed: ' + safeError(e && e.message) + (e && e.kdfUnavailable ? ' [kdfUnavailable]' : '') + (e && e.unreachable ? ' [unreachable]' : '') + (e && e.wrongPassword ? ' [wrongPassword]' : '')); } catch (_) {}
			res.status(400).json({ ok: false, error: safeError(e.message), install: e.install || null, locked: !!e.locked, holder: e.holder || null, passwordRequired: !!e.passwordRequired, wrongPassword: !!e.wrongPassword, unreachable: !!e.unreachable, kdfUnavailable: !!e.kdfUnavailable, retryable: !!e.retryable, busy: !!e.busy });
		}
	};
}

// Like handle(), but for a long operation that reports progress: the response is a stream of
// newline-delimited JSON messages — { progress: { percent, label } } as work proceeds, then a final
// { done: true, result } (or { error }). One request, no job bookkeeping: the stream's lifetime is
// the operation's. The worker gets an emit(progress) it can call at will.
function stream(fn) {
	return async (req, res) => {
		res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no', Connection: 'keep-alive' });
		// Honor backpressure so a client that stops reading (a stalled receive window) can never make the outbound
		// buffer grow without bound. PROGRESS frames are coalesceable — when the socket is already backed up we skip
		// this one, because the next progress frame (or the terminal frame) carries the current state anyway. The
		// terminal done/error frame is always written: it is a single, small, final frame.
		let backedUp = false;
		res.on('drain', () => { backedUp = false; });
		const send = (obj) => {
			try {
				if (obj && obj.progress !== undefined && backedUp) return; // drop a superseded progress frame while the buffer drains
				if (res.write(JSON.stringify(obj) + '\n') === false) backedUp = true;
			} catch (_) {}
		};
		try {
			const result = await fn(req, (progress) => send({ progress }));
			send({ done: true, result: result || {} });
		} catch (e) { send({ error: safeError(e && e.message, 'The operation failed.'), clash: !!(e && e.clash), passwordRequired: !!(e && e.passwordRequired) }); }
		res.end();
	};
}

// After a clean unmount, keep a vault current in the background: first refresh its self-healing
// recovery data if the contents changed, then sync its mirror if one is set up and primed. Both are
// fire-and-forget and fully guarded — they never throw into the caller and never block it — and run
// in sequence (recovery first) so the mirror captures the refreshed recovery data. The vault list
// shows an indicator only while real work is happening, so an unchanged vault never flickers.
const postUnmountInFlight = new Set(); // vault paths whose post-unmount maintenance is running
const mirroringNow = new Set();        // vault paths whose mirror is syncing (for the list indicator)
const dispersingNow = new Set();       // vault paths whose disperse is running (manual-overlap guard)
const importingNow = new Set();         // vault paths whose file import is running (manual-overlap guard)
const unpackingNow = new Set();         // packed-file paths currently being imported (double-import guard)
const reindexingNow = new Set();        // vault paths whose content reindex is running (double-reindex guard)
// Run a heavy per-vault operation under an in-flight guard, so a double-click or a disconnect-and-retry
// can't start a second overlapping run against the same vault's workdir. Keyed by resolved vault path.
async function oncePerVault(set, vaultPath, what, fn) {
	const key = path.resolve(String(vaultPath || ''));
	if (set.has(key)) throw new Error('A ' + what + ' is already running for this vault — wait for it to finish.');
	set.add(key);
	try { return await fn(); } finally { set.delete(key); }
}
function schedulePostUnmount(vaultPath) {
	if (!vaultPath) return;
	const key = path.resolve(vaultPath);
	if (postUnmountInFlight.has(key)) return;
	postUnmountInFlight.add(key);
	(async () => {
		try {
			const rr = await Vault.refreshRecoveryIfStale(vaultPath, { onProgress: (p) => { if (p) refreshingRecovery.set(key, { percent: p.percent, label: p.label }); } });
			// Log only MEANINGFUL outcomes — a real rebuild, or a skip that needs the user's attention (the recovery data
			// could not be brought up to date). Stay silent on the routine no-ops that fire on ordinary mount/unmount
			// cycles (up-to-date, not-protected, metadata-only, busy), so a long-running service does not spam its log.
			try {
				if (rr && rr.refreshed) Common.log('Self-heal: recovery data refreshed for ' + key + ' (tier ' + rr.tier + ', ' + rr.dataBlocks + ' blocks' + (rr.signed ? ', signed' : '') + ').');
				else if (rr && rr.reason && !['up-to-date', 'not-protected', 'metadata-only', 'busy'].includes(rr.reason)) Common.warn('Self-heal: recovery data could NOT be updated for ' + key + ' — ' + rr.reason + (rr.missing ? ' (' + rr.missing + ' file(s) missing)' : '') + '. Run "protect" to update it.');
			} catch (_) {}
		}
		catch (e) { try { Common.log('Recovery auto-refresh skipped for ' + key + ': ' + (e && e.message)); } catch (_) {} }
		refreshingRecovery.delete(key);
		// Route through the same guard the manual endpoint uses, so a manual sync already running isn't
		// joined concurrently (and its indicator isn't cleared early) — the guard rejects the overlap instead.
		try { await oncePerVault(mirroringNow, vaultPath, 'mirror sync', () => Vault.syncMirrorIfConfigured(vaultPath)); }
		catch (e) { try { Common.log('Mirror auto-sync skipped for ' + key + ': ' + (e && e.message)); } catch (_) {} }
	})().finally(() => postUnmountInFlight.delete(key));
}

// Lease heartbeat: while THIS long-running server owns a writable mount of a mirrored vault, refresh
// its cross-machine write lease on a short interval so its liveness is precise — another machine can
// take over promptly if this one crashes, without a 12-hour wait. Non-blocking and best-effort: each
// beat is fire-and-forget, the timer is unref'd so it never holds the process open, and it stops on
// its own if another machine takes the lease. A read-only mount holds no lease, so it is skipped.
const leaseHeartbeats = new Map(); // vaultPath -> interval handle
const leaseLastOk = new Map();     // vaultPath -> ms of the last SUCCESSFUL lease refresh
const leaseStaleWarned = new Set();// vaultPaths already warned about a stale lease (warn-once)
// If the lease hasn't refreshed for this long, the write is silently failing (destination unreachable) while
// we still hold a writable mount — the lease at the destination is going stale and another machine could take
// it, risking split-brain writes. Three heartbeat intervals is comfortably past one missed beat.
const LEASE_STALE_MS = 3 * Vault.LEASE_HEARTBEAT_INTERVAL_MS;
function startLeaseHeartbeat(vaultPath, readOnly) {
	if (readOnly || !vaultPath) return;
	const key = path.resolve(vaultPath);
	if (leaseHeartbeats.has(key)) return;
	leaseLastOk.set(key, Date.now()); // optimistic baseline so a just-started heartbeat isn't flagged before its first beat
	leaseStaleWarned.delete(key);
	const beat = () => { Vault.refreshLease(vaultPath).then((kept) => {
		// kept === 'no-lease': this vault has no mirror to coordinate, so there is no write-lease at all. Stop the
		// heartbeat QUIETLY (and drop it from staleness tracking via stopLeaseHeartbeat) — an ordinary non-mirrored
		// writable mount must never raise the split-brain warning or a "going stale" alarm for a lease it never held.
		if (kept === 'no-lease') { stopLeaseHeartbeat(vaultPath); return; }
		// kept === false: another machine has actively TAKEN the write-lease while we still hold a writable mount —
		// the split-brain moment. Warn loudly (once) so the user knows both machines may now be writing; the only
		// recovery is the conflict-preservation on the next sync. Then stop beating (the lease is no longer ours).
		if (kept === false) { Common.warn('The write-lease for "' + Vault.displayName(vaultPath) + '" was taken by another machine while this one still has it open for writing. Both machines may now write to the mirror; stop editing this vault on one of them, then re-sync — conflicting changes are preserved, not overwritten.'); stopLeaseHeartbeat(vaultPath); }
		else if (kept === true) { leaseLastOk.set(key, Date.now()); if (leaseStaleWarned.delete(key)) Common.log('Write-lease for "' + Vault.displayName(vaultPath) + '" is refreshing again.'); }
		// kept === null: a transient failure — do NOT advance leaseLastOk, so a persistent failure eventually trips the staleness warning in watchTick.
	}).catch(() => {}); };
	const timer = setInterval(beat, Vault.LEASE_HEARTBEAT_INTERVAL_MS);
	if (timer.unref) timer.unref(); // never keep the process alive just for a heartbeat
	leaseHeartbeats.set(key, timer);
	beat(); // beat once immediately so the short-TTL lease is published right away
}
function stopLeaseHeartbeat(vaultPath) {
	if (!vaultPath) return;
	const key = path.resolve(vaultPath);
	const t = leaseHeartbeats.get(key);
	if (t) { clearInterval(t); leaseHeartbeats.delete(key); }
	leaseLastOk.delete(key); leaseStaleWarned.delete(key);
}
function stopAllLeaseHeartbeats() { for (const t of leaseHeartbeats.values()) clearInterval(t); leaseHeartbeats.clear(); leaseLastOk.clear(); leaseStaleWarned.clear(); }
// The follow-up every lock/unmount path must run for each vault it just closed: stop its write-lease heartbeat, end
// any phone/in-app viewer session (so locking really ends access), and refresh its recovery data + mirror in the
// background so both stay current. Single-sourced here because these steps had drifted across the lock paths — the
// sleep-lock ran none of them and idle auto-lock skipped the viewer teardown. Fire-and-forget; never blocks a caller.
function afterLock(vaults, redirected) {
	// A DECOY unmount presents the REAL vault path, so the recovery/mirror follow-up would touch the real vault on
	// disk and sync it to its remote purely because the decoy was opened — a deniability leak. Skip that follow-up for
	// a redirected vault (its own decoy baseline was refreshed in-process during teardown). Stopping the lease
	// heartbeat and any viewer session for it is a safe no-op (a decoy mount starts neither), so those still run.
	const skipFollowUp = new Set(redirected || []);
	for (const v of (vaults || [])) { stopLeaseHeartbeat(v); Mobile.stopByVaultPath(v); if (!skipFollowUp.has(v)) schedulePostUnmount(v); }
}
// Warn (once) about any writable mirrored vault whose write-lease has not refreshed for too long — a silently
// failing heartbeat that could let another machine take the lease and cause split-brain writes. Called from
// the health tick; warn-only, never throws.
function checkLeaseStaleness() {
	const now = Date.now();
	for (const key of leaseHeartbeats.keys()) {
		const last = leaseLastOk.get(key) || now;
		if (now - last > LEASE_STALE_MS && !leaseStaleWarned.has(key)) {
			leaseStaleWarned.add(key);
			Common.warn('The write-lease for "' + Vault.displayName(key) + '" has not refreshed for ' + Math.round((now - last) / 1000) + 's — its mirror destination may be unreachable. Another machine could take the lease; avoid editing this vault elsewhere until the destination is reachable again.');
		}
	}
}

// Served nodes owned by THIS server (act-as-a-server): a vault whose encrypted folder is being served
// over WebDAV so another machine can mirror to it. The serve is supervised (it restarts the engine if
// it dies) and stopped cleanly on shutdown. Only ciphertext is served — the key and contents never
// leave the machine. Keyed by resolved vault path.
// The active-session registry (SEC-03): one per process, in memory only. A session is noted on login and on each
// authenticated request, listed for the owner, and revoked to cut off a stolen cookie before it expires. No disk.
const sessionRegistry = new SessionRegistry(undefined, { revokeTtlMs: UiAuth.SESSION_TTL_SEC * 1000 }); // tombstone a revoked sid for the cookie's own lifetime, so a revoke holds on the loopback default (SEC-03)
// SEC-01b: the Security Center's ephemeral event ring (in-memory only; monotonic time; rotates its IP-tag key on
// clear). One per process, like the session registry and throttles. Every emitter goes through recSec() below so a
// recording hiccup can never affect the request it describes.
const securityState = new SecurityState();
// SEC-07: the behavioral anomaly scorer. Uses the same monotonic clock as the rest of the Security Center (no wall
// clock stored) so its windows are immune to clock changes, and it is bounded + crash-proof by construction. Applied
// only on exposed binds and never to a loopback peer (the local owner is never scored) — see the middleware below.
const anomaly = new Anomaly({ now: () => SdNotify.monoMs() });
// Derive the privacy-safe meta the ring stores (short IP tag + coarse UA family) from a request, the SAME way the
// session registry does — single source for the two pieces of per-request context the no-trace model keeps.
function secMeta(req) { try { return { ip: req && req.socket && req.socket.remoteAddress, ua: req && req.get && req.get('user-agent') }; } catch (_) { return {}; } }
// Record a security event. Guarded and fire-and-forget: the ring is synchronous and O(1), but wrapping it here means a
// future change (or a garbage argument) can never turn an event emission into a failed login, serve, or revoke.
function recSec(type, detail, req) { try { return securityState.record(type, detail, req && (req.socket || req.get) ? secMeta(req) : req); } catch (_) { return null; } }
// Dedupe `token.use` to FIRST use per token id within this process, so a busy integration polling every few seconds
// cannot evict every other event from the 200-entry ring. Bounded hard, so it can never grow without limit.
const tokenFirstUse = new Set();
function noteTokenUse(tok, req) { try { const id = tok && tok.id ? String(tok.id) : ''; if (!id || tokenFirstUse.has(id)) return; if (tokenFirstUse.size >= 4096) tokenFirstUse.clear(); tokenFirstUse.add(id); recSec('token.use', tok.scope || 'admin', req); secNotify('token-first', 'An API token was used for the first time this session. Open the app to review it.'); } catch (_) {} }
// SEC-01b notifications (M6): a best-effort, OPT-IN heads-up for the few HIGH-stakes security events, through the SAME
// Notify path (one on/off + webhook + per-event toggle) as the other alerts. Fire-and-forget and rate-limited per KIND
// so a burst — a password spray, a flapping door — can never flood the owner's channel or add latency to the request
// it describes. Privacy-safe by construction: a fixed English sentence, never a count, address, vault name, or user
// agent (and Notify scrubs the body again). A muted or still-cooling kind does not even read settings.
const SEC_NOTIFY_WINDOW_MS = 15 * 60 * 1000; // at most one of each kind per 15 minutes
const secNotifyLast = new Map(); // kind -> last-sent monotonic ms; bounded by the FIXED set of kinds here, never input
function secNotify(kind, message) {
	try {
		const now = SdNotify.monoMs();
		const prev = secNotifyLast.get(kind);
		if (prev != null && (now - prev) < SEC_NOTIFY_WINDOW_MS) return; // inside this kind's cool-down
		secNotifyLast.set(kind, now);
		const Notify = require('../notify/Notify');
		Vault.getSettings().then((s) => Notify.emit({ type: 'security-alert', message: message }, s)).catch(() => {});
	} catch (_) {}
}
// Sign-in signal state (in memory, bounded). A SUCCESSFUL sign-in from an off-box IP tag not seen this process is a
// "new device" heads-up; a run of FAILURES crossing the threshold inside one window is a "possible spray" heads-up.
// The tag set is hard-bounded; the fail counter is a single rolling window reset on any success.
const seenLoginTags = new Set();
let loginFailCount = 0, loginFailWindowStart = 0;
const LOGIN_FAIL_ALERT_AT = 5;
function bumpLoginFail() { try { const now = SdNotify.monoMs(); if (!loginFailWindowStart || (now - loginFailWindowStart) > SEC_NOTIFY_WINDOW_MS) { loginFailWindowStart = now; loginFailCount = 0; } loginFailCount++; return loginFailCount >= LOGIN_FAIL_ALERT_AT; } catch (_) { return false; } }
// Map a serve's bind to the event vocabulary and emit serve.start/stop AND the matching exposure.open/close — but only
// when the serve is genuinely reachable off-box (lan/wan/relay/onion). A loopback-bound serve is neither a network
// serve nor an exposure, so it emits nothing: the timeline never fills with local-only noise.
function recServe(bind, start, opts) {
	try {
		const b = String(bind || '');
		if (b !== 'lan' && b !== 'wan' && b !== 'relay' && b !== 'onion') return;
		recSec(start ? 'serve.start' : 'serve.stop', b);
		recSec(start ? 'exposure.open' : 'exposure.close', b === 'relay' ? 'relay' : (b === 'onion' ? 'onion' : 'bind'));
		// SEC-01b: an onion serve ALSO emits the granular onion.start/stop, carrying the one bit worth surfacing for a
		// Tor service — whether its address is stable (reusable across sessions) or ephemeral (fresh each time).
		if (b === 'onion') recSec(start ? 'onion.start' : 'onion.stop', (opts && opts.stableOnion) ? 'stable' : 'ephemeral');
	} catch (_) {}
}
// SEC-02: throttles, one per process, in memory only. loginThrottle is a global sliding window of FAILED logins
// (anti-spray across rotating IPs); apiBudget is a per-source token bucket charged by route cost (anti-amplification).
// Both are applied only on an EXPOSED bind — the loopback owner is never slowed or budget-limited (the CLI bypass).
const loginThrottle = new Throttle.GlobalLoginThrottle();
const apiBudget = new Throttle.BudgetRegistry();
const servedVaults = new Map(); // vaultPath -> { handle, url, user, pass, bind, startedAt }

// A single machine-wide relay hub the user can run from the app (the CLI `vdisk relay` is the headless equivalent).
// One module-level instance; starting again while it runs returns the running one rather than binding the ports twice.
// The invite code is built by the browser from the host + this token, so it updates live as the host is edited.
let relayHub = null; // { hub, controlPort, portRange:[lo,hi], token, startedAt }
function relayHubInfo() {
	if (!relayHub) return { running: false };
	return { running: true, controlPort: relayHub.controlPort, portRange: relayHub.portRange, token: relayHub.token, startedAt: relayHub.startedAt };
}
const startingServe = new Map(); // vaultPath -> in-flight start promise (coalesces concurrent serve-start)
const serveProgress = new Map(); // vaultPath -> { at, message, percent } — live "what's happening" while a serve is starting, polled by the UI
const STORE_PROGRESS_KEY = '\u0000store'; // the storage node is a singleton (no vault path), so its start-up progress is keyed by a fixed sentinel that can never collide with a real resolved path
let storeStarting = false; // true while the storage node is starting, so its dialog poll knows to keep watching
const startAborters = new Map(); // vaultPath -> AbortController, so a serve-start in flight can be canceled (kills the managed Tor mid-bootstrap, tears down any partial serve)
const canceledStarts = new Set(); // vaultPaths whose start was canceled — checked after the serve resolves so a start that finished despite the cancel is torn down, never left serving
let storeAborter = null; // the storage node's in-flight start controller (singleton)
let canceledStore = false; // the storage node's start was canceled — checked after it resolves so a raced-past start is torn down
async function startServing(vaultPath, { bind, useRelay, readOnly, singleHop, stableOnion } = {}) {
	const key = path.resolve(vaultPath);
	if (servedVaults.has(key)) return servingInfo(servedVaults.get(key)); // already serving
	// A start for this vault may already be in flight (a double-click or a disconnect-and-retry). Join
	// that one instead of spawning a second supervised serve + relay registration that would be orphaned
	// (only one handle can land in servedVaults).
	if (startingServe.has(key)) return startingServe.get(key);
	const label = path.basename(vaultPath);
	// Surface the supervisor's lifecycle events (which are otherwise logged nowhere): note a restart
	// and, on a permanent give-up, flag the entry as failed so the UI stops reporting it as reachable.
	const onEvent = (ev) => {
		try {
			if (!ev || !ev.type) return;
			if (ev.type === 'gaveup') { Common.warn('Stopped serving "' + label + '": the node could not be kept running after repeated restarts. Start it again once the cause is fixed.'); stopServing(key).catch(() => {}); } // tear the entry down (stops the relay registration and worker pool, not just a status flag) so nothing keeps reconnecting to a dead local port, and a later re-serve starts cleanly
			else if (ev.type === 'down') Common.warn('Served node "' + label + '" went down; attempting to restart it.');
			else if (ev.type === 'progress' && ev.message) serveProgress.set(key, { at: Date.now(), message: String(ev.message).slice(0, 200), percent: (typeof ev.percent === 'number' ? ev.percent : null) }); // live start-up status for the UI poll (see /api/serve-progress)
		} catch (_) {}
	};
	const aborter = new AbortController(); startAborters.set(key, aborter);
	const p = (async () => {
		const relay = useRelay ? await Vault.relayForServe() : null;
		if (useRelay && !relay) throw new Error('Set up a relay first — enter the hub address and token.');
		// "lan" is a direct, same-network serve (binds all interfaces, TLS, self-announcing). "wan" is the same plus a
		// best-effort router port map (NAT-PMP/PCP), so it is also reachable over the internet when the router allows.
		const isLan = !relay && bind === 'lan';
		const isWan = !relay && bind === 'wan';
		// "onion" publishes an ephemeral onion through a running Tor and serves on loopback behind it — an anonymizing
		// overlay reach with no exposed IP or forwarded port. Mutually exclusive with lan/wan/relay.
		const isOnion = !relay && !isLan && !isWan && bind === 'onion';
		const handle = await Vault.serveVault(vaultPath, { bind: (relay || isLan || isWan || isOnion) ? undefined : bind, lan: isLan, wan: isWan, onion: isOnion, singleHop: isOnion && !!singleHop, stableOnion: isOnion && !!stableOnion, relay, readOnly: readOnly || undefined, onEvent, signal: aborter.signal });
		// Canceled while it was coming up but it finished anyway (raced past the abort): tear it down so a canceled
		// start never leaves a node quietly serving.
		if (canceledStarts.has(key)) { try { await handle.stop(); } catch (_) {} throw Object.assign(new Error('Canceled'), { code: 'CANCELED' }); }
		const entry = { handle, url: handle.url, user: handle.user, pass: handle.pass, ca: handle.ca || null, secure: !!handle.secure, wan: !!handle.wan, onion: handle.onion || null, onionAuth: handle.onionAuth || null, singleHop: !!handle.singleHop, stableOnion: !!handle.stableOnion, cand: handle.candidates || [], sig: handle.sig || null, bind: relay ? 'relay' : (isLan ? 'lan' : (isWan ? 'wan' : (isOnion ? 'onion' : (bind || '127.0.0.1')))), startedAt: new Date().toISOString() };
		servedVaults.set(key, entry);
		recServe(entry.bind, true, { stableOnion: entry.stableOnion }); // SEC-01b: a reachable serve is an exposure worth surfacing (loopback serves emit nothing); an onion serve also emits onion.start
		return servingInfo(entry);
	})();
	startingServe.set(key, p);
	try { return await p; } finally { startingServe.delete(key); serveProgress.delete(key); startAborters.delete(key); canceledStarts.delete(key); } // the start settled — drop its transient state
}
async function stopServing(vaultPath) {
	const key = path.resolve(vaultPath);
	const entry = servedVaults.get(key);
	if (!entry) return { ok: true };
	servedVaults.delete(key);
	recServe(entry.bind, false, { stableOnion: entry.stableOnion }); // SEC-01b: the matching exposure.close / serve.stop (and onion.stop for a Tor serve)
	try { await entry.handle.stop(); } catch (_) {}
	return { ok: true };
}
function servingInfo(e) {
	if (!e) return { serving: false };
	// For a relay OR a LAN serve, include a one-paste connection code (address + login + pinned cert) for the other
	// machine. The peer that pastes it discovers this node directly on the LAN afterwards (matched by that cert).
	const code = (e.bind === 'relay' || e.bind === 'lan' || e.bind === 'wan' || e.bind === 'onion') ? Vault.makePeerCode({ url: e.url, user: e.user, pass: e.pass, ca: e.ca, cand: e.cand, sig: e.sig || undefined, oca: e.onionAuth || undefined }) : null;
	return { serving: true, failed: !!e.failed, url: e.url, user: e.user, pass: e.pass, bind: e.bind, secure: e.secure, wan: !!e.wan, onion: e.onion || null, singleHop: !!e.singleHop, stableOnion: !!e.stableOnion, code, startedAt: e.startedAt };
}
async function stopAllServing() { const all = [...servedVaults.values()]; servedVaults.clear(); for (const e of all) { recServe(e.bind, false, { stableOnion: e.stableOnion }); try { await e.handle.stop(); } catch (_) {} } }

// The storage-node role: this machine offers space for OTHER people's vaults (zero-knowledge — only ciphertext lands
// here, in per-client slots, and nothing is ever adopted). One module-level serve, like the relay hub; starting again
// while it runs returns the running one. Enabled from the machine itself (loopback), and torn down on shutdown/lock/travel.
let storeServe = null; // { handle, bind, startedAt }
async function startStoreServing({ bind, useRelay } = {}) {
	if (storeServe) return storeNodeStatus();
	const relay = useRelay ? await Vault.relayForServe() : null;
	if (useRelay && !relay) throw new Error('Set up a relay first — enter the hub address and token — so people can reach your storage node from anywhere.');
	const isLan = !relay && bind === 'lan';
	const isWan = !relay && bind === 'wan';
	// Record the same step-by-step progress the vault serve does (see serveDirTransport's prog()), so the storage-node
	// dialog can SHOW what is happening while it starts instead of a frozen "starting…". Keyed by the store sentinel.
	const onEvent = (ev) => { try { if (ev && ev.type === 'progress' && ev.message) serveProgress.set(STORE_PROGRESS_KEY, { at: Date.now(), message: String(ev.message).slice(0, 200), percent: (typeof ev.percent === 'number' ? ev.percent : null) }); } catch (_) {} };
	const aborter = new AbortController(); storeAborter = aborter; canceledStore = false;
	storeStarting = true;
	try {
		const handle = await Vault.serveStore({ bind: (relay || isLan || isWan) ? undefined : bind, lan: isLan, wan: isWan, relay, onEvent, signal: aborter.signal });
		if (canceledStore) { try { await handle.stop(); } catch (_) {} throw Object.assign(new Error('Canceled'), { code: 'CANCELED' }); } // canceled but finished anyway — tear it down
		storeServe = { handle: handle, bind: relay ? 'relay' : (isLan ? 'lan' : (isWan ? 'wan' : (bind || '127.0.0.1'))), startedAt: new Date().toISOString() };
		recServe(storeServe.bind, true); // SEC-01b: the storage node is a reachable serve too
		return storeNodeStatus();
	} finally { storeStarting = false; serveProgress.delete(STORE_PROGRESS_KEY); storeAborter = null; canceledStore = false; } // the start settled — drop its transient state
}
async function stopStoreServing() { if (storeServe) { const e = storeServe; storeServe = null; recServe(e.bind, false, { stableOnion: e.stableOnion }); try { await e.handle.stop(); } catch (_) {} } return { serving: false }; }
async function storeNodeStatus() {
	const usage = await Vault.storeUsage().catch(() => ({ slots: 0, bytes: 0 }));
	const quotaMb = Number((await Vault.getSettings().catch(() => ({}))).storeQuotaMB) || 0;
	const base = { slots: usage.slots, bytes: usage.bytes, quotaMB: quotaMb };
	if (!storeServe) return { serving: false, ...base };
	return { serving: true, bind: storeServe.bind, secure: !!storeServe.handle.secure, startedAt: storeServe.startedAt, ...base };
}

async function start(port = Common.DEFAULT_UI_PORT, { bind, allowIp, denyIp, readyToken, shellToken } = {}) {
	// Resolve the bind address and the login requirement up front, before any side effects, so a
	// misconfiguration fails fast and cleanly. By default the interface binds to loopback and needs
	// no login (its long-standing single-user model). Binding anywhere else exposes it to the network
	// and therefore REQUIRES a password to have been set — and every request is served over TLS, so a
	// login never crosses the wire in the clear.
	const bindAddr = (bind && String(bind).trim()) || '127.0.0.1';
	const exposed = !isLoopbackAddr(bindAddr);
	redactErrorPaths = exposed; // on an exposed bind, keep absolute paths out of error responses sent to remote callers
	interfaceExposed = exposed; // the live listener's reachability, reported on /api/state (distinct from the start-at-login config)

	// ---- On-demand "network door" (reach THIS running instance from a phone WITHOUT start-at-login) ------------------
	// The app window serves loopback only; rather than require the OS login service, the SAME process can open ONE extra
	// HTTPS listener on 0.0.0.0 on demand, feeding the SAME Express app — so mobile pairing sessions are SHARED (a code
	// minted in the app window is valid for the phone) instead of split across two backends. "Exposed" then becomes a
	// PER-REQUEST fact: true when the whole process was started on a network bind (`exposed`, the existing service mode)
	// OR when the request arrived on that extra listener (matched by its local port). Every "refuse over the network"
	// guard reads the per-request value, carried implicitly through async handlers by AsyncLocalStorage, so a loopback
	// request from the owner is never gated while a phone's LAN request is. Cross-platform (pure Node), non-blocking,
	// OOM-safe (a single extra listener). `exposed` (process-wide) is the base; the module-level `networkDoor` holds the
	// extra listener ({ server, port, hosts } while open, else null) so buildState can report it.
	const reqCtx = new AsyncLocalStorage();
	const reqExposed = (req) => exposed || !!(networkDoor && req && req.socket && req.socket.localPort === networkDoor.port);
	const isExposed = () => { const s = reqCtx.getStore(); return s ? s.exposed : exposed; }; // per-request inside a handler; the base value outside one
	// A per-process owner-identity token, for the desktop app's "attach to the already-running instance" handshake.
	// The running loopback service writes this into its owner-only pidfile (below) and proves possession of it at
	// /__owner-check WITHOUT ever echoing it. Before showing an already-running instance in its trusted window, the
	// desktop app confirms the server actually answering the port holds this exact secret — so a stale pidfile whose
	// process id has been reused, or any other process that merely holds the port, can never be shown as the vault.
	// Loopback only (an exposed bind writes no pidfile and needs no attach handshake); high-entropy and fresh each
	// start, so it is never a long-lived on-disk secret.
	const ownerToken = exposed ? null : crypto.randomBytes(32).toString('hex');
	// On a network-exposed bind, refuse to INTRODUCE a caller-supplied outbound destination (a cloud endpoint, an
	// SFTP host, a peer address, a relay host). A request from the network could otherwise make this machine open
	// a connection to an arbitrary internal address — an SSRF / internal-port-probe lever. The operator adds these
	// from the app on THIS computer (loopback), where the caller is the machine's owner. Mirrors the attest guard,
	// which refuses a caller-supplied timestamp-authority URL on an exposed bind for the same reason.
	const refuseOutboundIfExposed = (what) => { if (isExposed()) throw new Error('Adding ' + what + ' is not allowed over a network-exposed connection, because a request from the network could make this computer connect to an arbitrary address. Add it from the app on this computer instead.'); };
	// SEC-01b: owner-only admin actions on the security timeline (clear/export/lockdown) are available ONLY from the app
	// on this computer — a network caller must never wipe the owner's live view, pull an export, or trigger a lockdown.
	// Uses the same per-request exposure signal as every other local-only gate (single source), so the network door is
	// covered too, not just a network bind.
	const refuseIfExposed = (action) => { if (isExposed()) throw new Error(action + ' is only available from the app on this computer, not over a network connection.'); };
	// Reading host files INTO a vault, or writing a rebuilt/unpacked vault OUT to a host folder, names a path on this
	// computer's own disk. Like reveal and start-at-login, those are loopback-only: a network caller must never make
	// this machine read from or write to an arbitrary location on its disk (an arbitrary-file-read or drop-file lever).
	// Refuse on an exposed bind; the owner does these from the app on this computer.
	const refuseHostFsIfExposed = (action) => { if (isExposed()) throw new Error(action + ' works only from the app on the computer running it, not over a network connection, so a remote request cannot point this computer at an arbitrary location on its disk.'); };
	// Setting up who inherits a vault, and where a recovery backstop sends its shares, is standing configuration that
	// steers a future read of the vault's contents. Unlike arming (which requires the vault's own password), these
	// setup routes take no vault credential, so a network caller holding only the web password could quietly redirect
	// the inheritance to a beneficiary or backstop they control, or silently drop the owner's grants. The owner does
	// this from the app on this computer, so refuse it on an exposed bind. Checking in and reading status stay open, so
	// the owner can still prove liveness and see the state from a phone on the same network.
	const refuseEmergencyConfigIfExposed = () => { if (isExposed()) throw new Error('Emergency access can only be set up from the app on this computer, not over a network connection.'); };
	// Copying a vault's ciphertext (with its wrapped key slots) off this machine — or serving it to the network —
	// exposes those slots to an unthrottled offline password attack, so it should be done only by someone who can
	// actually open the vault. On a network-exposed interface, require a credential that opens THIS vault first; on
	// loopback it is a no-op, since a local process already has the ciphertext on disk and the interface is
	// intentionally unauthenticated there. A missing password asks the caller for one (passwordRequired); a wrong one
	// is rejected. Verifies read access (a read-only credential is enough to copy ciphertext).
	const requireVaultReadIfExposed = async (vaultPath, password) => {
		if (!isExposed()) return;
		if (!password) throw Object.assign(new Error('This vault\'s password is required to copy or serve it over a network connection.'), { passwordRequired: true });
		await Vault.assertReadable(vaultPath, password);
	};
	// Optional network access list for an EXPOSED interface: only client addresses matching the allow list (and
	// not the deny list) may reach it, checked before auth. Parsed here so a bad rule fails fast and is reported,
	// and loopback is always exempt below so a mistake can never lock out the local user.
	const ipAllow = IpMatch.parseList(allowIp), ipDeny = IpMatch.parseList(denyIp);
	for (const bad of ipAllow.dropped.concat(ipDeny.dropped)) Common.warn('Ignoring an invalid IP access rule: "' + bad + '" (use an exact address, a CIDR range, or an IPv4 wildcard like 192.168.1.*).');
	// FAIL CLOSED on an EXPOSED interface: if the operator asked to restrict access but EVERY rule was invalid, the
	// list would be empty and the gate below would not install — silently accepting all clients, the opposite of
	// what was asked. Refuse to start instead, so a typo can never turn a requested restriction into an open
	// interface. On a loopback bind the access list is moot (the gate never installs), so a bad rule only warns.
	if (exposed && ipAllow.dropped.length && !ipAllow.list.length) throw new Error('Every --allow-ip rule was invalid, so no addresses would be allowed through. Fix the rules (an exact address, a CIDR range, or an IPv4 wildcard like 192.168.1.*) and start again — refusing to expose the interface with an access list that does not apply.');
	if (exposed && ipDeny.dropped.length && !ipDeny.list.length) throw new Error('Every --deny-ip rule was invalid, so nothing would be blocked. Fix the rules (an exact address, a CIDR range, or an IPv4 wildcard like 192.168.1.*) and start again.');
	const uiAuth = await Vault.getUiAuth();
	if (exposed && !uiAuth.enabled) {
		throw new Error('Refusing to expose the web interface on ' + bindAddr + ' without a password. Set one first with "' + Brand.cli + ' web-password", then start again. (The default loopback interface needs no password.)');
	}
	let tls = null;
	if (exposed) {
		// Reuse the same self-signed-certificate helper the relay uses (pure Node, cross-platform — no external tool).
		// It should always succeed; if it somehow cannot produce a valid certificate, refuse rather than serve a
		// password prompt over plain HTTP.
		const cert = await Cert.ensureCert(bindAddr);
		if (!cert) throw new Error('Cannot expose the web interface securely: a TLS certificate could not be created. Run the interface on loopback only, or try again.');
		tls = { key: await fsp.readFile(cert.keyFile), cert: await fsp.readFile(cert.certFile) };
	}
	const secure = !!tls;                 // TLS in effect -> the session cookie gets the Secure flag
	serverSecure = secure;                // mirror to module scope so buildState's cheap exposure tile knows the listener is HTTPS
	const authEnabled = !!uiAuth.enabled; // whether a login was set at startup (for the startup log line; the gate itself is always installed and reads the live state)
	ProcRegistry.installShutdownHandlers();
	// Watch stdin as a cross-platform dead-man's switch whenever we run as a SUPERVISED CHILD — the packaged desktop
	// shell (which also writes "quit" for a clean stop) OR any other parent that holds our stdin open and set
	// VDISK_SUPERVISED (a test harness, a future supervisor). If that parent dies by ANY means (a clean quit, a crash, a
	// SIGKILL, an interrupted test run), the OS closes our stdin and we drain, lock, and exit — so a supervised service
	// can never be orphaned, on every platform and without a PID poll or a Linux-only parent-death signal. A headless
	// service under launchd/systemd sets no flag and is unaffected; a loopback CLI run no-ops on a terminal stdin.
	if (Common.isDesktopApp() || Common.isSupervisedChild()) ProcRegistry.watchStdinForQuit();
	PerfHistory.start(); // begin sampling event-loop lag and heap use for the Performance tile (unref'd, off the hot path)
	// Push a notification when a fleet node's status changes for real (the hysteresis is inside Fleet, so a single blip
	// never alerts). The message carries only the node's own label and its new status — never a vault's contents. Reuses
	// the same Notify path as the other alerts and never throws on the poll loop.
	Fleet.setAlertHook((transitions) => {
		Vault.getSettings().then((settings) => {
			const Notify = require('../notify/Notify');
			for (const t of transitions) {
				const label = t.label || 'A node';
				const msg = t.to === 'online' ? (label + ' is back online.')
					: t.to === 'unreachable' ? (label + ' is unreachable.')
					: t.to === 'degraded' ? (label + ' reports a problem — open the app to see its health.')
					: (label + ' status changed to ' + t.to + '.');
				Notify.emit({ type: 'fleet-node', label: label, message: msg }, settings).catch(() => {});
			}
		}).catch(() => {});
	});
	Fleet.start();       // begin polling any enrolled fleet nodes in the background (unref'd, cached; page polls read the cache)
	ProcRegistry.onShutdown(async () => { try { PerfHistory.stop(); } catch (_) {} try { Fleet.stop(); } catch (_) {} });
	// The web server is long-running: a stray error in any subsystem (a background auto-sync, an
	// auto-refresh, a mirror, a notification) is logged and survived rather than taking the server
	// down or ejecting the user's mounted disks. A real stop signal still locks vaults and exits.
	ProcRegistry.beResilient();
	// Vaults opened by THIS server instance are tagged with its process id, so it
	// locks only its own on shutdown and never disturbs another running instance or
	// an independently-mounted vault.
	const owner = Vault.ownerTag(); // "ui:<pid>:<nonce>" — the nonce lets the boot-time orphan sweep tell our mounts from a recycled pid
	await Vault.touchOwnerAlive(owner); // publish our liveness heartbeat before serving (refreshed each health tick)
	// Second-instance guard: this tool's state lock is IN-PROCESS only, so two services sharing one data
	// directory can race each other's writes. The common double-start is already blocked by the port bind;
	// this catches the rarer case of a second instance on a DIFFERENT port. Warn (never block) if another live
	// instance's pid is recorded, then record ours; a clean exit removes it. Best-effort.
	const servicePidFile = path.join(Common.runDir(), 'service.pid'); // runtime state lives under data/run/ (already git-ignored), never the data/ root
	// Harden the run directory to owner-only BEFORE writing the pidfile the CLI reads to route a mount (and its
	// password) to this owner — so another local user can neither plant nor alter it. On POSIX the CLI also
	// re-checks the pidfile's ownership/perms; on Windows, where that check can't read the owner, this ACL is the
	// ONLY guard. So we only ADVERTISE the loopback url (below) when hardening verifiably succeeded — if it did
	// not (a non-NTFS data volume, say, where icacls can't apply an owner-only ACL), the pidfile carries no url,
	// the CLI treats it as "no owner", and it mounts directly instead of posting the password to a plantable file.
	let runDirHardened = false;
	try { await fsp.mkdir(Common.runDir(), { recursive: true, mode: 0o700 }); runDirHardened = await Common.hardenDir(Common.runDir()); } catch (_) {}
	if (process.platform === 'win32' && !runDirHardened) Common.warn('Could not lock the runtime directory to your account (' + Common.runDir() + '), so command-line mounts will not route through this app — they mount directly instead. This can happen on a non-NTFS (FAT/exFAT) drive.');
	try {
		const prior = await fsp.readFile(servicePidFile, 'utf8').then(JSON.parse).catch(() => null);
		const priorPid = prior && Number(prior.pid);
		if (priorPid && priorPid !== process.pid && Common.isProcessAlive(priorPid)) {
			// A live instance already owns this data directory. We are a duplicate that will fail to bind the port and
			// exit shortly, so DO NOT overwrite its pidfile: clobbering the running instance's advertised url with our
			// own url-less record (we never reach listen, so we never add the url) is exactly what made `open` stop
			// finding the live service and cold-start a fresh doomed duplicate on every launch. Leave its record intact.
			Common.warn('Another ' + Brand.name + ' service (pid ' + priorPid + ') appears to be running against this data directory. Running two at once can corrupt shared state — stop the other one.');
		} else {
			await Common.writeJsonAtomic(servicePidFile, { pid: process.pid, at: new Date().toISOString() });
		}
	} catch (_) {}
	// Stopping the server — cleanly OR by a caught crash — locks every vault it
	// opened (draining writes first) so a stopped service never leaves a vault
	// mounted and exposed.
	ProcRegistry.onShutdown(async () => {
		// Mark an INTENTIONAL shutdown and heartbeat it every second while we tear down. As long as this loop is
		// alive — even through a minutes-long drain — the marker stays fresh, so the external Guardian defers
		// instead of racing our teardown or wiping the cache mid-flush; if we truly wedge, the beat stops and the
		// Guardian proceeds. Cleared once teardown completes. (Runs before clearOwnerAlive, which makes our nonce
		// read stale.)
		const phaseHeartbeat = setInterval(() => { Phase.setPhase('stopping').catch(() => {}); }, 1000);
		if (phaseHeartbeat.unref) phaseHeartbeat.unref();
		try { await Phase.setPhase('stopping'); } catch (_) {}
		// Freeze auto-reconnect and stop the health tick FIRST, before the drain below. The tick pokes
		// reconnectDueMounts, which could otherwise re-mount a vault that dropped moments before quit (spawning a fresh
		// detached engine) AFTER unmountAll has already snapshotted its target list — leaving that mount, and its engine,
		// alive past process exit. suppressReconnects also clears any already-pending reconnect so the drain is final.
		try { Vault.suppressReconnects(5 * 60 * 1000); } catch (_) {}
		try { if (watchTimer) clearInterval(watchTimer); } catch (_) {}
		stopAllLeaseHeartbeats();
		Mobile.stopAll(); // mobile sessions are in-memory; drop them so no bearer outlives this process
		try { await closeNetworkDoor(); } catch (_) {} // close the on-demand network listener so nothing stays reachable past exit (no leaked listener)
		Vault.closeAllNotesSessions(); // and drop every mount-free notes key held in memory
		// Tell systemd this exit is INTENTIONAL: it switches from the runtime watchdog to the stop timeout,
		// so a legitimate drain-on-stop is never mistaken for a wedge and killed. No-op off systemd.
		try { stopWatchdog(); SdNotify.stopping(); } catch (_) {}
		try { await Vault.clearOwnerAlive(owner); } catch (_) {} // drop our liveness heartbeat on a clean exit
		try { const cur = await fsp.readFile(servicePidFile, 'utf8').then(JSON.parse).catch(() => null); if (cur && Number(cur.pid) === process.pid) await fsp.unlink(servicePidFile).catch(() => {}); } catch (_) {}
		await stopAllServing();
		await stopStoreServing();
		try { require('../net/Onion').stopManagedTor(); } catch (_) {} // stop our managed Tor helper too (also reaped by the process registry)
		// Use listMounts (a plain state read), not status(), so this never stats a possibly-wedged
		// mount on the exit path; presence in state means it is mounted, which is all we need here.
		const mine = (await Vault.listMounts()).some(m => m.owner === owner);
		if (mine) { Common.log('Locking open vaults before exit…'); await Vault.unmountAll({ owner, wipeCache: true }); }
		// Deliberately DON'T clear the marker here: it stays fresh (the unref'd heartbeat keeps beating) right up
		// to process exit, so the Guardian never mistakes the final instant of a clean stop for a wedge and
		// restarts it. Once the process is gone the Guardian's pid-gone path takes over, and a stale-pid marker is
		// ignored on the next start. phaseHeartbeat is unref'd, so it never keeps the process alive.
		void phaseHeartbeat;
	});
	// Launch the external guardian FIRST — before the (possibly slow) orphan reap below. If THIS process is
	// hard-killed (SIGKILL, a segfault, no chance to run any handler), the guardian notices and locks the vaults;
	// that is what makes "even on a crash it unmounts" true. Starting it first means the new process is crash-covered
	// during the reap. Supervised: the health tick re-launches it if it ever dies (see ensureGuardian / watchTick).
	guardianOwner = owner;
	ensureGuardian();
	// Backstop: lock any vaults left mounted by a PREVIOUS service instance that was hard-killed (so even its guardian
	// could not run). Only vaults whose owning instance is gone are touched. Run it in the BACKGROUND, NOT on the
	// pre-listen critical path: a drain can take minutes on a wedged or caching mount, and awaiting it here would leave
	// the interface unresponsive for that whole time. The guardian just launched covers a crash in the meantime.
	Vault.unmountOrphans({ wipeCache: true }).catch(() => {});
	// Also reap FULLY-UNTRACKED orphan mounts under our own mount root — live mounts a prior instance left with no state
	// row (an unmount that dropped the row without releasing the mount, or a crash mid-teardown), which the tracked sweep
	// above cannot see. Without this they stack (the next mount picks "Vault (2)") and degrade the host. Safe here: this
	// runs before we mount anything, so any live mount under our root belongs to a prior instance. Background, like above.
	Vault.unmountUntrackedOrphans({ wipeCache: true }).catch(() => {});
	// Periodic housekeeping so a long-running instance never accumulates stale mount logs
	// or ephemeral configs in the run folder. Unref'd so it can never keep the process
	// alive on its own.
	const sweepTimer = setInterval(() => { Vault.sweep().catch(() => {}); }, 15 * 60 * 1000);
	if (sweepTimer.unref) sweepTimer.unref();

	// Health watch: probe each mount's responsiveness (bounded, de-duplicated) so a wedged drive
	// is surfaced in the UI for one-click recovery instead of leaving the user to reboot. A drive
	// whose engine has died (a stale mount) is force-released here automatically; a drive that is
	// wedged with its engine still alive is only reported — recovery stays an explicit user action.
	const watchTimer = setInterval(() => { watchTick(); }, WATCH_TICK_MS);
	if (watchTimer.unref) watchTimer.unref();
	// Arm the systemd runtime watchdog (Linux + WatchdogSec only; a no-op everywhere else). It pings only while
	// the health tick above keeps completing, so a genuinely wedged service stops pinging and systemd restarts
	// it — belt-and-suspenders on top of crash-restart, and it can only ever RESTART, never touch vault data.
	stopWatchdog = SdNotify.startWatchdog(() => lastHealthyMono);
	// Anchor the self-check cadence to now BEFORE the immediate seed tick, so the boot self-check runs exactly
	// once — the explicit 'startup' run below — instead of the first watchTick ALSO firing a 'periodic' one
	// (which it would, since lastSelfCheckAt starts at 0). The next periodic refresh then lands 5 minutes later.
	lastSelfCheckAt = Date.now();
	// Also anchor the sleep-gap clock to now, so a slow startup (e.g. a first-run engine download that takes
	// longer than the sleep threshold between module load and here) can't make this seed tick look like a
	// wake-from-sleep and auto-lock mounts that were never actually suspended.
	lastWatchAt = Date.now();
	lastWatchMono = performance.now(); // seed both clocks together so the first real tick never reads a bogus jump
	watchTick(); // seed health immediately so the first page load already reflects reality
	const app = express();
	app.disable('x-powered-by');
	// The FIRST middleware: stamp each request with its "exposed" fact (loopback owner vs a phone on the network door) and
	// run the rest of the chain inside that AsyncLocalStorage context, so every downstream guard reads the per-request
	// value via isExposed() with no extra plumbing. Cheap and non-blocking (no I/O); run() just wraps next().
	app.use((req, res, next) => reqCtx.run({ exposed: reqExposed(req) }, next));

	// Open / close the on-demand network door: one extra HTTPS listener on 0.0.0.0, feeding this SAME app, so a phone can
	// reach this running instance without the start-at-login service. Idempotent; requires a web password (an exposed
	// interface must need a login); pure Node + the shared self-signed LAN cert, so it is cross-platform. Non-blocking.
	const DOOR_PORT = port + 1; // a dedicated port, distinct from the loopback UI port, so the two listeners never collide
	async function openNetworkDoor() {
		if (networkDoor) return networkDoor; // already open
		const a = await Vault.getUiAuth();
		if (!a.enabled) throw new Error('Set a web password first — a network-reachable interface must require a login.');
		const cert = await Cert.ensureLanCert();
		if (!cert) throw new Error('Could not create a TLS certificate for the network interface. Try again.');
		const tlsOpts = { key: await fsp.readFile(cert.keyFile), cert: await fsp.readFile(cert.certFile) };
		const s = https.createServer(tlsOpts, app);
		s.headersTimeout = 30 * 1000; s.requestTimeout = 5 * 60 * 1000; s.keepAliveTimeout = 30 * 1000; // same slow-loris caps as the main listener
		await new Promise((resolve, reject) => {
			const onErr = (e) => { s.removeListener('error', onErr); reject(new Error('Could not open the network interface on port ' + DOOR_PORT + (e && e.code === 'EADDRINUSE' ? ' — that port is already in use.' : (e && e.message ? ': ' + e.message : '.')))); };
			s.once('error', onErr);
			s.listen(DOOR_PORT, '0.0.0.0', () => { s.removeListener('error', onErr); resolve(); });
		});
		s.on('error', (e) => { try { Common.warn('[web] network-door socket error: ' + ((e && e.message) || e)); } catch (_) {} }); // crash-proof: a post-listen socket error is logged, never thrown
		networkDoor = { server: s, port: DOOR_PORT, hosts: Cert.lanIPv4s() };
		recSec('exposure.open', 'door'); // SEC-01b: the on-demand network door just opened the interface to the LAN
		secNotify('exposure', 'The app was just opened to your local network. Open it to review what is reachable.'); // M6
		Common.log(Brand.name + ' reachable on your network at https://<this computer>:' + DOOR_PORT + ' (a phone shows a one-time certificate prompt).');
		return networkDoor;
	}
	async function closeNetworkDoor() {
		const d = networkDoor; networkDoor = null;
		if (d) recSec('exposure.close', 'door'); // SEC-01b: the network door closed
		if (d && d.server) await new Promise((resolve) => { try { d.server.close(() => resolve()); } catch (_) { resolve(); } });
	}
	// Security headers on every response. The UI is fully self-hosted (its script and styles are
	// same-origin files, no inline code, no external requests), so a strict content-security policy
	// costs nothing and blocks injected or third-party script, framing (clickjacking), and MIME
	// sniffing. no-store keeps vault lists, key metadata, and paths out of the browser's disk cache.
	// Network access list (exposed interface only): reject a client whose real socket address is not allowed,
	// BEFORE anything else runs — even the login form and static assets. It keys on req.socket.remoteAddress, the
	// actual peer, never a forwarded header a client could forge (this interface is reached directly, not through
	// a trusted reverse proxy). Loopback is always exempt, so the local user is never locked out by a bad rule.
	// Installed only when exposed AND a list was given, so the default loopback interface is completely unaffected.
	if (exposed && (ipAllow.list.length || ipDeny.list.length)) {
		app.use((req, res, next) => {
			const ip = req.socket && req.socket.remoteAddress;
			const verdict = IpMatch.evaluate(ip, { allow: ipAllow.list, deny: ipDeny.list }, { allowLoopback: true });
			if (!verdict.allowed) { res.status(403).type('text/plain').end('Forbidden'); return; }
			next();
		});
		Common.log('Web interface access list active: ' + (ipAllow.list.length ? 'allow [' + ipAllow.list.join(', ') + ']' : 'allow all') + (ipDeny.list.length ? ', deny [' + ipDeny.list.join(', ') + ']' : '') + ' (loopback always allowed).');
	}
	app.use((req, res, next) => {
		res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
		res.setHeader('X-Content-Type-Options', 'nosniff');
		res.setHeader('X-Frame-Options', 'DENY');
		res.setHeader('Referrer-Policy', 'no-referrer');
		res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), usb=(), payment=()');
		res.setHeader('Cache-Control', 'no-store');
		next();
	});
	// SEC-07: behavioral anomaly scoring. On an EXPOSED bind only, and never for a loopback peer (the local owner is
	// never scored), read how each off-box source is behaving over a short window and slow or briefly block machine-speed
	// abuse — credential spraying, endpoint scanning, id enumeration, floods — that no single fixed rule would catch. It
	// complements, never replaces, the global anti-spray window and the per-source request budget below. Static assets
	// are neither scored nor enforced (a page legitimately pulls many of them). The scorer is bounded + crash-proof and
	// fails OPEN, so it can never take down the request path. Decide BEFORE handling (from the prior window); record the
	// request's own outcome on finish. Records one timeline event per escalation (not per blocked request) and a single
	// rate-limited notification. Non-blocking: a delay is a bounded timer, not a busy wait.
	const anomalyStaticPrefix = /^\/(?:css|js|fonts|shared)\//; // the app's static mounts; a page legitimately pulls many of these, so they are neither scored nor enforced
	app.use((req, res, next) => {
		try {
			if (!isExposed()) return next();
			const ip = (req.socket && req.socket.remoteAddress) || '';
			if (!ip || isLoopbackAddr(ip)) return next();
			if (anomalyStaticPrefix.test(req.path || '')) return next();
			// Record this request's outcome once it completes, for the NEXT decision (status known only at finish).
			let noted = false;
			const noteOnce = () => { if (noted) return; noted = true; try { anomaly.note(ip, { path: req.path, status: res.statusCode, authFail: res.statusCode === 401 }); } catch (_) {} };
			res.on('finish', noteOnce); res.on('close', noteOnce);
			const v = anomaly.observe(ip);
			if (v.action === 'block') {
				if (v.changed) { recSec('anomaly.block', v.reason, req); secNotify('anomaly', 'A source was just temporarily blocked for unusual activity. Open the app to review.'); }
				res.setHeader('Retry-After', '60');
				if ((req.path || '').startsWith('/api')) return res.status(429).json({ ok: false, error: 'Too many requests. Please slow down and try again shortly.' });
				return res.status(429).type('text/plain').end('Too many requests. Please slow down and try again shortly.');
			}
			if (v.action === 'delay') {
				// Record the escalation on `changed` BEFORE the delayMs gate: at a score sitting exactly on the delay
				// threshold delayMs rounds to 0, but the source has still crossed into the slowed tier (and observe has
				// already marked it), so the owner must still get the one-time timeline event + heads-up.
				if (v.changed) { recSec('anomaly.flag', v.reason, req); secNotify('anomaly', 'Unusual activity from a source is being slowed. Open the app to review.'); }
				if (v.delayMs > 0) {
					const timer = setTimeout(next, v.delayMs);
					res.on('close', () => { try { clearTimeout(timer); } catch (_) {} }); // don't fire next() after the client hangs up
					return;
				}
				return next();
			}
			return next();
		} catch (_) { return next(); } // fail OPEN — scoring must never break the request path
	});
	// Single-window coordination for the desktop shell (pre-auth, loopback only). This backend is the one authority for
	// its instance — one backend per port + data directory — so it also tracks WHICH desktop shell currently owns the
	// window. A second launch of the SAME instance then focuses that window instead of opening a duplicate, while a
	// genuinely separate instance (its own port/data-dir → its own backend) is completely independent, and a CLI/headless
	// server (not a shell) never registers at all. Ownership is a shell-generated token kept alive by a heartbeat; a
	// crashed shell's registration simply expires (TTL), so it can never block a fresh window. These routes sit OUTSIDE the
	// /api auth+CSRF guard (the shell cannot do the web login), so they carry their own two protections instead: (1) every
	// handler 404s a non-loopback peer at the socket level — a remote caller cannot reach them at all; (2) every handler
	// requires the custom `x-vaultonaut-shell` header (400 without it), which forces a CORS preflight the server never
	// answers, so a malicious local web page cannot drive them with a simple cross-origin POST (the same custom-header
	// mechanism the /api CSRF guard relies on). Even past both, the surface is only window focus/ownership — no vault data,
	// nothing persisted — and the starter shell's primaryShellToken always wins a claim, so ownership can never be stolen.
	// An attaching shell and the headless service hold tokens that differ from one another, which is why this is keyed on
	// the shell's own token, not the per-launch ready token.
	let shellWindowOwner = null;        // { token, at } of the shell that holds the window, or null for none
	let shellFocusPending = false;      // a second shell asked the current owner to raise its window
	const SHELL_WINDOW_TTL_MS = 6000;   // an owner must heartbeat within this or it is treated as gone (crashed)
	// The shell that STARTED this backend (its token, passed on spawn) is the rightful primary window and always wins a
	// claim — so a transient stall that let a second launch grab the window (e.g. sleep/resume longer than the TTL) is
	// reclaimed deterministically rather than leaving two windows. null for a headless CLI server, which has no shell.
	const primaryShellToken = shellToken || null;
	function shellOwnerLive() { return !!(shellWindowOwner && (Date.now() - shellWindowOwner.at) < SHELL_WINDOW_TTL_MS); }
	function shellTokenOf(req) { return String((req.headers && req.headers['x-vaultonaut-shell']) || ''); }
	app.post('/__shell-claim', (req, res) => {
		if (!isLoopbackAddr((req.socket && req.socket.remoteAddress) || '')) { res.status(404).end(); return; }
		const tok = shellTokenOf(req);
		if (!tok) { res.status(400).end(); return; }
		// A non-starter shell may own the window only when no live owner exists (e.g. attaching over a headless
		// service); the starter shell always wins, so a stall that briefly let a second launch take the window is
		// reclaimed here. A live DIFFERENT owner otherwise means a window already exists → this shell must not stack a
		// second (it will focus the existing one and exit instead).
		if (tok !== primaryShellToken && shellOwnerLive() && shellWindowOwner.token !== tok) { res.type('application/json').end(JSON.stringify({ claimed: false })); return; }
		shellWindowOwner = { token: tok, at: Date.now() }; // claim (or re-affirm) ownership
		res.type('application/json').end(JSON.stringify({ claimed: true }));
	});
	app.post('/__shell-heartbeat', (req, res) => {
		if (!isLoopbackAddr((req.socket && req.socket.remoteAddress) || '')) { res.status(404).end(); return; }
		const tok = shellTokenOf(req);
		if (!tok) { res.status(400).end(); return; }
		if (shellWindowOwner && shellWindowOwner.token === tok) {
			shellWindowOwner.at = Date.now();
			const focus = shellFocusPending; shellFocusPending = false; // deliver a pending focus request exactly once
			res.type('application/json').end(JSON.stringify({ owner: true, focus: focus }));
		} else {
			res.type('application/json').end(JSON.stringify({ owner: false, focus: false })); // lost ownership (expired/taken)
		}
	});
	app.post('/__shell-focus', (req, res) => {
		if (!isLoopbackAddr((req.socket && req.socket.remoteAddress) || '')) { res.status(404).end(); return; }
		if (!shellTokenOf(req)) { res.status(400).end(); return; }
		if (shellOwnerLive()) shellFocusPending = true; // only worth queueing when a window is actually there to raise
		res.type('application/json').end(JSON.stringify({ ok: true }));
	});
	app.post('/__shell-release', (req, res) => {
		if (!isLoopbackAddr((req.socket && req.socket.remoteAddress) || '')) { res.status(404).end(); return; }
		const tok = shellTokenOf(req);
		if (!tok) { res.status(400).end(); return; }
		if (shellWindowOwner && shellWindowOwner.token === tok) { shellWindowOwner = null; shellFocusPending = false; }
		res.type('application/json').end(JSON.stringify({ ok: true }));
	});

	// Desktop readiness probe (pre-auth, loopback only). The packaged desktop shell passes a per-launch random token
	// and, before it navigates the trusted window to this interface, confirms this endpoint echoes that token — proof
	// the responding server is the backend the shell just started, not some other process that happened to hold the
	// loopback port first (which the shell would otherwise show in the trusted window). The token is not a credential:
	// it grants nothing and is fresh per launch, so echoing it only proves identity. Served ONLY on loopback (keyed on
	// the real peer address, which cannot be forged) and ONLY when a token was provided, so it is inert for the
	// headless service and never reachable on a network bind.
	// Owner-identity proof (pre-auth, loopback only). The desktop app, before it SHOWS an already-running instance in
	// its trusted window, must confirm the server answering the port is genuinely this user's Vaultonaut and not some
	// other local process that holds the port (a squatter, or a stale pidfile whose process id was reused). The app
	// reads the expected token from the owner-only pidfile and sends it here; this endpoint proves possession by
	// comparing in constant time and returning only yes/no — it NEVER echoes the token, unlike /__ready (whose token
	// is not a secret). Present only on a loopback bind (an exposed bind has no ownerToken and writes no pidfile).
	if (ownerToken) {
		const ownerTokenBuf = Buffer.from(ownerToken);
		app.get('/__owner-check', (req, res) => {
			if (!isLoopbackAddr((req.socket && req.socket.remoteAddress) || '')) { res.status(404).end(); return; }
			const got = Buffer.from(String(req.headers[Common.OWNER_TOKEN_HEADER] || ''));
			// Length-check first so timingSafeEqual never throws; the token length is fixed, so this leaks nothing.
			const ok = got.length === ownerTokenBuf.length && crypto.timingSafeEqual(got, ownerTokenBuf);
			if (ok) res.type('application/json').end(JSON.stringify({ ok: true })); else res.status(404).end();
		});
	}
	if (readyToken) {
		app.get('/__ready', (req, res) => {
			if (!isLoopbackAddr((req.socket && req.socket.remoteAddress) || '')) { res.status(404).end(); return; }
			res.type('text/plain').end(String(readyToken));
		});
		// How many vaults are currently unlocked (mounted), for the desktop shell's quit confirmation: closing the
		// window locks and unmounts every open vault, so the shell asks first when at least one is open. Loopback
		// only AND gated on the same per-launch token (sent in a header, not the URL). The token is not a strong
		// secret here — /__ready hands it to any loopback caller by design — so this gate stops a casual reader, not
		// a determined local one; the value it protects is only a mount count, which a local caller could anyway
		// infer from the operating system's own mount table. Like /__ready it is pre-login and inert for the
		// headless service (installed only when a token was passed).
		app.get('/__mounted', async (req, res) => {
			if (!isLoopbackAddr((req.socket && req.socket.remoteAddress) || '')) { res.status(404).end(); return; }
			if (String(req.headers['x-vaultonaut-token'] || '') !== String(readyToken)) { res.status(404).end(); return; }
			// Reuse the same active-mounts source the interface uses, bounded so a wedged mount can never delay the
			// answer. Crucially, a timeout or error must NOT report zero: zero is a definite count the shell would act
			// on by closing WITHOUT confirming, which would silently tear down open vaults on a slow state read. So on
			// any failure send no numeric count, which the shell reads as "unknown" and confirms to be safe.
			try {
				const list = await Common.withTimeout(Vault.listMounts(), 3000);
				res.type('application/json').end(JSON.stringify({ mounted: list.length }));
			} catch (_) {
				res.type('application/json').end(JSON.stringify({ mounted: null }));
			}
		});
	}

	// ---- Monitoring endpoints: /metrics (text exposition) and /health (JSON) ----
	// Both are registered BEFORE the login gate so a scraper gets a clean 401 rather than a redirect to /login, and so a
	// custom CSRF header is not required (a plain metrics scrape cannot send one). Access rule, reusing the tools we
	// already have: a LOOPBACK caller is allowed (local scraping needs no token), with the same Host check the /api guard
	// uses to block DNS-rebinding; a REMOTE caller must present a valid API bearer token (the same tokens `vdisk
	// api-token` mints). They expose ONLY counts, ratios, and status — never a vault name, path, size, or contents — so a
	// monitoring stack learns the install's health, never what is in it. Everything read here is a cached, non-blocking
	// snapshot plus a few small settings reads; nothing heavy runs on a scrape.
	async function monitorAllowed(req, res) {
		const peer = (req.socket && req.socket.remoteAddress) || '';
		if (isLoopbackAddr(peer)) {
			const host = Common.splitHostPort(req.headers.host || '').host;
			if (!isLoopbackAddr(host) && host !== bindAddr) { res.status(403).type('text/plain').end('forbidden'); return false; }
			return true;
		}
		const bearer = /^Bearer\s+(.+)$/i.exec(req.get('Authorization') || '');
		if (bearer && await Vault.verifyApiToken(bearer[1].trim())) return true;
		res.status(401).type('text/plain').end('unauthorized');
		return false;
	}
	async function collectMetrics() {
		const health = Watchdog.snapshot() || {}; // cached per-mount health: 'healthy' | 'unresponsive' | 'dead'
		let mounted = 0, unresponsive = 0;
		for (const k of Object.keys(health)) { mounted++; if (health[k] !== 'healthy') unresponsive++; }
		const sc = SelfCheck.last() || { findings: [] };
		const v = Metrics.healthVerdict(sc.findings);
		const disks = SelfCheck.diskSnapshot() || [];
		let tight = null;
		for (const d of disks) { if (d && typeof d.pctFree === 'number' && (!tight || d.pctFree < tight.pctFree)) tight = d; }
		// Small, cached-or-cheap reads for the counts. Each is guarded so a slow read reports 0, never fails the scrape.
		const safe = async (p, dflt) => { try { return await p; } catch (_) { return dflt; } };
		const [known, peers, remotes, sftp, settings] = await Promise.all([
			safe(Vault.listKnownVaults(), []), safe(Vault.listPeers(), []), safe(Vault.listCloudRemotes(), []), safe(Vault.listSftpDests(), []), safe(Vault.getSettings(), {}),
		]);
		const scheds = (settings && settings.backupSchedules) || {};
		let scheduled = 0, failedBk = 0;
		for (const key of Object.keys(scheds)) { const s = scheds[key] || {}; if (!s.mode || s.mode === 'off') continue; scheduled++; if (typeof s.lastResult === 'string' && s.lastResult.indexOf('error') === 0) failedBk++; }
		let heap = {}; try { heap = v8.getHeapStatistics(); } catch (_) {}
		return {
			version: ReleaseIntegrity.appVersion() || '', up: 1, uptimeSeconds: Math.round(process.uptime()),
			rssBytes: (process.memoryUsage() || {}).rss || 0, heapUsedBytes: heap.used_heap_size || 0, heapLimitBytes: heap.heap_size_limit || 0,
			vaults: { total: known.length, mounted: mounted, unresponsive: unresponsive },
			selfcheck: { warn: v.warn, error: v.error, status: v.status },
			disk: tight ? { freeBytes: tight.freeBytes, freeRatio: tight.pctFree / 100 } : {},
			serving: servedVaults.size, peers: peers.length, remotes: remotes.length + sftp.length,
			backups: { scheduled: scheduled, failed: failedBk },
		};
	}
	app.get('/metrics', async (req, res) => {
		if (!(await monitorAllowed(req, res))) return;
		try { res.type('text/plain; version=0.0.4').end(Metrics.renderMetrics(await collectMetrics())); }
		catch (e) { res.status(500).type('text/plain').end('# error collecting metrics\n'); }
	});
	app.get('/health', async (req, res) => {
		if (!(await monitorAllowed(req, res))) return;
		const sc = SelfCheck.last() || { findings: [], at: null };
		const v = Metrics.healthVerdict(sc.findings);
		// 200 for ok/warn, 503 for error, so a plain HTTP health check (a container health check, an uptime monitor, an
		// orchestration liveness probe) treats a hard problem as unhealthy while a benign warning stays up. The JSON carries
		// the precise status. Findings are reported by check name and level only — never their (possibly path-bearing)
		// messages — to keep the endpoint free of identifying detail.
		res.status(v.status === 'error' ? 503 : 200).type('application/json').end(JSON.stringify({
			status: v.status, version: ReleaseIntegrity.appVersion() || null, at: sc.at || null,
			checks: sc.total || 0, warnings: v.warn, errors: v.error,
			findings: (sc.findings || []).map((f) => ({ check: f.check, level: f.level })),
		}));
	});

	// /api/note-save carries a whole secure-note item, whose plaintext cap is NotesLimits.MAX_BODY_BYTES (the same
	// constant the writer and the importer use). Size that one route's JSON ingress from it (plus headroom for the
	// JSON wrapper and escaping) so the HTTP limit can never drift below the item policy — which would make a
	// policy-valid note (for example one created through import) un-editable on the web. Every other route keeps 256kb.
	const NOTE_SAVE_BODY_LIMIT = Math.ceil(NotesLimits.MAX_BODY_BYTES * 1.5);
	const jsonSmall = express.json({ limit: '256kb' });
	const jsonNoteSave = express.json({ limit: NOTE_SAVE_BODY_LIMIT });
	app.use((req, res, next) => (req.method === 'POST' && req.path === '/api/note-save') ? next() : jsonSmall(req, res, next));
	app.use(express.urlencoded({ extended: false, limit: '16kb' })); // the login form posts a plain urlencoded body
	app.set('view engine', 'ejs');
	app.set('views', path.join(ROOT, 'public', 'views'));
	// Serve only the asset folders — never the views directory, so the raw template
	// is not fetchable. The security middleware above sets no-store for DYNAMIC responses (vault lists, paths,
	// session state). Static interface files carry no user data, so let the browser keep them and revalidate with the
	// ETag instead: a repeat page load then costs a handful of 304s rather than re-downloading the 400+ KiB client.
	// (Without this, the global no-store silently defeated the immutable font cache below too.) The filenames are not
	// content-hashed, so "no-cache" (store but always revalidate) is deliberate: an update is still picked up at once.
	const staticRevalidate = (res) => res.setHeader('Cache-Control', 'no-cache');
	// The font BINARIES have build-specific names and never change, so cache them hard. fonts.css has a fixed name, so
	// it must revalidate; an immutable year on it would keep a future font-list change from ever reaching a browser.
	const staticFont = (res, filePath) => res.setHeader('Cache-Control', /\.css$/i.test(String(filePath)) ? 'no-cache' : 'public, max-age=31536000, immutable');
	app.use('/css', express.static(path.join(ROOT, 'public', 'css'), { setHeaders: staticRevalidate }));
	// Locally-vendored web fonts (DM Sans / DM Mono), so the UI loads no font from the network and works offline.
	// Allowed before the login gate (the login page uses them).
	app.use('/fonts', express.static(path.join(ROOT, 'public', 'fonts'), { immutable: true, maxAge: '365d', setHeaders: staticFont }));
	// Serve the shared password-strength estimator (it lives in lib/ and is required by the CLI too),
	// so both surfaces score passwords with one implementation instead of a duplicated copy. Declared
	// before the static /js mount so it owns this path.
	app.get('/js/strength.js', (req, res) => { res.setHeader('Cache-Control', 'no-cache'); res.type('application/javascript').sendFile(path.join(__dirname, '..', 'crypto', 'passwordStrength.js'), { dotfiles: 'allow' }); }); // dotfiles:'allow' so serving never 404s when the install path has a dot-directory component (e.g. under ~/.local)
	app.use('/js', express.static(path.join(ROOT, 'public', 'js'), { setHeaders: staticRevalidate }));
	// Assets shared byte-for-byte between the desktop UI and the /m viewer (e.g. the typed-secret schema and the
	// theme model), served from one folder to both origins so the two clients can never drift. The /m router mounts
	// the same folder.
	app.use('/shared', express.static(path.join(ROOT, 'public', 'shared'), { setHeaders: staticRevalidate }));
	// The browser-tab icon for the desktop views, reusing the one brand icon the mobile client already ships (rather
	// than a second copy). Also answer /favicon.ico with it — some browsers hard-probe that path regardless of the
	// <link rel="icon"> tag — so no client ever logs a 404 for a missing icon.
	const sendBrandIcon = (req, res) => { res.setHeader('Cache-Control', 'public, max-age=86400'); res.type('image/svg+xml').sendFile(path.join(ROOT, 'public', 'mobile', 'icon.svg'), { dotfiles: 'allow' }); }; // dotfiles:'allow': serving must not 404 under a dot-directory install path
	app.get('/icon.svg', sendBrandIcon);
	app.get('/favicon.ico', sendBrandIcon);
	// The user guide (the project README) for the in-app Help viewer. It holds nothing secret (it is the public
	// documentation), so it is served here before the login gate and rendered client-side by the vendored markdown
	// library. One source: the same docs/README.md the project ships, so in-app Help can never drift from the docs.
	app.get('/readme.md', (req, res) => {
		// Public documentation, so it may be stored and revalidated rather than re-sent on every Help open. The ETag
		// makes an unchanged guide a 304, while a new release is picked up on the next revalidation.
		res.type('text/markdown; charset=utf-8').setHeader('Cache-Control', 'no-cache');
		res.sendFile(path.join(ROOT, '..', '..', 'docs', 'README.md'), { dotfiles: 'allow' }, (err) => { if (err && !res.headersSent) res.status(404).type('text').send('Help is unavailable.'); });
	});

	// ---- Recovery Kit view -----------------------------------------------------------------------------
	// Serve a just-generated Recovery Kit over a short-lived random token rather than the login session, so it renders
	// under its OWN kit-appropriate CSP. The kit is a self-contained page with inline styles, which the app's strict
	// style-src would strip inside an in-app frame (a srcdoc/blob frame inherits the embedder's CSP; a document loaded
	// from a real URL uses its own response CSP). This one endpoint therefore serves BOTH a normal browser window and
	// the desktop app's in-app viewer (a WebView cannot open a separate window), from one code path. The kit is held
	// in memory only and never written to disk; the token is viewable for a few minutes (long enough to print or
	// re-save more than once), then its TTL elapses and the entry is dropped. Registered BEFORE the login gate — the
	// short-lived token IS the capability, so it works even from a browser window that has no session cookie, and a
	// rebinding or unauthorized caller has no token to present.
	// Printing a Recovery Kit is a loopback/desktop feature — the kit can show a one-time recovery key. On a
	// network-exposed bind, do not serve it at all (answer 404 so the endpoint is not even confirmed), so a remote
	// caller holding a leaked token can never render it. On loopback the token is the capability, as above.
	app.get('/kit-view', (req, res, next) => { if (isExposed()) return res.status(404).end(); return kitView.handler(req, res, next); });

	// ---- Mobile access (/m) -------------------------------------------------------------------------
	// A same-origin surface a phone reaches to pull ONE vault's CIPHERTEXT and decrypt it locally in the
	// browser. Mounted BEFORE the UI login gate, but NOT an un-gated hole: its data routes carry their own
	// mandatory bearer auth (a different credential than the desktop's session cookie); the static app shell
	// it also serves is client code only. Ciphertext is safe to expose and cache; plaintext never leaves the
	// phone's memory. The router is factored into mobileRoutes.js so a test drives the exact same code.
	// `exposed` is passed as the per-request getter (not the startup boolean), so a phone's request on the network door is
	// gated exactly like a start-at-login network request, while a loopback request is not. The router accepts either form.
	app.use('/m', MobileRoutes.buildRouter({ mobileDir: path.join(ROOT, 'public', 'mobile'), sharedDir: path.join(ROOT, 'public', 'shared'), isLoopbackAddr, exposed: isExposed,
		// SEC-01b: record pairing on the timeline through the SAME guarded recorder as every other event, and send a
		// heads-up for a PHONE pairing only (a local in-app viewer is the owner's own machine — no alert).
		recordSecurity: (type, detail, req) => { recSec(type, detail, req); if (type === 'pair.ok' && detail === 'mobile') secNotify('pair', 'A phone just paired for mobile access. Open the app to review it.'); } }));

	// ---- Send links (/s) ------------------------------------------------------------------------------
	// A recipient opens /s/<id>#<key> to view ONE item shared with them. The link IS the capability, so these
	// routes sit BEFORE the login gate; the server only ever holds CIPHERTEXT (the key is in the fragment and
	// never reaches here), and each open is counted so a "view once" link opens once. The static page decrypts
	// and renders entirely in the recipient's browser. Its own CSP allows the shared schema script + Web Crypto.
	const sendDir = path.join(ROOT, 'public', 'send');
	const sendCsp = (req, res, next) => {
		res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
		res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'no-referrer'); res.setHeader('Cache-Control', 'no-store');
		next();
	};
	app.get('/s/config', sendCsp, (req, res) => res.json({ name: Brand.name }));
	app.get(/^\/s\/info\/(.+)$/, sendCsp, (req, res) => { const i = sendStore.info(req.params[0]); if (!i) return res.json({ gone: true }); res.json({ needsPassword: i.needsPassword, remaining: i.remaining, expiresAt: i.expiresAt }); });
	// Per-IP online-guessing throttle for a protected Send link, mirroring the mobile /pair gate: a wrong link
	// password backs the caller off, so obtaining the URL never allows guessing the password at network speed. The
	// link ALSO self-destructs after a small number of wrong guesses (see sendLinks), so the two bounds compound.
	const sendFails = Common.failureBackoff();
	app.post(/^\/s\/redeem\/(.+)$/, sendCsp, (req, res) => {
		const ip = (req.socket && req.socket.remoteAddress) || 'unknown';
		const nowMs = Date.now();
		// The throttle guards an EXPOSED bind (a remote recipient guessing a link password). Exempt loopback like the
		// mobile /pair gate: on the default loopback-only bind every redeemer is 127.0.0.1, so a per-IP gate would be
		// one global counter that a local owner fumbling their own link password could trip. The per-link 10-guess
		// self-destruct in the store still bounds a local link. The socket peer (not a spoofable header) is the key.
		const local = isLoopbackAddr && isLoopbackAddr(ip);
		if (!local && sendFails.blocked(ip, nowMs)) { recSec('send.fail', 'throttled', req); return res.status(429).json({ error: 'Too many attempts — wait a moment and try again.' }); }
		const r = sendStore.redeem(req.params[0], (req.body || {}).password);
		if (r.gone) { recSec('send.fail', 'expired', req); return res.status(410).json({ gone: true }); } // do NOT clear the backoff here — a self-destructed link must not hand the guesser a fresh budget for the next link
		if (r.badPassword) { if (!local) sendFails.fail(ip, nowMs); recSec('send.fail', 'bad_password', req); return res.status(401).json({ badPassword: true }); }
		if (!local) sendFails.clear(ip); // a correct open clears the backoff for this caller
		res.json({ ok: true, ciphertext: r.ciphertext, meta: r.meta, remaining: r.remaining });
	});
	app.use('/s', sendCsp, express.static(sendDir, { index: 'index.html' }));
	app.get(/^\/s(?:\/[^.]*)?$/, sendCsp, (req, res) => res.sendFile(path.join(sendDir, 'index.html'), { dotfiles: 'allow' })); // /s and /s/<id> serve the recipient shell

	// Login gate. Always installed, but it NO-OPS when no password is set — every handler re-reads the live
	// auth state (currentUiAuth), so a password ADDED while the server is running takes effect immediately, with
	// no restart, and the loopback single-user default is unchanged (the gate simply waves requests through).
	// Static assets and the login endpoints stay open so the login page can style itself; everything else needs a
	// valid signed session cookie. A page request without one is redirected to the login form; an API request
	// gets a 401 the browser turns into a redirect.
	{
		// Throttle the login: verifying a password runs a memory-hard hash (Argon2id, ~64 MiB), so an
		// unthrottled /login would be both a DoS lever and an unbounded online-guessing oracle when the
		// interface is exposed. Cap concurrent verifications and back a client off after repeated failures.
		let loginInFlight = 0;
		const LOGIN_MAX_CONCURRENT = 4;
		const loginFails = Common.failureBackoff(); // per-IP online-guessing backoff, shared with the mobile /pair gate
		const clientIp = (req) => (req.socket && req.socket.remoteAddress) || 'unknown';
		// Single-use challenges for passwordless (WebAuthn assertion) sign-in. Each rendered login page that offers a
		// key gets a fresh challenge; the authenticator signs it, and the server accepts the assertion only if it
		// issued that exact challenge and has not already consumed it. Short-lived and SIZE-CAPPED (oldest dropped when
		// full) so the map can never grow without bound — a flood of login-page loads cannot exhaust memory.
		const loginChallenges = new Map(); // base64url -> expiryMs
		const LOGIN_CHALLENGE_TTL_MS = 5 * 60 * 1000, LOGIN_CHALLENGE_MAX = 512;
		function issueLoginChallenge() {
			const now = Date.now();
			for (const [k, exp] of loginChallenges) { if (exp <= now) loginChallenges.delete(k); } // prune expired
			while (loginChallenges.size >= LOGIN_CHALLENGE_MAX) { const k = loginChallenges.keys().next().value; if (k === undefined) break; loginChallenges.delete(k); } // bound memory: drop the oldest
			const c = crypto.randomBytes(32).toString('base64url');
			loginChallenges.set(c, now + LOGIN_CHALLENGE_TTL_MS);
			return c;
		}
		function consumeLoginChallenge(c) { const key = String(c || ''); const exp = loginChallenges.get(key); if (!exp) return false; loginChallenges.delete(key); return exp > Date.now(); } // single-use
		function challengeFromClientData(b64u) { try { const o = JSON.parse(Buffer.from(String(b64u || ''), 'base64url').toString('utf8')); return (o && typeof o.challenge === 'string') ? o.challenge : null; } catch (_) { return null; } }
		const hostNoPort = (h) => { h = String(h || ''); const m = /^\[([^\]]+)\]/.exec(h); return m ? m[1] : h.replace(/:\d+$/, ''); }; // the WebAuthn RP id: host without the port (and unbracketed for an IPv6 literal), matching the browser's location.hostname
		// Render the login page with a FRESH single-use challenge whenever a passwordless key is enrolled, so the page
		// is always ready to run the assertion ceremony. One place so the GET and the error re-renders never drift.
		const renderLogin = (res, status, a, error) => { const webauthn = Vault.uiWebauthnDescriptors(a); res.status(status).render('login', { appName: Brand.name, error: error || null, webauthn, waChallenge: webauthn.length ? issueLoginChallenge() : '' }); };
		app.get('/login', async (req, res) => {
			const a = await currentUiAuth();
			if (!a.enabled) return res.redirect('/');
			if (UiAuth.sessionFromRequest(req, a.secret)) return res.redirect('/');
			// The credential descriptors and the challenge are not secret; the login page needs them to run the Touch ID
			// / security-key ceremony before the browser is signed in.
			renderLogin(res, 200, a, null);
		});
		app.post('/login', async (req, res) => {
			const a = await currentUiAuth();
			if (!a.enabled) return res.redirect('/');
			const ip = clientIp(req), now = Date.now();
			if (loginFails.blocked(ip, now)) { recSec('login.blocked', 'ip_backoff', req); return renderLogin(res, 429, a, 'Too many attempts — wait a moment and try again.'); }
			if (loginInFlight >= LOGIN_MAX_CONCURRENT) { recSec('login.blocked', 'concurrent_limit', req); return renderLogin(res, 429, a, 'The server is busy — try again in a moment.'); }
			loginInFlight++;
			// Accept the password, OR a passwordless sign-in. Passwordless is EITHER a real WebAuthn assertion (the
			// current, replay-resistant method: the authenticator signs our single-use challenge, and we verify that
			// signature against the stored public key), OR — for a credential enrolled before the assertion format — the
			// legacy PRF secret verified against its stored hash. The assertion path binds origin, RP id, and challenge,
			// so a captured value cannot be replayed.
			let ok = false;
			let method = 'password'; // for the security-event detail: 'password' | 'passkey' (set below when a passkey path is taken)
			try {
				const body = req.body || {};
				if (body.webauthnId && body.webauthnAuthData && body.webauthnClientData && body.webauthnSignature) {
					method = 'passkey';
					// INVARIANT: the challenge is read from the posted clientData, so verifyAssertion's own
					// challenge-equality check is a tautology — the REAL binding is consumeLoginChallenge() confirming
					// the server issued this exact challenge and has not used it before (single-use). Any future reuse of
					// verifyAssertion MUST keep a server-side single-use check like this, or an attacker-chosen challenge
					// would be accepted.
					const chal = challengeFromClientData(body.webauthnClientData);
					if (chal && consumeLoginChallenge(chal)) {
						ok = await Vault.verifyUiWebauthnAssertion(body.webauthnId, {
							authenticatorData: body.webauthnAuthData, clientDataJSON: body.webauthnClientData, signature: body.webauthnSignature,
							expectedChallenge: chal, expectedOrigin: (secure ? 'https' : 'http') + '://' + String(req.headers.host || ''), expectedRpId: hostNoPort(req.headers.host),
						});
					}
					// The legacy PRF secret is a REPLAYABLE bearer value (it carries no origin/challenge binding), so it is
					// accepted ONLY on the loopback default, never on a network-exposed bind — on the wire a captured value
					// would be a standing credential. An affected user still signs in with their password, and the sign-in
					// keys panel flags the legacy credential for re-enrollment to the signed-assertion method.
					if (!ok && body.webauthnSecret && !isExposed()) ok = await Vault.verifyUiWebauthn(body.webauthnSecret, body.webauthnId); // the same ceremony also carries a legacy credential's PRF secret (loopback only)
				} else if (body.webauthnSecret) {
					method = 'passkey';
					if (!isExposed()) ok = await Vault.verifyUiWebauthn(body.webauthnSecret, body.webauthnId); // legacy client / credential, no assertion fields — replayable, so loopback only (see above)
				} else {
					ok = await UiAuth.verifyPassword(body.password || '', a.password);
				}
			} finally { loginInFlight--; }
			if (!ok) {
				// A cross-site page can auto-submit this form — it is intentionally exempt from the /api custom-header gate
				// so a normal browser login works. On the LOOPBACK default that forged POST shares the user's own
				// 127.0.0.1, so counting its failure toward the per-IP lockout would let any open web page lock the user out
				// of their own UI; a genuine browser sets Sec-Fetch-Site and a page cannot forge it, so a cross-site value
				// is not counted there. That exemption is safe on loopback (no remote brute force reaches 127.0.0.1) but
				// would be a hole on an EXPOSED bind, which is exactly the online-guessing threat model: a non-browser
				// attacker could simply send `Sec-Fetch-Site: cross-site` on every guess to dodge the lockout forever. So
				// when exposed, every failed attempt counts regardless of the header; the exemption applies to loopback only.
				const sfs = String(req.get('sec-fetch-site') || '').toLowerCase();
				const crossSiteBrowser = !!(sfs && sfs !== 'same-origin' && sfs !== 'none');
				if (isExposed() || !crossSiteBrowser) loginFails.fail(ip, now);
				recSec('login.fail', method === 'passkey' ? 'bad_passkey' : 'bad_password', req);
					if (bumpLoginFail()) secNotify('login-spray', 'Several sign-in attempts have failed. If this was not you, open the app and consider locking down.'); // M6: a run of failures in one window
				// SEC-02 global anti-spray: on an EXPOSED bind, count this failure in the process-wide sliding window and,
				// once enough recent failures have accrued across ALL sources, delay the response before answering — so a
				// spray from many rotating IPs is slowed even though no single IP trips the per-IP lockout. Bounded (at most
				// a few tens of seconds) and NEVER a hard lock, and never applied on loopback, so the real owner is only
				// ever slowed while actually under attack from the network, and can always unlock locally.
				if (isExposed()) {
					loginThrottle.fail(now);
					const d = loginThrottle.delayMs(now);
					if (d > 0) { recSec('login.blocked', 'global_delay', req); try { await new Promise(r => setTimeout(r, d)); } catch (_) {} }
				}
				return renderLogin(res, 401, a, 'Sign-in failed. Check your password, or try your security key again.');
			}
			loginFails.clear(ip);
			{ const ev = recSec('login.ok', method, req); loginFailCount = 0; // a success clears the failure run
				// M6: a successful sign-in from an OFF-BOX tag not seen this process is a new-device heads-up. Loopback
				// (the owner on this computer) never notifies; the tag set is hard-bounded.
				try { const tag = ev && ev.ipTag; if (tag && tag !== 'local' && !seenLoginTags.has(tag)) { if (seenLoginTags.size >= 512) seenLoginTags.clear(); seenLoginTags.add(tag); secNotify('login-new', 'A new device just signed in over the network. If this was not you, open the app and consider locking down.'); } } catch (_) {} }
			// Issue a tracked session (SEC-03): embed a random sid in the signed cookie and register it, so the owner
			// can see this sign-in and revoke it before it expires. Registration is best-effort — a registry hiccup must
			// never block a valid login.
			const sid = UiAuth.newSid();
			try { sessionRegistry.note(sid, { ip, ua: req.get('user-agent') }); } catch (_) {}
			res.setHeader('Set-Cookie', UiAuth.setCookieHeader(UiAuth.signSession(a.secret, undefined, sid), { secure }));
			res.redirect('/');
		});
		app.use(async (req, res, next) => {
			const a = await currentUiAuth();
			if (!a.enabled) {
				// No password set. On the loopback default this is the intended single-user experience — wave requests
				// through. But when the interface is EXPOSED to the network, serving with no login would be a hole, and
				// the only way to reach this state at runtime is clearing the password while an exposed server runs
				// (startup refuses to bind exposed without one). Fail CLOSED there rather than trust that the password
				// was never cleared: refuse every request until a password is set again (done from the loopback CLI).
				if (isExposed()) {
					if (req.path.startsWith('/api')) return res.status(503).json({ ok: false, error: 'This networked interface has no web password set. Set one to use it again.' });
					return res.status(503).type('text/plain').send('This networked interface has no web password set. Set a web password (for example, "' + Brand.cli + ' web-password set" on the host) to use it again.');
				}
				return next(); // loopback with no password -> no login required (the safe single-user default)
			}
			// Exact asset prefixes (trailing slash), not startsWith('/js'), so no future route beginning with
			// those letters is accidentally exempted, and a non-normalized path can't slip past.
			if (req.path === '/login' || req.path.startsWith('/css/') || req.path.startsWith('/js/') || req.path.startsWith('/fonts/')) return next();
			const sess = UiAuth.sessionFromRequest(req, a.secret);
			if (sess) {
				// SEC-03: a session that carries a sid must still be LIVE in the registry — a revoked sid (the owner cut
				// it off, or the process restarted and forgot it) is treated as signed out even though its signature and
				// expiry are still valid, which is exactly what makes "revoke" cut off a stolen cookie before it expires.
				// A legacy cookie with NO sid predates this and is accepted until it expires (backward compatibility),
				// EXCEPT on an exposed bind, where an untracked session cannot be revoked — there, require a re-login so
				// every network-reachable session is revocable. Refresh lastSeenAt on each authenticated request.
				if (sess.sid) {
					// An EXPLICITLY revoked sid stays dead until its cookie would expire anyway — honor the revoke even on
					// the loopback default (clear the cookie, require a fresh sign-in). Without this, the re-adopt below would
					// silently resurrect a sid the owner just cut off, making "revoke this session" / "sign out my other
					// sessions" no-ops locally (SEC-03). A genuinely unknown sid after a restart is NOT tombstoned, so it
					// still re-adopts below.
					if (sessionRegistry.isRevoked(sess.sid)) { res.setHeader('Set-Cookie', UiAuth.clearCookieHeader({ secure })); return req.path.startsWith('/api') ? res.status(401).json({ ok: false, error: 'This session was signed out. Please sign in again.', login: true }) : res.redirect('/login'); }
					if (!sessionRegistry.has(sess.sid)) {
						// After a restart the registry is empty but a valid signed cookie should not force a surprise
						// logout on the loopback default; the single note() below re-adopts it so the owner keeps working and
						// it becomes revocable again. On an exposed bind we do NOT silently re-adopt (fail closed): the owner
						// re-authenticates.
						if (isExposed()) { res.setHeader('Set-Cookie', UiAuth.clearCookieHeader({ secure })); return req.path.startsWith('/api') ? res.status(401).json({ ok: false, error: 'Please sign in again.', login: true }) : res.redirect('/login'); }
					}
					try { sessionRegistry.note(sess.sid, { ip: req.socket && req.socket.remoteAddress, ua: req.get('user-agent') }); } catch (_) {}
					return next();
				}
				if (isExposed()) { res.setHeader('Set-Cookie', UiAuth.clearCookieHeader({ secure })); return req.path.startsWith('/api') ? res.status(401).json({ ok: false, error: 'Please sign in again.', login: true }) : res.redirect('/login'); }
				return next(); // legacy, loopback: accepted until it expires
			}
			// A headless / integration client can authenticate with a bearer API token instead of the browser session
			// cookie (see "vdisk api-token"). SEC-03 least privilege: the token is accepted, but on an /api path its
			// SCOPE must cover what the route requires (read < write < admin) — a leaked read-scoped token cannot write
			// or administer. A legacy token (minted before scopes) resolves to admin, so old integrations keep working.
			// On a non-/api path (e.g. loading the page shell) any valid token passes as before — the page's own API
			// calls are each scope-gated here in turn. The route name is read pre-rewrite, and RouteScopes maps the
			// /api/v1 alias to the same scope as the internal route.
			const bearer = /^Bearer\s+(.+)$/i.exec(req.get('Authorization') || '');
			if (bearer) {
				const tok = await Vault.resolveApiToken(bearer[1].trim());
				if (tok && tok.ok) {
					if (req.path.startsWith('/api')) {
						const need = RouteScopes.requiredScope(req.method, req.path);
						if (!RouteScopes.scopeAllows(tok.scope, need)) return res.status(403).json({ ok: false, error: 'This API token is scoped "' + tok.scope + '", which cannot call this endpoint (it needs "' + need + '"). Create a token with the required scope.', scope: tok.scope, need });
					}
					noteTokenUse(tok, req); // SEC-01b: first use of this token within the process (deduped) — a credential surfacing on the timeline
					return next();
				}
			}
			if (req.path.startsWith('/api')) return res.status(401).json({ ok: false, error: 'Please sign in again.', login: true });
			return res.redirect('/login');
		});
	}

	// API guard. A custom header must be present — one no cross-origin page can set without a CORS
	// preflight this server never grants — which blocks CSRF (including bodyless POSTs). On the loopback
	// default the Host must also be loopback (blocks DNS-rebinding); when the interface is deliberately
	// exposed to the network, that check is dropped and the signed session cookie above is the guard.
	app.use('/api', (req, res, next) => {
		if (!isExposed()) {
			// Host without the port, via the shared bracket-aware splitter (handles "[::1]:7420", "host:port",
			// and a bare IPv6 literal correctly — a plain split would mangle the last two).
			const host = Common.splitHostPort(req.headers.host || '').host;
			// Reuse the loopback check the exposure decision itself uses, so this covers the WHOLE 127.0.0.0/8
			// range (a bind to 127.0.0.2 etc.) and ::1/localhost consistently — the old hardcoded trio wrongly
			// 403'd a non-.1 loopback bind. Still blocks DNS-rebinding (an external hostname is neither loopback
			// nor the exact bind address). A name-based loopback alias equal to the bind address is allowed too.
			if (!isLoopbackAddr(host) && host !== bindAddr) return res.status(403).json({ ok: false, error: 'forbidden' });
		}
		if (req.get(Common.OWNER_CSRF_HEADER) !== Common.OWNER_CSRF_VALUE) return res.status(403).json({ ok: false, error: 'forbidden' });
		next();
	});

	// SEC-02 per-source request budget. ONLY on an exposed bind — the loopback owner (the desktop app's own window and
	// the local CLI) is never budget-limited, so normal local use is untouched (the generous owner/CLI path). A network
	// caller is charged by the route's cost class (read=1, write=3, heavy=10); when its refilling bucket is empty it
	// gets 429 + Retry-After instead of being allowed to make the app do expensive work in a loop (anti-amplification).
	// Keyed by peer address; the bucket map is bounded, so a spoofed-source flood cannot grow memory without bound. The
	// path may still be the /api/v1 alias here (the rewrite is below); RouteScopes maps it to the same cost.
	app.use('/api', (req, res, next) => {
		if (!isExposed()) return next();
		const cls = RouteScopes.classify(req.method, req.path);
		const cost = Throttle.routeCost(cls.name, cls.scope);
		const key = (req.socket && req.socket.remoteAddress) || 'unknown';
		const r = apiBudget.take(key, cost);
		if (!r.ok) { try { res.setHeader('Retry-After', Math.max(1, Math.ceil(r.retryAfterMs / 1000))); } catch (_) {} return res.status(429).json({ ok: false, error: 'Too many requests — slow down and try again shortly.', retryAfterMs: r.retryAfterMs }); }
		next();
	});

	// ---- Published, versioned API (/api/v1) ----
	// A third-party tool builds against /api/v1/<name>, a CURATED, STABLE subset (see lib/webserver/apiV1.js and the
	// README's "Local API" section) that serves the SAME handlers as the internal /api/<name> — the bundled UI's contract.
	// One implementation, no duplication: a v1 request is rewritten to the internal path here, AFTER the auth/CSRF guard
	// above and BEFORE the routes below, so it inherits the same authentication and the same handler. Additive within a
	// version (new endpoints/fields only); a breaking change would be a v2. The middleware is a cheap string check on
	// every request and does no I/O, so it never blocks the loop.
	const V1_ROUTES = new Set(ApiV1.V1);
	app.use((req, res, next) => {
		if (!req.path.startsWith('/api/v1/')) return next();
		const name = req.path.slice('/api/v1/'.length);
		if (!V1_ROUTES.has(name)) return res.status(404).json({ ok: false, error: 'Unknown or unversioned API endpoint — see the Local API section of the README for the /api/v1 surface.' });
		const q = req.url.indexOf('?'); // preserve any query string across the rewrite
		req.url = '/api/' + name + (q >= 0 ? req.url.slice(q) : '');
		next();
	});
	// Capability discovery: the running app version and the API versions this build serves, so a client can check what
	// it can call before relying on a v1 endpoint. Behind the same header guard as the rest of the API.
	app.get('/api/version', (req, res) => res.json({ ok: true, name: Brand.name, version: ReleaseIntegrity.appVersion(), apiVersions: ApiV1.VERSIONS, endpoints: [...V1_ROUTES].sort() }));

	// End a session: clear the cookie AND rotate the server-side signing secret, so a captured token can't
	// outlive the logout (for a single-user product, invalidating every session on sign-out is the right call).
	// Behind the API guard, so it needs the custom header (CSRF-safe).
	app.post('/api/logout', async (req, res) => { res.setHeader('Set-Cookie', UiAuth.clearCookieHeader({ secure })); try { await Vault.rotateUiSecret(); } catch (_) {} invalidateUiAuthCache(); try { sessionRegistry.clear(); } catch (_) {} res.json({ ok: true }); }); // rotating the secret kills every cookie's signature (and busts the cache so a stolen cookie can't validate for another second); also empty the session registry so the list reflects that "sign out everywhere" really cleared them

	// SEC-03: list and revoke active sign-in sessions, so a stolen cookie can be cut off before it expires. The list
	// carries no raw identifier (a short non-reversible ip tag + coarse browser family only). Revoke one (by sid) or
	// "all but this one" (pass the caller's own sid as keep). Behind the /api auth+CSRF guard; a mutating revoke is a
	// write, so the route-coverage audit classifies it as needing a write-scoped token, not a read token.
	app.post('/api/security/sessions', handle(async (req) => {
		// Flag the caller's OWN session so the UI can label it "This device" — the server is the only place that knows
		// which sid belongs to this request (the cookie is httpOnly), so this stays single-sourced here.
		let mySid = null;
		try { const s = UiAuth.sessionFromRequest(req, (await currentUiAuth()).secret); mySid = s && s.sid; } catch (_) {}
		const sessions = sessionRegistry.list().map(e => (mySid && e.sid === mySid) ? { ...e, current: true } : e);
		return { sessions: Redact.scrub(sessions) };
	}));
	app.post('/api/security/sessions/revoke', handle(async (req) => {
		const body = req.body || {};
		if (body.all) { const keep = body.keep ? String(body.keep) : (UiAuth.sessionFromRequest(req, (await currentUiAuth()).secret) || {}).sid || null; const n = sessionRegistry.revokeAllExcept(keep); recSec('session.revoke', 'all', req); return { revoked: n }; }
		const removed = sessionRegistry.revoke(String(body.sid || ''));
		if (removed) recSec('session.revoke', 'one', req);
		return { revoked: removed ? 1 : 0, removed };
	}));
	// API tokens, managed from the Security card (parity with `vdisk api-token`). ADMIN-scoped: a read/write bearer
	// token can never mint or revoke tokens (no privilege escalation). The created token's secret is returned ONCE and
	// never stored in the clear (only its hash is kept), so the client must copy it immediately.
	app.post('/api/api-tokens', handle(async () => ({ tokens: await Vault.listApiTokens() })));
	app.post('/api/api-token-create', handle(async (req) => {
		const b = req.body || {};
		const scope = b.scope ? String(b.scope).toLowerCase() : undefined;
		if (scope && Vault.API_TOKEN_SCOPES.indexOf(scope) < 0) throw new Error('Unknown scope.');
		const days = b.never ? 0 : (b.days != null && /^\d+$/.test(String(b.days)) ? parseInt(String(b.days), 10) : undefined);
		const created = await Vault.createApiToken(typeof b.label === 'string' ? b.label : undefined, { scope, days, never: !!b.never });
		recSec('token.create', (created && created.scope) || scope || 'admin', req); // detail is the SCOPE, never the token value
		return created;
	}));
	app.post('/api/api-token-revoke', handle(async (req) => { const r = await Vault.revokeApiToken(String((req.body || {}).id || '')); recSec('token.revoke', 'user', req); return r; }));
	// Passwordless sign-in (Touch ID / Windows Hello / a security key): list, enroll, and remove credentials. All
	// behind the login gate, so only a signed-in operator can manage them. Enrollment posts the PRF-derived secret
	// (the browser released it after the authenticator's user check); the server keeps only its hash.
	app.post('/api/webauthn-list', handle(async () => ({ credentials: Vault.listUiWebauthn(await currentUiAuth()) })));
	app.post('/api/webauthn-add', handle(async (req) => { const { secret, credentialId, prfSalt, publicKey, alg, label, password } = req.body || {}; const r = await Vault.addUiWebauthn({ secret, credentialId, prfSalt, publicKey, alg, label, password }); invalidateUiAuthCache(); return r; }));
	app.post('/api/webauthn-remove', handle(async (req) => { const r = await Vault.removeUiWebauthn((req.body || {}).id); invalidateUiAuthCache(); return r; }));
	app.post('/api/webauthn-remove-all', handle(async () => { const r = await Vault.removeAllUiWebauthn(); invalidateUiAuthCache(); return r; }));

	app.get('/', (req, res) => res.render('index', { appName: Brand.name, cli: Brand.cli, packExt: Brand.packExt, version: PKG.version, isMac: process.platform === 'darwin' }));
	// Focused password-manager mode. Same page, same note editor, same crypto; it renders only the unlock surface and
	// the notes dialog, with no mount or file controls. A path from `vdisk notes <vault>` may be preselected.
	app.get('/notes', (req, res) => res.render('index', { appName: Brand.name, cli: Brand.cli, packExt: Brand.packExt, version: PKG.version, isMac: process.platform === 'darwin', notesMode: true, notesVault: String(req.query.path || ''), notesText: NotesText }));

	app.get('/api/state', handle(async () => ({ state: await buildState() })));

	// ---- Security pillar (SEC-01 exposure summary, SEC-05 posture checkup) ----
	// ONE gather for BOTH routes, so the exposure summary and the posture checkup read the SAME live context and can
	// never disagree. This is ON DEMAND, not on the 5s state poll, because the per-vault share read is I/O the frequent
	// poll must never do — the Overview Security card fetches this when it is shown. Current-state only: nothing here is
	// written to disk. The per-request auth+CSRF guard above already protects every /api route; these are reads, so
	// they are also reachable with a read-scoped bearer token (see the route-coverage audit).
	async function gatherSecurityContext() {
		const serves = [];
		for (const e of servedVaults.values()) serves.push({ kind: 'vault', bind: e.onion ? 'onion' : e.bind, readOnly: !!e.readOnly });
		if (storeServe) serves.push({ kind: 'store', bind: storeServe.bind, readOnly: false });
		// Reuse the one state build for the vault list + backup config + settings (no second set of reads), then add the
		// signals the poll deliberately omits: read links (per-vault sidecar I/O), API tokens, and enrolled passkeys.
		const [state, uiAuth, tokens] = await Promise.all([buildState(), currentUiAuth(), Vault.listApiTokens().catch(() => [])]);
		const settings = await Vault.getSettings();
		const vaults = state.vaults.map(v => ({ hasBackup: !!(v.backupDest || (v.backupSchedule && v.backupSchedule.mode && v.backupSchedule.mode !== 'off')), mounted: v.mounted }));
		// Read links across every known vault, bounded and best-effort: a vault on a wedged drive, or one whose roster
		// cannot be read, contributes nothing rather than stalling or throwing. mapLimit caps the fan-out so a large
		// vault list never bursts the threadpool. Only the short opaque sid + timestamps are kept (never the label).
		let shares = [];
		try {
			const known = await Vault.listKnownVaults();
			const per = await Common.mapLimit(known, 8, async (entry) => {
				const dir = entry && entry.path ? entry.path : entry;
				if (!dir) return [];
				try { const r = await Common.withTimeout(Vault.listShares(dir), 3000); return (r && Array.isArray(r.shares)) ? r.shares : []; } catch (_) { return []; }
			});
			shares = [].concat(...per).map(s => ({ sid: s.sid, createdAt: s.createdAt, exp: s.exp, revoked: s.revoked, expired: s.expired }));
		} catch (_) { shares = []; }
		const exposureSignals = {
			exposed: interfaceExposed,
			door: networkDoor ? { open: true, port: networkDoor.port } : { open: false },
			secure: !!secure,
			authEnabled: !!(uiAuth && uiAuth.enabled),
			serves,
			relayHubRunning: !!relayHub,
			vaults,
			shares,
			tokens,
			sessions: sessionRegistry.list(),
		};
		return { exposureSignals, state, uiAuth, settings, vaults, tokens };
	}
	// SEC-16: build the host-listener view — the one place the raw socket list becomes the grouped, per-port model the
	// UI renders. ON DEMAND and bounded/crash-proof inside Listeners; a double timeout belt guarantees the request can
	// never hang even if a spawned tool misbehaves. Only the NON-loopback (attention-worthy) sockets are kept — a host's
	// many loopback listeners are the expected baseline and would only be noise — collapsed into per-port groups (IPv4/
	// IPv6 pairs merged, risk-ordered, each with its live connection count) and capped. Shared by the exposure read and
	// the lightweight live-refresh endpoint below, so the grouping/active decision lives in exactly one place.
	async function buildHostListenersView() {
		// Opt-out gate (single source for BOTH routes below): the local listener scan is ON by default but the user can
		// turn it off in Settings. When off, run nothing at all — no spawned network-enumeration command — and return an
		// `off` marker so the UI can show a discoverable note. Default ON and crash-proof: a settings read failure never
		// suppresses the feature.
		const scanOn = await Vault.getSettings().then(s => s.exposureScan !== false).catch(() => true);
		if (!scanOn) return { supported: false, off: true };
		let raw = { supported: false, listeners: [] };
		try { raw = await Common.withTimeout(Listeners.listListeners(), 12000); } catch (_) { return { supported: false, reason: 'the host listener check timed out' }; }
		if (!raw || !raw.supported) return { supported: false, reason: (raw && raw.reason) || null };
		// Show only the genuinely notable tiers (reachable off-box or link-local). Loopback is the expected baseline, and
		// 'ephemeral' (transient high-port UDP client sockets) is reclassified in Listeners so it never flickers the count
		// — but it is still disclosed as a separate tally below, so a legitimate high-port UDP service is never hidden.
		const all = Array.isArray(raw.listeners) ? raw.listeners : [];
		const notable = all.filter(l => l && (l.scope === 'network' || l.scope === 'link'));
		const allGroups = Listeners.groupListeners(notable, raw.active);
		const summary = Listeners.summarizeGroups(allGroups);
		summary.ephemeral = new Set(all.filter(l => l && l.scope === 'ephemeral').map(l => Number(l.port))).size;
		return { supported: true, summary: summary, groups: allGroups.slice(0, 300), note: raw.note || null };
	}
	app.get('/api/security/exposure', handle(async () => {
		const ctx = await gatherSecurityContext();
		// The listener check rides along with the exposure read (both answer "what is reachable right now"), never on the
		// frequent /api/state poll. Scrub the whole structure through the one shared single source before it leaves the
		// process — a backstop on top of privacy-by-construction, so no credential shape can ride out in a summary field.
		return { exposure: Redact.scrub(Exposure.build(ctx.exposureSignals)), hostListeners: Redact.scrub(await buildHostListenersView()) };
	}));
	// SEC-16 live refresh: the Security pane polls this LIGHT endpoint (listeners only — no exposure/posture rebuild)
	// every few seconds WHILE IT IS OPEN, so the connection counts update in near-real-time without the cost of the full
	// exposure read, and never on the background state poll. Same single-source builder, same scrub. Count only, never a
	// remote address — the live refresh changes the cadence, not what is collected (still strictly current-state).
	app.get('/api/security/listeners', handle(async () => {
		return { hostListeners: Redact.scrub(await buildHostListenersView()) };
	}));
	// SEC-05: the posture checkup. Assemble the deterministic scorer's inputs from the same live context + the boot
	// self-check (reused for engine currency and hard-error count — single source, no second probe). The scorer is pure;
	// the result is codes + weights + an undo value only, scrubbed as a backstop. No CVE dump, no secrets/paths/names.
	app.get('/api/security/checkup', handle(async () => {
		const ctx = await gatherSecurityContext();
		const exposure = Exposure.build(ctx.exposureSignals);
		const sc = SelfCheck.last() || { findings: [] };
		// Assemble the scorer's inputs through the one pure, unit-tested mapping (lib/ops/CheckupInputs.js). Each
		// primitive is resolved here from its own single source first — notably the auto-lock default, which stays owned
		// by Vault.effectiveAutoLockMinutes — then handed to the mapping, so there is no second source of truth and the
		// field-to-signal wiring is testable in isolation.
		const inputs = CheckupInputs.buildCheckupInputs({
			exposure,
			authEnabled: !!(ctx.uiAuth && ctx.uiAuth.enabled),
			webauthnCount: (ctx.uiAuth && Array.isArray(ctx.uiAuth.webauthn)) ? ctx.uiAuth.webauthn.length : 0,
			autoLockMinutes: Vault.effectiveAutoLockMinutes(ctx.settings),
			vaults: ctx.vaults,
			backupVerifiedCount: Object.keys((ctx.settings && ctx.settings.backupVerifiedAt) || {}).length,
			findings: sc.findings,
			tlsApplies: !!secure && interfaceExposed,
			tlsDaysToExpiry: null,
		});
		recSec('checkup.run', 'manual'); // SEC-01b: the owner ran a posture checkup (no req tag needed — an owner-authed read)
		return { checkup: Redact.scrub(Posture.score(inputs)) };
	}));
	// SEC-01b: the ephemeral this-session event ring + counters. Behind the same auth+CSRF guard as the other security
	// reads (and reachable with a read-scoped token). The snapshot is privacy-safe by construction — monotonic time
	// only, short ip tags, coarse UA families, fixed-vocabulary codes, never a raw IP/UA/path/name/secret — and is
	// scrubbed through the one shared redactor as a backstop before it leaves the process.
	app.get('/api/security/events', handle(async (req) => {
		const n = parseInt(String((req.query && req.query.limit) || ''), 10);
		const limit = Number.isFinite(n) ? Math.max(1, Math.min(n, 200)) : undefined; // clamp 1..200 (spec §6)
		return { security: Redact.scrub(securityState.snapshot({ limit })) };
	}));
	// Clear the ring + counters AND rotate the ip-tag key, so tags recorded before the clear cannot be correlated with
	// tags recorded after it. Local-only: a network caller must never wipe the owner's live view.
	app.post('/api/security/clear', handle(async () => { refuseIfExposed('Clearing the security timeline'); securityState.clear(); return { ok: true }; }));
	// One-time export of the current snapshot. The server writes NO file — it returns the payload and the browser saves
	// it — so an export stays a deliberate act by the owner that leaves no server-side trace. Local-only. The single
	// exportedAt stamp is the file's own creation moment (the one trace the owner is choosing to make); the events
	// themselves still carry only the monotonic marker, so the ring is never turned into a dated activity trail.
	app.post('/api/security/export', handle(async () => { refuseIfExposed('Exporting the security timeline'); return { export: Redact.scrub(securityState.snapshot({})), exportedAt: new Date().toISOString() }; }));
	// SEC-07: the sources the behavioral scorer is currently slowing or blocking, and why — so the owner can SEE a
	// throttle rather than only wonder why a device "feels slow", and forgive one (or all) that turns out to be their
	// own. The peer key is a raw socket address, which is exactly the kind of value the no-trace model keeps OFF the
	// timeline, so it is hashed through the SAME per-process tag as everything else before it leaves the process; the
	// reason code is resolved to a friendly phrase in the UI. Read is local-only (never expose the block list to a
	// network caller); clear is local-only too (only the owner at this computer forgives a source).
	app.get('/api/security/anomaly', handle(async () => {
		refuseIfExposed('Reviewing throttled sources');
		const rows = anomaly.list(100).map((r) => ({ id: ipHash(r.key), score: r.score, action: r.action, reason: r.reason, blocked: r.blocked }));
		return { anomaly: { sources: rows } };
	}));
	app.post('/api/security/anomaly-clear', handle(async (req) => {
		refuseIfExposed('Clearing a throttled source');
		// The owner forgives either one source (by its displayed tag) or all. A tag is one-way, so to clear by tag we
		// match it against the live sources' tags — no raw address is ever accepted from the client.
		const body = req.body || {};
		if (body.all) { anomaly.clear(); return { ok: true, cleared: 'all' }; }
		const wantTag = body.id != null ? String(body.id) : null;
		if (wantTag) for (const r of anomaly.list(4096)) { if (ipHash(r.key) === wantTag) { anomaly.clear(r.key); return { ok: true, cleared: 1 }; } }
		return { ok: true, cleared: 0 };
	}));

	app.post('/api/create', handle(async (req) => {
		const { path: p, password, level, cloud, worm } = req.body || {};
		// New vaults from the interface are OPAQUE: the folder on disk is named by the vault's own id (revealing
		// nothing), and the name the user typed is stored ENCRYPTED and cached locally, so the list shows it at once.
		// The typed basename becomes that encrypted name.
		const res = await Vault.create(p, { password, level, cloud: cloud && cloud.remoteId ? cloud : undefined, worm: worm && worm.retainDays ? worm : undefined, opaque: true }); // level = KDF cost; cloud stores on a remote backend; worm = tamper-proof Object Lock
		return { vault: res.vault, identity: res.identity };
	}));
	// Cloud storage backends for cloud-backed vaults (parallel to the SFTP off-site destinations).
	app.post('/api/cloud-remotes', handle(async () => ({ remotes: await Vault.listCloudRemotes() })));
	app.post('/api/cloud-remote', handle(async (req) => { refuseOutboundIfExposed('a cloud storage remote'); return await Vault.saveCloudRemote((req.body || {}).remote || {}); }));
	app.post('/api/cloud-remote-remove', handle(async (req) => await Vault.removeCloudRemote((req.body || {}).id)));
	// Connect a browser-OAuth account (Drive/Dropbox). Streams the consent URL for the client to open, then
	// stores the captured token. The engine opens its own loopback consent server; the client opens the URL.
	app.post('/api/cloud-connect', stream(async (req, onProgress) => {
		refuseOutboundIfExposed('a cloud account connection'); // starts an outbound OAuth flow — gate it like the other outbound routes
		const { type, label, clientId, clientSecret } = req.body || {};
		const res = await Vault.cloudAuthorize(type, { clientId, clientSecret, onUrl: (url) => {
			// The consent URL is always the engine's OWN loopback server (http(s)://127.0.0.1:<port>/auth?…), so opening
			// it is safe and same-machine. In the desktop app the WebView cannot open a real browser window with
			// window.open, so open it HERE with the same backend opener the Recovery Kit uses; the standalone/web case
			// leaves it to the client, which opens the streamed URL itself. `opened` tells the client which happened so
			// it shows "finish in your browser" rather than a dead link that would navigate the app window away.
			let opened = false;
			if (Common.isDesktopApp()) { try { opened = Common.openExternal(url); } catch (_) {} }
			try { onProgress({ url, opened, label: 'Waiting for you to authorize in the browser' }); } catch (_) {}
		} });
		return await Vault.saveCloudOAuth({ label, type, token: res.token, clientId, clientSecret });
	}));
	app.post('/api/cloud-test', handle(async (req) => { const { id, remotePath } = req.body || {}; return await Vault.testCloudRemote(id, remotePath || ''); }));
	// Test an UNSAVED remote from the entered fields, so a typo is caught before saving. Makes an outbound connection,
	// so it is gated like the other outbound routes; nothing is written to settings.
	app.post('/api/cloud-test-config', handle(async (req) => { refuseOutboundIfExposed('a cloud storage test'); return await Vault.testCloudConfig((req.body || {}).remote || {}); }));
	app.post('/api/import', handle(async (req) => {
		refuseHostFsIfExposed('Importing a folder into a new vault'); // reads caller-named host files — loopback-only
		const { path: p, password, level, sourceDir } = req.body || {};
		return await Vault.importFolder(p, { password, level, sourceDir, opaque: true }); // new interface vaults are opaque, like /api/create — the typed name is kept as the encrypted title
	}));

	app.post('/api/mount', handle(async (req) => {
		const { path: p, password, keyShares, readCap, memberKey, readOnly, workingDisk, streaming, fuseBackend, force,
			mountpoint, volname, cacheSizeMB, vfsCacheMode, cacheDir, allowOther, rememberPrefs } = req.body || {};
		// A mount point or cache folder is a caller-named host path (the mount point, and the location of the plaintext
		// VFS scratch cache). These are CLI-parity pass-throughs the browser never sends, so refuse them over a network
		// bind rather than let a remote request steer this computer's mount point or plaintext cache onto an arbitrary
		// host path. The volume label and allow-other flag are not host paths and stay allowed.
		if (isExposed() && (mountpoint || cacheDir)) throw new Error('Choosing a mount point or cache folder works only from the app on the computer running it, not over a network connection.');
		// A threshold key: reconstruct the unlock secret from k shares in memory (never written to disk).
		const secret = (Array.isArray(keyShares) && keyShares.length) ? Vault.unlockSecretFromShares(keyShares) : password;
		// The extra pass-through options (mountpoint / volname / cache-* / allow-other) let the CLI drive this
		// owner with full parity when it routes a `vdisk mount` here; the browser simply omits them. Keep
		// workingDisk/streaming as a TRUE/FALSE/absent tri-state: an ABSENT toggle (a plain CLI mount) must stay
		// undefined so Vault.mount falls back to this vault's remembered preference — coercing it to false here
		// would silently ignore that preference.
		const r = await Vault.mount(p, { password: secret, readCap: readCap || undefined, memberKey: memberKey || undefined, readOnly: !!readOnly,
			workingDisk: workingDisk === undefined ? undefined : !!workingDisk, streaming: streaming === undefined ? undefined : !!streaming,
			fuseBackend: fuseBackend === 'smb' ? 'smb' : undefined, force: !!force,
			mountpoint: mountpoint || undefined, volname: volname || undefined, cacheSizeMB: cacheSizeMB || undefined, vfsCacheMode: vfsCacheMode || undefined, cacheDir: cacheDir || undefined, allowOther: !!allowOther, owner });
		ensureGuardian(); // make sure the crash-safety guardian is alive the instant a vault opens, not up to a health-tick later
		// SEC-01b (spec §5.4): a decoy (duress) mount SUSPENDS the Security Center — no event is recorded and the pane
		// shows nothing new — so neither the duress session's activity nor the real timeline is exposed to a coercer.
		// resume() runs on the matching decoy unmount; securityState.clear() (lock-all / travel / lockdown) also resets
		// the suspended flag, so a suspend can never get stuck past an everything-locked moment.
		if (r && r.redirected) { try { securityState.suspend(); } catch (_) {} }
		if (!r.redirected) startLeaseHeartbeat(r.vault || p, !!r.readOnly); // key on the RESOLVED vault path (r.vault) so it matches stopLeaseHeartbeat — a name-mounted vault would otherwise start under a cwd-relative key and never stop, leaking a stale write-lease. Gate on the EFFECTIVE read-only state so a reader never publishes a held write lease. Skip entirely on a decoy redirect: the mounted store is the decoy, so beating the PRESENTED vault would publish a spurious lease at the real vault's mirror.
		// Remember the chosen mode as this vault's favorite. The browser sends explicit toggles and no rememberPrefs,
		// so it records as before; a plain delegated `vdisk mount` sends rememberPrefs=false, so it never overwrites
		// a remembered choice (e.g. the macOS SMB backend) with the defaults.
		if (rememberPrefs !== false) await Vault.recordMountPrefs(r.vault || p, { readOnly, workingDisk, streaming, fuseBackend }); // key on the RESOLVED path (r.vault): a first unlock may have converted a named vault to its opaque path, so `p` would write the preference under a folder that no longer exists
		return { mountpoint: r.mountpoint, mode: r.cacheMode, inRam: !!r.inRam, ramDowngraded: !!r.ramDowngraded, tamper: r.tamper || null };
	}));

	app.post('/api/unmount', handle(async (req) => {
		const { target, wipeCache, force, recover } = req.body || {}; // `recover` (implies force) is the user-confirmed last resort for a wedged drive a plain force could not release
		const r = await Vault.unmount(target, { wipeCache: wipeCache !== false, force: !!force || !!recover, recover: !!recover });
		if (r && r.vault) { stopLeaseHeartbeat(r.vault); Mobile.stopByVaultPath(r.vault); } // no longer hold this mount — stop refreshing its lease, and end any phone/in-app viewer session so locking the vault really ends access
		if (r && r.redirected) { try { securityState.resume(); } catch (_) {} } // SEC-01b: the decoy is gone — resume recording (see the suspend on a decoy mount above)
		// A clean unmount may have changed the vault — in the background, refresh its recovery data and
		// sync its mirror so both stay current. Skipped for a forced teardown (unflushed writes make
		// its state untrusted).
		if (r && r.ok && !r.forced && !r.redirected && r.vault) schedulePostUnmount(r.vault); // !r.redirected: never run the real-vault follow-up after a decoy unmount (would leak that a decoy exists)
		// Strip ONLY the sensitive field, keeping everything else. `redirected` is true only for a decoy unmount, so
		// echoing it would reveal that a decoy (hence a hidden real vault) exists, defeating deniability; it is consumed
		// server-side just above and the client never needs it. A BLACKLIST (not a whitelist) is essential here: the
		// deferred-drain path returns { ok:false, busy, flushing, error } so the client can show "still saving — wait a
		// moment" and NOT offer a force-unmount; a whitelist would drop those and make the UI offer a force that discards
		// in-progress writes. `redirected` only ever appears on the happy-path return, never on the busy/flushing returns.
		if (!r) return r;
		const { redirected, ...safe } = r; void redirected;
		return safe;
	}));

	// Cooperative stop channel. `vdisk stop` uses this to ask the running service to shut down GRACEFULLY — the same
	// drain-writes-and-lock-vaults path as a SIGTERM — over the loopback control API. It exists mainly for Windows,
	// where a headless service cannot be sent a catchable signal (a SIGTERM there is an uncatchable terminate that
	// skips the drain); on every platform it unifies the stop path so the flush always runs. Respond FIRST, then run
	// gracefulExit on the next tick so the reply reaches the caller before the process tears down. Loopback- and
	// CSRF-guarded like the rest of this API (and password-gated when network-exposed), so only the local owner can
	// trigger it. `force` is advisory only: gracefulExit drains and locks any open vault regardless, and the CLI does
	// the "refuse while vaults are open unless --force" check before calling, so the flag simply records intent.
	app.post('/api/service-stop', handle(async () => {
		setImmediate(() => { try { ProcRegistry.gracefulExit(0); } catch (_) { process.exit(0); } });
		return { stopping: true };
	}));

	// Manual self-heal override: release stale (crashed) mounts and clean up leftovers.
	app.post('/api/repair', handle(async () => { await Vault.sweep(); return { repaired: true }; }));

	// Start-at-login (autostart) control from the UI, so a user never needs the command line for it. Install adds the
	// login service AND a clickable launcher, and uninstall removes both — the same as the CLI 'autostart install'.
	// Changing it is refused over a network-exposed connection: a remote caller must never install a system login
	// service on the host. Status is a read and stays open. Both changes are confirmed in the UI before they fire.
	app.post('/api/autostart-status', handle(async () => await require('../platform/Autostart').status()));
	app.post('/api/autostart-install', handle(async (req) => {
		if (isExposed()) throw new Error('Start-at-login can only be changed from the app on this computer, not over a network connection.');
		// An optional network bind makes the auto-started interface reachable from other devices (a phone on the same
		// network). Like a live `ui --bind`, that always requires a login, so refuse until a web password is set —
		// giving the same guidance rather than installing a service that would refuse to start. A missing/loopback
		// bind keeps the this-computer-only default. Validate a real bind before writing it into the service.
		const wantBind = req.body && req.body.bind ? String(req.body.bind).trim() : null;
		const network = !!(wantBind && !isLoopbackAddr(wantBind));
		if (network) {
			if (!net.isIP(wantBind)) throw new Error('That is not a valid network address to start on.');
			if (!(await Vault.getUiAuth()).enabled) throw new Error('Set a web login password first — a network-reachable interface always requires one.');
		}
		// deferStart: this running service is registering autostart for itself, so only write the login entry — do
		// not load/reload the job now, which would disturb or replace the very process handling this request. It takes
		// effect at the next login (the app is already running this session).
		const r = await require('../platform/Autostart').install(port, { deferStart: true, bind: network ? wantBind : null });
		// A command-line install adds a clickable browser-launcher so daily use needs no terminal. The packaged
		// desktop app is ALREADY that clickable app, so adding one would put a second, conflicting icon of the same
		// name on the system — skip it here and install only the login service.
		if (!Common.isDesktopApp()) { try { await require('../platform/Shortcut').create(); } catch (_) {} } // best-effort: a launcher hiccup must not fail the login-service install
		return { ok: true, platform: r.platform, bind: r.bind || null };
	}));
	app.post('/api/autostart-uninstall', handle(async () => {
		if (isExposed()) throw new Error('Start-at-login can only be changed from the app on this computer, not over a network connection.');
		// keepRunning: removing the login entry must not stop THIS service (which is serving the request) — otherwise
		// the response never returns and the app goes down mid-toggle. It just won't start at the next login.
		await require('../platform/Autostart').uninstall({ keepRunning: true });
		try { await require('../platform/Shortcut').remove(); } catch (_) {}
		return { ok: true };
	}));
	// Set (or change) the web login password from the app, so a user can turn on network-reachable start-at-login
	// without dropping to the command line. Reachable only from the app on this computer (loopback, where the caller
	// is the owner) or from an already-authenticated exposed session — the API guard and login gate above already
	// enforce that. Setting a password rotates the signing secret, which invalidates THIS browser's session, so we
	// immediately re-issue a fresh cookie for it; otherwise the very next request would bounce to the login screen
	// mid-flow. setUiPassword enforces the minimum length.
	app.post('/api/web-password-set', handle(async (req, res) => {
		const body = req.body || {};
		// Defense in depth: when a web password is ALREADY set, require the current one to change it, so a momentarily
		// hijacked or left-open exposed session cannot lock the owner out by silently resetting the password. The
		// first-time set (no password yet — the only flow the interface uses this route for) needs no current password.
		const cur = await Vault.getUiAuth();
		if (cur.enabled && !(await UiAuth.verifyPassword(String(body.currentPassword || ''), cur.password))) {
			throw new Error('Enter your current web password to change it.');
		}
		await Vault.setUiPassword(body.password);
		invalidateUiAuthCache(); // the signing secret just rotated — drop the cache so every OTHER old cookie stops validating at once
		try { sessionRegistry.clear(); } catch (_) {} // the secret rotated: every prior session is now invalid, so forget them
		const a = await Vault.getUiAuth();
		const sid = UiAuth.newSid();
		try { sessionRegistry.note(sid, { ip: req.socket && req.socket.remoteAddress, ua: req.get('user-agent') }); } catch (_) {}
		res.setHeader('Set-Cookie', UiAuth.setCookieHeader(UiAuth.signSession(a.secret, undefined, sid), { secure }));
		return { ok: true };
	}));
	// Allow other devices on this network to reach THIS running instance — the direct way to connect a phone, WITHOUT the
	// start-at-login service. Opens one extra HTTPS listener on 0.0.0.0 in THIS process (so pairing state is shared with the
	// app window); turning it off closes it. A network-reachable interface must require a login, so enabling sets a web
	// password if none exists (and signs this app window in right away, like web-password-set). Loopback-only: a network
	// caller must never open/close the door or set the password — isExposed() is true for a request on the door or a
	// service bind, so this refuses those. Does NOT touch start-at-login (that stays a separate, optional choice for
	// persistence across reboots). Cross-platform (pure Node), non-blocking.
	app.post('/api/network-expose', handle(async (req, res) => {
		if (isExposed()) throw new Error('Network access can only be changed from the app on this computer, not over a network connection.');
		const body = req.body || {};
		if (!body.enable) { await closeNetworkDoor(); invalidateUiAuthCache(); return { ok: true, open: false }; }
		const cur = await Vault.getUiAuth();
		if (!cur.enabled) {
			const pw = String(body.password || '');
			if (!pw || pw.length < 8) throw new Error('Set a web password of at least 8 characters to allow other devices — they will need it to connect.');
			await Vault.setUiPassword(pw);
			invalidateUiAuthCache();
			try { sessionRegistry.clear(); } catch (_) {} // secret rotated on first password set — forget any prior (loopback) sessions
			const a = await Vault.getUiAuth();
			const sid = UiAuth.newSid();
			try { sessionRegistry.note(sid, { ip: req.socket && req.socket.remoteAddress, ua: req.get('user-agent') }); } catch (_) {}
			res.setHeader('Set-Cookie', UiAuth.setCookieHeader(UiAuth.signSession(a.secret, undefined, sid), { secure })); // keep this app window signed in immediately
		}
		const d = await openNetworkDoor();
		return { ok: true, open: true, port: d.port, hosts: d.hosts };
	}));
	// Remove the web login password, so the loopback interface opens without a login again (the CLI equivalent is
	// "<cli> web-password clear"). Loopback-only: a network caller can NEVER drop the interface's only login. It ALSO
	// requires the current password — so someone at a left-open, logged-in screen cannot drop the protection without
	// knowing it, matching the change flow (web-password-set). Refused while a network-reachable start-at-login is
	// installed, because that always requires a login — the service would otherwise refuse to start at the next login;
	// the message points the owner at the fix. Clearing rotates the signing secret (handled inside clearUiPassword), so
	// every existing cookie stops validating at once.
	app.post('/api/web-password-clear', handle(async (req) => {
		if (isExposed()) throw new Error('The web password can only be removed from the app on this computer, not over a network connection.');
		const cur = await Vault.getUiAuth();
		if (cur.enabled && !(await UiAuth.verifyPassword(String((req.body || {}).currentPassword || ''), cur.password))) {
			throw new Error('Enter your current web password to remove it.');
		}
		const as = await require('../platform/Autostart').status().catch(() => null);
		if (as && as.installed && as.bind && !isLoopbackAddr(as.bind)) {
			throw new Error('Start-at-login is set to be reachable from other devices, which always needs a login. Switch it to this computer only (or turn it off) before removing the web password.');
		}
		await Vault.clearUiPassword();
		invalidateUiAuthCache();
		return { ok: true };
	}));

	// Panic lock: gently unmount every vault this UI opened.
	app.post('/api/lock-all', handle(async () => { stopAllLeaseHeartbeats(); Mobile.stopAll(); await closeNetworkDoor(); await stopAllServing(); await stopStoreServing(); require('../net/Onion').stopManagedTor(); const r = await Vault.lockAll({ owner }); afterLock(r.vaults, r.redirected); try { securityState.clear(); } catch (_) {} return r; })); // stopAllServing: "Lock all" cuts ALL access, so end any active serve too, matching travel mode — a served vault must not keep serving after a lock-everything action. securityState.clear(): lock-everything resets the ephemeral timeline and rotates its ip-tag key (spec §5.3)
	// SEC-04: one-click Lockdown — contain an incident at machine speed. The CONTAINMENT superset of "lock all": it
	// additionally stops the relay hub, ROTATES the UI signing secret (which invalidates every web session cookie at
	// once), and clears the session registry — so a stolen cookie or bearer cannot outlive the lockdown. Local-only,
	// like the other owner-only admin actions. Every step is best-effort and independently guarded: one failing step
	// (a wedged serve, a slow unmount) must never abort the rest of the containment. Returns a per-step report so the
	// UI can show what was torn down. The ephemeral timeline is cleared LAST (its ip-tag key rotates too), consistent
	// with the no-trace model: after a lockdown the live view resets with everything else.
	app.post('/api/security/lockdown', handle(async (req) => {
		refuseIfExposed('Lockdown');
		recSec('lockdown', 'manual', req); // record before the clear so an opt-in notification can fire from it (M6)
		secNotify('lockdown', 'Lockdown was triggered — every vault is locked and all sharing stopped.'); // M6
		const steps = {};
		const step = async (name, fn) => { try { await fn(); steps[name] = true; } catch (_) { steps[name] = false; } };
		await step('leases', () => stopAllLeaseHeartbeats());
		await step('mobile', () => Mobile.stopAll());
		await step('door', () => closeNetworkDoor());
		await step('serves', () => stopAllServing());
		await step('store', () => stopStoreServing());
		await step('relay', () => { if (relayHub) { try { relayHub.hub.close(); } catch (_) {} relayHub = null; recSec('relay.stop', 'hub'); } });
		await step('tor', () => require('../net/Onion').stopManagedTor());
		let locked = 0;
		await step('vaults', async () => { const r = await Vault.lockAll({ owner }); afterLock(r.vaults, r.redirected); locked = (r && Array.isArray(r.vaults)) ? r.vaults.length : 0; });
		await step('sessions', async () => { await Vault.rotateUiSecret(); invalidateUiAuthCache(); sessionRegistry.clear(); }); // rotate the signing secret + empty the registry: every web session cookie dies now, not at expiry
		await step('tokens', async () => { const toks = await Vault.listApiTokens().catch(() => []); for (const t of (Array.isArray(toks) ? toks : [])) { try { await Vault.revokeApiToken(t && t.id); } catch (_) {} } }); // API bearer tokens are separate from session cookies — revoke them all so none survives the lockdown (spec SEC-04)
		try { securityState.clear(); } catch (_) {} // no-trace reset, last (also rotates the ip-tag key)
		return { ok: true, locked, steps };
	}));
	// Read or update the app-wide settings — auto-lock timeout, auto-timestamp, lock-on-sleep, the version-history
	// retention caps, and the sync bandwidth limit. Only the keys present in the body are changed.
	app.post('/api/settings', handle(async (req) => {
		const body = req.body || {};
		// Coerce a numeric setting to a non-negative integer, treating a NON-FINITE input (a crafted "Infinity"/"1e999")
		// or NaN as 0 rather than storing it. `Number(x) || 0` alone passed Infinity through (Math.floor(Infinity) is
		// Infinity), which would persist a non-finite setting; these are all "0 = off, else N" knobs, so 0 is the safe floor.
		const nonNegInt = (v) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n > 0 ? n : 0; };
		if (body.autoLockMinutes != null) await Vault.setSettings({ autoLockMinutes: nonNegInt(body.autoLockMinutes) });
		if (body.autoAttest != null) await Vault.setSettings({ autoAttest: !!body.autoAttest }); // opt-in auto-timestamping of each new baseline
		if (body.lockOnSleep != null) await Vault.setSettings({ lockOnSleep: !!body.lockOnSleep }); // lock open vaults when the machine wakes from sleep
		if (body.autoUpdateCheck != null) await Vault.setSettings({ autoUpdateCheck: !!body.autoUpdateCheck }); // opt-in periodic update check; OFF by default (it makes an outbound network request)
		if (body.keepDiagnosticLog != null) { await Vault.setSettings({ keepDiagnosticLog: !!body.keepDiagnosticLog }); Common.setDiagnosticLogging(!!body.keepDiagnosticLog); } // persistent diagnostic log files; OFF by default (no on-disk vault-activity trail); applied live so it starts/stops writing at once
		if (body.privacyScreen != null) await Vault.setSettings({ privacyScreen: !!body.privacyScreen }); // blur vault names and paths in the UI until revealed; OFF by default (display-only, for screen sharing)
		if (body.strictSecretDisplay != null) await Vault.setSettings({ strictSecretDisplay: !!body.strictSecretDisplay }); // SEC-17: also hide revealed item fields and 2FA codes from the accessibility tree; OFF by default (screen readers can read them)
		if (body.versionsKeep != null) await Vault.setSettings({ versionsKeep: nonNegInt(body.versionsKeep) }); // file version history: 0 = off, else keep N snapshots
		if (body.versionsMaxAgeDays != null) await Vault.setSettings({ versionsMaxAgeDays: nonNegInt(body.versionsMaxAgeDays) }); // optional cap: drop snapshots older than N days (0 = off)
		if (body.versionsMaxSizeMB != null) await Vault.setSettings({ versionsMaxSizeMB: nonNegInt(body.versionsMaxSizeMB) }); // optional cap: trim oldest until .versions fits N MB (0 = off)
		if (body.wedgeRestart != null) await Vault.setSettings({ wedgeRestart: !!body.wedgeRestart }); // auto-restart a WEDGED (hung) service; OFF by default — a wedged drive otherwise stays locked and secured, never restarted
		if (body.autoRecoverMount != null) await Vault.setSettings({ autoRecoverMount: !!body.autoRecoverMount }); // auto-recover a WEDGED mount in place instead of only warning; OFF by default — otherwise the wedged mount waits for a manual Force unmount
		if (body.autoReconnect != null) await Vault.setSettings({ autoReconnect: !!body.autoReconnect }); // re-mount a vault that dropped unexpectedly, from the live session; ON by default
		if (body.autoAnonymize != null) await Vault.setSettings({ autoAnonymize: !!body.autoAnonymize }); // convert an existing named vault to the opaque format on its next unlock; ON by default
		if (body.exposureScan != null) await Vault.setSettings({ exposureScan: !!body.exposureScan }); // the Security pane's local listener scan; ON by default, opt-out
		if (body.ocr != null) { await Vault.setSettings({ ocr: { enabled: !!body.ocr, lang: 'eng', engine: 'tesseract' } }); if (body.ocr) Vault.ocrPrefetch().catch(() => {}); } // turn OCR of scanned PDFs/images on or off; on enable, fetch the language file now (detached) so the first index never waits on a download
		if (body.bwlimit != null) {
			// A sync bandwidth limit passed to the engine: a plain rate ("1M") or an off-peak timetable
			// ("08:00,512k 23:00,off"). Empty or an explicit off/none/unlimited/0 clears it; otherwise VALIDATE the
			// shape (shared with the CLI) so a bad rate is rejected here with an example, not opaquely at sync time.
			const raw = String(body.bwlimit).trim();
			const bw = (raw === '' || /^(off|none|unlimited|0)$/i.test(raw)) ? '' : Common.validateBwlimit(raw);
			await Vault.setSettings({ bwlimit: bw });
		}
		if (body.p2pMode != null) { const m = String(body.p2pMode); await Vault.setSettings({ p2pMode: (m === 'relay' || m === 'direct') ? m : 'auto' }); } // how a peer is reached: Auto / Relay only / Direct only
		const s = await Vault.getSettings();
		return { settings: publicSettings(s) };
	}));

	// Critical-event notifications. Config is LOCAL-ONLY: the webhook URL can carry a token, and letting a network
	// caller read it or repoint it would leak it or hijack where a person's alerts go — so these refuse on an exposed
	// bind, like the other sensitive setup actions. Reads/writes the additive settings.notify section (an older client
	// simply ignores it).
	app.post('/api/notify-get', handle(async () => {
		if (isExposed()) throw new Error('Notification settings are available only from the app on the computer running it.');
		const Notify = require('../notify/Notify');
		const n = (await Vault.getSettings()).notify || {};
		return {
			enabled: !!n.enabled,
			webhookUrl: typeof n.webhookUrl === 'string' ? n.webhookUrl : '',
			generic: !!n.generic,
			events: (n.events && typeof n.events === 'object') ? n.events : {},
			catalog: Object.entries(Notify.EVENTS).filter(([k]) => k !== 'test').map(([type, v]) => ({ type, title: v.title, defaultOn: v.defaultOn })),
		};
	}));
	app.post('/api/notify-set', handle(async (req) => {
		if (isExposed()) throw new Error('Notifications can only be set up from the app on the computer running it, not over a network connection.');
		const Notify = require('../notify/Notify');
		const b = req.body || {};
		const url = typeof b.webhookUrl === 'string' ? b.webhookUrl.trim() : '';
		if (url && !/^https?:\/\//i.test(url)) throw new Error('A webhook URL must start with http:// or https://.');
		const events = {};
		if (b.events && typeof b.events === 'object') for (const k of Object.keys(Notify.EVENTS)) if (k in b.events) events[k] = !!b.events[k];
		await Vault.setSettings({ notify: { enabled: !!b.enabled, webhookUrl: url, generic: !!b.generic, events } });
		return { ok: true };
	}));
	app.post('/api/notify-test', handle(async (req) => {
		if (isExposed()) throw new Error('Sending a test notification is available only from the app on the computer running it.');
		const Notify = require('../notify/Notify');
		// Test the URL provided in the request (so the user can test BEFORE saving), falling back to the saved one.
		const url = (req.body && typeof req.body.webhookUrl === 'string' && req.body.webhookUrl.trim()) || Notify.configFrom(await Vault.getSettings()).webhookUrl;
		if (!url) throw new Error('Add a webhook URL first.');
		if (!/^https?:\/\//i.test(url)) throw new Error('A webhook URL must start with http:// or https://.');
		const r = await Notify.emit({ type: 'test', message: 'This is a test notification from ' + Brand.name + '. If you can see this, your webhook is working.' }, { notify: { enabled: true, webhookUrl: url, events: { test: true } } });
		if (!r.delivered) throw new Error('The test could not be delivered: ' + (r.error || 'unknown reason') + '.'); // r.error is already a safe, generic reason (status or error class) that never contains the webhook host/token
		return { ok: true };
	}));

	// Manual "check for updates": the user explicitly asks, so the outbound request is made now. Read-only and
	// best-effort — it never downloads or installs, and a failed check returns { ok:false } rather than erroring.
	// On a successful check the result is remembered so the interface can keep showing an available-update banner
	// without re-fetching, and so it reflects live against the running version (see publicSettings).
	app.post('/api/update-check', handle(async () => {
		const r = await UpdateCheck.checkForUpdate();
		if (r.ok) { try { await Vault.setSettings({ lastUpdateCheck: { at: r.checkedAt, latest: r.latest } }); } catch (_) {} }
		return r;
	}));
	// Open the releases page in the user's real browser. The desktop WebView cannot open a window, so its "Releases"
	// link would otherwise be a dead click; the web client opens the link itself and never needs this. The URL is the
	// fixed, backend-owned releases location (never a client-supplied value), and this is a this-computer-only action,
	// so a remote caller is refused — the same rule the Recovery Kit print path follows.
	app.post('/api/open-releases', handle(async () => {
		refuseHostFsIfExposed('Opening the releases page');
		// Only the desktop app needs the backend to open the real browser; a normal browser opens the link itself. Gate
		// on isDesktopApp() so the backend enforces the same contract as the other host-browser routes, rather than
		// relying on the client to only call this in the desktop app.
		if (!Common.isDesktopApp()) return { opened: false };
		const opened = Common.openExternal(UpdateCheck.RELEASES_URL);
		if (!opened) throw new Error('Could not open your browser. The releases page is at ' + UpdateCheck.RELEASES_URL + '.');
		return { opened: true };
	}));

	app.post('/api/change-password', handle(async (req) => {
		const { path: p, oldPassword, newPassword } = req.body || {};
		return await Vault.changePassword(p, { oldPassword, newPassword });
	}));

	app.post('/api/keys', handle(async (req) => await Vault.listKeys((req.body || {}).path)));
	app.post('/api/add-key', handle(async (req) => {
		const { path: p, password, newPassword, label } = req.body || {};
		return await Vault.addKey(p, { password, newPassword, label });
	}));
	app.post('/api/add-recovery', handle(async (req) => {
		const { path: p, password } = req.body || {};
		return await Vault.addRecoveryKey(p, { password });
	}));
	// Owner recovery (team vaults): split owner access across n trustees so any k of them can restore a lost owner.
	// Each route reuses the same Vault functions the CLI uses, so the GUI and CLI behave identically. The credential
	// gates each operation — setup needs the owner password, a trustee's share needs that trustee's private key, and
	// reconstruction needs a quorum of shares plus a new password (which the shares self-verify against the vault) —
	// so no extra exposed-bind gate is added beyond the credential itself, matching the other key/recovery routes.
	app.post('/api/owner-recovery-setup', handle(async (req) => {
		const { path: p, password, trustees, k } = req.body || {};
		return await Vault.setupOwnerRecovery(p, { password, trustees, k: Number(k) });
	}));
	app.post('/api/recovery-share', handle(async (req) => {
		const { path: p, key } = req.body || {};
		const share = await Vault.getRecoveryShare(p, key);
		return { share: share || null }; // null when this key holds no share for that vault (the client shows a clear "not a trustee" message)
	}));
	app.post('/api/owner-recover', handle(async (req) => {
		const { path: p, shares, newPassword, label } = req.body || {};
		return await Vault.recoverOwner(p, { shares, newPassword, label });
	}));
	// Dual-key: add a read-only password, or mint a shareable read-only capability token.
	app.post('/api/add-readonly', handle(async (req) => {
		const { path: p, password, readOnlyPassword, label } = req.body || {};
		return await Vault.addReadOnlyKey(p, { password, readOnlyPassword, label });
	}));
	app.post('/api/read-cap', handle(async (req) => {
		const { path: p, password, label, expiryDays } = req.body || {};
		return await Vault.makeReadCap(p, { password, label, expiryDays });
	}));
	// Mobile access: start a session (returns a one-time pairing code the desktop shows as a QR + code), and
	// stop/list running sessions. The heavy material never leaves through here — the phone redeems the code.
	app.post('/api/mobile-start', handle(async (req) => {
		const { path: p, password, local } = req.body || {};
		// local:true is the in-app viewer opened in this machine's own browser — an ephemeral session that leaves no
		// entry in the vault's access roster. Without it (the phone flow) the grant is recorded and revocable.
		// useMountedKey reuses the key an already-mounted vault holds (no password re-prompt); this-computer-only, so it
		// is refused on a network bind and only when no password was given (see mobilePrepare for the full rationale).
		const useMountedKey = !!local && !password && !isExposed();
		const s = await Mobile.start(p, { password, local: !!local, useMountedKey });
		const out = { sessionId: s.sessionId, code: s.code, name: s.name, expiresAt: s.expiresAt, path: '/m/' };
		// In the packaged desktop app the single WebView has no second window to open into. Show the low-residue viewer
		// IN the app window itself rather than spawning the user's external browser (which takes them out of the app);
		// the viewer's Back control (session.local) returns to the vault list. Signal the client to navigate its own
		// WebView. Gated on the desktop app and a loopback bind, so a remote caller can never repoint this; a plain
		// browser (or an exposed bind) omits the flag and opens the viewer in its own new tab as before.
		if (local && Common.isDesktopApp() && !isExposed()) out.inApp = true;
		// Hand the client a phone-reachable address when one exists, because the client's OWN origin is not: the desktop
		// WebView loads over localhost. Two sources, same shape — (1) the on-demand NETWORK DOOR, when open: the phone must
		// use the door's dedicated HTTPS port, so return that port with the LAN hosts; (2) the start-at-login network bind
		// (`exposed`): a wildcard bind (0.0.0.0 / ::) includes loopback, so return the non-internal IPv4s (a specific bind,
		// only that one). Both use Cert.lanIPv4s — the SAME addresses in the serve cert's SANs, so the phone's pinned-cert
		// check matches. A loopback-only interface returns nothing here and the client keeps its this-computer-only guidance.
		// `hosts` is ranked (physical Wi-Fi/Ethernet first, VM/VPN/container addresses after). `hostDetails` carries the
		// interface names for the dialog's address chooser, so a multi-homed machine is not a guess. Both come from the
		// same Cert/LanAddresses source the certificate SANs use.
		const detailsFor = (hosts) => { const all = Cert.lanAddressDetails(); return hosts.map(h => all.find(d => d.address === h) || { address: h, iface: '' }); };
		if (networkDoor) {
			out.hosts = networkDoor.hosts; out.port = networkDoor.port; // the phone reaches the door, not the loopback UI port
			out.hostDetails = detailsFor(out.hosts);
		} else if (exposed) {
			const wildcard = bindAddr === '0.0.0.0' || bindAddr === '::' || bindAddr === '::0';
			out.hosts = wildcard ? Cert.lanIPv4s() : [bindAddr];
			out.hostDetails = detailsFor(out.hosts);
		}
		return out;
	}));
	app.post('/api/mobile-stop', handle(async (req) => ({ stopped: Mobile.stop((req.body || {}).sessionId) })));
	app.post('/api/mobile-sessions', handle(async () => ({ sessions: Mobile.listSessions() })));
	// Emergency / inheritance dead-man's switch.
	app.post('/api/emergency-status', handle(async () => await Vault.emergencyStatus()));
	app.post('/api/emergency-keypair', handle(async () => Vault.emergencyKeypair()));
	app.post('/api/emergency-enroll', handle(async (req) => { refuseEmergencyConfigIfExposed(); const { contactPubKey, contactLabel, inactivityDays, graceDays } = req.body || {}; return await Vault.emergencyEnroll({ contactPubKey, contactLabel, inactivityDays, graceDays }); }));
	app.post('/api/emergency-add-contact', handle(async (req) => { refuseEmergencyConfigIfExposed(); const { label, pubKey } = req.body || {}; return await Vault.emergencyAddContact({ label, pubKey }); }));
	app.post('/api/emergency-remove-contact', handle(async (req) => { refuseEmergencyConfigIfExposed(); return await Vault.emergencyRemoveContact((req.body || {}).contactId); }));
	app.post('/api/emergency-arm', handle(async (req) => {
		const { path: p, password, contactId, mode, dateMs } = req.body || {};
		// Validate a scheduled-unlock date here too, not only in the browser: a direct API call must never create a
		// past-dated (already-openable) grant. The library accepts any instant (its tests seal to a past round); the
		// user-facing edges — this route and the CLI — are what enforce "a real future moment."
		if ((mode === 'date' || mode === 'both') && !(Number.isFinite(Number(dateMs)) && Number(dateMs) > Date.now())) throw new Error('The unlock date must be a valid time in the future.');
		return await Vault.emergencyArm(p, { password, contactId, mode, dateMs });
	}));
	app.post('/api/emergency-backstop-set', handle(async (req) => { refuseEmergencyConfigIfExposed(); const { trustees, k } = req.body || {}; return await Vault.emergencySetBackstop({ trustees, k }); }));
	app.post('/api/emergency-backstop-clear', handle(async () => { refuseEmergencyConfigIfExposed(); return await Vault.emergencyClearBackstop(); }));
	app.post('/api/emergency-checkin', handle(async () => await Vault.emergencyCheckIn()));
	app.post('/api/emergency-disarm', handle(async () => { refuseEmergencyConfigIfExposed(); return await Vault.emergencyDisarm(); }));
	// Travel mode: hide all vaults (and stop mobile/serve sessions) under a travel password, and restore them.
	app.post('/api/travel-status', handle(async () => Vault.travelStatus()));
	app.post('/api/travel-start', handle(async (req) => { stopAllLeaseHeartbeats(); Mobile.stopAll(); await closeNetworkDoor(); await stopAllServing(); await stopStoreServing(); require('../net/Onion').stopManagedTor(); const r = await Vault.travelEnable({ travelPassword: (req.body || {}).password, owner }); try { securityState.clear(); } catch (_) {} return r; })); // travel = leaving: reset the ephemeral timeline and rotate its ip-tag key (spec §5.3)
	app.post('/api/travel-restore', handle(async (req) => await Vault.travelRestore({ travelPassword: (req.body || {}).password })));
	// Team / multi-user vaults: enable, list members, add, remove. member-remove HARD (rotate) streams progress.
	app.post('/api/team-enable', handle(async (req) => { const { path: p, password } = req.body || {}; return await Vault.enableTeam(p, { password }); }));
	app.post('/api/members', handle(async (req) => await Vault.listMembers((req.body || {}).path)));
	app.post('/api/member-add', handle(async (req) => { const { path: p, password, memberPub, role, label } = req.body || {}; return await Vault.addMember(p, { password, memberPub, role, label }); }));
	app.post('/api/member-remove', stream(async (req, onProgress) => { const { path: p, password, memberId, rotate } = req.body || {}; return await Vault.removeMember(p, { password, memberId, rotate: rotate !== false, onProgress }); }));
	app.post('/api/member-owner', handle(async (req) => { const { path: p, password, memberId, owner } = req.body || {}; return await Vault.setMemberOwner(p, { password, memberId, owner: !!owner }); }));
	// Rotate the owner key — the true revocation after demoting/removing an owner. An owner authenticates with a password or a member key.
	app.post('/api/rotate-owner-key', handle(async (req) => { const { path: p, password, memberKey } = req.body || {}; return await Vault.rotateOwnerKey(p, { password, memberKey }); }));
	app.post('/api/member-add-device', handle(async (req) => { const { path: p, password, memberId, devicePub, label } = req.body || {}; return await Vault.addDevice(p, { password, memberId, devicePub, label }); }));
	app.post('/api/member-remove-device', stream(async (req, onProgress) => { const { path: p, password, slotId, rotate } = req.body || {}; return await Vault.removeDevice(p, { password, slotId, rotate: rotate !== false, onProgress }); }));

	// The signed roster of who has access, and revoking a share.
	app.post('/api/shares', handle(async (req) => await Vault.listShares((req.body || {}).path)));
	app.post('/api/revoke-share', handle(async (req) => { const { path: p, password, sid } = req.body || {}; return await Vault.revokeShare(p, { password, sid }); }));
	app.post('/api/prune-shares', handle(async (req) => { const { path: p, password } = req.body || {}; return await Vault.pruneShares(p, { password }); }));
	// Rotate keys + re-encrypt the whole vault (true revocation). Streams progress; it can run for a while.
	app.post('/api/rotate', stream(async (req, onProgress) => { const { path: p, password, reason } = req.body || {}; return await Vault.rotate(p, { password, reason: reason || 'manual rotation', onProgress }); }));
	app.post('/api/remove-key', handle(async (req) => {
		const { path: p, password, slotId } = req.body || {};
		return await Vault.removeKey(p, { password, slotId });
	}));
	app.post('/api/add-device-key', handle(async (req) => {
		const { path: p, password, deviceKey, webauthn, label } = req.body || {};
		return await Vault.addDeviceKey(p, { password, deviceKey, webauthn, label });
	}));
	app.post('/api/add-keyfile', handle(async (req) => {
		// The browser hashes the chosen file locally and sends only its digest — the file never leaves
		// the user's machine, and the server stores just a slot plus a non-secret name hint.
		const { path: p, password, keyfileDigest, keyfileName } = req.body || {};
		return await Vault.addKeyfile(p, { password, keyfileDigest, keyfileName });
	}));

	app.post('/api/snapshot', handle(async (req) => {
		const { path: p, password, force } = req.body || {};
		return await Vault.snapshot(p, { password, force: !!force });
	}));
	app.post('/api/audit', handle(async (req) => {
		const { path: p, password } = req.body || {};
		return await Vault.audit(p, { password });
	}));
	app.post('/api/seal', handle(async (req) => {
		const { path: p, password, accept } = req.body || {};
		return await Vault.seal(p, { password, accept });
	}));
	app.post('/api/unseal', handle(async (req) => {
		const { path: p, password } = req.body || {};
		return await Vault.unseal(p, { password });
	}));
	app.post('/api/tamper-log', handle(async (req) => await Vault.tamperLog((req.body || {}).path)));

	// Self-healing (no password — parity is over the ciphertext; the vault must be unmounted).
	// protect and check-and-repair stream live progress so a long run always visibly shows it working.
	app.post('/api/protect', stream(async (req, onProgress) => {
		const { path: p, tier, thorough } = req.body || {};
		return await Vault.protect(p, { tier, thorough: !!thorough, onProgress });
	}));
	// One "Check & repair" pass: verify, then repair only if there is damage — both reported live.
	app.post('/api/heal', stream(async (req, onProgress) => {
		const p = (req.body || {}).path;
		const allowUnverified = !!(req.body || {}).allowUnverified; // the user's explicit "repair anyway" choice (unverified signature)
		const force = !!(req.body || {}).force; // the user's explicit "repair the same-size changes anyway" choice
		const verify = await Vault.verifyRecovery(p, { onProgress });
		if (!verify.protected || verify.clean) return { verify, heal: null };
		// Do not repair from recovery data whose signature is present but invalid (a possibly-forged index):
		// surface the refusal so the UI can explain it and offer an explicit override, instead of letting heal throw.
		if (verify.authenticity && verify.authenticity.state === 'tampered' && !allowUnverified) return { verify, heal: null, refused: 'authenticity' };
		// preserveInPlaceEdits: never silently revert a same-size change (indistinguishable from a same-length edit
		// without the key) — leave it and report it; the caller can pass force to repair it as genuine bit-rot.
		const heal = await Vault.heal(p, { allowUnverified, force, preserveInPlaceEdits: true, onProgress });
		return { verify, heal };
	}));
	app.post('/api/unprotect', handle(async (req) => { const { path: p, password } = req.body || {}; return await Vault.unprotect(p, { password }); })); // removing recovery data needs the vault's read-write password (verified in unprotect), so a visible path alone can't strip a vault's self-healing

	// Tier-1 mirror: two-way, zero-knowledge sync of a vault's ciphertext to a folder or SFTP target.
	app.post('/api/mirror-set', handle(async (req) => { const { path: p, dest, password } = req.body || {}; await requireVaultReadIfExposed(p, password); return await Vault.setMirrorDest(p, dest); }));
	app.post('/api/mirror-sync', stream(async (req, onProgress) => { const { path: p, prime, password } = req.body || {}; await requireVaultReadIfExposed(p, password); return await oncePerVault(mirroringNow, p, 'mirror sync', () => Vault.syncMirror(p, { prime: !!prime, onProgress })); }));
	app.post('/api/mirror-remove', handle(async (req) => await Vault.removeMirror((req.body || {}).path)));

	// Act as a server: serve a vault's ciphertext so another machine can mirror to it (Tier 2 node).
	app.post('/api/serve-start', handle(async (req) => {
		const { path: p, bind, relayHost, relayToken, password, singleHop, stableOnion } = req.body || {};
		await requireVaultReadIfExposed(p, password); // serving publishes the vault's ciphertext to the network — prove you can open it first
		const useRelay = bind === 'relay';
		if (relayHost) refuseOutboundIfExposed('a relay host'); // a caller-supplied relay is an outbound target too
		if (useRelay && relayHost) await Vault.setRelay({ host: relayHost, token: relayToken }); // remember it
		return await startServing(p, { bind, useRelay, singleHop: !!singleHop, stableOnion: !!stableOnion }); // singleHop/stableOnion only take effect for an onion serve (see startServing)
	}));
	app.post('/api/serve-stop', handle(async (req) => await stopServing((req.body || {}).path)));
	// Live start-up status: the UI polls this while a serve-start is in flight so every serve mode SHOWS what is
	// happening (preparing the connection, Tor bootstrap percent, opening a router port, registering with the hub…)
	// instead of a frozen "starting…". Read-only — it just reads the in-memory progress map — and reveals nothing
	// beyond the step wording, so it needs no extra outbound/exposure guard past the shared /api auth gate.
	app.post('/api/serve-progress', handle(async (req) => {
		const b = req.body || {};
		// The storage node is a singleton (no vault path): its dialog polls with { store: true }.
		if (b.store) { const pr = serveProgress.get(STORE_PROGRESS_KEY); return { starting: storeStarting, progress: pr ? { message: pr.message, percent: pr.percent } : null }; }
		const key = path.resolve(String(b.path || ''));
		const pr = serveProgress.get(key);
		return { starting: startingServe.has(key), progress: pr ? { message: pr.message, percent: pr.percent } : null };
	}));
	// Cancel an in-flight serve-start (or stop one that already finished): aborts the managed Tor bootstrap and tears
	// down any partial serve, so closing the dialog can never leave a node quietly starting or serving in the
	// background. Idempotent — canceling when nothing is starting is a harmless no-op.
	app.post('/api/serve-cancel', handle(async (req) => {
		const b = req.body || {};
		if (b.store) {
			// Check the LIVE node first: a start can finish (storeServe set) while its dialog is still "starting" and its
			// aborter is not yet cleared (storeNodeStatus() awaits real I/O before the start's finally runs). Aborting then
			// is a no-op — the node is already up — and would leave it serving while telling the client the start was
			// canceled. Stopping the live node instead honors the cancel. During the bootstrap (no live node yet) fall
			// through to abort the in-flight start.
			if (storeServe) { await stopStoreServing(); return { canceled: true, stopped: true }; }
			if (storeAborter) { canceledStore = true; try { storeAborter.abort(); } catch (_) {} return { canceled: true }; }
			return { canceled: false };
		}
		const key = path.resolve(String(b.path || ''));
		// Same ordering as the store branch: if the serve already landed, stop it (honors the cancel); otherwise abort the
		// in-flight start (canceledStarts also tears down a start that races past the abort — see startServing).
		if (servedVaults.has(key)) { await stopServing(key); return { canceled: true, stopped: true }; }
		const ab = startAborters.get(key);
		if (ab) { canceledStarts.add(key); try { ab.abort(); } catch (_) {} return { canceled: true }; }
		return { canceled: false };
	}));
	// Can onion serve mode be offered? Yes when a Tor is already running OR this platform can download one automatically
	// (a first onion use then fetches a verified Tor once, like the storage engine). Hidden only on an unsupported
	// platform with no running Tor. `downloads` tells the UI a first use may fetch Tor.
	app.post('/api/tor-available', handle(async () => { const running = await require('../net/Onion').torAvailable(); const canDownload = !!require('../platform/TorSetup').torSuffix(); return { available: running || canDownload, downloads: !running && canDownload }; }));
	// Read or set the GLOBAL Tor bridge setting (for reaching Tor from a network that blocks it). A read returns the
	// current mode and the built-in modes this install can offer (from the bundle's pt_config). Setting it restarts any
	// managed Tor so the new bridge config takes effect at once; a config-changing route, so refuse it on an exposed bind.
	app.post('/api/tor-bridges', handle(async (req) => {
		const b = req.body || {};
		if (b.set) {
			refuseOutboundIfExposed('a Tor bridge'); // a bridge line is an outbound target the operator sets from this machine
			// The new bridge config takes effect the next time a managed Tor starts with nothing published — the managed
			// Tor is NOT killed here, so changing the bridge can never drop a live onion serve out from under it.
			return await Vault.setTorBridges({ mode: b.mode, lines: b.lines });
		}
		let modes = []; try { const cfg = await require('../platform/TorSetup').readPtConfig(); modes = cfg ? Object.keys(cfg.bridges || {}) : []; } catch (_) {}
		return { ...(await Vault.getTorBridges()), builtIn: modes };
	}));
	// Run a relay hub on THIS machine (the effortless, no-CLI path). Guarded to the local machine — a relay binds public
	// ports, so it is set up from the machine itself, never over a network-exposed UI. The token is generated strong;
	// the browser builds the one-paste invite code from the host + this token. Non-blocking: runHub returns as soon as
	// the listeners are bound. Starting while already running just returns the running hub.
	app.post('/api/relay-hub-start', handle(async () => {
		refuseOutboundIfExposed('a relay hub');
		if (relayHub) return relayHubInfo();
		const Relay = require('../net/Relay');
		const token = Relay.nodeId() + Relay.nodeId(); // 20 hex chars — comfortably above the minimum, and never shown on any command line
		const controlPort = Common.DEFAULT_RELAY_PORT;
		const portRange = [...Common.DEFAULT_RELAY_DATA_PORT_RANGE];
		const hub = Relay.runHub({ controlPort, token, portRange, onLog: () => {} });
		relayHub = { hub, controlPort, portRange, token, startedAt: Date.now() };
		recSec('relay.start', 'hub'); // SEC-01b: a relay hub is running on this machine
		return relayHubInfo();
	}));
	app.post('/api/relay-hub-stop', handle(async () => { if (relayHub) { try { relayHub.hub.close(); } catch (_) {} relayHub = null; recSec('relay.stop', 'hub'); } return { running: false }; }));

	// ---- Storage-node role: offer this machine as zero-knowledge off-site storage for other people's vaults ----
	// Enabling the role, minting an invite, and managing slots are loopback-only setup actions (like the relay hub) —
	// they bind listeners / mint credentials, so they must be done from the machine itself, never steered over the
	// network. Status and slot listing are plain reads. Only ciphertext ever lands here and nothing is ever adopted.
	app.post('/api/store-serve-start', handle(async (req) => {
		refuseOutboundIfExposed('a storage node');
		const b = req.body || {};
		if (b.relayHost) { refuseOutboundIfExposed('a relay host'); await Vault.setRelay({ host: b.relayHost, token: b.relayToken }); }
		return await startStoreServing({ bind: b.bind, useRelay: b.bind === 'relay' });
	}));
	app.post('/api/store-serve-stop', handle(async () => await stopStoreServing()));
	app.post('/api/store-status', handle(async () => await storeNodeStatus()));
	app.post('/api/store-invite', handle(async (req) => {
		refuseOutboundIfExposed('a storage node');
		if (!storeServe) throw new Error('Start the storage node first, then invite someone.');
		return await Vault.storeInvite(storeServe.handle, (req.body || {}).label);
	}));
	app.post('/api/store-slots', handle(async () => ({ slots: await Vault.listStoreSlots() })));
	app.post('/api/store-slot-remove', handle(async (req) => await Vault.removeStoreSlot((req.body || {}).slot)));
	app.post('/api/store-quota', handle(async (req) => { const mb = Math.max(0, Math.floor(Number((req.body || {}).quotaMB) || 0)); await Vault.setSettings({ storeQuotaMB: mb }); return { quotaMB: mb }; }));
	app.post('/api/relay-hub-status', handle(async () => {
		// The status carries the hub token (the invite-code secret). The hub can only be started or stopped from
		// loopback (relay-hub-start/stop are refuseOutbound-gated), so a network caller has no need for the raw token
		// here; withhold it on an exposed bind (report only that one is set) so an authenticated remote caller cannot
		// read the secret and hand out relay access. Loopback is unaffected.
		const info = relayHubInfo();
		if (isExposed() && info.token != null) { delete info.token; info.hasToken = true; }
		return info;
	}));
	app.post('/api/serve-info', handle(async (req) => {
		// Returns the served vault's login, password, and one-paste connection code. On an exposed bind require the
		// vault's own password (as serve-start does) so a caller holding only the web-login session cannot read the
		// credentials of a vault the owner is serving. Loopback keeps its passwordless single-user behavior.
		const b = req.body || {};
		await requireVaultReadIfExposed(b.path || '', b.password);
		return servingInfo(servedVaults.get(path.resolve(b.path || '')));
	}));
	// Receive (pull) a vault from another node by its connect code — the destination side of "move a vault to another
	// node". The code is minted by the source node's read-only serve; this node copies the ENCRYPTED store across,
	// verifies it is complete, and adopts it into the default vault home. Only ciphertext moves: the same password
	// opens the vault here, since the master key derives from the password plus the salt in the copied manifest.
	// refuseOutboundIfExposed: a receive makes an OUTBOUND connection to the source, which a network-exposed instance
	// must never be coerced into (mirrors serve-start's outbound guards).
	app.post('/api/receive-vault', handle(async (req) => {
		refuseOutboundIfExposed('receiving a vault');
		const b = req.body || {};
		if (!b.code) throw new Error('A connect code is required to receive a vault.');
		// The vault lands in the default vault home; receiveVault sanitizes the name, defaults it, and keeps it unique.
		return await Vault.receiveVaultFromCode(b.code, { toRoot: Vault.vaultsDir(), name: b.name });
	}));
	// Serve a vault read-only for a fleet MOVE and return a one-paste connect code the destination node pulls from. The
	// vault password authorizes it (requireVaultReadIfExposed) exactly as serve-start does — publishing a vault's
	// ciphertext must prove you can open it first — so a caller holding only node control cannot exfiltrate ciphertext
	// without the password. Read-only and same-network (LAN, TLS-pinned): only encrypted, opaque data is ever served.
	app.post('/api/serve-for-move', handle(async (req) => {
		const b = req.body || {};
		await requireVaultReadIfExposed(b.path || '', b.password);
		const info = await startServing(b.path, { bind: 'lan', readOnly: true });
		if (!info || !info.code) throw new Error('Could not start serving the vault for the move — the two machines must be on the same network for a move.');
		return { ok: true, code: info.code };
	}));
	app.post('/api/relay-config', handle(async () => await Vault.getRelay()));
	app.post('/api/fingerprint', handle(async (req) => await Vault.fingerprint((req.body || {}).path)));
	// Build a printable Recovery Kit (identity + fingerprint + restore steps, and — unless addKey is false — a freshly
	// generated recovery key). The kit HTML (which may hold the one-time key) is NOT returned in this JSON; it is held
	// in memory and served at /kit-view over a short-lived token (viewable for a few minutes so it can be printed or
	// re-saved). That keeps the key off disk AND out of the JSON/network response, and lets the kit render under its
	// own CSP in a browser window or the in-app viewer.
	app.post('/api/recovery-kit', handle(async (req) => {
		const { path: p, password, addKey } = req.body || {};
		const r = await Vault.recoveryKit(p, { password, addKey: addKey !== false });
		// The kit's VALUES go to the client so it can show the kit natively IN the app window (reliable in every
		// WebView, and it keeps the feel uniform). The full PRINTABLE kit is held in memory and served only at
		// /kit-view, so printing (the one thing a WebView cannot do in place) can open in a real browser on demand.
		const token = kitView.stash(r.html);
		return { token, addKey: addKey !== false, identity: r.identity, fingerprint: r.fingerprint, recoveryKey: r.recoveryKey || null, desktop: Common.isDesktopApp() };
	}));
	// Open the printable kit in the user's REAL default browser — the only reliable way to print or save it as a PDF
	// from the desktop app, whose WebView has no working print (a known Tauri/WKWebView/WebKitGTK limitation). The
	// client sends the token it already holds; we only ever open OUR OWN live /kit-view URL for a token that is still
	// stashed, so this can never be turned into opening an arbitrary address. On the web this route is unused (the
	// browser opens the URL itself); it is safe there regardless because it opens only a validated same-machine URL.
	app.post('/api/recovery-kit-open', handle(async (req) => {
		// Opening the host's real browser is a this-computer-only action, like reveal and start-at-login: a network
		// caller must never make the machine running the service spawn a browser. It is only meaningful for the
		// loopback desktop app anyway (the web client opens the URL itself).
		refuseHostFsIfExposed('Printing the Recovery Kit');
		const token = String((req.body && req.body.token) || '');
		if (!kitView.has(token)) throw new Error('This Recovery Kit is no longer available to print. Create it again, then print it.');
		// The web client opens /kit-view itself; only the desktop WebView needs the backend to open the browser. Gate on
		// isDesktopApp() so this cannot spawn a host browser in standalone (matches open-releases and mobile-start).
		if (!Common.isDesktopApp()) return { opened: false };
		const opened = Common.openExternal('http://127.0.0.1:' + port + '/kit-view?token=' + encodeURIComponent(token));
		if (!opened) throw new Error('Could not open your browser to print the kit. You can note the recovery key shown here instead.');
		return { opened: true };
	}));
	// Provable, timestamped attestation (RFC 3161). Create a proof of the vault's exact current state, or
	// list and verify the existing proofs. No password — nothing here is secret.
	app.post('/api/attest', handle(async (req) => {
		const { path: p, tsaUrl } = req.body || {};
		// A custom timestamp-authority URL would let a request from the network make this machine POST to an
		// arbitrary internal address (an SSRF / internal port probe). On an exposed bind, refuse it and use only
		// the vetted public authority; on loopback the caller is the operator's own machine, so it is allowed.
		if (tsaUrl && isExposed()) throw new Error('A custom timestamp-authority URL is not allowed over a network-exposed connection. Use the default authority, or set a custom one from the app on this computer.');
		return await Vault.attest(p, { tsaUrl: (tsaUrl && !isExposed()) ? tsaUrl : undefined });
	}));
	app.post('/api/attestations', handle(async (req) => await Vault.attestations((req.body || {}).path)));

	// Favorites: mark a vault to surface first with one-tap unlock.
	app.post('/api/favorite', handle(async (req) => { const { path: p, on } = req.body || {}; return await Vault.setFavorite(p, on !== false); }));
	app.post('/api/consent-on-use', handle(async (req) => { const { path: p, on } = req.body || {}; return await Vault.setConsentOnUse(p, on !== false); }));
	app.post('/api/vault-color', handle(async (req) => { const { path: p, color } = req.body || {}; return await Vault.setVaultColor(p, color); }));

	// Per-vault decoy (duress) protection (advanced, opt-in): pair a real vault with a decoy vault, list the
	// pairings (manager password — the hidden management view), or remove one. The mount path resolves a decoy
	// automatically; there is nothing to "unlock" for a session.
	app.post('/api/decoy-set', handle(async (req) => { const { realVault, decoyVault, decoyPassword, managerPassword } = req.body || {}; return await Vault.decoySet({ realVault, decoyVault, decoyPassword, managerPassword }); }));
	app.post('/api/decoy-list', handle(async (req) => { const mappings = await Vault.decoyList((req.body || {}).managerPassword); if (mappings == null) throw new Error('The manager password is incorrect.'); return { mappings }; }));
	app.post('/api/decoy-remove', handle(async (req) => { const { realVault, managerPassword } = req.body || {}; return await Vault.decoyRemove({ realVault, managerPassword }); }));

	// Secure notes — encrypted notes/secrets kept as files inside a MOUNTED vault (the engine encrypts
	// them transparently; the vault must be open to read or write them).
	// Filename search — a mounted vault searches with no password; an unmounted one needs the password.
	app.post('/api/search-names', handle(async (req) => { const { path: p, query, password } = req.body || {}; return await Vault.searchNames(p, { query, password }); }));
	// Content search: search inside files via the in-vault index, and (re)build that index with progress.
	app.post('/api/content-search', handle(async (req) => { const { path: p, query } = req.body || {}; return await Vault.contentSearch(p, { query }); }));
	app.post('/api/content-status', handle(async (req) => await Vault.contentIndexStatus((req.body || {}).path)));
	app.post('/api/content-reindex', stream(async (req, onProgress) => { const p = (req.body || {}).path; return await oncePerVault(reindexingNow, p, 'content reindex', () => Vault.contentReindex(p, { onProgress, allowOcr: true })); }));

	// A vault's encrypted metadata (display title + description). Sealed under the vault key, so both routes require
	// the vault's own password — that credential IS the gate (a locked vault reveals nothing, and a network caller can
	// read or change it only if it already holds the password), so no extra exposed-bind guard is needed. Setting
	// requires the read-write password; a read-only holder can view but not rename.
	app.post('/api/vault-meta-get', handle(async (req) => { const { path: p, password } = req.body || {}; return await Vault.getVaultMeta(p, password); }));
	app.post('/api/vault-meta-set', handle(async (req) => { const { path: p, password, fields } = req.body || {}; return await Vault.setVaultMeta(p, { password, fields }); }));
	// Hide an existing vault's folder name by renaming its folder to its opaque id. Renames only the vault's OWN folder
	// (to its own id — never a caller-named arbitrary path), requires the vault's read-write password, and the vault
	// must be unmounted. The returned `vault` is the new opaque path the client should switch to.
	app.post('/api/vault-anonymize', handle(async (req) => { refuseHostFsIfExposed('Hiding a vault folder name'); const { path: p, password } = req.body || {}; return await Vault.anonymizeVault(p, { password }); })); // renames a folder on THIS machine's disk — a host-filesystem mutation, refused over a network bind like the other host-FS routes
	// Mount-free password-manager session. Opening verifies the vault password and returns an opaque in-memory id; no
	// mount, mountpoint, state row, or disk copy is created. The id is the bearer for the note routes below.
	let notesOpenInFlight = 0;
	app.post('/api/notes-session', handle(async (req) => {
		if (notesOpenInFlight >= 2) throw Object.assign(new Error('Another vault is opening. Try again in a moment.'), { busy: true });
		notesOpenInFlight++;
		try {
			const { path: p, password, readCap, memberKey, ttlMinutes } = req.body || {};
			return await Vault.openNotesSession(p, { password, readCap, memberKey, ttlMs: Number(ttlMinutes) > 0 ? Number(ttlMinutes) * 60000 : undefined });
		} finally { notesOpenInFlight--; }
	}));
	app.post('/api/notes-session-close', handle(async (req) => ({ closed: Vault.closeNotesSession((req.body || {}).notesSession) })));
	app.post('/api/notes-session-ping', handle(async (req) => Vault.notesSessionInfo((req.body || {}).notesSession)));
	// One target helper for every note route: a mount-free session id when present, otherwise the mounted vault path.
	const notesTarget = (body, query) => String((body && body.notesSession) || (query && query.notesSession) || (body && body.path) || (query && query.path) || '');
	app.post('/api/notes-list', handle(async (req) => await Vault.notesList(notesTarget(req.body))));
	app.post('/api/note-get', handle(async (req) => { const { id } = req.body || {}; return { note: await Vault.noteGet(notesTarget(req.body), id) }; }));
	app.post('/api/note-save', jsonNoteSave, handle(async (req) => { const { id, title, type, fields, note, body } = req.body || {}; return await Vault.noteSave(notesTarget(req.body), { id, title, type, fields, note, body }); }));
	app.post('/api/note-delete', handle(async (req) => { const { id } = req.body || {}; return await Vault.noteDelete(notesTarget(req.body), id); }));
	// Import logins/notes from another password manager's export. The file is uploaded as RAW bytes
	// (application/octet-stream, so the global 256 kB JSON parser skips it and a .1pux's binary ZIP survives intact);
	// the small metadata rides in the query string. This route's own raw parser caps the upload size. CSRF-safe: it
	// sits behind the same X-Vdisk header guard as every other API call. The CSV and .1pux paths parse off the event
	// loop (cooperative CSV scan; async zlib for the ZIP), and every item is written through the normal noteSave path,
	// so the vault must be open. The Bitwarden path is a single JSON.parse of the (bounded, <=48 MB) body, which runs
	// synchronously; it is an authenticated, deliberate, one-shot action with capped concurrency, so the brief parse
	// stall is acceptable. (A worker-thread parse would remove even that stall — deferred as low priority.)
	// Bound the memory this route can hold at once. express.raw buffers the whole (<=48 MB) body before the handler
	// runs, so without a gate K parallel uploads would hold ~48*K MB simultaneously. Cap the concurrency (worst case is
	// now the cap times the per-request limit), rejecting extra imports with a clear, retryable 429 instead of letting
	// them stack. The in-flight counter is released on response close, which fires on success, error, or a dropped
	// connection alike, so it can never leak a slot.
	let notesImportInFlight = 0;
	const NOTES_IMPORT_MAX_CONCURRENT = 2;
	app.post('/api/notes-import', (req, res, next) => {
		if (notesImportInFlight >= NOTES_IMPORT_MAX_CONCURRENT) return res.status(429).json({ ok: false, error: 'Another note import is already running. Try again when it finishes.' });
		notesImportInFlight++;
		res.on('close', () => { notesImportInFlight = Math.max(0, notesImportInFlight - 1); });
		next();
	}, express.raw({ type: () => true, limit: '48mb' }), handle(async (req) => {
		const q = req.query || {};
		const data = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
		return await Vault.notesImport(notesTarget(null, q), { text: data, format: q.format, filename: q.filename, dryRun: q.dry === '1', skipDuplicates: q.dedupe === '1' });
	}));
	// Password-health report over the open vault's logins. The breach check is opt-in (it makes an outbound request
	// to a fixed breach-corpus host, sending only a 20-bit hash prefix — see PwnedCheck); everything else is local.
	app.post('/api/notes-health', handle(async (req) => await Vault.notesHealth(notesTarget(req.body), { breach: !!(req.body || {}).breach })));
	// Create a "Send" link for one item: seal it under a fresh key (returned once, for the link fragment — never
	// stored), and stash only the ciphertext with the chosen expiry, view limit, and optional link password. The
	// client composes the shareable URL as <origin>/s/<id>#<key>.
	app.post('/api/send-create', handle(async (req) => {
		const { id, ttlMinutes, maxViews, linkPassword } = req.body || {};
		// Pass the passphrase into the seal so it is folded into the decryption key (client-side zero-knowledge), AND
		// keep it on the record below for the server-side release gate + wrong-guess throttle — belt and suspenders.
		const sealed = await Vault.sealItemForSend(notesTarget(req.body), { id, password: linkPassword || undefined });
		const rec = sendStore.create({ ciphertext: sealed.ciphertext, meta: sealed.meta, ttlMs: (Number(ttlMinutes) > 0 ? Number(ttlMinutes) : 7 * 24 * 60) * 60 * 1000, maxViews: Number(maxViews) || 1, password: linkPassword || null, vaultPath: sealed.vault });
		return { id: rec.id, key: sealed.key, expiresAt: rec.expiresAt, maxViews: rec.maxViews };
	}));
	// Cancel a Send link before it expires or is opened (a mis-sent link). In-memory, so it also vanishes on restart.
	app.post('/api/send-revoke', handle(async (req) => ({ revoked: sendStore.revoke((req.body || {}).id) })));

	// Tier 3 — disperse across nodes + threshold key. The heavy encode/decode runs in the dispersal
	// worker (see Vault.disperse), so these are safe to drive from the long-running server. For rebuild
	// and repair the browser points at the folders holding the shards; Vault.collectShards gathers the
	// .vdshard files from each (top-level only, bounded) — the same collector the scheduled repair uses.
	const collectShards = Vault.collectShards;
	app.post('/api/disperse', stream(async (req, onProgress) => {
		refuseHostFsIfExposed('Splitting a vault into shard folders'); // writes the vault's ciphertext shards to caller-named host folders — loopback-only, like reconstruct
		const { path: p, k, dests, force, password } = req.body || {};
		await requireVaultReadIfExposed(p, password); // splitting writes the vault's ciphertext shards to chosen folders
		const folders = (Array.isArray(dests) ? dests : []).map(d => String(d || '').trim()).filter(Boolean);
		return await oncePerVault(dispersingNow, p, 'split', () => Vault.disperse(p, { n: folders.length, k: parseInt(k, 10), dests: folders, force: !!force, onProgress }));
	}));
	app.post('/api/shards-inspect', handle(async (req) => { refuseHostFsIfExposed('Inspecting shard folders'); return await Vault.inspectShards(await collectShards((req.body || {}).folders)); })); // reads/probes caller-named host folders — loopback-only
	app.post('/api/reconstruct', stream(async (req, onProgress) => {
		refuseHostFsIfExposed('Rebuilding a vault from shards'); // reads shard folders and writes the rebuilt vault to a caller-named host path — loopback-only
		const { folders, destDir } = req.body || {};
		const shards = await collectShards(folders);
		if (!shards.length) throw new Error('No shard files (.vdshard) were found in the folder(s) you chose.');
		return await Vault.reconstructFromShards(shards, destDir, { onProgress });
	}));
	app.post('/api/shards-repair', stream(async (req, onProgress) => {
		refuseHostFsIfExposed('Repairing shard folders'); // reads and writes reconstructed shards into caller-named host folders — loopback-only
		const folders = (req.body || {}).folders;
		if (!(await collectShards(folders)).length) throw new Error('No shard files (.vdshard) were found in the folder(s) you chose.');
		return await Vault.repairFolders(folders, { onProgress }); // re-creates even wholly-missing shards
	}));
	app.post('/api/threshold-key', handle(async (req) => {
		const { path: p, password, n, k, readOnly } = req.body || {};
		return await Vault.addThresholdKey(p, { password, n: parseInt(n, 10), k: parseInt(k, 10), readOnly: !!readOnly });
	}));
	// Scheduled shard repair: set/clear a schedule for a folder set, and read the current schedules.
	app.post('/api/repair-schedules', handle(async () => ({ schedules: await Vault.listRepairSchedules() })));
	app.post('/api/repair-schedule', handle(async (req) => {
		const b = req.body || {};
		return await Vault.saveRepairSchedule({ folders: b.folders, label: b.label, mode: b.mode, intervalHours: b.intervalHours, hour: b.hour, minute: b.minute, tz: b.tz, localHour: b.localHour, localMinute: b.localMinute });
	}));
	app.post('/api/repair-schedule-remove', handle(async (req) => await Vault.removeRepairSchedule((req.body || {}).id)));

	app.post('/api/backup', handle(async (req) => {
		const { path: p, dest, password } = req.body || {};
		// A local-folder destination is an arbitrary host write (it creates directories and copies the vault's key slots
		// to a caller-named path), so it is loopback-only like the other host-fs actions. An "sftp:<id>" destination is
		// an owner-configured remote target (added under the outbound guard) and stays allowed over a network bind.
		if (!(typeof dest === 'string' && dest.startsWith('sftp:'))) refuseHostFsIfExposed('Backing up to a folder on this computer');
		await requireVaultReadIfExposed(p, password); // a backup copies the vault's ciphertext (and key slots) to the destination
		return await Vault.backup(p, dest);
	}));
	// Restorability check: confirm the backup destination holds a complete, matching copy of this vault.
	app.post('/api/verify-backup', handle(async (req) => { refuseHostFsIfExposed('Verifying a backup destination'); const { path: p, dest } = req.body || {}; return await Vault.verifyBackup(p, { dest }); })); // reads a caller-named host path — loopback-only
	// File version history (prior versions kept at the backup destination): browse and restore.
	app.post('/api/versions', handle(async (req) => { const { path: p, password } = req.body || {}; await Vault.assertReadable(p, password); return await Vault.listVersions(p, { password }); })); // require a credential that opens the vault, so snapshot metadata is not disclosed to a caller who cannot open it
	app.post('/api/restore-version', handle(async (req) => { const { path: p, password, origin, timestamp, file } = req.body || {}; return await Vault.restoreVersion(p, { password, origin, timestamp, file }); }));
	// Pack a vault into a single portable container file inside the chosen folder (used by the Share flow).
	// Streams progress so a large vault shows a live bar instead of appearing to hang.
	app.post('/api/pack', stream(async (req, onProgress) => {
		const { path: p, destFolder, overwrite, keepSlots, password } = req.body || {};
		refuseHostFsIfExposed('Packing a vault into a portable file'); // writes a portable copy (with key slots) to a caller-named host folder, and may overwrite an existing file there — loopback-only, like unpack
		await requireVaultReadIfExposed(p, password); // packing writes the vault's ciphertext (and key slots) into a portable file
		return await Vault.pack(p, null, { destFolder, overwrite: !!overwrite, keepSlots: Array.isArray(keepSlots) ? keepSlots : undefined, onProgress });
	}));
	// Import a shared packed file in one step: unpack it into the vaults folder (unless another is given) and
	// register it, so it appears in the list ready to open. Streams progress. Guarded per source file so a
	// double-click (or a disconnect-and-retry) can't run two extractions of the same archive into one target.
	app.post('/api/unpack', stream(async (req, onProgress) => {
		refuseHostFsIfExposed('Unpacking a shared vault file'); // reads a caller-named host file and writes the vault to a caller-named host folder — loopback-only
		const { file, destFolder } = req.body || {};
		return await oncePerVault(unpackingNow, file, 'import', () => Vault.unpack(file, destFolder || Vault.vaultsDir(), { onProgress }));
	}));
	app.post('/api/backup-schedule', handle(async (req) => {
		const { path: p, schedule } = req.body || {};
		return await Vault.setBackupSchedule(p, schedule || { mode: 'off' });
	}));
	// Scheduled integrity scrub: read the current schedule, or set a new one.
	app.post('/api/scrub-schedule', handle(async (req) => {
		const { path: p, schedule } = req.body || {};
		if (schedule) return await Vault.setScrubSchedule(p, schedule);
		return { schedule: await Vault.getScrubSchedule(p) };
	}));
	// Run one scrub now (the same password-less recovery-data check plus optional repair the schedule runs), so
	// the web interface has the CLI's on-demand `scrub` as well as the schedule.
	app.post('/api/scrub-now', handle(async (req) => await Vault.runScrub((req.body || {}).path)));
	app.post('/api/sftp-dests', handle(async () => ({ dests: await Vault.listSftpDests() })));
	app.post('/api/sftp-dest', handle(async (req) => { refuseOutboundIfExposed('an off-site backup destination'); return await Vault.saveSftpDest((req.body || {}).dest || {}); }));
	app.post('/api/sftp-dest-remove', handle(async (req) => await Vault.removeSftpDest((req.body || {}).id)));
	app.post('/api/sftp-test', handle(async (req) => await Vault.testSftpDest((req.body || {}).id)));

	// Tier-2 peer nodes (WebDAV) — the client side of "anywhere access".
	app.post('/api/peers', handle(async () => ({ peers: await Vault.listPeers() })));
	app.post('/api/peer', handle(async (req) => {
		refuseOutboundIfExposed('a peer connection');
		const peer = (req.body || {}).peer || {};
		// A pasted connection code carries the address, login, and pinned cert in one string.
		if (peer.code) { const parsed = Vault.parsePeerCode(peer.code); if (!parsed) throw new Error('That connection code is not valid — copy it again from the other machine.'); return await Vault.savePeer({ label: peer.label, url: parsed.url, user: parsed.user, password: parsed.password, ca: parsed.ca, cand: parsed.cand, sig: parsed.sig }); }
		return await Vault.savePeer(peer);
	}));
	app.post('/api/peer-remove', handle(async (req) => await Vault.removePeer((req.body || {}).id)));
	app.post('/api/peer-test', handle(async (req) => await Vault.testPeer((req.body || {}).id)));

	// ---- Fleet: manage other Vaultonaut nodes from this hub ----
	// Enrolling a node makes this computer reach out to the node's address, so it is gated like the other outbound
	// routes (refused over a network-exposed connection to avoid an attacker steering an outbound request). The hub
	// stores only the node's address and a scoped monitoring token, never a vault key, and only ever reads the node's
	// /health (counts and status). verifyAndAdd reaches the node once before saving, so a typo'd address never enrolls.
	app.post('/api/fleet-add', handle(async (req) => { refuseOutboundIfExposed('a fleet node'); const b = req.body || {}; return await Fleet.verifyAndAdd({ label: b.label, url: b.url, token: b.token }); }));
	app.post('/api/fleet-remove', handle(async (req) => await Fleet.removeNode((req.body || {}).id)));
	// Trigger a SAFE action on a node (lock it, or refresh its self-check). Outbound to the node, so gated like the
	// other outbound routes; the action set is a fixed allowlist server-side (Fleet.FLEET_ACTIONS) — never destructive.
	app.post('/api/fleet-action', handle(async (req) => { refuseOutboundIfExposed('a fleet action'); const b = req.body || {}; return await Fleet.nodeAction(b.id, b.action); }));
	// Move a vault from one node to another. The hub connects out to BOTH nodes, so it is outbound-gated. It is fail-safe:
	// the source is retired only after the destination reports a VERIFIED receipt, and its data stays on disk regardless.
	// The vault password authorizes the source serve and is not stored; only encrypted data ever moves, node to node.
	app.post('/api/fleet-move', handle(async (req) => { refuseOutboundIfExposed('a fleet move'); const b = req.body || {}; return await Fleet.moveVault({ sourceId: b.sourceId, destId: b.destId, vaultPath: b.vaultPath, password: b.password, name: b.name }); }));
	// Push one of THIS machine's own vaults to a fleet node — the common one-click move. This machine serves the vault
	// read-only, the destination pulls and verifies it, and only then does this machine retire its copy (forget it; the
	// data stays on disk). Outbound-gated (the hub connects out to the destination). Fail-safe: a failed receive leaves
	// the source untouched, and the temporary serve is always stopped afterward.
	app.post('/api/fleet-push', handle(async (req) => {
		refuseOutboundIfExposed('a fleet move');
		const b = req.body || {};
		if (!b.destId) throw new Error('A destination node is required.');
		if (!b.path) throw new Error('A vault to move is required.');
		await requireVaultReadIfExposed(b.path, b.password); // authorize publishing this vault's ciphertext
		const info = await startServing(b.path, { bind: 'lan', readOnly: true });
		if (!info || !info.code) throw new Error('Could not start serving the vault for the move — the two machines must be on the same network.');
		try {
			const r = await Fleet.pushVaultToNode(b.destId, info.code, b.name);
			if (!r.ok) return { ok: false, stage: 'receive', error: r.error };
			// Verified receipt — retire the local source. A retire failure does not fail the move (the vault is safely on
			// the destination); it is reported so the interface can tell the user to remove the source copy manually.
			let retired = false, retireError = null;
			try { const rm = await Vault.removeKnownVault(b.path); if (rm && rm.path) readVaultState.evict(rm.path); retired = true; SelfCheck.run({ label: 'after fleet push', fresh: true }).catch(() => {}); }
			catch (e) { retireError = e && e.message || 'could not retire the source'; }
			return { ok: true, vault: r.vault, verdict: r.verdict, retired: retired, retireError: retireError };
		} finally {
			await stopServing(b.path).catch(() => {});
		}
	}));

	// Re-run the integrity self-check on demand (the vault list shows its summary).
	app.post('/api/selfcheck', handle(async () => ({ selfCheck: { at: new Date().toISOString(), findings: await SelfCheck.run({ label: 'on demand' }), total: SelfCheck.list().length } })));

	app.post('/api/install-driver', handle(async () => await require('../platform/DriverInstall').install()));
	app.post('/api/add-vault', handle(async (req) => { const r = await Vault.addKnownVault((req.body || {}).path); SelfCheck.run({ label: 'after add-vault', fresh: true }).catch(() => {}); return r; })); // re-run the self-check so its cached findings (shown in the UI) reflect the new list
	// Restore a vault from a backup copy: copy the (already-encrypted) backup vault folder to a chosen local folder,
	// then add it to the known list so it appears immediately. Local-only: it writes a vault to an arbitrary path on
	// THIS machine, so like the other filesystem-writing setup actions it is refused over an exposed network bind. No
	// password is needed — the restored copy still opens only with its own password. Reuses Vault.restore (the same
	// code the CLI uses), so the GUI and CLI restore identically.
	app.post('/api/restore', handle(async (req) => {
		refuseHostFsIfExposed('Restoring a backup'); // writes a vault to a chosen local path, like import/reconstruct/unpack — refuse over a network bind
		const { source, dest, overwrite } = req.body || {};
		if (!source || !dest) throw new Error('Choose both the backup vault folder and where to restore it.');
		const r = await Vault.restore(source, dest, { overwrite: !!overwrite });
		await Vault.addKnownVault(r.vault).catch(() => {}); // surface the restored vault in the list; a failure here is non-fatal (the copy already succeeded)
		SelfCheck.run({ label: 'after restore', fresh: true }).catch(() => {});
		return r;
	}));
	// One-click recovery for a vault already in the list: restore it IN PLACE from its OWN configured backup. The
	// destination it resolves from is the vault's recorded backup (Vault.restoreFromBackup → backupDestFor), the same
	// record the poll shows, so there is nothing for the client to choose or get wrong — it sends only the vault path.
	// Writes a local vault from its backup (local or an off-site pull-then-restore), so refuse over a network bind,
	// exactly like /api/restore.
	app.post('/api/restore-from-backup', handle(async (req) => {
		refuseHostFsIfExposed('Restoring a vault from its backup');
		const { path: p } = req.body || {};
		if (!p) throw new Error('No vault was specified.');
		const r = await Vault.restoreFromBackup(p);
		SelfCheck.run({ label: 'after restore-from-backup', fresh: true }).catch(() => {});
		return r;
	}));
	// Restore drill: prove the vault's backup actually restores AND opens, against a throwaway copy — read-only toward
	// the live vault and the backup. Reads host backup paths and writes staging, so refuse over a network bind like the
	// other restore routes. The password proves the key still opens the restored copy; it never leaves the loopback hop.
	app.post('/api/restore-drill', handle(async (req) => {
		refuseHostFsIfExposed('Testing that a backup restores');
		const { path: p, password, deep } = req.body || {};
		if (!p) throw new Error('No vault was specified.');
		return await Vault.restoreDrill(p, { password: password, deep: !!deep });
	}));
	app.post('/api/remove-vault', handle(async (req) => { const r = await Vault.removeKnownVault((req.body || {}).path); if (r && r.path) readVaultState.evict(r.path); SelfCheck.run({ label: 'after remove-vault', fresh: true }).catch(() => {}); return r; })); // evict the removed vault's poll-cache entry so the map can't retain it forever; re-run the self-check so a removed vault's "no longer exists" finding clears instead of lingering from the cached sweep
	// Permanent delete (crypto-erase): destroy the vault's keys so its encrypted data can never be opened
	// again, then remove the local folder. This is irreversible, so the caller must echo back the vault's
	// EXACT name — a request that does not carry the precise name is refused, a second guard behind the UI's
	// typed-name confirmation (so a stray or replayed request can never erase). The engine force-unmounts and
	// drops the RAM cache itself, and refuses to report success while any key file survives.
	app.post('/api/secure-remove', handle(async (req) => {
		const { path: p, confirmName, password } = req.body || {};
		if (!p) throw new Error('No vault was specified.');
		// Derive the expected name from the SAME resolved path that will be erased, not the raw input's basename —
		// otherwise a path with a trailing "." or similar could make the name check describe a different folder than
		// the one destroyed. secureRemove resolves the path the same way, so the two can never disagree.
		const abs = Vault.resolveVaultDir(p);
		// Match what the UI actually shows: the friendly title (the decrypted name from the local cache) for an opaque
		// vault, else the folder name. Accept the opaque folder name too as a fallback, so a machine whose cache lacks
		// the title (where the list falls back to showing the folder id) can still confirm by typing that id.
		const shown = await Vault.friendlyName(abs);
		const folder = Vault.displayName(abs);
		const typed = String(confirmName == null ? '' : confirmName).trim();
		if (typed !== shown && typed !== folder) throw new Error('The typed name did not match "' + shown + '", so nothing was deleted.');
		// secureRemove itself verifies the password (a read-write credential that actually opens the vault) before it
		// destroys anything, so knowing the visible name is never enough to erase a vault.
		const r = await Vault.secureRemove(abs, { password });
		if (r && r.vault) readVaultState.evict(r.vault); // drop the erased vault's poll-cache entry so the map can't retain it forever
		try { sendStore.revokeByVault(abs, Common.samePath); } catch (_) {} // a crypto-erased vault must leave no live Send link that could still hand out one of its items
		SelfCheck.run({ label: 'after secure-remove', fresh: true }).catch(() => {}); // refresh cached findings so the gone vault clears from the list
		return r;
	}));
	app.post('/api/vault-size', handle(async (req) => await Vault.vaultSize((req.body || {}).path))); // on demand only (a full folder walk), never on the poll
	app.post('/api/reveal', handle(async (req) => {
		// Opening a location in the OS file manager makes sense only on the machine running the app, and must not let a
		// caller point the server's opener at an arbitrary path/app. Refuse over the network, and confine the target to
		// one of your own vault folders or a live mountpoint (which is all the UI ever reveals).
		if (isExposed()) throw new Error('Opening a location in the file manager works only on the computer running the app, not over a network connection.');
		// normalizeMountpoint (not raw path.resolve) so a Windows drive-letter mountpoint ("X:") maps to its root
		// ("X:\") consistently on BOTH sides of the check below — a bare drive letter otherwise resolves against the
		// current directory and would never match its own root. A no-op for ordinary paths and on other platforms.
		const abs = Vault.normalizeMountpoint(String((req.body || {}).path || ''));
		const roots = [...(await Vault.listKnownVaults().catch(() => [])), ...(await Vault.listMounts().catch(() => [])).map(m => m && m.mountpoint).filter(Boolean)].map(p => Vault.normalizeMountpoint(p));
		if (!roots.some(r => abs === r || Common.pathWithin(abs, r))) throw new Error('That location is not one of your vaults, so it was not opened.');
		return await Vault.reveal(abs);
	}));
	app.post('/api/browse', handle(async (req) => {
		refuseHostFsIfExposed('Browsing folders on this computer'); // enumerates host directories and volumes — loopback-only, matching the other host-filesystem routes; the folder picker is useless over an exposed bind anyway
		return await browseDir((req.body || {}).path, { includeFiles: !!(req.body || {}).includeFiles });
	}));
	// Add files to a MOUNTED vault by streaming them in (no OS copy call), so a large file lands
	// reliably even where the macOS Finder's copy hits the FUSE-T "-36" bug. Guarded per vault.
	app.post('/api/import-files', stream(async (req, onProgress) => {
		refuseHostFsIfExposed('Adding files from this computer'); // reads caller-named host files — loopback-only
		const { path: p, sources, force } = req.body || {};
		// Let the user cancel a running import: when the browser aborts the request (the Add-files dialog's Cancel, or
		// closing it), the connection closes and we abort the copy so it stops promptly instead of finishing every file
		// in the background. `close` fires on a normal finish too, so only abort while the response is still open.
		const ac = new AbortController();
		const stop = () => { try { if (!(req.res && req.res.writableEnded)) ac.abort(); } catch (_) { ac.abort(); } };
		req.once('aborted', stop); req.once('close', stop);
		return await oncePerVault(importingNow, p, 'file import', () => Vault.importFiles(p, sources, { onProgress, force: !!force, signal: ac.signal }));
	}));

	// Terminal error handler: return a clean JSON error with NO stack trace, so a malformed body (or any route
	// error) never leaks install paths or Node internals. This matters even before login, because the JSON body
	// parser runs ahead of the auth gate and a bad body would otherwise reach Express's default handler, which in
	// a desktop (non-production) environment includes the stack.
	app.use((err, req, res, next) => {
		if (res.headersSent) return next(err);
		const bad = err && (err.type === 'entity.parse.failed' || err.type === 'encoding.unsupported' || err instanceof SyntaxError);
		const tooBig = err && err.type === 'entity.too.large';
		// A malformed or oversized body is EXPECTED client input, not a server fault, and this parser runs before the
		// auth gate — so on a network-exposed instance a scanner could drive endless console/log noise by spraying junk
		// bodies. Answer those with a 400 and no log line; only a genuine server fault (a real 500) is worth a warning.
		if (!(bad || tooBig)) { try { Common.warn('[web] request error: ' + ((err && err.message) || err)); } catch (_) {} }
		res.status(bad || tooBig ? 400 : 500).json({ ok: false, error: bad ? 'Malformed request.' : tooBig ? 'Request too large.' : 'Request failed.' });
	});

	// On the loopback default this is a plain HTTP server; when exposed to the network it is HTTPS with
	// the self-signed certificate made above, so the login and every request are encrypted.
	const server = tls ? https.createServer(tls, app) : http.createServer(app);
	// Bound the time a client may take to send its request headers/body, so a slow or stalled connection (an
	// accidental one, or a slow-loris when the interface is exposed) can't tie up a socket indefinitely. The
	// long-running STREAMING endpoints (protect/heal/pack) send their whole response over one connection, so the
	// per-response timeout is left at the Node default (0 = unlimited) — only the request-receipt phase is capped.
	server.headersTimeout = 30 * 1000;   // time to receive the complete request headers
	server.requestTimeout = 5 * 60 * 1000; // time to receive the complete request (body included)
	server.keepAliveTimeout = 30 * 1000; // idle keep-alive before the socket is closed
	return new Promise((resolve, reject) => {
		let settled = false;
		// Without this, a taken or unbindable port emits 'error' with no listener, which the resilient
		// top-level handler logs and swallows — so the listen callback never fires and start() would hang
		// forever with only a raw stack trace. Reject with a clear, actionable message instead.
		server.once('error', (e) => {
			if (settled) return; settled = true;
			const code = e && e.code;
			const hint = code === 'EADDRINUSE' ? ' — port ' + port + ' is already in use. If that is ' + Brand.name + ', run "' + Brand.cli + ' stop" to stop it (or "' + Brand.cli + ' open" to reach it); otherwise stop the other program or start with --port <number>.'
				: code === 'EACCES' ? ' — permission to use port ' + port + ' was denied. Ports below 1024 need elevated privileges on most systems; start with --port <number> and choose 1024 or above.'
				: code === 'EADDRNOTAVAIL' ? ' — the address ' + bindAddr + ' is not one this computer can bind to. Use --bind with a local address (for example 127.0.0.1 for this machine only, or 0.0.0.0 for all interfaces).'
				: (e && e.message ? ': ' + e.message : '.');
			reject(new Error('Could not start the ' + Brand.name + ' web server' + hint));
		});
		server.listen(port, bindAddr, () => {
			if (settled) return; settled = true;
			const scheme = secure ? 'https' : 'http';
			const shown = exposed ? bindAddr : 'localhost';
			Common.log(Brand.name + ' UI at ' + scheme + '://' + shown + ':' + port + (authEnabled ? '  (login required)' : ''));
			// Advertise this owner's loopback control URL so the CLI can route mount/unmount through the SAME
			// long-lived process (it holds the vault key in memory for the whole session and finalizes cleanly on
			// unmount). Loopback only — never an exposed/TLS bind, which the CLI must not drive — AND only when the
			// run directory is verifiably owner-only, so the CLI never posts the vault password to a pidfile another
			// local user could have planted. Best-effort and non-blocking; the CLI treats a missing url as "no
			// owner" and mounts directly instead.
			if (!exposed && runDirHardened) { Common.writeJsonAtomic(servicePidFile, { pid: process.pid, at: new Date().toISOString(), url: 'http://127.0.0.1:' + port, token: ownerToken }).catch(() => {}); }
			if (exposed) Common.log('Exposed to the network with a self-signed certificate — expect a browser trust prompt the first time.');
			// Run one housekeeping sweep at boot BEFORE the startup self-check, then fire the check. sweep() finishes or
			// rolls back any crash-interrupted key rotation (resumeRekey) for every vault — its own stated intent is that
			// this happens "at service start," but until now it ran only on the 15-minute timer, so the stuck_rekey check
			// could fire before the automatic resume had a chance and show a false "unfinished rotation" alarm at boot.
			// Chaining the check after the sweep resolves gives the resume its chance first. Both are fire-and-forget and
			// warn-only (after listen), so they never delay startup or disturb anything — they just record findings.
			Vault.sweep().catch(() => {}).finally(() => { SelfCheck.run({ label: 'startup' }).catch(() => {}); });
			// Start downloading the encryption engine in the background on a fresh first run, so the page is usable
			// (showing a "Setting up…" state) instead of blocked while a tens-of-MB engine downloads. Fire-and-forget;
			// the health tick retries this until it succeeds, and a real operation still waits on its own ensure().
			Promise.resolve().then(() => Vault.startEngineSetup()).catch(() => {}); // fire-and-forget: catch a REJECTION too, not just a synchronous throw, so it never becomes an unhandledRejection
			resolve({ server, port });
		});
	});
}

module.exports = { start, buildState };
