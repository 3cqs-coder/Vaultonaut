'use strict';
// lib/RcloneSetup.js — download a known-good, CHECKSUM-VERIFIED rclone binary into
// data/bin so every install runs the same build with mount support, regardless of
// what (if anything) the user has on PATH. This matters: some package-manager builds
// of rclone are compiled WITHOUT mount support on macOS and refuse to mount, so a
// system copy cannot be relied on for the real-time disk feature — we ship our own.
//
// Version policy: a specific known-good version is pinned (PINNED_TAG) so a fresh install always gets a build this
// tool has been tested against; a future rclone regression cannot break new installs on the day it lands. The pin is
// tied to a Vaultonaut release: updating the engine means bumping PINNED_TAG and its committed checksums together,
// testing, and releasing — and every existing install then converges on that build (ensure() re-downloads when the
// cached engine's recorded tag no longer matches the pin). `ensure({ latest: true })` opts in to the newest release.
//
// Integrity: for a pinned install the expected SHA-256 is COMMITTED in this file per platform (PINNED_SHA256), so the
// download is verified against the value shipped and tested with this release, not whatever the source's metadata
// reports at install time (a platform not in that table, and --latest, fall back to the release's published
// checksum). The binary is fetched from the rclone.org download mirror (falling back to the GitHub asset) and
// verified against that checksum before use — and NEVER installed without a checksum. The cached binary is
// re-verified once per process, and data/bin is owner-only.

const fs = require('fs');
const fsp = require('fs').promises;
const path = require('path');
const Common = require('../Common');
const Net = require('../net/Net');

const PINNED_TAG = 'v1.76.1'; // known-good, tested rclone version

// The COMMITTED SHA-256 of each platform's PINNED_TAG archive, so the engine's integrity is tied to a tested
// Vaultonaut release: a download is verified against the value the maintainer shipped, independent of what the
// download source's metadata happens to say at install time (and it still verifies when that metadata is
// unavailable). Keyed by archiveSuffix(), so it is cross-platform by construction — it covers every platform and
// architecture this tool SUPPORTS (macOS, Linux, and Windows across the 64-bit and Arm builds Node itself supports),
// which the enginepin drift-guard test enforces. A niche target the installer could name but that this tool does not
// support (for example 32-bit x86 Linux, which the minimum Node dropped) is intentionally absent from the pin and, on
// that platform, verifies against the source-published checksum instead. Updating the engine is a deliberate,
// reviewable change: bump PINNED_TAG AND
// these sums together, test, and release; every install then converges on that exact build (see ensure(), which
// re-downloads when a cached engine's recorded tag no longer matches the pin). A platform absent here degrades
// safely to the release's published checksum. These are the archive (.zip) checksums straight from the
// SHA256SUMS file published with PINNED_TAG at downloads.rclone.org (the exact release named above).
const PINNED_SHA256 = {
	'osx-amd64': 'e87e6578a46f1f4fc6c47f06cc998b738c6ef4499ead8409f1a85fef63386213',
	'osx-arm64': 'f8a11796fca19cf93e8f2ea9975c63ce976b48975af3f3ccf734441479eac292',
	'linux-amd64': '76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31',
	'linux-arm64': '3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698',
	'linux-arm-v7': 'e50314809549402de2f8aa6173fb48d31af0f0c3bb05abebdd8a4cdbc3c5c05d',
	'windows-amd64': 'dd427474e0cdb8bf1461c742340c893f153ec7bede92e5c1c80659248ec1dfa8',
	'windows-arm64': '66b5f01604aa913284689a6b0c1111523c4d8317d47650232cf995a9fe50f805',
	'windows-386': '7c54d5f4bbce65d766e6d407787ac0d6685ee7d8c7eeb5a488840463865ca812',
};
// The committed checksum for this machine's build (or a given platform/arch), or null when this platform is not in
// the table (then the release's published checksum is used, as before).
function pinnedSha256(platform = process.platform, arch = process.arch) { const s = archiveSuffix(platform, arch); return (s && PINNED_SHA256[s]) || null; }

let verifiedThisProcess = false;

function log(msg) { Common.log('[Engine] ' + msg); }
function rclonePath() { return path.join(Common.binDir(), Common.exeName('rclone')); }
function shaSidecar() { return rclonePath() + '.sha256'; }
function tagSidecar() { return rclonePath() + '.tag'; } // the release tag the cached binary was installed from — drives the currency (auto-upgrade) check, separate from the binary-hash integrity sidecar
async function recordedTag() { try { return (await fsp.readFile(tagSidecar(), 'utf8')).trim(); } catch (_) { return ''; } }
async function writeTagSidecar(tag) { try { const p = tagSidecar(), tmp = Common.uniqueTempPath(p); await fsp.writeFile(tmp, String(tag || '')); await Common.fsyncPath(tmp); await Common.renameWithRetry(tmp, p); } catch (_) {} }

// True if a binary at p exists AND runs (`version` exits 0). The version probe is bounded by a timeout so a
// HUNG or malicious binary can never wedge the caller — doctor() reaches this on the web status poll. It is
// ASYNC (never spawnSync) so a slow probe yields the event loop instead of freezing every other request. A
// timed-out or failed probe reports "does not work".
async function works(p) {
	try {
		await fsp.access(p);
		return (await Common.runCmd(p, ['version'], { timeout: 4000 })).ok;
	} catch (_) { return false; }
}

// Compare the installed engine to the checksum recorded when it was downloaded and verified against the official
// release. PURE classification — no side effects — so both the run-time gate (cachedVerified) and the boot
// watchdog (integrityStatus) share ONE comparison and can never drift on how "is this engine authentic?" is
// decided. Returns:
//   'ok'           — the binary matches its recorded checksum
//   'mismatch'     — a checksum is recorded and the binary does NOT match it (swapped/corrupt): never trust it
//   'unverifiable' — the binary AND a recorded checksum both exist, but the binary could not be hashed to compare
//                    right now (a transient read error): FAIL CLOSED — do not run it unverified this pass
//   'unrecorded'   — the binary exists but no checksum is recorded yet (a legacy pre-checksum install)
//   'absent'       — no binary present at all
async function checksumState() {
	try { await fsp.access(rclonePath()); } catch (_) { return 'absent'; }
	const want = (await fsp.readFile(shaSidecar(), 'utf8').catch(() => '')).trim();
	if (!want) return 'unrecorded';
	let got;
	try { got = await Net.sha256File(rclonePath()); }
	catch (_) { return 'unverifiable'; } // present binary + recorded checksum, but unhashable right now — never run it unverified
	return got.toLowerCase() === want.toLowerCase() ? 'ok' : 'mismatch';
}

// Durable, atomic write of the checksum sidecar (temp + fsync + rename), so a crash can't leave a torn or
// zero-length sidecar that would fail the next verify and force a needless re-download.
async function writeSidecar(hex) {
	const p = shaSidecar();
	const tmp = Common.uniqueTempPath(p);
	try { await fsp.writeFile(tmp, hex); await Common.fsyncPath(tmp); await Common.renameWithRetry(tmp, p); }
	catch (e) { try { await fsp.unlink(tmp); } catch (_) {} throw e; }
}

// The run-time gate: is the cached engine safe to run WITHOUT a fresh download? Verifies at most once per
// process. Only a binary that matches its recorded checksum returns 'ok'. A legacy install with no recorded
// checksum ('unrecorded') is NOT blessed in place here — it is returned as-is so ensure() re-downloads and
// verifies it against the official release when the network is reachable, closing the gap where an attacker who
// can write data/bin could swap the binary AND delete the sidecar to dodge a 'mismatch'. Only the OFFLINE
// fallback (see ensure) records the current binary's hash as trust-on-first-use, because there is then no way to
// re-verify. Returns checksumState's value verbatim.
async function cachedVerified() {
	if (verifiedThisProcess) return 'ok';
	const state = await checksumState();
	if (state === 'ok') { verifiedThisProcess = true; return 'ok'; }
	if (state === 'mismatch') log('Cached engine failed checksum verification — re-downloading.');
	return state; // 'mismatch' | 'unverifiable' | 'unrecorded' | 'absent'
}

// Map this machine's CPU architecture to the name the official rclone release archives use. Returns null for an
// architecture rclone does not publish, so the caller surfaces a clear "no build for your platform" message rather
// than installing an unrunnable binary. Node reports 'arm' for ARMv7 on modern single-board computers, and the
// minimum Node this tool requires has no ARMv6 build, so 'arm' maps to rclone's v7 archive.
function rcloneArch(arch = process.arch) {
	switch (arch) {
		case 'arm64': return 'arm64';
		case 'x64': return 'amd64';
		case 'ia32': return '386';
		case 'arm': return 'arm-v7';
		default: return null;
	}
}
// Map platform/arch to the official rclone release archive suffix, or null when there is no build for this machine.
// Parameterized (defaulting to this machine) so the mapping is unit-testable across platforms and architectures.
function archiveSuffix(platform = process.platform, arch = process.arch) {
	const a = rcloneArch(arch);
	if (!a) return null;
	if (platform === 'darwin') return 'osx-' + a;
	if (platform === 'linux') return 'linux-' + a;
	if (platform === 'win32') return 'windows-' + a;
	return null;
}

// Resolve the release for this platform: version tag, expected SHA-256, the
// preferred rclone.org download URL, and a GitHub fallback URL.
async function resolveRelease({ latest = false } = {}) {
	const suffix = archiveSuffix();
	if (!suffix) { const e = new Error('no engine build for ' + process.platform + '/' + process.arch); e.code = 'NO_ASSET'; throw e; } // → the caller's NO_ASSET branch prints clear "not published for this platform/architecture" guidance
	// Fast, API-FREE path for a pinned install with a committed checksum (every shipped platform). The archive name is
	// deterministic (rclone-<tag>-<suffix>.zip) and the SHA-256 is shipped in this file, so the download can go
	// straight to the rclone.org mirror (and a direct GitHub asset URL as a fallback) and be verified against the
	// committed hash — with NO call to the GitHub releases API. That API rate-limits unauthenticated callers and
	// returns HTTP 403 from shared CI runner IPs, which was breaking a fresh pinned install (and the smoke test) there.
	if (!latest) {
		const committed = pinnedSha256();
		if (committed) {
			const fileName = 'rclone-' + PINNED_TAG + '-' + suffix + '.zip';
			return {
				tag: PINNED_TAG,
				sha256: committed,
				fileName,
				primaryUrl: 'https://downloads.rclone.org/' + PINNED_TAG + '/' + fileName,       // rclone.org mirror
				fallbackUrl: 'https://github.com/rclone/rclone/releases/download/' + PINNED_TAG + '/' + fileName // direct GitHub asset (same file/checksum) — NOT the rate-limited API
			};
		}
	}
	// Otherwise (a --latest install, or a platform with no committed checksum) resolve the asset via the GitHub API.
	const zipMatch = a => a.name.startsWith('rclone-v') && a.name.endsWith('-' + suffix + '.zip');
	const asset = latest
		? await Net.githubLatestAsset('rclone/rclone', zipMatch)
		: await Net.githubAssetForTag('rclone/rclone', PINNED_TAG, zipMatch);

	// Prefer the COMMITTED checksum for a pinned install, so the download is verified against the value shipped and
	// tested with this Vaultonaut release rather than whatever the source's metadata reports now. --latest cannot be
	// pinned (it is a future, untested version), so it uses the release's published checksum. A platform not in the
	// committed table also falls back to the published checksum.
	let sha256 = (!latest && pinnedSha256()) || asset.sha256;
	if (!sha256) {
		// Fall back to the release's SHA256SUMS file rather than proceeding unverified.
		try {
			const sums = latest
				? await Net.githubLatestAsset('rclone/rclone', a => a.name === 'SHA256SUMS')
				: await Net.githubAssetForTag('rclone/rclone', PINNED_TAG, a => a.name === 'SHA256SUMS');
			const line = (await Net.getText(sums.url)).split(/\r?\n/).find(l => l.trim().endsWith(asset.name));
			if (line) sha256 = line.trim().split(/\s+/)[0];
		} catch (_) {}
	}
	return {
		tag: asset.tag,
		sha256,
		fileName: asset.name,
		primaryUrl: 'https://downloads.rclone.org/' + asset.tag + '/' + asset.name, // rclone.org mirror
		fallbackUrl: asset.url // official GitHub asset (same file, same checksum)
	};
}

// The archive extracts to a versioned folder (rclone-vX.Y.Z-<suffix>/) containing a
// single rclone binary. Lift it up into data/bin and clean up.
async function liftBinary(dir) {
	const nested = (await fsp.readdir(dir)).find(d => d.startsWith('rclone-v'));
	if (!nested) return false;
	const src = path.join(dir, nested, Common.exeName('rclone'));
	const dst = rclonePath();
	let wantHash = null; try { wantHash = await Net.sha256File(src); } catch (_) {} // the NEW binary's hash, taken before the move consumes src
	// renameWithRetry rides out the transient Windows EPERM/EBUSY an antivirus or Search indexer takes on the
	// just-extracted binary (a bare rename would fail the first attempt and report a spurious fresh-install failure);
	// the copyFile fallback covers a cross-volume (EXDEV) staging dir. A genuine lock by a RUNNING engine is still
	// caught by the hash check below, so a silently failed overwrite is reported as a failed lift, not a success.
	try { await Common.renameWithRetry(src, dst); } catch (_) { try { await fsp.copyFile(src, dst); } catch (_) {} }
	if (process.platform !== 'win32') { try { await fsp.chmod(dst, 0o755); } catch (_) {} }
	try { await fsp.rm(path.join(dir, nested), { recursive: true, force: true }); } catch (_) {}
	// Confirm the NEW binary is actually in place, not just that SOMETHING is. On Windows a running engine (a mounted
	// vault) locks rclone.exe, so both the rename and the copy fail and the OLD binary is left behind — existsSync(dst)
	// would still be true and the caller would wrongly record the update as done. Compare the destination to the
	// extracted binary's hash so a silently failed overwrite is reported as a failed lift, not a success.
	if (!fs.existsSync(dst)) return false;
	if (wantHash) { try { return (await Net.sha256File(dst)) === wantHash; } catch (_) { return false; } }
	return true; // could not hash the source (unexpected) — fall back to existence, matching the prior behavior
}

// Once the bundled binary has been verified AND confirmed to run in this process, remember it so ensure() does
// not re-run the synchronous `version` probe on every mount/create (the binary does not change during a run).
// This keeps the recurring callers off a blocking spawnSync, matching resolve()'s own memoization.
let _ranOk = false;
// Clear the once-per-process verification memo, so the NEXT ensure() re-hashes the on-disk engine (and, if it no
// longer matches, re-downloads it) instead of trusting that a binary verified earlier is still the one on disk. The
// periodic self-check calls this when it detects that the cached engine no longer matches its recorded checksum — a
// swap or corruption while the service is running — so its "re-verified, and if needed re-downloaded, on the next
// mount" remediation actually happens in a long-running process rather than only after a restart.
function invalidateVerification() { verifiedThisProcess = false; _ranOk = false; _versionCache = undefined; } // also forget the memoized installed version: the binary, and so its version, may have changed
// Ensure data/bin has a working, verified rclone. Returns { rclone, ok }.
// Coalesce concurrent ensure() calls into ONE download-and-verify. The background auto-installer (startEngineSetup)
// and a real operation (ensureEngine) each call ensure() independently, so without this they launched TWO full ~30 MB
// downloads that raced — wasting bandwidth and, if the process was interrupted mid-download, leaving an orphaned temp.
// While a run is in flight, every other caller AWAITS the same result (it wants the engine ready either way). Keyed on
// `latest` so a deliberate `--latest` install never shares a pinned run's result. On settle the slot clears, so the
// next call re-checks the cache (fast when already installed) or retries a failed one.
const _ensureInFlight = new Map();
function ensure(opts = {}) {
	const key = opts && opts.latest ? 'latest' : 'pinned';
	let p = _ensureInFlight.get(key);
	if (!p) { p = ensureImpl(opts).finally(() => { _ensureInFlight.delete(key); }); _ensureInFlight.set(key, p); }
	return p;
}
// Remove download/extract temps left in the bin dir by a PRIOR run that was hard-killed mid-download (the normal path
// cleans its own temps on both success and failure). Age-gated well past the 20-minute download deadline, so it can
// never remove a temp still being written — single-flight rules out same-process concurrency, and a separate `--latest`
// CLI process on a slow link is the only other possible writer.
async function sweepDownloadTemps(dir) {
	try {
		const now = Date.now();
		for (const name of await fsp.readdir(dir)) {
			if (!/^_rclone_(download|extract)\./.test(name)) continue; // matches the zip, its Net.download `.part-*`, and the extract dir
			const p = path.join(dir, name);
			try { const st = await fsp.stat(p); if (now - st.mtimeMs > 30 * 60 * 1000) await fsp.rm(p, { recursive: true, force: true }); } catch (_) {}
		}
	} catch (_) {}
}
async function ensureImpl(opts = {}) {
	const dir = Common.binDir();
	// A pre-installed engine directory (VAULTONAUT_ENGINE_DIR, e.g. the container's baked, read-only /engine) is already
	// present and correctly owned; skip creating and chmod-ing it, which would fail against a read-only root filesystem.
	if (!Common.binDirIsPreinstalled()) {
		Common.ensureDir(dir);
		await Common.hardenDir(dir).catch(() => {}); // owner-only (chmod on POSIX, an owner-only NTFS ACL on Windows) so no other user can swap the binary — a plain chmod is a no-op on Windows
	}
	const bin = rclonePath();
	// Verify the checksum BEFORE running the binary, so a swapped/corrupt engine is never executed
	// even once; only a verified binary is then confirmed to actually run.
	const cache = await cachedVerified();
	// Currency: when this platform has a committed pinned checksum and the cached engine was installed from a
	// DIFFERENT release tag than the current pin (a Vaultonaut update moved the pin, a prior --latest install, or a
	// legacy install with no tag recorded), the cached engine is not the build tested with this release — fall through
	// and re-download the pinned version, verified against the committed checksum. Skipped for --latest (which opts
	// into the newest, not the pin) and once the engine is already confirmed this process (_ranOk). If the re-download
	// cannot happen (offline), fallback() below still returns the working cached engine, so nothing ever breaks.
	let stale = false;
	if (!_ranOk && !opts.latest && pinnedSha256()) { stale = (await recordedTag()) !== PINNED_TAG; }
	if (cache === 'ok' && !stale && (_ranOk || await works(bin))) { _ranOk = true; return { rclone: bin, ok: true }; }
	if (stale && cache === 'ok') log('Updating the bundled engine to the version tested with this release (' + PINNED_TAG + ').');

	// When a re-download isn't possible (offline, or no checksum published), fall back ONLY to the already-installed
	// BUNDLED engine, and only if it passes its checksum and actually runs. NEVER a system rclone on PATH: it could
	// be any version with different crypt behavior, which could corrupt or misread a vault — so we fail closed
	// instead, and the caller's clear "run setup while online" message tells the user what to do.
	const fallback = async () => {
		if (cache === 'mismatch' || cache === 'unverifiable') {
			// A checksum is recorded and the binary either FAILED it (mismatch) or could not be hashed to compare
			// (unverifiable). Either way it is not verified, so it must NOT be run — fail closed until it can be
			// re-downloaded and verified.
			log(cache === 'mismatch'
				? 'The cached engine failed checksum verification and cannot be re-downloaded right now — it will not be used.'
				: 'The cached engine could not be checksum-verified right now and will not be used until it can be re-downloaded and verified.');
			return { rclone: null, ok: false };
		}
		// 'unrecorded' (a legacy install with no sidecar) or 'absent'. We only reach here when a fresh verified
		// download is NOT possible (offline / no release / no published checksum) — when it IS, ensure() re-downloaded
		// and verified above instead. Accept the bundled binary only if it exists and RUNS; and for a legacy
		// 'unrecorded' binary, record its hash now (trust-on-first-use) so later runs are checked against it. This is
		// the unavoidable offline case — online, 'unrecorded' is re-verified against the official release, never TOFU'd.
		if (await works(bin)) {
			if (cache === 'unrecorded') { try { await writeSidecar(await Net.sha256File(bin)); } catch (_) {} }
			_resolvedBin = bin; return { rclone: bin, ok: true };
		}
		return { rclone: null, ok: false };
	};

	let rel;
	try { rel = await resolveRelease(opts); }
	catch (e) {
		if (e && e.code === 'NO_ASSET') log('No engine build is published for this platform (' + process.platform + '/' + process.arch + ') — the release naming may have changed.');
		else log('Could not reach the engine release servers (offline?): ' + e.message);
		rel = null;
	}
	if (!rel) return await fallback();
	if (!rel.sha256) { log('Refusing to install the engine without a verifiable checksum.'); return await fallback(); }

	log('Setting up the bundled engine (' + rel.tag + ', one-time download, checksum-verified)…');
	await sweepDownloadTemps(dir); // clear any temp orphaned by a prior hard-killed download before starting a fresh one
	// Download to a PER-PROCESS temp zip and extract into a PER-PROCESS temp folder, then lift the binary into place.
	// ensure() coalesces concurrent callers into one run (see above), so a second download no longer races this one; the
	// unique per-process temp paths remain as belt-and-suspenders (e.g. a separate `--latest` CLI process), and the final
	// rename into data/bin is atomic and idempotent (identical verified bytes either way).
	const stamp = process.pid + '-' + Date.now().toString(36);
	const zip = path.join(dir, '_rclone_download.' + stamp + '.zip');
	const exdir = path.join(dir, '_rclone_extract.' + stamp);
	const cleanup = async () => { try { await fsp.unlink(zip); } catch (_) {} try { await fsp.rm(exdir, { recursive: true, force: true }); } catch (_) {} };
	try {
		try { await Net.download(rel.primaryUrl, zip, { label: 'engine', expectedSha256: rel.sha256 }); }
		catch (e1) { log('Primary source failed (' + e1.message + '); trying the official GitHub source…'); await Net.download(rel.fallbackUrl, zip, { label: 'engine', expectedSha256: rel.sha256 }); }
		await Net.unzip(zip, exdir);
		const lifted = await liftBinary(exdir);
		await cleanup();
		if (lifted && await works(bin)) {
			// Record the INSTALLED binary's own hash (not the zip's) so a later swap of
			// the cached file is detected. The zip's checksum already verified the
			// download above.
			try { await writeSidecar(await Net.sha256File(bin)); } catch (_) {}
			await writeTagSidecar(rel.tag); // record the installed tag so a later pin bump is detected and re-downloaded
			verifiedThisProcess = true; _ranOk = true;
			// A fresh binary is now in place. Drop any version memoized from the PRE-update engine (the boot self-check
			// may have probed the old binary before this first-run download finished), so the next installedVersion()
			// re-reads the installed build and the "update the engine" hint clears on its own — no restart needed.
			_versionCache = undefined;
			log('Bundled engine ready (checksum verified).');
			return { rclone: bin, ok: true };
		}
		if (!lifted) {
			// The freshly downloaded engine could not be moved into place. The usual cause is Windows: a running engine
			// (a mounted vault) holds rclone.exe open, so it cannot be overwritten and the OLD binary stays. Do NOT
			// record the new tag or hash — that would falsely mark the update as applied and stop the next run from
			// retrying, leaving the on-disk binary and the recorded pin permanently out of step. Keep using the existing
			// verified engine for now (fallback), so nothing breaks; the update completes on the next setup once no vault
			// is mounted. On a FIRST install there is no old engine to fall back to, so fallback fails closed as before.
			log('The engine update could not be applied while the current engine is in use (a mounted vault is holding it open). The existing engine is still used; unmount all vaults, then run setup again to finish the update.');
			return await fallback();
		}
		log('Engine binary missing after extract.');
		return { rclone: null, ok: false };
	} catch (e) {
		await cleanup();
		log('Engine setup failed: ' + e.message);
		return { rclone: null, ok: false };
	}
}

// Resolve the bundled rclone path WITHOUT downloading — ALWAYS the bundled engine, NEVER a system rclone on PATH
// (see resolve() below for why). The result is memoized for the process so the recurring callers (the 12s health
// tick's autoLockTick, unmount drain, etc.) don't re-spawn a blocking `rclone version` probe every time — the
// engine binary does not change during a run. Only the PRESENT-file path is cached, so a call made before the
// engine is installed simply retries until the bundled binary exists.
let _resolvedBin = null;
// Passive integrity check for the boot watchdog: re-hash the installed engine binary and compare it to
// the checksum recorded when it was downloaded and verified against the official release. Purely
// read-only — never re-downloads, never rewrites the sidecar — so it is safe to run on any tick. Returns
// 'ok', 'mismatch' (the binary changed since it was verified — possibly swapped or tampered),
// 'unrecorded' (no recorded checksum to compare, e.g. a legacy install), or 'absent' (no binary yet).
// Hashing reads the file only (no spawn), and any error degrades to 'absent' rather than throwing.
async function integrityStatus() {
	// Reuse the one shared comparison so the watchdog and the run-time gate never disagree on authenticity. A
	// transient can't-hash ('unverifiable') reads as not-verified for the warn-only watchdog.
	const state = await checksumState();
	return state === 'unverifiable' ? 'absent' : state; // 'ok' | 'mismatch' | 'unrecorded' | 'absent'
}

// Passive readiness check for the status poll: is a verified, runnable engine ALREADY installed? It NEVER
// downloads and never runs a long op — only the cheap, bounded checks (checksum match + a 4s `version` probe) —
// so doctor() can report readiness instantly on a fresh install and let the caller trigger the (background)
// download, instead of blocking the poll on a tens-of-MB first-run install. Returns the same { rclone, ok } shape
// as ensure(). A binary that is present but not yet checksum-verified reads as not-ready (ensure() will verify it).
async function probe() {
	const bin = rclonePath();
	if ((await checksumState()) !== 'ok') return { rclone: null, ok: false };
	if (!(await works(bin))) return { rclone: null, ok: false };
	return { rclone: bin, ok: true };
}

function resolve() {
	if (_resolvedBin) return _resolvedBin;
	const bin = rclonePath();
	// Pure path getter — it must NEVER spawn (it is reached synchronously on teardown/tick paths where a spawned
	// probe could stall the event loop). It ALWAYS returns the bundled engine path, never a system `rclone` on
	// PATH: a system rclone could be any version with different crypt behavior or flags, so using it — even as a
	// fallback — could corrupt or misread a vault. If the bundled engine is not installed yet, a caller that spawns
	// this path fails cleanly with "not found" (and the caller's message points to `setup`), which is what we want.
	// The memo is set only once the file is present, so a call made before install upgrades on a later call.
	if (fs.existsSync(bin)) _resolvedBin = bin;
	return bin;
}

// Is the installed engine binary still on disk? A cheap, non-blocking existence check — NO hashing and NO spawn — so
// the readiness poll can confirm a once-installed engine has not vanished (e.g. an anti-virus quarantine that removes
// the downloaded binary after the fact) without paying for a full re-verify every tick. Only a genuinely MISSING
// file (ENOENT) counts as absent; a transient permission/busy error is treated as present so a verified install is
// never dropped over a momentary filesystem hiccup. One source of truth for "where the engine lives" (rclonePath()).
async function isPresent() {
	try { await fsp.access(rclonePath()); return true; }
	catch (e) { return !(e && e.code === 'ENOENT'); } // absent ONLY on a definite "file not found"; any other error (permission, busy, or an odd error with no code) keeps the verified install trusted rather than dropping it over a momentary hiccup
}

// The installed engine's version as "vX.Y.Z", or null when it can't be determined. A bounded, best-effort spawn used
// by the boot self-check to warn on drift from the tested pin; it must never throw or block, and it never runs a
// system binary (only the bundled one). Memoized for the process, but the memo is CLEARED whenever the engine is
// (re)installed by ensure() or its verification is invalidated — so a first-run download or an integrity re-check
// re-probes the new binary instead of returning a version captured before the engine changed.
let _versionCache;
async function installedVersion() {
	if (_versionCache !== undefined) return _versionCache;
	try {
		const r = await Common.runCmd(rclonePath(), ['version'], { timeout: 4000 });
		const m = r.ok ? /rclone\s+v?(\d+\.\d+\.\d+)/i.exec(String(r.stdout || '')) : null;
		_versionCache = m ? ('v' + m[1]) : null;
	} catch (_) { _versionCache = null; }
	return _versionCache;
}

module.exports = { ensure, probe, resolve, isPresent, integrityStatus, installedVersion, invalidateVerification, PINNED_TAG, PINNED_SHA256, pinnedSha256, archiveSuffix, rcloneArch };
module.exports._test = { sweepDownloadTemps }; // test-only: enginedownload.js exercises the orphan-temp sweep
module.exports._resolveRelease = resolveRelease; // test-only: verify a pinned install resolves without the GitHub API
