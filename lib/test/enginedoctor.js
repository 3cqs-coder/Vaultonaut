'use strict';
// lib/test/enginedoctor.js — engine READINESS must not flap. Once the encryption engine has been verified AND
// installed in this process, the doctor (which feeds the dashboard's "engine is not set up yet" banner) must keep
// reporting it ready even if a later passive re-probe transiently fails — e.g. the bounded `version` spawn exceeds
// its short timeout under VM/AV load, or the binary is momentarily unreadable. The binary does not un-install
// itself, so a transient probe hiccup must NEVER flip the UI back to a fresh-install "not set up / downloads on
// first use" state. Authenticity is re-checked separately by the integrity watchdog; this is only readiness.
//
// This pins the backend decision in refreshDoctor(). The UI-tile side (ok → good, !ok && !downloading → error
// banner, downloading → "setting up") is covered by lib/test/dashboard.js. Engine-free and spawn-free (every
// external seam is stubbed), so it is deterministic and runs on every platform and CI runner.
//
// Run:  node lib/test/enginedoctor.js   (no engine, no network, no spawn)

const RcloneSetup = require('../platform/RcloneSetup');
const Driver = require('../platform/Driver');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

// --- Stub every external seam the doctor touches, so the test is hermetic (no download, no spawn, no real driver
//     detection) and deterministic on any OS. We restore them at the end. ---
const orig = { ensure: RcloneSetup.ensure, probe: RcloneSetup.probe, resolve: RcloneSetup.resolve, detect: Driver.detect };
let probeCalls = 0;
Driver.detect = async () => ({ ok: true, name: 'test-driver', detail: '', install: null });
RcloneSetup.resolve = () => '/fake/engine/rclone';

const Vault = require('../vault/Vault');

async function main() {
	// 1. BEFORE the engine is installed this process, the doctor leans on the passive probe. A not-ok probe with no
	//    install in flight reads as "not ready, not downloading" — exactly the first-run state the banner is for.
	probeCalls = 0;
	RcloneSetup.probe = async () => { probeCalls++; return { ok: false, rclone: null }; };
	let d = await Vault.doctor();
	ok('before install: a not-ok probe reports the engine as not ready', d && d.engine && d.engine.ok === false);
	ok('before install: it is not reported as downloading (no install in flight)', d.engine.downloading === false);
	ok('before install: the passive probe IS consulted', probeCalls >= 1);

	// 2. Install the engine this process via the background installer (stubbed ensure() succeeds). This is the only
	//    thing that flips the readiness signal; it also drops the cached doctor so the next read re-evaluates.
	RcloneSetup.ensure = async () => ({ ok: true, rclone: '/fake/engine/rclone' });
	await Promise.resolve(Vault.startEngineSetup()); // resolves once the stubbed install completes

	// 3. Now make the passive re-probe FAIL transiently (the real-world flake: a slow/absent `version` spawn). The
	//    doctor must still report the engine ready, and must NOT even call the flaky probe — it trusts the install.
	probeCalls = 0;
	RcloneSetup.probe = async () => { probeCalls++; return { ok: false, rclone: null }; };
	d = await Vault.doctor();
	ok('after install: a transient probe failure does NOT flip readiness to not-ready', d.engine.ok === true);
	ok('after install: the ready engine carries the resolved binary path', d.engine.rclone === '/fake/engine/rclone');
	ok('after install: the flaky re-probe is not consulted at all (install is trusted)', probeCalls === 0);

	// Restore the real seams so a combined run of the suite is unaffected.
	RcloneSetup.ensure = orig.ensure; RcloneSetup.probe = orig.probe; RcloneSetup.resolve = orig.resolve; Driver.detect = orig.detect;

	console.log('\n' + (failures ? failures + ' CHECK(S) FAILED' : 'ALL ENGINE-DOCTOR CHECKS PASSED'));
	process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
