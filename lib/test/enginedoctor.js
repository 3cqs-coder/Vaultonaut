'use strict';
// lib/test/enginedoctor.js — engine READINESS must not flap, and must stay honest. Once the encryption engine has
// been verified AND installed in this process, the doctor (which feeds the dashboard's "engine is not set up yet"
// banner) must keep reporting it ready even if a later passive re-probe transiently fails — e.g. the bounded
// `version` spawn exceeds its short timeout under VM/AV load, or the binary is momentarily unreadable. The binary
// does not un-install itself, so a transient probe hiccup must NEVER flip the UI back to a fresh-install "not set up
// / downloads on first use" state. BUT if the installed binary actually VANISHES later (e.g. an anti-virus
// quarantine removes it), readiness must notice via a cheap presence check, report honestly, and drop the trusted
// flag so the background installer re-fetches it. Authenticity is re-checked separately by the integrity watchdog.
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
//     detection, no real filesystem) and deterministic on any OS. We restore them at the end. ---
const orig = { ensure: RcloneSetup.ensure, probe: RcloneSetup.probe, resolve: RcloneSetup.resolve, isPresent: RcloneSetup.isPresent, detect: Driver.detect };
let probeCalls = 0, present = true;
Driver.detect = async () => ({ ok: true, name: 'test-driver', detail: '', install: null });
RcloneSetup.resolve = () => '/fake/engine/rclone';
RcloneSetup.isPresent = async () => present; // flip `present` to simulate the binary being quarantined/removed later
RcloneSetup.probe = async () => { probeCalls++; return { ok: false, rclone: null }; }; // default: a FAILING passive probe (the transient flake / absent binary)

const Vault = require('../vault/Vault');
const freshDoctor = () => Vault._refreshDoctor(); // bypass the doctor() cache TTL so each transition is evaluated now

async function main() {
	// 1. BEFORE the engine is installed this process, the doctor leans on the passive probe. A not-ok probe with no
	//    install in flight reads as "not ready, not downloading" — exactly the first-run state the banner is for.
	probeCalls = 0; present = true;
	let d = await freshDoctor();
	ok('before install: a not-ok probe reports the engine as not ready', d && d.engine && d.engine.ok === false);
	ok('before install: it is not reported as downloading (no install in flight)', d.engine.downloading === false);
	ok('before install: the passive probe IS consulted', probeCalls >= 1);

	// 2. Install the engine this process via the background installer (stubbed ensure() succeeds). This is the only
	//    thing that flips the readiness signal to trusted.
	RcloneSetup.ensure = async () => ({ ok: true, rclone: '/fake/engine/rclone' });
	await Promise.resolve(Vault.startEngineSetup());

	// 3. Now make the passive re-probe FAIL transiently (the real-world flake: a slow/absent `version` spawn) while the
	//    binary is still present. The doctor must still report the engine ready, and must NOT call the flaky probe.
	probeCalls = 0; present = true;
	d = await freshDoctor();
	ok('after install: a transient probe failure does NOT flip readiness to not-ready', d.engine.ok === true);
	ok('after install: the ready engine carries the resolved binary path', d.engine.rclone === '/fake/engine/rclone');
	ok('after install: the flaky re-probe is not consulted at all (install is trusted)', probeCalls === 0);

	// 4. The installed binary VANISHES (e.g. an anti-virus quarantine). The cheap presence check must catch it: the
	//    doctor reports honestly (falls back to the probe) instead of a stale "ready", so the UI stops claiming an
	//    engine that is gone is ready.
	probeCalls = 0; present = false;
	d = await freshDoctor();
	ok('vanished binary: readiness is honest (not reported ready)', d.engine.ok === false);
	ok('vanished binary: the presence check sends it back through the probe', probeCalls >= 1);

	// 5. SELF-HEAL: because the trusted flag was dropped in step 4, the background installer runs again and restores
	//    readiness once the binary is back — no restart and no mount needed.
	present = true; // binary restored (e.g. released from quarantine, or re-fetched)
	await Promise.resolve(Vault.startEngineSetup());
	probeCalls = 0;
	d = await freshDoctor();
	ok('self-heal: readiness recovers to ready after the binary returns and the installer re-runs', d.engine.ok === true);
	ok('self-heal: the trusted path is back (no probe needed)', probeCalls === 0);

	// Restore the real seams so a combined run of the suite is unaffected.
	RcloneSetup.ensure = orig.ensure; RcloneSetup.probe = orig.probe; RcloneSetup.resolve = orig.resolve; RcloneSetup.isPresent = orig.isPresent; Driver.detect = orig.detect;

	console.log('\n' + (failures ? failures + ' CHECK(S) FAILED' : 'ALL ENGINE-DOCTOR CHECKS PASSED'));
	process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
