'use strict';
// lib/test/tokenscopes.js — SEC-03 scoped, expiring API tokens. Extends the plain api-token model (see apitoken.js)
// with least privilege and expiry, WITHOUT breaking existing tokens:
//   • a new token defaults to least privilege (read) and a 90-day expiry;
//   • an explicit scope (read/write/admin) and days window are honored; days<=0 / never:true mints a non-expiring one;
//   • resolveApiToken reports { ok, scope, legacy, expired } and verifyApiToken stays a boolean;
//   • an EXPIRED token fails closed (ok:false), so it stops working on its own;
//   • a LEGACY token (no scope/expiry fields, as minted before this change) still verifies and counts as admin, and
//     the list flags it so the owner can re-mint — backward compatibility is preserved.
// Exercises the Vault helpers against the test data dir; no engine, mount, or network.
//
// Run:  node lib/test/tokenscopes.js

const crypto = require('crypto');
const Vault = require('../vault/Vault');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

function sha256hex(s) { return crypto.createHash('sha256').update(String(s), 'utf8').digest('hex'); }

async function clearTokens() { for (const t of await Vault.listApiTokens()) await Vault.revokeApiToken(t.id); }

// Inject a crafted token entry (with a known plaintext) straight into settings, so expiry/legacy shapes can be tested
// deterministically without waiting real time.
async function injectToken(entry) {
	const s = await Vault.getSettings();
	const ui = s.ui || {};
	const list = Array.isArray(ui.apiTokens) ? ui.apiTokens : [];
	await Vault.setSettings({ ui: { ...ui, apiTokens: [...list, entry] } });
}

async function main() {
	await clearTokens();

	// ── Defaults: least privilege + expiry ──
	const def = await Vault.createApiToken('default token');
	ok('a new token defaults to the read scope (least privilege)', def.scope === 'read');
	ok('a new token has an expiry by default', typeof def.expiresAt === 'string' && Date.parse(def.expiresAt) > Date.now());
	const defResolved = await Vault.resolveApiToken(def.token);
	ok('resolveApiToken reports ok + the scope', defResolved.ok === true && defResolved.scope === 'read' && defResolved.legacy === false);
	ok('verifyApiToken stays a boolean for a valid token', (await Vault.verifyApiToken(def.token)) === true);

	// ── Explicit scope + window ──
	const w = await Vault.createApiToken('writer', { scope: 'write', days: 30 });
	ok('an explicit write scope is stored', (await Vault.resolveApiToken(w.token)).scope === 'write');
	const a = await Vault.createApiToken('admin', { scope: 'admin', never: true });
	ok('never:true mints a non-expiring token', a.expiresAt === null);
	ok('an admin token resolves to admin scope', (await Vault.resolveApiToken(a.token)).scope === 'admin');
	const bad = await Vault.createApiToken('bad scope', { scope: 'superuser' });
	ok('an unknown scope falls back to read (never silently escalates)', bad.scope === 'read');

	// ── listApiTokens surfaces scope/expiry/last-used/legacy, never the hash ──
	const list = await Vault.listApiTokens();
	ok('the list carries scope/expiresAt/legacy for each token', list.every(t => 'scope' in t && 'expiresAt' in t && 'legacy' in t && !('hash' in t)));

	// ── last-used stamping: null until used, set after resolve ──
	const u = await Vault.createApiToken('used', { scope: 'read' });
	ok('a fresh token has no last-used time', (await Vault.listApiTokens()).find(t => t.id === u.id).lastUsedAt == null);
	await Vault.resolveApiToken(u.token);
	// The coarse stamp is written best-effort (fire-and-forget); give the microtask queue a tick to flush it.
	await new Promise(r => setTimeout(r, 50));
	ok('resolving a token records a last-used time', (await Vault.listApiTokens()).find(t => t.id === u.id).lastUsedAt != null);

	await clearTokens();

	// ── Expired token fails closed ──
	const expiredPlain = 'vdt_expired_example_token_value_123456';
	await injectToken({ id: 'exp1', label: 'expired', hash: sha256hex(expiredPlain), createdAt: new Date(Date.now() - 100 * 86400000).toISOString(), scope: 'admin', expiresAt: new Date(Date.now() - 86400000).toISOString(), lastUsedAt: null });
	const expRes = await Vault.resolveApiToken(expiredPlain);
	ok('an expired token resolves ok:false, expired:true', expRes.ok === false && expRes.expired === true);
	ok('verifyApiToken returns false for an expired token', (await Vault.verifyApiToken(expiredPlain)) === false);
	ok('the list flags the expired token', (await Vault.listApiTokens()).find(t => t.id === 'exp1').expired === true);

	await clearTokens();

	// ── Legacy token (no scope/expiry fields) still works and counts as admin ──
	const legacyPlain = 'vdt_legacy_example_token_value_7890abcd';
	await injectToken({ id: 'leg1', label: 'legacy', hash: sha256hex(legacyPlain), createdAt: new Date(Date.now() - 10 * 86400000).toISOString() });
	const legRes = await Vault.resolveApiToken(legacyPlain);
	ok('a legacy token still verifies', legRes.ok === true);
	ok('a legacy token counts as admin (full access preserved)', legRes.scope === 'admin' && legRes.legacy === true);
	const legList = (await Vault.listApiTokens()).find(t => t.id === 'leg1');
	ok('the list flags a legacy token and reports it admin/no-expiry', legList.legacy === true && legList.scope === 'admin' && legList.expiresAt === null);

	await clearTokens();
	if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
	console.log('\nALL TOKEN-SCOPE CHECKS PASSED');
}
main().catch((e) => { console.error(e); process.exit(1); });
