'use strict';
// lib/test/passwordfieldhardening.js — guard for a DATA-LOSS-CRITICAL invariant.
//
// Vault password boxes are authored as `type="text" class="mask"` (CSS-masked) so password managers do not engage, but
// a real `type="text"` field is subject to OS text substitution (smart quotes/dashes, user replacements). A character
// altered silently as the user types into a CREATE box seals the key slot with a password they can never reproduce — a
// permanent, invisible "wrong password" and, with no recovery enrolled, unrecoverable data. The fix (and the reason
// this guard exists): a startup enhancement in app.js converts every `input.mask` to a real `type="password"` input
// (which every browser/OS exempts from substitution and autocorrect), drops the CSS mask, and adds a reveal toggle so
// the user can verify exactly what they typed. It must also catch fields injected into dialogs after load, and must
// re-hide a revealed field on form reset so a visible state never carries to the next password.
//
// If that enhancement is removed/weakened, or a new password field is authored without `class="mask"` (so the sweep
// never hardens it), the lockout bug returns silently — every other test still green. This pins all of it, statically.
//
// Run:  node lib/test/passwordfieldhardening.js

const fs = require('fs');
const path = require('path');

let failures = 0;
function ok(name, cond) { console.log((cond ? '  ok   ' : '  FAIL ') + name); if (!cond) failures++; }

const pub = path.join(__dirname, '..', 'webserver', 'public');
const app = fs.readFileSync(path.join(pub, 'js', 'app.js'), 'utf8');
const css = fs.readFileSync(path.join(pub, 'css', 'app.css'), 'utf8');
const ejs = fs.readFileSync(path.join(pub, 'views', 'index.ejs'), 'utf8');

// 1) The hardening enhancement exists and does the critical things. Scope the checks to its IIFE so an unrelated match
//    elsewhere cannot satisfy them.
const block = (app.match(/function hardenPasswordFields\(\)\s*\{[\s\S]*?\n\}\)\(\);/) || [''])[0]
	|| (app.match(/hardenPasswordFields[\s\S]{0,6000}/) || [''])[0];
ok('the password-field hardening enhancement is present', /hardenPasswordFields/.test(app));
ok('it converts masked fields to a real type="password" input (the critical substitution fix)', /\.type\s*=\s*'password'/.test(block));
ok('it only hardens input.mask fields (the markup contract)', /matches\('input\.mask'\)/.test(block));
ok('it drops the CSS text-mask class so native masking takes over', /classList\.remove\('mask'\)/.test(block));
ok('it sweeps the document at startup', /sweep\(document\)/.test(block));
ok('it watches for dialog-injected fields via MutationObserver', /new MutationObserver/.test(block));
ok('it adds a reveal toggle so the user can verify what they typed', /pw-reveal/.test(block));
ok('it re-hides a revealed field on form reset (no carry-over to the next password)', /hidePwReveals/.test(block) && /addEventListener\('reset'/.test(block));

// 2) The pre-hydration (and no-JS) frame must still mask: the CSS text-security rule stays until harden() swaps to a
//    real password input and removes the class.
ok('CSS still masks input.mask before the JS runs (-webkit-text-security)', /input\.mask\s*\{[^}]*-webkit-text-security:\s*disc/.test(css));

// 3) Markup contract: every statically-authored password field must carry class="mask" (so the sweep hardens it) or
//    already be type="password". A new password input authored as bare type="text" is the exact regression. Match each
//    <input …> tag and flag any whose id/name reads as a password that is neither masked nor a real password input.
const tags = ejs.match(/<input\b[^>]*>/gi) || [];
const pwish = tags.filter(t => /\b(?:id|name)="[^"]*(?:passwd|password|passphrase|\bpw\b|pwd)[^"]*"/i.test(t));
ok('found the known static password fields to check', pwish.length >= 4);
const unsafe = pwish.filter(t => !/\btype="password"/i.test(t) && !/class="[^"]*\bmask\b[^"]*"/i.test(t));
ok('every static password field is class="mask" or type="password"' + (unsafe.length ? ' (unsafe: ' + unsafe.map(t => (t.match(/(?:id|name)="([^"]*)"/i) || [])[1]).join(', ') + ')' : ''), unsafe.length === 0);

if (failures) { console.log('\n' + failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('\nALL PASSWORD-FIELD-HARDENING CHECKS PASSED');
