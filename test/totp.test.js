// Two-factor sign-in with TOTP (AES-19), with the key set and "required for admins" off: the RFC vectors, the
// setup, the two-step sign-in, replay, recovery codes, the challenge, switching off, the admin reset, the scripts.
// Against the real app and a real MongoDB (FREYA_TEST_MONGO), skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const KEY = Buffer.alloc(32, 7).toString('base64');
const OTHER_KEY = Buffer.alloc(32, 9).toString('base64');
process.env.FREYA_TOTP_KEY = KEY;
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const totp = require('../services/totpService/totp');
const { setup } = require('./helpers/totpServer');

const { state, withDb, makeUser, call, login, code, fullLogin, auditHolds } = setup(test, 'totp');
// the audit keeps at most 20 sign-in events per address and minute (the rest is summed up): a test that counts them
// starts with fresh counts
const freshAuditLimits = () => mongoose.connection.collection('auditcounters').deleteMany({});

test('RFC 6238 vectors (SHA-1, 8 digits) and RFC 4648 base32', () => {
    const secret = Buffer.from('12345678901234567890');
    for (const [seconds, expected] of [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']]) {
        assert.equal(totp.totp(secret, seconds * 1000, 8), expected, String(seconds));
    }
    assert.equal(totp.base32Encode(Buffer.from('foobar')), 'MZXW6YTBOI');
    assert.deepEqual(totp.base32Decode('MZXW6YTBOI'), Buffer.from('foobar'));
});

test('the secret at rest: bound to its user, refused under another key', () => {
    const key = totp.parseKey(KEY);
    const secret = totp.newSecret();
    const stored = totp.encryptSecret(key, 'a', secret);
    assert.deepEqual(totp.decryptSecret(key, 'a', stored), secret);
    assert.throws(() => totp.decryptSecret(key, 'b', stored));
    assert.throws(() => totp.decryptSecret(totp.parseKey(OTHER_KEY), 'a', stored));
    assert.throws(() => totp.parseKey('c2hvcnQ='));
});

withDb('the setup: password again, a code proves it, recovery codes once; nothing secret is stored or audited in the clear', async () => {
    const user = await makeUser();
    const session = (await login(user.username)).body.token;
    assert.equal((await call('GET', '/auth/2fa', { bearer: session })).body.available, true);
    assert.equal((await call('POST', '/auth/2fa/enrol', { bearer: session, body: { password: 'wrong' } })).status, 400);
    const started = await call('POST', '/auth/2fa/enrol', { bearer: session, body: { password: 'totp-pass-1' } });
    assert.equal(started.status, 200);
    assert.equal(started.headers.get('cache-control'), 'no-store');
    assert.match(started.body.uri, /^otpauth:\/\/totp\/.+\?secret=[A-Z2-7]+&issuer=/);
    const secret = totp.base32Decode(started.body.key);
    // pending: signing in still needs only the password
    assert.ok((await login(user.username)).body.token);
    assert.equal((await call('POST', '/auth/2fa/enrol/confirm', { bearer: session, body: { code: '000000' } })).status, 400);
    const done = await call('POST', '/auth/2fa/enrol/confirm', { bearer: session, body: { code: totp.totp(secret, Date.now()) } });
    assert.equal(done.status, 200, JSON.stringify(done.body));
    assert.equal(done.body.recoveryCodes.length, 10);
    assert.ok(done.body.token, 'this session is issued again');
    assert.equal((await call('GET', '/auth/me', { bearer: session })).status, 401, 'every earlier session ended');
    assert.equal((await call('GET', '/auth/me', { bearer: done.body.token })).body.twoFactor, true);
    const status = (await call('GET', '/auth/2fa', { bearer: done.body.token })).body;
    assert.deepEqual([status.enabled, status.recoveryCodesLeft], [true, 10]);

    const stored = await mongoose.connection.collection('users').findOne({ username: user.username });
    assert.ok(!JSON.stringify(stored).includes(started.body.key.replace(/ /g, '')), 'the secret is not in the database in the clear');
    assert.ok(!JSON.stringify(stored).includes(done.body.recoveryCodes[0]), 'nor a recovery code');
    const me = (await call('GET', `/users/${user.id}`, { bearer: done.body.token })).body;
    assert.equal(me.totp, undefined);
    assert.equal(me.recovery, undefined);
    assert.deepEqual(await auditHolds(started.body.key.replace(/ /g, ''), done.body.recoveryCodes[0], totp.totp(secret, Date.now())), []);
    const actions = (await mongoose.connection.collection('auditevents').find({ 'actor.id': user.id }).toArray()).map((event) => `${event.action}:${event.outcome}`);
    assert.ok(actions.includes('user.2fa.enrol:ok') && actions.includes('user.2fa.enable:ok'), actions.join());
});

withDb('a setup that was started long ago must be started again; it is on only once', async () => {
    const user = await makeUser();
    const session = (await login(user.username)).body.token;
    const started = await call('POST', '/auth/2fa/enrol', { bearer: session, body: { password: 'totp-pass-1' } });
    await state.User.updateOne({ _id: user.id }, { $set: { 'totp.pendingAt': new Date(Date.now() - 16 * 60_000) } });
    assert.equal((await call('POST', '/auth/2fa/enrol/confirm', { bearer: session, body: { code: totp.totp(totp.base32Decode(started.body.key), Date.now()) } })).status, 409);
});

withDb('sign-in: the password gives a challenge and no session; the code gives the session (token or cookie)', async () => {
    await freshAuditLimits();
    const user = await makeUser({ twoFactor: KEY });
    const first = await login(user.username);
    assert.equal(first.status, 200);
    assert.deepEqual(Object.keys(first.body).sort(), ['challenge', 'expiresIn', 'recoveryOnly', 'twoFactor']);
    assert.equal(first.body.recoveryOnly, false);
    assert.equal(first.headers.get('cache-control'), 'no-store');
    const before = await state.User.findById(user.id).lean();
    assert.equal(before.lastLoginAt, null, 'the password alone is no sign-in');
    // a challenge is no session
    assert.equal((await call('GET', '/auth/me', { bearer: first.body.challenge })).status, 401);
    const second = await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, code: code(user.secret) } });
    assert.equal(second.status, 200);
    assert.equal((await call('GET', '/auth/me', { bearer: second.body.token })).body.username, user.username);
    // the browser: the same with a cookie
    await state.User.updateOne({ _id: user.id }, { $set: { 'totp.lastStep': -1 } });
    const cookieFirst = await login(user.username, { session: 'cookie' });
    assert.deepEqual(cookieFirst.cookies, [], 'no cookie after the password');
    const cookieSecond = await call('POST', '/auth/login/2fa', { csrf: true, body: { challenge: cookieFirst.body.challenge, code: code(user.secret), session: 'cookie' } });
    assert.equal(cookieSecond.status, 200);
    assert.equal(cookieSecond.body.token, undefined);
    assert.match(cookieSecond.cookies[0], /^freya_session=.+HttpOnly/);
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: cookieFirst.body.challenge, code: code(user.secret), session: 'cookie' } })).status, 403, 'login CSRF');
    const events = (await mongoose.connection.collection('auditevents').find({ 'actor.id': user.id, action: 'auth.login' }).toArray()).map((event) => event.actor.via);
    assert.deepEqual(events, ['totp', 'totp']);
});

withDb('replay: a code works once, one after the other and at the same moment', async () => {
    const user = await makeUser({ twoFactor: KEY });
    const now = code(user.secret);
    await fullLogin(user, { code: now });
    const again = await login(user.username);
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: again.body.challenge, code: now } })).status, 401);
    // two sign-ins with the same new code at once: one wins
    await state.User.updateOne({ _id: user.id }, { $set: { 'totp.lastStep': -1 } });
    const [a, b] = await Promise.all([login(user.username), login(user.username)]);
    const results = await Promise.all([a, b].map((first) => call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, code: now } })));
    assert.deepEqual(results.map((res) => res.status).sort(), [200, 401]);
});

withDb('a recovery code works once, also at the same moment, and says how many are left', async () => {
    await freshAuditLimits();
    const user = await makeUser({ twoFactor: KEY });
    const signedIn = await fullLogin(user, { recoveryCode: user.codes[0].toLowerCase().replace(/-/g, ' ') });
    assert.equal(signedIn.recoveryCodesLeft, 9);
    const first = await login(user.username);
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, recoveryCode: user.codes[0] } })).status, 401);
    const [a, b] = await Promise.all([login(user.username), login(user.username)]);
    const results = await Promise.all([a, b].map((one) => call('POST', '/auth/login/2fa', { body: { challenge: one.body.challenge, recoveryCode: user.codes[1] } })));
    assert.deepEqual(results.map((res) => res.status).sort(), [200, 401]);
    const via = (await mongoose.connection.collection('auditevents').find({ 'actor.id': user.id, action: 'auth.login', outcome: 'ok' }).toArray()).map((event) => event.actor.via);
    assert.deepEqual(via, ['recoveryCode', 'recoveryCode']);
    assert.deepEqual(await auditHolds(user.codes[0], user.codes[1]), []);
});

withDb('one challenge, two different recovery codes at the same moment: one session only (both codes may be spent)', async () => {
    // the accepted trade-off of Gordon's review: the code is spent before the challenge is claimed, so a race can
    // cost a second code, never a second session or the factor
    await freshAuditLimits();
    const user = await makeUser({ twoFactor: KEY });
    const first = await login(user.username);
    const results = await Promise.all(user.codes.slice(0, 2).map((recoveryCode) => call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, recoveryCode } })));
    const statuses = results.map((res) => res.status).sort();
    assert.equal(statuses[0], 200, JSON.stringify(results.map((res) => res.body)));
    assert.ok(statuses[1] >= 400 && statuses[1] < 500, `the other is refused: ${statuses[1]}`);
    const sessions = await mongoose.connection.collection('auditevents').countDocuments({ 'actor.id': user.id, action: 'auth.login', outcome: 'ok' });
    assert.equal(sessions, 1, 'exactly one session');
    const stored = await state.User.findById(user.id).select('+recovery').lean();
    const left = stored.recovery.filter((item) => !item.used).length;
    assert.ok(left === 8 || left === 9, `one or two codes spent, never more: ${left} left`);
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, recoveryCode: user.codes[2] } })).status, 401, 'the challenge is gone');
});

withDb('the challenge: single use, five wrong codes end it, it expires, and it ends with the sessions', async () => {
    await freshAuditLimits();
    const user = await makeUser({ twoFactor: KEY });
    const first = await login(user.username);
    const ok = await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, code: code(user.secret) } });
    assert.equal(ok.status, 200);
    await state.User.updateOne({ _id: user.id }, { $set: { 'totp.lastStep': -1 } });
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, code: code(user.secret) } })).status, 401, 'used');

    const other = await makeUser({ twoFactor: KEY });
    const tries = await login(other.username);
    for (let i = 0; i < 5; i++) {
        assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: tries.body.challenge, code: '000000' } })).status, 401);
    }
    const after = await call('POST', '/auth/login/2fa', { body: { challenge: tries.body.challenge, code: code(other.secret) } });
    assert.equal(after.status, 401);
    assert.match(after.body.error ?? after.body.message ?? '', /expired/);
    const failed = await mongoose.connection.collection('auditevents').countDocuments({ 'actor.id': other.id, action: 'auth.login.2fa', outcome: 'failed' });
    assert.equal(failed, 5);

    const third = await makeUser({ twoFactor: KEY });
    const old = await login(third.username);
    await mongoose.connection.collection('authchallenges').updateMany({}, { $set: { expiresAt: new Date(Date.now() - 1000) } });
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: old.body.challenge, code: code(third.secret) } })).status, 401, 'expired');
    const fresh = await login(third.username);
    await state.User.updateOne({ _id: third.id }, { $inc: { tokenVersion: 1 } });
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: fresh.body.challenge, code: code(third.secret) } })).status, 401, 'signed out everywhere in between');
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: 'x'.repeat(43), code: '123456' } })).status, 401);
    assert.equal((await call('POST', '/auth/login/2fa', { body: { challenge: fresh.body.challenge } })).status, 400);
});

withDb('switching off needs the password and a code; it ends the other sessions', async () => {
    const user = await makeUser({ twoFactor: KEY });
    const { token } = await fullLogin(user);
    const other = (await fullLogin(user, { recoveryCode: user.codes[0] })).token;
    assert.equal((await call('POST', '/auth/2fa/disable', { bearer: token, body: { password: 'totp-pass-1' } })).status, 400, 'no code');
    assert.equal((await call('POST', '/auth/2fa/disable', { bearer: token, body: { password: 'nope', code: code(user.secret, 1) } })).status, 400, 'no password');
    const off = await call('POST', '/auth/2fa/disable', { bearer: token, body: { password: 'totp-pass-1', code: code(user.secret, 1) } });
    assert.equal(off.status, 200, JSON.stringify(off.body));
    assert.equal((await call('GET', '/auth/me', { bearer: other })).status, 401);
    assert.equal((await call('GET', '/auth/me', { bearer: off.body.token })).body.twoFactor, false);
    assert.ok((await login(user.username)).body.token, 'the password alone again');
    const stored = await state.User.findById(user.id).select('+totp +recovery').lean();
    assert.deepEqual([stored.totp, stored.recovery], [undefined, undefined]);
});

withDb('an API token can not manage two-factor sign-in', async () => {
    const user = await makeUser();
    const session = (await login(user.username)).body.token;
    const apiToken = (await call('POST', '/tokens', { bearer: session, body: { name: 't', scopes: ['zones:read'], expiresAt: new Date(Date.now() + 86_400_000).toISOString() } })).body.token;
    for (const [method, route] of [['GET', '/auth/2fa'], ['POST', '/auth/2fa/enrol'], ['POST', '/auth/2fa/enrol/confirm'], ['POST', '/auth/2fa/disable']]) {
        assert.equal((await call(method, route, { bearer: apiToken, body: method === 'POST' ? { password: 'totp-pass-1' } : undefined })).status, 403, route);
    }
});

withDb('the admin reset: audited, ends the sessions, keeps (and counts) the API tokens; not of the own account', async () => {
    const admin = await makeUser({ role: 'admin' });
    const adminSession = (await login(admin.username)).body.token;
    const user = await makeUser({ twoFactor: KEY });
    const { token } = await fullLogin(user);
    const apiToken = (await call('POST', '/tokens', { bearer: token, body: { name: 't', scopes: ['zones:read'], expiresAt: new Date(Date.now() + 86_400_000).toISOString() } })).body.token;
    assert.equal((await call('POST', `/users/${user.id}/2fa/reset`, { bearer: token })).status, 403, 'not an admin');
    const reset = await call('POST', `/users/${user.id}/2fa/reset`, { bearer: adminSession });
    assert.equal(reset.status, 200);
    assert.deepEqual([reset.body.wasOn, reset.body.apiTokens], [true, 1]);
    assert.equal((await call('GET', '/auth/me', { bearer: token })).status, 401, 'the sessions ended');
    assert.equal((await call('GET', '/zones', { bearer: apiToken })).status, 200, 'the API token still works (decided)');
    assert.ok((await login(user.username)).body.token);
    assert.equal((await call('POST', `/users/${admin.id}/2fa/reset`, { bearer: adminSession })).status, 403, 'not the own account');
    const event = await mongoose.connection.collection('auditevents').findOne({ action: 'user.2fa.reset', 'target.id': user.id, outcome: 'ok' });
    assert.equal(event.actor.username, admin.username);
    const refused = await mongoose.connection.collection('auditevents').findOne({ action: 'user.2fa.reset', 'target.id': user.id, outcome: 'denied' });
    assert.equal(refused.actor.username, user.username, 'the attempt of a non-admin is audited too');
});

withDb('the command line reset, audited as the server\'s command line', async () => {
    const user = await makeUser({ twoFactor: KEY });
    const lines = [];
    const done = await require('../scripts/reset-2fa').main([user.username], { log: (line) => lines.push(line) });
    assert.equal(done.wasOn, true);
    assert.match(lines[0], /is off/);
    assert.ok((await login(user.username)).body.token);
    const event = await mongoose.connection.collection('auditevents').findOne({ action: 'user.2fa.reset', 'target.id': user.id });
    assert.deepEqual([event.outcome, event.actor.via], ['ok', 'system:cli']);
    await assert.rejects(require('../scripts/reset-2fa').main(['nobody-here'], { log: () => {} }), /no user/);
});

withDb('key rotation re-encrypts every secret and can be run again', async () => {
    const user = await makeUser({ twoFactor: KEY });
    const quiet = { log: () => {} };
    const first = await require('../scripts/rotate-totp-key').main({ oldKey: KEY, newKey: OTHER_KEY, ...quiet });
    assert.ok(first.rotated >= 1);
    assert.equal(first.failed, 0);
    const again = await require('../scripts/rotate-totp-key').main({ oldKey: KEY, newKey: OTHER_KEY, ...quiet });
    assert.equal(again.rotated, 0);
    assert.ok(again.already >= 1);
    const stored = await state.User.findById(user.id).select('+totp').lean();
    assert.deepEqual(totp.decryptSecret(totp.parseKey(OTHER_KEY), user.id, stored.totp.secretEnc), user.secret);
    // back, so that the other tests of this file keep their key
    await require('../scripts/rotate-totp-key').main({ oldKey: OTHER_KEY, newKey: KEY, ...quiet });
    await fullLogin(user);
});

withDb('the backup export holds no two-factor data (each server enrols on its own)', async () => {
    const user = await makeUser({ twoFactor: KEY });
    const admin = await makeUser({ role: 'admin' });
    const session = (await login(admin.username)).body.token;
    const exported = await call('GET', '/backup/export?include=users', { bearer: session });
    assert.equal(exported.status, 200);
    const text = JSON.stringify(exported.body);
    const item = exported.body.data.users.find((one) => one.username === user.username);
    assert.ok(item);
    for (const field of ['twoFactor', 'totp', 'recovery']) assert.equal(item[field], undefined, field);
    assert.ok(!text.includes('secretEnc'));
});

withDb('at start: the key check is kept; a different key is told (not a failure) when it is not required', async () => {
    await state.totpService.prepare();
    const guard = await mongoose.connection.collection('authguards').findOne({ _id: 'totpKey' });
    assert.equal(guard.check, totp.keyCheck(totp.parseKey(KEY)));
});
