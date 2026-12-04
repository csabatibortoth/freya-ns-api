// AES-19 with "required for admins" on and the key set: an admin without two-factor sign-in gets a session that can
// only set it up; an admin whose secret does not decrypt (another key) is never let in with the password alone.
process.env.FREYA_LOGGING_ENABLED = 'false';
const KEY = Buffer.alloc(32, 5).toString('base64');
process.env.FREYA_TOTP_KEY = KEY;
process.env.FREYA_TOTP_REQUIRED_FOR_ADMINS = 'true';
const test = require('node:test');
const assert = require('node:assert/strict');
const { setup } = require('./helpers/totpServer');
const { failClosedTests } = require('./helpers/totpFailClosed');

const server = setup(test, 'totp_required');
const { state, withDb, makeUser, call, login, code } = server;

withDb('an admin without two-factor sign-in: a limited session that can only set it up, then a full one', async () => {
    const totp = require('../services/totpService/totp');
    const admin = await makeUser({ role: 'admin' });
    const first = await login(admin.username);
    assert.equal(first.status, 200);
    assert.equal(first.body.twoFactorSetupRequired, true);
    const limited = first.body.token;
    assert.equal((await call('GET', '/auth/me', { bearer: limited })).body.twoFactorSetupRequired, true);
    assert.equal((await call('GET', '/auth/2fa', { bearer: limited })).body.required, true);
    for (const [method, route] of [['GET', '/zones'], ['GET', '/users'], ['POST', '/tokens'], ['GET', '/backup/export'], ['PATCH', `/users/${admin.id}`], ['GET', '/auth/me/../../zones']]) {
        assert.equal((await call(method, route, { bearer: limited, body: method === 'GET' ? undefined : {} })).status, 403, route);
    }
    const started = await call('POST', '/auth/2fa/enrol', { bearer: limited, body: { password: server.PASSWORD } });
    assert.equal(started.status, 200);
    const done = await call('POST', '/auth/2fa/enrol/confirm', { bearer: limited, body: { code: totp.totp(totp.base32Decode(started.body.key), Date.now()) } });
    assert.equal(done.status, 200);
    assert.equal((await call('GET', '/zones', { bearer: done.body.token })).status, 200, 'a full session');
    assert.equal((await call('GET', '/zones', { bearer: limited })).status, 401, 'the limited one ended');
    assert.equal((await call('POST', '/auth/logout', { bearer: done.body.token })).status, 204);
});

withDb('the limited session can sign out; a user who is no admin signs in as before', async () => {
    const admin = await makeUser({ role: 'admin' });
    const limited = (await login(admin.username)).body.token;
    assert.equal((await call('POST', '/auth/logout', { bearer: limited })).status, 204);
    const user = await makeUser();
    const plain = await login(user.username);
    assert.ok(plain.body.token);
    assert.equal(plain.body.twoFactorSetupRequired, undefined);
    assert.equal((await call('GET', '/zones', { bearer: plain.body.token })).status, 200);
});

withDb('an enrolled admin with the right key signs in with a code and gets a full session', async () => {
    const admin = await makeUser({ role: 'admin', twoFactor: KEY });
    const first = await login(admin.username);
    const second = await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, code: code(admin.secret) } });
    assert.equal(second.status, 200);
    assert.equal(second.body.twoFactorSetupRequired, undefined);
    assert.equal((await call('GET', '/users', { bearer: second.body.token })).status, 200);
});

// the secrets of these admins were made with another key: the wrong-key case with "required" on
failClosedTests(server, { role: 'admin' });
