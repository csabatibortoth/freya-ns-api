// AES-19 without FREYA_TOTP_KEY ("required for admins" off): a server without enrolled users runs as before and does
// not offer two-factor sign-in; an enrolled account is never signed in with the password alone.
process.env.FREYA_LOGGING_ENABLED = 'false';
delete process.env.FREYA_TOTP_KEY;
process.env.FREYA_TOTP_REQUIRED_FOR_ADMINS = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const { setup } = require('./helpers/totpServer');
const { failClosedTests } = require('./helpers/totpFailClosed');

const server = setup(test, 'totp_nokey');
const { state, withDb, makeUser, call, login } = server;

withDb('no key and nobody enrolled: the start goes on, signing in is as before, two-factor sign-in is not offered', async () => {
    await state.totpService.prepare();
    const user = await makeUser();
    const first = await login(user.username);
    assert.ok(first.body.token);
    const status = (await call('GET', '/auth/2fa', { bearer: first.body.token })).body;
    assert.deepEqual([status.available, status.enabled], [false, false]);
    assert.equal((await call('POST', '/auth/2fa/enrol', { bearer: first.body.token, body: { password: server.PASSWORD } })).status, 409);
});

withDb('the challenge tells the interface that only a recovery code can work', async () => {
    const user = await makeUser({ twoFactor: require('./helpers/totpFailClosed').ENROL_KEY });
    assert.equal((await login(user.username)).body.recoveryOnly, true);
    await state.totpService.prepare(); // enrolled accounts without a key: told in the log, the start goes on
});

failClosedTests(server);
