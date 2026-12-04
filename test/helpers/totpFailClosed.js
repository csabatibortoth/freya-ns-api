// The fail-closed checks of AES-19 (design r4, Gordon): an account with two-factor sign-in is never signed in with
// the password alone when its code can not be checked (no key, or a wrong key); a recovery code still works, and so
// does the reset on the command line. Shared by the files of each configuration.
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const ENROL_KEY = Buffer.alloc(32, 7).toString('base64');

function failClosedTests({ withDb, makeUser, call, login, code, state }, { role = 'user' } = {}) {
    withDb(`an enrolled ${role} whose code can not be checked gets no session from the password; the code is refused (403, audited)`, async () => {
        const user = await makeUser({ role, twoFactor: ENROL_KEY });
        const first = await login(user.username);
        assert.equal(first.status, 200);
        assert.equal(first.body.token, undefined, 'no session from the password');
        assert.equal(first.body.twoFactor, true);
        const second = await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, code: code(user.secret) } });
        assert.equal(second.status, 403);
        assert.equal(second.body.token, undefined);
        assert.match(JSON.stringify(second.body), /not available on this server/);
        const stored = await state.User.findById(user.id).lean();
        assert.equal(stored.lastLoginAt, null, 'nobody signed in (the database says so too)');
        const denied = await mongoose.connection.collection('auditevents').findOne({ 'actor.id': user.id, action: 'auth.login.2fa', outcome: 'denied' });
        assert.equal(denied?.details?.reason, 'second factor not available');
        assert.equal(await mongoose.connection.collection('auditevents').countDocuments({ 'actor.id': user.id, action: 'auth.login', outcome: 'ok' }), 0);
    });

    withDb(`the enrolled ${role}: a recovery code still signs in`, async () => {
        const user = await makeUser({ role, twoFactor: ENROL_KEY });
        const first = await login(user.username);
        const second = await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, recoveryCode: user.codes[3] } });
        assert.equal(second.status, 200, JSON.stringify(second.body));
        assert.equal((await call('GET', '/auth/me', { bearer: second.body.token })).body.username, user.username);
        assert.equal(second.body.recoveryCodesLeft, 9);
    });

    withDb(`the enrolled ${role}: the command line reset lets them in with the password`, async () => {
        const user = await makeUser({ role, twoFactor: ENROL_KEY });
        await require('../../scripts/reset-2fa').main([user.username], { log: () => {} });
        const first = await login(user.username);
        assert.ok(first.body.token || first.body.twoFactorSetupRequired, JSON.stringify(first.body));
    });
}

module.exports = { failClosedTests, ENROL_KEY };
