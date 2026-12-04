// Shared by the two-factor tests (AES-19): a real app on a real MongoDB in a database of its own, users with or
// without two-factor sign-in, and the calls. Each test file sets its FREYA_TOTP_* variables first (the config is
// frozen once it is read).
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const PASSWORD = 'totp-pass-1';

function setup(test, name) {
    const state = { up: false, servers: [], base: null };
    test.before(async () => {
        try {
            await mongoose.connect(`${URI}/freya_test_${name}_${process.pid}`, { serverSelectionTimeoutMS: 1500 });
            state.up = true;
        } catch {
            return;
        }
        state.User = require('../../model/mongoDB/userModel');
        state.auditService = require('../../services/auditService/auditService');
        state.authService = require('../../services/authService/authService');
        state.totp = require('../../services/totpService/totp');
        state.totpService = require('../../services/totpService/totpService');
        const { createApp } = require('../../app');
        await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
        state.hash = await state.authService.hashPassword(PASSWORD);
        await require('../../services/userService/userService').prepareRoles();
        const server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
        state.servers.push(server);
        state.base = `http://127.0.0.1:${server.address().port}`;
    });
    test.after(async () => {
        for (const server of state.servers) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
        if (state.up) await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    });
    const withDb = (title, fn) => test(title, async (t) => (state.up ? fn(t) : t.skip('no MongoDB')));

    let counter = 0;
    // a user; { twoFactor: keyText } enrols them with that key (the secret and 10 recovery codes are returned)
    async function makeUser({ role = 'user', twoFactor = null } = {}) {
        const username = `u${++counter}-${Date.now().toString(36)}`;
        const user = await state.User.create({ username, email: `${username}@example.com`, role, allZones: role === 'admin' ? 'edit' : 'read', passwordHash: state.hash });
        if (role === 'admin') await require('../../services/userService/adminGuard').addAdmin(user._id);
        let secret = null;
        let codes = [];
        if (twoFactor) {
            const { totp } = state;
            secret = totp.newSecret();
            codes = totp.newRecoveryCodes();
            const key = totp.parseKey(twoFactor);
            await state.User.updateOne({ _id: user._id }, {
                $set: {
                    twoFactor: true,
                    totp: { secretEnc: totp.encryptSecret(key, String(user._id), secret), keyId: totp.keyId(key), lastStep: -1, enabledAt: new Date() },
                    recovery: codes.map((code) => ({ h: totp.hashRecovery(totp.normalizeRecovery(code)), used: false })),
                },
            });
        }
        return { id: String(user._id), username, secret, codes };
    }

    async function call(method, route, { bearer, cookie, body, csrf } = {}) {
        const res = await fetch(`${state.base}/api${route}`, {
            method,
            headers: {
                ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
                ...(cookie ? { cookie } : {}),
                ...(csrf ? { 'x-csrf-protection': '1' } : {}),
                ...(body ? { 'content-type': 'application/json' } : {}),
            },
            body: body ? JSON.stringify(body) : undefined,
        });
        const text = await res.text();
        await state.auditService.settled();
        return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers, cookies: res.headers.getSetCookie() };
    }
    const login = (username, extra = {}) => call('POST', '/auth/login', { body: { username, password: PASSWORD, ...extra }, csrf: extra.session === 'cookie' });
    const code = (secret, offsetSteps = 0) => state.totp.totp(secret, Date.now() + offsetSteps * 30_000);
    // the password, then the code: the session token
    async function fullLogin(user, factor = { code: code(user.secret) }) {
        const first = await login(user.username);
        assert.equal(first.status, 200, JSON.stringify(first.body));
        assert.equal(first.body.twoFactor, true);
        const second = await call('POST', '/auth/login/2fa', { body: { challenge: first.body.challenge, ...factor } });
        assert.equal(second.status, 200, JSON.stringify(second.body));
        return second.body;
    }
    // nothing of a secret in the audit trail
    async function auditHolds(...texts) {
        const all = JSON.stringify(await mongoose.connection.collection('auditevents').find().toArray());
        return texts.filter((text) => text && all.includes(text));
    }

    return { state, withDb, makeUser, call, login, code, fullLogin, auditHolds, PASSWORD };
}

module.exports = { setup };
