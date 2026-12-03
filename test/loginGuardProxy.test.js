// AES-18: behind a trusted proxy (FREYA_TRUSTED_PROXIES), X-Forwarded-For names the client, so the clients behind
// one proxy are not counted as one address. Needs MongoDB like loginGuard.test.js; skipped without it.
process.env.FREYA_LOGGING_ENABLED = 'false';
process.env.FREYA_TRUSTED_PROXIES = '127.0.0.1';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_login_proxy_${process.pid}`;
let up = false;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch { /* skipped */ }
});
test.after(async () => {
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

test('seven clients behind the trusted proxy are seven addresses; the proxy itself is not their address', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const { createApp } = require('../app');
    const LoginAttempt = require('../model/mongoDB/loginAttemptModel');
    await LoginAttempt.init();
    const server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    try {
        const out = [];
        for (let i = 0; i < 7; i += 1) {
            const res = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/login`, {
                method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': `203.0.113.${i}` },
                body: JSON.stringify({ username: 'ada', password: 'wrong-password' }),
            });
            out.push(res.status);
        }
        assert.deepEqual(out, [401, 401, 401, 401, 401, 401, 401]);
        assert.equal(await LoginAttempt.countDocuments(), 1 + 7 + 7, 'one account count, seven pairs, seven addresses');
    } finally {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
    }
});
