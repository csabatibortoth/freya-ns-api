// AES-3: GET /certificate/caa against the real app and MongoDB (FREYA_TEST_MONGO; skipped without one). The address of the
// ACME account is a file here, so no authority is asked.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'freya-caa-'));
const ACCOUNT = 'https://acme-v02.api.letsencrypt.org/acme/acct/42';
fs.mkdirSync(path.join(folder, 'acme-v02.api.letsencrypt.org'));
fs.writeFileSync(path.join(folder, 'acme-v02.api.letsencrypt.org', 'account.url'), `${ACCOUNT}\n`);
fs.writeFileSync(path.join(folder, 'acme-v02.api.letsencrypt.org', 'account.key'), 'not read while the address is noted');
Object.assign(process.env, {
    FREYA_LOGGING_ENABLED: 'false', FREYA_ACME_FOLDER: folder, FREYA_ACME_DIRECTORY: 'production', FREYA_ACME_CHALLENGE: 'dns-01',
    FREYA_HTTPS_CERT_SOURCE: 'letsencrypt', FREYA_HTTPS_DOMAINS: 'dns.example.test,*.example.test',
});

const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
let up = false;
let server, base, admin, reader;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/freya_test_caa_${process.pid}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    const User = require('../model/mongoDB/userModel');
    const authService = require('../services/authService/authService');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await User.create({ username: 'ada', email: 'ada@example.com', role: 'admin', allZones: 'edit', passwordHash: await authService.hashPassword('admin-password') });
    await User.create({ username: 'bob', email: 'bob@example.com', role: 'reader', allZones: 'edit', passwordHash: await authService.hashPassword('reader-password') });
    await require('../services/userService/adminGuard').seed();
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
    const signIn = async (username, password) => (await (await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }) })).json()).token;
    admin = await signIn('ada', 'admin-password');
    reader = await signIn('bob', 'reader-password');
});

test.after(async () => {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
    fs.rmSync(folder, { recursive: true, force: true });
});

const call = async (token, method, url, body) => {
    const res = await fetch(`${base}${url}`, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: await res.json().catch(() => null) };
};

test('the suggested record can be added as it is, and restricts the name', async (t) => {
    if (!up) return t.skip('no MongoDB');
    assert.equal((await call(reader, 'GET', '/certificate/caa')).status, 403);
    let answer = await call(admin, 'GET', '/certificate/caa');
    assert.deepEqual(answer.body.items.map((item) => item.state), ['outside', 'outside']);

    const zone = await call(admin, 'POST', '/zones', { name: 'example.test', soa: { host: 'ns1.example.test' }, ttl: 600, active: true });
    assert.equal(zone.status, 201);
    answer = await call(admin, 'GET', '/certificate/caa');
    assert.equal(answer.body.accountUri, ACCOUNT);
    assert.deepEqual(answer.body.items.map((item) => item.state), ['open', 'open']);

    for (const item of answer.body.items) {
        const added = await call(admin, 'POST', `/zones/${item.zone.id}/records`, { ...item.record, active: true });
        assert.equal(added.status, 201, JSON.stringify(added.body));
    }
    answer = await call(admin, 'GET', '/certificate/caa');
    assert.deepEqual(answer.body.items.map((item) => item.state), ['restricted', 'restricted']);
});
