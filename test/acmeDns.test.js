// AES-4: the acme-dns compatible endpoint against the real app and MongoDB (FREYA_TEST_MONGO; skipped without one).
Object.assign(process.env, { FREYA_LOGGING_ENABLED: 'false', FREYA_ACMEDNS_ZONE: 'auth.example.test.', FREYA_TRUSTED_PROXIES: '127.0.0.1' });
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
let up = false;
let server, base, admin, reader;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/freya_test_acmedns_${process.pid}`, { serverSelectionTimeoutMS: 1500 });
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
});

const call = async (method, url, { token, headers = {}, body } = {}) => {
    const res = await fetch(`${base}${url}`, { method, headers: { 'x-forwarded-proto': 'https', ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body ? { 'content-type': 'application/json' } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: await res.json().catch(() => null) };
};
const value = (letter) => letter.repeat(43);
const served = async (name) => (await require('../model/mongoDB/recordModel').find({ name, type: 'TXT' }).lean()).map((r) => r.data.target[0]).sort().join('');
const update = (account, txt, extra = {}) => call('POST', '/acme-dns/update', {
    headers: { 'x-forwarded-proto': extra.proto ?? 'https', 'x-api-user': account.username, 'x-api-key': extra.key ?? account.password }, body: { subdomain: extra.subdomain ?? account.subdomain, txt },
});

test('only an admin makes credentials, and only when the zone is here', async (t) => {
    if (!up) return t.skip('no MongoDB');
    assert.equal((await call('GET', '/acme-dns/health')).status, 200);
    assert.equal((await call('POST', '/acme-dns/register', { body: {} })).status, 401, 'registering is not open');
    assert.equal((await call('POST', '/acme-dns/register', { token: reader, body: {} })).status, 403);
    assert.equal((await call('GET', '/acme-dns/accounts', { token: reader })).status, 403);
    assert.equal((await call('POST', '/acme-dns/register', { token: admin, body: {} })).status, 409, 'no zone yet');
});

test('a credential writes its own name, keeps two values, and nothing else', async (t) => {
    if (!up) return t.skip('no MongoDB');
    assert.equal((await call('POST', '/zones', { token: admin, body: { name: 'auth.example.test', soa: { host: 'ns1.example.test' }, ttl: 60, active: true } })).status, 201);
    const one = (await call('POST', '/acme-dns/register', { token: admin, body: { label: 'web' } })).body;
    const two = (await call('POST', '/acme-dns/register', { token: admin, body: {} })).body;
    assert.equal(one.fulldomain, `${one.subdomain}.auth.example.test`);

    for (const letter of ['a', 'b', 'b', 'c']) assert.deepEqual((await update(one, value(letter))).body, { txt: value(letter) });
    assert.equal(await served(one.fulldomain), 'bc');

    assert.equal((await update(one, value('d'), { key: two.password })).status, 401, 'the key of another');
    assert.equal((await update(one, value('d'), { subdomain: two.subdomain })).status, 401, 'the name of another');
    assert.equal((await update({ ...one, username: 'nobody' }, value('d'))).status, 401);
    assert.equal((await update(one, 'v=spf1 -all')).status, 400, 'only the proof of a challenge');
    assert.equal(await served(two.fulldomain), '');

    const list = (await call('GET', '/acme-dns/accounts', { token: admin })).body.items;
    assert.equal(list.length, 2);
    assert.ok(!JSON.stringify(list).includes(one.password) && !JSON.stringify(list).includes('keyHash'));
    assert.equal((await call('DELETE', `/acme-dns/accounts/${one.id}`, { token: admin })).status, 204);
    assert.equal(await served(one.fulldomain), '', 'its records go with it');
    assert.equal((await update(one, value('e'))).status, 401);
});

test('a credential limited to networks is refused from elsewhere', async (t) => {
    if (!up) return t.skip('no MongoDB');
    assert.equal((await call('POST', '/acme-dns/register', { token: admin, body: { allowfrom: ['not-an-address'] } })).status, 400);
    const away = (await call('POST', '/acme-dns/register', { token: admin, body: { allowfrom: ['192.0.2.0/24'] } })).body;
    assert.equal((await update(away, value('a'))).status, 401);
    const here = (await call('POST', '/acme-dns/register', { token: admin, body: { allowfrom: ['127.0.0.1'] } })).body;
    assert.equal((await update(here, value('a'))).status, 200);
});

test('over plain HTTP an update is refused', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const account = (await call('POST', '/acme-dns/register', { token: admin, body: {} })).body;
    assert.equal((await update(account, value('a'), { proto: 'http' })).status, 403);
    const made = await call('POST', '/acme-dns/register', { token: admin, body: {}, headers: { 'x-forwarded-proto': 'http' } });
    assert.deepEqual([made.status, made.body.password], [403, undefined], 'no key in an unencrypted answer');
    assert.equal(await served(account.fulldomain), '');
});

// the first removal of old values is slow, so a later request overtakes it
async function overtaking(first, second) {
    const Record = require('../model/mongoDB/recordModel');
    const original = Record.deleteMany;
    let slow = true;
    Record.deleteMany = function (...args) {
        if (!slow) return original.apply(this, args);
        slow = false;
        return new Promise((resolve) => setTimeout(resolve, 400)).then(() => original.apply(this, args));
    };
    try {
        const one = first();
        await new Promise((resolve) => setTimeout(resolve, 150));
        await Promise.all([one, second()]);
    } finally {
        Record.deleteMany = original;
    }
}

test('updates at the same moment, and a deletion during one, leave what is stored', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const account = (await call('POST', '/acme-dns/register', { token: admin, body: {} })).body;
    await overtaking(() => update(account, value('a')), () => update(account, value('b')));
    assert.equal(await served(account.fulldomain), 'ab');
    await overtaking(() => update(account, value('c')), () => call('DELETE', `/acme-dns/accounts/${account.id}`, { token: admin }));
    assert.equal(await served(account.fulldomain), '');
});
