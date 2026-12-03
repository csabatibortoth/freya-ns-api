// AES-24 review: the address of a block list can hold a token. Through the API, only a user who may change the lists
// (FREYA_DNS_WRITE_ROLES, default admin) sees it whole; a reader gets scheme://host/… and can not search in it.
// Runs the real app against MongoDB (FREYA_TEST_MONGO, default 127.0.0.1:27017); skipped without one.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_blockaccess_${process.pid}`;
const SECRET = 'Tok3nInThePath0123456789';
const URL_WITH_TOKEN = `https://lists.example.invalid/dl/${SECRET}/hosts.txt?key=${SECRET}`;

let up = false;
let server, base;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    const User = require('../model/mongoDB/userModel');
    const authService = require('../services/authService/authService');
    const { createApp } = require('../app');
    await User.create({ username: 'ada', email: 'ada@example.com', role: 'admin', passwordHash: await authService.hashPassword('admin-password') });
    await User.create({ username: 'bob', email: 'bob@example.com', role: 'user', allZones: 'read', passwordHash: await authService.hashPassword('reader-password') });
    await require('../services/userService/adminGuard').seed(); // the app counts only guarded admins (AES-21)
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
});

test.after(async () => {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const signIn = async (username, password) => {
    const res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }) });
    assert.equal(res.status, 200);
    return (await res.json()).token;
};
const get = async (token, path) => {
    const res = await fetch(`${base}${path}`, { headers: { authorization: `Bearer ${token}` } });
    return { status: res.status, text: await res.text() };
};

test('a reader gets the list without the token in its address, and can not find it by a search; an admin sees it whole', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const admin = await signIn('ada', 'admin-password');
    const reader = await signIn('bob', 'reader-password');
    const created = await fetch(`${base}/blocking/lists`, {
        method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${admin}` },
        body: JSON.stringify({ name: 'With a token', url: URL_WITH_TOKEN, active: false }),
    });
    assert.equal(created.status, 201);
    const { id } = await created.json();

    const list = await get(reader, '/blocking/lists');
    const one = await get(reader, `/blocking/lists/${id}`);
    assert.equal(list.status, 200);
    assert.equal(one.status, 200);
    for (const answer of [list, one]) assert.ok(!answer.text.includes(SECRET) && !answer.text.includes('/dl/'), answer.text);
    assert.equal(JSON.parse(one.text).url, 'https://lists.example.invalid/…');
    assert.equal(JSON.parse(list.text).items?.[0]?.url ?? JSON.parse(list.text)[0]?.url, 'https://lists.example.invalid/…');

    const search = await get(reader, `/blocking/lists?q=${SECRET.slice(0, 6)}`);
    assert.equal(search.status, 200);
    assert.ok(!search.text.includes('With a token'), 'a search in the address finds nothing for a reader');
    assert.ok((await get(reader, '/blocking/lists?q=token')).text.includes('With a token'), 'the name is still searched');

    assert.equal(JSON.parse((await get(admin, `/blocking/lists/${id}`)).text).url, URL_WITH_TOKEN);
    assert.ok((await get(admin, '/blocking/lists')).text.includes(SECRET));
    assert.ok((await get(admin, `/blocking/lists?q=${SECRET.slice(0, 6)}`)).text.includes('With a token'), 'an admin can search the address');
});
