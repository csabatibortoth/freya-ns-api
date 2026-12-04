// The browser session as an HttpOnly cookie, with the CSRF header and the Origin check (AES-17), against the real app
// and a real MongoDB (FREYA_TEST_MONGO), in a database of its own that is dropped afterwards; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
process.env.FREYA_TRUSTED_PROXIES = '127.0.0.1';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_session_proxy_${process.pid}`;
const PASSWORD = 'session-pass-1';

let up = false;
let config, User, auditService, createApp;
const servers = [];

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    config = require('../config/config');
    User = require('../model/mongoDB/userModel');
    auditService = require('../services/auditService/auditService');
    const authService = require('../services/authService/authService');
    ({ createApp } = require('../app'));
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    const hash = await authService.hashPassword(PASSWORD);
    await User.create({ username: 'ada', email: 'ada@example.com', role: 'admin', allZones: 'edit', passwordHash: hash });
    await User.create({ username: 'rita', email: 'rita@example.com', role: 'reader', allZones: 'read', passwordHash: hash });
    await require('../services/userService/userService').prepareRoles();
});

test.after(async () => {
    for (const server of servers) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

// a server of the app as configured now (the trusted proxies are read when the app is made)
async function serve() {
    const app = createApp();
    const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    servers.push(server);
    return `http://127.0.0.1:${server.address().port}`;
}
async function call(base, method, route, { cookie, bearer, csrf, origin, body, headers = {} } = {}) {
    const res = await fetch(`${base}/api${route}`, {
        method,
        headers: {
            ...(cookie ? { cookie } : {}),
            ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
            ...(csrf ? { 'x-csrf-protection': '1' } : {}),
            ...(origin !== undefined ? { origin } : {}),
            ...(body ? { 'content-type': 'application/json' } : {}),
            ...headers,
        },
        body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    await auditService.settled();
    return { status: res.status, body: text ? JSON.parse(text) : null, cookies: res.headers.getSetCookie() };
}
// signs in by cookie: the cookie header to send back, and the Set-Cookie line
async function cookieSignIn(base, username = 'ada', extra = {}) {
    const res = await call(base, 'POST', '/auth/login', { csrf: true, body: { username, password: PASSWORD, session: 'cookie' }, ...extra });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    const line = res.cookies[0];
    return { cookie: line.split(';')[0], line, body: res.body };
}
const withDb = (name, fn) => test(name, async (t) => (up ? fn(t) : t.skip('no MongoDB')));

withDb('HTTPS through a trusted proxy: a __Host- cookie with Secure, and the forwarded origin', async () => {
    const forwarded = { 'x-forwarded-proto': 'https', 'x-forwarded-host': 'dns.example' };
    const base = await serve();
    const secure = await cookieSignIn(base, 'ada', { headers: forwarded });
    assert.match(secure.line, /^__Host-freya_session=/);
    assert.match(secure.line, /; Secure/);
    assert.equal((await call(base, 'GET', '/auth/me', { cookie: secure.cookie, headers: forwarded })).status, 200);
    const plain = await cookieSignIn(base, 'ada');
    assert.match(plain.line, /^freya_session=/, 'plain HTTP through the same proxy');
    assert.equal((await call(base, 'GET', '/auth/me', { cookie: plain.cookie, headers: forwarded })).status, 401, 'on HTTPS only the __Host- cookie counts');
    assert.equal((await call(base, 'POST', '/zones', { cookie: secure.cookie, csrf: true, origin: 'https://dns.example', headers: forwarded, body: { name: 'd.example', soa: { host: 'ns1.d.example' } } })).status, 201);
    assert.equal((await call(base, 'POST', '/zones', { cookie: secure.cookie, csrf: true, origin: 'http://dns.example', headers: forwarded, body: { name: 'e.example', soa: { host: 'ns1.e.example' } } })).status, 403, 'wrong scheme');
    assert.equal((await call(base, 'POST', '/zones', { cookie: secure.cookie, csrf: true, origin: 'https://dns.example:8443', headers: forwarded, body: { name: 'e.example', soa: { host: 'ns1.e.example' } } })).status, 403, 'wrong port');
});
