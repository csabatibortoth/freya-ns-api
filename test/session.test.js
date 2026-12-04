// The browser session as an HttpOnly cookie, with the CSRF header and the Origin check (AES-17), against the real app
// and a real MongoDB (FREYA_TEST_MONGO), in a database of its own that is dropped afterwards; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_session_${process.pid}`;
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

withDb('a cookie sign-in sets an HttpOnly, SameSite=Strict cookie and answers no token', async () => {
    const base = await serve();
    const { line, body, cookie } = await cookieSignIn(base);
    assert.match(line, /^freya_session=/);
    assert.match(line, /; HttpOnly/);
    assert.match(line, /; SameSite=Strict/);
    assert.match(line, /; Path=\//);
    assert.match(line, /; Max-Age=3600/);
    assert.doesNotMatch(line, /Secure/, 'plain HTTP');
    assert.equal(body.token, undefined, 'no token in the answer');
    assert.equal(body.user.username, 'ada');
    assert.equal((await call(base, 'GET', '/auth/me', { cookie })).body.username, 'ada');
    // the sign-in for scripts is as before
    const plain = await call(base, 'POST', '/auth/login', { body: { username: 'ada', password: PASSWORD } });
    assert.ok(plain.body.token);
    assert.deepEqual(plain.cookies, []);
});

withDb('login CSRF: a cookie sign-in without the header, or from another origin, is refused', async () => {
    const base = await serve();
    assert.equal((await call(base, 'POST', '/auth/login', { body: { username: 'ada', password: PASSWORD, session: 'cookie' } })).status, 403);
    assert.equal((await call(base, 'POST', '/auth/login', { csrf: true, origin: 'http://evil.example', body: { username: 'ada', password: PASSWORD, session: 'cookie' } })).status, 403);
    // the exact origin only: not even a trailing slash (Gordon, AES-17 review)
    assert.equal((await call(base, 'POST', '/auth/login', { csrf: true, origin: `${base}/`, body: { username: 'ada', password: PASSWORD, session: 'cookie' } })).status, 403);
    assert.equal((await call(base, 'POST', '/auth/login', { csrf: true, origin: base, body: { username: 'ada', password: PASSWORD, session: 'cookie' } })).status, 200);
});

withDb('a change with the cookie needs the header, and the exact origin of this server', async () => {
    const base = await serve();
    const { cookie } = await cookieSignIn(base);
    const zone = (name) => ({ name, soa: { host: `ns1.${name}` } });
    assert.equal((await call(base, 'GET', '/zones', { cookie })).status, 200, 'a read needs nothing');
    assert.equal((await call(base, 'POST', '/zones', { cookie, body: zone('a.example') })).status, 403, 'no header');
    assert.equal((await call(base, 'POST', '/zones', { cookie, csrf: true, body: zone('a.example') })).status, 201, 'header, no Origin');
    const port = new URL(base).port;
    for (const origin of ['https://127.0.0.1:' + port, 'http://127.0.0.1:1', 'http://localhost:' + port, 'null', 'not a url', `${base}/path`, `${base}/`, 'http://evil.example']) {
        assert.equal((await call(base, 'POST', '/zones', { cookie, csrf: true, origin, body: zone('b.example') })).status, 403, origin);
    }
    assert.equal((await call(base, 'POST', '/zones', { cookie, csrf: true, origin: base, body: zone('b.example') })).status, 201, 'the same origin');
    // PATCH and DELETE too
    const id = (await call(base, 'GET', '/zones', { cookie })).body.items.find((item) => item.name === 'b.example').id;
    assert.equal((await call(base, 'DELETE', `/zones/${id}`, { cookie })).status, 403);
    assert.equal((await call(base, 'DELETE', `/zones/${id}`, { cookie, csrf: true, origin: base })).status, 204);
});

withDb('a Bearer request needs neither the header nor the origin; a Bearer header wins over the cookie', async () => {
    const base = await serve();
    const token = (await call(base, 'POST', '/auth/login', { body: { username: 'ada', password: PASSWORD } })).body.token;
    assert.equal((await call(base, 'POST', '/zones', { bearer: token, origin: 'http://evil.example', body: { name: 'c.example', soa: { host: 'ns1.c.example' } } })).status, 201);
    const rita = await cookieSignIn(base, 'rita');
    const me = await call(base, 'GET', '/auth/me', { cookie: rita.cookie, bearer: token });
    assert.equal(me.body.username, 'ada');
    // a broken Authorization header does not fall back to the cookie
    assert.equal((await call(base, 'GET', '/auth/me', { cookie: rita.cookie, headers: { authorization: 'Basic x' } })).status, 401);
});

withDb('sign out clears the cookie and ends the session; a deactivated user\'s cookie stops working', async () => {
    const base = await serve();
    const { cookie } = await cookieSignIn(base);
    const out = await call(base, 'POST', '/auth/logout', { cookie, csrf: true, origin: base });
    assert.equal(out.status, 204);
    assert.ok(out.cookies.some((line) => /^freya_session=;/.test(line) && /Max-Age=0/.test(line)), 'cleared');
    assert.equal((await call(base, 'GET', '/auth/me', { cookie })).status, 401, 'the old cookie no longer works');
    assert.equal((await call(base, 'POST', '/auth/logout', { cookie, csrf: true, origin: base })).status, 401);

    const rita = await cookieSignIn(base, 'rita');
    await User.updateOne({ username: 'rita' }, { active: false, $inc: { tokenVersion: 1 } });
    assert.equal((await call(base, 'GET', '/auth/me', { cookie: rita.cookie })).status, 401);
    await User.updateOne({ username: 'rita' }, { active: true });
});

withDb('an API token is never taken from a cookie', async () => {
    const base = await serve();
    const { cookie } = await cookieSignIn(base);
    const made = await call(base, 'POST', '/tokens', { cookie, csrf: true, origin: base, body: { name: 'x', scopes: ['zones:read'], expiresAt: new Date(Date.now() + 86_400_000).toISOString() } });
    assert.equal(made.status, 201);
    assert.equal((await call(base, 'GET', '/zones', { cookie: `freya_session=${made.body.token}` })).status, 401);
    assert.equal((await call(base, 'GET', '/zones', { bearer: made.body.token })).status, 200);
});

withDb('an untrusted peer: X-Forwarded-Proto is not believed, so the cookie is the plain one and an https origin is not this server\'s', async () => {
    const forwarded = { 'x-forwarded-proto': 'https', 'x-forwarded-host': 'dns.example' };
    const base = await serve();
    const plain = await cookieSignIn(base, 'ada', { headers: forwarded });
    assert.match(plain.line, /^freya_session=/);
    assert.doesNotMatch(plain.line, /Secure/);
    assert.equal((await call(base, 'POST', '/zones', { cookie: plain.cookie, csrf: true, origin: 'https://dns.example', headers: forwarded, body: { name: 'd.example', soa: { host: 'ns1.d.example' } } })).status, 403);
});

test('no GET route changes anything: every audited (changing) route is a POST, PUT, PATCH or DELETE', () => {
    const { createApp: make } = require('../app');
    const found = [];
    const walk = (stack) => {
        for (const layer of stack) {
            if (layer.route) {
                // the export is audited although it changes nothing (it can hold password hashes)
                const audited = layer.route.stack.some((entry) => entry.handle.auditAction && entry.handle.auditAction !== 'backup.export');
                for (const method of Object.keys(layer.route.methods)) if (audited) found.push(method.toUpperCase());
            } else if (layer.handle?.stack) walk(layer.handle.stack);
        }
    };
    walk(make().router.stack);
    assert.ok(found.length > 20);
    assert.deepEqual(found.filter((method) => ['GET', 'HEAD'].includes(method)).length, 0);
});
