// Who may read and change which zones (AES-21), against the real app and a real MongoDB (FREYA_TEST_MONGO), in a
// database of its own that is dropped afterwards; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_zone_access_${process.pid}`;
const PASSWORD = 'zone-access-pass-1';

let up = false;
let server, base, app, User, Zone, auditService, userService, backupService;
const ids = {};
const tokens = {};

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    User = require('../model/mongoDB/userModel');
    Zone = require('../model/mongoDB/zoneModel');
    auditService = require('../services/auditService/auditService');
    userService = require('../services/userService/userService');
    backupService = require('../services/backupService/backupService');
    const authService = require('../services/authService/authService');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    const hash = await authService.hashPassword(PASSWORD);
    // as an older version left them: no allZones (the migration gives them what they had)
    for (const [username, role] of [['ada', 'admin'], ['olga', 'user']]) {
        await User.collection.insertOne({ username, email: `${username}@example.com`, displayName: '', role, active: true, passwordHash: hash, tokenVersion: 0, lastLoginAt: null });
    }
    await userService.prepareRoles();
    app = createApp();
    server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
    tokens.ada = await signIn('ada');
    for (const name of ['a.example', 'b.example']) {
        const res = await call(tokens.ada, 'POST', '/zones', { name, soa: { host: `ns1.${name}` } });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        ids[name] = res.body.id;
        const record = await call(tokens.ada, 'POST', `/zones/${res.body.id}/records`, { name: 'www', type: 'A', data: { target: '192.0.2.1' } });
        assert.equal(record.status, 201, JSON.stringify(record.body));
        ids[`${name}/record`] = record.body.id;
    }
    const standalone = await call(tokens.ada, 'POST', '/records', { name: 'host.lan', type: 'A', data: { target: '192.0.2.9' } });
    assert.equal(standalone.status, 201, JSON.stringify(standalone.body));
    ids.standalone = standalone.body.id;
    // the users of this version, made by the admin through the API
    const users = {
        nora: { role: 'reader' }, // new: no access until granted
        rita: { role: 'reader', allZones: 'read' },
        evan: { role: 'editor', allZones: 'edit' },
        lena: { role: 'editor', zones: [{ zone: ids['a.example'], rights: 'edit' }] }, // limited to a.example
        lisa: { role: 'reader', zones: [{ zone: ids['a.example'], rights: 'read' }] },
        rex: { role: 'reader', zones: [{ zone: ids['a.example'], rights: 'edit' }] }, // edit grant, but no writer role
    };
    for (const [username, fields] of Object.entries(users)) {
        const res = await call(tokens.ada, 'POST', '/users', { username, email: `${username}@example.com`, password: PASSWORD, ...fields });
        assert.equal(res.status, 201, JSON.stringify(res.body));
    }
    for (const username of ['olga', ...Object.keys(users)]) tokens[username] = await signIn(username);
});

test.after(async () => {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

async function signIn(username) {
    const res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password: PASSWORD }) });
    assert.equal(res.status, 200, `sign-in of ${username}`);
    const { token } = await res.json();
    await auditService.settled();
    return token;
}
async function call(token, method, route, body) {
    const res = await fetch(`${base}${route}`, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    const text = await res.text();
    await auditService.settled();
    return { status: res.status, body: text ? JSON.parse(text) : null };
}
const withDb = (name, fn) => test(name, async (t) => (up ? fn(t) : t.skip('no MongoDB')));

// [user, method, path, expected status]; changes use bodies that are refused by validation (400) once allowed, so
// that the matrix changes nothing: 400 means "let through", 403 / 404 "stopped"
const A = () => `/zones/${ids['a.example']}`;
const B = () => `/zones/${ids['b.example']}`;
const zoneCases = (user, [readA, editA, readB, editB, manage, global, globalEdit]) => [
    [user, 'GET', A, readA], [user, 'GET', () => `${A()}/records`, readA], [user, 'GET', () => `${A()}/records/${ids['a.example/record']}`, readA],
    [user, 'PATCH', () => `${A()}/records/${ids['a.example/record']}`, editA, { ttl: -1 }], [user, 'PATCH', A, editA, { ttl: -1 }],
    [user, 'POST', () => `${A()}/records`, editA, { type: 'NOPE' }],
    [user, 'GET', B, readB], [user, 'GET', () => `${B()}/records/${ids['b.example/record']}`, readB],
    [user, 'PATCH', () => `${B()}/records/${ids['b.example/record']}`, editB, { ttl: -1 }],
    [user, 'POST', () => '/zones', manage, { name: '' }], [user, 'DELETE', () => `/zones/${'0'.repeat(24)}`, manage === 400 ? 404 : manage],
    [user, 'GET', () => '/records', global], [user, 'GET', () => `/records/${ids.standalone}`, global], [user, 'GET', () => '/blocking/lists', global],
    [user, 'PATCH', () => `/records/${ids.standalone}`, globalEdit, { ttl: -1 }], [user, 'POST', () => '/blocking/rules', globalEdit, { domain: '' }],
];
const OK = 200;
const LET = 400; // a change let through to validation
const MATRIX = [
    //                readA editA readB editB manage global globalEdit
    ...zoneCases('ada', [OK, LET, OK, LET, LET, OK, LET]),
    ...zoneCases('olga', [OK, 403, OK, 403, 403, OK, 403]), // migrated from "user": reads everything, as before
    ...zoneCases('nora', [404, 404, 404, 404, 403, 403, 403]), // new reader without grants: nothing
    ...zoneCases('rita', [OK, 403, OK, 403, 403, OK, 403]),
    ...zoneCases('evan', [OK, LET, OK, LET, LET, OK, LET]),
    ...zoneCases('lena', [OK, LET, 404, 404, 403, 403, 403]), // limited editor: a.example only, nothing global
    ...zoneCases('lisa', [OK, 403, 404, 404, 403, 403, 403]),
    ...zoneCases('rex', [OK, 403, 404, 404, 403, 403, 403]), // an edit grant needs a writer role too
];

withDb('every role and grant against every zone route: own zone, other zone, no zone, global', async () => {
    const wrong = [];
    for (const [user, method, route, expected, body] of MATRIX) {
        const { status } = await call(tokens[user], method, route(), body);
        if (status !== expected) wrong.push(`${user} ${method} ${route()}: ${status}, expected ${expected}`);
    }
    assert.deepEqual(wrong, []);
});

withDb('a limited user does not see the other zones in the list or its search, nor their records by id', async () => {
    const names = async (user, query = '') => (await call(tokens[user], 'GET', `/zones${query}`)).body.items.map((zone) => zone.name).sort();
    assert.deepEqual(await names('lena'), ['a.example']);
    assert.deepEqual(await names('lena', '?q=b.ex'), []);
    assert.deepEqual(await names('nora'), []);
    assert.deepEqual(await names('olga'), ['a.example', 'b.example']);
    // a record of zone B through zone A's route: not found
    assert.equal((await call(tokens.lena, 'GET', `${A()}/records/${ids['b.example/record']}`)).status, 404);
    assert.equal((await call(tokens.lena, 'DELETE', `${A()}/records/${ids['b.example/record']}`)).status, 404);
    assert.equal((await Zone.countDocuments()), 2);
});

withDb('the migration kept the access of the users of an older version; new users start with none', async () => {
    const olga = await User.findOne({ username: 'olga' }).lean();
    assert.deepEqual([olga.role, olga.allZones], ['reader', 'read']);
    const nora = await User.findOne({ username: 'nora' }).lean();
    assert.deepEqual([nora.allZones, nora.zones], ['none', []]);
});

withDb('grants: only zones that exist, once each; only an admin sets them; export and import by zone name', async () => {
    const nora = String((await User.findOne({ username: 'nora' }))._id);
    assert.equal((await call(tokens.ada, 'PATCH', `/users/${nora}`, { zones: [{ zone: '0'.repeat(24), rights: 'read' }] })).status, 400);
    assert.equal((await call(tokens.ada, 'PATCH', `/users/${nora}`, { zones: [{ zone: ids['a.example'], rights: 'read' }, { zone: ids['a.example'], rights: 'edit' }] })).status, 400);
    assert.equal((await call(tokens.ada, 'PATCH', `/users/${nora}`, { zones: [{ zone: ids['a.example'], rights: 'all' }] })).status, 400);
    assert.equal((await call(tokens.nora, 'PATCH', `/users/${nora}`, { allZones: 'edit' })).status, 403, 'not by the user');
    const lena = (await backupService.exportData({ include: 'users' })).data.users.find((user) => user.username === 'lena');
    assert.deepEqual([lena.allZones, lena.zones], ['none', [{ zone: 'a.example', rights: 'edit' }]]);
    // imported over a changed user: the grant comes back by name
    await User.updateOne({ username: 'lena' }, { zones: [] });
    await backupService.importData({ format: 'freya-ns-api-export', formatVersion: 1, data: { users: [lena] } }, { include: 'users', existing: 'overwrite' }, { id: null, username: 'importer', role: 'admin' });
    const back = await User.findOne({ username: 'lena' }).lean();
    assert.deepEqual(back.zones.map((grant) => [String(grant.zone), grant.rights]), [[ids['a.example'], 'edit']]);
});

// Every route of the app, from the routers' own lists, with whether a check of who may use it comes before its
// handler (in the route, or for the whole router before it)
function routesOf(root) {
    const found = [];
    const walk = (stack, prefix, inherited) => {
        let checked = inherited;
        for (const layer of stack) {
            if (layer.route) {
                for (const method of Object.keys(layer.route.methods)) {
                    found.push({ method: method.toUpperCase(), path: `${prefix}${layer.route.path}`, checked: checked || layer.route.stack.some((entry) => entry.handle.authorizes) });
                }
            } else if (layer.handle?.stack) {
                walk(layer.handle.stack, `${prefix}[${layer.name}]`, checked);
            } else if (layer.handle?.authorizes) {
                checked = true;
            }
        }
    };
    walk(root.router.stack, '', false);
    return found;
}

test('every route has a rule of who may use it (default deny: a new route without one fails here)', () => {
    const { createApp } = require('../app');
    // without a rule, with the reason: signing in and out are for everybody (the others of /auth check the token
    // themselves); the name server's reports carry their own key. A router-wide check counts for the routes of its
    // own router only.
    const OPEN = /^(\[router\])+\/(login|login\/2fa|logout|refresh|me|password-reset\/.*|queries)$/;
    const routes = routesOf(createApp());
    assert.ok(routes.length >= 55, `found ${routes.length} routes`);
    const missing = routes.filter((route) => !route.checked && !OPEN.test(route.path)).map((route) => `${route.method} ${route.path}`);
    assert.deepEqual(missing, []);
});
