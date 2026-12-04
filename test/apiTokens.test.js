// API tokens (AES-20), against the real app and a real MongoDB (FREYA_TEST_MONGO), in a database of its own that is
// dropped afterwards; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_api_tokens_${process.pid}`;
const PASSWORD = 'api-token-pass-1';
const DAY = 86_400_000;

let up = false;
let server, base, User, ApiToken, AuditEvent, auditService;
const ids = {};
const sessions = {};

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    User = require('../model/mongoDB/userModel');
    ApiToken = require('../model/mongoDB/apiTokenModel');
    AuditEvent = require('../model/mongoDB/auditEventModel');
    auditService = require('../services/auditService/auditService');
    const userService = require('../services/userService/userService');
    const authService = require('../services/authService/authService');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await User.create({ username: 'ada', email: 'ada@example.com', role: 'admin', allZones: 'edit', passwordHash: await authService.hashPassword(PASSWORD) });
    await userService.prepareRoles();
    const app = createApp();
    server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
    sessions.ada = await signIn('ada');
    for (const name of ['a.example', 'b.example']) {
        const res = await call(sessions.ada, 'POST', '/zones', { name, soa: { host: `ns1.${name}` } });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        ids[name] = res.body.id;
    }
    const users = {
        evan: { role: 'editor', allZones: 'edit' },
        rita: { role: 'reader', allZones: 'read' },
        lena: { role: 'editor', zones: [{ zone: ids['a.example'], rights: 'edit' }] },
    };
    for (const [username, fields] of Object.entries(users)) {
        const res = await call(sessions.ada, 'POST', '/users', { username, email: `${username}@example.com`, password: PASSWORD, ...fields });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        ids[username] = res.body.id;
        sessions[username] = await signIn(username);
    }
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
    return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers };
}
const withDb = (name, fn) => test(name, async (t) => (up ? fn(t) : t.skip('no MongoDB')));
const inDays = (days) => new Date(Date.now() + days * DAY).toISOString();
// odin_<id>_<secret>: the secret is base64url and may hold "_" itself, so it is not split at every "_"
const parts = (token) => token.match(/^odin_([0-9a-f]{24})_([A-Za-z0-9_-]{43})$/);
async function mint(owner, fields) {
    const res = await call(sessions[owner], 'POST', '/tokens', { name: `${owner} token`, expiresAt: inDays(30), ...fields });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    return res.body;
}

withDb('a token is shown once and stored only as a hash', async () => {
    const made = await mint('evan', { scopes: ['zones:read'] });
    assert.match(made.token, /^odin_[0-9a-f]{24}_[A-Za-z0-9_-]{43}$/);
    const [, , secret] = parts(made.token);
    const stored = await ApiToken.findById(made.id).select('+hash').lean();
    assert.equal(stored.hash.length, 64);
    assert.ok(!JSON.stringify(stored).includes(secret), 'the secret is not in the database');
    const list = await call(sessions.evan, 'GET', '/tokens');
    assert.equal(list.status, 200);
    assert.ok(!JSON.stringify(list.body).includes(secret), 'the list does not show it again');
    assert.ok(!JSON.stringify(list.body).includes('hash'));
    assert.deepEqual(list.body.items.find((item) => item.id === made.id).state, 'active');
    const events = await AuditEvent.find({ action: 'token.create' }).lean();
    assert.ok(events.length >= 1);
    assert.ok(!JSON.stringify(events).includes(secret), 'nor in the audit trail');
});

withDb('creating: a name, known scopes, an expiry of at most a year, valid networks', async () => {
    const bad = [
        { scopes: ['zones:read'], name: '' },
        { scopes: [] },
        { scopes: ['admin'] },
        { scopes: ['zones:read'], expiresAt: undefined },
        { scopes: ['zones:read'], expiresAt: inDays(-1) },
        { scopes: ['zones:read'], expiresAt: inDays(366) },
        { scopes: ['zones:read'], networks: ['10.0.0.0/33'] },
        { scopes: ['zones:read'], networks: ['example.com'] },
        { scopes: ['blocking:read'], zones: [ids['a.example']] },
        // a token for some zones gets no scope over what belongs to no zone (Gordon, AES-20 review)
        { scopes: ['zones:read', 'blocking:read'], zones: [ids['a.example']] },
        { scopes: ['zones:write', 'blocking:write'], zones: [ids['a.example']] },
        { scopes: ['zones:read', 'monitoring:read'], zones: [ids['a.example']] },
        { scopes: ['zones:read', 'backup:export'], zones: [ids['a.example']] },
        { scopes: ['zones:read', 'backup:export', 'users:export'], zones: [ids['a.example']] },
        { scopes: ['zones:read'], zones: ['0'.repeat(24)] },
    ];
    for (const body of bad) {
        const res = await call(sessions.ada, 'POST', '/tokens', { name: 'x', expiresAt: inDays(30), ...body });
        assert.equal(res.status, 400, JSON.stringify(body));
    }
    assert.equal((await call(sessions.ada, 'POST', '/tokens', { name: 'x', expiresAt: inDays(365), scopes: ['zones:read'], networks: ['192.168.1.0/24', '::1'] })).status, 201);
});

withDb('a user can not give a token more than they may do themselves', async () => {
    const refused = [
        ['rita', { scopes: ['zones:write'] }],
        ['rita', { scopes: ['blocking:write'] }],
        ['rita', { scopes: ['monitoring:read'] }],
        ['evan', { scopes: ['backup:export'] }],
        ['evan', { scopes: ['backup:export', 'users:export'] }],
        ['lena', { scopes: ['zones:read'] }], // every zone: she has one
        ['lena', { scopes: ['zones:write'], zones: [ids['b.example']] }],
    ];
    for (const [owner, body] of refused) {
        const res = await call(sessions[owner], 'POST', '/tokens', { name: 'x', expiresAt: inDays(30), ...body });
        assert.equal(res.status, 403, `${owner} ${JSON.stringify(body)}`);
    }
    await mint('lena', { scopes: ['zones:write'], zones: [ids['a.example']] });
    assert.equal((await call(sessions.ada, 'POST', '/tokens', { name: 'x', expiresAt: inDays(30), scopes: ['users:export'] })).status, 400, 'users:export needs backup:export');
});

withDb('a token does what its scopes allow AND its owner may do; never admin things', async () => {
    const reader = (await mint('ada', { scopes: ['zones:read'] })).token;
    assert.equal((await call(reader, 'GET', `/zones/${ids['a.example']}`)).status, 200);
    assert.equal((await call(reader, 'GET', '/zones')).body.items.length, 2);
    assert.equal((await call(reader, 'PATCH', `/zones/${ids['a.example']}`, { ttl: -1 })).status, 403, 'read only');
    assert.equal((await call(reader, 'GET', '/blocking/settings')).status, 403, 'no blocking scope');
    assert.equal((await call(reader, 'GET', '/records')).status, 200, 'standalone records: an unlimited zones token');
    // an admin's token is not an admin
    for (const [method, route] of [['GET', '/users'], ['GET', '/audit'], ['POST', '/backup/import'], ['GET', '/certificate'], ['GET', `/users/${ids.evan}`], ['GET', '/monitoring/metrics']]) {
        assert.equal((await call(reader, method, route)).status, 403, `${method} ${route}`);
    }
    // a token can not manage tokens, change a password, sign out
    assert.equal((await call(reader, 'GET', '/tokens')).status, 403);
    assert.equal((await call(reader, 'POST', '/tokens', { name: 'x', expiresAt: inDays(1), scopes: ['zones:read'] })).status, 403);
    assert.equal((await call(reader, 'PUT', `/users/${ids.evan}/password`, { newPassword: 'something-long-1' })).status, 403);
    assert.equal((await call(reader, 'POST', '/auth/logout')).status, 403);
    const me = await call(reader, 'GET', '/auth/me');
    assert.equal(me.status, 200);
    assert.deepEqual([me.body.username, me.body.token.scopes], ['ada', ['zones:read']]);
    assert.ok(Date.parse(me.body.token.expiresAt) > Date.now(), 'and when it expires');

    const writer = (await mint('evan', { scopes: ['zones:write', 'blocking:read'] })).token;
    assert.equal((await call(writer, 'PATCH', `/zones/${ids['a.example']}`, { ttl: -1 })).status, 400, 'let through to the validation');
    assert.equal((await call(writer, 'GET', '/blocking/lists')).status, 200);
    assert.equal((await call(writer, 'POST', '/blocking/rules', {})).status, 403, 'blocking:read only');

    const monitor = (await mint('ada', { scopes: ['monitoring:read'] })).token;
    assert.equal((await call(monitor, 'GET', '/monitoring/metrics')).status, 200);
    assert.equal((await call(monitor, 'DELETE', '/monitoring/queries')).status, 403, 'reads only');
});

withDb('a token limited to zones sees only those, and nothing outside the zones', async () => {
    const token = (await mint('ada', { scopes: ['zones:write'], zones: [ids['a.example']] })).token;
    const list = await call(token, 'GET', '/zones');
    assert.deepEqual(list.body.items.map((zone) => zone.name), ['a.example']);
    assert.equal((await call(token, 'GET', `/zones/${ids['b.example']}`)).status, 404);
    assert.equal((await call(token, 'PATCH', `/zones/${ids['a.example']}`, { ttl: -1 })).status, 400);
    assert.equal((await call(token, 'GET', '/records')).status, 403);
    assert.equal((await call(token, 'POST', '/zones', { name: '' })).status, 403, 'no new zones');
    const blocking = (await mint('ada', { scopes: ['blocking:read'] })).token;
    assert.deepEqual((await call(blocking, 'GET', '/zones')).body.items, [], 'no zones scope: no zones listed');
});

withDb('a token limited to zones reaches no export, monitoring or blocking, even with the scopes in its record', async () => {
    // creating one is refused (above); one made otherwise (an older record, a direct write) is refused when used
    const made = await mint('ada', { scopes: ['zones:read'], zones: [ids['a.example']] });
    await mongoose.connection.collection('apitokens').updateOne(
        { _id: new mongoose.Types.ObjectId(made.id) },
        { $set: { scopes: ['zones:read', 'blocking:write', 'monitoring:read', 'backup:export', 'users:export'] } }
    );
    const { token } = made;
    assert.equal((await call(token, 'GET', '/backup/export?include=zones,records,blocking')).status, 403, 'no export');
    assert.equal((await call(token, 'GET', '/backup/export?include=users')).status, 403, 'no users');
    assert.equal((await call(token, 'GET', '/monitoring/metrics')).status, 403, 'no monitoring');
    assert.equal((await call(token, 'GET', '/blocking/rules')).status, 403, 'no blocking read');
    assert.equal((await call(token, 'POST', '/blocking/rules', { pattern: 'ads.example' })).status, 403, 'no blocking change');
    assert.equal((await call(token, 'GET', `/zones/${ids['a.example']}`)).status, 200, 'its own zone still');
});

withDb('unknown id, wrong secret, expired, revoked, other network: the same 401, audited as denied', async () => {
    const made = await mint('evan', { scopes: ['zones:read'] });
    const [, id, secret] = parts(made.token);
    const fenced = (await mint('evan', { scopes: ['zones:read'], networks: ['10.0.0.0/8'] })).token;
    const local = (await mint('evan', { scopes: ['zones:read'], networks: ['127.0.0.0/8', '::1'] })).token;
    assert.equal((await call(local, 'GET', '/zones')).status, 200);
    const expiring = await mint('evan', { scopes: ['zones:read'] });
    await ApiToken.updateOne({ _id: expiring.id }, { expiresAt: new Date(Date.now() - 1000) });
    const revoked = await mint('evan', { scopes: ['zones:read'] });
    assert.equal((await call(sessions.evan, 'DELETE', `/tokens/${revoked.id}`)).status, 204);
    const before = await AuditEvent.countDocuments({ action: 'token.use', outcome: 'denied' });
    const answers = [];
    for (const bearer of [`odin_${'0'.repeat(24)}_${secret}`, `odin_${id}_${'A'.repeat(43)}`, expiring.token, revoked.token, fenced, 'odin_garbage']) {
        answers.push(await call(bearer, 'GET', '/zones'));
    }
    assert.deepEqual(answers.map((res) => res.status), [401, 401, 401, 401, 401, 401]);
    assert.equal(new Set(answers.map((res) => res.body.message ?? res.body.error)).size, 1, 'the same message');
    assert.equal(await AuditEvent.countDocuments({ action: 'token.use', outcome: 'denied' }), before + 6);
    assert.equal((await call(made.token, 'GET', '/zones')).status, 200);
    const used = await ApiToken.findById(made.id).lean();
    assert.ok(used.lastUsedAt, 'last use is kept');
    assert.equal((await call(sessions.evan, 'GET', '/tokens')).body.items.find((item) => item.id === expiring.id).state, 'expired');
});

withDb('the owner changes: demoted at once; deactivation, password, sign out everywhere, revoke all end every token', async () => {
    const mk = async () => (await mint('evan', { scopes: ['zones:write'] })).token;
    // demoted: the same token reads but no longer changes; the role change does not end it
    const token = await mk();
    assert.equal((await call(sessions.ada, 'PATCH', `/users/${ids.evan}`, { role: 'reader' })).status, 200);
    assert.equal((await call(token, 'GET', `/zones/${ids['a.example']}`)).status, 200);
    assert.equal((await call(token, 'PATCH', `/zones/${ids['a.example']}`, { ttl: -1 })).status, 403);
    assert.equal((await call(sessions.ada, 'PATCH', `/users/${ids.evan}`, { role: 'editor' })).status, 200);
    sessions.evan = await signIn('evan');
    assert.equal((await call(token, 'PATCH', `/zones/${ids['a.example']}`, { ttl: -1 })).status, 400, 'and back');

    const ends = [
        ['deactivated', async () => {
            assert.equal((await call(sessions.ada, 'PATCH', `/users/${ids.evan}`, { active: false })).status, 200);
            assert.equal((await call(sessions.ada, 'PATCH', `/users/${ids.evan}`, { active: true })).status, 200);
        }],
        ['password changed', async () => assert.equal((await call(sessions.evan, 'PUT', `/users/${ids.evan}/password`, { currentPassword: PASSWORD, newPassword: PASSWORD })).status, 204)],
        ['signed out everywhere', async () => assert.equal((await call(sessions.evan, 'POST', '/auth/logout', { everywhere: true })).status, 204)],
        ['revoke all by an admin', async () => assert.equal((await call(sessions.ada, 'POST', `/users/${ids.evan}/tokens/revoke-all`)).status, 204)],
    ];
    for (const [what, act] of ends) {
        const before = await mk();
        const other = await mk();
        await act();
        sessions.evan = await signIn('evan');
        assert.equal((await call(before, 'GET', '/zones')).status, 401, what);
        assert.equal((await call(other, 'GET', '/zones')).status, 401, what);
        assert.equal((await call(await mk(), 'GET', '/zones')).status, 200, `${what}: a new token works`);
    }
    // a plain sign-out ends the sessions only
    const kept = await mk();
    assert.equal((await call(sessions.evan, 'POST', '/auth/logout')).status, 204);
    sessions.evan = await signIn('evan');
    assert.equal((await call(kept, 'GET', '/zones')).status, 200, 'a plain sign-out keeps the tokens');
    const events = await AuditEvent.find({ action: 'token.revoke-all' }).lean();
    assert.equal(events.length, 1);
    assert.equal(events[0].outcome, 'ok');
});

withDb('a secondary exports with backup:export; the users only with users:export', async () => {
    const sync = (await mint('ada', { scopes: ['backup:export'] })).token;
    const ok = await call(sync, 'GET', '/backup/export?include=zones,records,blocking');
    assert.equal(ok.status, 200);
    assert.deepEqual(ok.body.data.zones.map((zone) => zone.name).sort(), ['a.example', 'b.example']);
    assert.equal((await call(sync, 'GET', '/backup/export?include=zones,users')).status, 403);
    const withUsers = (await mint('ada', { scopes: ['backup:export', 'users:export'] })).token;
    const all = await call(withUsers, 'GET', '/backup/export?include=users');
    assert.equal(all.status, 200);
    assert.ok(all.body.data.users.some((user) => user.username === 'ada'));
    // the export is audited with the token that did it
    const event = await AuditEvent.findOne({ action: 'backup.export', outcome: 'ok' }).sort({ at: -1 }).lean();
    assert.equal(event.actor.via, 'apiToken');
    assert.match(event.details.apiToken, /^[0-9a-f]{24}$/);
    // without the scope
    const reader = (await mint('ada', { scopes: ['zones:read'] })).token;
    assert.equal((await call(reader, 'GET', '/backup/export')).status, 403);
});

withDb('an admin lists and revokes the tokens of a user; a deleted user takes their tokens', async () => {
    const made = await mint('rita', { scopes: ['zones:read'] });
    assert.equal((await call(sessions.rita, 'GET', `/users/${ids.rita}/tokens`)).status, 403, 'the user uses /tokens');
    const list = await call(sessions.ada, 'GET', `/users/${ids.rita}/tokens`);
    assert.equal(list.status, 200);
    assert.ok(list.body.items.some((item) => item.id === made.id));
    assert.equal((await call(sessions.ada, 'DELETE', `/users/${ids.rita}/tokens/${made.id}`)).status, 204);
    assert.equal((await call(made.token, 'GET', '/zones')).status, 401);
    assert.equal((await call(sessions.evan, 'DELETE', `/tokens/${(await mint('rita', { scopes: ['zones:read'] })).id}`)).status, 404, 'not another user\'s token');
    assert.equal((await call(sessions.ada, 'DELETE', `/users/${ids.rita}`)).status, 204);
    assert.equal(await ApiToken.countDocuments({ owner: ids.rita }), 0);
});
