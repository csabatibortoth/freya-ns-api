// Roles and the last-admin guard (AES-21), against the real app and a real MongoDB (FREYA_TEST_MONGO), in a database
// of its own that is dropped afterwards; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { execFile } = require('node:child_process');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_roles_${process.pid}`;
const PASSWORD = 'admin-password-77';

let up = false;
let server, base, User, AuthGuard, AuditEvent, adminGuard, userService, backupService, auditService, authService;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    User = require('../model/mongoDB/userModel');
    AuthGuard = require('../model/mongoDB/authGuardModel');
    AuditEvent = require('../model/mongoDB/auditEventModel');
    adminGuard = require('../services/userService/adminGuard');
    userService = require('../services/userService/userService');
    backupService = require('../services/backupService/backupService');
    auditService = require('../services/auditService/auditService');
    authService = require('../services/authService/authService');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
});

test.after(async () => {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const withDb = (name, fn) => test(name, async (t) => {
    if (!up) return t.skip('no MongoDB');
    await auditService.settled();
    adminGuard.hooks.beforeRemove = null;
    await Promise.all([User.deleteMany({}), AuthGuard.deleteMany({}), AuditEvent.deleteMany({})]);
    await fn(t);
});
// raw users, as an older version left them; then the start-up preparation
const rawUser = async (username, role, active = true) => {
    const { insertedId } = await User.collection.insertOne({ username, email: `${username}@example.com`, displayName: '', role, active, passwordHash: await authService.hashPassword(PASSWORD), tokenVersion: 0, lastLoginAt: null });
    return String(insertedId);
};
const signIn = async (username) => {
    const res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password: PASSWORD }) });
    assert.equal(res.status, 200, `sign-in of ${username}`);
    const { token } = await res.json();
    await auditService.settled();
    return token;
};
const call = async (token, method, route, body) => {
    const res = await fetch(`${base}${route}`, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    const text = await res.text();
    await auditService.settled();
    return { status: res.status, body: text ? JSON.parse(text) : null };
};
const effectiveAdmins = async () => {
    const counted = await adminGuard.counted();
    const users = await User.find({ role: 'admin', active: true }).lean();
    return users.filter((user) => counted.includes(String(user._id))).map((user) => user.username).sort();
};
// a removal that waits after its checks until release() is called: a paused server process
const pauseFirstRemoval = () => {
    let release, paused;
    const reached = new Promise((resolve) => { paused = resolve; });
    const gate = new Promise((resolve) => { release = resolve; });
    let first = true;
    adminGuard.hooks.beforeRemove = async () => {
        if (!first) return;
        first = false;
        paused();
        await gate;
    };
    return { reached, release };
};
const child = (id, change) => new Promise((resolve, reject) => {
    execFile(process.execPath, [path.join(__dirname, 'fixtures', 'demoteChild.js'), `${URI}/${DB}`, id, change], { timeout: 20000 }, (err, stdout) => (err ? reject(err) : resolve(Number(stdout))));
});

withDb('start-up: role user becomes reader (audited as the server), and the active admins are counted', async () => {
    const ada = await rawUser('ada', 'admin');
    await rawUser('bob', 'user');
    await rawUser('old', 'admin', false);
    await userService.prepareRoles();
    assert.equal((await User.findOne({ username: 'bob' }).lean()).role, 'reader');
    assert.deepEqual(await adminGuard.counted(), [ada]);
    const [event] = await AuditEvent.find({ action: 'user.migrate', 'details.reason': 'role user is now reader' }).lean();
    assert.deepEqual([event.outcome, event.actor.via, event.details.users], ['ok', 'system', 1]);
    const migrated = await AuditEvent.countDocuments({ action: 'user.migrate' });
    await userService.prepareRoles(); // again: nothing more to do
    assert.equal(await AuditEvent.countDocuments({ action: 'user.migrate' }), migrated);
});

for (const change of ['demote', 'deactivate', 'delete']) {
    withDb(`two server processes ${change} the last two admins: one wins, one admin stays`, async () => {
        const ada = await rawUser('ada', 'admin');
        const eve = await rawUser('eve', 'admin');
        await userService.prepareRoles();
        const actor = { id: null, username: 'first-process', role: 'admin' };
        const pause = pauseFirstRemoval();
        const first = (change === 'delete' ? userService.deleteUser(ada, actor) : userService.updateUser(ada, change === 'demote' ? { role: 'reader' } : { active: false }, actor))
            .then(() => 200, (err) => err.status);
        await pause.reached; // this process is paused after its checks, before its write
        assert.equal(await child(eve, change), 200, 'the other process removes eve');
        pause.release();
        assert.equal(await first, 409, 'the paused one finds itself last when its write lands');
        assert.deepEqual(await effectiveAdmins(), ['ada']);
    });
}

withDb('an import that would demote the last two admins: one stays', async () => {
    const ada = await rawUser('ada', 'admin');
    await rawUser('eve', 'admin');
    await userService.prepareRoles();
    const hash = (await User.findById(ada).select('+passwordHash').lean()).passwordHash;
    const users = ['ada', 'eve'].map((username) => ({ username, email: `${username}@example.com`, role: 'reader', active: true, passwordHash: hash }));
    const result = await backupService.importData({ format: 'freya-ns-api-export', formatVersion: 1, data: { users } }, { include: 'users', existing: 'overwrite' }, { id: null, username: 'importer', role: 'admin' });
    assert.equal((await effectiveAdmins()).length, 1, JSON.stringify(result));
});

withDb('a promotion cut short between its writes is not an admin, and is shown as unfinished; saving it again finishes it', async () => {
    await rawUser('ada', 'admin');
    const bob = await rawUser('bob', 'reader');
    await userService.prepareRoles();
    await User.updateOne({ _id: bob }, { role: 'admin' }); // the user written, the guard not: the process stopped here
    const bobToken = await signIn('bob');
    assert.equal((await call(bobToken, 'GET', '/users')).status, 403, 'fails closed: not an admin');
    const adaToken = await signIn('ada');
    const listed = (await call(adaToken, 'GET', '/users')).body.items.find((user) => user.username === 'bob');
    assert.equal(listed.adminPending, true);
    const finished = await call(adaToken, 'PATCH', `/users/${bob}`, { role: 'admin' });
    assert.equal(finished.status, 200);
    assert.equal(finished.body.adminPending, undefined);
    assert.deepEqual(await effectiveAdmins(), ['ada', 'bob']);
});

withDb('a demotion cut short between its writes leaves a not-admin, never no admin', async () => {
    const ada = await rawUser('ada', 'admin');
    await rawUser('eve', 'admin');
    await userService.prepareRoles();
    await AuthGuard.updateOne({ _id: 'admins' }, { $pull: { admins: ada } }); // the guard written, the user not
    assert.deepEqual(await effectiveAdmins(), ['eve']);
    await assert.rejects(userService.updateUser(await User.findOne({ username: 'eve' }).then((user) => String(user._id)), { role: 'reader' }, { id: null, role: 'admin' }), (err) => err.status === 409);
    await userService.updateUser(ada, { role: 'reader' }, { id: null, role: 'admin' }); // finishes it the other way
    assert.deepEqual(await effectiveAdmins(), ['eve']);
});

withDb('roles: not your own, the old name is read as reader, and a change of role ends the sessions', async () => {
    const ada = await rawUser('ada', 'admin');
    await userService.prepareRoles();
    const adaToken = await signIn('ada');
    assert.equal((await call(adaToken, 'PATCH', `/users/${ada}`, { role: 'editor' })).status, 403);
    const created = await call(adaToken, 'POST', '/users', { username: 'bob', email: 'bob@example.com', password: PASSWORD, role: 'user' });
    assert.equal(created.status, 201);
    assert.equal(created.body.role, 'reader');
    const bobToken = await signIn('bob');
    assert.equal((await call(bobToken, 'GET', `/users/${created.body.id}`)).status, 200);
    assert.equal((await call(adaToken, 'PATCH', `/users/${created.body.id}`, { role: 'editor' })).body.role, 'editor');
    assert.equal((await call(bobToken, 'GET', `/users/${created.body.id}`)).status, 401, 'signed out by the change');
    assert.equal((await call(adaToken, 'GET', '/users?role=user')).status, 200);
});
