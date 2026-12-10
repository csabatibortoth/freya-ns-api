// The audit trail (AES-22), against the real app and a real MongoDB (FREYA_TEST_MONGO, default 127.0.0.1:27017), in a
// database of its own that is dropped afterwards; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_audit_${process.pid}`;
// Values that must never reach the audit trail
const TXT_SECRET = 'google-site-verification=S3cr3tT0ken0123456789';
const PASSWORD = 'admin-password-77';
const NEW_PASSWORD = 'n3w-Passw0rd-for-ada';
const URL_TOKEN = 'Tok3nInTheListAddr3ss';
const TYPED_SECRET = 'my-real-password-typed-as-name';

let up = false;
let server, base, AuditEvent, AuditCounter, Zone, auditService;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    const User = require('../model/mongoDB/userModel');
    const authService = require('../services/authService/authService');
    AuditEvent = require('../model/mongoDB/auditEventModel');
    AuditCounter = require('../model/mongoDB/auditCounterModel');
    Zone = require('../model/mongoDB/zoneModel');
    auditService = require('../services/auditService/auditService');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await User.create({ username: 'ada', email: 'ada@example.com', role: 'admin', passwordHash: await authService.hashPassword(PASSWORD) });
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
    const { token } = await res.json();
    await auditService.settled(); // its sign-in event is written after the answer
    return token;
};
const call = async (token, method, path, body) => {
    const res = await fetch(`${base}${path}`, {
        method,
        headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    await auditService.settled();
    return { status: res.status, body: text ? JSON.parse(text) : null };
};
const events = (filter = {}) => AuditEvent.find(filter).sort({ at: 1, _id: 1 }).lean();
const withDb = (name, fn) => test(name, async (t) => {
    if (!up) return t.skip('no MongoDB');
    await auditService.settled();
    await AuditEvent.deleteMany({});
    await AuditCounter.deleteMany({});
    await fn(t);
});

// Every route of the app, from the routers' own lists: method, path, and the marks of its middleware
function routesOf(app) {
    const found = [];
    const walk = (stack, prefix) => {
        for (const layer of stack) {
            if (layer.route) {
                for (const method of Object.keys(layer.route.methods)) {
                    const handlers = layer.route.stack.map((entry) => entry.handle);
                    found.push({
                        method: method.toUpperCase(),
                        path: `${prefix}${layer.route.path}`,
                        audit: handlers.findIndex((handle) => handle.auditAction),
                        authorize: handlers.findIndex((handle) => handle.authorizes),
                    });
                }
            } else if (layer.handle?.stack) {
                walk(layer.handle.stack, `${prefix}[${layer.name}]`);
            }
        }
    };
    walk(app.router.stack, '');
    return found;
}

test('route inventory: every route that changes something is audited, and checks the role AFTER its audit event', () => {
    const { createApp } = require('../app');
    // Not audited, with the reason: sign-in events are written by the sign-in itself (not blocking it); the name
    // server's query reports are data, not a change of the configuration; a certificate test installs nothing.
    const EXEMPT = new Map([
        ['POST /login', 'sign-in event'],
        ['POST /login/2fa', 'sign-in event (the second factor, AES-19)'],
        ['POST /logout', 'sign-in event'],
        ['POST /queries', 'query reports of the name server'],
        ['POST /test', 'a dry run against the staging authority'],
        ['POST /update', 'acme-dns: the proof of a challenge, by a credential; logged, not a change of the configuration'],
        ['POST /:zoneId/records/mail-check', 'a check of a draft TXT value (AES-41): changes nothing; POST keeps the value out of URLs'],
    ]);
    const routes = routesOf(createApp());
    const changing = routes.filter((route) => !['GET', 'HEAD', 'OPTIONS'].includes(route.method));
    assert.ok(changing.length >= 32, `found ${changing.length} changing routes`);
    for (const route of changing) {
        const name = `${route.method} ${route.path.replace(/^(\[\w+\])+/, '')}`;
        if (EXEMPT.has(name)) continue;
        assert.ok(route.audit >= 0, `${route.method} ${route.path} has no audit`);
        assert.ok(route.authorize > route.audit, `${route.method} ${route.path} must check the role after the audit event`);
    }
    const exportRoute = routes.find((route) => route.method === 'GET' && route.path.endsWith('/export') && !route.path.includes(':zoneId'));
    assert.ok(exportRoute.audit >= 0, 'the export (password hashes) is audited');
});

withDb('changes are audited with actor, action, target and outcome; no secret and no record value is stored', async () => {
    const admin = await signIn('ada', PASSWORD);
    await AuditEvent.deleteMany({});
    await AuditCounter.deleteMany({});

    const zone = await call(admin, 'POST', '/zones', { name: 'audit.test', soa: { host: 'ns1.audit.test' }, ttl: 600 });
    assert.equal(zone.status, 201, JSON.stringify(zone.body));
    const record = await call(admin, 'POST', `/zones/${zone.body.id}/records`, { name: '@', type: 'TXT', data: { target: TXT_SECRET }, ttl: 300 });
    assert.equal(record.status, 201, JSON.stringify(record.body));
    assert.equal((await call(admin, 'PATCH', `/zones/${zone.body.id}/records/${record.body.id}`, { data: { target: `${TXT_SECRET}-2` } })).status, 200);
    assert.equal((await call(admin, 'POST', '/blocking/lists', { name: 'Ads', url: `https://lists.example.invalid/${URL_TOKEN}/hosts`, active: false })).status, 201);
    const user = await call(admin, 'POST', '/users', { username: 'carol', email: 'carol@example.com', role: 'user', password: 'carol-password-1' });
    assert.equal(user.status, 201);
    const me = (await call(admin, 'GET', '/auth/me')).body;
    assert.equal((await call(admin, 'PUT', `/users/${me.id}/password`, { currentPassword: PASSWORD, newPassword: NEW_PASSWORD })).status, 204);
    const ada = await signIn('ada', NEW_PASSWORD);
    assert.equal((await call(ada, 'DELETE', `/zones/${zone.body.id}/records/${record.body.id}`)).status, 204);
    assert.equal((await call(ada, 'DELETE', `/zones/${zone.body.id}`)).status, 204);

    const all = await events();
    const changes = all.filter((event) => !event.action.startsWith('auth.'));
    assert.deepEqual(changes.map((event) => event.action), [
        'zone.create', 'record.create', 'record.update', 'blocklist.create', 'user.create', 'user.password', 'record.delete', 'zone.delete',
    ]);
    for (const event of changes) {
        assert.equal(event.outcome, 'ok', event.action);
        assert.equal(event.actor.username, 'ada');
        assert.equal(event.actor.via, 'token');
        assert.equal(event.ip, '127.0.0.1');
        assert.ok(event.target.id, `${event.action} names its target`);
        assert.ok(event.expiresAt, 'kept for the retention only');
    }
    assert.equal(changes[0].target.name, 'audit.test');
    assert.equal(changes[0].target.id, zone.body.id);
    assert.equal(changes[1].target.kind, 'record');
    assert.match(changes[1].target.name, /\(TXT\)$/);
    assert.deepEqual(changes[1].details.body.fields, ['name', 'type', 'data', 'ttl']);
    assert.deepEqual(changes[1].details.body.values, { name: '@', type: 'TXT', ttl: 300 }, 'the record data is named, never stored');
    assert.deepEqual(changes[5].details.body.fields, ['currentPassword', 'newPassword']);
    assert.equal(changes[5].details.body.values, undefined);
    assert.equal(changes[7].target.id, zone.body.id);
    assert.equal(changes[7].target.name, 'audit.test', 'a deleted zone is named');
    assert.match(changes[6].target.name, /\(TXT\)$/, 'a deleted record is named by name and type, never its data');

    const everything = JSON.stringify(await AuditEvent.find().lean());
    for (const secret of [TXT_SECRET, 'S3cr3tT0ken', PASSWORD, NEW_PASSWORD, 'carol-password-1', URL_TOKEN, 'lists.example.invalid']) {
        assert.ok(!everything.includes(secret), `the audit holds ${secret}`);
    }
});

withDb('a refused change is audited as denied, a failed one as failed, and neither changes anything', async () => {
    const reader = await signIn('bob', 'reader-password');
    const admin = await signIn('ada', NEW_PASSWORD);
    await AuditEvent.deleteMany({});

    assert.equal((await call(reader, 'POST', '/zones', { name: 'nope.test', soa: { host: 'ns1.nope.test' } })).status, 403);
    assert.equal((await call(reader, 'DELETE', '/monitoring/queries')).status, 403);
    assert.equal((await call(reader, 'POST', '/backup/import', { zones: [] })).status, 403);
    assert.equal((await call(admin, 'PATCH', `/zones/${new mongoose.Types.ObjectId()}`, { ttl: 60 })).status, 404);
    assert.equal(await Zone.countDocuments({ name: 'nope.test' }), 0);

    const list = await events();
    assert.deepEqual(list.map((event) => [event.action, event.outcome, event.status, event.actor.username]), [
        ['zone.create', 'denied', 403, 'bob'],
        ['queries.delete', 'denied', 403, 'bob'],
        ['backup.import', 'denied', 403, 'bob'],
        ['zone.update', 'failed', 404, 'ada'],
    ]);
});

withDb('when the audit can not be written, the change is refused with 503 and not made', async (t) => {
    const admin = await signIn('ada', NEW_PASSWORD);
    const create = AuditEvent.create;
    t.mock.method(AuditEvent, 'create', async function failing(...args) {
        if (args[0]?.outcome === 'pending') throw new Error('the audit store is down');
        return create.apply(this, args);
    });
    const answer = await call(admin, 'POST', '/zones', { name: 'refused.test', soa: { host: 'ns1.refused.test' } });
    assert.equal(answer.status, 503);
    assert.match(answer.body.error, /audit/);
    assert.equal(await Zone.countDocuments({ name: 'refused.test' }), 0, 'the change was not made');
    t.mock.restoreAll();
    // reading is not blocked by the audit
    assert.equal((await call(admin, 'GET', '/zones')).status, 200);
});

withDb('a change that was left pending becomes unknown; one that finishes late still gets its outcome', async () => {
    const at = new Date(Date.now() - 3 * 60_000);
    await AuditEvent.create({ at, actor: { via: 'token', username: 'ada' }, action: 'zone.update', outcome: 'pending' });
    await AuditEvent.create({ at: new Date(), actor: { via: 'token', username: 'ada' }, action: 'zone.update', outcome: 'pending' });
    assert.equal(await auditService.sweep(), 1, 'only the one older than a request can take');
    assert.deepEqual((await events()).map((event) => event.outcome), ['unknown', 'pending']);

    // a slow change: the sweep calls it unknown while it runs, then it finishes
    const express = require('express');
    let release;
    const app = express();
    app.post('/slow', auditService.audited('slow.change'), async (req, res) => {
        await new Promise((resolve) => { release = resolve; });
        res.json({ id: 'x1', name: 'slow' });
    });
    const slow = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    try {
        const answer = fetch(`http://127.0.0.1:${slow.address().port}/slow`, { method: 'POST' });
        while (!release) await new Promise((resolve) => setTimeout(resolve, 10));
        assert.equal(await auditService.sweep(Date.now() + 3 * 60_000), 2);
        release();
        assert.equal((await answer).status, 200);
        await auditService.settled();
        const event = await AuditEvent.findOne({ action: 'slow.change' }).lean();
        assert.equal(event.outcome, 'ok');
        assert.equal(event.target.name, 'slow');
    } finally {
        slow.closeAllConnections();
        await new Promise((resolve) => slow.close(resolve));
    }
});

withDb('sign-ins are audited; the name typed for an unknown account is not stored', async () => {
    await signIn('ada', NEW_PASSWORD);
    const failed = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: TYPED_SECRET, password: 'x' }) });
    assert.equal(failed.status, 401);
    const wrong = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'bob', password: 'wrong' }) });
    assert.equal(wrong.status, 401);
    await auditService.settled();

    const list = await events();
    assert.deepEqual(list.map((event) => [event.action, event.outcome, event.actor.username, event.details?.reason ?? null]), [
        ['auth.login', 'ok', 'ada', null],
        ['auth.login', 'failed', null, 'unknown account'],
        ['auth.login', 'failed', 'bob', 'wrong password'],
    ]);
    assert.ok(!JSON.stringify(list).includes(TYPED_SECRET));
});

withDb('a flood of sign-ins is counted, not stored: 20 events per address and minute, then one summary', async () => {
    for (let i = 0; i < 26; i++) auditService.recordSignIn({ action: 'auth.login', outcome: 'failed', ip: '198.51.100.7', reason: 'unknown account' });
    auditService.recordSignIn({ action: 'auth.login', outcome: 'failed', ip: '198.51.100.8', reason: 'unknown account' });
    await auditService.settled();
    assert.equal(await AuditEvent.countDocuments({ action: 'auth.login', ip: '198.51.100.7' }), 20);
    const summary = await AuditEvent.find({ action: 'auth.suppressed' }).lean();
    assert.equal(summary.length, 1);
    assert.equal(summary[0].details.count, 6);
    assert.equal(summary[0].ip, '198.51.100.7');
    assert.equal(await AuditEvent.countDocuments({ ip: '198.51.100.8' }), 1, 'another address has its own limit');
    auditService.recordSignIn({ action: 'auth.login', outcome: 'failed', ip: '::ffff:198.51.100.9' });
    await auditService.settled();
    assert.equal(await AuditEvent.countDocuments({ ip: '198.51.100.9' }), 1, 'an IPv4 client of a dual-stack socket is stored as IPv4');
});

withDb('the audit is read by admins only, newest first, with filters', async () => {
    const admin = await signIn('ada', NEW_PASSWORD);
    const reader = await signIn('bob', 'reader-password');
    await call(admin, 'POST', '/zones', { name: 'read.test', soa: { host: 'ns1.read.test' } });

    assert.equal((await call(reader, 'GET', '/audit')).status, 403);
    const page = await call(admin, 'GET', '/audit?action=zone');
    assert.equal(page.status, 200);
    assert.equal(page.body.total, 1);
    assert.equal(page.body.items[0].action, 'zone.create');
    assert.equal(page.body.items[0].expiresAt, undefined);
    const all = await call(admin, 'GET', '/audit');
    assert.ok(all.body.items[0].at >= all.body.items.at(-1).at, 'newest first');
    assert.equal((await call(admin, 'GET', '/audit?outcome=deleted')).status, 400);
    assert.equal((await call(admin, 'GET', '/audit?from=not-a-date')).status, 400);
    assert.equal((await call(admin, 'GET', '/audit?actor=bob&outcome=ok')).body.items.every((event) => event.actor.username === 'bob'), true);
});

withDb('events expire after the retention (365 days by default) through a TTL index', async () => {
    const config = require('../config/config');
    assert.equal(config.auditRetentionDays, 365);
    const admin = await signIn('ada', NEW_PASSWORD);
    await call(admin, 'POST', '/zones', { name: 'ttl.test', soa: { host: 'ns1.ttl.test' } });
    const event = await AuditEvent.findOne({ action: 'zone.create' }).lean();
    assert.equal(Math.round((event.expiresAt - event.at) / 86_400_000), 365);
    const indexes = await AuditEvent.collection.indexes();
    assert.ok(indexes.some((index) => index.key.expiresAt === 1 && index.expireAfterSeconds === 0));
});

withDb('a change outside of a route is audited first too, and is not made when the audit can not be written', async (t) => {
    const finish = await auditService.begin('sync.import', { target: { kind: 'server', name: 'primary' } });
    assert.equal((await events())[0].outcome, 'pending');
    await finish({ outcome: 'ok', details: { zones: 3 } });
    const [event] = await events();
    assert.deepEqual([event.action, event.outcome, event.actor.via, event.target.name, event.details.zones], ['sync.import', 'ok', 'system', 'primary', 3]);

    t.mock.method(AuditEvent, 'create', async () => { throw new Error('down'); });
    await assert.rejects(auditService.begin('sync.import'), (err) => err.status === 503 && err.expose === true);
});

withDb('a route can name a target the client is not shown', async () => {
    const express = require('express');
    const app = express();
    app.post('/reset', auditService.audited('password.reset'), (req, res) => {
        res.locals.auditTarget = { kind: 'user', id: 'u1', name: 'ada' };
        res.json({ changed: true });
    });
    const s = await new Promise((resolve) => { const x = app.listen(0, '127.0.0.1', () => resolve(x)); });
    try {
        const answer = await fetch(`http://127.0.0.1:${s.address().port}/reset`, { method: 'POST' });
        assert.deepEqual(await answer.json(), { changed: true });
        await auditService.settled();
        const [event] = await events();
        assert.deepEqual([event.target.kind, event.target.id, event.target.name, event.outcome, event.actor.via], ['user', 'u1', 'ada', 'ok', 'none']);
    } finally {
        s.closeAllConnections();
        await new Promise((resolve) => s.close(resolve));
    }
});

withDb('a flood from many addresses stays bounded: one summary for the minute over the total limit', async () => {
    for (let i = 0; i < 260; i++) auditService.recordSignIn({ action: 'auth.login', outcome: 'failed', ip: `203.0.113.${i % 250}`, reason: 'unknown account' });
    await auditService.settled();
    const stored = await AuditEvent.countDocuments({});
    assert.ok(stored <= auditService.SIGN_IN_LIMITS.total + 1, `${stored} events for 260 sign-ins from 250 addresses`);
    const summaries = await AuditEvent.find({ action: 'auth.suppressed' }).lean();
    assert.equal(summaries.length, 1);
    assert.equal(summaries[0].ip, null);
    assert.equal(summaries[0].details.count, 60);
});

withDb('a change of a schedule is audited first: not done when the event can not be written, failed when it fails', async (t) => {
    let done = 0;
    const result = await auditService.run('blocklist.refresh', { target: { kind: 'blocklist', name: 'every active list' }, details: { trigger: 'schedule' } }, async () => { done++; return 3; }, { details: (count) => ({ lists: count }) });
    assert.equal(result, 3);
    await assert.rejects(auditService.run('certificate.renew', { details: { trigger: 'schedule' } }, async () => { throw new Error('authority says no: https://acme.example/secret'); }), /authority says no/);
    await auditService.settled();
    const list = await events();
    assert.deepEqual(list.map((event) => [event.action, event.outcome, event.actor.via]), [['blocklist.refresh', 'ok', 'system'], ['certificate.renew', 'failed', 'system']]);
    assert.deepEqual(list[0].details, { trigger: 'schedule', lists: 3 });
    assert.ok(!JSON.stringify(list).includes('acme.example'), 'the message of a failure is not stored');

    t.mock.method(AuditEvent, 'create', async () => { throw new Error('down'); });
    await assert.rejects(auditService.run('blocklist.refresh', {}, async () => { done++; }), (err) => err.status === 503);
    assert.equal(done, 1, 'the work was not done without its event');
});

withDb('the first admin is created only with its audit event', async (t) => {
    const User = require('../model/mongoDB/userModel');
    const userService = require('../services/userService/userService');
    const config = require('../config/config');
    t.mock.method(User, 'exists', async () => null); // as if there were no user yet
    const create = AuditEvent.create;
    t.mock.method(AuditEvent, 'create', async function failing(...args) {
        if (args[0]?.outcome === 'pending') throw new Error('the audit store is down');
        return create.apply(this, args);
    });
    await assert.rejects(userService.ensureDefaultAdmin(), (err) => err.status === 503);
    assert.equal(await User.countDocuments({ username: config.defaultAdminUser }), 0, 'no admin without its event');

    t.mock.restoreAll();
    t.mock.method(User, 'exists', async () => null);
    t.mock.method(console, 'log', () => {});
    await userService.ensureDefaultAdmin();
    assert.equal(await User.countDocuments({ username: config.defaultAdminUser }), 1);
    const [event] = await events({ action: 'user.create' });
    assert.deepEqual([event.outcome, event.actor.via, event.target.name, event.details.reason], ['ok', 'system', config.defaultAdminUser, 'first admin, created at start-up']);
});

withDb('a block-list download that fails is audited as failed: manual, all, and by the schedule; its error is not stored', async () => {
    const BlockList = require('../model/mongoDB/blockListModel');
    const blockListService = require('../services/blockingService/blockListService');
    const admin = await signIn('ada', NEW_PASSWORD);
    // a private address: the download is refused (AES-24) without any network, and the list records the error
    const created = await call(admin, 'POST', '/blocking/lists', { name: 'Unreachable', url: 'http://127.0.0.1:9/hosts.txt', active: true });
    assert.equal(created.status, 201);
    const id = created.body.id;
    for (let i = 0; i < 50 && (await BlockList.findById(id).lean()).status === 'pending'; i++) await new Promise((resolve) => setTimeout(resolve, 20));
    await AuditEvent.deleteMany({});

    const one = await call(admin, 'POST', `/blocking/lists/${id}/refresh`);
    assert.equal(one.status, 200);
    assert.equal(one.body.status, 'error');

    const all = await call(admin, 'POST', '/blocking/lists/refresh');
    assert.equal(all.status, 202);
    await auditService.settled(); // the event of "all" gets its outcome when the downloads are done

    await blockListService.scheduledRefresh();
    await auditService.settled();

    const list = await events({ action: 'blocklist.refresh' });
    assert.deepEqual(list.map((event) => [event.actor.via, event.outcome]), [['token', 'failed'], ['token', 'failed'], ['system', 'failed']]);
    assert.deepEqual(list[2].details, { trigger: 'schedule', lists: 1, failed: 1 });
    const stored = JSON.stringify(list);
    const { lastError } = await BlockList.findById(id).lean();
    assert.ok(lastError, 'the error is recorded with the list');
    assert.ok(!stored.includes(lastError) && !stored.includes('127.0.0.1:9'), 'and not in the audit');
    await BlockList.deleteOne({ _id: id });
});
