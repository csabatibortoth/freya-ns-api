// Health checks and failover (AES-43): the admin-only policy and checks, the runner (hysteresis, fail-open listing, the
// serial of the zone on a change of the answers), the fences (address replaced during a probe, policy changed), denied
// targets that get no socket, and the real probe against stand-in servers on loopback (allowed for the tests only).
// Against the real app and a real MongoDB (FREYA_TEST_MONGO), in a database of its own; skipped without a server.
Object.assign(process.env, { FREYA_LOGGING_ENABLED: 'false' });
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_health_checks_${process.pid}`;
const PASSWORD = 'health-check-pass-1';

let up = false;
let server, base, adminToken, editorToken, Zone, Record, HealthCheck, health;
let zoneId, otherZoneId;

async function login(username) {
    const res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password: PASSWORD }) });
    return (await res.json()).token;
}

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    Zone = require('../model/mongoDB/zoneModel');
    Record = require('../model/mongoDB/recordModel');
    HealthCheck = require('../model/mongoDB/healthCheckModel');
    health = require('../services/healthCheckService/healthCheckService');
    const authService = require('../services/authService/authService');
    const User = require('../model/mongoDB/userModel');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    const hash = await authService.hashPassword(PASSWORD);
    for (const [username, role] of [['ada', 'admin'], ['eddie', 'editor']]) {
        await User.collection.insertOne({ username, email: `${username}@example.com`, displayName: '', role, active: true, passwordHash: hash, tokenVersion: 0, lastLoginAt: null });
    }
    await require('../services/userService/userService').prepareRoles();
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
    adminToken = await login('ada');
    editorToken = await login('eddie');
    await require('../services/auditService/auditService').settled();
    zoneId = (await call('POST', '/zones', { name: 'lan.test', soa: { host: 'ns1.lan.test' } })).body.id;
    otherZoneId = (await call('POST', '/zones', { name: 'other.test', soa: { host: 'ns1.other.test' } })).body.id;
});

test.after(async () => {
    health?.setTestHooks(null);
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const withDb = (title, fn) => test(title, async (t) => (up ? fn(t) : t.skip('no MongoDB')));

async function call(method, path, body, token = adminToken) {
    const res = await fetch(`${base}${path}`, {
        method,
        headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
}

const serial = async () => (await Zone.findById(zoneId).lean()).soa.serial;
const addA = async (name, target) => (await call('POST', `/zones/${zoneId}/records`, { name, type: 'A', data: { target } })).body;
const stateOf = async (id) => (await Record.findById(id).lean()).health;
const policy = (more = {}) => call('PATCH', '/health-checks/settings', { enabled: true, cidrs: ['192.0.2.0/24', '127.0.0.0/8'], ports: { tcp: [22], http: [80], https: [443, 8443] }, zones: [zoneId], ...more });

// A stand-in probe: answers from `answers` (address -> ok), counts the calls
function stubProbe(answers) {
    const calls = [];
    const fn = async (target) => { calls.push(target); const ok = answers[target.address]; return ok ? { ok: true, reason: 'ok' } : { ok: false, reason: 'timeout' }; };
    return { fn, calls };
}

withDb('the policy: off by default, only https 443; admin only; values are checked', async () => {
    const first = await call('GET', '/health-checks/settings');
    assert.equal(first.status, 200);
    assert.equal(first.body.enabled, false);
    assert.deepEqual(first.body.ports, { tcp: [], http: [], https: [443] });
    assert.deepEqual(first.body.cidrs, []);
    assert.equal(first.body.lease, undefined);
    assert.equal((await call('GET', '/health-checks/settings', undefined, editorToken)).status, 403);
    assert.equal((await call('PATCH', '/health-checks/settings', { enabled: true }, editorToken)).status, 403);
    assert.equal((await call('GET', '/health-checks', undefined, editorToken)).status, 403);
    const bad = await call('PATCH', '/health-checks/settings', { cidrs: ['10.0.0.0/33', 'example.com'], ports: { tcp: [0], ftp: [21] }, zones: ['64b000000000000000000000'], privateCa: 'nope', extra: 1 });
    assert.equal(bad.status, 400);
    for (const field of ['cidrs', 'ports.tcp', 'ports.ftp', 'zones', 'privateCa', 'extra']) assert.ok(bad.body.details[field], `${field}: ${JSON.stringify(bad.body.details)}`);
    const ok = await policy();
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.deepEqual(ok.body.zones, [zoneId]);
    assert.ok(ok.body.revision > first.body.revision);
});

withDb('a check: only in an allowed zone, an allowed port, a name of the zone, no wildcard; one per set; admin only', async () => {
    await policy();
    const tries = [
        [{ zone: otherZoneId, name: 'www.other.test', type: 'A', kind: 'https' }, 'zone'],
        [{ zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'https', port: 9443 }, 'port'],
        [{ zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'tcp', port: 25 }, 'port'],
        [{ zone: zoneId, name: 'www.elsewhere.test', type: 'A', kind: 'https' }, 'name'],
        [{ zone: zoneId, name: '*.lan.test', type: 'A', kind: 'https' }, 'name'],
        [{ zone: zoneId, name: 'www.lan.test', type: 'MX', kind: 'https' }, 'type'],
        [{ zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'https', path: '//evil.example/' }, 'path'],
        [{ zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'https', path: '/a b' }, 'path'],
        [{ zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'https', intervalSeconds: 5 }, 'intervalSeconds'],
        [{ zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'https', timeoutSeconds: 60 }, 'timeoutSeconds'],
    ];
    for (const [body, field] of tries) {
        const res = await call('POST', '/health-checks', body);
        assert.equal(res.status, 400, JSON.stringify(body));
        assert.ok(res.body.details[field], `${field}: ${JSON.stringify(res.body.details)}`);
    }
    assert.equal((await call('POST', '/health-checks', { zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'https' }, editorToken)).status, 403);
    const made = await call('POST', '/health-checks', { zone: zoneId, name: 'WWW.lan.test.', type: 'A', kind: 'https', path: '/healthz' });
    assert.equal(made.status, 201, JSON.stringify(made.body));
    assert.equal(made.body.name, 'www.lan.test');
    assert.equal(made.body.port, 443);
    assert.equal((await call('POST', '/health-checks', { zone: zoneId, name: 'www.lan.test', type: 'A', kind: 'tcp', port: 22 })).status, 409);
    assert.equal((await call('PATCH', `/health-checks/${made.body.id}`, { name: 'x.lan.test' })).status, 400);
    assert.equal((await call('DELETE', `/health-checks/${made.body.id}`)).status, 204);
});

withDb('the runner: up after 2, down after 3, a zone change only when the answers change; all down is listed (fail open)', async () => {
    await policy();
    const a = await addA('app.lan.test', '192.0.2.10');
    const b = await addA('app.lan.test', '192.0.2.11');
    const check = (await call('POST', '/health-checks', { zone: zoneId, name: 'app.lan.test', type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 })).body;
    const answers = { '192.0.2.10': true, '192.0.2.11': true };
    const stub = stubProbe(answers);
    health.setTestHooks({ probe: stub.fn });
    let now = Date.now();
    const step = async () => { now += 34_000; return health.tick(now); };
    const s0 = await serial();
    await step();
    assert.equal((await stateOf(a.id)), null, 'one good probe is not enough');
    await step();
    assert.equal((await stateOf(a.id)).state, 'up');
    assert.equal((await stateOf(b.id)).state, 'up');
    assert.equal(await serial(), s0, 'unknown -> up does not change the answers: no new serial');
    answers['192.0.2.10'] = false;
    await step();
    await step();
    assert.equal((await stateOf(a.id)).state, 'up', 'two failures are not enough');
    await step();
    assert.equal((await stateOf(a.id)).state, 'down');
    assert.equal((await stateOf(a.id)).reason, 'timeout');
    const s1 = await serial();
    assert.ok(s1 > s0, 'up -> down is a zone change');
    answers['192.0.2.11'] = false;
    for (let i = 0; i < 3; i++) await step();
    const list = (await call('GET', '/health-checks')).body.items.find((item) => item.id === check.id);
    assert.equal(list.allDown, true);
    assert.deepEqual(list.addresses.map((item) => item.state).sort(), ['down', 'down']);
    assert.ok(stub.calls.every((target) => target.host === 'app.lan.test' && target.port === 22));
    const history = (await HealthCheck.findById(check.id).lean()).history;
    assert.ok(history.some((item) => item.address === '192.0.2.10' && item.from === 'up' && item.to === 'down'));
    // deleting the check clears the states, and since addresses were down that is a zone change
    const s2 = await serial();
    assert.equal((await call('DELETE', `/health-checks/${check.id}`)).status, 204);
    assert.equal(await stateOf(a.id), null);
    assert.ok(await serial() > s2);
    health.setTestHooks(null);
});

withDb('denied targets get no probe and their own state; an address outside the networks is denied too', async () => {
    await policy();
    const meta = await addA('meta.lan.test', '169.254.169.254');
    const outside = await addA('meta.lan.test', '198.51.100.7');
    await call('POST', '/health-checks', { zone: zoneId, name: 'meta.lan.test', type: 'A', kind: 'https' });
    const stub = stubProbe({});
    health.setTestHooks({ probe: stub.fn });
    const s0 = await serial();
    await health.tick(Date.now() + 120_000);
    assert.equal(stub.calls.length, 0, 'no probe for a denied target');
    assert.equal((await stateOf(meta.id)).state, 'denied');
    assert.equal((await stateOf(meta.id)).reason, 'denied-address');
    assert.equal((await stateOf(outside.id)).state, 'denied');
    assert.equal(await serial(), s0, 'denied does not change the answers');
    health.setTestHooks(null);
});

withDb('fences: an address replaced during the probe, or a policy changed, does not publish', async () => {
    await policy();
    const rec = await addA('fence.lan.test', '192.0.2.20');
    await addA('fence.lan.test', '192.0.2.21');
    await call('POST', '/health-checks', { zone: zoneId, name: 'fence.lan.test', type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 });
    let now = Date.now() + 1_000_000;
    let replace = false;
    const fn = async (target) => {
        if (replace && target.address === '192.0.2.20') await Record.updateOne({ _id: rec.id }, { $set: { 'data.target': '192.0.2.22' } });
        return { ok: target.address !== '192.0.2.20', reason: target.address === '192.0.2.20' ? 'refused' : 'ok' };
    };
    health.setTestHooks({ probe: fn });
    await health.tick(now += 34_000);
    await health.tick(now += 34_000);
    replace = true;
    await health.tick(now += 34_000);
    assert.equal(await stateOf(rec.id), null, 'the third failure was about the old address: not written');
    // a policy change while a probe runs: the result is not published
    const fresh = await addA('fence2.lan.test', '192.0.2.30');
    await addA('fence2.lan.test', '192.0.2.31');
    await call('POST', '/health-checks', { zone: zoneId, name: 'fence2.lan.test', type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 });
    let changePolicy = false;
    health.setTestHooks({ probe: async (target) => { if (changePolicy) await policy(); return { ok: target.address !== '192.0.2.30', reason: 'refused' }; } });
    await health.tick(now += 34_000);
    await health.tick(now += 34_000);
    changePolicy = true;
    await health.tick(now += 34_000);
    assert.equal(await stateOf(fresh.id), null, 'written under an older policy revision: not published');
    health.setTestHooks(null);
});

withDb('switching the checks off clears every state, with a zone change when an address was down', async () => {
    await policy();
    const a = await addA('off.lan.test', '192.0.2.40');
    await addA('off.lan.test', '192.0.2.41');
    await call('POST', '/health-checks', { zone: zoneId, name: 'off.lan.test', type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 });
    health.setTestHooks({ probe: async (target) => ({ ok: target.address !== '192.0.2.40', reason: 'refused' }) });
    let now = Date.now() + 2_000_000;
    for (let i = 0; i < 3; i++) await health.tick(now += 34_000);
    assert.equal((await stateOf(a.id)).state, 'down');
    const s0 = await serial();
    assert.equal((await call('PATCH', '/health-checks/settings', { enabled: false })).status, 200);
    assert.equal(await Record.countDocuments({ 'health.state': { $exists: true } }), 0);
    assert.ok(await serial() > s0);
    health.setTestHooks(null);
});

withDb('one runner: another process that holds the lease runs the checks, this one probes nothing', async () => {
    await policy();
    await addA('lease.lan.test', '192.0.2.50');
    await call('POST', '/health-checks', { zone: zoneId, name: 'lease.lan.test', type: 'A', kind: 'tcp', port: 22 });
    const HealthSettings = require('../model/mongoDB/healthSettingsModel');
    const until = new Date(Date.now() + 2 * 3_600_000); // later than the clock of the tick below
    await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $set: { lease: { owner: 'other-host:1:abcd', until } } });
    const stub = stubProbe({});
    health.setTestHooks({ probe: stub.fn });
    const result = await health.tick(Date.now() + 3_000_000);
    assert.equal(result.probed, 0);
    assert.equal(stub.calls.length, 0);
    await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $set: { lease: { owner: null, until: null } } });
    health.setTestHooks(null);
});

withDb('the real probe: http on loopback (allowed for the test only), no connection to a port the policy does not list, a redirect is not followed', async () => {
    let sinkConnections = 0;
    const sink = net.createServer((socket) => { sinkConnections++; socket.destroy(); });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const web = http.createServer((req, res) => {
        if (req.url === '/redirect') { res.writeHead(302, { location: `http://127.0.0.1:${sink.address().port}/` }); return res.end(); }
        res.writeHead(req.headers.host === 'web.lan.test' ? 200 : 421);
        res.end();
    });
    await new Promise((resolve) => web.listen(0, '127.0.0.1', resolve));
    try {
        await policy({ ports: { tcp: [], http: [web.address().port], https: [443] } });
        const rec = await addA('web.lan.test', '127.0.0.1');
        const check = (await call('POST', '/health-checks', { zone: zoneId, name: 'web.lan.test', type: 'A', kind: 'http', port: web.address().port, path: '/ok', intervalSeconds: 30 })).body;
        health.setTestHooks({ allowLoopback: true });
        let now = Date.now() + 4_000_000;
        await health.tick(now += 34_000);
        await health.tick(now += 34_000);
        assert.equal((await stateOf(rec.id)).state, 'up', 'Host is the record name, 2xx is healthy');
        // the redirect: unhealthy (3xx not accepted), and the sink is never reached
        await call('PATCH', `/health-checks/${check.id}`, { path: '/redirect' });
        for (let i = 0; i < 3; i++) await health.tick(now += 34_000);
        assert.equal((await stateOf(rec.id)).state, 'down');
        assert.equal((await stateOf(rec.id)).reason, 'status');
        assert.equal(sinkConnections, 0, 'a redirect is never followed');
        // the sink's port is not in the policy: the check can not even be made, and a policy that drops the port denies it
        assert.equal((await call('POST', '/health-checks', { zone: zoneId, name: 'sink.lan.test', type: 'A', kind: 'tcp', port: sink.address().port })).status, 400);
        await policy({ ports: { tcp: [], http: [], https: [443] } });
        await health.tick(now += 34_000);
        assert.equal((await stateOf(rec.id)).state, 'denied');
        assert.equal(sinkConnections, 0);
        // without the test hook, loopback is always denied, whatever the policy lists
        await policy({ ports: { tcp: [], http: [web.address().port], https: [443] } });
        health.setTestHooks(null);
        await health.tick(now += 34_000);
        assert.equal((await stateOf(rec.id)).state, 'denied');
        const seen = (await call('GET', '/health-checks')).body.items.find((item) => item.id === check.id).addresses[0];
        assert.equal(seen.lastReason, 'denied-address', 'the last probe was refused for the address (loopback), not the port');
    } finally {
        health.setTestHooks(null);
        web.close();
        sink.close();
    }
});
