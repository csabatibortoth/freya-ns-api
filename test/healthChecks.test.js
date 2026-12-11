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
    tx = (await require('../services/storageService').transactionsReady()).ready;
    zoneId = (await call('POST', '/zones', { name: 'lan.test', soa: { host: 'ns1.lan.test' } })).body.id;
    otherZoneId = (await call('POST', '/zones', { name: 'other.test', soa: { host: 'ns1.other.test' } })).body.id;
});

test.after(async () => {
    health?.setTestHooks(null);
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

// health checks write only in transactions: on a standalone MongoDB the tests below are skipped, but one (the 409)
let tx = false;
const withDb = (title, fn) => test(title, async (t) => (!up ? t.skip('no MongoDB') : !tx ? t.skip('not a replica set') : fn(t)));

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

test('without transactions (a standalone MongoDB) the policy and the checks can not be changed', async (t) => {
    if (!up) return t.skip('no MongoDB');
    if (tx) return t.skip('a replica set');
    const res = await call('PATCH', '/health-checks/settings', { enabled: true });
    assert.equal(res.status, 409);
    assert.match(res.body.message ?? res.body.error ?? JSON.stringify(res.body), /transactions/);
    assert.deepEqual(await health.tick(), { probed: 0, changes: [], stopped: 'no transactions' });
});

const dropChecks = async () => { for (const check of await HealthCheck.find().lean()) await call('DELETE', `/health-checks/${check._id}`); };

// AES-43 review (Gordon): queued work, lease take-over, a failed serial, interleaved cleanup, secondary zones
const { probe: realProbe } = require('../services/healthCheckService/probe');
const outside = (fn) => mongoose.transactionAsyncLocalStorage.exit(fn); // a writer of its own, not inside the running transaction

withDb('revocation: after a committed switch-off or port removal, queued probes open no connection; a lease take-over stops the old runner and it publishes nothing', async () => {
    let connections = 0;
    const sink = net.createServer((socket) => { connections++; socket.destroy(); });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const port = sink.address().port;
    const allow = () => policy({ ports: { tcp: [port], http: [], https: [443] } });
    let now = Date.now() + 10_000_000;
    try {
        for (const [what, revoke] of [
            ['off', () => call('PATCH', '/health-checks/settings', { enabled: false })],
            ['port', () => policy({ ports: { tcp: [], http: [], https: [443] } })],
        ]) {
            await allow();
            for (let i = 1; i <= 4; i++) {
                await addA(`q${i}-${what}.lan.test`, '127.0.0.1');
                assert.equal((await call('POST', '/health-checks', { zone: zoneId, name: `q${i}-${what}.lan.test`, type: 'A', kind: 'tcp', port, intervalSeconds: 30 })).status, 201);
            }
            connections = 0;
            let probes = 0;
            health.setTestHooks({
                allowLoopback: true, concurrency: 1,
                probe: async (target) => {
                    probes++;
                    const result = await realProbe(target);
                    if (probes === 1) assert.equal((await revoke()).status, 200);
                    return result;
                },
            });
            const result = await health.tick(now += 34_000);
            assert.equal(probes, 1, `${what}: no probe after the revoke`);
            assert.equal(connections, 1, `${what}: one connection, the one before the revoke`);
            assert.ok(result.stopped, `${what}: the run stopped`);
        }
        // the lease: taken by another process during a probe; the old runner's result is not written, and it stops
        await allow();
        health.setTestHooks({ allowLoopback: true, concurrency: 1, probe: realProbe });
        await health.tick(now += 34_000); // one good probe each: no state yet
        assert.equal(await Record.countDocuments({ name: /^q\d-off\.lan\.test$/, 'health.state': { $exists: true } }), 0);
        const HealthSettings = require('../model/mongoDB/healthSettingsModel');
        let probes = 0;
        health.setTestHooks({
            allowLoopback: true, concurrency: 1,
            probe: async (target) => {
                probes++;
                const result = await realProbe(target);
                if (probes === 1) await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $set: { 'lease.owner': 'other-host:2:beef', 'lease.until': new Date(now + 7_200_000) }, $inc: { 'lease.generation': 1 } });
                return result;
            },
        });
        // the counters are kept by setTestHooks? no: they start again, so prime them with one more good run first
        const prime = await health.tick(now += 34_000);
        assert.ok(prime.stopped, 'the take-over stops the run');
        assert.equal(probes, 1);
        assert.equal(await Record.countDocuments({ name: /^q\d-(off|port)\.lan\.test$/, 'health.state': { $exists: true } }), 0, 'nothing published by the old holder');
        await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $set: { 'lease.owner': null, 'lease.until': null } });
    } finally {
        health.setTestHooks(null);
        sink.close();
        for (const check of (await HealthCheck.find({ name: /^q\d-/ }).lean())) await call('DELETE', `/health-checks/${check._id}`);
    }
});

withDb('a lease take-over between the probe and the write: the write is fenced (counters primed, the change would be written otherwise)', async () => {
    await policy();
    const a = await addA('take.lan.test', '192.0.2.70');
    await addA('take.lan.test', '192.0.2.71');
    await call('POST', '/health-checks', { zone: zoneId, name: 'take.lan.test', type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 });
    const HealthSettings = require('../model/mongoDB/healthSettingsModel');
    let takeOver = false;
    let now = Date.now() + 20_000_000;
    health.setTestHooks({
        concurrency: 1,
        probe: async (target) => {
            if (takeOver && target.address === '192.0.2.70') {
                takeOver = false;
                await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $set: { 'lease.owner': 'other-host:3:cafe', 'lease.until': new Date(now + 7_200_000) }, $inc: { 'lease.generation': 1 } });
            }
            return { ok: target.address !== '192.0.2.70', reason: 'refused' };
        },
    });
    await health.tick(now += 34_000);
    await health.tick(now += 34_000);
    takeOver = true;
    await health.tick(now += 34_000); // the third failure: down, but the lease is gone
    assert.notEqual((await stateOf(a.id))?.state, 'down', 'the old holder did not publish');
    await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $set: { 'lease.owner': null, 'lease.until': null } });
    // the lease back: the next run of this process (a new generation) writes it
    await health.tick(now += 34_000);
    assert.equal((await stateOf(a.id)).state, 'down');
    health.setTestHooks(null);
});

withDb('a serial that can not be raised: the state is not written either (one transaction); two changes in one zone, one failing; after a restart all converge', async () => {
    await policy();
    await dropChecks(); // only the two sets of this test change state
    const zs = require('../services/dnsService/zoneService');
    const original = zs.bumpSerial;
    const x = await addA('sx.lan.test', '192.0.2.80');
    await addA('sx.lan.test', '192.0.2.81');
    const y = await addA('sy.lan.test', '192.0.2.82');
    await addA('sy.lan.test', '192.0.2.83');
    for (const name of ['sx.lan.test', 'sy.lan.test']) await call('POST', '/health-checks', { zone: zoneId, name, type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 });
    const stub = stubProbe({ '192.0.2.81': true, '192.0.2.83': true });
    health.setTestHooks({ probe: stub.fn });
    let now = Date.now() + 30_000_000;
    try {
        await health.tick(now += 34_000);
        await health.tick(now += 34_000);
        let failures = 0;
        zs.bumpSerial = async (...args) => { if (failures++ === 0) throw new Error('the serial can not be raised (test)'); return original(...args); };
        const s0 = await serial();
        await health.tick(now += 34_000); // both go down in this run: the first write fails with its serial, the second commits
        const states = [(await stateOf(x.id))?.state, (await stateOf(y.id))?.state];
        assert.equal(states.filter((state) => state === 'down').length, 1, `exactly one written: ${states}`);
        const s1 = await serial();
        assert.ok(s1 > s0, 'the written one raised the serial');
        // a restart: the counts are lost; the next runs find the other address down again and write it with a serial
        health.setTestHooks({ probe: stub.fn });
        for (let i = 0; i < 3; i++) await health.tick(now += 34_000);
        assert.equal((await stateOf(x.id)).state, 'down');
        assert.equal((await stateOf(y.id)).state, 'down');
        assert.ok(await serial() > s1, 'the second change came with its own serial');
    } finally {
        zs.bumpSerial = original;
        health.setTestHooks(null);
    }
});

withDb('interleaved: a down transition and a concurrent cleanup (check deleted) or switch-off: no state is left over, and the serial follows', async () => {
    let now = Date.now() + 40_000_000;
    for (const [what, revoke] of [
        ['del', (checkId) => health.deleteCheck(checkId)],
        ['off', () => health.updateSettings({ enabled: false })],
    ]) {
        await policy();
        const a = await addA(`il-${what}.lan.test`, '192.0.2.90');
        await addA(`il-${what}.lan.test`, '192.0.2.91');
        const check = (await call('POST', '/health-checks', { zone: zoneId, name: `il-${what}.lan.test`, type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 })).body;
        let concurrent = null;
        health.setTestHooks({
            probe: async (target) => ({ ok: target.address !== '192.0.2.90', reason: 'refused' }),
            // inside the transaction of the down transition, after its write and before its commit
            inTransition: async ({ to }) => { if (to === 'down' && !concurrent) concurrent = outside(() => revoke(check.id)); },
        });
        for (let i = 0; i < 3; i++) await health.tick(now += 34_000);
        assert.ok(concurrent, `${what}: the concurrent change ran`);
        const s0 = await serial();
        await concurrent;
        assert.equal(await stateOf(a.id), null, `${what}: the cleanup saw the committed down state and cleared it`);
        const history = (await HealthCheck.findById(check.id).lean())?.history ?? [];
        if (history.some((item) => item.to === 'down')) assert.ok(await serial() >= s0);
        health.setTestHooks(null);
    }
});

withDb('secondary zones: no check can be made; an existing check of a zone made a secondary is not probed, its states are cleared without a serial', async () => {
    const sec = (await call('POST', '/zones', { name: 'sec.test', soa: { host: 'ns1.sec.test' } })).body.id;
    await policy({ zones: [zoneId, sec] });
    const r1 = (await call('POST', `/zones/${sec}/records`, { name: 'www.sec.test', type: 'A', data: { target: '192.0.2.100' } })).body;
    await call('POST', `/zones/${sec}/records`, { name: 'www.sec.test', type: 'A', data: { target: '192.0.2.101' } });
    assert.equal((await call('POST', '/health-checks', { zone: sec, name: 'www.sec.test', type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 })).status, 201);
    const stub = stubProbe({ '192.0.2.101': true });
    health.setTestHooks({ probe: stub.fn });
    let now = Date.now() + 50_000_000;
    for (let i = 0; i < 3; i++) await health.tick(now += 34_000);
    assert.equal((await stateOf(r1.id)).state, 'down');
    await Zone.updateOne({ _id: sec }, { $set: { secondary: { primary: '192.0.2.53' } } });
    const s0 = (await Zone.findById(sec).lean()).soa.serial;
    const calls = stub.calls.length;
    await health.tick(now += 34_000);
    assert.equal(stub.calls.filter((target) => target.host === 'www.sec.test').length, stub.calls.slice(0, calls).filter((target) => target.host === 'www.sec.test').length, 'no probe in a secondary zone');
    assert.equal(await stateOf(r1.id), null, 'its states are cleared');
    assert.equal((await Zone.findById(sec).lean()).soa.serial, s0, 'a secondary zone is not changed by this server');
    const res = await call('POST', '/health-checks', { zone: sec, name: 'other.sec.test', type: 'A', kind: 'tcp', port: 22 });
    assert.equal(res.status, 400);
    assert.match(res.body.details.zone, /secondary/);
    health.setTestHooks(null);
});

withDb('a revoke committed after the target is validated and before the authorization: no socket (the authorization is the last step before the dial)', async () => {
    await dropChecks();
    let connections = 0;
    const sink = net.createServer((socket) => { connections++; socket.destroy(); });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const port = sink.address().port;
    let now = Date.now() + 60_000_000;
    try {
        for (const [what, revoke] of [
            ['off', () => health.updateSettings({ enabled: false })],
            ['port', () => health.updateSettings({ ports: { tcp: [], http: [], https: [443] } })],
        ]) {
            await policy({ ports: { tcp: [port], http: [], https: [443] } });
            for (let i = 1; i <= 2; i++) {
                await addA(`ba${i}-${what}.lan.test`, '127.0.0.1');
                await call('POST', '/health-checks', { zone: zoneId, name: `ba${i}-${what}.lan.test`, type: 'A', kind: 'tcp', port, intervalSeconds: 30 });
            }
            connections = 0;
            let probes = 0;
            let paused = 0;
            health.setTestHooks({
                allowLoopback: true, concurrency: 1,
                beforeAuthorize: async () => { if (paused++ === 0) await revoke(); }, // the pause: a revoke commits here
                probe: async (target) => { probes++; return realProbe(target); },
            });
            const result = await health.tick(now += 34_000);
            assert.equal(probes, 0, `${what}: no probe after the revoke`);
            assert.equal(connections, 0, `${what}: no socket`);
            assert.ok(result.stopped, `${what}: the run stopped`);
            health.setTestHooks(null);
            await dropChecks();
        }
    } finally {
        health.setTestHooks(null);
        sink.close();
    }
});

withDb('a lease that expired during the run (no take-over): its generation publishes nothing; the next run takes a new generation and writes', async () => {
    await dropChecks();
    await policy();
    const a = await addA('exp.lan.test', '192.0.2.110');
    await addA('exp.lan.test', '192.0.2.111');
    await call('POST', '/health-checks', { zone: zoneId, name: 'exp.lan.test', type: 'A', kind: 'tcp', port: 22, intervalSeconds: 30 });
    const HealthSettings = require('../model/mongoDB/healthSettingsModel');
    let now = Date.now() + 70_000_000;
    let expire = false;
    health.setTestHooks({
        concurrency: 1,
        probe: async (target) => {
            if (expire && target.address === '192.0.2.110') {
                expire = false;
                // still the owner, same generation, but the lease ran out (in the clock of the run)
                await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $set: { 'lease.until': new Date(now - 1_000) } });
            }
            return { ok: target.address !== '192.0.2.110', reason: 'refused' };
        },
    });
    await health.tick(now += 34_000);
    await health.tick(now += 34_000);
    const before = (await HealthSettings.findById(HealthSettings.ID).lean()).lease;
    expire = true;
    const third = await health.tick(now += 34_000);
    assert.notEqual((await stateOf(a.id))?.state, 'down', 'the expired generation did not publish');
    const lease = (await HealthSettings.findById(HealthSettings.ID).lean()).lease;
    assert.equal(lease.owner, before.owner, 'no take-over happened');
    assert.equal(lease.generation, before.generation);
    void third;
    await health.tick(now += 34_000);
    assert.equal((await HealthSettings.findById(HealthSettings.ID).lean()).lease.generation, before.generation + 1, 'a new generation after the expiry');
    assert.equal((await stateOf(a.id)).state, 'down', 'written by the new generation');
    health.setTestHooks(null);
});
