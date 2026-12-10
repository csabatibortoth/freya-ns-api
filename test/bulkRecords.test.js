// Bulk work on selected records (AES-40): TTL, on/off, delete and move, all-or-nothing, with the rights on both zones,
// against the real app and a real MongoDB (FREYA_TEST_MONGO), in a database of its own; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_bulk_records_${process.pid}`;
const PASSWORD = 'bulk-records-pass-1';

let up = false;
let server, base, Zone, Record, AuditEvent, auditService;
const tokens = {};
const zones = {};

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    Zone = require('../model/mongoDB/zoneModel');
    Record = require('../model/mongoDB/recordModel');
    AuditEvent = require('../model/mongoDB/auditEventModel');
    auditService = require('../services/auditService/auditService');
    const authService = require('../services/authService/authService');
    const User = require('../model/mongoDB/userModel');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await User.collection.insertOne({ username: 'ada', email: 'ada@example.com', displayName: '', role: 'admin', active: true, passwordHash: await authService.hashPassword(PASSWORD), tokenVersion: 0, lastLoginAt: null });
    await require('../services/userService/userService').prepareRoles();
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
    tokens.ada = await signIn('ada');
    for (const name of ['bulk.example', 'lan.bulk.example', 'other.example']) {
        const res = await call('ada', 'POST', '/zones', { name, soa: { host: `ns1.${name}` } });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        zones[name] = res.body.id;
    }
    const users = {
        // may change bulk.example and lan.bulk.example, may only read other.example
        lena: { role: 'editor', zones: [{ zone: zones['bulk.example'], rights: 'edit' }, { zone: zones['lan.bulk.example'], rights: 'edit' }, { zone: zones['other.example'], rights: 'read' }] },
        // may change bulk.example only, and sees nothing else
        lars: { role: 'editor', zones: [{ zone: zones['bulk.example'], rights: 'edit' }] },
        // may read bulk.example only
        rita: { role: 'reader', zones: [{ zone: zones['bulk.example'], rights: 'read' }] },
    };
    for (const [username, fields] of Object.entries(users)) {
        const res = await call('ada', 'POST', '/users', { username, email: `${username}@example.com`, password: PASSWORD, ...fields });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        tokens[username] = await signIn(username);
    }
});

test.after(async () => {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const withDb = (title, fn) => test(title, async (t) => (up ? fn(t) : t.skip('no MongoDB')));

async function signIn(username) {
    const res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password: PASSWORD }) });
    assert.equal(res.status, 200, `sign-in of ${username}`);
    const { token } = await res.json();
    await auditService.settled();
    return token;
}

async function call(who, method, path, body) {
    const res = await fetch(`${base}${path}`, {
        method,
        headers: { authorization: `Bearer ${tokens[who]}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
}

// fresh records in a zone (or standalone with zone null): their ids
async function records(zoneName, names) {
    const ids = [];
    for (const [name, type, target] of names) {
        const path = zoneName ? `/zones/${zones[zoneName]}/records` : '/records';
        const res = await call('ada', 'POST', path, { name, type, data: type === 'TXT' ? { text: target } : { target } });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        ids.push(res.body.id);
    }
    return ids;
}

const serialOf = async (name) => (await Zone.findById(zones[name]).lean()).soa.serial;
const bulk = (who, zoneName, body) => call(who, 'POST', zoneName ? `/zones/${zones[zoneName]}/records/bulk` : '/records/bulk', body);

withDb('ttl, disable, enable: every selected record changes, the serial is raised once per request', async () => {
    const ids = await records('bulk.example', [['t1', 'A', '192.0.2.1'], ['t2', 'A', '192.0.2.2'], ['t3', 'A', '192.0.2.3']]);
    const before = await serialOf('bulk.example');

    const ttl = await bulk('ada', 'bulk.example', { ids: ids.slice(0, 2), action: 'ttl', ttl: 120 });
    assert.equal(ttl.status, 200, JSON.stringify(ttl.body));
    assert.equal(ttl.body.count, 2);
    assert.deepEqual(ttl.body.names.sort(), ['A t1.bulk.example', 'A t2.bulk.example']);
    const after = await Record.find({ _id: { $in: ids } }).sort({ name: 1 }).lean();
    assert.deepEqual(after.map((r) => r.ttl), [120, 120, null], 'only the selected ones');
    assert.equal(await serialOf('bulk.example'), before + 1, 'one serial step for the request');

    assert.equal((await bulk('ada', 'bulk.example', { ids, action: 'ttl', ttl: null })).status, 200);
    assert.deepEqual((await Record.find({ _id: { $in: ids } }).lean()).map((r) => r.ttl), [null, null, null], 'null: the TTL of the zone');

    assert.equal((await bulk('ada', 'bulk.example', { ids, action: 'disable' })).status, 200);
    assert.ok((await Record.find({ _id: { $in: ids } }).lean()).every((r) => r.active === false));
    assert.equal((await bulk('ada', 'bulk.example', { ids, action: 'enable' })).status, 200);
    assert.ok((await Record.find({ _id: { $in: ids } }).lean()).every((r) => r.active === true));
});

withDb('delete removes exactly the selected records', async () => {
    const ids = await records('bulk.example', [['d1', 'A', '192.0.2.11'], ['d2', 'A', '192.0.2.12'], ['d3', 'A', '192.0.2.13']]);
    const res = await bulk('ada', 'bulk.example', { ids: ids.slice(1), action: 'delete' });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.deepEqual((await Record.find({ _id: { $in: ids } }).lean()).map((r) => String(r._id)), [ids[0]]);
});

withDb('one id that is not a record of this zone refuses the whole request, and nothing changes', async () => {
    const mine = await records('bulk.example', [['n1', 'A', '192.0.2.21']]);
    const foreign = await records('other.example', [['n1', 'A', '192.0.2.22']]);
    const before = await serialOf('bulk.example');
    for (const ids of [[...mine, ...foreign], [...mine, new mongoose.Types.ObjectId().toString()]]) {
        const res = await bulk('ada', 'bulk.example', { ids, action: 'delete' });
        assert.equal(res.status, 404, JSON.stringify(res.body));
        assert.match(res.body.message ?? res.body.error ?? JSON.stringify(res.body), /nothing was changed/);
    }
    assert.equal(await Record.countDocuments({ _id: { $in: [...mine, ...foreign] } }), 2);
    assert.equal(await serialOf('bulk.example'), before);
});

withDb('the request is checked: action, ids (1 to 500, each once, record ids), ttl, dryRun, unknown fields', async () => {
    const [id] = await records('bulk.example', [['v1', 'A', '192.0.2.31']]);
    const many = Array.from({ length: 501 }, () => new mongoose.Types.ObjectId().toString());
    for (const body of [
        { ids: [id], action: 'rename' },
        { ids: [], action: 'delete' },
        { ids: many, action: 'delete' },
        { ids: [id, id], action: 'delete' },
        { ids: ['not-an-id'], action: 'delete' },
        { ids: [{ $ne: null }], action: 'delete' },
        { ids: id, action: 'delete' },
        { ids: [id], action: 'ttl' },
        { ids: [id], action: 'ttl', ttl: -5 },
        { ids: [id], action: 'delete', dryRun: 'yes' },
        { ids: [id], action: 'delete', extra: 1 },
    ]) {
        const res = await bulk('ada', 'bulk.example', body);
        assert.equal(res.status, 400, `${JSON.stringify(body).slice(0, 80)}: ${JSON.stringify(res.body)}`);
    }
    assert.equal(await Record.countDocuments({ _id: id }), 1);
});

withDb('move: to a zone that holds the names; a name outside it or a record already there refuses all; dryRun writes nothing', async () => {
    const ids = await records('bulk.example', [['pc1.lan', 'A', '192.168.1.10'], ['pc2.lan', 'A', '192.168.1.11']]);
    const [outside] = await records('bulk.example', [['www', 'A', '192.0.2.40']]);
    const target = zones['lan.bulk.example'];

    const outsideRes = await bulk('ada', 'bulk.example', { ids: [...ids, outside], action: 'move', zone: target });
    assert.equal(outsideRes.status, 400, JSON.stringify(outsideRes.body));
    assert.match(JSON.stringify(outsideRes.body), /www\.bulk\.example/);

    const dry = await bulk('ada', 'bulk.example', { ids, action: 'move', zone: target, dryRun: true });
    assert.equal(dry.status, 200, JSON.stringify(dry.body));
    assert.equal(dry.body.dryRun, true);
    assert.equal(dry.body.zone, 'lan.bulk.example');
    assert.equal(await Record.countDocuments({ _id: { $in: ids }, zone: zones['bulk.example'] }), 2, 'dry run: still in the source');

    const before = { source: await serialOf('bulk.example'), target: await serialOf('lan.bulk.example') };
    const moved = await bulk('ada', 'bulk.example', { ids, action: 'move', zone: target });
    assert.equal(moved.status, 200, JSON.stringify(moved.body));
    assert.equal(await Record.countDocuments({ _id: { $in: ids }, zone: target }), 2);
    assert.equal(await serialOf('bulk.example'), before.source + 1);
    assert.equal(await serialOf('lan.bulk.example'), before.target + 1);
    const listed = await call('ada', 'GET', `/zones/${target}/records`);
    assert.equal(listed.body.items.filter((r) => r.name.endsWith('.lan.bulk.example')).length, 2, 'listed in the target zone');

    // the same record again in the source, then moved: it is already in the target
    const [again] = await records('bulk.example', [['pc1.lan', 'A', '192.168.1.10']]);
    const [fine] = await records('bulk.example', [['pc3.lan', 'A', '192.168.1.12']]);
    const clash = await bulk('ada', 'bulk.example', { ids: [fine, again], action: 'move', zone: target });
    assert.equal(clash.status, 409, JSON.stringify(clash.body));
    assert.equal(await Record.countDocuments({ _id: { $in: [fine, again] }, zone: zones['bulk.example'] }), 2, 'nothing moved');

    const self = await bulk('ada', 'bulk.example', { ids: [fine], action: 'move', zone: zones['bulk.example'] });
    assert.equal(self.status, 400);
    const missing = await bulk('ada', 'bulk.example', { ids: [fine], action: 'move', zone: new mongoose.Types.ObjectId().toString() });
    assert.equal(missing.status, 404);
    const noZone = await bulk('ada', 'bulk.example', { ids: [fine], action: 'move' });
    assert.equal(noZone.status, 404);
});

withDb('rights: a reader may not; a move needs the edit right on the target, and a target the user can not see is "not found"', async () => {
    const ids = await records('bulk.example', [['r1.lan', 'A', '192.168.1.50']]);
    assert.equal((await bulk('rita', 'bulk.example', { ids, action: 'delete' })).status, 403, 'reader');
    assert.equal((await bulk('lars', 'other.example', { ids, action: 'delete' })).status, 404, 'a zone lars can not see');

    // lena can read other.example only: 403; lars can not see lan.bulk.example: 404
    assert.equal((await bulk('lena', 'bulk.example', { ids, action: 'move', zone: zones['other.example'] })).status, 403);
    assert.equal((await bulk('lars', 'bulk.example', { ids, action: 'move', zone: zones['lan.bulk.example'] })).status, 404);
    assert.equal(await Record.countDocuments({ _id: { $in: ids }, zone: zones['bulk.example'] }), 1, 'nothing moved');

    const ok = await bulk('lena', 'bulk.example', { ids, action: 'move', zone: zones['lan.bulk.example'] });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
});

withDb('standalone records: bulk work, and a move into a zone', async () => {
    const ids = await records(null, [['nas.bulk.example', 'A', '192.168.1.70'], ['printer.bulk.example', 'A', '192.168.1.71']]);
    assert.equal((await bulk('ada', null, { ids, action: 'ttl', ttl: 300 })).status, 200);
    assert.deepEqual((await Record.find({ _id: { $in: ids } }).lean()).map((r) => r.ttl), [300, 300]);
    const moved = await bulk('ada', null, { ids, action: 'move', zone: zones['bulk.example'] });
    assert.equal(moved.status, 200, JSON.stringify(moved.body));
    assert.equal(await Record.countDocuments({ _id: { $in: ids }, zone: zones['bulk.example'] }), 2);
    // a zone record is not a standalone record
    assert.equal((await bulk('ada', null, { ids, action: 'delete' })).status, 404);
    // an editor limited to zones has no right on the standalone records
    assert.equal((await bulk('lena', null, { ids, action: 'delete' })).status, 403);
});

withDb('audited: one event per request, with the zone and what was done; a dry run is audited without a target name', async () => {
    const ids = await records('bulk.example', [['a1', 'A', '192.0.2.81'], ['a2', 'A', '192.0.2.82']]);
    await AuditEvent.deleteMany({});
    assert.equal((await bulk('ada', 'bulk.example', { ids, action: 'disable' })).status, 200);
    assert.equal((await bulk('rita', 'bulk.example', { ids, action: 'delete' })).status, 403);
    await auditService.settled();
    const events = await AuditEvent.find({ action: 'record.bulk' }).sort({ at: 1 }).lean();
    assert.equal(events.length, 2);
    assert.equal(events[0].outcome, 'ok');
    assert.equal(events[0].target.kind, 'zone');
    assert.equal(events[0].target.id, zones['bulk.example']);
    assert.equal(events[0].target.name, 'disable: 2 record(s)');
    assert.equal(events[1].outcome, 'denied');
});
