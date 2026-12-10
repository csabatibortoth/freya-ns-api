// Records on a schedule and low TTLs (AES-42): activeFrom and activeUntil through the API, the schedule that switches
// them as a change of the zone (serial, audit), the backup that keeps the plan, and the zone check of a low TTL kept for
// long. Against the real app and a real MongoDB (FREYA_TEST_MONGO), in a database of its own; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_record_schedule_${process.pid}`;
const PASSWORD = 'record-schedule-pass-1';

let up = false;
let server, base, token, Zone, Record, AuditEvent, auditService, schedule, backup;
let zoneId;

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
    schedule = require('../services/recordScheduleService/recordScheduleService');
    backup = require('../services/backupService/backupService');
    const authService = require('../services/authService/authService');
    const User = require('../model/mongoDB/userModel');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await User.collection.insertOne({ username: 'ada', email: 'ada@example.com', displayName: '', role: 'admin', active: true, passwordHash: await authService.hashPassword(PASSWORD), tokenVersion: 0, lastLoginAt: null });
    await require('../services/userService/userService').prepareRoles();
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
    const res = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'ada', password: PASSWORD }) });
    token = (await res.json()).token;
    await auditService.settled();
    const zone = await call('POST', '/zones', { name: 'plan.example', soa: { host: 'ns1.plan.example' } });
    assert.equal(zone.status, 201, JSON.stringify(zone.body));
    zoneId = zone.body.id;
});

test.after(async () => {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const withDb = (title, fn) => test(title, async (t) => (up ? fn(t) : t.skip('no MongoDB')));

async function call(method, path, body) {
    const res = await fetch(`${base}${path}`, {
        method,
        headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
}

const later = (minutes) => new Date(Date.now() + minutes * 60000).toISOString();
const serial = async () => (await Zone.findById(zoneId).lean()).soa.serial;
const add = (name, fields = {}) => call('POST', `/zones/${zoneId}/records`, { name, type: 'A', data: { target: '192.0.2.10' }, ...fields });

withDb('times are checked: a date with its offset, in the future, until after from', async () => {
    for (const [fields, field] of [
        [{ activeFrom: 'friday' }, 'activeFrom'],
        [{ activeFrom: '2026-12-18T17:00' }, 'activeFrom'], // no offset: whose 17:00?
        [{ activeUntil: new Date(Date.now() - 60000).toISOString() }, 'activeUntil'],
        [{ activeFrom: later(120), activeUntil: later(60) }, 'activeUntil'],
    ]) {
        const res = await add('bad', fields);
        assert.equal(res.status, 400, JSON.stringify(fields));
        assert.ok(res.body.details?.[field], JSON.stringify(res.body));
    }
    assert.equal(await Record.countDocuments({ name: 'bad.plan.example' }), 0);
});

withDb('a record with a start is off until then; the times come back; a time sent back unchanged is kept', async () => {
    const from = later(30);
    const until = '2099-01-01T00:00:00+01:00';
    const res = await add('soon', { activeFrom: from, activeUntil: until, active: true });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    assert.equal(res.body.active, false, 'off until the start');
    assert.equal(res.body.activeFrom, from);
    assert.equal(res.body.activeUntil, '2098-12-31T23:00:00.000Z');
    const again = await call('PATCH', `/zones/${zoneId}/records/${res.body.id}`, { ttl: 600, activeFrom: from, activeUntil: res.body.activeUntil });
    assert.equal(again.status, 200, JSON.stringify(again.body));
    const cleared = await call('PATCH', `/zones/${zoneId}/records/${res.body.id}`, { activeFrom: null, active: true });
    assert.equal(cleared.status, 200);
    assert.deepEqual([cleared.body.active, cleared.body.activeFrom, cleared.body.activeUntil], [true, null, '2098-12-31T23:00:00.000Z']);
});

withDb('the schedule switches due records on and off as a change of the zone, once, audited', async () => {
    const on = (await add('on', { activeFrom: later(5) })).body;
    const off = (await add('off', { activeUntil: later(5) })).body;
    const both = (await add('both', { activeFrom: later(5), activeUntil: later(6) })).body;
    const notYet = (await add('notyet', { activeUntil: later(60) })).body;
    const before = await serial();
    assert.equal(await schedule.applyDue(new Date(Date.now() + 2 * 60000)), 0, 'nothing due yet');
    assert.equal(await serial(), before, 'no change, no serial');

    const count = await schedule.applyDue(new Date(Date.now() + 10 * 60000));
    assert.equal(count, 4, 'on: on and both; off: off and both');
    const state = async (record) => {
        const doc = await Record.findById(record.id).lean();
        return [doc.active, doc.activeFrom, doc.activeUntil];
    };
    assert.deepEqual(await state(on), [true, null, null]);
    assert.deepEqual(await state(off), [false, null, null]);
    assert.deepEqual(await state(both), [false, null, null], 'from and until both passed: off');
    assert.equal((await state(notYet))[0], true);
    assert.ok(await serial() > before, 'the serial is raised, so secondaries follow');
    const raised = await serial();
    assert.equal(await schedule.applyDue(new Date(Date.now() + 10 * 60000)), 0, 'done once: the times are cleared');
    assert.equal(await serial(), raised);
    await auditService.settled();
    const event = await AuditEvent.findOne({ action: 'record.schedule' }).lean();
    assert.equal(event.outcome, 'ok');
    assert.equal(event.actor.via, 'system');
    assert.equal(event.target.name, 'plan.example');
    assert.deepEqual(event.details, { trigger: 'schedule', on: 2, off: 2 });
});

withDb('standalone records follow their schedule too', async () => {
    const res = await call('POST', '/records', { name: 'lone.example', type: 'A', data: { target: '192.0.2.20' }, activeUntil: later(5) });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    assert.equal(await schedule.applyDue(new Date(Date.now() + 10 * 60000)), 1);
    assert.equal((await Record.findById(res.body.id).lean()).active, false);
});

withDb('a backup keeps the plan; a time that passed since is done on restore', async () => {
    await add('kept', { activeFrom: later(60) });
    await add('gone', { activeUntil: later(60) });
    const document = await backup.exportData({ include: 'zones' });
    const zone = document.data.zones.find((item) => item.name === 'plan.example');
    const kept = zone.records.find((item) => item.name === 'kept.plan.example');
    const gone = zone.records.find((item) => item.name === 'gone.plan.example');
    assert.ok(kept.activeFrom && gone.activeUntil, JSON.stringify([kept, gone]));
    assert.equal(zone.records.find((item) => item.name === 'on.plan.example').activeFrom, undefined, 'nothing planned: no field');
    // restored after the end of "gone": it is off; "kept" is still planned
    gone.activeUntil = new Date(Date.now() - 60000).toISOString();
    await Record.deleteMany({ name: { $in: ['kept.plan.example', 'gone.plan.example'] } });
    await backup.importData({ ...document, data: { zones: [zone] } }, { existing: 'skip' }, { id: null, username: 'test' });
    const restored = await Record.find({ name: { $in: ['kept.plan.example', 'gone.plan.example'] } }).lean();
    const by = Object.fromEntries(restored.map((doc) => [doc.name, doc]));
    assert.equal(by['kept.plan.example'].active, false);
    assert.equal(by['kept.plan.example'].activeFrom.toISOString(), kept.activeFrom);
    assert.deepEqual([by['gone.plan.example'].active, by['gone.plan.example'].activeUntil], [false, null]);
});

withDb('zone check: a low TTL of its own kept for a week is reported; a fresh one or the TTL of the zone is not', async () => {
    const low = (await add('low', { ttl: 60 })).body;
    await add('fresh', { ttl: 60 });
    await add('normal', { ttl: 3600 });
    const old = new Date(Date.now() - 10 * 86400000);
    await Record.collection.updateOne({ _id: new mongoose.Types.ObjectId(low.id) }, { $set: { updatedAt: old } });
    const res = await call('GET', `/zones/${zoneId}/checks`);
    assert.equal(res.status, 200);
    const found = res.body.items.filter((problem) => problem.code === 'ttl-low');
    assert.deepEqual(found.map((problem) => [problem.name, problem.severity]), [['low.plan.example', 'warning']]);
    assert.match(found[0].message, /TTL of 60 s for 10 days/);
});
