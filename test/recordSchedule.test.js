// Records on a schedule and low TTLs (AES-42): activeFrom and activeUntil through the API, the schedule that switches
// them as a change of the zone (serial, audit), the backup that keeps the plan, and the zone check of a low TTL kept for
// long. Against the real app and a real MongoDB (FREYA_TEST_MONGO), in a database of its own; skipped without a server.
Object.assign(process.env, { FREYA_LOGGING_ENABLED: 'false', FREYA_DYNDNS_ENABLED: 'true' });
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_record_schedule_${process.pid}`;
const PASSWORD = 'record-schedule-pass-1';

let up = false;
let server, base, token, Zone, Record, AuditEvent, auditService, schedule, backup;
let zoneId, replicaSet, zoneService;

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
    zoneService = require('../services/dnsService/zoneService');
    replicaSet = await require('../services/storageService').replicaSet();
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
    assert.equal((await schedule.applyDue(new Date(Date.now() + 2 * 60000))).count, 0, 'nothing due yet');
    assert.equal(await serial(), before, 'no change, no serial');

    const { count } = await schedule.applyDue(new Date(Date.now() + 10 * 60000));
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
    assert.equal((await schedule.applyDue(new Date(Date.now() + 10 * 60000))).count, 0, 'done once: the times are cleared');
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
    assert.equal((await schedule.applyDue(new Date(Date.now() + 10 * 60000))).count, 1);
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

withDb('switched on by hand, a start still to come is cancelled; bulk enable too; bulk disable keeps the plan', async () => {
    const one = (await add('hand', { activeFrom: later(30) })).body;
    const kept = await call('PATCH', `/zones/${zoneId}/records/${one.id}`, { active: false, activeFrom: one.activeFrom, ttl: 120 });
    assert.deepEqual([kept.body.active, kept.body.activeFrom], [false, one.activeFrom], 'saved as it was: still planned');
    const on = await call('PATCH', `/zones/${zoneId}/records/${one.id}`, { active: true });
    assert.deepEqual([on.body.active, on.body.activeFrom], [true, null], 'on now: the start is cancelled');
    const two = (await add('bulkon', { activeFrom: later(30) })).body;
    const three = (await add('bulkoff', { activeFrom: later(30), activeUntil: later(60) })).body;
    assert.equal((await call('POST', `/zones/${zoneId}/records/bulk`, { ids: [two.id], action: 'enable' })).status, 200);
    assert.deepEqual(await Record.findById(two.id).select('active activeFrom -_id').lean(), { active: true, activeFrom: null });
    assert.equal((await call('POST', `/zones/${zoneId}/records/bulk`, { ids: [three.id], action: 'disable' })).status, 200);
    const off = await Record.findById(three.id).lean();
    assert.equal(off.active, false);
    assert.ok(off.activeFrom && off.activeUntil, 'off keeps the plan');
});

withDb('a switch is done only while the record still has the time that was read: an extension or a cancellation meanwhile wins', async () => {
    const own = (await call('POST', '/zones', { name: 'race-plan.example', soa: { host: 'ns1.race-plan.example' } })).body;
    const path = `/zones/${own.id}/records`;
    const record = (await call('POST', path, { name: 'race', type: 'A', data: { target: '192.0.2.40' }, activeUntil: later(5) })).body;
    const seen = await Record.findById(record.id).select('name type activeFrom activeUntil').lean();
    const at = new Date(Date.now() + 10 * 60000);
    // an editor moves the end after the scheduler read it
    const moved = later(120);
    assert.equal((await call('PATCH', `${path}/${record.id}`, { activeUntil: moved })).status, 200);
    assert.deepEqual(await schedule.applyRecord(seen, at), { on: false, off: false });
    let now = await Record.findById(record.id).lean();
    assert.deepEqual([now.active, now.activeUntil.toISOString()], [true, moved], 'the extension stands');
    // and a cancellation
    const seenAgain = await Record.findById(record.id).select('name type activeFrom activeUntil').lean();
    assert.equal((await call('PATCH', `${path}/${record.id}`, { activeUntil: null })).status, 200);
    assert.deepEqual(await schedule.applyRecord(seenAgain, new Date(Date.now() + 200 * 60000)), { on: false, off: false });
    now = await Record.findById(record.id).lean();
    assert.deepEqual([now.active, now.activeUntil], [true, null], 'the cancellation stands');
    const ownSerial = async () => (await Zone.findById(own.id).lean()).soa.serial;
    const serialBefore = await ownSerial();
    await schedule.applyDue(new Date(Date.now() + 200 * 60000));
    assert.equal(await ownSerial(), serialBefore, 'nothing switched in this zone: no serial');
});

withDb('a zone that fails does not hold up another: its end is done and its serial raised; the failed one is retried', async () => {
    const other = await call('POST', '/zones', { name: 'other-plan.example', soa: { host: 'ns1.other-plan.example' } });
    assert.equal(other.status, 201);
    const bad = (await add('stuck', { activeUntil: later(5) })).body;
    const good = (await call('POST', `/zones/${other.body.id}/records`, { name: 'gone', type: 'A', data: { target: '192.0.2.30' }, activeUntil: later(5) })).body;
    const otherSerial = async () => (await Zone.findById(other.body.id).lean()).soa.serial;
    const before = await otherSerial();
    const original = zoneService.bumpSerial;
    zoneService.bumpSerial = async (id) => {
        if (String(id) === zoneId) throw new Error('injected failure');
        return original(id);
    };
    let result;
    try {
        result = await schedule.applyDue(new Date(Date.now() + 10 * 60000));
    } finally {
        zoneService.bumpSerial = original;
    }
    assert.equal(result.failed, 1);
    assert.equal((await Record.findById(good.id).lean()).active, false, 'the other zone: switched off');
    assert.ok(await otherSerial() > before, 'and its serial raised');
    // the time is cleared only after the serial: the failed zone is still due (with or without a transaction; without
    // one its record may be off already, unpublished) and the next run publishes it
    assert.ok((await Record.findById(bad.id).lean()).activeUntil, 'still planned');
    const serialBefore = await serial();
    assert.equal((await schedule.applyDue(new Date(Date.now() + 10 * 60000))).count, 1);
    assert.equal((await Record.findById(bad.id).lean()).active, false);
    assert.ok(await serial() > serialBefore);
});

withDb('one run does at most PER_ZONE records of a zone, the oldest first; the rest come next', async () => {
    assert.equal(schedule.PER_ZONE, 50);
    const own = (await call('POST', '/zones', { name: 'many-plan.example', soa: { host: 'ns1.many-plan.example' } })).body;
    const due = new Date(Date.now() - 60000);
    await Record.collection.insertMany(Array.from({ length: 60 }, (_, index) => ({
        zone: new mongoose.Types.ObjectId(own.id), name: `bulk${index}.many-plan.example`, type: 'A', data: { target: `198.51.100.${index}` },
        ttl: null, active: true, transient: false, activeFrom: null, activeUntil: new Date(due.getTime() - index * 1000), createdAt: due, updatedAt: due,
    })));
    const left = async () => (await Record.find({ zone: new mongoose.Types.ObjectId(own.id), activeUntil: { $ne: null } }).select('name').lean()).map((doc) => doc.name);
    await schedule.applyDue(new Date());
    assert.deepEqual((await left()).sort(), Array.from({ length: 10 }, (_, index) => `bulk${index}.many-plan.example`).sort(), 'the 10 newest wait');
    await schedule.applyDue(new Date());
    assert.deepEqual(await left(), []);
});

withDb('a record moved to another zone meanwhile is not switched with the old zone; it is done later in its new zone', async () => {
    const from = (await call('POST', '/zones', { name: 'move-plan.example', soa: { host: 'ns1.move-plan.example' } })).body;
    const to = (await call('POST', '/zones', { name: 'sub.move-plan.example', soa: { host: 'ns1.move-plan.example' } })).body;
    const record = (await call('POST', `/zones/${from.id}/records`, { name: 'x.sub', type: 'A', data: { target: '192.0.2.50' }, activeUntil: later(5) })).body;
    const seen = await Record.findById(record.id).select('zone name type activeFrom activeUntil').lean();
    const moved = await call('POST', `/zones/${from.id}/records/bulk`, { ids: [record.id], action: 'move', zone: to.id });
    assert.equal(moved.status, 200, JSON.stringify(moved.body));
    const at = new Date(Date.now() + 10 * 60000);
    assert.deepEqual(await schedule.applyRecord(seen, at), { on: false, off: false }, 'not in that zone any more');
    assert.equal((await Record.findById(record.id).lean()).active, true);
    const toSerial = async () => (await Zone.findById(to.id).lean()).soa.serial;
    const before = await toSerial();
    await schedule.applyDue(at);
    assert.equal((await Record.findById(record.id).lean()).active, false, 'done in the new zone');
    assert.ok(await toSerial() > before, 'whose serial is raised');
});

withDb('a zone that keeps failing goes after the others: it can not hold up the zones of a full run', async () => {
    assert.equal(schedule.MAX_ZONES, 20);
    const at = new Date(Date.now() + 10 * 60000);
    await schedule.applyDue(at); // nothing else due
    const bad = (await call('POST', '/zones', { name: 'bad-plan.example', soa: { host: 'ns1.bad-plan.example' } })).body;
    await call('POST', `/zones/${bad.id}/records`, { name: 'x', type: 'A', data: { target: '192.0.2.60' }, activeUntil: later(1) });
    const original = zoneService.bumpSerial;
    zoneService.bumpSerial = async (id) => {
        if (String(id) === bad.id) throw new Error('injected failure');
        return original(id);
    };
    try {
        assert.equal((await schedule.applyDue(at)).failed, 1);
        // now 20 other zones are due too, all later than the failing one
        const good = [];
        for (let index = 0; index < 20; index++) {
            const zone = (await call('POST', '/zones', { name: `z${index}-plan.example`, soa: { host: `ns1.z${index}-plan.example` } })).body;
            good.push((await call('POST', `/zones/${zone.id}/records`, { name: 'x', type: 'A', data: { target: '192.0.2.61' }, activeUntil: later(2) })).body.id);
        }
        const result = await schedule.applyDue(at);
        assert.deepEqual(result, { count: 20, failed: 0 }, 'the failing zone is left for last, past the limit');
        assert.equal(await Record.countDocuments({ _id: { $in: good }, active: false }), 20);
    } finally {
        zoneService.bumpSerial = original;
    }
    assert.equal((await schedule.applyDue(at)).count, 1, 'and done when it works again');
});

withDb('dynamic DNS and a plan exclude each other on an address RRset, both ways', async (t) => {
    if (!replicaSet) return t.skip('dynamic DNS needs a replica set');
    // enrolled first: a plan is refused
    const enrolled = await call('POST', '/dyndns/credentials', { zone: zoneId, name: 'home', types: ['A'] });
    assert.equal(enrolled.status, 201, JSON.stringify(enrolled.body));
    const refused = await add('home', { activeUntil: later(30) });
    assert.equal(refused.status, 409, JSON.stringify(refused.body));
    const plain = await add('home');
    assert.equal(plain.status, 201, 'without a plan it is fine');
    assert.equal((await call('PATCH', `/zones/${zoneId}/records/${plain.body.id}`, { activeUntil: later(30) })).status, 409);
    const aaaa = await call('POST', `/zones/${zoneId}/records`, { name: 'home', type: 'AAAA', data: { target: '2001:db8::1' }, activeUntil: later(30) });
    assert.equal(aaaa.status, 201, 'another type is not enrolled');
    // planned first: enrolling is refused
    await add('office', { activeFrom: later(30) });
    const office = await call('POST', '/dyndns/credentials', { zone: zoneId, name: 'office', types: ['A'] });
    assert.equal(office.status, 409, JSON.stringify(office.body));
    assert.match(office.body.message ?? office.body.error ?? JSON.stringify(office.body), /planned switch/);
});

withDb('the change is made before the serial and the time cleared after it: a reader between them sees the old serial and reads again', async () => {
    const own = (await call('POST', '/zones', { name: 'order-plan.example', soa: { host: 'ns1.order-plan.example' } })).body;
    const record = (await call('POST', `/zones/${own.id}/records`, { name: 'x', type: 'A', data: { target: '192.0.2.70' }, activeUntil: later(1) })).body;
    const zoneSerial = async () => (await Zone.findById(own.id).lean()).soa.serial;
    const start = await zoneSerial();
    const original = zoneService.bumpSerial;
    const seenAtBump = [];
    let fail = true;
    zoneService.bumpSerial = async (id) => {
        if (String(id) === own.id) {
            // what a name server reading the zone now would get: the new state under the OLD serial (it reloads when the
            // serial changes), and the time still there
            const now = await Record.findById(record.id).lean();
            seenAtBump.push({ serial: await zoneSerial(), active: now.active, planned: Boolean(now.activeUntil) });
            if (fail) {
                fail = false;
                throw new Error('injected failure');
            }
        }
        return original(id);
    };
    const at = new Date(Date.now() + 10 * 60000);
    try {
        assert.equal((await schedule.applyDue(at)).failed, 1);
        assert.equal(await zoneSerial(), start, 'not published');
        assert.ok((await Record.findById(record.id).lean()).activeUntil, 'so the time stays');
        assert.equal((await schedule.applyDue(at)).count, 1, 'the next run publishes it');
    } finally {
        zoneService.bumpSerial = original;
    }
    assert.deepEqual(seenAtBump, [{ serial: start, active: false, planned: true }, { serial: start, active: false, planned: true }]);
    assert.ok(await zoneSerial() > start, 'published: a new serial after the change, so the name server and its secondaries take it');
    assert.deepEqual(await Record.findById(record.id).select('active activeUntil -_id').lean(), { active: false, activeUntil: null });
});
