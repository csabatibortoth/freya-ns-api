// The zone guard (AES-38, storageService): on a MongoDB replica set every change of the records of a zone is one
// transaction that claims the zone first, so concurrent writers of one zone can not break its rules together, and a
// change that fails leaves nothing behind. Against a real MongoDB (FREYA_TEST_MONGO); the transaction tests are skipped
// on a standalone MongoDB, where the readiness is checked to say "no" instead.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_zone_guard_${process.pid}`;
const actor = { username: 'guard-test' };

let up = false;
let replicaSet = false;
let storage, zoneService, recordService, Zone, Record;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    storage = require('../services/storageService');
    zoneService = require('../services/dnsService/zoneService');
    recordService = require('../services/dnsService/recordService');
    Zone = require('../model/mongoDB/zoneModel');
    Record = require('../model/mongoDB/recordModel');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    replicaSet = await storage.replicaSet();
});

test.after(async () => {
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const skip = (t, needs) => {
    if (!up) return t.skip('no MongoDB'), true;
    if (needs === 'rs' && !replicaSet) return t.skip('MongoDB is not a replica set'), true;
    if (needs === 'standalone' && replicaSet) return t.skip('MongoDB is a replica set'), true;
    return false;
};
const newZone = (name) => zoneService.createZone({ name, soa: { host: `ns1.${name}` } }, actor);
const serialOf = async (id) => (await Zone.findById(id).lean()).soa.serial;
const A = (name, target) => ({ name, type: 'A', data: { target } });
const CNAME = (name, target) => ({ name, type: 'CNAME', data: { target } });

test('readiness on a replica set: ready; the claim field is never read out', async (t) => {
    if (skip(t, 'rs')) return;
    storage.forget();
    assert.deepEqual(await storage.transactionsReady(), { ready: true, reason: null });
    const zone = await newZone('ready.example');
    await recordService.createRecord(zone.id, A('www', '192.0.2.1'), actor);
    assert.equal('writeGuard' in (await Zone.findById(zone.id).lean()), false, 'select: false');
    assert.equal((await Zone.collection.findOne({ _id: new mongoose.Types.ObjectId(zone.id) })).writeGuard, 1, 'one guarded change, one claim');
});

test('readiness on a standalone MongoDB: not ready, and it says why; writes work as before', async (t) => {
    if (skip(t, 'standalone')) return;
    storage.forget();
    const state = await storage.transactionsReady();
    assert.equal(state.ready, false);
    assert.match(state.reason, /not a replica set/);
    const zone = await newZone('plain.example');
    await recordService.createRecord(zone.id, A('www', '192.0.2.1'), actor);
    assert.equal(await Record.countDocuments({ zone: zone.id }), 1);
});

test('a CNAME and an A record at one name, at the same moment, many times: never both', async (t) => {
    if (skip(t, 'rs')) return;
    const zone = await newZone('race.example');
    for (let i = 0; i < 25; i++) {
        const name = `host${i}`;
        const results = await Promise.allSettled([
            recordService.createRecord(zone.id, CNAME(name, 'elsewhere.example'), actor),
            recordService.createRecord(zone.id, A(name, '192.0.2.10'), actor),
        ]);
        const kept = await Record.find({ zone: zone.id, name: `${name}.race.example` }).lean();
        assert.equal(kept.length, 1, `${name}: ${kept.map((r) => r.type).join('+')}`);
        assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
        assert.equal(results.find((r) => r.status === 'rejected').reason.status, 409);
    }
});

test('a rename onto a CNAME name and a CNAME at the old name, at the same moment: the rules hold', async (t) => {
    if (skip(t, 'rs')) return;
    const zone = await newZone('rename.example');
    for (let i = 0; i < 15; i++) {
        const a = await recordService.createRecord(zone.id, A(`a${i}`, '192.0.2.20'), actor);
        await Promise.allSettled([
            recordService.updateRecord(zone.id, a.id, { name: `c${i}` }, actor),
            recordService.createRecord(zone.id, CNAME(`c${i}`, 'elsewhere.example'), actor),
        ]);
        const types = (await Record.find({ zone: zone.id, name: `c${i}.rename.example` }).lean()).map((r) => r.type);
        assert.ok(types.length === 1, `c${i}: ${types.join('+')}`);
    }
});

test('a change that fails inside the guard leaves nothing: no record, the same serial', async (t) => {
    if (skip(t, 'rs')) return;
    const zone = await newZone('undo.example');
    const before = await serialOf(zone.id);
    await assert.rejects(storage.zoneWrite([zone.id], async () => {
        await Record.create({ zone: zone.id, name: 'ghost.undo.example', type: 'A', data: { target: '192.0.2.30' } });
        await zoneService.bumpSerial(zone.id);
        throw new Error('stop here');
    }), /stop here/);
    assert.equal(await Record.countDocuments({ zone: zone.id }), 0);
    assert.equal(await serialOf(zone.id), before);
});

test('concurrent changes of one zone: each raises the serial, none is lost', async (t) => {
    if (skip(t, 'rs')) return;
    const zone = await newZone('count.example');
    const before = await serialOf(zone.id);
    await Promise.all(Array.from({ length: 20 }, (_, i) => recordService.createRecord(zone.id, A(`n${i}`, '192.0.2.40'), actor)));
    assert.equal(await Record.countDocuments({ zone: zone.id }), 20);
    assert.equal(await serialOf(zone.id), before + 20);
});

test('deleting a zone while records are added to it: no record is left without its zone', async (t) => {
    if (skip(t, 'rs')) return;
    const zone = await newZone('gone.example');
    await Promise.allSettled([
        ...Array.from({ length: 10 }, (_, i) => recordService.createRecord(zone.id, A(`g${i}`, '192.0.2.50'), actor)),
        zoneService.deleteZone(zone.id, actor),
    ]);
    assert.equal(await Zone.countDocuments({ _id: zone.id }), 0);
    assert.equal(await Record.countDocuments({ zone: zone.id }), 0);
});
