// AES-28: a copy of the zone of another name server (Odin as a DNS secondary) is read-only through the API: the zone,
// its records, a challenge record of Let's Encrypt; the import leaves it and says so. Against a real MongoDB, in a
// database of its own; without one the tests are skipped.
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_secondary_${process.pid}`;
const soa = { host: 'ns1.copy.test', admin: 'hostmaster.copy.test', serial: 7, refresh: 3600, retry: 600, expire: 604800, ttl: 300 };

let Zone, Record, zoneService, recordService, backupService, zones, up = false;
let copy, own, record;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    ({ Zone, Record } = require('../model/mongoDB/manager'));
    await Record.init();
    zoneService = require('../services/dnsService/zoneService');
    recordService = require('../services/dnsService/recordService');
    backupService = require('../services/backupService/backupService');
    zones = require('../services/certificateService/zonesProvider');
    zones.configure({ onChange: () => {} });
    copy = await Zone.create({ name: 'copy.test', soa, secondary: { primary: '192.0.2.53' } });
    own = await Zone.create({ name: 'own.test', soa });
    record = await Record.create({ zone: copy._id, name: 'www.copy.test', type: 'A', data: { target: '192.0.2.1' } });
});

test.after(async () => {
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const withDb = (name, fn) =>
    test(name, async (ctx) => {
        if (!up) return ctx.skip('no MongoDB');
        await fn();
    });

const refused = (promise, pattern) => assert.rejects(promise, (err) => err.status === 409 && pattern.test(err.message));

withDb('the zone and its records are read-only; the zone shows where it comes from', async () => {
    const shown = await zoneService.getZone(copy.id);
    assert.deepEqual({ ...shown.secondary }, { primary: '192.0.2.53', transferredAt: null, checkedAt: null, error: null });
    assert.equal((await zoneService.getZone(own.id)).secondary, null, 'a zone of this server has none');

    await refused(zoneService.updateZone(copy.id, { ttl: 60 }), /copy of the zone of the name server 192\.0\.2\.53: change it there/);
    await refused(zoneService.deleteZone(copy.id), /remove it from the secondary zones in the settings/);
    await refused(recordService.createRecord(copy.id, { name: 'new.copy.test', type: 'A', data: { target: '192.0.2.2' } }), /change it there/);
    await refused(recordService.updateRecord(copy.id, record.id, { ttl: 60 }), /change it there/);
    await refused(recordService.deleteRecord(copy.id, record.id), /change it there/);
    assert.equal(await Record.countDocuments({ zone: copy._id }), 1, 'nothing changed');
    assert.equal((await Zone.findById(copy._id)).soa.serial, 7);

    // a zone of this server is as before
    await recordService.createRecord(own.id, { name: 'www.own.test', type: 'A', data: { target: '192.0.2.3' } });
});

withDb('no challenge record of Let\'s Encrypt in a copy: the other name servers would not have it', async () => {
    await assert.rejects(zones.provider().create(`_acme-challenge.copy.test`, 'a'.repeat(43)), /copy of the zone of the name server 192\.0\.2\.53/);
    assert.equal(await Record.countDocuments({ name: '_acme-challenge.copy.test' }), 0);
});

withDb('the import leaves a copy as it is, with its records, and says so', async () => {
    const document = {
        format: 'freya-ns-api-export',
        formatVersion: 1,
        data: { zones: [
            { name: 'copy.test', ttl: 60, soa: { ...soa, serial: 99 }, records: [{ name: 'other.copy.test', type: 'A', data: { target: '192.0.2.9' } }] },
            { name: 'own.test', soa, records: [{ name: 'more.own.test', type: 'A', data: { target: '192.0.2.4' } }] },
        ] },
    };
    const report = await backupService.importData(document, { existing: 'overwrite' });
    assert.deepEqual(report.secondaryZones, ['copy.test']);
    assert.equal(report.zones.skipped, 1);
    assert.equal(report.zones.updated, 1);
    assert.equal(await Record.countDocuments({ name: 'other.copy.test' }), 0);
    assert.equal((await Zone.findById(copy._id)).soa.serial, 7);
    assert.equal(await Record.countDocuments({ name: 'more.own.test' }), 1);
});
