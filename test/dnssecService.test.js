// AES-34 / AES-36: signing per zone, the keys encrypted. Against MongoDB (FREYA_TEST_MONGO); skipped without one.
process.env.FREYA_LOGGING_ENABLED = 'false';
process.env.FREYA_DNSSEC_KEY = Buffer.alloc(32, 7).toString('base64');
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';

test('off by default; switch on, change the key, switch off; no private key is stored readable', async (t) => {
    try {
        await mongoose.connect(`${URI}/freya_test_dnssec_${process.pid}`, { serverSelectionTimeoutMS: 1500 });
    } catch {
        return t.skip('no MongoDB');
    }
    try {
        require('../model/mongoDB/manager');
        const zones = require('../services/dnsService/zoneService');
        const service = require('../services/dnsService/dnssecService');
        const zone = await zones.createZone({ name: 'signed.test', soa: { host: 'ns1.signed.test' } }, {});
        assert.deepEqual(await service.status(zone.id), { available: true, enabled: false, keys: [] });

        const one = await service.addKey(zone.id, {});
        assert.equal(one.enabled, true);
        assert.match(one.keys[0].ds, /^signed\.test\. IN DS \d+ 13 2 [0-9A-F]{64}$/);
        assert.ok((await zones.getZone(zone.id)).soa.serial > zone.soa.serial);
        const stored = JSON.stringify(await mongoose.connection.db.collection('zonekeys').find().toArray());
        assert.doesNotMatch(stored, /PRIVATE KEY/);
        assert.doesNotMatch(JSON.stringify(one), /PRIVATE|secret/);

        await assert.rejects(service.removeKey(zone.id, one.keys[0].id, {}), { status: 409 });
        const two = await service.addKey(zone.id, {});
        assert.equal(two.keys.length, 2);
        await assert.rejects(service.addKey(zone.id, {}), { status: 409 });
        assert.deepEqual((await service.removeKey(zone.id, one.keys[0].id, {})).keys.map((key) => key.id), [two.keys[1].id]);

        // a key moved to another zone does not decrypt
        const other = await zones.createZone({ name: 'other.test', soa: { host: 'ns1.other.test' } }, {});
        await mongoose.connection.db.collection('zonekeys').updateMany({}, { $set: { zone: new mongoose.Types.ObjectId(other.id) } });
        await assert.rejects(service.status(other.id));

        await service.disable(other.id, {});
        assert.equal((await service.status(other.id)).enabled, false);
    } finally {
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    }
});

test('backup: the keys are in an export only when asked for, are readable only with the same server key, and come back on import', async (t) => {
    try {
        await mongoose.connect(`${URI}/freya_test_dnssec_backup_${process.pid}`, { serverSelectionTimeoutMS: 1500 });
    } catch {
        return t.skip('no MongoDB');
    }
    try {
        require('../model/mongoDB/manager');
        const zones = require('../services/dnsService/zoneService');
        const service = require('../services/dnsService/dnssecService');
        const backup = require('../services/backupService/backupService');
        const signed = await zones.createZone({ name: 'signed.test', soa: { host: 'ns1.signed.test' } }, {});
        await zones.createZone({ name: 'plain.test', soa: { host: 'ns1.plain.test' } }, {});
        await service.addKey(signed.id, {});

        assert.equal((await backup.exportData({}, {})).data.dnssec, undefined, 'not in the default export');
        assert.equal((await backup.exportData({ include: 'zones' }, {})).data.dnssec, undefined);
        const exported = await backup.exportData({ include: 'zones,dnssec' }, {});
        assert.deepEqual(exported.data.dnssec.map((item) => [item.zone, item.keys.length]), [['signed.test', 1]]);
        assert.doesNotMatch(JSON.stringify(exported.data.dnssec), /PRIVATE KEY/);

        // to an empty system: the zone first, then its key; the same DS record as before
        const before = (await service.status(signed.id)).keys[0].ds;
        await mongoose.connection.dropDatabase();
        let report = await backup.importData(exported, {}, {});
        assert.equal(report.dnssec.created, 1, JSON.stringify(report));
        const restored = await require('../services/dnsService/zoneService').listZones({}, { role: 'admin' });
        const again = restored.items.find((zone) => zone.name === 'signed.test');
        assert.equal((await service.status(again.id)).keys[0].ds, before);

        // a second import keeps what is there; overwrite replaces; a dry run writes nothing
        assert.equal((await backup.importData(exported, {}, {})).dnssec.skipped, 1);
        assert.equal((await backup.importData(exported, { existing: 'overwrite' }, {})).dnssec.updated, 1);
        await service.disable(again.id, {});
        report = await backup.importData(exported, { dryRun: 'true' }, {});
        assert.equal(report.dnssec.created, 1);
        assert.equal((await service.status(again.id)).enabled, false, 'a dry run wrote nothing');

        // a key that this server can not read is refused
        const bad = JSON.parse(JSON.stringify(exported));
        bad.data.dnssec[0].keys[0].secret = 'v1.AAAA.AAAA.AAAA';
        report = await backup.importData(bad, {}, {});
        assert.equal(report.dnssec.failed, 1);
        assert.match(report.errors[0].error, /FREYA_DNSSEC_KEY/);
        // a key of another zone does not read for this one (the name is part of what is authenticated)
        const swapped = JSON.parse(JSON.stringify(exported));
        swapped.data.zones.push({ name: 'other.test', ttl: 300, active: true, soa: swapped.data.zones[0].soa, records: [] });
        swapped.data.dnssec[0].zone = 'other.test';
        report = await backup.importData(swapped, {}, {});
        assert.equal(report.dnssec.failed, 1);
    } finally {
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    }
});
