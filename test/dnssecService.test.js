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
