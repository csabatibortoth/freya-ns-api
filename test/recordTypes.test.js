// todo 4.1: the record types of njord-ns-server 2.6.0 through the record service, against a real MongoDB (a database
// of its own, dropped afterwards; skipped without one): CAA, TLSA, SSHFP, NAPTR, SVCB, HTTPS, DNAME and a generic
// type (RFC 3597); what is wrong is refused with the field and the reason; the backup keeps them all.
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_types_${process.pid}`;
const soa = { host: 'ns1.types.test', admin: 'hostmaster.types.test', serial: 1, refresh: 3600, retry: 600, expire: 604800, ttl: 300 };

let Zone, Record, recordService, backupService, zone, up = false;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    ({ Zone, Record } = require('../model/mongoDB/manager'));
    await Record.init();
    recordService = require('../services/dnsService/recordService');
    backupService = require('../services/backupService/backupService');
    zone = await Zone.create({ name: 'types.test', soa });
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

const create = (name, type, data) => recordService.createRecord(zone.id, { name, type, data });
const refused = (promise, field, pattern) =>
    assert.rejects(promise, (err) => err.status === 400 && pattern.test(err.details?.[field] ?? JSON.stringify(err.details)));

withDb('each new type is stored as given, cleaned and completed with its defaults', async () => {
    const caa = await create('@', 'caa', { value: 'letsencrypt.org; validationmethods=dns-01' });
    assert.deepEqual(caa.data, { flags: 0, tag: 'issue', value: 'letsencrypt.org; validationmethods=dns-01' });
    const tlsa = await create('_443._tcp.www', 'TLSA', { certificate: 'D2:AB:DE:24:0D:7C:D3:EE:6B:4B:28:C5:4D:F0:34:B9:79:83:A1:D1:6E:8A:41:0E:45:61:CB:10:66:18:E9:71' });
    assert.deepEqual(tlsa.data, { usage: 3, selector: 1, matchingType: 1, certificate: 'd2abde240d7cd3ee6b4b28c54df034b97983a1d16e8a410e4561cb106618e971' });
    const sshfp = await create('host', 'SSHFP', { algorithm: 1, fingerprintType: 1, fingerprint: 'ab'.repeat(20) });
    assert.equal(sshfp.data.fingerprint.length, 40);
    const naptr = await create('sip', 'NAPTR', { flags: 'S', service: 'SIP+D2U', replacement: '_sip._udp.types.test.' });
    assert.deepEqual(naptr.data, { order: 100, preference: 10, flags: 'S', service: 'SIP+D2U', regexp: '', replacement: '_sip._udp.types.test' });
    const https = await create('@', 'HTTPS', { params: { port: 8443, alpn: ['h2', 'h3'], mandatory: ['port', 'alpn'] } });
    assert.deepEqual(https.data, { priority: 1, target: '.', params: { mandatory: ['alpn', 'port'], alpn: ['h2', 'h3'], port: 8443 } });
    assert.deepEqual(Object.keys(https.data.params), ['mandatory', 'alpn', 'port'], 'the parameters in the order of their keys');
    const alias = await create('alias', 'HTTPS', { priority: 0, target: 'cdn.example.net' });
    assert.deepEqual(alias.data, { priority: 0, target: 'cdn.example.net', params: {} });
    const dname = await create('old', 'DNAME', { target: 'New.Example.NET.' });
    assert.deepEqual(dname.data, { target: 'new.example.net' });
    const hinfo = await create('hinfo', 'TYPE13', { rdata: '03 78 38 36 05 4c 69 6e 75 78' });
    assert.equal(hinfo.type, 'HINFO', 'a type with a name is stored by its name');
    assert.deepEqual(hinfo.data, { rdata: '03783836054c696e7578' });
    const priv = await create('private', 'type65280', { rdata: '' });
    assert.equal(priv.type, 'TYPE65280');

    // the same HTTPS record with its parameters in another order is the same record
    await assert.rejects(create('@', 'HTTPS', { params: { alpn: ['h2', 'h3'], port: 8443, mandatory: ['alpn', 'port'] } }), (err) => err.status === 409);
    // listed and filtered by the new types
    assert.equal((await recordService.listRecords(zone.id, { type: 'caa' })).items.length, 1);
    assert.equal((await recordService.listRecords(zone.id, { type: 'TYPE13' })).items.length, 1);
});

withDb('what is wrong is refused, with the field and the reason', async () => {
    await refused(create('x', 'CAA', { tag: 'is sue', value: 'x' }), 'data.tag', /letters and digits/);
    await refused(create('x', 'TLSA', { certificate: 'abcd' }), 'data.certificate', /64 digits for SHA-256/);
    await refused(create('x', 'TLSA', { certificate: 'zz' }), 'data.certificate', /hex/);
    await refused(create('x', 'SSHFP', { fingerprint: 'ab'.repeat(32), fingerprintType: 1 }), 'data.fingerprint', /40 digits for SHA-1/);
    await refused(create('x', 'NAPTR', { flags: 'S U' }), 'data.flags', /letters and digits/);
    await refused(create('x', 'HTTPS', { priority: 0, target: 'a.example.net', params: { alpn: ['h2'] } }), 'data.params', /an alias \(priority 0\) has no parameters/);
    await refused(create('x', 'HTTPS', { params: { 'no-default-alpn': true } }), 'data.params', /no-default-alpn/);
    await refused(create('x', 'SVCB', { params: { mandatory: ['port'] } }), 'data.params', /mandatory/);
    await refused(create('x', 'SVCB', { params: { color: 'blue' } }), 'data.params', /unknown parameter color/);
    await refused(create('x', 'DNAME', { target: 'not a name' }), 'data.target', /domain name/);
    await refused(create('x', 'TYPE65280', { rdata: 'abc' }), 'data.rdata', /even number/);
    await refused(create('x', 'TYPE1', { rdata: '7f000001' }), 'type', /TYPE1 is A: use the type A/);
    await refused(create('x', 'TYPE252', { rdata: '' }), 'type', /TYPE<number>/);
    await refused(create('x', 'CAA', { value: 'x', color: 1 }), 'data.color', /not known/);
    // review AES-33 #1: an inherited name is not a parameter; nothing is stored
    for (const name of ['constructor', 'toString', '__proto__']) {
        const body = JSON.parse(`{"name": "inherit", "type": "SVCB", "data": {"params": {"${name}": ""}}}`);
        await assert.rejects(recordService.createRecord(zone.id, body), (err) => err.status === 400 && /unknown parameter|params/.test(JSON.stringify(err.details)), name);
    }
    assert.equal(await Record.countDocuments({ name: 'inherit.types.test' }), 0);
    // a DNAME and a CNAME are not at one name
    await create('both', 'DNAME', { target: 'example.net' });
    await assert.rejects(create('both', 'CNAME', { target: 'example.net' }), (err) => err.status === 409);
});

withDb('the backup keeps every new type, and an import brings them back as they were', async () => {
    const before = (await Record.find({ zone: zone._id }).lean()).map(({ name, type, data }) => ({ name, type, data }));
    const exported = await backupService.exportData({ include: 'zones' });
    await Record.deleteMany({ zone: zone._id });
    await Zone.deleteOne({ _id: zone._id });
    const report = await backupService.importData(exported, { existing: 'skip' });
    assert.equal(report.records.failed, 0, JSON.stringify(report.errors));
    const restored = await Zone.findOne({ name: 'types.test' });
    const after = (await Record.find({ zone: restored._id }).lean()).map(({ name, type, data }) => ({ name, type, data }));
    const key = (r) => `${r.type} ${r.name} ${JSON.stringify(r.data)}`;
    assert.deepEqual(after.map(key).sort(), before.map(key).sort());
    zone = restored;
});
