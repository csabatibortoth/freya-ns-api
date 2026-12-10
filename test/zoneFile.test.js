// AES-37: zone files in the text format of RFC 1035. The parser and the writer need no database; the import through the
// service (preview, import, export, the same again) needs MongoDB (FREYA_TEST_MONGO), and is skipped without one.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const zoneFile = require('../services/dnsService/zoneFile');

const SOURCE = `; a zone as BIND writes it
$ORIGIN example.com.
$TTL 1h
@ IN SOA ns1 hostmaster (
    2024010101 ; serial
    1d 2h 1w 5m )
  IN NS ns1
  IN NS ns2.example.net.
ns1 300 IN A 192.0.2.1
www IN CNAME @
@ IN MX 10 mail
mail IN TXT "v=spf1 a" " -all" ; the strings are joined
_sip._tcp IN SRV 1 2 5060 sip
@ IN CAA 0 issue "letsencrypt.org"
@ IN HTTPS 1 . alpn="h2,h3" port=8443
@ IN DNSKEY 257 3 13 AAAA
x IN HINFO "a" "b"
y IN DS 1234 13 2 ABCD
z IN TYPE99 \\# 2 0a0b
bad IN MX ten mail
`;

test('parse: origin, TTL units, parentheses, relative names, a name left out, comments', () => {
    const parsed = zoneFile.parse(SOURCE);
    assert.equal(parsed.origin, 'example.com');
    assert.equal(parsed.ttl, 3600);
    assert.deepEqual(parsed.soa, { host: 'ns1.example.com', admin: 'hostmaster.example.com', serial: 2024010101, refresh: 86400, retry: 7200, expire: 604800, ttl: 300 });
    const by = (name, type) => parsed.records.filter((record) => record.name === name && record.type === type);
    assert.deepEqual(by('example.com', 'NS').map((record) => record.data.target), ['ns1.example.com', 'ns2.example.net']);
    assert.equal(by('ns1.example.com', 'A')[0].ttl, 300);
    assert.equal(by('www.example.com', 'CNAME')[0].ttl, 3600);
    assert.equal(by('mail.example.com', 'TXT')[0].data.target, 'v=spf1 a -all');
    assert.deepEqual(by('example.com', 'HTTPS')[0].data, { priority: 1, target: '.', params: { alpn: ['h2', 'h3'], port: 8443 } });
    assert.deepEqual(by('z.example.com', 'TYPE99')[0].data, { rdata: '0a0b' });
    assert.deepEqual(by('y.example.com', 'DS')[0].data, { rdata: '04d20d02abcd' });
});

test('parse: what is wrong is listed with its line, the rest is kept', () => {
    const { problems, records } = zoneFile.parse(SOURCE);
    assert.deepEqual(problems.map((problem) => [problem.line, Boolean(problem.skipped)]), [[16, true], [17, false], [20, false]]);
    assert.match(problems[0].message, /DNSKEY/);
    assert.match(problems[1].message, /RFC 3597/);
    assert.match(problems[2].message, /preference must be a number/);
    assert.equal(records.length, 11);
});

test('parse: no SOA, a second SOA, another class, $INCLUDE', () => {
    assert.match(zoneFile.parse('a.test. IN A 192.0.2.1').problems.at(-1).message, /no SOA/);
    const twice = zoneFile.parse('a.test. IN SOA n.a.test. h.a.test. 1 2 3 4 5\na.test. IN SOA n.a.test. h.a.test. 1 2 3 4 5\n');
    assert.match(twice.problems[0].message, /second SOA/);
    assert.deepEqual(zoneFile.toDocument(twice).data.zones, []);
    const other = zoneFile.parse('$ORIGIN a.test.\n$INCLUDE x\n@ CH A 1.2.3.4\n');
    assert.deepEqual(other.problems.slice(0, 2).map((problem) => problem.skipped), [true, true]);
});

test('parse: the origin option names the zone for a file without $ORIGIN', () => {
    const parsed = zoneFile.parse('@ IN SOA ns hostmaster 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n', { origin: 'a.test' });
    assert.equal(parsed.soa.host, 'ns.a.test');
    assert.equal(parsed.records[1].name, 'ns.a.test');
});

test('format: the file parses to the same zone (round trip), long TXT in strings of 255 bytes', () => {
    const parsed = zoneFile.parse(SOURCE);
    const long = 'x'.repeat(300);
    const records = [...parsed.records, { name: 'long.example.com', type: 'TXT', ttl: 60, data: { target: long }, active: true }];
    const written = zoneFile.format({ name: 'example.com', ttl: 3600, soa: parsed.soa }, records);
    const again = zoneFile.parse(written);
    assert.deepEqual(again.problems, []);
    assert.deepEqual(again.soa, parsed.soa);
    const key = (record) => JSON.stringify([record.name, record.type, record.ttl, record.data]);
    assert.deepEqual(again.records.map(key).sort(), records.map(key).sort());
    assert.match(written, new RegExp(`"x{255}" "x{45}"`));
});

test('format: a record that is switched off is a comment', () => {
    const soa = { host: 'ns.a.test', admin: 'h.a.test', serial: 1, refresh: 2, retry: 3, expire: 4, ttl: 5 };
    const written = zoneFile.format({ name: 'a.test', soa }, [{ name: 'a.test', type: 'A', ttl: null, data: { target: '192.0.2.1' }, active: false }]);
    assert.match(written, /^; \(switched off\) @ IN A 192\.0\.2\.1$/m);
    assert.equal(zoneFile.parse(written).records.length, 0);
});

///--- through the service, against MongoDB

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
let up = false;
let service;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/freya_test_zonefile_${process.pid}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    require('../model/mongoDB/manager');
    service = require('../services/dnsService/zoneFileService');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
});

test.after(async () => {
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

test('import: the preview writes nothing, the import creates the zone, the export reads back the same, a second import skips', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const actor = { id: null, username: 'tester', role: 'admin' };
    const Record = require('../model/mongoDB/recordModel');

    const preview = await service.importZone(SOURCE, { dryRun: 'true' }, actor);
    assert.equal(preview.dryRun, true);
    assert.equal(preview.zones.created, 1);
    assert.equal(preview.records.created, 11);
    assert.equal(await Record.countDocuments(), 0);
    assert.equal(preview.problems.length, 3);

    const done = await service.importZone(SOURCE, {}, actor);
    assert.deepEqual([done.zones.created, done.records.created, done.records.failed], [1, 11, 0]);
    assert.equal(await Record.countDocuments(), 11);

    const zone = await require('../services/dnsService/zoneService').findZone((await mongoose.models.Zone.findOne({ name: 'example.com' })).id);
    assert.equal(zone.soa.serial, 2024010101, 'the serial of the file is kept');

    const { name, text } = await service.exportZone(zone.id);
    assert.equal(name, 'example.com');
    assert.deepEqual(zoneFile.parse(text).problems, []);
    assert.equal(zoneFile.parse(text).records.length, 11);

    const again = await service.importZone(text, {}, actor);
    assert.deepEqual([again.zones.skipped, again.records.created, again.records.skipped], [1, 0, 11]);
});

test('import: a file that is not a zone is refused or reported', async (t) => {
    if (!up) return t.skip('no MongoDB');
    await assert.rejects(service.importZone('  ', {}, {}), /zone file/);
    const report = await service.importZone('a IN A 192.0.2.1\n', {}, {});
    assert.equal(report.zones, undefined);
    assert.match(report.problems.at(-1).message, /no SOA/);
});

test('a SOA that is not at the top of the zone is a fault of the whole file: no zone is made of it', () => {
    const wrong = zoneFile.parse('$ORIGIN a.test.\nsub IN SOA ns hostmaster 1 2 3 4 5\n@ IN A 192.0.2.1\n');
    assert.equal(wrong.problems.find((problem) => problem.fatal).line, 2);
    assert.deepEqual(zoneFile.toDocument(wrong).data.zones, []);
    // the origin that is asked for must be the owner of the SOA record as well
    const asked = zoneFile.parse('b.test. IN SOA ns hostmaster 1 2 3 4 5\n', { origin: 'a.test' });
    assert.ok(asked.problems.some((problem) => problem.fatal));
    assert.deepEqual(zoneFile.toDocument(asked).data.zones, []);
});

test('import: a mismatching SOA writes nothing, also with overwrite, and the zone that is there is kept', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const actor = { id: null, username: 'tester', role: 'admin' };
    const Zone = mongoose.models.Zone;
    const Record = require('../model/mongoDB/recordModel');
    await service.importZone('$ORIGIN keep.test.\n@ IN SOA ns1 hostmaster 5 1h 10m 1w 5m\n@ IN NS ns1\nns1 IN A 192.0.2.1\n', {}, actor);
    const before = JSON.stringify([await Zone.find().lean(), await Record.find().lean()]);

    const wrong = '$ORIGIN keep.test.\nsub IN SOA evil hostmaster 99 1h 10m 1w 5m\n@ IN A 203.0.113.9\n';
    for (const query of [{}, { existing: 'overwrite' }, { dryRun: 'true', existing: 'overwrite' }]) {
        const report = await service.importZone(wrong, query, actor);
        assert.equal(report.zones, undefined);
        assert.ok(report.problems.some((problem) => problem.fatal));
    }
    assert.equal(JSON.stringify([await Zone.find().lean(), await Record.find().lean()]), before);
});

test('import with overwrite: a zone file keeps what it can not say (on/off, a plan); a backup sets the whole state (AES-122)', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const actor = { id: null, username: 'tester', role: 'admin' };
    const Record = require('../model/mongoDB/recordModel');
    const backup = require('../services/backupService/backupService');
    const ZONE = [
        '$ORIGIN keep.example.',
        '@ 3600 IN SOA ns1.keep.example. hostmaster.keep.example. 1 3600 600 604800 3600',
        '@ 3600 IN NS ns1.keep.example.',
        'cut 3600 IN A 192.0.2.81',
        'off 3600 IN A 192.0.2.82',
        '',
    ].join('\n');
    assert.equal((await service.importZone(ZONE, {}, actor)).records.created, 3);
    const zone = await mongoose.models.Zone.findOne({ name: 'keep.example' }).lean();
    const until = new Date(Date.now() + 3600000);
    await Record.updateOne({ zone: zone._id, name: 'cut.keep.example' }, { $set: { activeUntil: until } });
    await Record.updateOne({ zone: zone._id, name: 'off.keep.example' }, { $set: { active: false } });
    const state = async () => Object.fromEntries((await Record.find({ zone: zone._id, type: 'A' }).lean())
        .map((r) => [r.name.split('.')[0], { active: r.active, until: r.activeUntil?.toISOString() ?? null, ttl: r.ttl }]));

    const again = await service.importZone(ZONE.replace('cut 3600', 'cut 600'), { existing: 'overwrite' }, actor);
    assert.equal(again.records.updated, 3, JSON.stringify(again));
    assert.deepEqual(await state(), {
        cut: { active: true, until: until.toISOString(), ttl: 600 },
        off: { active: false, until: null, ttl: 3600 },
    }, 'the TTL follows the file; the plan and the switched-off record are kept');

    const restore = await backup.importData({ format: 'freya-ns-api-export', formatVersion: 1, data: { zones: [{
        name: 'keep.example', soa: zone.soa,
        records: [{ name: 'cut.keep.example', type: 'A', ttl: 600, data: { target: '192.0.2.81' } }, { name: 'off.keep.example', type: 'A', ttl: 3600, data: { target: '192.0.2.82' } }],
    }] } }, { existing: 'overwrite' }, actor);
    assert.equal(restore.records.updated, 2, JSON.stringify(restore));
    assert.deepEqual(await state(), {
        cut: { active: true, until: null, ttl: 600 },
        off: { active: true, until: null, ttl: 3600 },
    }, 'a backup is the whole state: what it does not say is the default');
});
