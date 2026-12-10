// CSV import of records into a zone (AES-40): the reader, the values, and the import with its preview, against the
// real app and a real MongoDB (FREYA_TEST_MONGO), in a database of its own; the API tests are skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const csv = require('../services/dnsService/csv');
const zoneFile = require('../services/dnsService/zoneFile');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_record_csv_${process.pid}`;
const PASSWORD = 'record-csv-pass-1';

let up = false;
let server, base, Record, Zone, AuditEvent, auditService;
const tokens = {};
let zoneId;

test('csv: quotes, separators, line breaks in a field, a byte order mark, empty lines', () => {
    const { rows, problems, separator } = csv.parse('﻿name,type,value\r\nwww,A,192.0.2.1\n\n_dmarc,TXT,"v=DMARC1; p=none, rua=x"\nq,TXT,"say ""hi"""\nm,TXT,"a\nb"\nlast,A,1.2.3.4');
    assert.equal(separator, ',');
    assert.deepEqual(problems, []);
    assert.deepEqual(rows.map((row) => row.line), [1, 2, 4, 5, 6, 8]);
    assert.deepEqual(rows[2].fields, ['_dmarc', 'TXT', 'v=DMARC1; p=none, rua=x']);
    assert.deepEqual(rows[3].fields, ['q', 'TXT', 'say "hi"']);
    assert.equal(rows[4].fields[2], 'a\nb');
    assert.equal(csv.parse('name;type;value\nwww;A;1.2.3.4').rows[1].fields[2], '1.2.3.4', 'semicolons, as a spreadsheet saves them');
    assert.deepEqual(csv.parse('a,"b"x\n"open').problems.map((p) => p.message), ['text after a closing quote', 'a quoted field is not closed']);
    assert.throws(() => csv.parse('a\nb\nc', { maxRows: 2 }), /more than 2 rows/);
});

test('values: as in a zone file, but full names; TXT as it is; @ is the zone; signed types refused', () => {
    const of = (type, value) => zoneFile.dataFromValue(type, value, 'example.com');
    assert.deepEqual(of('MX', '10 mail.example.net'), { priority: 10, exchange: 'mail.example.net' });
    assert.deepEqual(of('MX', '10 mail.example.net.'), { priority: 10, exchange: 'mail.example.net' });
    assert.deepEqual(of('CNAME', '@'), { target: 'example.com' });
    assert.deepEqual(of('TXT', 'v=DKIM1; k=rsa; p=AB CD'), { target: 'v=DKIM1; k=rsa; p=AB CD' });
    assert.deepEqual(of('TXT', '"a" "b"'), { target: 'ab' });
    assert.deepEqual(of('SRV', '10 5 5060 sip.example.com'), { priority: 10, weight: 5, port: 5060, target: 'sip.example.com' });
    assert.deepEqual(of('TYPE65280', '\\# 2 0a0b'), { rdata: '0a0b' });
    assert.throws(() => of('A', ' '), /empty/);
    assert.throws(() => of('RRSIG', 'x'), /made by this server/);
    assert.throws(() => of('MX', 'ten mail'), /must be a number/);
});

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    Record = require('../model/mongoDB/recordModel');
    Zone = require('../model/mongoDB/zoneModel');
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
    const zone = await call('ada', 'POST', '/zones', { json: { name: 'csv.example', soa: { host: 'ns1.csv.example' } } });
    assert.equal(zone.status, 201, JSON.stringify(zone.body));
    zoneId = zone.body.id;
    const rita = await call('ada', 'POST', '/users', { json: { username: 'rita', email: 'rita@example.com', password: PASSWORD, role: 'reader', zones: [{ zone: zoneId, rights: 'read' }] } });
    assert.equal(rita.status, 201, JSON.stringify(rita.body));
    tokens.rita = await signIn('rita');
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

async function call(who, method, path, { json, text } = {}) {
    const headers = { authorization: `Bearer ${tokens[who]}` };
    if (json !== undefined) headers['content-type'] = 'application/json';
    if (text !== undefined) headers['content-type'] = 'text/csv';
    const res = await fetch(`${base}${path}`, { method, headers, body: json !== undefined ? JSON.stringify(json) : text });
    const body = await res.text();
    return { status: res.status, body: body ? JSON.parse(body) : null };
}

const importCsv = (text, query = '', who = 'ada') => call(who, 'POST', `/zones/${zoneId}/records/import${query}`, { text });

const FILE = [
    'Name,Type,Value,TTL,Active',
    'www,A,192.0.2.10,1h,',
    '@,MX,10 mail.csv.example,,',
    'mail,A,192.0.2.25,300,no',
    '_dmarc,TXT,"v=DMARC1; p=none; rua=mailto:dmarc@csv.example",,',
    'sip._tcp,SRV,10 5 5060 sip.csv.example,,',
    'bad,MX,ten mail,,',
    'odd,A,192.0.2.30,soon,',
    'twice,A,192.0.2.40,,maybe',
].join('\n');

withDb('preview: the report of the import with the problems of the file by line; nothing is written', async () => {
    const res = await importCsv(FILE, '?dryRun=true');
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.dryRun, true);
    assert.equal(res.body.zone, 'csv.example');
    assert.equal(res.body.readRows, 8);
    assert.deepEqual(res.body.records, { created: 5, updated: 0, skipped: 0, failed: 0 });
    assert.deepEqual(res.body.problems.map((p) => p.line), [7, 8, 9]);
    assert.match(res.body.problems[0].message, /MX bad: the preference must be a number/);
    assert.equal(await Record.countDocuments({ zone: zoneId }), 0, 'nothing written');
});

withDb('import: the records are there as the file says (TTL, active, TXT with semicolons), the serial is raised', async () => {
    const before = (await Zone.findById(zoneId).lean()).soa.serial;
    const res = await importCsv(FILE);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.deepEqual(res.body.records, { created: 5, updated: 0, skipped: 0, failed: 0 });
    const records = await Record.find({ zone: zoneId }).lean();
    const find = (name, type) => records.find((r) => r.name === name && r.type === type);
    assert.equal(find('www.csv.example', 'A').ttl, 3600);
    assert.deepEqual(find('csv.example', 'MX').data, { priority: 10, exchange: 'mail.csv.example' });
    assert.equal(find('mail.csv.example', 'A').active, false);
    assert.equal(find('mail.csv.example', 'A').ttl, 300);
    assert.equal(find('_dmarc.csv.example', 'TXT').data.target, 'v=DMARC1; p=none; rua=mailto:dmarc@csv.example');
    assert.equal(find('sip._tcp.csv.example', 'SRV').data.port, 5060);
    assert.ok((await Zone.findById(zoneId).lean()).soa.serial > before);
});

withDb('again: the same records are skipped; with existing=overwrite their TTL and state follow the file', async () => {
    const again = await importCsv(FILE);
    assert.deepEqual(again.body.records, { created: 0, updated: 0, skipped: 5, failed: 0 });
    const changed = await importCsv('name,type,value,ttl\nwww,A,192.0.2.10,600\n', '?existing=overwrite');
    assert.equal(changed.status, 200, JSON.stringify(changed.body));
    assert.deepEqual(changed.body.records, { created: 0, updated: 1, skipped: 0, failed: 0 });
    assert.equal((await Record.findOne({ zone: zoneId, name: 'www.csv.example', type: 'A' }).lean()).ttl, 600);
});

withDb('a record the checks refuse is counted as failed and named by its line; the others are imported', async () => {
    // www has an A record: a CNAME there is refused
    const res = await importCsv('name,type,value\nwww,CNAME,other.example\nftp,CNAME,www.csv.example\n');
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.deepEqual(res.body.records, { created: 1, updated: 0, skipped: 0, failed: 1 });
    assert.match(res.body.errors[0].item, /^line 2: CNAME www/);
});

withDb('the file as a whole: missing columns, an unknown column, empty, too many rows, a bad query', async () => {
    const noValue = await importCsv('name,type\nwww,A\n');
    assert.equal(noValue.status, 400);
    assert.match(noValue.body.message ?? JSON.stringify(noValue.body), /missing: value/);
    const unknown = await importCsv('name,type,value,comment\nnew1,A,192.0.2.50,hello\n', '?dryRun=true');
    assert.equal(unknown.status, 200, JSON.stringify(unknown.body));
    assert.match(unknown.body.problems[0].message, /"comment" is not known/);
    assert.equal((await importCsv('   ')).status, 400);
    const many = ['name,type,value', ...Array.from({ length: 5001 }, (_, i) => `h${i},A,192.0.2.1`)].join('\n');
    const tooMany = await importCsv(many);
    assert.equal(tooMany.status, 400);
    assert.match(tooMany.body.message ?? JSON.stringify(tooMany.body), /at most 5000/);
    assert.equal((await importCsv('name,type,value\nx,A,192.0.2.1\n', '?dryRun=yes')).status, 400);
    assert.equal((await importCsv('name,type,value\nx,A,192.0.2.1\n', '?existing=replace')).status, 400);
    assert.equal(await Record.countDocuments({ zone: zoneId, name: { $in: ['x.csv.example', 'h0.csv.example'] } }), 0);
});

withDb('rights and audit: a reader may not; an import and a preview are audited as such', async () => {
    await AuditEvent.deleteMany({});
    assert.equal((await importCsv('name,type,value\nr,A,192.0.2.60\n', '', 'rita')).status, 403);
    assert.equal((await importCsv('name,type,value\nr,A,192.0.2.60\n', '?dryRun=true')).status, 200);
    assert.equal((await importCsv('name,type,value\nr,A,192.0.2.60\n')).status, 200);
    await auditService.settled();
    const events = await AuditEvent.find({}).sort({ at: 1 }).lean();
    assert.deepEqual(events.map((e) => [e.action, e.outcome]), [['record.import', 'denied'], ['record.importPreview', 'ok'], ['record.import', 'ok']]);
    assert.ok(events.every((e) => e.target.id === zoneId));
    const missing = await call('ada', 'POST', `/zones/${new mongoose.Types.ObjectId()}/records/import`, { text: 'name,type,value\nr,A,192.0.2.60\n' });
    assert.equal(missing.status, 404);
});

test('csv: a row that can not be read is marked malformed, under the line where it starts (AES-40 review)', () => {
    const { rows, problems } = csv.parse('name,type,value\nwww,A,"192.0.2.1"9\nok,A,192.0.2.2\nm,TXT,"a\nb"x\nend,A,"192.0.2.3');
    assert.deepEqual(rows.map((row) => [row.line, Boolean(row.malformed)]), [[1, false], [2, true], [3, false], [4, true], [6, true]]);
    assert.deepEqual(problems.map((p) => p.line), [2, 4, 6]);
});

withDb('a malformed row is in neither the preview nor the import: such rows alone change nothing (AES-40 review)', async () => {
    const serial = (await Zone.findById(zoneId).lean()).soa.serial;
    const count = await Record.countDocuments({ zone: zoneId });
    // "192.0.2.1"9 used to be read as the address 192.0.2.19
    const file = 'name,type,value\nbad,A,"192.0.2.1"9\nbad2,TXT,"open\n';
    for (const query of ['?dryRun=true', '']) {
        const res = await importCsv(file, query);
        assert.equal(res.status, 200, JSON.stringify(res.body));
        assert.equal(res.body.records?.created ?? 0, 0, JSON.stringify(res.body));
        assert.equal(res.body.records?.updated ?? 0, 0);
        assert.deepEqual(res.body.problems.map((p) => p.line), [2, 3]);
    }
    assert.equal(await Record.countDocuments({ zone: zoneId }), count);
    assert.equal((await Zone.findById(zoneId).lean()).soa.serial, serial);
    const head = await importCsv('name,"type"x,value\nwww,A,192.0.2.1\n');
    assert.equal(head.status, 400, 'a first row that can not be read: the file is refused');
});

withDb('an overwrite keeps the schedule and the state the file does not give (AES-40 review)', async () => {
    const until = new Date(Date.now() + 3600000).toISOString();
    for (const json of [{ name: 'cut', type: 'A', data: { target: '192.0.2.77' }, activeUntil: until }, { name: 'off', type: 'A', data: { target: '192.0.2.78' }, active: false }]) {
        const res = await call('ada', 'POST', `/zones/${zoneId}/records`, { json });
        assert.equal(res.status, 201, JSON.stringify(res.body));
    }
    const res = await importCsv('name,type,value,ttl\ncut,A,192.0.2.77,600\noff,A,192.0.2.78,600\n', '?existing=overwrite');
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.records.updated, 2, JSON.stringify(res.body));
    const cut = await Record.findOne({ zone: zoneId, name: 'cut.csv.example' }).lean();
    assert.equal(cut.ttl, 600, 'the TTL follows the file');
    assert.equal(cut.activeUntil?.toISOString(), until, 'the planned end is kept');
    assert.equal(cut.active, true);
    assert.equal((await Record.findOne({ zone: zoneId, name: 'off.csv.example' }).lean()).active, false, 'switched off: kept');
    await importCsv('name,type,value,active\noff,A,192.0.2.78,yes\n', '?existing=overwrite');
    assert.equal((await Record.findOne({ zone: zoneId, name: 'off.csv.example' }).lean()).active, true, 'a file that gives the state sets it');
});
