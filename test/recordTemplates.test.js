// Record templates (AES-40): the web and the mail setup of a zone, with the preview, one SPF and one DMARC record,
// the checks of the values, and the rights, against the real app and a real MongoDB (FREYA_TEST_MONGO), in a database
// of its own; skipped without a server.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_record_templates_${process.pid}`;
const PASSWORD = 'record-templates-pass-1';
const DKIM_KEY = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgwlL9xNAwxXFg0x/XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf4rEjGoXbAAEgAqeGUxrcIlbjXfbcmwIDAQAB';

let up = false;
let server, base, Record, AuditEvent, auditService;
const tokens = {};
const zones = {};

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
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
    for (const name of ['web.example', 'mail.example', 'spf.example']) {
        const res = await call('ada', 'POST', '/zones', { name, soa: { host: `ns1.${name}` } });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        zones[name] = res.body.id;
    }
    const rita = await call('ada', 'POST', '/users', { username: 'rita', email: 'rita@example.com', password: PASSWORD, role: 'reader', zones: [{ zone: zones['web.example'], rights: 'read' }] });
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

async function call(who, method, path, body) {
    const res = await fetch(`${base}${path}`, {
        method,
        headers: { authorization: `Bearer ${tokens[who]}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
}

const apply = (zone, body, query = '', who = 'ada') => call(who, 'POST', `/zones/${zones[zone]}/records/template${query}`, body);
const recordsOf = async (zone) => (await Record.find({ zone: zones[zone] }).lean()).map((r) => `${r.type} ${r.name} ${JSON.stringify(r.data)}`).sort();

withDb('web: preview lists the records and writes nothing; then A, AAAA and www are there', async () => {
    const preview = await apply('web.example', { template: 'web', values: { ipv4: '192.0.2.10', ipv6: '2001:db8::10' } }, '?dryRun=true');
    assert.equal(preview.status, 200, JSON.stringify(preview.body));
    assert.equal(preview.body.dryRun, true);
    assert.deepEqual(preview.body.list.map((r) => `${r.type} ${r.name}`), ['A web.example', 'AAAA web.example', 'CNAME www.web.example']);
    assert.deepEqual(preview.body.records, { created: 3, updated: 0, skipped: 0, failed: 0 });
    assert.deepEqual(await recordsOf('web.example'), []);

    const done = await apply('web.example', { template: 'web', values: { ipv4: '192.0.2.10', ipv6: '2001:db8::10' } });
    assert.equal(done.status, 200, JSON.stringify(done.body));
    assert.deepEqual(await recordsOf('web.example'), [
        'A web.example {"target":"192.0.2.10"}',
        'AAAA web.example {"target":"2001:db8::10"}',
        'CNAME www.web.example {"target":"web.example"}',
    ]);
    const again = await apply('web.example', { template: 'web', values: { ipv4: '192.0.2.10', www: false } });
    assert.deepEqual(again.body.records, { created: 0, updated: 0, skipped: 1, failed: 0 }, 'www: false, the A record is there');
});

withDb('mail: MX, the address of the mail server, SPF, DMARC with reports, DKIM with a long key', async () => {
    const res = await apply('mail.example', {
        template: 'mail',
        values: { ipv4: '192.0.2.25', policy: 'quarantine', report: 'dmarc@mail.example', dkimSelector: 'mail2026', dkimKey: `${DKIM_KEY.slice(0, 100)}\n${DKIM_KEY.slice(100)}` },
    });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.deepEqual(res.body.records, { created: 5, updated: 0, skipped: 0, failed: 0 });
    const records = await Record.find({ zone: zones['mail.example'] }).lean();
    const find = (type, name) => records.find((r) => r.type === type && r.name === name)?.data;
    assert.deepEqual(find('MX', 'mail.example'), { priority: 10, exchange: 'mail.mail.example' });
    assert.deepEqual(find('A', 'mail.mail.example'), { target: '192.0.2.25' });
    assert.equal(find('TXT', 'mail.example').target, 'v=spf1 mx -all');
    assert.equal(find('TXT', '_dmarc.mail.example').target, 'v=DMARC1; p=quarantine; rua=mailto:dmarc@mail.example');
    assert.equal(find('TXT', 'mail2026._domainkey.mail.example').target, `v=DKIM1; k=rsa; p=${DKIM_KEY}`, 'the line break of the pasted key is gone');
});

withDb('mail: a zone with another SPF or DMARC record keeps it, and the problem says so; an outside mail server gets no address', async () => {
    await call('ada', 'POST', `/zones/${zones['spf.example']}/records`, { name: '@', type: 'TXT', data: { target: 'v=spf1 include:_spf.example.net ~all' } });
    const res = await apply('spf.example', { template: 'mail', values: { host: 'mx.provider.example.' } });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.problems.length, 1);
    assert.match(res.body.problems[0].message, /has an SPF record already/);
    const spf = (await Record.find({ zone: zones['spf.example'], type: 'TXT', name: 'spf.example' }).lean()).map((r) => r.data.target);
    assert.deepEqual(spf, ['v=spf1 include:_spf.example.net ~all'], 'still one SPF record');
    assert.deepEqual((await Record.findOne({ zone: zones['spf.example'], type: 'MX' }).lean()).data, { priority: 10, exchange: 'mx.provider.example' });
    const outside = await apply('spf.example', { template: 'mail', values: { host: 'mx.provider.example', ipv4: '192.0.2.99' } });
    assert.equal(outside.status, 400);
});

withDb('the values are checked before anything is written', async () => {
    for (const [zone, body] of [
        ['web.example', { template: 'shop', values: {} }],
        ['web.example', { template: 'web', values: {} }],
        ['web.example', { template: 'web', values: { ipv4: '300.1.1.1' } }],
        ['web.example', { template: 'web', values: { ipv6: '192.0.2.1' } }],
        ['web.example', { template: 'web', values: { ipv4: '192.0.2.1', www: 'yes' } }],
        ['web.example', { template: 'web', values: { ipv4: '192.0.2.1', spf: 'v=spf1 -all' } }],
        ['web.example', { template: 'web', values: 'ipv4' }],
        ['web.example', { template: 'web', values: { ipv4: '192.0.2.1' }, extra: 1 }],
        ['mail.example', { template: 'mail', values: { spf: 'include:x' } }],
        ['mail.example', { template: 'mail', values: { policy: 'block' } }],
        ['mail.example', { template: 'mail', values: { report: 'not an address' } }],
        ['mail.example', { template: 'mail', values: { dkimSelector: 'mail2026' } }],
        ['mail.example', { template: 'mail', values: { dkimSelector: 'bad selector', dkimKey: DKIM_KEY } }],
        ['mail.example', { template: 'mail', values: { dkimSelector: 's1', dkimKey: 'not-base64!' } }],
        ['mail.example', { template: 'mail', values: { host: 'not a name' } }],
    ]) {
        const before = await recordsOf(zone);
        const res = await apply(zone, body);
        assert.equal(res.status, 400, `${JSON.stringify(body)}: ${res.status} ${JSON.stringify(res.body)}`);
        assert.deepEqual(await recordsOf(zone), before);
    }
});

withDb('rights and audit: a reader may not; a template and its preview are audited as such', async () => {
    await AuditEvent.deleteMany({});
    assert.equal((await apply('web.example', { template: 'web', values: { ipv4: '192.0.2.11' } }, '', 'rita')).status, 403);
    assert.equal((await apply('web.example', { template: 'web', values: { ipv4: '192.0.2.11' } }, '?dryRun=true')).status, 200);
    await auditService.settled();
    const events = await AuditEvent.find({}).sort({ at: 1 }).lean();
    assert.deepEqual(events.map((e) => [e.action, e.outcome]), [['record.template', 'denied'], ['record.templatePreview', 'ok']]);
});

withDb('a DKIM private key (or a key too short) is refused, never repeated, nothing written (AES-40 review)', async () => {
    const crypto = require('crypto');
    const made = await call('ada', 'POST', '/zones', { name: 'key.example', soa: { host: 'ns1.key.example' } });
    zones['key.example'] = made.body.id;
    const before = await recordsOf('key.example');
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
    const short = crypto.generateKeyPairSync('rsa', { modulusLength: 512 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const keys = [privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'), privateKey.export({ type: 'pkcs1', format: 'der' }).toString('base64'), short];
    for (const key of keys) {
        for (const query of ['?dryRun=true', '']) {
            const res = await apply('key.example', { template: 'mail', values: { dkimSelector: 's1', dkimKey: key } }, query);
            assert.equal(res.status, 400, JSON.stringify(res.body).slice(0, 200));
            assert.ok(res.body.details?.['values.dkimKey'], JSON.stringify(res.body).slice(0, 200));
            assert.ok(!JSON.stringify(res.body).includes(key.slice(40, 80)), 'the key is not in the answer');
        }
    }
    assert.deepEqual(await recordsOf('key.example'), before, 'nothing written');
    const good = await apply('key.example', { template: 'mail', values: { dkimSelector: 's1', dkimKey: DKIM_KEY } }, '?dryRun=true');
    assert.equal(good.status, 200, 'a public key is taken');
});

withDb('two mail templates at once with other SPF and DMARC values: one SPF and one DMARC record (AES-40 review)', async () => {
    const made = await call('ada', 'POST', '/zones', { name: 'race.example', soa: { host: 'ns1.race.example' } });
    zones['race.example'] = made.body.id;
    const answers = await Promise.all([
        apply('race.example', { template: 'mail', values: { spf: 'v=spf1 mx -all', policy: 'none' } }),
        apply('race.example', { template: 'mail', values: { spf: 'v=spf1 a mx -all', policy: 'reject' } }),
        apply('race.example', { template: 'mail', values: { spf: 'v=spf1 ip4:192.0.2.1 -all', policy: 'quarantine' } }),
    ]);
    for (const res of answers) assert.equal(res.status, 200, JSON.stringify(res.body));
    const txt = (await Record.find({ zone: zones['race.example'], type: 'TXT' }).lean()).map((r) => r.data.target);
    assert.equal(txt.filter((value) => /^v=spf1/i.test(value)).length, 1, txt.join(' | '));
    assert.equal(txt.filter((value) => /^v=DMARC1/i.test(value)).length, 1, txt.join(' | '));
    assert.equal(answers.filter((res) => res.body.problems.some((p) => p.skipped)).length, 2, 'the other two were told');
});

withDb('a preview leaves the zone as it is: its write guard, serial and records (AES-40 review 2)', async () => {
    const made = await call('ada', 'POST', '/zones', { name: 'preview.example', soa: { host: 'ns1.preview.example' } });
    zones['preview.example'] = made.body.id;
    const zoneDoc = () => mongoose.connection.db.collection('zones').findOne({ _id: new mongoose.Types.ObjectId(made.body.id) });
    const before = await zoneDoc();
    const records = await recordsOf('preview.example');
    for (const body of [{ template: 'mail', values: { spf: 'v=spf1 mx -all' } }, { template: 'web', values: { ipv4: '192.0.2.30' } }]) {
        const res = await apply('preview.example', body, '?dryRun=true');
        assert.equal(res.status, 200, JSON.stringify(res.body));
        assert.ok(res.body.records.created > 0);
    }
    const after = await zoneDoc();
    assert.equal(after.writeGuard ?? 0, before.writeGuard ?? 0, 'the zone was not claimed');
    assert.equal(after.soa.serial, before.soa.serial);
    assert.deepEqual(await recordsOf('preview.example'), records);
    const real = await apply('preview.example', { template: 'web', values: { ipv4: '192.0.2.30' } });
    assert.equal(real.status, 200, JSON.stringify(real.body));
    const claimed = (await zoneDoc()).writeGuard ?? 0;
    if (process.env.FREYA_TEST_MONGO?.includes('27018')) assert.ok(claimed > (before.writeGuard ?? 0), 'on a replica set the real one claims it');
});
