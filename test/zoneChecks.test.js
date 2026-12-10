// AES-32: the hygiene checks of a zone through the API: no NS record (with the record that repairs it), a name server
// or the primary one without an address in a zone of this server, a name server that is a CNAME; names outside the
// zones of this server are not looked up. Against the real app and MongoDB (FREYA_TEST_MONGO); skipped without one.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_zonechecks_${process.pid}`;

let up = false;
let server, base, admin, reader;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    const User = require('../model/mongoDB/userModel');
    const authService = require('../services/authService/authService');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await User.create({ username: 'ada', email: 'ada@example.com', role: 'admin', allZones: 'edit', passwordHash: await authService.hashPassword('admin-password') });
    await User.create({ username: 'bob', email: 'bob@example.com', role: 'reader', allZones: 'none', passwordHash: await authService.hashPassword('reader-password') });
    await require('../services/userService/adminGuard').seed();
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}/api`;
    const signIn = async (username, password) => (await (await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }) })).json()).token;
    admin = await signIn('ada', 'admin-password');
    reader = await signIn('bob', 'reader-password');
});

test.after(async () => {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

async function call(token, method, path, body) {
    const res = await fetch(`${base}${path}`, { method, headers: { authorization: `Bearer ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null };
}
const withDb = (name, fn) => test(name, async (t) => (up ? fn(t) : t.skip('no MongoDB')));
const zone = async (name, host) => {
    const res = await call(admin, 'POST', '/zones', { name, soa: { host } });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    return res.body.id;
};
const record = async (zoneId, name, type, data) => {
    const res = await call(admin, 'POST', `/zones/${zoneId}/records`, { name, type, data });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    return res.body;
};
const codes = async (zoneId) => (await call(admin, 'GET', `/zones/${zoneId}/checks`)).body.items.map((item) => `${item.code} ${item.name}`).sort();

withDb('a new zone: no NS, and the primary name server inside it has no address; the repair record mends the first', async () => {
    const id = await zone('a.example', 'ns1.a.example');
    const first = await call(admin, 'GET', `/zones/${id}/checks`);
    assert.equal(first.status, 200);
    assert.deepEqual(first.body.items.map((item) => [item.code, item.severity]).sort(), [['no-ns', 'error'], ['soa-host-no-address', 'warning']]);
    const noNs = first.body.items.find((item) => item.code === 'no-ns');
    assert.deepEqual(noNs.repair, { record: { name: 'a.example', type: 'NS', data: { target: 'ns1.a.example' } } });
    assert.deepEqual(first.body.items.find((item) => item.code === 'soa-host-no-address').repair, { form: { name: 'ns1.a.example', type: 'A' } });

    await record(id, noNs.repair.record.name, noNs.repair.record.type, noNs.repair.record.data);
    assert.deepEqual(await codes(id), ['soa-host-no-address ns1.a.example']);
    await record(id, 'ns1.a.example', 'A', { target: '192.0.2.53' });
    assert.deepEqual(await codes(id), [], 'healthy');
});

withDb('a second name server: without an address, as a CNAME; outside every zone of this server: not looked up', async () => {
    const id = await zone('b.example', 'ns.outside.example');
    await record(id, 'b.example', 'NS', { target: 'ns.outside.example' });
    assert.deepEqual(await codes(id), [], 'names outside the zones are not checked');
    await record(id, 'b.example', 'NS', { target: 'ns2.b.example' });
    assert.deepEqual(await codes(id), ['ns-no-address ns2.b.example']);
    await record(id, 'ns2.b.example', 'CNAME', { target: 'host.outside.example' });
    const items = (await call(admin, 'GET', `/zones/${id}/checks`)).body.items;
    assert.deepEqual(items.map((item) => [item.code, item.severity, item.repair]), [['ns-cname', 'error', null]]);
});

withDb('an inactive NS or address record does not count', async () => {
    const id = await zone('c.example', 'ns1.c.example');
    const ns = await record(id, 'c.example', 'NS', { target: 'ns1.c.example' });
    const a = await record(id, 'ns1.c.example', 'A', { target: '192.0.2.1' });
    assert.deepEqual(await codes(id), []);
    assert.equal((await call(admin, 'PATCH', `/zones/${id}/records/${a.id}`, { active: false })).status, 200);
    assert.deepEqual(await codes(id), ['soa-host-no-address ns1.c.example']);
    assert.equal((await call(admin, 'PATCH', `/zones/${id}/records/${ns.id}`, { active: false })).status, 200);
    assert.deepEqual(await codes(id), ['no-ns c.example', 'soa-host-no-address ns1.c.example']);
});

withDb('the list carries the number of problems with checks=true; a user without the zone gets 403 (or 404) for its checks', async () => {
    const list = await call(admin, 'GET', '/zones?checks=true&q=example&limit=100');
    assert.equal(list.status, 200);
    const byName = Object.fromEntries(list.body.items.map((item) => [item.name, item.problems]));
    assert.equal(byName['a.example'], 0);
    assert.equal(byName['c.example'], 2);
    assert.equal((await call(admin, 'GET', '/zones')).body.items[0].problems, undefined, 'only when asked');
    const id = list.body.items.find((item) => item.name === 'a.example').id;
    assert.ok([403, 404].includes((await call(reader, 'GET', `/zones/${id}/checks`)).status));
});

// AES-32 review: the records of the zone that serves the host count, nothing else; the most specific active zone
withDb('only the records of the zone that serves the name server count: not a standalone one, not one of a parent', async () => {
    const Record = require('../model/mongoDB/recordModel');
    const Zone = require('../model/mongoDB/zoneModel');
    // a record of its own (no zone) for a host inside a zone does not give it an address
    const d = await zone('d.example', 'ns1.d.example');
    await record(d, 'd.example', 'NS', { target: 'ns1.d.example' });
    await Record.create({ zone: null, name: 'ns1.d.example', type: 'A', data: { target: '192.0.2.4' } });
    assert.deepEqual(await codes(d), ['soa-host-no-address ns1.d.example']);

    // nested zones q.example and p.q.example (the reverse of a lexical sort): the host is served by p.q.example, so an
    // address in q.example does not count
    const q = await zone('q.example', 'ns.p.q.example');
    await record(q, 'q.example', 'NS', { target: 'ns.p.q.example' });
    const pq = await zone('p.q.example', 'ns.p.q.example');
    await Record.create({ zone: q, name: 'ns.p.q.example', type: 'A', data: { target: '192.0.2.5' } });
    assert.deepEqual(await codes(q), ['soa-host-no-address ns.p.q.example']);
    await record(pq, 'ns.p.q.example', 'A', { target: '192.0.2.6' });
    assert.deepEqual(await codes(q), []);

    // with p.q.example inactive, q.example serves the host, and its record counts
    await Record.deleteMany({ zone: pq });
    await Zone.updateOne({ _id: pq }, { active: false });
    assert.deepEqual(await codes(q), [], 'the address in q.example');
});

withDb('a page of 100 zones with several name servers each: right counts, three queries', async () => {
    const Record = require('../model/mongoDB/recordModel');
    const Zone = require('../model/mongoDB/zoneModel');
    const { soa: template } = await Zone.findOne({ name: 'a.example' }).lean();
    const zones = await Zone.insertMany(Array.from({ length: 100 }, (_, i) => ({ name: `bulk${String(i).padStart(3, '0')}.test`, soa: { ...template, host: `ns1.bulk${String(i).padStart(3, '0')}.test` } })));
    const records = [];
    zones.forEach((z, i) => {
        if (i % 4 === 0) return; // no NS, and ns1 without an address: 2 problems
        records.push({ zone: z._id, name: z.name, type: 'NS', data: { target: `ns1.${z.name}` } });
        records.push({ zone: z._id, name: z.name, type: 'NS', data: { target: `ns2.${z.name}` } });
        records.push({ zone: z._id, name: z.name, type: 'NS', data: { target: 'ns.outside.example' } });
        records.push({ zone: z._id, name: `ns1.${z.name}`, type: 'A', data: { target: '192.0.2.1' } });
        if (i % 4 === 1) records.push({ zone: z._id, name: `ns2.${z.name}`, type: 'AAAA', data: { target: '2001:db8::2' } }); // else ns2 lacks an address: 1
    });
    await Record.insertMany(records);
    let queries = 0;
    mongoose.set('debug', (collection) => { if (collection === 'records' || collection === 'zones') queries++; });
    let list;
    try {
        list = await call(admin, 'GET', '/zones?checks=true&q=bulk&limit=100');
    } finally {
        mongoose.set('debug', false);
    }
    assert.equal(list.status, 200);
    assert.equal(list.body.items.length, 100);
    for (const item of list.body.items) {
        const i = Number(item.name.slice(4, 7));
        assert.equal(item.problems, i % 4 === 0 ? 2 : i % 4 === 1 ? 0 : 1, item.name);
    }
    // the list itself (find + count), the three of the checks and at most six of the agreement of A and PTR (AES-39):
    // a number that does not grow with the number of zones
    assert.ok(queries > 0 && queries <= 12, `${queries} queries`);
});

// AES-41: the TXT records of mail
const txt = (zoneId, name, target) => record(zoneId, name, 'TXT', { target });
const mailCodes = async (zoneId) => (await codes(zoneId)).filter((item) => /^(spf|dmarc|dkim)-/.test(item));

withDb('mail: two SPF records, +all, a misplaced and a doubled DMARC record, a weak DKIM key', async () => {
    const id = await zone('mail1.example', 'ns.outside.example');
    await record(id, 'mail1.example', 'NS', { target: 'ns.outside.example' });
    await txt(id, 'mail1.example', 'v=spf1 mx -all');
    await txt(id, 'mail1.example', 'google-site-verification=abc');
    assert.deepEqual(await mailCodes(id), [], 'one SPF record, and other TXT values are not looked at');
    await txt(id, 'mail1.example', 'v=spf1 a +all');
    assert.deepEqual(await mailCodes(id), ['spf-all-pass mail1.example', 'spf-multiple mail1.example']);
    await txt(id, '_dmarc', 'v=DMARC1; p=reject; rua=mailto:dmarc@mail1.example');
    await txt(id, '_dmarc', 'v=DMARC1; p=none');
    await txt(id, 'www', 'v=DMARC1; p=none');
    const key1024 = require('node:crypto').generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    await txt(id, 'sel._domainkey', `v=DKIM1; k=rsa; p=${key1024}`);
    const items = (await call(admin, 'GET', `/zones/${id}/checks`)).body.items;
    assert.deepEqual(items.map((item) => `${item.code} ${item.name}`).filter((item) => /^(spf|dmarc|dkim)-/.test(item)).sort(), [
        'dkim-weak-key sel._domainkey.mail1.example',
        'dmarc-misplaced www.mail1.example',
        'dmarc-multiple _dmarc.mail1.example',
        'spf-all-pass mail1.example',
        'spf-multiple mail1.example',
    ]);
    const weak = items.find((item) => item.code === 'dkim-weak-key');
    assert.equal(weak.severity, 'warning');
    assert.match(weak.message, /^sel\._domainkey\.mail1\.example: The key has 1024 bits/);
});

withDb('mail: SPF lookups follow the includes into zones of this server; one served here without SPF', async () => {
    const id = await zone('mail2.example', 'ns.outside.example');
    await record(id, 'mail2.example', 'NS', { target: 'ns.outside.example' });
    // _spf.mail2.example: 6 lookups, _spf2: 4, the zone itself 2 more: 12
    await txt(id, '_spf', 'v=spf1 a mx include:_spf2.mail2.example exists:x.mail2.example ptr:mail2.example a:b.mail2.example -all');
    await txt(id, '_spf2', 'v=spf1 a mx a:c.mail2.example mx:d.mail2.example -all');
    await txt(id, 'mail2.example', 'v=spf1 include:_spf.mail2.example mx -all');
    const lookups = (await call(admin, 'GET', `/zones/${id}/checks`)).body.items.find((item) => item.code === 'spf-lookups' && item.name === 'mail2.example');
    assert.ok(lookups, 'over 10');
    assert.match(lookups.message, /needs 12 DNS lookups/);
    await txt(id, 'other', 'v=spf1 include:nothing.mail2.example -all');
    assert.ok((await mailCodes(id)).includes('spf-include-none other.mail2.example'));
    assert.ok(!(await mailCodes(id)).some((item) => item.startsWith('spf-lookups _spf2')), '4 is fine');
});

withDb('mail-check: one value before it is saved; the record being edited is not a second one; read rights', async () => {
    const id = await zone('mail3.example', 'ns.outside.example');
    const check = (body, token = admin) => call(token, 'POST', `/zones/${id}/records/mail-check`, body);
    let res = await check({ name: '@', value: 'v=spf1 mx ~all' });
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { kind: 'spf', name: 'mail3.example', problems: [], lookups: { lookups: 1, exact: true } });
    const saved = await txt(id, 'mail3.example', 'v=spf1 mx ~all');
    res = await check({ name: '', value: 'v=spf1 a -all' });
    assert.deepEqual(res.body.problems.map((item) => item.code), ['spf-multiple']);
    res = await check({ name: 'mail3.example.', value: 'v=spf1 a -all', id: saved.id });
    assert.deepEqual(res.body.problems, [], 'editing the record itself');
    res = await check({ name: '_dmarc', value: 'v=DMARC1; p=block' });
    assert.deepEqual([res.body.kind, res.body.name, res.body.problems.map((item) => item.code)], ['dmarc', '_dmarc.mail3.example', ['dmarc-syntax']]);
    res = await check({ name: 'k1._domainkey', value: 'v=DKIM1; p=' });
    assert.deepEqual([res.body.kind, res.body.problems.map((item) => item.code)], ['dkim', ['dkim-revoked']]);
    res = await check({ name: 'www', value: 'hello' });
    assert.deepEqual(res.body, { kind: null, name: 'www.mail3.example', problems: [], lookups: null });
    res = await check({ name: 'www.other.example.', value: 'v=spf1 -all' });
    assert.equal(res.status, 400, 'a name outside the zone');
    assert.equal((await check({ name: '@' })).status, 400, 'no value');
    assert.equal((await call(admin, 'GET', `/zones/${id}/records/mail-check?name=%40&value=v%3Dspf1`)).status, 404, 'not a GET: a draft value never goes in a URL');
    assert.ok([403, 404].includes((await check({ name: '@', value: 'v=spf1 -all' }, reader)).status), 'no rights on the zone');
});

withDb('mail: SPF includes are followed only into zones the caller may read (live check, zone checks, zone list)', async () => {
    const open = await zone('open-mail.example', 'ns.outside.example');
    const hidden = await zone('hidden-mail.example', 'ns.outside.example');
    // hidden: 11 lookups, and a name without SPF
    await txt(hidden, '_spf', `v=spf1 ${Array.from({ length: 11 }, (_, i) => `a:h${i}.hidden-mail.example`).join(' ')} -all`);
    await txt(open, 'open-mail.example', 'v=spf1 include:nospf.hidden-mail.example include:_spf.hidden-mail.example -all'); // the walk stops past 10: the one without SPF first
    const user = await call(admin, 'POST', '/users', { username: 'carol', email: 'carol@example.com', password: 'carol-password-1', role: 'reader', zones: [{ zone: open, rights: 'read' }] });
    assert.equal(user.status, 201, JSON.stringify(user.body));
    const carol = (await (await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'carol', password: 'carol-password-1' }) })).json()).token;
    const mailOf = async (token) => (await call(token, 'GET', `/zones/${open}/checks`)).body.items.map((item) => item.code).filter((code) => /^spf-/.test(code)).sort();

    assert.deepEqual(await mailOf(admin), ['spf-include-none', 'spf-lookups'], 'the admin reads both zones');
    assert.deepEqual(await mailOf(carol), [], 'carol: the hidden zone is like one elsewhere, nothing of it is told');
    const value = 'v=spf1 include:nospf.hidden-mail.example include:_spf.hidden-mail.example -all';
    const live = async (token) => (await call(token, 'POST', `/zones/${open}/records/mail-check`, { name: '@', value: `${value} ` })).body;
    assert.deepEqual((await live(admin)).problems.map((item) => item.code).sort(), ['spf-include-none', 'spf-lookups', 'spf-multiple']);
    const carolLive = await live(carol);
    assert.deepEqual(carolLive.problems.map((item) => item.code), ['spf-multiple']);
    assert.deepEqual(carolLive.lookups, { lookups: 2, exact: false });
    const listed = async (token) => (await call(token, 'GET', '/zones?checks=true&q=open-mail')).body.items.find((item) => item.name === 'open-mail.example').problems;
    assert.ok((await listed(admin)) > (await listed(carol)), 'the list counts the same way');
});

withDb('mail: the SPF reads of one request are limited; the rest counts as "at least"', async () => {
    const SPF_FETCHES = 50;
    const ids = [];
    for (let i = 0; i < 12; i++) ids.push(await zone(`budget${String(i).padStart(2, '0')}.example`, 'ns.outside.example'));
    // every zone includes 10 domains of its own, all served here: 120 different domains
    for (const [i, id] of ids.entries()) {
        await txt(id, `budget${String(i).padStart(2, '0')}.example`, `v=spf1 ${Array.from({ length: 10 }, (_, j) => `include:s${j}.budget${String(i).padStart(2, '0')}.example`).join(' ')} -all`);
    }
    let queries = 0;
    mongoose.set('debug', (collection) => { if (collection === 'records' || collection === 'zones') queries++; });
    let list;
    try {
        list = await call(admin, 'GET', '/zones?checks=true&q=budget&limit=100');
    } finally {
        mongoose.set('debug', false);
    }
    assert.equal(list.status, 200);
    assert.equal(list.body.items.length, 12);
    // the list and the other checks (at most 12, see above) and two reads for each of at most SPF_FETCHES domains
    assert.ok(queries <= 12 + 2 * SPF_FETCHES, `${queries} queries`);
});
