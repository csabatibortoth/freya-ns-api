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
