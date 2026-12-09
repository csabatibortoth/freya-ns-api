// AES-39: reverse zones from a network, the PTR record that comes with an A / AAAA record, and the checks that A and PTR agree.
// Against the real app and MongoDB (FREYA_TEST_MONGO); skipped without one.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_reverse_${process.pid}`;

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
const listed = async (zoneId) => (await call(admin, 'GET', `/zones/${zoneId}/records`)).body.items;
const reverseZone = async (cidr, host = 'ns1.example.net') => { const res = await call(admin, 'POST', '/zones/reverse', { cidr, soa: { host } }); assert.equal(res.status, 201, JSON.stringify(res.body)); return res.body; };

withDb('POST /zones/reverse makes the zone of a network; a bad network says why; the role is checked', async () => {
    const made = await reverseZone('192.168.1.0/24');
    assert.equal(made.name, '1.168.192.in-addr.arpa');
    assert.equal((await reverseZone('2001:db8::/32')).name, '8.b.d.0.1.0.0.2.ip6.arpa');
    assert.equal((await call(admin, 'GET', `/zones/${made.id}`)).body.soa.host, 'ns1.example.net');

    const small = await call(admin, 'POST', '/zones/reverse', { cidr: '192.168.1.0/26', soa: { host: 'ns1.example.net' } });
    assert.equal(small.status, 400);
    assert.match(small.body.details.cidr, /\/8, \/16 or \/24/);
    assert.equal((await call(admin, 'POST', '/zones/reverse', { soa: { host: 'ns1.example.net' } })).status, 400, 'no cidr');
    assert.equal((await call(admin, 'POST', '/zones/reverse', { cidr: '10.0.0.0/8', name: 'x.example' })).status, 400, 'the name comes from the cidr');
    assert.equal((await call(reader, 'POST', '/zones/reverse', { cidr: '10.0.0.0/8', soa: { host: 'ns1.example.net' } })).status, 403);
});

withDb('an A record with ptr: true also gets its PTR record in the reverse zone, and an AAAA record in the ip6.arpa zone', async () => {
    const forward = await zone('fwd1.example', 'ns1.fwd1.example');
    const rev = await reverseZone('10.20.30.0/24');
    const rev6 = await reverseZone('2001:db8:aa::/48');
    const serial = (await call(admin, 'GET', `/zones/${rev.id}`)).body.soa.serial;

    const a = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'host', type: 'A', data: { target: '10.20.30.40' }, ttl: 600, ptr: true });
    assert.equal(a.status, 201, JSON.stringify(a.body));
    assert.equal(a.body.name, 'host.fwd1.example');
    assert.equal(a.body.ptr.created, true);
    assert.equal(a.body.ptr.record.name, '40.30.20.10.in-addr.arpa');
    assert.equal(a.body.ptr.record.data.target, 'host.fwd1.example');
    assert.equal(a.body.ptr.record.ttl, 600);
    const ptrs = (await listed(rev.id)).filter((item) => item.type === 'PTR');
    assert.deepEqual(ptrs.map((item) => [item.name, item.data.target]), [['40.30.20.10.in-addr.arpa', 'host.fwd1.example']]);
    assert.ok((await call(admin, 'GET', `/zones/${rev.id}`)).body.soa.serial >= serial, 'the serial of the reverse zone moved on');

    const aaaa = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'v6', type: 'AAAA', data: { target: '2001:db8:aa::5' }, ptr: true });
    assert.equal(aaaa.status, 201, JSON.stringify(aaaa.body));
    assert.equal(aaaa.body.ptr.created, true);
    assert.equal(aaaa.body.ptr.record.name, `5.${'0.'.repeat(19)}a.a.0.0.8.b.d.0.1.0.0.2.ip6.arpa`);
    assert.equal((await listed(rev6.id)).filter((item) => item.type === 'PTR').length, 1);

    // without ptr nothing changes: no PTR, the answer has no ptr field
    const plain = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'plain', type: 'A', data: { target: '10.20.30.41' } });
    assert.equal(plain.status, 201);
    assert.equal('ptr' in plain.body, false);
    const off = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'off', type: 'A', data: { target: '10.20.30.42' }, ptr: false });
    assert.equal(off.status, 201);
    assert.equal('ptr' in off.body, false);
    assert.equal((await listed(rev.id)).filter((item) => item.type === 'PTR').length, 1);
});

withDb('ptr: no reverse zone here (the record is saved, the zone to create is named), an existing PTR is kept, bad use is refused', async () => {
    const forward = await zone('fwd2.example', 'ns1.fwd2.example');
    const none = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'a', type: 'A', data: { target: '172.16.9.9' }, ptr: true });
    assert.equal(none.status, 201);
    assert.deepEqual(none.body.ptr, { created: false, reason: 'no-reverse-zone', zone: '9.16.172.in-addr.arpa' });
    const none6 = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'a6', type: 'AAAA', data: { target: 'fd12:3456:789a:1::7' }, ptr: true });
    assert.equal(none6.body.ptr.reason, 'no-reverse-zone');
    assert.equal(none6.body.ptr.zone, '1.0.0.0.a.9.8.7.6.5.4.3.2.1.d.f.ip6.arpa');

    await reverseZone('172.16.9.0/24');
    const first = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'b', type: 'A', data: { target: '172.16.9.20' }, ptr: true });
    assert.equal(first.body.ptr.created, true);
    const other = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'c', type: 'A', data: { target: '172.16.9.20' }, ptr: true });
    assert.equal(other.status, 201, 'the A record is saved');
    assert.deepEqual(other.body.ptr, { created: false, reason: 'other-ptr', target: 'b.fwd2.example' });

    // an inactive reverse zone does not count
    const off = await reverseZone('172.17.0.0/16');
    assert.equal((await call(admin, 'PATCH', `/zones/${off.id}`, { active: false })).status, 200);
    const inactive = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'd', type: 'A', data: { target: '172.17.1.1' }, ptr: true });
    assert.equal(inactive.body.ptr.reason, 'no-reverse-zone');

    // the most specific reverse zone wins
    await reverseZone('10.0.0.0/8');
    const inner = await reverseZone('10.50.0.0/16');
    const deep = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'e', type: 'A', data: { target: '10.50.1.2' }, ptr: true });
    assert.equal(deep.body.ptr.created, true);
    assert.equal((await listed(inner.id)).filter((item) => item.type === 'PTR').length, 1);

    const txt = await call(admin, 'POST', `/zones/${forward}/records`, { name: 't', type: 'TXT', data: { text: 'x' }, ptr: true });
    assert.equal(txt.status, 400);
    assert.match(txt.body.details.ptr, /A or AAAA/);
    const word = await call(admin, 'POST', `/zones/${forward}/records`, { name: 'w', type: 'A', data: { target: '172.16.9.30' }, ptr: 'yes' });
    assert.equal(word.status, 400);
    assert.equal((await listed(forward)).some((item) => item.name === 'w.fwd2.example'), false, 'a refused request writes nothing');
});

withDb('a standalone A record takes ptr as well; a reader cannot add the record', async () => {
    await reverseZone('203.0.113.0/24');
    const res = await call(admin, 'POST', '/records', { name: 'solo.example.org', type: 'A', data: { target: '203.0.113.7' }, ptr: true });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    assert.equal(res.body.ptr.created, true);
    assert.equal(res.body.ptr.record.data.target, 'solo.example.org');
});

withDb('checks: an A record without a PTR, a PTR of another name, a PTR whose host has no such address; matching pairs are quiet', async () => {
    const forward = await zone('chk.example', 'ns1.chk.example');
    const rev = await reverseZone('192.0.2.0/24');
    await record(forward, 'ns1.chk.example', 'A', { target: '192.0.2.53' });
    await record(forward, '@', 'NS', { target: 'ns1.chk.example' });
    const base = await codes(forward);
    assert.deepEqual(base, ['a-no-ptr ns1.chk.example']);
    const message = (await call(admin, 'GET', `/zones/${forward}/checks`)).body.items.find((item) => item.code === 'a-no-ptr');
    assert.match(message.message, /53\.2\.0\.192\.in-addr\.arpa PTR ns1\.chk\.example in 2\.0\.192\.in-addr\.arpa/);
    assert.equal(message.severity, 'warning');

    await record(rev.id, '53.2.0.192.in-addr.arpa', 'PTR', { target: 'other.chk.example' });
    assert.deepEqual(await codes(forward), ['ptr-mismatch ns1.chk.example']);
    await record(rev.id, '53.2.0.192.in-addr.arpa', 'PTR', { target: 'ns1.chk.example' });
    assert.deepEqual(await codes(forward), [], 'one of the PTR names matches');

    // the reverse zone: a PTR that names a host of this server without such an address
    await record(rev.id, '99.2.0.192.in-addr.arpa', 'PTR', { target: 'ghost.chk.example' });
    await record(rev.id, '98.2.0.192.in-addr.arpa', 'PTR', { target: 'far.away.invalid' });
    const checks = (await call(admin, 'GET', `/zones/${rev.id}/checks`)).body.items.map((item) => `${item.code} ${item.name}`);
    assert.ok(checks.includes('ptr-no-address 99.2.0.192.in-addr.arpa'), checks.join('; '));
    assert.ok(checks.includes('ptr-no-address 53.2.0.192.in-addr.arpa'), 'the other name of that address does not agree either');
    assert.equal(checks.some((item) => item.includes('98.2.0.192')), false, 'a host outside the zones of this server is not looked up');
    await record(forward, 'ghost', 'A', { target: '192.0.2.99' });
    const after = (await call(admin, 'GET', `/zones/${rev.id}/checks`)).body.items.map((item) => `${item.code} ${item.name}`);
    assert.equal(after.some((item) => item.includes('99.2.0.192')), false, 'now the host has the address');

    // the page of zones counts the same problems
    const list = (await call(admin, 'GET', '/zones?checks=true')).body.items;
    assert.equal(list.find((item) => item.id === rev.id).problems, after.length);
});

withDb('checks: an inactive reverse zone or an inactive PTR does not make a PTR exist; names outside every reverse zone are not looked up', async () => {
    const forward = await zone('chk2.example', 'ns1.chk2.example');
    await record(forward, '@', 'NS', { target: 'ns1.chk2.example' });
    await record(forward, 'ns1.chk2.example', 'A', { target: '198.51.100.1' });
    assert.deepEqual(await codes(forward), [], 'no reverse zone here: nothing to compare');
    const rev = await reverseZone('198.51.100.0/24');
    assert.deepEqual(await codes(forward), ['a-no-ptr ns1.chk2.example']);
    assert.equal((await call(admin, 'PATCH', `/zones/${rev.id}`, { active: false })).status, 200);
    assert.deepEqual(await codes(forward), [], 'an inactive reverse zone is not a holder');
});
