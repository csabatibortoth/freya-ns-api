// Dynamic DNS, dyndns2 /nic/update (AES-38a), against the real app and a real MongoDB REPLICA SET (FREYA_TEST_MONGO):
// enrollment by admins, HTTP Basic only, HTTPS only, the answers, one transaction per change (records, serial, the
// credential and the audit event together), revocation and other writers racing an update. Skipped without a replica set.
Object.assign(process.env, { FREYA_LOGGING_ENABLED: 'false', FREYA_DYNDNS_ENABLED: 'true', FREYA_TRUSTED_PROXIES: '127.0.0.1' });
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_dyndns_${process.pid}`;
const PASSWORD = 'dyndns-pass-1';

let up = false;
let server, plainServer, base, plainBase;
let Zone, Record, AuditEvent, Credential, auditService, storage, config, dynDns;
const tokens = {};
const zones = {};

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
    } catch {
        return;
    }
    storage = require('../services/storageService');
    if (!(await storage.replicaSet())) return;
    up = true;
    config = require('../config/config');
    Zone = require('../model/mongoDB/zoneModel');
    Record = require('../model/mongoDB/recordModel');
    AuditEvent = require('../model/mongoDB/auditEventModel');
    Credential = require('../model/mongoDB/dynDnsCredentialModel');
    auditService = require('../services/auditService/auditService');
    dynDns = require('../services/dynDnsService/dynDnsService');
    const authService = require('../services/authService/authService');
    const User = require('../model/mongoDB/userModel');
    const { createApp } = require('../app');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await User.collection.insertOne({ username: 'ada', email: 'ada@example.com', displayName: '', role: 'admin', active: true, passwordHash: await authService.hashPassword(PASSWORD), tokenVersion: 0, lastLoginAt: null });
    await require('../services/userService/userService').prepareRoles();
    server = await new Promise((resolve) => { const s = createApp().listen(0, '127.0.0.1', () => resolve(s)); });
    base = `http://127.0.0.1:${server.address().port}`;
    // the update route in an app that trusts no proxy: X-Forwarded-Proto is not believed there
    const bare = require('express')();
    bare.use('/nic', require('../routes/dynDnsRoutes').nic);
    plainServer = await new Promise((resolve) => { const s = bare.listen(0, '127.0.0.1', () => resolve(s)); });
    plainBase = `http://127.0.0.1:${plainServer.address().port}`;
    tokens.ada = await signIn('ada');
    for (const name of ['dyn.example', 'other.example']) {
        const res = await call('ada', 'POST', '/zones', { name, soa: { host: `ns1.${name}` } });
        assert.equal(res.status, 201, JSON.stringify(res.body));
        zones[name] = res.body.id;
    }
    const res = await call('ada', 'POST', '/users', { username: 'eddie', email: 'eddie@example.com', password: PASSWORD, role: 'editor', zones: [{ zone: zones['dyn.example'], rights: 'edit' }] });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    tokens.ed = await signIn('eddie');
});

test.after(async () => {
    for (const s of [server, plainServer]) if (s) { s.closeAllConnections(); await new Promise((resolve) => s.close(resolve)); }
    if (mongoose.connection.readyState === 1 && up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const withRs = (title, fn) => test(title, async (t) => (up ? fn(t) : t.skip('no MongoDB replica set')));

async function signIn(username) {
    const res = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password: PASSWORD }) });
    assert.equal(res.status, 200, `sign-in of ${username}`);
    const { token } = await res.json();
    await auditService.settled();
    return token;
}

async function call(who, method, path, body) {
    const res = await fetch(`${base}/api${path}`, {
        method,
        headers: { authorization: `Bearer ${tokens[who]}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers };
}

// a dyndns2 request, as through an HTTPS proxy (X-Forwarded-Proto from the trusted 127.0.0.1)
async function nic(credential, query, { https = true, at = base, auth } = {}) {
    const headers = {};
    if (https) headers['x-forwarded-proto'] = 'https';
    const authorization = auth ?? (credential ? `Basic ${Buffer.from(`${credential.username}:${credential.key}`).toString('base64')}` : undefined);
    if (authorization) headers.authorization = authorization;
    const res = await fetch(`${at}/nic/update?${new URLSearchParams(query)}`, { headers });
    return { status: res.status, text: await res.text(), headers: res.headers };
}

const enroll = async (name, types = ['A'], extra = {}) => {
    const res = await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name, types, ...extra });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    return res.body;
};
const at = (name) => Record.find({ name, transient: { $ne: true } }).sort({ type: 1 }).lean().then((list) => list.map((r) => `${r.type} ${r.data.target ?? ''}`.trim()));
const serial = async (zone = 'dyn.example') => (await Zone.findById(zones[zone]).lean()).soa.serial;
// the one-minute wait is over (as if a minute had passed)
const waitOver = (credential) => Credential.updateOne({ _id: credential.id }, { $set: { lastChangeAt: new Date(Date.now() - 61_000) } });

withRs('enrolling: admins only; the name must be able to hold addresses; the key is shown once', async () => {
    assert.equal((await call('ed', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name: 'home', types: ['A'] })).status, 403);
    assert.equal((await call('ed', 'GET', '/dyndns/credentials')).status, 403);
    for (const [body, field] of [
        [{ name: 'home', types: [] }, 'types'], [{ name: 'home', types: ['TXT'] }, 'types'], [{ name: 'home', types: ['A', 'A'] }, 'types'],
        [{ name: 'home', types: ['A'], allowfrom: ['nonsense'] }, 'allowfrom'], [{ name: 'home', types: ['A'], validUntil: '2001-01-01T00:00:00Z' }, 'validUntil'],
        [{ name: '*.wild', types: ['A'] }, 'name'], [{ name: 'home.other.example.', types: ['A'] }, 'name'],
    ]) {
        const res = await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], ...body });
        assert.equal(res.status, 400, JSON.stringify(body));
        assert.ok(res.body.details?.[field], `${field}: ${JSON.stringify(res.body)}`);
    }
    await call('ada', 'POST', `/zones/${zones['dyn.example']}/records`, { name: 'alias', type: 'CNAME', data: { target: 'elsewhere.example' } });
    await call('ada', 'POST', `/zones/${zones['dyn.example']}/records`, { name: 'sub', type: 'NS', data: { target: 'ns.elsewhere.example' } });
    assert.equal((await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name: 'alias', types: ['A'] })).status, 409);
    assert.equal((await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name: 'host.sub', types: ['A'] })).status, 409, 'below a delegation');
    assert.equal((await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name: 'sub', types: ['A'] })).status, 409, 'at a delegation');

    const res = await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name: 'home', types: ['A'], label: 'router' });
    assert.equal(res.status, 201);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.body.name, 'home.dyn.example');
    assert.match(res.body.key, /^[A-Za-z0-9_-]{43}$/);
    const listed = await call('ada', 'GET', `/dyndns/credentials?zone=${zones['dyn.example']}`);
    assert.equal(listed.body.items.length, 1);
    assert.equal(listed.body.items[0].zoneName, 'dyn.example');
    assert.ok(!('key' in listed.body.items[0]) && !('keyHash' in listed.body.items[0]));
    assert.equal((await call('ada', 'GET', '/dyndns/status')).body.ready, true);
});

withRs('HTTPS only, HTTP Basic only: plain HTTP, an untrusted X-Forwarded-Proto, no or a wrong credential, a key in the URL', async () => {
    const credential = await enroll('basic');
    const plain = await nic(credential, { hostname: 'basic.dyn.example', myip: '192.0.2.1' }, { https: false });
    assert.equal(plain.status, 403);
    const untrusted = await nic(credential, { hostname: 'basic.dyn.example', myip: '192.0.2.1' }, { at: plainBase });
    assert.equal(untrusted.status, 403, 'X-Forwarded-Proto from a peer that is not a trusted proxy');
    const none = await nic(null, { hostname: 'basic.dyn.example' });
    assert.equal(none.status, 401);
    assert.match(none.headers.get('www-authenticate'), /^Basic /);
    assert.equal(none.headers.get('cache-control'), 'no-store');
    assert.equal((await nic({ ...credential, key: 'wrong' }, { hostname: 'basic.dyn.example' })).text, 'badauth');
    assert.equal((await nic(null, { hostname: 'basic.dyn.example', password: credential.key }, { auth: '' })).text, 'badauth');
    assert.equal((await nic(credential, { hostname: 'basic.dyn.example', myip: '192.0.2.1', token: 'x' })).status, 400, 'a key in the URL is refused, even with Basic');
    assert.deepEqual(await at('basic.dyn.example'), []);
});

withRs('an update: good, then the same is nochg, a change within a minute is abuse; one serial per change; audited in it', async () => {
    const credential = await enroll('home2', ['A']);
    const before = await serial();
    const first = await nic(credential, { hostname: 'home2.dyn.example', myip: '192.0.2.10' });
    assert.deepEqual([first.status, first.text], [200, 'good 192.0.2.10']);
    assert.deepEqual(await at('home2.dyn.example'), ['A 192.0.2.10']);
    assert.equal(await serial(), before + 1);
    const event = await AuditEvent.findOne({ action: 'record.dyndns', 'target.name': 'home2.dyn.example' }).lean();
    assert.equal(event.outcome, 'ok');
    assert.equal(event.actor.via, 'dyndns');
    assert.ok(!JSON.stringify(event).includes(credential.key));

    assert.equal((await nic(credential, { hostname: 'home2.dyn.example', myip: '192.0.2.10' })).text, 'nochg 192.0.2.10');
    assert.equal(await serial(), before + 1, 'nochg changes nothing');
    const soon = await nic(credential, { hostname: 'home2.dyn.example', myip: '192.0.2.11' });
    assert.deepEqual([soon.status, soon.text], [429, 'abuse']);
    assert.deepEqual(await at('home2.dyn.example'), ['A 192.0.2.10']);
    await waitOver(credential);
    assert.equal((await nic(credential, { hostname: 'home2.dyn.example', myip: '192.0.2.11' })).text, 'good 192.0.2.11');
    assert.deepEqual(await at('home2.dyn.example'), ['A 192.0.2.11']);
    assert.equal(await serial(), before + 2);
    // without myip: the address of the client
    await waitOver(credential);
    assert.equal((await nic(credential, { hostname: 'home2.dyn.example' })).text, 'good 127.0.0.1');
});

withRs('the request is checked: hostname, numhost, a family not enrolled, a bad address; a dual-stack credential keeps the family left out', async () => {
    const v4 = await enroll('only4', ['A']);
    assert.equal((await nic(v4, { myip: '192.0.2.1' })).text, 'notfqdn');
    assert.equal((await nic(v4, { hostname: 'only4.dyn.example,x.dyn.example', myip: '192.0.2.1' })).text, 'numhost');
    assert.equal((await nic(v4, { hostname: 'other.dyn.example', myip: '192.0.2.1' })).text, 'nohost');
    assert.equal((await nic(v4, { hostname: 'only4.dyn.example', myip: '2001:db8::1' })).text, 'nohost', 'AAAA with an A credential');
    assert.equal((await nic(v4, { hostname: 'only4.dyn.example', myip: 'not-an-ip' })).text, 'badrequest');
    assert.equal((await nic(v4, { hostname: 'only4.dyn.example.', myip: '192.0.2.1' })).text, 'good 192.0.2.1', 'a trailing dot is fine');

    const both = await enroll('dual', ['A', 'AAAA']);
    assert.equal((await nic(both, { hostname: 'dual.dyn.example', myip: '192.0.2.20,2001:db8::20' })).text, 'good 192.0.2.20,2001:db8::20');
    assert.deepEqual(await at('dual.dyn.example'), ['A 192.0.2.20', 'AAAA 2001:db8::20']);
    await waitOver(both);
    assert.equal((await nic(both, { hostname: 'dual.dyn.example', myip: '2001:db8::21' })).text, 'good 2001:db8::21');
    assert.deepEqual(await at('dual.dyn.example'), ['A 192.0.2.20', 'AAAA 2001:db8::21'], 'the A record is kept');
    assert.equal((await nic(both, { hostname: 'dual.dyn.example', myip: '192.0.2.1,192.0.2.2' })).text, 'badrequest');
});

withRs('allowfrom, validUntil, and failed sign-ins: refused like a wrong key, and counted', async () => {
    const elsewhere = await enroll('fenced', ['A'], { allowfrom: ['198.51.100.0/24'] });
    assert.equal((await nic(elsewhere, { hostname: 'fenced.dyn.example', myip: '192.0.2.1' })).text, 'badauth');
    const ending = await enroll('ending', ['A'], { validUntil: new Date(Date.now() + 60_000).toISOString() });
    await Credential.updateOne({ _id: ending.id }, { $set: { validUntil: new Date(Date.now() - 1000) } });
    assert.equal((await nic(ending, { hostname: 'ending.dyn.example', myip: '192.0.2.1' })).text, 'badauth');

    const guarded = await enroll('guarded', ['A']);
    for (let i = 0; i < 5; i++) assert.equal((await nic({ ...guarded, key: `wrong${i}` }, { hostname: 'guarded.dyn.example' })).text, 'badauth');
    // the sixth failure starts a wait: now even the right key is refused, the same way
    await nic({ ...guarded, key: 'wrong5' }, { hostname: 'guarded.dyn.example' });
    assert.equal((await nic(guarded, { hostname: 'guarded.dyn.example', myip: '192.0.2.1' })).text, 'badauth');
    assert.deepEqual(await at('guarded.dyn.example'), []);
});

withRs('the name stops being usable: a CNAME or a delegation made later makes the update nohost', async () => {
    const credential = await enroll('later');
    await call('ada', 'POST', `/zones/${zones['dyn.example']}/records`, { name: 'later', type: 'CNAME', data: { target: 'elsewhere.example' } });
    assert.equal((await nic(credential, { hostname: 'later.dyn.example', myip: '192.0.2.1' })).text, 'nohost');
    const deep = await enroll('host.deep');
    await call('ada', 'POST', `/zones/${zones['dyn.example']}/records`, { name: 'deep', type: 'NS', data: { target: 'ns.elsewhere.example' } });
    assert.equal((await nic(deep, { hostname: 'host.deep.dyn.example', myip: '192.0.2.1' })).text, 'nohost');
    assert.deepEqual(await at('host.deep.dyn.example'), []);
});

withRs('a failure inside the transaction leaves nothing: no record, the same serial, the minute not used', async () => {
    const credential = await enroll('fails');
    const before = await serial();
    const original = auditService.recordEvent;
    auditService.recordEvent = async () => { throw new Error('the audit trail is not there'); };
    try {
        const res = await nic(credential, { hostname: 'fails.dyn.example', myip: '192.0.2.1' });
        assert.deepEqual([res.status, res.text], [500, '911']);
    } finally {
        auditService.recordEvent = original;
    }
    assert.deepEqual(await at('fails.dyn.example'), []);
    assert.equal(await serial(), before);
    assert.equal((await Credential.findById(credential.id).lean()).lastChangeAt, null);
    assert.equal((await nic(credential, { hostname: 'fails.dyn.example', myip: '192.0.2.1' })).text, 'good 192.0.2.1', 'and it works again');
});

withRs('without transactions: 911 and nothing written; enrolling is refused, with the reason', async () => {
    const credential = await enroll('notready');
    const original = storage.transactionsReady;
    storage.transactionsReady = async () => ({ ready: false, reason: 'MongoDB is not a replica set' });
    try {
        assert.deepEqual(Object.values(await nic(credential, { hostname: 'notready.dyn.example', myip: '192.0.2.1' })).slice(0, 2), [503, '911']);
        const res = await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name: 'nope', types: ['A'] });
        assert.equal(res.status, 409);
        assert.match(res.body.error ?? res.body.message ?? JSON.stringify(res.body), /replica set/);
    } finally {
        storage.transactionsReady = original;
    }
    assert.deepEqual(await at('notready.dyn.example'), []);
});

withRs('a cached "ready" while MongoDB is standalone now (AES-38 review): 911, nothing written; enrolling 409', async () => {
    const credential = await enroll('stale');
    const before = { serial: await serial(), audit: await AuditEvent.countDocuments({ action: 'record.dyndns' }), credential: await Credential.findById(credential.id).lean() };
    const ready = storage.transactionsReady;
    const db = mongoose.connection.db;
    const admin = db.admin;
    storage.forget();
    storage.transactionsReady = async () => ({ ready: true, reason: null }); // the cache said yes
    db.admin = () => ({ command: async () => ({ isWritablePrimary: true }) }); // MongoDB says: no replica set (no setName)
    try {
        assert.deepEqual(Object.values(await nic(credential, { hostname: 'stale.dyn.example', myip: '192.0.2.9' })).slice(0, 2), [503, '911']);
        const res = await call('ada', 'POST', '/dyndns/credentials', { zone: zones['dyn.example'], name: 'stale2', types: ['A'] });
        assert.equal(res.status, 409);
        assert.match(JSON.stringify(res.body), /replica set/);
    } finally {
        db.admin = admin;
        storage.transactionsReady = ready;
        storage.forget();
    }
    assert.deepEqual(await at('stale.dyn.example'), []);
    assert.equal(await serial(), before.serial);
    assert.equal(await AuditEvent.countDocuments({ action: 'record.dyndns' }), before.audit, 'no update event (the refused enrollment is audited as failed)');
    assert.deepEqual(await Credential.findById(credential.id).lean(), before.credential);
    assert.equal(await Credential.countDocuments({ name: 'stale2.dyn.example' }), 0);
    assert.equal((await nic(credential, { hostname: 'stale.dyn.example', myip: '192.0.2.9' })).text, 'good 192.0.2.9', 'and it works again');
});

withRs('off: every path answers 404', async () => {
    const credential = await enroll('off');
    assert.equal(config.dynDnsEnabled, true, 'FREYA_DYNDNS_ENABLED=true of this test');
    const enabled = dynDns.enabled;
    dynDns.enabled = () => false;
    try {
        assert.equal((await nic(credential, { hostname: 'off.dyn.example', myip: '192.0.2.1' })).status, 404);
        assert.equal((await call('ada', 'GET', '/dyndns/credentials')).status, 404);
        const status = await call('ada', 'GET', '/dyndns/status');
        assert.deepEqual([status.status, status.body.enabled, status.body.ready], [200, false, false], 'the status says "off" (no failed request in a browser)');
        assert.equal((await call('ed', 'GET', '/dyndns/status')).status, 403, 'admins only, also while off');
    } finally {
        dynDns.enabled = enabled;
    }
});

withRs('a revoke racing an update: the answer always matches what was stored; afterwards badauth', async () => {
    for (let i = 0; i < 10; i++) {
        const credential = await enroll(`race${i}`);
        const [answer] = await Promise.all([
            nic(credential, { hostname: `race${i}.dyn.example`, myip: '192.0.2.30' }),
            call('ada', 'DELETE', `/dyndns/credentials/${credential.id}`),
        ]);
        const stored = await at(`race${i}.dyn.example`);
        if (answer.text.startsWith('good')) assert.deepEqual(stored, ['A 192.0.2.30']);
        else assert.deepEqual([answer.text, stored], ['badauth', []]);
        assert.equal((await nic(credential, { hostname: `race${i}.dyn.example`, myip: '192.0.2.31' })).text, 'badauth');
    }
});

withRs('a CNAME made in the UI racing an update: never an address and a CNAME at one name', async () => {
    for (let i = 0; i < 10; i++) {
        const credential = await enroll(`clash${i}`);
        await Promise.all([
            nic(credential, { hostname: `clash${i}.dyn.example`, myip: '192.0.2.40' }),
            call('ada', 'POST', `/zones/${zones['dyn.example']}/records`, { name: `clash${i}`, type: 'CNAME', data: { target: 'elsewhere.example' } }),
        ]);
        const types = (await at(`clash${i}.dyn.example`)).map((line) => line.split(' ')[0]);
        assert.equal(types.length, 1, `clash${i}: ${types.join('+')}`);
    }
});

withRs('deleting the zone deletes its credentials', async () => {
    const res = await call('ada', 'POST', '/dyndns/credentials', { zone: zones['other.example'], name: 'gone', types: ['A'] });
    assert.equal(res.status, 201);
    assert.equal((await call('ada', 'DELETE', `/zones/${zones['other.example']}`)).status, 204);
    assert.equal(await Credential.countDocuments({ zone: zones['other.example'] }), 0);
    assert.equal((await nic(res.body, { hostname: 'gone.other.example', myip: '192.0.2.1' })).text, 'badauth');
});
