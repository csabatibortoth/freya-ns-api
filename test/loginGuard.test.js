// Sign-in protection (AES-18) against a real MongoDB, in a database of its own that is dropped afterwards.
// Set FREYA_TEST_MONGO to another server if there is none on 127.0.0.1:27017; without a server these tests are skipped.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_login_${process.pid}`;
const MINUTE = 60_000;
const T0 = Date.UTC(2026, 11, 3, 12);

let up = false;
let guard, LoginAttempt, User, authService, config, createApp;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    guard = require('../services/authService/loginGuard');
    LoginAttempt = require('../model/mongoDB/loginAttemptModel');
    User = require('../model/mongoDB/userModel');
    authService = require('../services/authService/authService');
    config = require('../config/config');
    ({ createApp } = require('../app'));
    await LoginAttempt.init();
    await User.create({ username: 'ada', email: 'ada@example.com', role: 'admin', passwordHash: await authService.hashPassword('right-password') });
});

test.after(async () => {
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

const withDb = (name, fn) => test(name, async (t) => {
    if (!up) return t.skip('no MongoDB');
    await LoginAttempt.deleteMany({});
    await fn(t);
});

const waitOf = async (login, ip, now) => {
    try {
        await guard.check(login, ip, now);
        return 0;
    } catch (err) {
        assert.equal(err.status, 429);
        return err.retryAfter;
    }
};

withDb('one account from one address: 5 failures are free, then a wait that doubles from 1 minute up to 15', async () => {
    for (let i = 0; i < 5; i += 1) await guard.failed('ada', '198.51.100.7', T0 + i);
    assert.equal(await waitOf('ada', '198.51.100.7', T0 + 10), 0, 'five are free');
    await guard.failed('ada', '198.51.100.7', T0 + 10);
    assert.equal(await waitOf('ada', '198.51.100.7', T0 + 20), 60, 'a minute after the sixth');
    let now = T0 + 20;
    const waits = [];
    for (let i = 0; i < 6; i += 1) {
        now += 61_000; // a minute later: still inside the window of 15 minutes
        await guard.failed('ada', '198.51.100.7', now);
        waits.push(await waitOf('ada', '198.51.100.7', now));
    }
    assert.deepEqual(waits, [120, 240, 480, 900, 900, 900], 'doubles, at most 15 minutes');
    assert.equal(await waitOf('ada', '203.0.113.9', now), 0, 'the same account from another address is not held up by it');
});

withDb('one account from many addresses: after 30 failures a short wait of 5 minutes for every address; other accounts go on', async () => {
    for (let i = 0; i < 30; i += 1) await guard.failed('ada', `198.51.100.${i}`, T0);
    assert.equal(await waitOf('ada', '203.0.113.50', T0 + 1), 0);
    await guard.failed('ada', '198.51.100.99', T0 + 1);
    assert.equal(await waitOf('ada', '203.0.113.50', T0 + 2), 300, 'bounded: 5 minutes');
    assert.equal(await waitOf('bob', '203.0.113.50', T0 + 2), 0);
    assert.equal(await waitOf('ada', '203.0.113.50', T0 + 5 * MINUTE + 2), 0, 'over after 5 minutes');
});

withDb('one address trying many accounts: after 100 failures that address waits 15 minutes; other addresses go on', async () => {
    for (let i = 0; i < 101; i += 1) await guard.failed(`user${i}`, '198.51.100.200', T0);
    assert.equal(await waitOf('somebody', '198.51.100.200', T0 + 1), 900);
    assert.equal(await waitOf('somebody', '198.51.100.201', T0 + 1), 0);
});

withDb('failures older than the window of 15 minutes count again from one; a success clears the account but not the address', async () => {
    for (let i = 0; i < 5; i += 1) await guard.failed('ada', '198.51.100.7', T0);
    await guard.failed('ada', '198.51.100.7', T0 + 16 * MINUTE);
    assert.equal(await waitOf('ada', '198.51.100.7', T0 + 16 * MINUTE), 0, 'a new window');
    for (let i = 0; i < 5; i += 1) await guard.failed('ada', '198.51.100.7', T0 + 16 * MINUTE);
    await guard.succeeded('ada', '198.51.100.7');
    const left = await LoginAttempt.find().lean();
    assert.equal(left.length, 1, 'only the count of the address is left');
    assert.ok(!JSON.stringify(left).includes('198.51.100.7') && !JSON.stringify(left).includes('ada'), 'keys are hashes');
});

withDb('failures that arrive together are all counted (atomic)', async () => {
    await Promise.all(Array.from({ length: 20 }, () => guard.failed('ada', '198.51.100.7', T0)));
    const counts = (await LoginAttempt.find().lean()).map((entry) => entry.failures);
    assert.deepEqual(counts, [20, 20, 20]);
});

// The real route: the answers do not tell which accounts exist, the right password does not get through a wait,
// and X-Forwarded-For counts only from a trusted proxy.
async function withServer(fn) {
    const app = createApp();
    const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    const login = (username, password, headers = {}) => fetch(`http://127.0.0.1:${server.address().port}/api/auth/login`, {
        method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ username, password }),
    });
    try { await fn(login); } finally { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
}

withDb('the route: known and unknown names get the same answers, a wait has Retry-After, the right password waits too', async () => {
    await withServer(async (login) => {
        const statuses = async (name) => { const out = []; for (let i = 0; i < 7; i += 1) out.push((await login(name, 'wrong-password')).status); return out; };
        assert.deepEqual(await statuses('ada'), [401, 401, 401, 401, 401, 401, 429]);
        await LoginAttempt.deleteMany({});
        assert.deepEqual(await statuses('nobody'), [401, 401, 401, 401, 401, 401, 429], 'the same for a name that does not exist');
        await LoginAttempt.deleteMany({});
        for (let i = 0; i < 6; i += 1) await login('ada', 'wrong-password'); // the sixth failure starts a wait
        const waiting = await login('ada', 'right-password');
        assert.equal(waiting.status, 429, 'the right password does not get through a wait');
        assert.equal(waiting.headers.get('retry-after'), '60');
        assert.match((await waiting.json()).error, /Too many failed sign-ins/);
        await LoginAttempt.deleteMany({});
        const ok = await login('ada', 'right-password');
        assert.equal(ok.status, 200);
    });
});

withDb('the user name and the e-mail address of one account share its counts: alternating them, also from many addresses, gains nothing', async () => {
    await withServer(async (login) => {
        // one address: 5 free failures in all, whichever name is used
        const names = ['ada', 'ada@example.com', 'ADA', ' Ada@Example.com '];
        const fromOne = [];
        for (let i = 0; i < 7; i += 1) fromOne.push((await login(names[i % names.length], 'wrong-password')).status);
        assert.deepEqual(fromOne, [401, 401, 401, 401, 401, 401, 429]);
        assert.equal((await login('ada@example.com', 'right-password')).status, 429, 'the other name of the account waits too');
    });
    await LoginAttempt.deleteMany({});
    // many addresses: the account count of 30 is one count for both names
    for (let i = 0; i < 31; i += 1) {
        await assert.rejects(authService.authentication({ username: i % 2 ? 'ada' : 'ada@example.com', password: 'wrong-password' }, { ip: `198.51.100.${i}` }), { status: 401 });
    }
    await assert.rejects(authService.authentication({ username: 'ada', password: 'right-password' }, { ip: '203.0.113.77' }), { status: 429 });
    await assert.rejects(authService.authentication({ username: 'ada@example.com', password: 'right-password' }, { ip: '203.0.113.78' }), { status: 429 });
    await assert.rejects(authService.authentication({ username: 'nobody', password: 'wrong-password' }, { ip: '203.0.113.79' }), { status: 401 }, 'other names go on');
});

withDb('a name that is no account is counted as itself, with the same limits and answers as a real one', async () => {
    const statuses = async (name, ip) => {
        const out = [];
        for (let i = 0; i < 7; i += 1) {
            try { await authService.authentication({ username: name, password: 'wrong-password' }, { ip }); out.push(200); } catch (err) { out.push(err.status); }
        }
        return out;
    };
    assert.deepEqual(await statuses('ghost', '198.51.100.30'), [401, 401, 401, 401, 401, 401, 429]);
    assert.deepEqual(await statuses('ghost@example.com', '198.51.100.30'), [401, 401, 401, 401, 401, 401, 429], 'two unknown names: two counts');
    assert.deepEqual(await statuses('ada', '198.51.100.31'), [401, 401, 401, 401, 401, 401, 429], 'a real name: the same');
});

withDb('X-Forwarded-For is ignored when no proxy is trusted: changing it on every try is still one address', async () => {
    await withServer(async (login) => {
        const out = [];
        for (let i = 0; i < 7; i += 1) out.push((await login('ada', 'wrong-password', { 'x-forwarded-for': `203.0.113.${i}` })).status);
        assert.deepEqual(out, [401, 401, 401, 401, 401, 401, 429]);
    });
});
// With a trusted proxy: test/loginGuardProxy.test.js (the settings are read once per process)
