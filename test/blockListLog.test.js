// AES-24: a block-list address can carry a secret in its path (a download token). Creating a list and a failed
// refresh write the address to the log: only the scheme and the host may be there. Runs the real service against
// MongoDB (FREYA_TEST_MONGO, default 127.0.0.1:27017); skipped without one.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
const DB = `freya_test_blocklog_${process.pid}`;
const SECRET = 'S3cr3tPathToken0123456789';

let up = false;
let service, logService;
const written = [];

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/${DB}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    logService = require('../services/logService/logService');
    for (const name of Object.keys(logService)) {
        if (typeof logService[name] === 'function' && name.startsWith('add')) logService[name] = (...parts) => written.push(parts.join(''));
    }
    service = require('../services/blockingService/blockListService');
});

test.after(async () => {
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

test('creating a list and a failed refresh log the host, never the path that holds a token', async (t) => {
    if (!up) return t.skip('no MongoDB');
    // a server on 127.0.0.1: the download is refused (not a public address), so the refresh fails and logs its error
    const site = http.createServer((req, res) => res.end('0.0.0.0 ads.example\n'));
    await new Promise((resolve) => site.listen(0, '127.0.0.1', resolve));
    try {
        const url = `http://127.0.0.1:${site.address().port}/dl/${SECRET}/hosts.txt?key=${SECRET}`;
        const list = await service.createList({ name: 'With a token', url, active: false }, { username: 'ada' });
        await service.refreshList(list.id ?? list._id);
        const log = written.join('\n');
        assert.match(log, /Block list created: With a token \(http:\/\/127\.0\.0\.1:\d+\/…\)/);
        assert.match(log, /Block list refresh failed: With a token \(http:\/\/127\.0\.0\.1:\d+\/…\)/);
        assert.ok(!log.includes(SECRET), `the token is not in the log:\n${log}`);
        assert.ok(!log.includes('/dl/'), 'no part of the path');
    } finally {
        site.closeAllConnections();
        await new Promise((resolve) => site.close(resolve));
    }
});
