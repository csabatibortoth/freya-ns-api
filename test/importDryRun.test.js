// AES-5: a dry run of the import gives the report of the real one and writes nothing, also when the items of the
// document collide with each other. Against MongoDB (FREYA_TEST_MONGO); skipped without one.
process.env.FREYA_LOGGING_ENABLED = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');

const URI = process.env.FREYA_TEST_MONGO || 'mongodb://127.0.0.1:27017';
let up = false;
let backup, authService, hash;

test.before(async () => {
    try {
        await mongoose.connect(`${URI}/freya_test_dryrun_${process.pid}`, { serverSelectionTimeoutMS: 1500 });
        up = true;
    } catch {
        return;
    }
    require('../model/mongoDB/manager');
    backup = require('../services/backupService/backupService');
    authService = require('../services/authService/authService');
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    hash = await authService.hashPassword('some-password-1');
});

test.after(async () => {
    if (up) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
});

// everything in the database, as it is
const snapshot = async () => {
    const all = {};
    for (const { name } of await mongoose.connection.db.listCollections().toArray()) {
        all[name] = JSON.stringify(await mongoose.connection.db.collection(name).find().sort({ _id: 1 }).toArray());
    }
    return all;
};

const a = (name, target, extra = {}) => ({ name, type: 'A', data: { target }, ...extra });
const cname = (name, target) => ({ name, type: 'CNAME', data: { target } });
const user = (username, extra = {}) => ({ username, email: `${username}@example.com`, role: 'reader', passwordHash: hash, ...extra });

const messy = () => ({
    format: 'freya-ns-api-export',
    formatVersion: 1,
    data: {
        zones: [
            { name: 'new.test', soa: { host: 'ns1.new.test' }, ttl: 300, records: [
                a('www.new.test', '192.0.2.1'), a('www.new.test', '192.0.2.1'), cname('www.new.test', 'x.test'),
                cname('alias.new.test', 'www.new.test'), a('alias.new.test', '192.0.2.2'), cname('new.test', 'x.test'),
                a('elsewhere.test', '192.0.2.3'), a('bad.new.test', 'not-an-address'), a('ttl.new.test', '192.0.2.4', { ttl: -1 }), 'not an object',
            ] },
            { name: 'new.test', soa: { host: 'ns2.new.test' }, ttl: 900, records: [a('www.new.test', '192.0.2.1', { ttl: 60 })] },
            { name: 'old.test', ttl: 1200, records: [a('www.old.test', '198.51.100.1', { ttl: 30 }), cname('www.old.test', 'x.test')] },
            { name: 'not a zone', records: [] },
            { name: 'nosoa.test' },
        ],
        records: [a('printer.lan', '192.0.2.9'), a('printer.lan', '192.0.2.9'), cname('printer.lan', 'x.test'), cname('new.test', 'x.test')],
        blocking: {
            settings: { enabled: true, mode: 'nxdomain' },
            lists: [{ name: 'Ads', url: 'https://lists.example.invalid/a', active: false }, { name: 'Again', url: 'https://lists.example.invalid/a', active: false }, { name: '', url: 'ftp://x' }],
            rules: [{ domain: 'ads.test', action: 'block' }, { domain: 'ADS.test', action: 'allow' }, { domain: 'x.test', action: 'nothing' }],
        },
        users: [
            user('carol'), user('carol', { displayName: 'twice' }), user('dave', { email: 'carol@example.com' }), user('x'),
            user('boss', { role: 'reader' }), user('second', { role: 'admin' }), user('boss', { role: 'reader' }),
            user('eve', { zones: [{ zone: 'new.test', rights: 'edit' }] }),
            // an update moves an e-mail: the old one is free after it, the new one taken
            user('alice', { email: 'moved@example.com' }), user('frank', { email: 'alice@example.com' }), user('gina', { email: 'moved@example.com' }),
            user('alice', { email: 'carol@example.com' }), user('hank', { email: 'moved@example.com' }),
            // a demotion that is refused leaves the admin counted
            user('third', { role: 'reader', email: 'carol@example.com' }),
        ],
    },
});

async function seed() {
    await mongoose.connection.dropDatabase();
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    await backup.importData({ format: 'freya-ns-api-export', formatVersion: 1, data: {
        zones: [{ name: 'old.test', soa: { host: 'ns1.old.test' }, ttl: 600, records: [a('www.old.test', '198.51.100.1')] }],
        users: [user('boss', { role: 'admin' }), user('alice'), user('third', { role: 'admin' })],
    } }, {}, { id: null, username: 'seed', role: 'admin' });
}

for (const existing of ['skip', 'overwrite']) {
    test(`existing=${existing}: the dry run reports what the import then does, and writes nothing`, async (t) => {
        if (!up) return t.skip('no MongoDB');
        await seed();
        const actor = { id: null, username: 'tester', role: 'admin' };
        const before = await snapshot();
        const dry = await backup.importData(messy(), { existing, dryRun: 'true' }, actor);
        assert.deepEqual(await snapshot(), before, 'the dry run wrote something');

        const real = await backup.importData(messy(), { existing }, actor);
        const { dryRun, ...rest } = dry;
        assert.equal(dryRun, true);
        assert.deepEqual(JSON.parse(JSON.stringify(rest)), JSON.parse(JSON.stringify(real)));
        const guard = require('../services/userService/adminGuard');
        const third = await require('../model/mongoDB/userModel').findOne({ username: 'third' });
        assert.ok(await guard.isCounted(third._id), 'the refused demotion kept the admin');
        assert.ok(real.records.failed >= 5 && real.users.failed >= 2, JSON.stringify(real));
    });
}

test('a mistyped dryRun imports nothing', async (t) => {
    if (!up) return t.skip('no MongoDB');
    await assert.rejects(backup.importData(messy(), { dryRun: 'yes' }, { username: 't' }), /dryRun must be true or false/);
});

test('a zone is not created at a name that is a CNAME, in the dry run as for real (AES-31)', async (t) => {
    if (!up) return t.skip('no MongoDB');
    const document = (data) => ({ format: 'freya-ns-api-export', formatVersion: 1, data });
    const zone = (name, records = []) => ({ name, soa: { host: `ns1.${name}` }, records });
    await backup.importData(document({ records: [cname('taken.example', 'x.test')] }), {}, {});
    for (const dryRun of ['true', 'false']) {
        const report = await backup.importData(
            document({ zones: [zone('taken.example'), zone(`outer-${dryRun}.example`, [cname(`sub.outer-${dryRun}.example`, 'x.test')]), zone(`sub.outer-${dryRun}.example`)] }),
            { dryRun }, {},
        );
        assert.deepEqual([report.zones.created, report.zones.failed], [1, 2], `dry run ${dryRun}`);
        assert.match(report.errors[0].error, /is a CNAME, and cannot be a zone/);
    }
});
