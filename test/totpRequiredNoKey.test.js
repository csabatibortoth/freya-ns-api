// AES-19: "required for admins" without a key stops the start (admins could not sign in); an enrolled admin is
// still never signed in with the password alone (the app is made without the start check here).
process.env.FREYA_LOGGING_ENABLED = 'false';
delete process.env.FREYA_TOTP_KEY;
process.env.FREYA_TOTP_REQUIRED_FOR_ADMINS = 'true';
const test = require('node:test');
const assert = require('node:assert/strict');
const { setup } = require('./helpers/totpServer');
const { failClosedTests } = require('./helpers/totpFailClosed');

const server = setup(test, 'totp_required_nokey');

server.withDb('the start fails: required without a key', async () => {
    await assert.rejects(server.state.totpService.prepare(), /FREYA_TOTP_REQUIRED_FOR_ADMINS needs FREYA_TOTP_KEY/);
});

test('a key that is not 32 bytes stops the start', async () => {
    const { execFileSync } = require('node:child_process');
    const out = execFileSync(process.execPath, ['-e', "require('./services/totpService/totpService').prepare().then(() => console.log('started'), (err) => console.log(err.message))"], {
        cwd: require('node:path').join(__dirname, '..'), env: { ...process.env, FREYA_TOTP_KEY: 'c2hvcnQ=', FREYA_TOTP_REQUIRED_FOR_ADMINS: 'false' }, encoding: 'utf8',
    });
    assert.match(out, /must be 32 bytes/);
});

failClosedTests(server, { role: 'admin' });
