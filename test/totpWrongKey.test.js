// AES-19 with a FREYA_TOTP_KEY that is not the one the secrets were made with ("required for admins" off).
process.env.FREYA_LOGGING_ENABLED = 'false';
process.env.FREYA_TOTP_KEY = Buffer.alloc(32, 3).toString('base64');
process.env.FREYA_TOTP_REQUIRED_FOR_ADMINS = 'false';
const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { setup } = require('./helpers/totpServer');
const { failClosedTests, ENROL_KEY } = require('./helpers/totpFailClosed');

const server = setup(test, 'totp_wrongkey');

server.withDb('at start a different key with enrolled accounts is told, not taken as the new key, and the start goes on', async () => {
    const totp = require('../services/totpService/totp');
    await server.makeUser({ twoFactor: ENROL_KEY });
    const check = totp.keyCheck(totp.parseKey(ENROL_KEY));
    await mongoose.connection.collection('authguards').updateOne({ _id: 'totpKey' }, { $set: { check } }, { upsert: true });
    await server.state.totpService.prepare();
    assert.equal((await mongoose.connection.collection('authguards').findOne({ _id: 'totpKey' })).check, check);
});

failClosedTests(server);
