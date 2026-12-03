#!/usr/bin/env node
// Encrypts every TOTP secret again with a new key (AES-19). Idempotent: each secret records the id of its key, so a
// run that was cut short is simply run again. Run it with the server stopped, then start the server with the new key.
//   FREYA_TOTP_KEY_OLD=<old> FREYA_TOTP_KEY_NEW=<new> node scripts/rotate-totp-key.js
// (the keys come from the environment, never from the command line: it is visible to other users of the machine)
const totp = require('../services/totpService/totp');

async function main({ oldKey = process.env.FREYA_TOTP_KEY_OLD, newKey = process.env.FREYA_TOTP_KEY_NEW, log = console.log } = {}) {
    const from = totp.parseKey(oldKey);
    const to = totp.parseKey(newKey);
    const fromId = totp.keyId(from);
    const toId = totp.keyId(to);
    const mongoose = require('mongoose');
    const manager = require('../model/mongoDB/manager');
    const User = require('../model/mongoDB/userModel');
    const connected = mongoose.connection.readyState === 1;
    if (!connected) await manager.connectToDB();
    const counts = { rotated: 0, already: 0, failed: 0 };
    try {
        const users = await User.find({ $or: [{ 'totp.secretEnc': { $type: 'string' } }, { 'totp.pendingEnc': { $type: 'string' } }] }).select('username +totp').lean();
        for (const user of users) {
            const set = {};
            for (const [field, idField] of [['secretEnc', 'keyId'], ['pendingEnc', 'pendingKeyId']]) {
                const stored = user.totp?.[field];
                if (!stored) continue;
                if (user.totp[idField] === toId) { counts.already++; continue; }
                try {
                    const secret = totp.decryptSecret(from, String(user._id), stored);
                    set[`totp.${field}`] = totp.encryptSecret(to, String(user._id), secret);
                    set[`totp.${idField}`] = toId;
                } catch {
                    counts.failed++;
                    log(`${user.username}: the ${field === 'secretEnc' ? 'secret' : 'pending setup'} does not decrypt with the old key (left as it is)`);
                }
            }
            if (Object.keys(set).length) {
                // only if nobody changed it in between
                const done = await User.updateOne({ _id: user._id, ...Object.fromEntries(Object.keys(set).filter((k) => k.endsWith('Enc')).map((k) => [k, user.totp[k.slice(5)]])) }, { $set: set });
                counts.rotated += done.modifiedCount ? Object.keys(set).length / 2 : 0;
            }
        }
        await mongoose.connection.collection('authguards').updateOne({ _id: 'totpKey' }, { $set: { check: totp.keyCheck(to), at: new Date() } }, { upsert: true });
        log(`Rotated ${counts.rotated}, already on the new key ${counts.already}, could not decrypt ${counts.failed} (key ${fromId} -> ${toId}). Now start the server with FREYA_TOTP_KEY set to the new key.`);
        return counts;
    } finally {
        if (!connected) await manager.disconnectFromDB();
    }
}

if (require.main === module) {
    main().then((counts) => process.exit(counts.failed ? 2 : 0), (err) => { console.error(err.message); process.exit(1); });
}
module.exports = { main };
