#!/usr/bin/env node
// Switches off the two-factor sign-in of a user, on the server (AES-19): for the last admin who lost the
// authenticator app and the recovery codes. Their sessions end; their API tokens stay (revoke them under Users).
// Audited as the server's command line. Uses the FREYA_DB_* settings of the environment, as the server does.
//   node scripts/reset-2fa.js <user name or e-mail>
async function main(argv = process.argv.slice(2), { log = console.log } = {}) {
    const name = String(argv[0] ?? '').trim().toLowerCase();
    if (!name || argv.length !== 1) throw new Error('usage: node scripts/reset-2fa.js <user name or e-mail>');
    const manager = require('../model/mongoDB/manager');
    const User = require('../model/mongoDB/userModel');
    const auditService = require('../services/auditService/auditService');
    const totpService = require('../services/totpService/totpService');
    const connected = require('mongoose').connection.readyState === 1;
    if (!connected) await manager.connectToDB();
    try {
        const user = await User.findOne({ $or: [{ username: name }, { email: name }] }).select('username twoFactor').lean();
        if (!user) throw new Error(`no user ${name}`);
        const done = await auditService.run('user.2fa.reset', { actor: { id: null, username: 'cli', via: 'system:cli' }, target: { kind: 'user', id: user._id, name: user.username } },
            () => totpService.reset(user._id, { username: 'the command line' }));
        await auditService.settled();
        log(done.wasOn ? `Two-factor sign-in of ${done.name} is off; their sessions ended. Their API tokens still work.` : `${done.name} had no two-factor sign-in; their sessions ended.`);
        return done;
    } finally {
        if (!connected) await manager.disconnectFromDB();
    }
}

if (require.main === module) {
    main().then(() => process.exit(0), (err) => { console.error(err.message); process.exit(1); });
}
module.exports = { main };
