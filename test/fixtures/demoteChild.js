// A second server process for the last-admin test (AES-21): connects to the same database and changes one user.
// argv: uri, userId, change (demote | deactivate | delete). Prints the status: 200 or the error's status.
process.env.FREYA_LOGGING_ENABLED = 'false';
const mongoose = require('mongoose');
const [uri, id, change] = process.argv.slice(2);
(async () => {
    await mongoose.connect(uri, { serverSelectionTimeoutMS: 3000 });
    const userService = require('../../services/userService/userService');
    const actor = { id: null, username: 'second-process', role: 'admin' };
    let status = 200;
    try {
        if (change === 'delete') await userService.deleteUser(id, actor);
        else await userService.updateUser(id, change === 'demote' ? { role: 'reader' } : { active: false }, actor);
    } catch (err) {
        status = err.status || 500;
    }
    process.stdout.write(String(status));
    await mongoose.disconnect();
})();
