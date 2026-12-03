// The last-admin guard (AES-21, design r5). The counted admins are kept in one document; whatever pauses, crashes
// or interleavings happen, every counted id belongs to an active admin user, so there is always one admin:
// - removing an admin (demote, deactivate, delete, import): FIRST the conditional $pull here, THEN the user;
// - adding an admin: FIRST the user, THEN the $addToSet here.
// A crash between the two writes leaves a user whose document says admin but who is not counted: not an admin
// (fails closed). Saving that user again as admin, or as another role, finishes it either way.
const AuthGuard = require('../../model/mongoDB/authGuardModel');
const User = require('../../model/mongoDB/userModel');
const HttpError = require('../httpError');

const ID = 'admins';

// For the tests: awaited after the checks of a removal and before its write (a paused process).
const hooks = { beforeRemove: null };

const activeAdminIds = async () => (await User.find({ role: 'admin', active: true }).select('_id').lean()).map((user) => String(user._id));

// At start-up: creates the document from the active admins. An empty set (only possible before the first admin was
// counted: a removal never empties it) is filled again, so a crash while the first admin is created can not lock
// everybody out. A document with admins is never changed here.
async function seed() {
    const ids = await activeAdminIds();
    await AuthGuard.updateOne({ _id: ID }, { $setOnInsert: { admins: ids } }, { upsert: true });
    if (ids.length) await AuthGuard.updateOne({ _id: ID, admins: { $size: 0 } }, { $set: { admins: ids } });
}

async function isCounted(id) {
    return Boolean(await AuthGuard.exists({ _id: ID, admins: String(id) }));
}

async function counted() {
    return (await AuthGuard.findById(ID).lean())?.admins ?? [];
}

// Before the user stops being an admin. 409 when they are the last counted admin at the moment of the write.
async function removeAdmin(id) {
    id = String(id);
    if (hooks.beforeRemove) await hooks.beforeRemove(id);
    const { modifiedCount } = await AuthGuard.updateOne({ _id: ID, admins: id, 'admins.1': { $exists: true } }, { $pull: { admins: id } });
    if (modifiedCount) return;
    // not changed: either not counted (nothing to guard), or the last one
    if (await isCounted(id)) throw new HttpError(409, 'The last admin can not be removed, demoted or deactivated');
}

// After the user's document says admin and active.
async function addAdmin(id) {
    await AuthGuard.updateOne({ _id: ID }, { $addToSet: { admins: String(id) } }, { upsert: true });
}

const isEffectiveAdmin = (user) => user?.role === 'admin' && user.active !== false;

module.exports = { seed, isCounted, counted, removeAdmin, addAdmin, isEffectiveAdmin, hooks };
