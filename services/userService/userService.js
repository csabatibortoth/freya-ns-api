const crypto = require('crypto');
const mongoose = require('mongoose');

const config = require('../../config/config');
const User = require('../../model/mongoDB/userModel');
const HttpError = require('../httpError');
const authService = require('../authService/authService');
const { escapeRegex, parseBoolean, parsePaging, parseSort, findPage } = require('../listQuery');
const logService = require('../logService/logService');
const adminGuard = require('./adminGuard');

const SORTABLE = new Set(['username', 'email', 'displayName', 'role', 'active', 'createdAt', 'updatedAt', 'lastLoginAt']);
const SELF_EDITABLE = ['email', 'displayName'];
const ADMIN_EDITABLE = [...SELF_EDITABLE, 'username', 'role', 'active', 'allZones', 'zones'];

const isAdmin = (actor) => actor?.role === 'admin';
const notFound = () => new HttpError(404, 'User not found');

// The zone grants of a user (AES-21): [{ zone: <id>, rights: 'read' | 'edit' }], every zone at most once, and only
// zones that exist.
async function parseGrants(zones) {
    if (!Array.isArray(zones)) throw new HttpError(400, 'zones must be a list of { zone, rights }');
    const seen = new Set();
    const grants = zones.map((grant) => {
        const zone = String(grant?.zone ?? '');
        if (!mongoose.isValidObjectId(zone) || !['read', 'edit'].includes(grant?.rights)) {
            throw new HttpError(400, 'zones must be a list of { zone: <zone id>, rights: "read" or "edit" }');
        }
        if (seen.has(zone)) throw new HttpError(400, `zone ${zone} is granted twice`);
        seen.add(zone);
        return { zone, rights: grant.rights };
    });
    const Zone = require('../../model/mongoDB/zoneModel');
    const found = await Zone.countDocuments({ _id: { $in: [...seen] } });
    if (found !== seen.size) throw new HttpError(400, 'zones names a zone that does not exist');
    return grants;
}

function assertId(id) {
    if (!mongoose.isValidObjectId(id)) throw notFound();
}

function assertPassword(password, field = 'password') {
    if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
        throw new HttpError(400, `${field} must be a string of 8 to 128 characters`);
    }
}

// A user as the API shows it: adminPending when the document says admin but the guard does not count them (a change
// that was cut short: saving the user again as admin, or as another role, finishes it).
async function present(user, countedIds) {
    const shown = typeof user.toJSON === 'function' ? user.toJSON() : User.toPublic(user);
    if (adminGuard.isEffectiveAdmin(user)) {
        const ids = countedIds ?? (await adminGuard.counted());
        if (!ids.includes(String(user._id ?? user.id))) shown.adminPending = true;
    }
    return shown;
}

// query: { page, limit, q, role, active, sort } - sort is a field name, prefixed with "-" for descending.
async function listUsers(query = {}) {
    const filter = {};
    if (query.role !== undefined) {
        const role = User.roleName(query.role);
        if (!User.ROLES.includes(role)) throw new HttpError(400, `role must be one of: ${User.ROLES.join(', ')}`);
        filter.role = role;
    }
    if (query.active !== undefined) filter.active = parseBoolean(query.active, 'active');
    if (typeof query.q === 'string' && query.q.trim()) {
        const pattern = new RegExp(escapeRegex(query.q.trim()), 'i');
        filter.$or = [{ username: pattern }, { email: pattern }, { displayName: pattern }];
    }

    const page = await findPage(User, filter, parsePaging(query), parseSort(query, SORTABLE, 'username'), (user) => user);
    const ids = await adminGuard.counted();
    page.items = await Promise.all(page.items.map((user) => present(user, ids)));
    return page;
}

async function getUser(id) {
    assertId(id);
    const user = await User.findById(id).lean();
    if (!user) throw notFound();
    return present(user);
}

async function createUser(data = {}) {
    assertPassword(data.password);
    const user = await User.create({
        username: data.username,
        email: data.email,
        displayName: data.displayName,
        role: data.role,
        active: data.active,
        allZones: data.allZones,
        zones: data.zones === undefined ? undefined : await parseGrants(data.zones),
        passwordHash: await authService.hashPassword(data.password),
    });
    // an admin is counted after their document exists (AES-21)
    if (adminGuard.isEffectiveAdmin(user)) await adminGuard.addAdmin(user._id);
    logService.addSecurityLogInfoEntry('User created: ', user.username);
    return user.toJSON();
}

async function updateUser(id, data = {}, actor) {
    assertId(id);
    if ('password' in data) throw new HttpError(400, 'Use PUT /users/:id/password to change a password');

    const allowed = isAdmin(actor) ? ADMIN_EDITABLE : SELF_EDITABLE;
    const forbidden = Object.keys(data).filter((key) => !allowed.includes(key));
    if (forbidden.length) {
        const known = forbidden.every((key) => ADMIN_EDITABLE.includes(key));
        throw new HttpError(known ? 403 : 400, `These fields cannot be changed: ${forbidden.join(', ')}`);
    }
    if (!Object.keys(data).length) throw new HttpError(400, 'No fields to update');

    const user = await User.findById(id);
    if (!user) throw notFound();

    const before = { role: user.role, active: user.active };
    user.set(data.zones === undefined ? data : { ...data, zones: await parseGrants(data.zones) });
    if (actor?.id === id && user.role !== before.role) throw new HttpError(403, 'You can not change your own role');
    if (user.role !== before.role || user.active !== before.active) user.tokenVersion += 1; // its sessions end
    // a deactivated user's API tokens end for good (AES-20); a role change does not end them: a token can never do more
    // than its owner may do now
    if (before.active && !user.active) user.apiTokenEpoch = (user.apiTokenEpoch ?? 0) + 1;

    // the guard first when the user stops being an admin, last when they become one (AES-21)
    if (!adminGuard.isEffectiveAdmin(user)) await adminGuard.removeAdmin(user._id);
    await user.save();
    if (adminGuard.isEffectiveAdmin(user)) await adminGuard.addAdmin(user._id);
    logService.addSecurityLogInfoEntry('User updated: ', user.username, ' by ', actor?.username);
    return present(user);
}

// A user changing their own password has to prove they know the current one.
async function changePassword(id, data = {}, actor) {
    assertId(id);
    assertPassword(data.newPassword, 'newPassword');

    const user = await User.findById(id).select('+passwordHash');
    if (!user) throw notFound();

    if (actor?.id === id || !isAdmin(actor)) {
        const currentOk =
            typeof data.currentPassword === 'string' &&
            (await authService.verifyPassword(data.currentPassword, user.passwordHash));
        if (!currentOk) throw new HttpError(400, 'currentPassword is incorrect');
    }

    user.passwordHash = await authService.hashPassword(data.newPassword);
    user.tokenVersion += 1; // signs the user out everywhere
    user.apiTokenEpoch = (user.apiTokenEpoch ?? 0) + 1; // and ends their API tokens (AES-20)
    await user.save();
    logService.addSecurityLogInfoEntry('Password changed: ', user.username, ' by ', actor?.username);
}

async function deleteUser(id, actor) {
    assertId(id);
    const user = await User.findById(id);
    if (!user) throw notFound();

    await adminGuard.removeAdmin(user._id);
    await user.deleteOne();
    await require('../../model/mongoDB/apiTokenModel').deleteMany({ owner: user._id });
    logService.addSecurityLogWarnEntry('User deleted: ', user.username, ' by ', actor?.username);
    // what was deleted, for the audit trail (AES-22): its name only
    return { name: user.username };
}

// At start-up, before the first admin (AES-21): the "user" role of older versions becomes "reader" (audited as the
// server); once, the users of an older version get the zone access they had (every signed-in user read every zone,
// the roles of FREYA_DNS_WRITE_ROLES changed them); and the last-admin guard counts the active admins.
async function prepareRoles() {
    const old = await User.collection.countDocuments({ role: 'user' });
    if (old) {
        const auditService = require('../auditService/auditService');
        await auditService.run(
            'user.migrate', { target: { kind: 'user', name: 'every user with role user' }, details: { reason: 'role user is now reader' } },
            () => User.collection.updateMany({ role: 'user' }, { $set: { role: 'reader' } }),
            { details: (result) => ({ users: result.modifiedCount }) }
        );
        logService.addSecurityLogInfoEntry('Users with role user are now readers: ', old);
    }
    await migrateZoneAccess();
    await adminGuard.seed();
}

const ZONE_ACCESS_MIGRATION = 'zone-access-v1';

// One time, recorded in migrations: a user without allZones (of an older version) keeps exactly the access they had.
async function migrateZoneAccess() {
    const migrations = mongoose.connection.collection('migrations');
    if (await migrations.findOne({ _id: ZONE_ACCESS_MIGRATION })) return;
    if (!(await User.collection.countDocuments({ allZones: { $exists: false } }))) {
        await migrations.updateOne({ _id: ZONE_ACCESS_MIGRATION }, { $setOnInsert: { at: new Date() } }, { upsert: true });
        return; // nothing to keep (a new installation)
    }
    const writers = config.dnsWriteRoles;
    const auditService = require('../auditService/auditService');
    await auditService.run(
        'user.migrate', { target: { kind: 'user', name: 'every user of an older version' }, details: { reason: 'zone access kept as it was' } },
        async () => {
            const missing = { allZones: { $exists: false } };
            const edit = await User.collection.updateMany({ ...missing, $or: [{ role: 'admin' }, { role: { $in: writers } }] }, { $set: { allZones: 'edit', zones: [] } });
            const read = await User.collection.updateMany(missing, { $set: { allZones: 'read', zones: [] } });
            await migrations.updateOne({ _id: ZONE_ACCESS_MIGRATION }, { $setOnInsert: { at: new Date() } }, { upsert: true });
            return { edit: edit.modifiedCount, read: read.modifiedCount };
        },
        { details: (result) => ({ users: result.edit + result.read }) }
    );
}

// Makes a fresh installation usable: without any user nobody could log in to create one.
async function ensureDefaultAdmin() {
    if (await User.exists({})) return;

    const password = config.defaultAdminPwd || crypto.randomBytes(12).toString('base64url');
    // Audited first, like every change (AES-22 review): without its event, the admin is not created and the start fails
    const auditService = require('../auditService/auditService');
    await auditService.run('user.create', { target: { kind: 'user', name: config.defaultAdminUser }, details: { reason: 'first admin, created at start-up' } }, () => createUser({
        username: config.defaultAdminUser,
        email: config.defaultAdminEmail,
        displayName: 'Administrator',
        role: 'admin',
        password,
    }));

    if (!config.defaultAdminPwd) {
        console.log(`Created default admin "${config.defaultAdminUser}" with password: ${password}`);
        console.log('It is shown only this once - change it after the first login.');
    }
}

module.exports = {
    prepareRoles,
    listUsers,
    getUser,
    createUser,
    updateUser,
    changePassword,
    deleteUser,
    ensureDefaultAdmin,
};
