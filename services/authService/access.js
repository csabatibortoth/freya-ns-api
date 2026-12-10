// Who may read and change which zones (AES-21): checked on the server for every route, default deny.
// A user has a role, allZones ('none' | 'read' | 'edit': what they may do in every zone) and zone grants
// ([{ zone, rights: 'read' | 'edit' }]). A missing allZones means no access. Changing needs, besides the right, a
// role of FREYA_DNS_WRITE_ROLES (editor is always one). An admin may do everything, by the role.
// What belongs to no zone (the standalone records, the blocking) and creating or deleting a zone need allZones.
const mongoose = require('mongoose');

const config = require('../../config/config');
const HttpError = require('../httpError');

const ZONE_RIGHTS = ['none', 'read', 'edit'];

const isAdmin = (user) => user?.role === 'admin';
const writer = (user) => config.dnsWriteRoles.includes(user?.role);
const wide = (user) => (ZONE_RIGHTS.includes(user?.allZones) ? user.allZones : 'none');
const grantOf = (user, zoneId) => (user?.zones ?? []).find((grant) => String(grant.zone) === String(zoneId))?.rights ?? 'none';
const reads = (rights) => rights === 'read' || rights === 'edit';

// What an API token (AES-20) allows by its scopes, before the owner's own rights are asked. A token limited to some
// zones reaches only those, and nothing that belongs to no zone.
function tokenAllows(token, action, zoneId) {
    const has = (...scopes) => scopes.some((scope) => token.scopes.includes(scope));
    const limited = token.zones.length > 0;
    const inZones = !limited || token.zones.includes(String(zoneId));
    switch (action) {
        case 'zone.read':
            return has('zones:read', 'zones:write') && inZones;
        case 'zone.edit':
            return has('zones:write') && inZones;
        case 'zone.manage':
        case 'global.edit':
            return has('zones:write') && !limited;
        case 'global.read':
            return has('zones:read', 'zones:write') && !limited;
        case 'blocking.read':
            return has('blocking:read', 'blocking:write') && !limited;
        case 'blocking.edit':
            return has('blocking:write') && !limited;
        default:
            return false;
    }
}

/**
 * actions: zone.read, zone.edit (the zone and its records), zone.manage (create or delete a zone), global.read,
 * global.edit (the standalone records), blocking.read, blocking.edit (the blocking: for a person the same as
 * global.read and global.edit, for an API token its own scopes).
 * A request with an API token (user.token) may do what the token's scopes allow AND its owner may do now.
 */
function can(user, action, zoneId) {
    if (user?.token && !tokenAllows(user.token, action, zoneId)) return false;
    if (isAdmin(user)) return true;
    switch (action) {
        case 'zone.read':
            return reads(wide(user)) || reads(grantOf(user, zoneId));
        case 'zone.edit':
            return writer(user) && (wide(user) === 'edit' || grantOf(user, zoneId) === 'edit');
        case 'zone.manage':
        case 'global.edit':
        case 'blocking.edit':
            return writer(user) && wide(user) === 'edit';
        case 'global.read':
        case 'blocking.read':
            return reads(wide(user));
        default:
            return false; // an action without a rule: no
    }
}

const objectIds = (list) => list.map((id) => new mongoose.Types.ObjectId(String(id)));

// The zones a user may read: null for all of them, else their ids (for the lists, so that a limited user does not
// even see the names of the others).
function readableZones(user) {
    const token = user?.token;
    if (token) {
        if (!token.scopes.some((scope) => scope === 'zones:read' || scope === 'zones:write')) return [];
        if (token.zones.length) return objectIds(token.zones.filter((zone) => can(user, 'zone.read', zone)));
    }
    if (isAdmin(user) || reads(wide(user))) return null;
    return objectIds((user?.zones ?? []).filter((grant) => reads(grant.rights)).map((grant) => grant.zone));
}

const zoneNotFound = () => new HttpError(404, 'Zone not found');

/**
 * Route middleware. For the zone actions, zoneOf(req) gives the zone id: a zone the user may not read is answered
 * as not found (its existence is not told), one they may read but not change with 403.
 */
function requireCan(action, zoneOf = (req) => req.params.zoneId) {
    const check = (req, res, next) => {
        if (action.startsWith('zone.') && action !== 'zone.manage') {
            const zoneId = zoneOf(req);
            if (!can(req.user, 'zone.read', zoneId)) throw zoneNotFound();
            if (!can(req.user, action, zoneId)) throw new HttpError(403, 'You are not allowed to do this');
        } else if (!can(req.user, action)) {
            throw new HttpError(403, 'You are not allowed to do this');
        }
        next();
    };
    check.authorizes = [action]; // the route inventory test finds the checks by this mark
    return check;
}

// For a route every signed-in user may use (the list of zones filters itself, the welcome)
function signedIn(req, res, next) {
    next();
}
signedIn.authorizes = ['signed-in'];

// For the routes only a person who signed in may use, never an API token: managing tokens, the password, the own
// account, signing out (AES-20).
function interactive(req, res, next) {
    if (req.user?.token) throw new HttpError(403, 'An API token can not do this: sign in');
    next();
}
interactive.authorizes = ['interactive'];

// What a user may do in a zone, as one word: 'none' (they may not even see it), 'read' or 'edit'
const rightsOn = (user) => (zoneId) => (!can(user, 'zone.read', zoneId) ? 'none' : can(user, 'zone.edit', zoneId) ? 'edit' : 'read');

module.exports = { ZONE_RIGHTS, can, tokenAllows, readableZones, requireCan, rightsOn, signedIn, interactive };
