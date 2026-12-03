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

/**
 * actions: zone.read, zone.edit (the zone and its records), zone.manage (create or delete a zone), global.read,
 * global.edit (the standalone records and the blocking).
 */
function can(user, action, zoneId) {
    if (isAdmin(user)) return true;
    switch (action) {
        case 'zone.read':
            return reads(wide(user)) || reads(grantOf(user, zoneId));
        case 'zone.edit':
            return writer(user) && (wide(user) === 'edit' || grantOf(user, zoneId) === 'edit');
        case 'zone.manage':
        case 'global.edit':
            return writer(user) && wide(user) === 'edit';
        case 'global.read':
            return reads(wide(user));
        default:
            return false; // an action without a rule: no
    }
}

// The zones a user may read: null for all of them, else their ids (for the lists, so that a limited user does not
// even see the names of the others).
function readableZones(user) {
    if (isAdmin(user) || reads(wide(user))) return null;
    return (user?.zones ?? []).filter((grant) => reads(grant.rights)).map((grant) => new mongoose.Types.ObjectId(String(grant.zone)));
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

module.exports = { ZONE_RIGHTS, can, readableZones, requireCan, signedIn };
