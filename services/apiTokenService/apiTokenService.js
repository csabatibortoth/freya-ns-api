// API tokens (AES-20): named, scoped, with an expiry, shown once, stored hashed.
// A token is "odin_<id>_<secret>"; only SHA-256(secret) is kept. Its rights are its scopes AND what its owner may do
// now (re-evaluated on every request, see access.can), never more, and never an admin's: admin routes refuse tokens.
const crypto = require('crypto');
const net = require('net');
const mongoose = require('mongoose');

const config = require('../../config/config');
const ApiToken = require('../../model/mongoDB/apiTokenModel');
const User = require('../../model/mongoDB/userModel');
const Zone = require('../../model/mongoDB/zoneModel');
const HttpError = require('../httpError');
const logService = require('../logService/logService');
const access = require('../authService/access');

const PREFIX = 'odin_';
const SCOPES = ['zones:read', 'zones:write', 'blocking:read', 'blocking:write', 'monitoring:read', 'backup:export', 'users:export'];
// Scopes over what belongs to no zone: never on a token limited to some zones (Gordon, AES-20 review)
const GLOBAL_SCOPES = ['blocking:read', 'blocking:write', 'monitoring:read', 'backup:export', 'users:export'];
const MAX_LIFE_DAYS = 365;
const MAX_PER_USER = 50;
const MAX_NETWORKS = 16;
const USED_EVERY_MS = 60_000; // lastUsedAt is written at most once a minute
const FORMAT = /^odin_([0-9a-f]{24})_([A-Za-z0-9_-]{43})$/;

const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');
const invalid = () => new HttpError(401, 'Authentication token is invalid or expired');
const isToken = (bearer) => typeof bearer === 'string' && bearer.startsWith(PREFIX);

// "10.0.0.0/8", "192.168.1.5", "fd00::/8" -> { address, prefix, family }; else null
function parseNetwork(text) {
    const [address, bits, extra] = String(text ?? '').trim().split('/');
    const family = net.isIP(address);
    if (!family || extra !== undefined) return null;
    const max = family === 4 ? 32 : 128;
    const prefix = bits === undefined ? max : Number(bits);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > max || (bits !== undefined && !/^\d+$/.test(bits))) return null;
    return { address, prefix, family: family === 4 ? 'ipv4' : 'ipv6' };
}

function fromNetworks(ip, networks) {
    if (!networks?.length) return true;
    const list = new net.BlockList();
    for (const text of networks) {
        const parsed = parseNetwork(text);
        if (parsed) list.addSubnet(parsed.address, parsed.prefix, parsed.family);
    }
    const plain = String(ip ?? '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, '');
    const family = net.isIP(plain);
    return family ? list.check(plain, family === 4 ? 'ipv4' : 'ipv6') : false;
}

const present = (token) => ({
    id: String(token._id),
    name: token.name,
    scopes: token.scopes,
    zones: (token.zones ?? []).map(String),
    networks: token.networks ?? [],
    expiresAt: token.expiresAt,
    createdAt: token.createdAt,
    lastUsedAt: token.lastUsedAt ?? null,
    revokedAt: token.revokedAt ?? null,
});

// What the owner may put on a token: only what they may do themselves now.
function assertOwnerMay(owner, scopes, zones) {
    const no = (what) => { throw new HttpError(403, `You can not give a token ${what}: you may not do it yourself`); };
    const zoneScoped = zones.length > 0;
    for (const scope of scopes) {
        switch (scope) {
            case 'zones:read':
                if (zoneScoped ? !zones.every((zone) => access.can(owner, 'zone.read', zone)) : !access.can(owner, 'global.read')) no(scope);
                break;
            case 'zones:write':
                if (zoneScoped ? !zones.every((zone) => access.can(owner, 'zone.edit', zone)) : !access.can(owner, 'zone.manage')) no(scope);
                break;
            case 'blocking:read':
                if (!access.can(owner, 'blocking.read')) no(scope);
                break;
            case 'blocking:write':
                if (!access.can(owner, 'blocking.edit')) no(scope);
                break;
            case 'monitoring:read':
                if (!config.monitoringRoles.includes(owner.role)) no(scope);
                break;
            case 'backup:export':
            case 'users:export':
                if (owner.role !== 'admin') no(scope);
                break;
            default:
                throw new HttpError(400, `Unknown scope: ${scope}`);
        }
    }
}

/**
 * Creates a token of the signed-in user (owner = req.user, an interactive sign-in: a token can not make tokens).
 * data: { name, scopes, zones?, networks?, expiresAt }. Answers the token with its secret, the only time it is shown.
 */
async function createToken(owner, data = {}) {
    const name = typeof data.name === 'string' ? data.name.trim() : '';
    if (!name || name.length > 100) throw new HttpError(400, 'name is required (at most 100 characters)');
    if (!Array.isArray(data.scopes) || !data.scopes.length) throw new HttpError(400, `scopes is required: a list of ${SCOPES.join(', ')}`);
    const scopes = [...new Set(data.scopes.map(String))];
    const unknown = scopes.filter((scope) => !SCOPES.includes(scope));
    if (unknown.length) throw new HttpError(400, `Unknown scopes: ${unknown.join(', ')}`);
    if (scopes.includes('users:export') && !scopes.includes('backup:export')) throw new HttpError(400, 'users:export needs backup:export');

    const zones = data.zones === undefined ? [] : data.zones;
    if (!Array.isArray(zones) || zones.length > 1000 || !zones.every((zone) => mongoose.isValidObjectId(String(zone)))) throw new HttpError(400, 'zones must be a list of zone ids');
    const zoneIds = [...new Set(zones.map(String))];
    if (zoneIds.length) {
        if (!scopes.some((scope) => scope.startsWith('zones:'))) throw new HttpError(400, 'zones needs zones:read or zones:write');
        const global = scopes.filter((scope) => GLOBAL_SCOPES.includes(scope));
        if (global.length) throw new HttpError(400, `A token limited to some zones reaches nothing else: ${global.join(', ')} can not be given with zones`);
        if ((await Zone.countDocuments({ _id: { $in: zoneIds } })) !== zoneIds.length) throw new HttpError(400, 'zones lists a zone that does not exist');
    }

    const networks = data.networks === undefined ? [] : data.networks;
    if (!Array.isArray(networks) || networks.length > MAX_NETWORKS || !networks.every((item) => parseNetwork(item))) {
        throw new HttpError(400, `networks must be a list of at most ${MAX_NETWORKS} addresses or networks (CIDR, like 192.168.1.0/24)`);
    }

    const expiresAt = new Date(data.expiresAt);
    const now = Date.now();
    if (!data.expiresAt || Number.isNaN(expiresAt.getTime()) || expiresAt.getTime() <= now) throw new HttpError(400, 'expiresAt is required: a time in the future');
    if (expiresAt.getTime() > now + MAX_LIFE_DAYS * 86_400_000) throw new HttpError(400, `A token lives at most ${MAX_LIFE_DAYS} days`);

    const user = await User.findById(owner.id).select('active apiTokenEpoch').lean();
    if (!user?.active) throw new HttpError(403, 'You are not allowed to do this');
    assertOwnerMay(owner, scopes, zoneIds);
    if ((await ApiToken.countDocuments({ owner: owner.id, revokedAt: null, expiresAt: { $gt: new Date() } })) >= MAX_PER_USER) {
        throw new HttpError(409, `A user can have at most ${MAX_PER_USER} tokens: revoke one first`);
    }

    const secret = crypto.randomBytes(32).toString('base64url');
    const token = await ApiToken.create({ owner: owner.id, name, hash: sha256(secret), scopes, zones: zoneIds, networks: networks.map((item) => String(item).trim()), expiresAt, ownerEpoch: user.apiTokenEpoch ?? 0 });
    logService.addSecurityLogInfoEntry('API token created: ', String(token._id), ' for ', owner.username);
    return { ...present(token), token: `${PREFIX}${token._id}_${secret}` };
}

async function listTokens(ownerId) {
    if (!mongoose.isValidObjectId(String(ownerId))) throw new HttpError(404, 'User not found');
    const user = await User.findById(ownerId).select('apiTokenEpoch').lean();
    if (!user) throw new HttpError(404, 'User not found');
    const tokens = await ApiToken.find({ owner: ownerId }).sort({ createdAt: -1 }).lean();
    const now = Date.now();
    return {
        items: tokens.map((token) => ({
            ...present(token),
            // the state, so that a list tells at once which still work
            state: token.revokedAt || token.ownerEpoch !== (user.apiTokenEpoch ?? 0) ? 'revoked' : token.expiresAt.getTime() <= now ? 'expired' : 'active',
        })),
    };
}

// Revokes one token of the owner; the answer names it for the audit.
async function revokeToken(ownerId, tokenId) {
    if (!mongoose.isValidObjectId(String(tokenId))) throw new HttpError(404, 'Token not found');
    const token = await ApiToken.findOne({ _id: tokenId, owner: ownerId });
    if (!token) throw new HttpError(404, 'Token not found');
    if (!token.revokedAt) {
        token.revokedAt = new Date();
        await token.save();
        logService.addSecurityLogInfoEntry('API token revoked: ', String(token._id));
    }
    return { id: String(token._id), name: token.name };
}

// Every token of the user stops working (sign out everywhere, password change, deactivation, "revoke all tokens").
async function revokeAll(userId) {
    await User.updateOne({ _id: userId }, { $inc: { apiTokenEpoch: 1 } });
    await ApiToken.updateMany({ owner: userId, revokedAt: null }, { $set: { revokedAt: new Date() } });
}

/**
 * The token of a request: the owner (as authenticate builds req.user, see there) and the token, or a 401 that is the
 * same for an unknown id, a wrong secret, an expired, revoked or out-of-network token.
 * onDenied(owner|null, reason) is told why, for the audit.
 */
async function resolve(bearer, ip, onDenied = () => {}) {
    const match = FORMAT.exec(bearer);
    if (!match) {
        onDenied(null, 'malformed token');
        throw invalid();
    }
    const [, id, secret] = match;
    const token = await ApiToken.findById(id).select('+hash').lean();
    // compared also when the id is unknown, so that the time tells nothing
    const expected = Buffer.from(token?.hash ?? sha256('no such token'), 'hex');
    const same = crypto.timingSafeEqual(Buffer.from(sha256(secret), 'hex'), expected);
    if (!token || !same) {
        onDenied(null, token ? 'wrong secret' : 'unknown token');
        throw invalid();
    }
    const user = await User.findById(token.owner).select('username role active apiTokenEpoch allZones zones').lean();
    const reason = !user ? 'owner deleted'
        : !user.active ? 'owner inactive'
            : token.revokedAt || token.ownerEpoch !== (user.apiTokenEpoch ?? 0) ? 'revoked'
                : token.expiresAt.getTime() <= Date.now() ? 'expired'
                    : !fromNetworks(ip, token.networks) ? 'network not allowed' : null;
    if (reason) {
        onDenied(user, reason);
        throw invalid();
    }
    if (!token.lastUsedAt || Date.now() - token.lastUsedAt.getTime() > USED_EVERY_MS) {
        ApiToken.updateOne({ _id: token._id }, { $set: { lastUsedAt: new Date() } }).catch(() => {});
    }
    return { user, token: { id: String(token._id), name: token.name, scopes: token.scopes, zones: (token.zones ?? []).map(String), expiresAt: token.expiresAt } };
}

module.exports = { PREFIX, SCOPES, MAX_LIFE_DAYS, isToken, createToken, listTokens, revokeToken, revokeAll, resolve, parseNetwork, fromNetworks };
