// DNSSEC of the own zones (AES-34, AES-36): off for every zone until it is switched on. A zone with a key is signed;
// during a key change it has two, and both sign, until the old one is removed.
const { createCipheriv, createDecipheriv, randomBytes } = require('crypto');
const mongoose = require('mongoose');

const config = require('../../config/config');
const ZoneKey = require('../../model/mongoDB/zoneKeyModel');
const HttpError = require('../httpError');
const logService = require('../logService/logService');
const dnssec = require('./dnssec');
const zoneService = require('./zoneService');

const MAX_KEYS = 2;

function secretKey() {
    const key = Buffer.from(config.dnssecKey, 'base64');
    return key.length === 32 ? key : null;
}

// "v1.<iv>.<tag>.<ciphertext>": AES-256-GCM; the name of the zone is authenticated, so a key copied to another zone
// does not decrypt
function encrypt(zoneName, pem) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', secretKey(), iv);
    cipher.setAAD(Buffer.from(`freya:dnssec:${zoneName}`));
    const data = Buffer.concat([cipher.update(pem), cipher.final()]);
    return ['v1', iv, cipher.getAuthTag(), data].map((part) => (typeof part === 'string' ? part : part.toString('base64url'))).join('.');
}

function decrypt(zoneName, stored) {
    const [version, iv, tag, data] = stored.split('.');
    if (version !== 'v1' || !data) throw new Error('unknown format of the stored key');
    const decipher = createDecipheriv('aes-256-gcm', secretKey(), Buffer.from(iv, 'base64url'), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(`freya:dnssec:${zoneName}`));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(data, 'base64url')), decipher.final()]).toString();
}

// The keys of a zone, ready to sign with (dnssec.loadKey). Rejects when one can not be read: a signed zone must not
// silently be served unsigned.
async function keysOf(zone) {
    const stored = await ZoneKey.find({ zone: zone._id }).sort({ createdAt: 1, _id: 1 }).lean();
    if (stored.length && !secretKey()) throw new Error(`${zone.name} is signed, but FREYA_DNSSEC_KEY is not set`);
    return stored.map((key) => ({ id: String(key._id), createdAt: key.createdAt, ...dnssec.loadKey(zone.name, decrypt(zone.name, key.secret)) }));
}

// What is shown of a zone: never a private key
async function status(zoneId) {
    const zone = await zoneService.findZone(zoneId);
    const keys = await keysOf(zone);
    return {
        available: secretKey() !== null,
        enabled: keys.length > 0,
        keys: keys.map((key) => ({
            id: key.id,
            createdAt: key.createdAt,
            keyTag: key.tag,
            algorithm: dnssec.ALGORITHM,
            publicKey: key.dnskey.subarray(4).toString('base64'),
            // the record for the parent zone (or the registrar)
            ds: `${zone.name}. IN DS ${key.dsText}`,
        })),
    };
}

// Switches signing on, or adds the second key of a key change
async function addKey(zoneId, actor) {
    const zone = await zoneService.findZone(zoneId);
    zoneService.assertWritable(zone);
    if (!secretKey()) throw new HttpError(409, 'DNSSEC needs FREYA_DNSSEC_KEY in the environment of the server: 32 bytes in base64 (openssl rand -base64 32)');
    if ((await ZoneKey.countDocuments({ zone: zone._id })) >= MAX_KEYS) throw new HttpError(409, 'A key change is under way: remove the old key first');
    await ZoneKey.create({ zone: zone._id, secret: encrypt(zone.name, dnssec.createKey()) });
    await zoneService.bumpSerial(zone._id);
    logService.addSecurityLogInfoEntry('DNSSEC key created for ', zone.name, ' by ', actor?.username);
    return status(zoneId);
}

// Removes the old key of a key change. The last one is only removed by switching signing off.
async function removeKey(zoneId, keyId, actor) {
    const zone = await zoneService.findZone(zoneId);
    if (!mongoose.isValidObjectId(keyId) || !(await ZoneKey.exists({ _id: keyId, zone: zone._id }))) throw new HttpError(404, 'The zone has no such key');
    if ((await ZoneKey.countDocuments({ zone: zone._id })) < 2) throw new HttpError(409, 'This is the only key of the zone: switch DNSSEC off instead');
    await ZoneKey.deleteOne({ _id: keyId });
    await zoneService.bumpSerial(zone._id);
    logService.addSecurityLogInfoEntry('DNSSEC key removed from ', zone.name, ' by ', actor?.username);
    return status(zoneId);
}

async function disable(zoneId, actor) {
    const zone = await zoneService.findZone(zoneId);
    const { deletedCount } = await ZoneKey.deleteMany({ zone: zone._id });
    if (deletedCount) {
        await zoneService.bumpSerial(zone._id);
        logService.addSecurityLogInfoEntry('DNSSEC switched off for ', zone.name, ' by ', actor?.username);
    }
}

// For the backup (AES-34): the keys as they are stored, encrypted with this server's FREYA_DNSSEC_KEY. Only an export that asks for
// them has them, and only this server's key (or the same one on another server) reads them again.
async function exportKeys() {
    const [zones, keys] = await Promise.all([mongoose.model('Zone').find().select('name').lean(), ZoneKey.find().sort({ createdAt: 1, _id: 1 }).lean()]);
    const names = new Map(zones.map((zone) => [String(zone._id), zone.name]));
    const byZone = new Map();
    for (const key of keys) {
        if (!names.has(String(key.zone))) continue;
        if (!byZone.has(String(key.zone))) byZone.set(String(key.zone), []);
        byZone.get(String(key.zone)).push({ secret: key.secret, createdAt: key.createdAt });
    }
    return [...byZone].map(([id, list]) => ({ zone: names.get(id), keys: list })).sort((a, b) => a.zone.localeCompare(b.zone));
}

// A stored key must be readable here, for this zone, before it is accepted
function assertReadable(zoneName, secret) {
    if (!secretKey()) throw new HttpError(409, 'DNSSEC keys can be imported only when FREYA_DNSSEC_KEY is set');
    try {
        if (typeof secret !== 'string') throw new Error('not text');
        dnssec.loadKey(zoneName, decrypt(zoneName, secret));
    } catch {
        throw new HttpError(400, `A key of ${zoneName} can not be read here: FREYA_DNSSEC_KEY must be the one the export was made with`);
    }
}

// Puts the keys of an export on a zone: what it has is replaced when `replace`. Returns the number of keys written.
async function restoreKeys(zone, keys, { replace = false, dryRun = false } = {}) {
    if (!Array.isArray(keys) || !keys.length || keys.length > MAX_KEYS) throw new HttpError(400, `keys must be a list of one or ${MAX_KEYS}`);
    for (const key of keys) assertReadable(zone.name, dnsDataSecret(key));
    const has = zone._id ? await ZoneKey.countDocuments({ zone: zone._id }) : 0;
    if (has && !replace) return 0;
    if (dryRun) return keys.length;
    if (has) await ZoneKey.deleteMany({ zone: zone._id });
    for (const key of keys) await ZoneKey.create({ zone: zone._id, secret: key.secret, ...(key.createdAt ? { createdAt: new Date(key.createdAt) } : {}) });
    await zoneService.bumpSerial(zone._id);
    return keys.length;
}
const dnsDataSecret = (key) => (key && typeof key === 'object' ? key.secret : undefined);

module.exports = { keysOf, status, addKey, removeKey, disable, exportKeys, restoreKeys };
