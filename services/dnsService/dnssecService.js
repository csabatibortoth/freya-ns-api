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
    const stored = (await ZoneKey.findOne({ zone: zone._id }).lean())?.keys ?? [];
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

// Every change of the key set of a zone is ONE write to ONE document, with its condition in the filter: two requests at
// the same time can not both pass a check that only one of them may pass, and a change that fails writes nothing (review
// of AES-34). The serial is raised after it: it only tells the secondaries, which a signed zone has none.
const duplicate = (err) => err?.code === 11000;

// Switches signing on, or adds the second key of a key change
async function addKey(zoneId, actor) {
    const zone = await zoneService.findZone(zoneId);
    zoneService.assertWritable(zone);
    if (!secretKey()) throw new HttpError(409, 'DNSSEC needs FREYA_DNSSEC_KEY in the environment of the server: 32 bytes in base64 (openssl rand -base64 32)');
    const key = { secret: encrypt(zone.name, dnssec.createKey()), createdAt: new Date() };
    const underway = new HttpError(409, 'A key change is under way: remove the old key first');
    await ZoneKey.init(); // the unique index of the zone is what refuses a third key
    try {
        // the second key: only to a set that has one; the first: the upsert makes the document. A set of two matches neither
        // (the upsert then meets the unique index of the zone)
        const added = await ZoneKey.updateOne({ zone: zone._id, [`keys.${MAX_KEYS - 1}`]: { $exists: false } }, { $push: { keys: key } }, { upsert: true });
        if (!added.matchedCount && !added.upsertedCount) throw underway;
    } catch (err) {
        throw duplicate(err) ? underway : err;
    }
    await zoneService.bumpSerial(zone._id);
    logService.addSecurityLogInfoEntry('DNSSEC key created for ', zone.name, ' by ', actor?.username);
    return status(zoneId);
}

// Removes the old key of a key change. The last one is only removed by switching signing off.
async function removeKey(zoneId, keyId, actor) {
    const zone = await zoneService.findZone(zoneId);
    if (!mongoose.isValidObjectId(keyId) || !(await ZoneKey.exists({ zone: zone._id, 'keys._id': keyId }))) throw new HttpError(404, 'The zone has no such key');
    // only from a set of two: the condition is in the write, so two removals at once leave one key, not none
    const removed = await ZoneKey.updateOne({ zone: zone._id, 'keys._id': keyId, 'keys.1': { $exists: true } }, { $pull: { keys: { _id: keyId } } });
    if (!removed.modifiedCount) throw new HttpError(409, 'This is the only key of the zone: switch DNSSEC off instead');
    await zoneService.bumpSerial(zone._id);
    logService.addSecurityLogInfoEntry('DNSSEC key removed from ', zone.name, ' by ', actor?.username);
    return status(zoneId);
}

async function disable(zoneId, actor) {
    const zone = await zoneService.findZone(zoneId);
    const { deletedCount } = await ZoneKey.deleteOne({ zone: zone._id });
    if (deletedCount) {
        await zoneService.bumpSerial(zone._id);
        logService.addSecurityLogInfoEntry('DNSSEC switched off for ', zone.name, ' by ', actor?.username);
    }
}

// For the backup (AES-34): the keys as they are stored, encrypted with this server's FREYA_DNSSEC_KEY. Only an export that asks for
// them has them, and only this server's key (or the same one on another server) reads them again.
async function exportKeys() {
    const [zones, sets] = await Promise.all([mongoose.model('Zone').find().select('name').lean(), ZoneKey.find().lean()]);
    const names = new Map(zones.map((zone) => [String(zone._id), zone.name]));
    return sets
        .filter((set) => names.has(String(set.zone)))
        .map((set) => ({ zone: names.get(String(set.zone)), keys: set.keys.map((key) => ({ secret: key.secret, createdAt: key.createdAt })) }))
        .sort((a, b) => a.zone.localeCompare(b.zone));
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
// Every key is checked before anything is written, and the set is written in one operation: a key that can not be read, or
// a failure of the database, leaves the set the zone had (review of AES-34).
async function restoreKeys(zone, keys, { replace = false, dryRun = false } = {}) {
    if (!Array.isArray(keys) || !keys.length || keys.length > MAX_KEYS) throw new HttpError(400, `keys must be a list of one or ${MAX_KEYS}`);
    for (const key of keys) assertReadable(zone.name, dnsDataSecret(key));
    const has = zone._id ? await ZoneKey.exists({ zone: zone._id }) : false;
    if (has && !replace) return 0;
    if (dryRun) return keys.length;
    await ZoneKey.init();
    const set = keys.map((key) => ({ secret: key.secret, createdAt: key.createdAt ? new Date(key.createdAt) : new Date() }));
    if (replace) {
        await ZoneKey.updateOne({ zone: zone._id }, { $set: { keys: set } }, { upsert: true });
    } else {
        // only when the zone still has none: a set made in the meantime is kept
        const written = await ZoneKey.updateOne({ zone: zone._id }, { $setOnInsert: { keys: set } }, { upsert: true });
        if (!written.upsertedCount) return 0;
    }
    await zoneService.bumpSerial(zone._id);
    return keys.length;
}
const dnsDataSecret = (key) => (key && typeof key === 'object' ? key.secret : undefined);

module.exports = { keysOf, status, addKey, removeKey, disable, exportKeys, restoreKeys };
