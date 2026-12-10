const mongoose = require('mongoose');

const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const ZoneKey = require('../../model/mongoDB/zoneKeyModel');
const DynDnsCredential = require('../../model/mongoDB/dynDnsCredentialModel');
const HttpError = require('../httpError');
const { escapeRegex, parseBoolean, parsePaging, parseSort, findPage } = require('../listQuery');
const logService = require('../logService/logService');
const dnsData = require('./dnsData');
const reverse = require('./reverse');
const storage = require('../storageService');

const SORTABLE = new Set(['name', 'active', 'ttl', 'createdAt', 'updatedAt']);
const MAX_SERIAL = 0xffffffff;

const notFound = () => new HttpError(404, 'Zone not found');

// The customary serial of a zone: the date followed by a two digit counter, e.g. 2026111200.
const dateSerial = () => Number(new Date().toISOString().slice(0, 10).replaceAll('-', '')) * 100;

async function findZone(id) {
    if (!mongoose.isValidObjectId(id)) throw notFound();
    const zone = await Zone.findById(id);
    if (!zone) throw notFound();
    return zone;
}

// Raises the serial of the zone, which is how secondaries learn that it changed. Returns the zone.
// A copy of the zone of another name server (a DNS secondary zone) is changed only by its zone transfers (AES-28)
function assertWritable(zone) {
    if (zone?.secondary) {
        throw new HttpError(409, `${zone.name} is a copy of the zone of the name server ${zone.secondary.primary}: change it there`);
    }
}

async function bumpSerial(zoneId) {
    const next = { $max: [{ $add: ['$soa.serial', 1] }, dateSerial()] };
    const zone = await Zone.findOneAndUpdate(
        { _id: zoneId },
        [{ $set: { 'soa.serial': { $cond: [{ $gt: [next, MAX_SERIAL] }, 1, next] }, updatedAt: '$$NOW' } }],
        { returnDocument: 'after', updatePipeline: true, timestamps: false }
    ).lean();
    return zone && Zone.toPublic(zone);
}

// query: { page, limit, q, active, sort } - sort is a field name, prefixed with "-" for descending.
// user: only the zones they may read are listed (AES-21); without a user, all of them
async function listZones(query = {}, user) {
    const filter = {};
    const readable = user ? require('../authService/access').readableZones(user) : null;
    if (readable) filter._id = { $in: readable };
    if (query.active !== undefined) filter.active = parseBoolean(query.active, 'active');
    if (typeof query.q === 'string' && query.q.trim()) filter.name = new RegExp(escapeRegex(query.q.trim()), 'i');

    return findPage(Zone, filter, parsePaging(query), parseSort(query, SORTABLE, 'name'), Zone.toPublic);
}

async function getZone(id) {
    return (await findZone(id)).toJSON();
}

// data: { name, soa: { host, admin?, serial?, refresh?, retry?, expire?, ttl? }, ttl?, active? }
// options.dryRun (here and in updateZone): every check, no write; the document is answered (the import's dry run, AES-5)
async function createZone(data, actor, options = {}) {
    dnsData.assertOnly(data, ['name', 'soa', 'ttl', 'active']);

    const name = dnsData.parseZoneName(data.name);
    const zone = new Zone({
        name,
        soa: dnsData.parseSoa({
            admin: `hostmaster.${name}`,
            serial: dateSerial(),
            ...(dnsData.isObject(data.soa) ? data.soa : { host: undefined }),
        }),
    });
    if (data.ttl != null) zone.ttl = dnsData.parseTtl(data.ttl);
    if (data.active !== undefined) zone.active = dnsData.parseActive(data.active);

    // The name of a zone has a SOA record, so it can not be a CNAME (AES-31): the other direction of the check of a record.
    // Required here: recordModel is only needed for this.
    const Record = require('../../model/mongoDB/recordModel');
    if (options.planned?.records.some((record) => record.name === name && record.type === 'CNAME') || (await Record.exists({ name, type: 'CNAME' }))) {
        throw new HttpError(409, `${name} is a CNAME, and cannot be a zone as well`);
    }

    if (options.dryRun) {
        await zone.validate();
        return zone;
    }
    await zone.save();
    logService.addInfoLogBasicInfoEntry('DNS zone created: ', zone.name, ' by ', actor?.username);
    return zone.toJSON();
}

// A reverse zone from a network (AES-39): data: { cidr, soa?, ttl?, active? }; the name is made from the CIDR.
async function createReverseZone(data, actor) {
    dnsData.assertOnly(data, ['cidr', 'soa', 'ttl', 'active']);
    const { cidr, ...rest } = data;
    return createZone({ ...rest, name: reverse.zoneNameForCidr(cidr) }, actor);
}

// data: { soa?, ttl?, active? } - the fields of soa that are left out keep their value.
async function updateZoneNow(id, data, actor, options = {}) {
    if (dnsData.isObject(data) && 'name' in data) {
        throw new HttpError(400, 'A zone cannot be renamed; create a new zone instead');
    }
    dnsData.assertOnly(data, ['soa', 'ttl', 'active']);
    if (!Object.keys(data).length) throw new HttpError(400, 'No fields to update');

    const zone = options.doc ?? (await findZone(id));
    assertWritable(zone);
    if (data.soa !== undefined) {
        if (!dnsData.isObject(data.soa)) throw dnsData.invalid({ soa: 'soa must be an object' });
        zone.soa = dnsData.parseSoa({ ...zone.toObject().soa, ...data.soa });
    }
    if (data.ttl != null) zone.ttl = dnsData.parseTtl(data.ttl);
    if (data.active !== undefined) zone.active = dnsData.parseActive(data.active);
    if (options.dryRun) {
        await zone.validate();
        return zone;
    }
    await zone.save();
    logService.addInfoLogBasicInfoEntry('DNS zone updated: ', zone.name, ' by ', actor?.username);

    // A serial that is set by hand is kept as it is.
    return data.soa?.serial === undefined ? bumpSerial(zone._id) : zone.toJSON();
}

// Deletes the zone together with all of its records.
async function deleteZoneNow(id, actor) {
    const zone = await findZone(id);
    if (zone.secondary) {
        throw new HttpError(409, `${zone.name} is a copy of the zone of the name server ${zone.secondary.primary}: remove it from the secondary zones in the settings`);
    }
    const { deletedCount } = await Record.deleteMany({ zone: zone._id });
    await ZoneKey.deleteOne({ zone: zone._id });
    // its dynamic DNS credentials go with it, in the same change (AES-38)
    await DynDnsCredential.deleteMany({ zone: zone._id });
    await zone.deleteOne();
    logService.addInfoLogBasicInfoEntry(
        'DNS zone deleted: ', zone.name, ' with ', deletedCount, ' record(s) by ', actor?.username
    );
    // what was deleted, for the audit trail (AES-22): its name only
    return { name: zone.name };
}

// Under the zone guard (AES-38, storageService), like the writers of records
const updateZone = (id, data, actor, options = {}) => (options.dryRun ? updateZoneNow(id, data, actor, options) : storage.zoneWrite([id], () => updateZoneNow(id, data, actor, options)));
const deleteZone = (id, actor) => storage.zoneWrite([id], () => deleteZoneNow(id, actor));

module.exports = {
    createReverseZone,
    findZone,
    assertWritable,
    bumpSerial,
    listZones,
    getZone,
    createZone,
    updateZone,
    deleteZone,
};
