const mongoose = require('mongoose');

const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const HttpError = require('../httpError');
const { escapeRegex, parseBoolean, parsePaging, parseSort, findPage } = require('../listQuery');
const logService = require('../logService/logService');
const dnsData = require('./dnsData');
const zoneService = require('./zoneService');

const SORTABLE = new Set(['name', 'type', 'ttl', 'active', 'createdAt', 'updatedAt']);

const notFound = () => new HttpError(404, 'Record not found');
const describe = (record) => `${record.type} ${record.name}`;

// Every function below takes the id of a zone, or null for the standalone records: those that belong to no zone.
const isStandalone = (zoneId) => zoneId === null || zoneId === undefined;
const loadZone = (zoneId) => (isStandalone(zoneId) ? null : zoneService.findZone(zoneId));

// The owner of a record: inside its zone, or any fully qualified name for a standalone record.
const parseName = (value, zone) =>
    (zone ? dnsData.parseOwnerName(value, zone.name) : dnsData.parseDomainName(value, { wildcard: true }));

async function findRecord(zoneId, recordId) {
    const standalone = isStandalone(zoneId);
    if ((!standalone && !mongoose.isValidObjectId(zoneId)) || !mongoose.isValidObjectId(recordId)) throw notFound();
    const record = await Record.findOne({ _id: recordId, zone: standalone ? null : zoneId });
    if (!record) throw notFound();
    return record;
}

// A CNAME record must be the only record of its name, and the name of a zone always has a SOA record.
// Names are fully qualified, so this holds across the zones and the standalone records.
// planned: { records, zones } that a dry run would have added by now
async function assertPlacement(record, planned) {
    const others = { name: record.name, _id: { $ne: record._id } };
    const there = planned?.records.filter((other) => other.name === record.name && other.id !== record.id) ?? [];

    if (record.type !== 'CNAME') {
        if (there.some((other) => other.type === 'CNAME') || (await Record.exists({ ...others, type: 'CNAME' }))) {
            throw new HttpError(409, `${record.name} is a CNAME, and cannot have other records`);
        }
        return;
    }
    if (planned?.zones.has(record.name) || (await Zone.exists({ name: record.name }))) {
        throw dnsData.invalid({ name: 'A CNAME record cannot be placed at the name of a zone' });
    }
    if (there.length || (await Record.exists(others))) {
        throw new HttpError(409, `${record.name} already has records, and cannot be a CNAME as well`);
    }
}

async function save(record) {
    try {
        await record.save();
    } catch (err) {
        if (err.code === 11000) throw new HttpError(409, 'An identical record already exists');
        throw err;
    }
}

// query: { page, limit, type, name, q, active, sort } - sort is a field name, prefixed with "-" for descending.
async function listRecords(zoneId, query = {}) {
    const zone = await loadZone(zoneId);

    const filter = { zone: zone ? zone._id : null, transient: { $ne: true } };
    if (query.type !== undefined) filter.type = dnsData.parseType(query.type);
    if (query.name !== undefined) filter.name = parseName(query.name, zone);
    if (query.active !== undefined) filter.active = parseBoolean(query.active, 'active');
    if (typeof query.q === 'string' && query.q.trim()) {
        const pattern = new RegExp(escapeRegex(query.q.trim()), 'i');
        filter.$or = [{ name: pattern }, { 'data.target': pattern }, { 'data.exchange': pattern }];
    }

    return findPage(Record, filter, parsePaging(query), parseSort(query, SORTABLE, 'name'), Record.toPublic);
}

async function getRecord(zoneId, recordId) {
    return (await findRecord(zoneId, recordId)).toJSON();
}

// data: { name, type, data, ttl?, active? }
// options: { dryRun, zone (one that a dry run would have created), planned }
async function createRecord(zoneId, data, actor, options = {}) {
    dnsData.assertOnly(data, ['name', 'type', 'data', 'ttl', 'active']);
    const zone = options.zone ?? (await loadZone(zoneId));
    zoneService.assertWritable(zone);

    const type = dnsData.parseType(data.type);
    const record = new Record({
        zone: zone ? zone._id : null,
        name: parseName(data.name, zone),
        type,
        ttl: dnsData.parseTtl(data.ttl),
        data: dnsData.parseRecordData(type, data.data),
    });
    if (data.active !== undefined) record.active = dnsData.parseActive(data.active);

    await assertPlacement(record, options.planned);
    if (options.dryRun) {
        await record.validate();
        return record;
    }
    await save(record);
    if (zone) await zoneService.bumpSerial(zone._id);
    logService.addInfoLogBasicInfoEntry('DNS record created: ', describe(record), ' by ', actor?.username);
    return record.toJSON();
}

// data: { name?, data?, ttl?, active? } - the fields of data that are left out keep their value.
async function updateRecord(zoneId, recordId, data, actor, options = {}) {
    if (dnsData.isObject(data) && 'type' in data) {
        throw new HttpError(400, 'The type of a record cannot be changed; delete it and create a new one');
    }
    dnsData.assertOnly(data, ['name', 'data', 'ttl', 'active']);
    if (!Object.keys(data).length) throw new HttpError(400, 'No fields to update');

    const record = options.doc ?? (await findRecord(zoneId, recordId));
    const zone = options.zone ?? (await loadZone(zoneId));
    zoneService.assertWritable(zone);

    if (data.name !== undefined) record.name = parseName(data.name, zone);
    if (data.ttl !== undefined) record.ttl = dnsData.parseTtl(data.ttl);
    if (data.active !== undefined) record.active = dnsData.parseActive(data.active);
    if (data.data !== undefined) {
        if (!dnsData.isObject(data.data)) throw dnsData.invalid({ data: 'data must be an object' });
        record.data = dnsData.parseRecordData(record.type, { ...record.data, ...data.data });
    }

    if (record.isModified('name')) await assertPlacement(record, options.planned);
    if (options.dryRun) {
        await record.validate();
        return record;
    }
    await save(record);
    if (zone) await zoneService.bumpSerial(zone._id);
    logService.addInfoLogBasicInfoEntry('DNS record updated: ', describe(record), ' by ', actor?.username);
    return record.toJSON();
}

async function deleteRecord(zoneId, recordId, actor) {
    const record = await findRecord(zoneId, recordId);
    zoneService.assertWritable(await loadZone(zoneId));
    await record.deleteOne();
    if (record.zone) await zoneService.bumpSerial(record.zone);
    logService.addInfoLogBasicInfoEntry('DNS record deleted: ', describe(record), ' by ', actor?.username);
    // what was deleted, for the audit trail (AES-22): its name only
    return { name: `${record.name} (${record.type})` };
}

module.exports = {
    listRecords,
    getRecord,
    createRecord,
    updateRecord,
    deleteRecord,
};
