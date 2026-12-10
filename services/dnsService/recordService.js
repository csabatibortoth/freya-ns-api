const mongoose = require('mongoose');

const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const DynDnsCredential = require('../../model/mongoDB/dynDnsCredentialModel');
const HttpError = require('../httpError');
const { escapeRegex, parseBoolean, parsePaging, parseSort, findPage } = require('../listQuery');
const logService = require('../logService/logService');
const storage = require('../storageService');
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

// The schedule of a record (AES-42): activeFrom and activeUntil of data, when given. A new time must be in the future (a
// time sent back unchanged is kept); until must be after from. A record with a start still to come is off: it gets a
// start, it is switched off; it is switched on by hand (active: true), the start is cancelled.
function applySchedule(record, data) {
    for (const field of ['activeFrom', 'activeUntil']) {
        if (data[field] === undefined) continue;
        const at = dnsData.parseTime(data[field], field);
        const same = at && record[field] && at.getTime() === record[field].getTime();
        if (at && !same && at.getTime() <= Date.now()) throw dnsData.invalid({ [field]: `${field} must be in the future` });
        if (!same) record[field] = at;
    }
    if (record.activeFrom && record.activeUntil && record.activeUntil <= record.activeFrom) {
        throw dnsData.invalid({ activeUntil: 'activeUntil must be after activeFrom' });
    }
    if (record.activeFrom) {
        if (record.isModified('activeFrom')) record.active = false;
        else if (data.active === true) record.activeFrom = null;
    }
}

// An address RRset that dynamic DNS updates belongs to it: a plan there is refused (and dynamic DNS refuses a name whose
// records have a plan). Both are checked under the zone guard. A move into a zone counts as a record there.
async function assertNotDynDns(records, zone) {
    for (const record of records) {
        if (!zone || !(record.activeFrom || record.activeUntil) || !['A', 'AAAA'].includes(record.type)) continue;
        if (await DynDnsCredential.exists({ zone: zone._id, name: record.name, types: record.type })) {
            throw new HttpError(409, `${record.name} (${record.type}) is updated by dynamic DNS: it can not be switched on or off at a planned time`);
        }
    }
}

// data: { name, type, data, ttl?, active?, activeFrom?, activeUntil? }
// options: { dryRun, zone (one that a dry run would have created), planned }
async function createRecordNow(zoneId, data, actor, options = {}) {
    dnsData.assertOnly(data, ['name', 'type', 'data', 'ttl', 'active', 'activeFrom', 'activeUntil']);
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
    applySchedule(record, data);

    await assertPlacement(record, options.planned);
    await assertNotDynDns([record], zone);
    if (options.dryRun) {
        await record.validate();
        return record;
    }
    await save(record);
    if (zone) await zoneService.bumpSerial(zone._id);
    logService.addInfoLogBasicInfoEntry('DNS record created: ', describe(record), ' by ', actor?.username);
    return record.toJSON();
}

// data: { name?, data?, ttl?, active?, activeFrom?, activeUntil? } - the fields of data that are left out keep their value.
async function updateRecordNow(zoneId, recordId, data, actor, options = {}) {
    if (dnsData.isObject(data) && 'type' in data) {
        throw new HttpError(400, 'The type of a record cannot be changed; delete it and create a new one');
    }
    dnsData.assertOnly(data, ['name', 'data', 'ttl', 'active', 'activeFrom', 'activeUntil']);
    if (!Object.keys(data).length) throw new HttpError(400, 'No fields to update');

    const record = options.doc ?? (await findRecord(zoneId, recordId));
    const zone = options.zone ?? (await loadZone(zoneId));
    zoneService.assertWritable(zone);

    if (data.name !== undefined) record.name = parseName(data.name, zone);
    if (data.ttl !== undefined) record.ttl = dnsData.parseTtl(data.ttl);
    if (data.active !== undefined) record.active = dnsData.parseActive(data.active);
    applySchedule(record, data);
    if (data.data !== undefined) {
        if (!dnsData.isObject(data.data)) throw dnsData.invalid({ data: 'data must be an object' });
        record.data = dnsData.parseRecordData(record.type, { ...record.data, ...data.data });
    }

    if (record.isModified('name')) await assertPlacement(record, options.planned);
    await assertNotDynDns([record], zone);
    if (options.dryRun) {
        await record.validate();
        return record;
    }
    await save(record);
    if (zone) await zoneService.bumpSerial(zone._id);
    logService.addInfoLogBasicInfoEntry('DNS record updated: ', describe(record), ' by ', actor?.username);
    return record.toJSON();
}

async function deleteRecordNow(zoneId, recordId, actor) {
    const record = await findRecord(zoneId, recordId);
    zoneService.assertWritable(await loadZone(zoneId));
    await record.deleteOne();
    if (record.zone) await zoneService.bumpSerial(record.zone);
    logService.addInfoLogBasicInfoEntry('DNS record deleted: ', describe(record), ' by ', actor?.username);
    // what was deleted, for the audit trail (AES-22): its name only
    return { name: `${record.name} (${record.type})` };
}

// Bulk work on the selected records of one zone, or of the standalone records (AES-40).
const BULK_ACTIONS = ['ttl', 'enable', 'disable', 'delete', 'move'];
const MAX_BULK = 500;
const NAMES_SHOWN = 20;
const inside = (name, zoneName) => name === zoneName || name.endsWith(`.${zoneName}`);

// data: { ids, action, ttl? (action ttl; null: no TTL of its own), zone? (action move: the id of the target zone),
//         dryRun? }
// options.rightsOn(zoneId): 'none', 'read' or 'edit', what the caller may do in the target zone of a move (the route
// checks the source zone); left out: 'edit'.
// Every check runs before anything is written: one missing record, a name outside the target zone or a record that
// is already there refuses the whole request. Then one write, and the serial of each changed zone is raised once.
// Returns { action, count, names (at most NAMES_SHOWN), zone? (target name), dryRun? }.
async function bulkRecordsNow(zoneId, data, actor, options = {}) {
    dnsData.assertOnly(data, ['ids', 'action', 'ttl', 'zone', 'dryRun']);
    if (!BULK_ACTIONS.includes(data.action)) throw dnsData.invalid({ action: `action must be one of: ${BULK_ACTIONS.join(', ')}` });
    const ids = data.ids;
    if (!Array.isArray(ids) || !ids.length || ids.length > MAX_BULK) {
        throw dnsData.invalid({ ids: `ids must be a list of 1 to ${MAX_BULK} record ids` });
    }
    if (ids.some((id) => typeof id !== 'string' || !mongoose.isValidObjectId(id)) || new Set(ids).size !== ids.length) {
        throw dnsData.invalid({ ids: 'ids must be record ids, each once' });
    }
    if (data.dryRun !== undefined && typeof data.dryRun !== 'boolean') throw dnsData.invalid({ dryRun: 'dryRun must be true or false' });

    const standalone = isStandalone(zoneId);
    if (!standalone && !mongoose.isValidObjectId(zoneId)) throw new HttpError(404, 'Zone not found');
    const zone = await loadZone(zoneId);
    zoneService.assertWritable(zone);
    const filter = { _id: { $in: ids }, zone: zone ? zone._id : null, transient: { $ne: true } };
    const records = await Record.find(filter).lean();
    if (records.length !== ids.length) {
        throw new HttpError(404, `${ids.length - records.length} of the ${ids.length} records were not found here; nothing was changed`);
    }

    let set = null;
    let target = null;
    if (data.action === 'ttl') {
        if (!('ttl' in data)) throw dnsData.invalid({ ttl: 'ttl is required (null: the TTL of the zone)' });
        set = { ttl: dnsData.parseTtl(data.ttl) };
    } else if (data.action === 'enable' || data.action === 'disable') {
        // switched on by hand: a start still to come is cancelled, as for one record (AES-42); off keeps the plan
        set = data.action === 'enable' ? { active: true, activeFrom: null } : { active: false };
    } else if (data.action === 'move') {
        target = typeof data.zone === 'string' && mongoose.isValidObjectId(data.zone) ? await Zone.findById(data.zone) : null;
        const rights = target ? (options.rightsOn ? options.rightsOn(String(target._id)) : 'edit') : 'none';
        // a zone the caller may not see is "not found", as in the routes
        if (rights === 'none') throw new HttpError(404, 'Target zone not found');
        if (rights !== 'edit') throw new HttpError(403, 'You are not allowed to change the target zone');
        if (zone && String(target._id) === String(zone._id)) throw dnsData.invalid({ zone: 'The records are already in this zone' });
        zoneService.assertWritable(target);
        const outside = records.filter((record) => !inside(record.name, target.name));
        if (outside.length) {
            throw dnsData.invalid({ zone: `Not inside ${target.name}: ${outside.slice(0, NAMES_SHOWN).map((r) => r.name).join(', ')}` });
        }
        const there = await Record.find({ zone: target._id, name: { $in: [...new Set(records.map((r) => r.name))] } }).lean();
        const key = (r) => `${r.name} ${r.type} ${JSON.stringify(r.data)}`;
        const existing = new Set(there.map(key));
        const clashes = records.filter((record) => existing.has(key(record)));
        if (clashes.length) {
            throw new HttpError(409, `Already in ${target.name}: ${clashes.slice(0, NAMES_SHOWN).map(describe).join(', ')}; nothing was moved`);
        }
        await assertNotDynDns(records, target);
        set = { zone: target._id };
    }

    const result = {
        action: data.action,
        count: records.length,
        names: records.slice(0, NAMES_SHOWN).map(describe),
        ...(target ? { zone: target.name } : {}),
    };
    if (data.dryRun) return { ...result, dryRun: true };

    if (data.action === 'delete') await Record.deleteMany(filter);
    else await Record.updateMany(filter, { $set: set });
    if (zone) await zoneService.bumpSerial(zone._id);
    if (target) await zoneService.bumpSerial(target._id);
    logService.addInfoLogBasicInfoEntry('DNS records, bulk ', data.action, ': ', records.length, ' in ', zone ? zone.name : 'the standalone records',
        target ? ` to ${target.name}` : '', ' by ', actor?.username);
    return result;
}

// The writers below change the records of a zone as one change, under the zone guard (AES-38, storageService): on a
// replica set in a transaction that claims the zone first, so the checks and the serial see no other writer. A dry run
// writes nothing and runs as it is.
const guarded = (zoneIds, dryRun, fn) => (dryRun ? fn() : storage.zoneWrite(zoneIds, fn));

const createRecord = (zoneId, data, actor, options = {}) =>
    guarded([options.zone?._id ?? zoneId], options.dryRun, () => createRecordNow(zoneId, data, actor, options));
const updateRecord = (zoneId, recordId, data, actor, options = {}) =>
    guarded([options.zone?._id ?? zoneId], options.dryRun, () => updateRecordNow(zoneId, recordId, data, actor, options));
const deleteRecord = (zoneId, recordId, actor) => guarded([zoneId], false, () => deleteRecordNow(zoneId, recordId, actor));
// a move changes the target zone too
const bulkRecords = (zoneId, data, actor, options = {}) =>
    guarded([zoneId, dnsData.isObject(data) && typeof data.zone === 'string' ? data.zone : null], data?.dryRun === true,
        () => bulkRecordsNow(zoneId, data, actor, options));

module.exports = {
    listRecords,
    getRecord,
    createRecord,
    updateRecord,
    deleteRecord,
    bulkRecords,
    BULK_ACTIONS,
    MAX_BULK,
};
