// The schedule of records (AES-42): a record with activeFrom is switched on at that time, one with activeUntil off.
// Every minute the records that are due are changed zone by zone, as any change of a zone: under the zone guard (one
// transaction on a replica set), with the serial raised once, so the name server and the secondaries follow. The time
// is cleared when it is done, so a run that comes late (the server was down) does it then, and does it once.
//
// Each switch is a conditional write: it is done only while the record still has the time that was read, so an editor
// (or another run) that moved or cancelled the time meanwhile wins, also where there is no transaction (a standalone
// MongoDB, the standalone records). Only the switches that were done count (serial, audit, log). A zone that fails is
// logged and left for the next run; the others go on. One run does at most MAX_PER_RUN records, the ends first (they
// take something off the air), the oldest first: a backlog is worked off over the next runs.
const cron = require('node-cron');

const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const storage = require('../storageService');
const zoneService = require('../dnsService/zoneService');
const auditService = require('../auditService/auditService');
const logService = require('../logService/logService');

const MAX_PER_RUN = 500;
const label = (record) => `${record.name} (${record.type})`;

/**
 * One record as it was read ({ _id, name, type, activeFrom, activeUntil }): its due switches, each only while the
 * record still has that time. Returns { on, off } (booleans: done). From comes before until: both due ends off.
 */
async function applyRecord(seen, now) {
    const done = { on: false, off: false };
    if (seen.activeFrom && seen.activeFrom <= now) {
        done.on = (await Record.updateOne({ _id: seen._id, activeFrom: seen.activeFrom }, { $set: { active: true, activeFrom: null } })).modifiedCount === 1;
    }
    if (seen.activeUntil && seen.activeUntil <= now) {
        done.off = (await Record.updateOne({ _id: seen._id, activeUntil: seen.activeUntil }, { $set: { active: false, activeUntil: null } })).modifiedCount === 1;
    }
    return done;
}

// The due records of one zone (or of the standalone records, zone null), read again under the zone guard: { on, off } names
async function applyZone(zone, ids, now) {
    const records = await Record.find({ _id: { $in: ids }, zone }).select('name type activeFrom activeUntil').lean();
    const done = { on: [], off: [] };
    for (const record of records) {
        const switched = await applyRecord(record, now);
        if (switched.on) done.on.push(label(record));
        if (switched.off) done.off.push(label(record));
    }
    if (zone && (done.on.length || done.off.length)) await zoneService.bumpSerial(zone);
    return done;
}

// The records due at `now`, at most MAX_PER_RUN: the ends first, the oldest first; grouped by zone, in that order
async function dueByZone(now) {
    const ends = await Record.find({ activeUntil: { $lte: now } }).sort({ activeUntil: 1 }).limit(MAX_PER_RUN).select('zone').lean();
    const starts = ends.length < MAX_PER_RUN
        ? await Record.find({ activeFrom: { $lte: now } }).sort({ activeFrom: 1 }).limit(MAX_PER_RUN - ends.length).select('zone').lean()
        : [];
    const zones = new Map(); // zone id (or '') -> { zone, ids }
    for (const record of [...ends, ...starts]) {
        const key = record.zone ? String(record.zone) : '';
        if (!zones.has(key)) zones.set(key, { zone: record.zone ?? null, ids: [] });
        zones.get(key).ids.push(record._id);
    }
    return [...zones.values()];
}

/** Does what is due at `now`; returns { count, failed } (records switched, zones that failed and wait for the next run) */
async function applyDue(now = new Date()) {
    let count = 0;
    let failed = 0;
    for (const { zone, ids } of await dueByZone(now)) {
        try {
            const name = zone ? (await Zone.findById(zone).select('name').lean())?.name ?? String(zone) : 'standalone records';
            const done = await auditService.run('record.schedule',
                { target: { kind: 'zone', id: zone ? String(zone) : null, name }, details: { trigger: 'schedule' } },
                () => storage.zoneWrite([zone], () => applyZone(zone, [...new Set(ids.map(String))], now)),
                { details: (result) => ({ on: result.on.length, off: result.off.length }) });
            count += done.on.length + done.off.length;
            if (done.on.length) logService.addInfoLogBasicInfoEntry('DNS records switched on as planned: ', done.on.join(', '));
            if (done.off.length) logService.addInfoLogBasicInfoEntry('DNS records switched off as planned: ', done.off.join(', '));
        } catch (err) {
            failed++;
            logService.addErrorLogErrorEntry('Record schedule: the records of ', zone ? String(zone) : 'the standalone records', ' are left for the next run: ', err.message);
        }
    }
    return { count, failed };
}

// Every minute; a run that is still busy is not started twice
function startSchedule() {
    let running = false;
    return cron.schedule('* * * * *', async () => {
        if (running) return;
        running = true;
        try {
            await applyDue();
        } catch (err) {
            logService.addErrorLogErrorEntry('Record schedule: ', err.message);
        } finally {
            running = false;
        }
    });
}

module.exports = { applyDue, applyRecord, startSchedule, MAX_PER_RUN };
