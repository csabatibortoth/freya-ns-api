// The schedule of records (AES-42): a record with activeFrom is switched on at that time, one with activeUntil off.
// Every minute the records that are due are changed zone by zone, as any change of a zone: under the zone guard (one
// transaction on a replica set), with the serial raised once, so the name server and the secondaries follow. The time
// is cleared when it is done, so a run that comes late (the server was down) does it then, and does it once.
//
// Each switch is a conditional write: it is done only while the record still has the time that was read, and is still in
// the zone that is being worked on, so an editor (or another run) that moved or cancelled the time, or moved the record
// to another zone, wins, also where there is no transaction (a standalone MongoDB, the standalone records); a moved record
// is done by a later run, in its new zone. Three steps, in this order, so the change is always published after it is
// made, also without a transaction (a standalone MongoDB): 1. the records get their new state (their times stay);
// 2. the serial of the zone is raised; 3. the times are cleared. A name server that reads the zone between 1 and 2 sees
// the old serial and reads it again after 2; a failure in 2 or 3 leaves the times, so a later run does 1 (again, the
// same state), 2 and 3. Only the switches whose time was cleared count (audit, log).
//
// Fair work: one run takes at most MAX_ZONES zones, those due the longest first, and at most PER_ZONE records of each
// (the ends first: they take something off the air). A zone that failed is logged, left for later and put after the
// others in the next runs, so a zone that keeps failing can not hold up the rest.
const cron = require('node-cron');

const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const storage = require('../storageService');
const zoneService = require('../dnsService/zoneService');
const auditService = require('../auditService/auditService');
const logService = require('../logService/logService');

const MAX_ZONES = 20;
const PER_ZONE = 50;
const label = (record) => `${record.name} (${record.type})`;
const failed = new Set(); // zones (id, or '' for the standalone records) whose last run failed

// The condition of a record as it was read: still in that zone, still with the due times that were read
function readAs(seen, now) {
    const due = { from: Boolean(seen.activeFrom && seen.activeFrom <= now), until: Boolean(seen.activeUntil && seen.activeUntil <= now) };
    const filter = { _id: seen._id, zone: seen.zone ?? null };
    if (due.from) filter.activeFrom = seen.activeFrom;
    if (due.until) filter.activeUntil = seen.activeUntil;
    return { due, filter };
}

/** Step 1 for one record as read ({ _id, zone, activeFrom, activeUntil }): its new state, the times kept. Returns true when it still matched. */
async function switchRecord(seen, now) {
    const { due, filter } = readAs(seen, now);
    if (!due.from && !due.until) return false;
    // from before until: both due end off
    return (await Record.updateOne(filter, { $set: { active: !due.until } })).matchedCount === 1;
}

/** Step 3: the due times cleared, while they are still those that were read. Returns { on, off } (booleans: done). */
async function clearTimes(seen, now) {
    const { due, filter } = readAs(seen, now);
    const clear = { ...(due.from ? { activeFrom: null } : {}), ...(due.until ? { activeUntil: null } : {}) };
    const done = (await Record.updateOne(filter, { $set: clear })).modifiedCount === 1;
    return { on: done && due.from, off: done && due.until };
}

/** Steps 1 and 3 for one record, for a record without a zone (no serial): { on, off } */
async function applyRecord(seen, now) {
    if (!(await switchRecord(seen, now))) return { on: false, off: false };
    return clearTimes(seen, now);
}

// The due records of one zone (null: the standalone records), read under the zone guard, the ends first: { on, off } names
async function applyZone(zone, now) {
    const fields = 'zone name type activeFrom activeUntil';
    const ends = await Record.find({ zone, activeUntil: { $lte: now } }).sort({ activeUntil: 1 }).limit(PER_ZONE).select(fields).lean();
    const starts = ends.length < PER_ZONE
        ? await Record.find({ zone, activeFrom: { $lte: now }, _id: { $nin: ends.map((record) => record._id) } }).sort({ activeFrom: 1 }).limit(PER_ZONE - ends.length).select(fields).lean()
        : [];
    const switched = [];
    for (const record of [...ends, ...starts]) if (await switchRecord(record, now)) switched.push(record);
    const done = { on: [], off: [] };
    if (!switched.length) return done;
    if (zone) await zoneService.bumpSerial(zone);
    for (const record of switched) {
        const cleared = await clearTimes(record, now);
        if (cleared.on) done.on.push(label(record));
        if (cleared.off) done.off.push(label(record));
    }
    return done;
}

// The zones with something due at `now`, at most MAX_ZONES: those that did not fail first, then the ones due the longest
async function dueZones(now) {
    const firsts = await Record.aggregate([
        { $match: { $or: [{ activeUntil: { $lte: now } }, { activeFrom: { $lte: now } }] } },
        { $group: { _id: '$zone', end: { $min: '$activeUntil' }, start: { $min: '$activeFrom' } } },
    ]);
    const key = (zone) => (zone ? String(zone) : '');
    const first = (item) => Math.min(...[item.end, item.start].filter((at) => at && at <= now).map((at) => at.getTime()));
    return firsts
        .sort((a, b) => (failed.has(key(a._id)) - failed.has(key(b._id))) || first(a) - first(b))
        .slice(0, MAX_ZONES)
        .map((item) => item._id ?? null);
}

/** Does what is due at `now`; returns { count, failed } (records switched, zones that failed and wait for a later run) */
async function applyDue(now = new Date()) {
    let count = 0;
    let failures = 0;
    for (const zone of await dueZones(now)) {
        const zoneKey = zone ? String(zone) : '';
        try {
            const name = zone ? (await Zone.findById(zone).select('name').lean())?.name ?? zoneKey : 'standalone records';
            const done = await auditService.run('record.schedule',
                { target: { kind: 'zone', id: zone ? zoneKey : null, name }, details: { trigger: 'schedule' } },
                () => storage.zoneWrite([zone], () => applyZone(zone, now)),
                { details: (result) => ({ on: result.on.length, off: result.off.length }) });
            failed.delete(zoneKey);
            count += done.on.length + done.off.length;
            if (done.on.length) logService.addInfoLogBasicInfoEntry('DNS records switched on as planned: ', done.on.join(', '));
            if (done.off.length) logService.addInfoLogBasicInfoEntry('DNS records switched off as planned: ', done.off.join(', '));
        } catch (err) {
            failures++;
            failed.add(zoneKey);
            logService.addErrorLogErrorEntry('Record schedule: the records of ', zone ? zoneKey : 'the standalone records', ' are left for a later run: ', err.message);
        }
    }
    return { count, failed: failures };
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

module.exports = { applyDue, applyRecord, startSchedule, MAX_ZONES, PER_ZONE };
