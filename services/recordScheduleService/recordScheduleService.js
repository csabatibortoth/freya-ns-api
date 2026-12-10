// The schedule of records (AES-42): a record with activeFrom is switched on at that time, one with activeUntil off.
// Every minute the records that are due are changed zone by zone, as any change of a zone: under the zone guard (one
// transaction on a replica set), with the serial raised once, so the name server and the secondaries follow. The time
// is cleared when it is done, so a run that comes late (the server was down) does it then, and does it once.
const cron = require('node-cron');

const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const storage = require('../storageService');
const zoneService = require('../dnsService/zoneService');
const auditService = require('../auditService/auditService');
const logService = require('../logService/logService');

const dueFilter = (now) => ({ $or: [{ activeFrom: { $lte: now } }, { activeUntil: { $lte: now } }] });

// The records of one zone (or the standalone records, zone null) that are due: { on, off } names
async function applyZone(zone, now) {
    const records = await Record.find({ zone, ...dueFilter(now) });
    const done = { on: [], off: [] };
    for (const record of records) {
        // from before until: both due in one run ends off, as it would have, minute by minute
        if (record.activeFrom && record.activeFrom <= now) {
            record.active = true;
            record.activeFrom = null;
            done.on.push(`${record.name} (${record.type})`);
        }
        if (record.activeUntil && record.activeUntil <= now) {
            record.active = false;
            record.activeUntil = null;
            done.off.push(`${record.name} (${record.type})`);
        }
        await record.save();
    }
    if (zone && records.length) await zoneService.bumpSerial(zone);
    return done;
}

/** Does what is due at `now`; returns the number of records changed */
async function applyDue(now = new Date()) {
    const zones = await Record.distinct('zone', dueFilter(now));
    let count = 0;
    for (const zone of zones) {
        const label = zone ? (await Zone.findById(zone).select('name').lean())?.name ?? String(zone) : 'standalone records';
        const done = await auditService.run('record.schedule',
            { target: { kind: 'zone', id: zone ? String(zone) : null, name: label }, details: { trigger: 'schedule' } },
            () => storage.zoneWrite([zone], () => applyZone(zone, now)),
            { details: (result) => ({ on: result.on.length, off: result.off.length }) });
        count += done.on.length + done.off.length;
        if (done.on.length) logService.addInfoLogBasicInfoEntry('DNS records switched on as planned: ', done.on.join(', '));
        if (done.off.length) logService.addInfoLogBasicInfoEntry('DNS records switched off as planned: ', done.off.join(', '));
    }
    return count;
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

module.exports = { applyDue, startSchedule };
