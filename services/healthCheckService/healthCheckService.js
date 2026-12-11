// Health checks and failover (AES-43). An admin makes a check for an address set (zone, name, A or AAAA); every active
// record of the set is checked at its own address, within the admin's policy (healthSettingsModel, policy.js). An address
// that failed 3 checks in a row is `down`, one that passed 2 is `up`; the name server leaves the `down` addresses out of
// its answers, unless every address of the set is down (fail open: then all are answered). `denied` (the policy does not
// allow the target: no socket was opened) and `unknown` are answered like `up`.
//
// Every write of a state, a check or the policy is one MongoDB transaction under the zone guard (a replica set is
// required, as for dynamic DNS): a change of state that changes the answers (to or from `down`) and the serial of the
// zone are committed together or not at all, so secondaries and DNSSEC follow. A state is written only while the record
// still has the address, the check its revision, the policy its revision and this process the lease generation that
// the probe started with: the transaction writes the policy document (a commit-time fence), so a change of the policy
// or a take-over of the lease that commits meanwhile makes it fail and run again, and then it finds the change.
// Before every connection the runner renews its lease and finds the policy, the check, the record and the zone as the
// run started; otherwise it stops. Secondary zones (copies of another server's zones) are never checked or filtered.
// Switching the checks off, a check, or taking a zone out of the policy clears the states, in the same transaction.
const crypto = require('crypto');
const mongoose = require('mongoose');
const os = require('os');

const HealthCheck = require('../../model/mongoDB/healthCheckModel');
const HealthSettings = require('../../model/mongoDB/healthSettingsModel');
const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const HttpError = require('../httpError');
const storage = require('../storageService');
const zoneService = require('../dnsService/zoneService');
const logService = require('../logService/logService');
const policy = require('./policy');
const { probe } = require('./probe');

const LIMITS = Object.freeze({
    maxChecks: 100, // checks per server
    maxTargets: 100, // addresses checked per server
    concurrency: 10, // probes at the same time
    downAfter: 3, // failed probes in a row
    upAfter: 2, // good probes in a row
    history: 20, // changes of state kept per check
    tickMs: 15_000,
    leaseMs: 60_000,
    cidrs: 64,
    ports: 32,
    zones: 500,
    caBytes: 16_384,
    pathLength: 256,
    interval: [30, 3600],
    timeout: [1, 10],
});

const ME = `${os.hostname()}:${process.pid}:${crypto.randomBytes(4).toString('hex')}`;
const invalid = (details) => new HttpError(400, 'Validation failed', details);
const notFound = () => new HttpError(404, 'Health check not found');
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const cleanName = (value) => (typeof value === 'string' ? value.trim().toLowerCase().replace(/\.$/, '') : value);
const isInt = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
// the path of a GET in origin form: a slash, then visible characters of a URL; not "//" (that would read as an authority)
// the records that have a health state (the partial index of the record model)
const HEALTH_SET = { 'health.state': { $exists: true } };
const REQUIRED = { transaction: 'required' };

/** Health checks write the answers of zones: only in transactions (a replica set), as dynamic DNS */
async function needTransactions() {
    const ready = await storage.transactionsReady();
    if (!ready.ready) throw new HttpError(409, `Health checks need MongoDB transactions: ${ready.reason}`);
}
const PATH = /^\/(?!\/)[A-Za-z0-9\-._~!$&'()*+,;=:@%/?]*$/;

// ---------------- the policy ----------------

const DEFAULTS = () => new HealthSettings({ _id: HealthSettings.ID }).toObject();

async function readSettings() {
    return (await HealthSettings.findById(HealthSettings.ID).lean()) ?? DEFAULTS();
}

async function getSettings() {
    return HealthSettings.hydrate(await readSettings()).toJSON();
}

function checkPorts(value, errors) {
    if (value === undefined) return undefined;
    if (!isObject(value)) { errors.ports = 'ports is an object with tcp, http and https lists'; return undefined; }
    const out = {};
    for (const kind of policy.KINDS) {
        const list = value[kind] ?? [];
        if (!Array.isArray(list) || list.length > LIMITS.ports || !list.every((port) => isInt(port, 1, 65535))) {
            errors[`ports.${kind}`] = `a list of at most ${LIMITS.ports} port numbers (1 to 65535)`;
        } else out[kind] = [...new Set(list)].sort((a, b) => a - b);
    }
    for (const kind of Object.keys(value)) if (!policy.KINDS.includes(kind)) errors[`ports.${kind}`] = 'unknown kind';
    return out;
}

async function updateSettings(body = {}) {
    if (!isObject(body)) throw invalid({ body: 'an object' });
    const errors = {};
    const set = {};
    for (const key of Object.keys(body)) if (!['enabled', 'cidrs', 'ports', 'zones', 'privateCa'].includes(key)) errors[key] = 'unknown setting';
    if (body.enabled !== undefined) {
        if (typeof body.enabled !== 'boolean') errors.enabled = 'enabled must be true or false';
        else set.enabled = body.enabled;
    }
    if (body.cidrs !== undefined) {
        if (!Array.isArray(body.cidrs) || body.cidrs.length > LIMITS.cidrs) errors.cidrs = `a list of at most ${LIMITS.cidrs} networks`;
        else {
            const parsed = body.cidrs.map((cidr) => policy.parseCidr(cidr));
            const bad = body.cidrs.filter((_, i) => !parsed[i]);
            if (bad.length) errors.cidrs = `not a network (CIDR): ${bad.slice(0, 3).map((text) => String(text).slice(0, 50)).join(', ')}`;
            else set.cidrs = [...new Set(parsed.map((item) => `${item.address}/${item.prefix}`))];
        }
    }
    const ports = checkPorts(body.ports, errors);
    if (ports) set.ports = ports;
    if (body.zones !== undefined) {
        if (!Array.isArray(body.zones) || body.zones.length > LIMITS.zones || !body.zones.every((id) => typeof id === 'string' && mongoose.isValidObjectId(id))) {
            errors.zones = `a list of at most ${LIMITS.zones} zone ids`;
        } else {
            const ids = [...new Set(body.zones)];
            const found = await Zone.find({ _id: { $in: ids } }).select('_id').lean();
            if (found.length !== ids.length) errors.zones = 'a zone of the list does not exist';
            else set.zones = ids.map((id) => new mongoose.Types.ObjectId(id));
        }
    }
    if (body.privateCa !== undefined) {
        if (body.privateCa === null || body.privateCa === '') set.privateCa = null;
        else if (typeof body.privateCa !== 'string' || body.privateCa.length > LIMITS.caBytes) errors.privateCa = `a PEM certificate of at most ${LIMITS.caBytes} characters`;
        else {
            try {
                const cert = new crypto.X509Certificate(body.privateCa);
                if (!cert.ca) errors.privateCa = 'the certificate is not a CA certificate';
                else set.privateCa = body.privateCa.trim();
            } catch {
                errors.privateCa = 'not a PEM certificate';
            }
        }
    }
    if (Object.keys(errors).length) throw invalid(errors);
    await needTransactions();
    // the zones of the policy before and after are claimed: a change of state in them waits, or runs again after this
    const before = await readSettings();
    const saved = await storage.zoneWrite([...before.zones, ...(set.zones ?? [])], async () => {
        const now = await readSettings();
        await storage.zoneWrite(now.zones, () => null); // a zone added meanwhile is claimed too
        const doc = await HealthSettings.findOneAndUpdate(
            { _id: HealthSettings.ID },
            { $set: set, $inc: { revision: 1 } },
            { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
        );
        const allowed = await allowedSets(doc.toObject());
        for (const zone of new Set([...now.zones, ...doc.zones].map(String))) await clearStale(zone, allowed);
        return doc;
    }, REQUIRED);
    if (!saved.enabled) counters.clear();
    return saved.toJSON();
}

// ---------------- the checks ----------------

async function findCheck(id) {
    if (!mongoose.isValidObjectId(id)) throw notFound();
    const check = await HealthCheck.findById(id);
    if (!check) throw notFound();
    return check;
}

// The fields of a check, checked; `existing` for a change (zone, name and type stay)
async function checkFields(body, existing, settings) {
    if (!isObject(body)) throw invalid({ body: 'an object' });
    const errors = {};
    const out = {};
    const allowed = existing ? ['kind', 'port', 'path', 'accept3xx', 'intervalSeconds', 'timeoutSeconds', 'enabled'] : ['zone', 'name', 'type', 'kind', 'port', 'path', 'accept3xx', 'intervalSeconds', 'timeoutSeconds', 'enabled'];
    for (const key of Object.keys(body)) if (!allowed.includes(key)) errors[key] = existing && ['zone', 'name', 'type'].includes(key) ? 'can not be changed: delete the check and make a new one' : 'unknown field';
    let zone = null;
    if (!existing) {
        if (typeof body.zone !== 'string' || !mongoose.isValidObjectId(body.zone)) errors.zone = 'the id of a zone';
        else {
            zone = await Zone.findById(body.zone).select('name secondary').lean();
            if (!zone) errors.zone = 'the zone does not exist';
            else if (zone.secondary) errors.zone = 'a secondary zone (a copy of the zone of another server) can not have health checks';
            else if (!settings.zones.some((id) => String(id) === String(zone._id))) errors.zone = 'health checks are not allowed in this zone (Settings, Health checks)';
            else out.zone = zone._id;
        }
        const name = cleanName(body.name);
        if (typeof name !== 'string' || !name || name.length > 253) errors.name = 'a fully qualified name';
        else if (name.includes('*')) errors.name = 'a wildcard name can not be checked';
        else if (zone && name !== zone.name && !name.endsWith(`.${zone.name}`)) errors.name = 'the name must be in the zone';
        else out.name = name;
        if (!['A', 'AAAA'].includes(body.type)) errors.type = 'A or AAAA';
        else out.type = body.type;
    }
    const kind = body.kind ?? existing?.kind;
    if (!policy.KINDS.includes(kind)) errors.kind = 'tcp, http or https';
    else out.kind = kind;
    const port = body.port ?? existing?.port ?? (kind === 'https' ? 443 : kind === 'http' ? 80 : undefined);
    if (!isInt(port, 1, 65535)) errors.port = 'a port number (1 to 65535)';
    else if (policy.KINDS.includes(kind) && !(settings.ports?.[kind] ?? []).includes(port)) errors.port = `port ${port} is not allowed for ${kind} checks (Settings, Health checks)`;
    else out.port = port;
    if (kind === 'tcp') {
        out.path = null;
        out.accept3xx = false;
    } else {
        const path = body.path ?? existing?.path ?? '/';
        if (typeof path !== 'string' || path.length > LIMITS.pathLength || !PATH.test(path)) errors.path = `a path that starts with one "/", at most ${LIMITS.pathLength} characters, no spaces`;
        else out.path = path;
        const accept3xx = body.accept3xx ?? existing?.accept3xx ?? false;
        if (typeof accept3xx !== 'boolean') errors.accept3xx = 'true or false';
        else out.accept3xx = accept3xx;
    }
    const interval = body.intervalSeconds ?? existing?.intervalSeconds ?? 60;
    if (!isInt(interval, ...LIMITS.interval)) errors.intervalSeconds = `${LIMITS.interval[0]} to ${LIMITS.interval[1]} seconds`;
    else out.intervalSeconds = interval;
    const timeout = body.timeoutSeconds ?? existing?.timeoutSeconds ?? 5;
    if (!isInt(timeout, ...LIMITS.timeout)) errors.timeoutSeconds = `${LIMITS.timeout[0]} to ${LIMITS.timeout[1]} seconds`;
    else out.timeoutSeconds = timeout;
    const enabled = body.enabled ?? existing?.enabled ?? true;
    if (typeof enabled !== 'boolean') errors.enabled = 'true or false';
    else out.enabled = enabled;
    if (Object.keys(errors).length) throw invalid(errors);
    return out;
}

async function createCheck(body) {
    await needTransactions();
    const zone = isObject(body) && typeof body.zone === 'string' && mongoose.isValidObjectId(body.zone) ? [body.zone] : [];
    try {
        return await storage.zoneWrite(zone, async () => {
            const fields = await checkFields(body, null, await readSettings());
            if ((await HealthCheck.countDocuments()) >= LIMITS.maxChecks) throw new HttpError(409, `At most ${LIMITS.maxChecks} health checks`);
            const [created] = await HealthCheck.create([fields]);
            return created.toJSON();
        }, REQUIRED);
    } catch (err) {
        if (err.code === 11000) throw new HttpError(409, 'This name and type already have a health check');
        throw err;
    }
}

// A change or the deletion of a check, with the states of its set cleared in the same transaction (they were about the
// old check; a zone change when an address was down)
async function updateCheck(id, body) {
    await needTransactions();
    const found = await findCheck(id);
    return storage.zoneWrite([found.zone], async () => {
        const check = await findCheck(id);
        const fields = await checkFields(body, check, await readSettings());
        const saved = await HealthCheck.findOneAndUpdate({ _id: check._id }, { $set: fields, $inc: { revision: 1 } }, { returnDocument: 'after' });
        if (!saved) throw notFound();
        await clearRecords(saved.zone, { name: saved.name, type: saved.type });
        return saved.toJSON();
    }, REQUIRED);
}

async function deleteCheck(id) {
    await needTransactions();
    const found = await findCheck(id);
    return storage.zoneWrite([found.zone], async () => {
        const check = await findCheck(id);
        await HealthCheck.deleteOne({ _id: check._id });
        await clearRecords(check.zone, { name: check.name, type: check.type });
        return { kind: 'health-check', id: String(check._id), name: `${check.name} (${check.type})` };
    }, REQUIRED);
}

// The checks with the addresses of their sets and their states (what the monitoring page shows)
async function listChecks() {
    const checks = await HealthCheck.find().sort({ name: 1, type: 1 }).lean();
    if (!checks.length) return { items: [], limits: { maxChecks: LIMITS.maxChecks, maxTargets: LIMITS.maxTargets } };
    const records = await Record.find({ $or: checks.map(({ zone, name, type }) => ({ zone, name, type })) }).select('zone name type data active health').lean();
    const zones = new Map((await Zone.find({ _id: { $in: [...new Set(checks.map((check) => String(check.zone)))] } }).select('name').lean()).map((zone) => [String(zone._id), zone.name]));
    const items = checks.map((check) => {
        const addresses = records
            .filter((record) => String(record.zone) === String(check.zone) && record.name === check.name && record.type === check.type)
            .map((record) => {
                const address = record.data?.target ?? null;
                const health = record.health && record.health.address === address ? record.health : null;
                const seen = recent.get(String(record._id));
                return {
                    record: String(record._id), address, active: record.active,
                    state: record.active ? health?.state ?? 'unknown' : 'inactive',
                    reason: health?.reason ?? null, since: health?.since ?? null,
                    checkedAt: seen?.address === address ? seen.at : health?.checkedAt ?? null,
                    lastReason: seen?.address === address ? seen.reason : null,
                };
            });
        const served = addresses.filter((item) => item.active);
        const allDown = served.length > 0 && served.every((item) => item.state === 'down');
        return { ...HealthCheck.toPublic(check), zoneName: zones.get(String(check.zone)) ?? null, addresses, allDown };
    });
    return { items, limits: { maxChecks: LIMITS.maxChecks, maxTargets: LIMITS.maxTargets } };
}

// ---------------- the states, in transactions ----------------

const isSecondary = async (zone) => Boolean((await Zone.findById(zone).select('secondary').lean())?.secondary);

// Inside a transaction that claimed `zone`: the states of its records that match `match` are cleared, as they were read
// in it; the serial is raised when that changes the answers (an address was down), not in a secondary zone
async function clearRecords(zone, match = {}) {
    const had = await Record.find({ zone, ...HEALTH_SET, ...match }).select('health data').lean();
    if (!had.length) return 0;
    await Record.updateMany({ _id: { $in: had.map((record) => record._id) } }, { $set: { health: null } });
    const answers = had.some((record) => record.health.state === 'down' && record.health.address === record.data?.target);
    if (answers && !(await isSecondary(zone))) await zoneService.bumpSerial(zone);
    return had.length;
}

// The checked sets that may run now: "zone|name|type" (switched on, in a zone of the policy)
async function allowedSets(settings) {
    if (!settings?.enabled) return new Set();
    const zones = settings.zones.map(String);
    const checks = await HealthCheck.find({ enabled: true, zone: { $in: settings.zones } }).select('zone name type').lean();
    return new Set(checks.filter((check) => zones.includes(String(check.zone))).map((check) => `${check.zone}|${check.name}|${check.type}`));
}

// Inside a transaction that claimed `zone`: clears the states of its records whose set is not allowed (all of them in a secondary zone)
async function clearStale(zone, allowed) {
    const secondary = await isSecondary(zone);
    const ids = (await Record.find({ zone, ...HEALTH_SET }).select('zone name type').lean())
        .filter((record) => secondary || !allowed.has(`${record.zone}|${record.name}|${record.type}`))
        .map((record) => record._id);
    return ids.length ? clearRecords(zone, { _id: { $in: ids } }) : 0;
}

/** Clears the states of the records whose set is no longer checked (switched off, deleted, zone out of the policy, zone now a secondary) */
async function reconcile() {
    const settings = await readSettings();
    const allowed = await allowedSets(settings);
    const secondaries = new Set((await Zone.find({ secondary: { $ne: null } }).select('_id').lean()).map((zone) => String(zone._id)));
    const stale = (await Record.find(HEALTH_SET).select('zone name type').lean())
        .filter((record) => secondaries.has(String(record.zone)) || !allowed.has(`${record.zone}|${record.name}|${record.type}`));
    let cleared = 0;
    for (const zone of new Set(stale.map((record) => String(record.zone)))) {
        // decided again inside the transaction: what was read above may have changed meanwhile
        cleared += await storage.zoneWrite([zone], async () => clearStale(zone, await allowedSets(await readSettings())), REQUIRED);
    }
    if (!settings.enabled) counters.clear();
    return cleared;
}

// ---------------- running the checks ----------------

const counters = new Map(); // record id -> { key (check, its revision, the policy revision, the address), fails, oks }
const nextAt = new Map(); // record id -> when it is due (ms)
const inflight = new Set(); // record ids being probed now
const recent = new Map(); // record id -> { at, address, reason } of the last probe (for the monitoring page)
let allowCache = { revision: null, list: null };
let testHooks = null;
// the changes of state of this process are written one after the other (they share the fence on the policy document)
let writing = Promise.resolve();
const oneAtATime = (fn) => {
    const run = writing.then(fn, fn);
    writing = run.catch(() => {});
    return run;
};

// The lease: taken when free or expired (a new generation then), kept by its owner
async function takeLease(now) {
    return HealthSettings.findOneAndUpdate(
        { _id: HealthSettings.ID, enabled: true, $or: [{ 'lease.owner': ME }, { 'lease.until': null }, { 'lease.until': { $lte: new Date(now) } }] },
        [{
            $set: {
                'lease.generation': {
                    $cond: [
                        { $and: [{ $eq: ['$lease.owner', ME] }, { $gt: ['$lease.until', new Date(now)] }] },
                        { $ifNull: ['$lease.generation', 0] },
                        { $add: [{ $ifNull: ['$lease.generation', 0] }, 1] },
                    ],
                },
                'lease.owner': ME,
                'lease.until': new Date(now + LIMITS.leaseMs),
            },
        }],
        { returnDocument: 'after', updatePipeline: true }
    ).lean();
}

// Before every connection: the lease renewed, still of this run's generation, under the policy of this run. null: stop.
async function renewLease(run) {
    const now = run.clock();
    return HealthSettings.findOneAndUpdate(
        { _id: HealthSettings.ID, enabled: true, revision: run.revision, 'lease.owner': ME, 'lease.generation': run.generation, 'lease.until': { $gt: new Date(now) } },
        { $set: { 'lease.until': new Date(now + LIMITS.leaseMs) } },
        { returnDocument: 'after' }
    ).lean();
}

// Before every connection: the check, the record (its address) and the zone (not a secondary) as the run found them
async function unchanged({ check, record }) {
    const [sameCheck, sameRecord, primary] = await Promise.all([
        HealthCheck.exists({ _id: check._id, revision: check.revision, enabled: true }),
        Record.exists({ _id: record._id, zone: check.zone, name: check.name, type: check.type, active: true, 'data.target': record.data?.target }),
        Zone.exists({ _id: check.zone, secondary: null }),
    ]);
    return Boolean(sameCheck && sameRecord && primary);
}

// The targets of this run: every active record of every allowed set, fair across zones (one of each zone in turn), capped
function targetsOf(checks, records) {
    const byZone = new Map();
    for (const check of checks) {
        for (const record of records) {
            if (String(record.zone) !== String(check.zone) || record.name !== check.name || record.type !== check.type) continue;
            const key = String(check.zone);
            if (!byZone.has(key)) byZone.set(key, []);
            byZone.get(key).push({ check, record });
        }
    }
    const lanes = [...byZone.values()];
    const out = [];
    for (let i = 0; out.length < LIMITS.maxTargets && lanes.some((lane) => i < lane.length); i++) {
        for (const lane of lanes) if (i < lane.length && out.length < LIMITS.maxTargets) out.push(lane[i]);
    }
    return out;
}

// One probe and what follows from it. false: not probed (the run stops, or the target changed)
async function runOne({ check, record }, run) {
    const id = String(record._id);
    const address = record.data?.target;
    if (!(await unchanged({ check, record }))) return false;
    if (testHooks?.beforeAuthorize) await testHooks.beforeAuthorize({ check, record });
    // The authorization, the LAST awaited step before the connection: renewLease writes the policy document, as every
    // change of the policy does, so MongoDB orders the two. A connection is opened only after an authorization that was
    // ordered before any revoke, and nothing is awaited between it and the opening of the socket (decide is synchronous,
    // the probe connects in its first step). A probe authorized before a revoke may still be in flight (at most its
    // timeout, 10 s); its result is not published (the commit-time fence of transition).
    const settings = await renewLease(run);
    if (!settings) {
        run.stopped = 'the lease or the policy changed';
        return false;
    }
    const decision = policy.decide(settings, run.allow, check.kind, address, check.port, testHooks);
    let result;
    if (!decision.ok) result = { ok: false, reason: decision.reason, denied: true };
    else {
        const probeOf = testHooks?.probe ?? probe;
        result = await probeOf({
            kind: check.kind, address: decision.address, family: decision.family, port: check.port, host: check.name,
            path: check.path ?? '/', timeoutMs: check.timeoutSeconds * 1000, accept3xx: check.accept3xx, ca: settings.privateCa || null,
        });
    }
    recent.set(id, { at: new Date(), address, reason: result.reason });
    // the counts start again for another check, revision of the check or of the policy, or address
    const key = `${check._id}|${check.revision}|${run.revision}|${address}`;
    let count = counters.get(id);
    if (!count || count.key !== key) {
        count = { key, fails: 0, oks: 0 };
        counters.set(id, count);
    }
    const current = record.health && record.health.address === address ? record.health.state : 'unknown';
    let next = current;
    if (result.denied) {
        next = 'denied';
        count.fails = 0;
        count.oks = 0;
    } else if (result.ok) {
        count.oks++;
        count.fails = 0;
        if (current !== 'up' && count.oks >= LIMITS.upAfter) next = 'up';
    } else {
        count.fails++;
        count.oks = 0;
        if (current !== 'down' && count.fails >= LIMITS.downAfter) next = 'down';
    }
    if (next !== current) {
        const change = await oneAtATime(() => transition(record, check, run, address, current, next, result.reason));
        if (change) run.changes.push(change);
    }
    return true;
}

// A change of state: one transaction under the zone guard, fenced at commit time (see the top of this file)
async function transition(record, check, run, address, from, to, reason) {
    const written = await storage.zoneWrite([check.zone], async () => {
        // the time of this attempt (a transaction that meets a conflict runs again, later): the lease must still hold now
        const at = new Date(run.clock());
        // a write of the policy document as the run found it: a policy change or a lease take-over that commits
        // meanwhile conflicts with it, and this runs again and stops here
        const fence = await HealthSettings.updateOne(
            { _id: HealthSettings.ID, enabled: true, revision: run.revision, zones: check.zone, 'lease.owner': ME, 'lease.generation': run.generation, 'lease.until': { $gt: at } },
            { $inc: { 'lease.fence': 1 } }
        );
        if (fence.modifiedCount !== 1) return false;
        if (await isSecondary(check.zone)) return false;
        if (!(await HealthCheck.exists({ _id: check._id, revision: check.revision, enabled: true }))) return false;
        const was = record.health ? { 'health.state': record.health.state, 'health.address': record.health.address } : { health: null };
        const done = await Record.updateOne(
            { _id: record._id, zone: check.zone, name: check.name, type: check.type, active: true, 'data.target': address, ...was },
            { $set: { health: { state: to, address, reason, since: at, checkedAt: at } } }
        );
        if (done.modifiedCount !== 1) return false;
        if (from === 'down' || to === 'down') await zoneService.bumpSerial(check.zone);
        await HealthCheck.updateOne({ _id: check._id }, { $push: { history: { $each: [{ at, address, from, to, reason }], $slice: -LIMITS.history } } });
        if (testHooks?.inTransition) await testHooks.inTransition({ record, check, from, to });
        return true;
    }, REQUIRED);
    if (!written) return null;
    const text = `${check.name} ${check.type} ${address}: ${from} -> ${to} (${reason})`;
    if (to === 'down') logService.addErrorLogErrorEntry('Health check: ', text);
    else logService.addInfoLogBasicInfoEntry('Health check: ', text);
    return { record: String(record._id), from, to };
}

/** One run: clear what is no longer checked, then probe what is due (lease holder only; only with transactions) */
async function tick(now = Date.now()) {
    if (!(await storage.transactionsReady()).ready) return { probed: 0, changes: [], stopped: 'no transactions' };
    await reconcile();
    const lease = await takeLease(now);
    if (!lease) return { probed: 0, changes: [], stopped: null };
    if (allowCache.revision !== lease.revision) allowCache = { revision: lease.revision, list: policy.allowList(lease.cidrs) };
    const started = Date.now();
    const run = {
        revision: lease.revision, generation: lease.lease.generation, allow: allowCache.list,
        clock: () => now + (Date.now() - started), stopped: null, changes: [],
    };
    const zones = (await Zone.find({ _id: { $in: lease.zones }, secondary: null }).select('_id').lean()).map((zone) => zone._id);
    const checks = await HealthCheck.find({ enabled: true, zone: { $in: zones } }).lean();
    if (!checks.length) return { probed: 0, changes: [], stopped: null };
    const records = await Record.find({ $or: checks.map(({ zone, name, type }) => ({ zone, name, type })), active: true }).select('zone name type data active health').lean();
    const due = targetsOf(checks, records).filter(({ record }) => !inflight.has(String(record._id)) && (nextAt.get(String(record._id)) ?? 0) <= now);
    let index = 0;
    let probed = 0;
    const worker = async () => {
        while (index < due.length && !run.stopped) {
            const target = due[index++];
            const id = String(target.record._id);
            inflight.add(id);
            try {
                if (await runOne(target, run)) {
                    probed++;
                    // the next probe after the interval, with up to 10 % jitter so the checks do not start together
                    nextAt.set(id, now + target.check.intervalSeconds * 1000 * (1 + Math.random() * 0.1));
                }
            } catch (err) {
                nextAt.set(id, now + target.check.intervalSeconds * 1000);
                logService.addErrorLogErrorEntry('Health check: ', `${target.check.name} ${target.check.type}: `, err.message);
            } finally {
                inflight.delete(id);
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(testHooks?.concurrency ?? LIMITS.concurrency, due.length) }, worker));
    if (run.stopped) logService.addInfoLogBasicInfoEntry('Health checks: ', `the run stopped: ${run.stopped}`);
    return { probed, changes: run.changes, stopped: run.stopped };
}

function startSchedule() {
    let running = false;
    const timer = setInterval(async () => {
        if (running) return;
        running = true;
        try {
            await tick();
        } catch (err) {
            logService.addErrorLogErrorEntry('Health checks: ', err.message);
        } finally {
            running = false;
        }
    }, LIMITS.tickMs);
    timer.unref?.();
    return { stop: () => clearInterval(timer) };
}

/** For the tests only: a stand-in probe, loopback allowed; null restores the real behaviour */
function setTestHooks(hooks) {
    testHooks = hooks;
    counters.clear();
    nextAt.clear();
    recent.clear();
    writing = Promise.resolve();
}

module.exports = {
    LIMITS, getSettings, updateSettings, createCheck, updateCheck, deleteCheck, listChecks, reconcile, tick, startSchedule, setTestHooks,
};
