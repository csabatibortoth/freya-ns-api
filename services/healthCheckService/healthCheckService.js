// Health checks and failover (AES-43). An admin makes a check for an address set (zone, name, A or AAAA); every active
// record of the set is checked at its own address, within the admin's policy (healthSettingsModel, policy.js). An address
// that failed 3 checks in a row is `down`, one that passed 2 is `up`; the name server leaves the `down` addresses out of
// its answers, unless every address of the set is down (fail open: then all are answered). `denied` (the policy does not
// allow the target: no socket was opened) and `unknown` are answered like `up`.
//
// A change of state that changes the answers (to or from `down`) is a change of the zone, as the schedule of AES-42 does
// it: under the zone guard, the record's state is written only while the record still has the address and the check, the
// check its revision and the policy its revision that the probe started with; then the serial of the zone is raised, so
// secondaries and DNSSEC follow. The zone is written down as "to publish" before and taken off after the serial: a serial
// that could not be raised is raised by the next run. One process runs the checks (a lease in the settings document);
// switching the checks off, or a check, or taking a zone out of the policy, clears the states (the next run, or at once).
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
    const saved = await HealthSettings.findOneAndUpdate(
        { _id: HealthSettings.ID },
        { $set: set, $inc: { revision: 1 } },
        { upsert: true, returnDocument: 'after', setDefaultsOnInsert: true }
    );
    await reconcile().catch((err) => logService.addErrorLogErrorEntry('Health checks: ', err.message));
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
            zone = await Zone.findById(body.zone).select('name').lean();
            if (!zone) errors.zone = 'the zone does not exist';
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
    const settings = await readSettings();
    const fields = await checkFields(body, null, settings);
    if ((await HealthCheck.countDocuments()) >= LIMITS.maxChecks) throw new HttpError(409, `At most ${LIMITS.maxChecks} health checks`);
    try {
        return (await HealthCheck.create(fields)).toJSON();
    } catch (err) {
        if (err.code === 11000) throw new HttpError(409, 'This name and type already have a health check');
        throw err;
    }
}

// The states of a set are about its old check: cleared (a zone change when an address was down)
async function clearSet(zone, name, type) {
    await clearRecords(zone, { name, type });
}

async function updateCheck(id, body) {
    const check = await findCheck(id);
    const fields = await checkFields(body, check, await readSettings());
    const saved = await HealthCheck.findOneAndUpdate({ _id: check._id }, { $set: fields, $inc: { revision: 1 } }, { returnDocument: 'after' });
    if (!saved) throw notFound();
    await clearSet(saved.zone, saved.name, saved.type);
    return saved.toJSON();
}

async function deleteCheck(id) {
    const check = await findCheck(id);
    await HealthCheck.deleteOne({ _id: check._id });
    await clearSet(check.zone, check.name, check.type);
    return { kind: 'health-check', id: String(check._id), name: `${check.name} (${check.type})` };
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

// ---------------- publishing a change of the answers ----------------

// 1. the zone is written down as "to publish"; 2. the change; 3. the serial; 4. taken off the list. A failure after 1
// leaves the zone on the list: the next run raises its serial (an extra serial is harmless).
async function publish(zone, change) {
    await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $addToSet: { pendingZones: zone } });
    const changed = await storage.zoneWrite([zone], async () => {
        const answers = await change();
        if (answers) await zoneService.bumpSerial(zone);
        return answers;
    });
    await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $pull: { pendingZones: zone } });
    return changed;
}

async function publishPending() {
    const settings = await HealthSettings.findById(HealthSettings.ID).select('pendingZones').lean();
    for (const zone of settings?.pendingZones ?? []) {
        try {
            await storage.zoneWrite([zone], () => zoneService.bumpSerial(zone));
            await HealthSettings.updateOne({ _id: HealthSettings.ID }, { $pull: { pendingZones: zone } });
        } catch (err) {
            logService.addErrorLogErrorEntry('Health checks: the serial of a zone could not be raised, a later run tries again: ', err.message);
        }
    }
}

// The states of the records of `zone` that match `match` are cleared; a zone change when one of them was down
async function clearRecords(zone, match = {}) {
    const filter = { zone, ...HEALTH_SET, ...match };
    const had = await Record.find(filter).select('health data').lean();
    if (!had.length) return 0;
    const answers = had.some((record) => record.health.state === 'down' && record.health.address === record.data?.target);
    if (!answers) {
        await Record.updateMany(filter, { $set: { health: null } });
        return had.length;
    }
    await publish(zone, async () => (await Record.updateMany(filter, { $set: { health: null } })).modifiedCount > 0);
    return had.length;
}

// The checked sets that may run now: "zone|name|type"
async function allowedSets(settings) {
    if (!settings?.enabled) return new Set();
    const zones = settings.zones.map(String);
    const checks = await HealthCheck.find({ enabled: true, zone: { $in: settings.zones } }).select('zone name type').lean();
    return new Set(checks.filter((check) => zones.includes(String(check.zone))).map((check) => `${check.zone}|${check.name}|${check.type}`));
}

/** Clears the states of the records whose set is no longer checked (switched off, deleted, zone out of the policy) */
async function reconcile() {
    const settings = await readSettings();
    const allowed = await allowedSets(settings);
    const stale = (await Record.find(HEALTH_SET).select('zone name type').lean())
        .filter((record) => !allowed.has(`${record.zone}|${record.name}|${record.type}`));
    const byZone = new Map();
    for (const record of stale) {
        const key = String(record.zone);
        if (!byZone.has(key)) byZone.set(key, { zone: record.zone, ids: [] });
        byZone.get(key).ids.push(record._id);
    }
    for (const { zone, ids } of byZone.values()) await clearRecords(zone, { _id: { $in: ids } });
    if (!settings.enabled) for (const key of [...counters.keys()]) counters.delete(key);
    return stale.length;
}

// ---------------- running the checks ----------------

const counters = new Map(); // record id -> { address, revision, fails, oks }
const nextAt = new Map(); // record id -> when it is due (ms)
const inflight = new Set(); // record ids being probed now
const recent = new Map(); // record id -> { at, address, reason } of the last probe (for the monitoring page)
let allowCache = { revision: null, list: null };
let testHooks = null;

async function takeLease(now) {
    return HealthSettings.findOneAndUpdate(
        { _id: HealthSettings.ID, enabled: true, $or: [{ 'lease.owner': ME }, { 'lease.until': null }, { 'lease.until': { $lte: new Date(now) } }] },
        { $set: { 'lease.owner': ME, 'lease.until': new Date(now + LIMITS.leaseMs) } },
        { returnDocument: 'after' }
    ).lean();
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

// One probe and what follows from it
async function runOne({ check, record }, settings, allow, now) {
    const id = String(record._id);
    const address = record.data?.target;
    const decision = policy.decide(settings, allow, check.kind, address, check.port, testHooks);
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
    let count = counters.get(id);
    if (!count || count.address !== address || count.revision !== check.revision) {
        count = { address, revision: check.revision, fails: 0, oks: 0 };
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
    if (next === current) return null;
    return transition(record, check, settings.revision, address, current, next, result.reason, now);
}

// A change of state, fenced: written only while the record, the check and the policy are as the probe found them
async function transition(record, check, policyRevision, address, from, to, reason, now) {
    const at = new Date(now);
    const fence = async () => {
        const settings = await HealthSettings.findById(HealthSettings.ID).select('enabled revision zones').lean();
        if (!settings?.enabled || settings.revision !== policyRevision || !settings.zones.some((zone) => String(zone) === String(check.zone))) return false;
        if (!(await HealthCheck.exists({ _id: check._id, revision: check.revision, enabled: true }))) return false;
        const was = record.health ? { 'health.state': record.health.state, 'health.address': record.health.address } : { health: null };
        const done = await Record.updateOne(
            { _id: record._id, zone: check.zone, name: check.name, type: check.type, active: true, 'data.target': address, ...was },
            { $set: { health: { state: to, address, reason, since: at, checkedAt: at } } }
        );
        return done.modifiedCount === 1;
    };
    const answers = from === 'down' || to === 'down';
    const written = answers ? await publish(check.zone, fence) : await storage.zoneWrite([check.zone], fence);
    if (!written) return null;
    await HealthCheck.updateOne({ _id: check._id }, { $push: { history: { $each: [{ at, address, from, to, reason }], $slice: -LIMITS.history } } });
    const text = `${check.name} ${check.type} ${address}: ${from} -> ${to} (${reason})`;
    if (to === 'down') logService.addErrorLogErrorEntry('Health check: ', text);
    else logService.addInfoLogBasicInfoEntry('Health check: ', text);
    return { record: String(record._id), from, to };
}

/** One run: publish what is pending, clear what is no longer checked, then probe what is due (lease holder only) */
async function tick(now = Date.now()) {
    await publishPending();
    await reconcile();
    const lease = await takeLease(now);
    if (!lease) return { probed: 0, changes: [] };
    if (allowCache.revision !== lease.revision) allowCache = { revision: lease.revision, list: policy.allowList(lease.cidrs) };
    const checks = await HealthCheck.find({ enabled: true, zone: { $in: lease.zones } }).lean();
    if (!checks.length) return { probed: 0, changes: [] };
    const records = await Record.find({ $or: checks.map(({ zone, name, type }) => ({ zone, name, type })), active: true }).select('zone name type data active health').lean();
    const due = targetsOf(checks, records).filter(({ record }) => !inflight.has(String(record._id)) && (nextAt.get(String(record._id)) ?? 0) <= now);
    const changes = [];
    let index = 0;
    const worker = async () => {
        while (index < due.length) {
            const target = due[index++];
            const id = String(target.record._id);
            inflight.add(id);
            // the next probe after the interval, with up to 10 % jitter so the checks do not start together
            nextAt.set(id, now + target.check.intervalSeconds * 1000 * (1 + Math.random() * 0.1));
            try {
                const change = await runOne(target, lease, allowCache.list, now);
                if (change) changes.push(change);
            } catch (err) {
                logService.addErrorLogErrorEntry('Health check: ', `${target.check.name} ${target.check.type}: `, err.message);
            } finally {
                inflight.delete(id);
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(LIMITS.concurrency, due.length) }, worker));
    return { probed: due.length, changes };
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
}

module.exports = {
    LIMITS, getSettings, updateSettings, createCheck, updateCheck, deleteCheck, listChecks, reconcile, tick, startSchedule, setTestHooks,
};
