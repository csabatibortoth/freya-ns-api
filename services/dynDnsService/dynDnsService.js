// Dynamic DNS (AES-38a): the dyndns2 update of routers, ddclient, inadyn and the like, GET /nic/update?hostname=&myip=.
//
// An admin enrolls one name of one primary zone, with the address families it may set (A, AAAA or both); the server
// makes a credential for it (a random username and key, the key shown once). The client signs in with HTTP Basic, and
// only so: a key in the URL is refused, because URLs end up in logs. Over HTTPS only (TLS of this server, or of a
// trusted proxy); there is no setting for plain HTTP. Off unless FREYA_DYNDNS_ENABLED=true, and only where MongoDB can
// run transactions (storageService): otherwise every update is answered "911" and nothing is written.
//
// An update is ONE transaction under the zone guard (storageService.zoneWrite), with fresh reads:
//   - the name must still be one that may hold addresses: inside its zone, not at or below a delegation, no CNAME;
//   - the credential document must still match (same key, not expired, not revoked, its types) and, for a change, be
//     past its one-minute wait; it is updated in the same transaction, so a revoke and an update can not both win;
//   - the addresses that differ replace the records of their family (an address family left out is kept as it is),
//     the serial is raised, and the audit event is written: all of it committed together, or none of it.
// The same addresses again is "nochg": nothing changes and the one-minute wait is not used.
const crypto = require('crypto');
const net = require('net');
const mongoose = require('mongoose');

const config = require('../../config/config');
const Credential = require('../../model/mongoDB/dynDnsCredentialModel');
const Record = require('../../model/mongoDB/recordModel');
const Zone = require('../../model/mongoDB/zoneModel');
const zoneService = require('../dnsService/zoneService');
const dnsData = require('../dnsService/dnsData');
const storage = require('../storageService');
const loginGuard = require('../authService/loginGuard');
const auditService = require('../auditService/auditService');
const { parseNetwork, fromNetworks } = require('../apiTokenService/apiTokenService');
const HttpError = require('../httpError');
const logService = require('../logService/logService');

const TYPES = ['A', 'AAAA'];
const MAX_PER_ZONE = 50;
const MAX_NETWORKS = 16;
const WAIT_MS = 60_000;
const TTL = 60;
const NO_KEY = crypto.createHash('sha256').update('no such credential').digest();

const hash = (key) => crypto.createHash('sha256').update(String(key)).digest();
const enabled = () => config.dynDnsEnabled;
const isId = (id) => typeof id === 'string' && mongoose.isValidObjectId(id);
const plainIp = (ip) => String(ip ?? '').replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');

const present = (credential, zoneName) => ({
    id: String(credential._id),
    zone: String(credential.zone),
    ...(zoneName ? { zoneName } : {}),
    name: credential.name,
    types: credential.types,
    username: credential.username,
    label: credential.label,
    allowfrom: credential.allowfrom,
    validUntil: credential.validUntil,
    createdBy: credential.createdBy,
    createdAt: credential.createdAt,
    lastChangeAt: credential.lastChangeAt,
    lastUsedAt: credential.lastUsedAt,
});

/** Can dynamic DNS be used now? { enabled, ready, reason } - for the status of the admin page. */
async function status() {
    if (!enabled()) return { enabled: false, ready: false, reason: 'Dynamic DNS is off (FREYA_DYNDNS_ENABLED)' };
    return { enabled: true, ...(await storage.transactionsReady()) };
}

// Why the name can not get addresses from a credential, or null. Read inside the transaction.
// types: the address types asked for; a record of them at the name with a planned switch (AES-42) belongs to its
// schedule, not to dynamic DNS: refused here, and the record service refuses a plan on a name enrolled here.
async function problemAt(zone, name, types) {
    if (!zone) return 'its zone is gone';
    if (zone.secondary) return `${zone.name} is a secondary zone`;
    if (name !== zone.name && !name.endsWith(`.${zone.name}`)) return `it is not inside ${zone.name}`;
    // a delegation at the name, or at a name between it and the zone: the addresses would belong to another zone
    const between = [];
    for (let at = name; at !== zone.name; at = at.slice(at.indexOf('.') + 1)) between.push(at);
    if (between.length && (await Record.exists({ zone: zone._id, type: 'NS', name: { $in: between } }))) return `${name} is delegated (an NS record at or above it)`;
    if (await Record.exists({ name, type: 'CNAME' })) return `${name} is a CNAME`;
    if (await Record.exists({ zone: zone._id, name, type: { $in: types }, ...PLANNED })) return `${name} has a record with a planned switch on or off`;
    return null;
}

// A record with something planned (AES-42)
const PLANNED = { $or: [{ activeFrom: { $type: 'date' } }, { activeUntil: { $type: 'date' } }] };

/** A credential that updates the name and type in the zone: the owner of that RRset (for the record service) */
const enrolled = (zoneId, name, type) => Credential.exists({ zone: zoneId, name, types: type });

function parseTypes(types) {
    if (!Array.isArray(types) || !types.length || types.some((type) => !TYPES.includes(type)) || new Set(types).size !== types.length) {
        throw dnsData.invalid({ types: 'types must be ["A"], ["AAAA"] or ["A", "AAAA"]' });
    }
    return TYPES.filter((type) => types.includes(type));
}

function parseValidUntil(value) {
    if (value === undefined || value === null || value === '') return null;
    const at = typeof value === 'string' ? new Date(value) : null;
    if (!at || Number.isNaN(at.getTime()) || at <= new Date()) throw dnsData.invalid({ validUntil: 'validUntil must be a date and time in the future, or null' });
    return at;
}

/** Enrolls a name: a new credential. Answers it with its key, which is shown this once. Admin only (the route). */
async function create(data, user) {
    dnsData.assertOnly(data, ['zone', 'name', 'types', 'label', 'allowfrom', 'validUntil']);
    if (!isId(data.zone)) throw new HttpError(404, 'Zone not found');
    const types = parseTypes(data.types);
    const label = data.label ?? '';
    if (typeof label !== 'string' || label.length > 100) throw dnsData.invalid({ label: 'label must be a text of at most 100 characters' });
    const allowfrom = data.allowfrom ?? [];
    if (!Array.isArray(allowfrom) || allowfrom.length > MAX_NETWORKS || !allowfrom.every((entry) => typeof entry === 'string' && parseNetwork(entry))) {
        throw dnsData.invalid({ allowfrom: `at most ${MAX_NETWORKS} addresses or networks, e.g. 192.168.1.0/24` });
    }
    const validUntil = parseValidUntil(data.validUntil);
    const ready = await storage.transactionsReady();
    if (!ready.ready) throw new HttpError(409, `Dynamic DNS can not be used: ${ready.reason}`);

    const key = crypto.randomBytes(32).toString('base64url');
    const username = `dyn-${crypto.randomBytes(12).toString('base64url')}`;
    const { credential, zoneName } = await storage.zoneWrite([data.zone], async () => {
        const zone = await zoneService.findZone(data.zone);
        zoneService.assertWritable(zone);
        const name = dnsData.parseOwnerName(data.name, zone.name);
        if (name.startsWith('*')) throw dnsData.invalid({ name: 'a wildcard name can not be updated dynamically' });
        const problem = await problemAt(zone, name, types);
        if (problem) throw new HttpError(409, `${name} can not get its addresses dynamically: ${problem}`);
        if ((await Credential.countDocuments({ zone: zone._id })) >= MAX_PER_ZONE) {
            throw new HttpError(409, `${zone.name} has ${MAX_PER_ZONE} dynamic DNS credentials already: revoke one first`);
        }
        const made = await new Credential({
            zone: zone._id, name, types, username, keyHash: hash(key).toString('hex'), label: label.trim(),
            allowfrom: allowfrom.map((entry) => entry.trim()), validUntil, createdBy: user?.username ?? null,
        }).save();
        return { credential: made, zoneName: zone.name };
    }, { transaction: 'required' }).catch((err) => {
        if (err instanceof storage.NoTransactionError) throw new HttpError(409, `Dynamic DNS can not be used: ${err.message}`);
        throw err;
    });
    logService.addInfoLogBasicInfoEntry('Dynamic DNS: a credential for ', credential.name, ' (', types.join(', '), ') was made by ', user?.username);
    return { ...present(credential, zoneName), key };
}

/** The credentials, of one zone or of all; never a key. */
async function list({ zone } = {}) {
    const filter = {};
    if (zone !== undefined) {
        if (!isId(zone)) throw new HttpError(404, 'Zone not found');
        filter.zone = zone;
    }
    const credentials = await Credential.find(filter).sort({ name: 1, createdAt: 1 }).lean();
    const names = new Map((await Zone.find({ _id: { $in: [...new Set(credentials.map((c) => String(c.zone)))] } }, 'name').lean()).map((z) => [String(z._id), z.name]));
    return credentials.map((credential) => present(credential, names.get(String(credential.zone))));
}

/** Revokes a credential: it is deleted, and an update that runs meanwhile does not commit (dynDnsService.update). */
async function remove(id) {
    const credential = isId(id) ? await Credential.findByIdAndDelete(id) : null;
    if (!credential) throw new HttpError(404, 'Credential not found');
    logService.addInfoLogBasicInfoEntry('Dynamic DNS: the credential of ', credential.name, ' was revoked');
    return { name: credential.name };
}

// "Authorization: Basic base64(username:key)" -> { username, key }, or null
function basic(header) {
    const match = /^Basic\s+([A-Za-z0-9+/=]{1,400})\s*$/i.exec(String(header ?? ''));
    if (!match) return null;
    const text = Buffer.from(match[1], 'base64').toString('utf8');
    const colon = text.indexOf(':');
    if (colon < 1 || colon > 64 || text.length - colon - 1 > 200) return null;
    return { username: text.slice(0, colon), key: text.slice(colon + 1) };
}

// The addresses asked for: "myip" (one or two, comma separated, at most one of each family), or else the address
// of the client. -> [{ type, target }] in the stored form, or a dyndns2 answer when they are not usable.
function wanted(myip, ip, types) {
    const texts = myip === undefined || myip === '' ? [plainIp(ip)] : typeof myip === 'string' ? myip.split(',').map((t) => plainIp(t.trim())) : null;
    if (!texts || texts.length > 2) return { answer: 'badrequest' };
    const list = [];
    for (const text of texts) {
        const family = net.isIP(text);
        if (!family) return { answer: 'badrequest' };
        const type = family === 4 ? 'A' : 'AAAA';
        if (list.some((item) => item.type === type)) return { answer: 'badrequest' };
        if (!types.includes(type)) return { answer: 'nohost' };
        list.push({ type, target: dnsData.parseRecordData(type, { target: text }).target });
    }
    return { list };
}

const reply = (status, answer, extra = {}) => ({ status, text: answer, ...extra });

/**
 * One dyndns2 update. request: { authorization, ip, query }. Answers { status, text, challenge? } - text is the dyndns2
 * answer (good, nochg, badauth, notfqdn, nohost, numhost, abuse, badrequest, 911). Never throws.
 */
async function update({ authorization, ip, query = {} }) {
    try {
        // a key in the URL is never used, and the request is refused, so that clients are not set up that way
        if (['password', 'pass', 'pwd', 'key', 'token'].some((field) => field in query)) return reply(400, 'badauth');
        const signIn = basic(authorization);
        if (!signIn) return reply(401, 'badauth', { challenge: true });
        const login = `dyndns:${signIn.username}`;
        let waiting;
        try {
            waiting = await loginGuard.check(login, ip);
        } catch (err) {
            if (err.status === 429) return reply(429, 'abuse');
            throw err;
        }
        const credential = await Credential.findOne({ username: signIn.username }).lean();
        const keyMatches = crypto.timingSafeEqual(hash(signIn.key), credential ? Buffer.from(credential.keyHash, 'hex') : NO_KEY);
        const valid = credential && keyMatches && !waiting && fromNetworks(ip, credential.allowfrom) && (!credential.validUntil || credential.validUntil > new Date());
        if (!valid) {
            if (!waiting) await loginGuard.failed(login, ip);
            else await loginGuard.seen(login, ip);
            logService.addInfoLogBasicInfoEntry('Dynamic DNS: an update was refused (bad credential) for ', signIn.username.slice(0, 64), ', from ', ip);
            return reply(401, 'badauth');
        }
        await loginGuard.succeeded(login, ip);

        const { hostname } = query;
        if (typeof hostname !== 'string' || !hostname.trim()) return reply(400, 'notfqdn');
        if (hostname.includes(',')) return reply(400, 'numhost');
        if (hostname.trim().toLowerCase().replace(/\.$/, '') !== credential.name) return reply(400, 'nohost');
        const asked = wanted(query.myip, ip, credential.types);
        if (asked.answer) return reply(400, asked.answer);

        const ready = await storage.transactionsReady();
        if (!ready.ready) {
            logService.addErrorLogErrorEntry('Dynamic DNS: an update of ', credential.name, ' was not made: ', ready.reason);
            return reply(503, '911');
        }

        const types = asked.list.map((item) => item.type);
        const outcome = await storage.zoneWrite([String(credential.zone)], async () => {
            const now = new Date();
            const zone = await Zone.findById(credential.zone).lean();
            const problem = await problemAt(zone, credential.name, types);
            if (problem) return { answer: 'nohost', status: 400, problem };
            const current = await Record.find({ zone: zone._id, name: credential.name, type: { $in: types }, transient: { $ne: true } }).lean();
            const same = asked.list.every(({ type, target }) => {
                const of = current.filter((record) => record.type === type);
                return of.length === 1 && of[0].active && of[0].data?.target === target;
            });
            // the credential as it is NOW, written in this transaction: a revoke or another update meanwhile conflicts
            const live = await Credential.findOneAndUpdate(
                {
                    _id: credential._id, keyHash: credential.keyHash, zone: credential.zone, name: credential.name, types: { $all: types },
                    $and: [
                        { $or: [{ validUntil: null }, { validUntil: { $gt: now } }] },
                        ...(same ? [] : [{ $or: [{ lastChangeAt: null }, { lastChangeAt: { $lte: new Date(now.getTime() - WAIT_MS) } }] }]),
                    ],
                },
                { $set: { lastUsedAt: now, ...(same ? {} : { lastChangeAt: now }) } },
                { returnDocument: 'after' }
            ).lean();
            if (!live) {
                const still = await Credential.exists({ _id: credential._id, keyHash: credential.keyHash, $or: [{ validUntil: null }, { validUntil: { $gt: now } }] });
                return still ? { answer: 'abuse', status: 429 } : { answer: 'badauth', status: 401 };
            }
            if (same) return { answer: 'nochg', status: 200 };

            for (const { type, target } of asked.list) {
                const old = current.filter((record) => record.type === type);
                await Record.deleteMany({ zone: zone._id, name: credential.name, type, transient: { $ne: true } });
                await new Record({ zone: zone._id, name: credential.name, type, ttl: old[0]?.ttl ?? TTL, data: { target }, active: true }).save();
            }
            await zoneService.bumpSerial(zone._id);
            await auditService.recordEvent({
                action: 'record.dyndns',
                actor: { id: null, username: login.slice(0, 64), via: 'dyndns' },
                target: { kind: 'zone', id: String(zone._id), name: credential.name },
                ip,
                details: { values: { credential: String(credential._id), types: types.join(',') } },
            });
            return { answer: 'good', status: 200 };
        }, { transaction: 'required' });

        const addresses = asked.list.map((item) => item.target).join(',');
        logService.addInfoLogBasicInfoEntry('Dynamic DNS: ', credential.name, ' ', outcome.answer, outcome.problem ? ` (${outcome.problem})` : '',
            ' by ', signIn.username.slice(0, 64), ', from ', ip);
        return reply(outcome.status, outcome.status === 200 ? `${outcome.answer} ${addresses}` : outcome.answer);
    } catch (err) {
        if (err instanceof storage.NoTransactionError) {
            logService.addErrorLogErrorEntry('Dynamic DNS: an update was not made: ', err.message);
            return reply(503, '911');
        }
        logService.addErrorLogErrorEntry('Dynamic DNS: an update failed: ', err.stack || err);
        return reply(500, '911');
    }
}

/** Deletes the credentials of a zone that is deleted: in its transaction (zoneService.deleteZone). */
const removeOfZone = (zoneId) => Credential.deleteMany({ zone: zoneId });

module.exports = { enabled, status, create, list, remove, update, removeOfZone, enrolled, MAX_PER_ZONE, WAIT_MS };
