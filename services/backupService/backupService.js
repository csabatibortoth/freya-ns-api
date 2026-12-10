// Moves the configuration of a system to another one: everything is exported as one JSON document,
// which the import of another system reads. The monitoring data is not part of it.
const { isDeepStrictEqual } = require('util');

const config = require('../../config/config');
const BlockList = require('../../model/mongoDB/blockListModel');
const BlockRule = require('../../model/mongoDB/blockRuleModel');
const BlockSettings = require('../../model/mongoDB/blockSettingsModel');
const Record = require('../../model/mongoDB/recordModel');
const User = require('../../model/mongoDB/userModel');
const Zone = require('../../model/mongoDB/zoneModel');
const blockingService = require('../blockingService/blockingService');
const blockListService = require('../blockingService/blockListService');
const blockRuleService = require('../blockingService/blockRuleService');
const dnsData = require('../dnsService/dnsData');
const recordService = require('../dnsService/recordService');
const zoneService = require('../dnsService/zoneService');
const HttpError = require('../httpError');
const logService = require('../logService/logService');

const FORMAT = 'freya-ns-api-export';
const FORMAT_VERSION = 1;
// zones: the zones with their records. records: the standalone records. users: with their password hashes.
// dnssec: the (encrypted) DNSSEC keys of the zones: only when asked for, like the users.
const SECTIONS = ['zones', 'records', 'blocking', 'users', 'dnssec'];
const DEFAULT_SECTIONS = ['zones', 'records', 'blocking'];
const EXISTING = ['skip', 'overwrite'];
const MAX_ERRORS = 100;
const PASSWORD_HASH = /^scrypt\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/;

const invalidDocument = (message) => new HttpError(400, `This is not an export that can be imported: ${message}`);

// The fields of `source` that are named and set.
const pick = (source, fields) =>
    Object.fromEntries(fields.filter((field) => source[field] !== undefined).map((field) => [field, source[field]]));

// ---- export -----------------------------------------------------------------------------------------------

function parseInclude(value) {
    if (value === undefined) return DEFAULT_SECTIONS;
    const sections = String(value).split(',').map((section) => section.trim()).filter(Boolean);
    const unknown = sections.filter((section) => !SECTIONS.includes(section));
    if (!sections.length || unknown.length) throw new HttpError(400, `include must be a list of: ${SECTIONS.join(', ')}`);
    return sections;
}

const exportRecord = ({ name, type, ttl, data, active, activeFrom, activeUntil }) => ({
    name, type, ttl, data, active,
    // the schedule (AES-42), only when something is planned
    ...(activeFrom ? { activeFrom: activeFrom.toISOString() } : {}), ...(activeUntil ? { activeUntil: activeUntil.toISOString() } : {}),
});

// The state and schedule of a record to restore (AES-42): a time that has passed since the backup was made is done as
// the schedule would have done it (from: on, until: off), a later one is planned again.
function restoredState(item) {
    const state = pick(item, ['active']);
    for (const field of ['activeFrom', 'activeUntil']) {
        if (item[field] === undefined || item[field] === null) continue;
        const at = dnsData.parseTime(item[field], field);
        if (at.getTime() > Date.now()) state[field] = item[field];
        else state.active = field === 'activeFrom';
    }
    // both passed: on, then off, as from comes before until; a start still to come: off until then (the record service)
    return state;
}

async function exportZones() {
    const [zones, records] = await Promise.all([
        Zone.find().sort({ name: 1 }).lean(),
        Record.find({ zone: { $ne: null }, transient: { $ne: true } }).sort({ name: 1, type: 1, _id: 1 }).lean(),
    ]);

    const byZone = new Map(zones.map((zone) => [String(zone._id), []]));
    for (const record of records) byZone.get(String(record.zone))?.push(exportRecord(record));

    return zones.map(({ _id, name, ttl, active, soa }) => ({ name, ttl, active, soa, records: byZone.get(String(_id)) }));
}

async function exportBlocking() {
    const [settings, lists, rules] = await Promise.all([
        blockingService.getSettings(),
        BlockList.find().sort({ name: 1, _id: 1 }).lean(),
        BlockRule.find().sort({ domain: 1 }).lean(),
    ]);
    return {
        settings,
        // The domains of a list are not exported: the importing system downloads the list itself.
        lists: lists.map(({ name, url, description, active }) => ({ name, url, description, active })),
        rules: rules.map(({ domain, action, includeSubdomains, comment, active }) => ({
            domain, action, includeSubdomains, comment, active,
        })),
    };
}

async function exportUsers() {
    const users = await User.find().select('+passwordHash').sort({ username: 1 }).lean();
    // the zone grants by the zone's NAME (AES-21): the ids differ on another server
    const names = new Map((await Zone.find().select('name').lean()).map((zone) => [String(zone._id), zone.name]));
    return users.map(({ username, email, displayName, role, active, passwordHash, allZones, zones }) => ({
        username, email, displayName, role, active, passwordHash,
        allZones: allZones ?? 'none',
        zones: (zones ?? []).filter((grant) => names.has(String(grant.zone))).map((grant) => ({ zone: names.get(String(grant.zone)), rights: grant.rights })),
    }));
}

// query: { include } - a comma separated list of sections; without it everything but the users.
async function exportData(query = {}, actor) {
    const sections = parseInclude(query.include);

    const data = {};
    if (sections.includes('zones')) data.zones = await exportZones();
    if (sections.includes('records')) data.records = (await Record.find({ zone: null, transient: { $ne: true } }).sort({ name: 1, type: 1, _id: 1 }).lean()).map(exportRecord);
    if (sections.includes('blocking')) data.blocking = await exportBlocking();
    if (sections.includes('users')) data.users = await exportUsers();
    if (sections.includes('dnssec')) data.dnssec = await require('../dnsService/dnssecService').exportKeys();

    logService.addSecurityLogInfoEntry('Export of ', sections.join(', '), ' by ', actor?.username);
    return { format: FORMAT, formatVersion: FORMAT_VERSION, version: config.version, exportedAt: new Date(), data };
}

// ---- import -----------------------------------------------------------------------------------------------

function assertDocument(document) {
    if (!dnsData.isObject(document) || document.format !== FORMAT) {
        throw invalidDocument(`its format must be "${FORMAT}"`);
    }
    if (document.formatVersion !== FORMAT_VERSION) {
        throw invalidDocument(`its formatVersion is ${document.formatVersion}, and this system reads ${FORMAT_VERSION}`);
    }
    const { data } = document;
    if (!dnsData.isObject(data)) throw invalidDocument('data must be an object');

    const lists = { zones: data.zones, records: data.records, users: data.users, dnssec: data.dnssec };
    if (data.blocking !== undefined) {
        if (!dnsData.isObject(data.blocking)) throw invalidDocument('data.blocking must be an object');
        lists['blocking.lists'] = data.blocking.lists;
        lists['blocking.rules'] = data.blocking.rules;
    }
    for (const [name, list] of Object.entries(lists)) {
        if (list !== undefined && !Array.isArray(list)) throw invalidDocument(`data.${name} must be a list`);
    }
    return data;
}

// The errors of an item that are about the item, and must not stop the import of the others.
function describeError(err) {
    if (err instanceof HttpError) return { error: err.message, details: err.details };
    if (err.name === 'ValidationError') return { error: err.message };
    if (err.code === 11000) return { error: `Already in use: ${Object.keys(err.keyPattern || {}).join(', ') || 'value'}` };
    return null;
}

function requireObject(item) {
    if (!dnsData.isObject(item)) throw new HttpError(400, 'must be an object');
}

// With dryRun (AES-5) every check of a real import runs and nothing is written. What would have been added by then is
// kept in `planned`, so that the items of the same document meet each other as they would for real.
class Import {
    constructor(existing, actor, dryRun) {
        this.overwrite = existing === 'overwrite';
        this.actor = actor;
        this.dryRun = dryRun;
        this.report = { existing, ...(dryRun ? { dryRun: true } : {}), errors: [] };
        // zones: name -> document; records, lists, rules, users: documents; admins: the counted admins as they would be
        this.planned = { zones: new Map(), records: [], lists: [], rules: [], users: [], admins: null };
    }

    options(extra = {}) {
        return { dryRun: this.dryRun, planned: this.dryRun ? this.planned : undefined, ...extra };
    }

    // Imports every item of a section with `importItem`, which answers "created", "updated" or
    // "skipped". An item that is refused is counted as failed, and the import goes on.
    async section(name, items, labelOf, importItem) {
        const counts = (this.report[name] ??= { created: 0, updated: 0, skipped: 0, failed: 0 });
        for (const item of items ?? []) {
            try {
                requireObject(item);
                counts[await importItem(item)] += 1;
            } catch (err) {
                const described = describeError(err);
                if (!described) throw err;
                counts.failed += 1;
                if (this.report.errors.length < MAX_ERRORS) {
                    this.report.errors.push({ section: name, item: dnsData.isObject(item) ? labelOf(item) : null, ...described });
                }
            }
        }
    }

    // The signing keys of a zone, as an export with include=dnssec holds them
    async dnssec(item) {
        const name = dnsData.parseZoneName(item.zone);
        const zone = this.planned.zones.get(name) ?? (await Zone.findOne({ name }));
        if (!zone) throw new HttpError(400, 'The zone is not here: import it before its keys');
        if (zone.secondary) return 'skipped';
        const written = await require('../dnsService/dnssecService').restoreKeys(zone, item.keys, { replace: this.overwrite, dryRun: this.dryRun });
        if (!written) return 'skipped';
        if (!this.dryRun) logService.addSecurityLogInfoEntry('DNSSEC keys imported for ', name, ' by ', this.actor?.username);
        return this.overwrite && !this.dryRun ? 'updated' : 'created';
    }

    async zone(item) {
        const name = dnsData.parseZoneName(item.name);
        const fields = pick(item, ['soa', 'ttl', 'active']);

        const planned = this.planned.zones.get(name);
        let zone = planned ?? (await Zone.findOne({ name }));
        let outcome = 'skipped';
        // a copy of the zone of another name server (AES-28) comes by zone transfer from there: the import leaves it,
        // with its records, and says so
        if (zone?.secondary) {
            (this.report.secondaryZones ??= []).push(name);
            return 'skipped';
        }
        if (!zone) {
            const created = await zoneService.createZone({ name, ...fields }, this.actor, this.options());
            zone = this.dryRun ? created : await zoneService.findZone(created.id);
            if (this.dryRun) this.planned.zones.set(name, zone);
            outcome = 'created';
        } else if (this.overwrite) {
            await zoneService.updateZone(zone.id, fields, this.actor, this.options(this.dryRun ? { doc: zone } : {}));
            outcome = 'updated';
        }

        // Also for a zone that is kept as it is: the records it does not have yet are added.
        if (item.records !== undefined && !Array.isArray(item.records)) throw new HttpError(400, 'records must be a list');
        await this.records(item.records, zone);
        // Adding the records raised the serial. A zone that was moved here as a whole is the same
        // zone as it was, so it keeps the serial it was exported with.
        if (outcome === 'created' && !this.dryRun) {
            await Zone.updateOne({ _id: zone._id }, { 'soa.serial': zone.soa.serial }, { timestamps: false });
        }
        return outcome;
    }

    records(items, zone = null) {
        const where = zone ? ` in ${zone.name}` : '';
        return this.section('records', items, (item) => `${item.type} ${item.name}${where}`, (item) => this.record(item, zone));
    }

    async record(item, zone) {
        const zoneId = zone ? zone.id : null;
        const type = dnsData.parseType(item.type);
        const name = zone
            ? dnsData.parseOwnerName(item.name, zone.name)
            : dnsData.parseDomainName(item.name, { wildcard: true });
        const data = dnsData.parseRecordData(type, item.data);

        // A record is the same one when its name, type and data are the same; the rest can be overwritten.
        const inZone = this.dryRun && zone ? { zone } : {};
        const found =
            this.planned.records.find((record) => String(record.zone) === String(zone ? zone._id : null) && record.name === name && record.type === type && isDeepStrictEqual(record.data, data)) ??
            (await Record.findOne({ zone: zone ? zone._id : null, name, type, data }));
        if (!found) {
            const created = await recordService.createRecord(zoneId, { name, type, data, ...pick(item, ['ttl']), ...restoredState(item) }, this.actor, this.options(inZone));
            if (this.dryRun) this.planned.records.push(created);
            return 'created';
        }
        if (!this.overwrite) return 'skipped';
        // A backup is the whole state of a record: what it does not say is the default. An import of records only (CSV,
        // templates: AES-40) can not say whether the record is on or planned: its state and schedule are kept unless given.
        const change = this.recordsOnly
            ? { ttl: item.ttl ?? null, ...pick(item, ['active']) }
            : { ttl: item.ttl ?? null, active: true, activeFrom: null, activeUntil: null, ...restoredState(item) };
        await recordService.updateRecord(zoneId, found.id, change, this.actor, this.options(this.dryRun ? { ...inZone, doc: found } : {}));
        return 'updated';
    }

    async blockList(item) {
        let url = item.url;
        try {
            url = new URL(String(item.url).trim()).href;
        } catch {
            // Not a URL: creating the list reports it.
        }

        const found = this.planned.lists.find((list) => list.url === url) ?? (await BlockList.findOne({ url }));
        if (!found) {
            const created = await blockListService.createList(pick(item, ['name', 'url', 'description', 'active']), this.actor, this.options());
            if (this.dryRun) this.planned.lists.push(created);
            return 'created';
        }
        if (!this.overwrite) return 'skipped';
        await blockListService.updateList(found.id, pick(item, ['name', 'description', 'active']), this.actor, this.options(this.dryRun ? { doc: found } : {}));
        return 'updated';
    }

    async blockRule(item) {
        const domain = dnsData.parseDomainName(item.domain, { field: 'domain' });
        const fields = pick(item, ['action', 'includeSubdomains', 'comment', 'active']);

        const found = this.planned.rules.find((rule) => rule.domain === domain) ?? (await BlockRule.findOne({ domain }));
        if (!found) {
            const created = await blockRuleService.createRule({ domain, ...fields }, this.actor, this.options());
            if (this.dryRun) this.planned.rules.push(created);
            return 'created';
        }
        if (!this.overwrite) return 'skipped';
        await blockRuleService.updateRule(found.id, fields, this.actor, this.options(this.dryRun ? { doc: found } : {}));
        return 'updated';
    }

    // The settings are one item: they are imported when this system has none of its own yet, or to overwrite them.
    async blockSettings(settings) {
        if (settings === undefined) return;
        if (!this.overwrite && (await BlockSettings.exists({ _id: BlockSettings.ID }))) {
            this.report.blockSettings = 'skipped';
            return;
        }
        try {
            requireObject(settings);
            await blockingService.updateSettings(pick(settings, ['enabled', 'mode']), this.actor, this.options());
            this.report.blockSettings = 'updated';
        } catch (err) {
            const described = describeError(err);
            if (!described) throw err;
            this.report.blockSettings = 'failed';
            this.report.errors.push({ section: 'blockSettings', item: null, ...described });
        }
    }

    async user(item) {
        if (typeof item.passwordHash !== 'string' || !PASSWORD_HASH.test(item.passwordHash)) {
            throw new HttpError(400, 'passwordHash must be the password hash of an export');
        }
        const username = typeof item.username === 'string' ? item.username.trim().toLowerCase() : item.username;
        const fields = pick(item, ['email', 'displayName', 'role', 'active', 'passwordHash', 'allZones']);
        // an export of an older version has no zone access: as when they were migrated (AES-21)
        if (fields.allZones === undefined) fields.allZones = User.roleName(fields.role) === 'admin' || config.dnsWriteRoles.includes(User.roleName(fields.role)) ? 'edit' : 'read';
        // zone grants by name; a zone that is not here is left out
        if (Array.isArray(item.zones)) {
            const wanted = item.zones.filter((grant) => typeof grant?.zone === 'string' && ['read', 'edit'].includes(grant.rights));
            const ids = new Map((await Zone.find({ name: { $in: wanted.map((grant) => grant.zone) } }).select('name').lean()).map((zone) => [zone.name, zone._id]));
            for (const [name, zone] of this.planned.zones) ids.set(name, zone._id);
            fields.zones = wanted.filter((grant) => ids.has(grant.zone)).map((grant) => ({ zone: ids.get(grant.zone), rights: grant.rights }));
        }
        const adminGuard = require('../userService/adminGuard');

        const found = typeof username === 'string' ? this.planned.users.find((user) => user.username === username) ?? (await User.findOne({ username })) : null;
        if (this.dryRun) return this.planUser(found, { username, ...fields }, adminGuard);
        if (!found) {
            const created = await User.create({ username, ...fields });
            if (adminGuard.isEffectiveAdmin(created)) await adminGuard.addAdmin(created._id); // counted last (AES-21)
            logService.addSecurityLogInfoEntry('User imported: ', username, ' by ', this.actor?.username);
            return 'created';
        }
        // The account that runs the import is never changed by it: it must not lock itself out.
        if (!this.overwrite || found.id === this.actor?.id) return 'skipped';

        found.set(fields);
        found.tokenVersion += 1; // the sessions of the account as it was stop working
        found.apiTokenEpoch = (found.apiTokenEpoch ?? 0) + 1; // and its API tokens (AES-20)
        // the guard first when the user stops being an admin, last when they become one (AES-21)
        const demoted = !adminGuard.isEffectiveAdmin(found) && (await adminGuard.isCounted(found._id));
        if (!adminGuard.isEffectiveAdmin(found)) await adminGuard.removeAdmin(found._id);
        try {
            await found.save();
        } catch (err) {
            if (demoted) await adminGuard.addAdmin(found._id); // refused (e-mail in use): still the admin it was
            throw err;
        }
        if (adminGuard.isEffectiveAdmin(found)) await adminGuard.addAdmin(found._id);
        logService.addSecurityLogInfoEntry('User overwritten by import: ', username, ' by ', this.actor?.username);
        return 'updated';
    }

    // What user() would do, with the checks that the database and the last-admin guard make when it writes
    async planUser(found, { username, ...fields }, adminGuard) {
        if (found && (!this.overwrite || found.id === this.actor?.id)) return 'skipped';
        // a copy: an item that is refused must leave what is planned as it was
        const user = found ? User.hydrate(found.toObject()) : new User({ username, ...fields });
        if (found) user.set(fields);
        await user.validate();
        // of the accounts that are planned, their planned e-mail counts, not the stored one
        const taken =
            this.planned.users.some((other) => other.id !== user.id && other.email === user.email) ||
            (await User.exists({ email: user.email, _id: { $nin: [user._id, ...this.planned.users.map((other) => other._id)] } }));
        if (taken) throw new HttpError(409, 'Already in use: email');
        this.planned.admins ??= new Set(await adminGuard.counted());
        const { admins } = this.planned;
        if (found && !adminGuard.isEffectiveAdmin(user) && admins.has(user.id)) {
            if (admins.size === 1) throw new HttpError(409, 'The last admin can not be removed, demoted or deactivated');
            admins.delete(user.id);
        }
        if (adminGuard.isEffectiveAdmin(user)) admins.add(user.id);
        this.planned.users = [...this.planned.users.filter((other) => other.id !== user.id), user];
        return found ? 'updated' : 'created';
    }
}

// Imports an export. What is not there yet is created; what is there already is kept, or with
// query.existing = "overwrite" updated from the export. Nothing is ever deleted.
// The import is not all-or-nothing: an item that is refused is reported, and the others are imported.
// query.dryRun = "true": the same report, and nothing is written (AES-5).
// { existing, dryRun } of the query of an import
function importQuery(query) {
    const existing = query.existing ?? 'skip';
    if (!EXISTING.includes(existing)) throw new HttpError(400, `existing must be one of: ${EXISTING.join(', ')}`);
    const dryRun = query.dryRun ?? 'false';
    // anything else is refused: a mistyped value must not import for real
    if (!['true', 'false'].includes(dryRun)) throw new HttpError(400, 'dryRun must be true or false');
    return { existing, dryRun: dryRun === 'true' };
}

// recordsOnly: the source can not say whether a record is on or planned (a zone file, AES-122): an overwrite keeps
// the record's state and schedule, as the CSV import does. A backup (the default) is the whole state.
async function importData(document, query = {}, actor, { recordsOnly = false } = {}) {
    const data = assertDocument(document);
    const { existing, dryRun } = importQuery(query);
    const run = new Import(existing, actor, dryRun);
    run.recordsOnly = recordsOnly;
    if (data.zones) await run.section('zones', data.zones, (item) => item.name, (item) => run.zone(item));
    if (data.records) await run.records(data.records);
    if (data.blocking) {
        await run.blockSettings(data.blocking.settings);
        if (data.blocking.lists) await run.section('blockLists', data.blocking.lists, (item) => item.url, (item) => run.blockList(item));
        if (data.blocking.rules) await run.section('blockRules', data.blocking.rules, (item) => item.domain, (item) => run.blockRule(item));
    }
    if (data.users) await run.section('users', data.users, (item) => item.username, (item) => run.user(item));
    // after the zones: the keys go to zones that are there, or planned in a dry run
    if (data.dnssec) await run.section('dnssec', data.dnssec, (item) => item.zone, (item) => run.dnssec(item));

    logService.addSecurityLogInfoEntry(run.dryRun ? 'Import dry run (existing: ' : 'Import (existing: ', existing, ') by ', actor?.username);
    return run.report;
}

// The records of one zone (zone: its document), from the CSV import or a record template (AES-40): the same checks,
// "existing" and dry run as the import of an export, and the same report. items: [{ line?, name, type, data, ttl?,
// active? }]; an error names the line of the file when there is one.
async function importRecords(zone, items, query = {}, actor) {
    const { existing, dryRun } = importQuery(query);
    const run = new Import(existing, actor, dryRun);
    run.recordsOnly = true;
    await run.section('records', items, (item) => `${item.line ? `line ${item.line}: ` : ''}${item.type} ${item.name}`, (item) => run.record(item, zone));
    logService.addSecurityLogInfoEntry(run.dryRun ? 'Record import dry run (existing: ' : 'Record import (existing: ', existing, ') into ', zone.name, ' by ', actor?.username);
    return run.report;
}

module.exports = {
    importRecords,
    parseInclude,
    exportData,
    importData,
};
