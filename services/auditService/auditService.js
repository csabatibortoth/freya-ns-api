// The audit trail (AES-22): who changed which zone, record, rule, setting or user, when, from where, and how it ended.
//
// A change is audited FIRST: `audited(action)` is a route middleware that writes the event as "pending" before the
// route does anything, and refuses the request with 503 when that write fails, so no change is ever made without its
// event. When the answer has been sent, the event gets its outcome (ok, denied, failed). MongoDB here usually has no
// transactions, so this is an intent and an outcome, not one atomic step: an event that stays pending (the server
// stopped in between) is marked "unknown" by the sweep, and "unknown" says nothing about whether the change happened.
//
// What is stored: the names of the fields that were sent, and the values only of a few fields known to be harmless
// (allow-list below). Never a password, hash, token, key or other secret, and never the value of a DNS record: a TXT
// record can hold a verification token. Each event is at most about 2 KB.
//
// Sign-in events are written without blocking the sign-in, and at most 20 per minute per address and 200 per minute
// in all; over that, one summary event per address and minute counts them (so a flood is counted, not stored).
const crypto = require('crypto');
const cron = require('node-cron');

const config = require('../../config/config');
const AuditEvent = require('../../model/mongoDB/auditEventModel');
const AuditCounter = require('../../model/mongoDB/auditCounterModel');
const HttpError = require('../httpError');
const logService = require('../logService/logService');
const { escapeRegex, parsePaging, findPage } = require('../listQuery');

const MINUTE = 60 * 1000;
const DAY = 24 * 60 * MINUTE;
const PENDING_FOR = 2 * MINUTE;
const MAX_DETAILS = 2048;
const SIGN_IN_LIMITS = { address: 20, total: 200 };
// Fields whose values are stored: none of them can hold a secret or the data of a DNS record.
const VALUE_FIELDS = new Set(['ttl', 'type', 'active', 'enabled', 'role', 'name', 'username', 'mode', 'include', 'existing', 'allZones', 'rights']);
const FIELD_NAME = /^[A-Za-z0-9_.-]{1,64}$/;

const digest = (...parts) => crypto.createHash('sha256').update(parts.join('\0')).digest('hex');
const expiresAt = (at) => (config.auditRetentionDays > 0 ? new Date(at.getTime() + config.auditRetentionDays * DAY) : undefined);
// ::ffff:192.0.2.1 (an IPv4 client of a dual-stack socket) as 192.0.2.1
const address = (ip) => (typeof ip === 'string' ? ip.replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1') : null);
const short = (value, max = 200) => (typeof value === 'string' ? value.slice(0, max) : value == null ? null : String(value).slice(0, max));

// Writes that run after an answer was sent; tests wait for them with settled().
const inFlight = new Set();
function track(promise) {
    const tracked = promise.catch((err) => logService.addErrorLogErrorEntry('Audit: ', err.stack || err)).finally(() => inFlight.delete(tracked));
    inFlight.add(tracked);
    return tracked;
}
const settled = () => Promise.all([...inFlight]);

function actorOf(req) {
    const user = req.user;
    if (!user) return { id: null, username: null, via: 'none' };
    if (!user.id) return { id: null, username: short(user.username, 64), via: 'anonymous' };
    // token: a sign-in of a person; apiToken: an API token of the user (AES-20), named in the details
    return { id: user.id, username: short(user.username, 64), via: user.token ? 'apiToken' : 'token' };
}

/** The names of the fields of an object, and the values of the harmless ones (VALUE_FIELDS). */
function describe(object) {
    if (!object || typeof object !== 'object' || Array.isArray(object)) return undefined;
    const fields = Object.keys(object).filter((field) => FIELD_NAME.test(field)).slice(0, 40);
    if (!fields.length) return undefined;
    const values = {};
    for (const field of fields) {
        const value = object[field];
        if (!VALUE_FIELDS.has(field)) continue;
        if (typeof value === 'number' || typeof value === 'boolean' || (typeof value === 'string' && value.length <= 100)) values[field] = value;
    }
    return Object.keys(values).length ? { fields, values } : { fields };
}

/** What a request sent: its body and query described by describe(), within MAX_DETAILS. */
function detailsOf(req) {
    const details = {};
    const body = describe(req.body);
    const query = describe(req.query);
    if (body) details.body = body;
    if (query) details.query = query;
    if (!Object.keys(details).length) return undefined;
    if (JSON.stringify(details).length <= MAX_DETAILS) return details;
    // too large: the names only, as many as fit
    const names = [...(body?.fields ?? []), ...(query?.fields ?? [])];
    while (names.length && JSON.stringify(names).length > MAX_DETAILS - 32) names.pop();
    return { fields: names, truncated: true };
}

const outcomeOf = (status) => (status < 400 ? 'ok' : status === 401 || status === 403 ? 'denied' : 'failed');

/**
 * Route middleware: audits the request as `action` (e.g. 'zone.update').
 * target: { kind, param } - the kind of what is changed and the route parameter that holds its id (when there is one).
 * The answer may name the target too: its id, and its name (or username) and type, are taken from the JSON sent back.
 */
function audited(action, { kind = null, param = null } = {}) {
    const middleware = async (req, res, next) => {
        const at = new Date();
        let event;
        try {
            event = await AuditEvent.create({
                at,
                actor: actorOf(req),
                action,
                target: { kind, id: param ? short(req.params[param], 64) : null, name: null },
                outcome: 'pending',
                ip: address(req.ip),
                expiresAt: expiresAt(at),
            });
        } catch (err) {
            logService.addErrorLogErrorEntry('Audit: the event of ', action, ' could not be written, the change is refused: ', err.message);
            throw Object.assign(new HttpError(503, 'The change was not made: the audit trail can not be written'), { expose: true });
        }

        const named = {};
        const json = res.json.bind(res);
        res.json = (body) => {
            if (body && typeof body === 'object' && !Array.isArray(body)) {
                if (body.id != null) named.id = short(body.id, 64);
                const name = body.name ?? body.username;
                if (typeof name === 'string') named.name = short(name);
                if (typeof body.type === 'string') named.type = short(body.type, 16);
            }
            return json(body);
        };
        res.once('finish', () => {
            const set = { outcome: outcomeOf(res.statusCode), status: res.statusCode };
            const details = detailsOf(req);
            if (details) set.details = details;
            // which API token acted (AES-20): its id, never its secret
            if (req.user?.token) set.details = { ...(details ?? {}), apiToken: short(req.user.token.id, 64) };
            if (named.id && !param) set['target.id'] = named.id;
            if (named.name) set['target.name'] = named.type ? `${named.name} (${named.type})` : named.name;
            // a target the client must not be shown (e.g. the account of a password-reset link) is set by the route here
            const hidden = res.locals.auditTarget;
            if (hidden) {
                if (hidden.kind) set['target.kind'] = short(hidden.kind, 32);
                if (hidden.id) set['target.id'] = short(String(hidden.id), 64);
                if (hidden.name) set['target.name'] = short(hidden.name);
            }
            // also when the sweep already called it unknown: a slow change that finished after all has its outcome
            const write = (fields) => track(AuditEvent.updateOne({ _id: event._id, outcome: { $in: ['pending', 'unknown'] } }, { $set: fields }));
            // A route can tell that the change failed although its answer is a success (a block list whose download
            // failed is answered with the list and its error): res.locals.auditOutcome = 'failed'. A change that goes
            // on after the answer (a download in the background) sets res.locals.auditLater, a promise of its outcome:
            // the event stays pending until then.
            if (res.statusCode < 400 && res.locals.auditOutcome) set.outcome = res.locals.auditOutcome;
            const later = res.statusCode < 400 ? res.locals.auditLater : null;
            if (!later) return write(set);
            const { outcome: _pending, ...known } = set;
            write(known);
            track(Promise.resolve(later).then((outcome) => write({ outcome: outcome || 'ok' }), () => write({ outcome: 'failed' })));
        });
        next();
    };
    middleware.auditAction = action;
    return middleware;
}

/**
 * A change made outside of a route (e.g. the scheduled synchronization of a secondary): the same rule, audit first.
 * Writes the pending event, or throws a 503 error when it can not (the caller must then not make the change).
 * Returns finish({ outcome: 'ok' | 'failed', details }), which never throws.
 * actor: { id, username, via } - default the server itself.
 */
async function begin(action, { actor = { id: null, username: null, via: 'system' }, target = {}, details } = {}) {
    const at = new Date();
    let event;
    try {
        event = await AuditEvent.create({
            at, actor, action, outcome: 'pending',
            target: { kind: target.kind ?? null, id: target.id ? short(String(target.id), 64) : null, name: target.name ? short(target.name) : null },
            details, expiresAt: expiresAt(at),
        });
    } catch (err) {
        logService.addErrorLogErrorEntry('Audit: the event of ', action, ' could not be written, the change is refused: ', err.message);
        throw Object.assign(new HttpError(503, 'The change was not made: the audit trail can not be written'), { expose: true });
    }
    return ({ outcome = 'ok', details: more } = {}) => track(AuditEvent.updateOne(
        { _id: event._id, outcome: { $in: ['pending', 'unknown'] } },
        { $set: { outcome, ...(more ? { details: more } : {}) } }
    ));
}

/**
 * A change of the server's own (a schedule): begin(), the work, then its outcome. When the event can not be
 * written, the work is NOT done and the 503 error is thrown. A failure of the work is recorded as failed (without
 * its message, which may hold internals) and thrown again. Of a result:
 *   details(result) - details of what was done; outcome(result) - 'failed' for work that reports a failure in its
 *   result instead of throwing (a block-list download records its error on the list).
 */
async function run(action, options, work, { details: resultDetails = () => undefined, outcome: resultOutcome = () => 'ok' } = {}) {
    const finish = await begin(action, options);
    let result;
    try {
        result = await work();
    } catch (err) {
        await finish({ outcome: 'failed', details: options?.details });
        throw err;
    }
    const more = resultDetails(result);
    await finish({ outcome: resultOutcome(result) || 'ok', details: more ? { ...(options?.details ?? {}), ...more } : options?.details });
    return result;
}

/**
 * A change made in a transaction (AES-38, dynamic DNS): its event is written in the same transaction, finished (ok),
 * so the change and its event are committed together or not at all. Throws when it can not be written: the caller's
 * transaction then fails, and nothing is changed.
 */
async function recordEvent({ action, actor, target = {}, ip = null, details }) {
    const at = new Date();
    await AuditEvent.create({
        at, actor, action, outcome: 'ok', ip: address(ip), details, expiresAt: expiresAt(at),
        target: { kind: target.kind ?? null, id: target.id ? short(String(target.id), 64) : null, name: target.name ? short(target.name) : null },
    });
}

/** Counts one sign-in event of this minute: { own, all } - the counts of its address and of all addresses. */
async function withinSignInLimits(ip, at) {
    const minute = Math.floor(at.getTime() / MINUTE);
    const bump = (key) => AuditCounter.findOneAndUpdate(
        { key },
        { $inc: { count: 1 }, $setOnInsert: { expiresAt: new Date((minute + 2) * MINUTE) } },
        { upsert: true, returnDocument: 'after', lean: true }
    );
    const [own, all] = await Promise.all([bump(digest('address', ip, minute)), bump(digest('total', minute))]);
    return { own: own.count, all: all.count };
}

/**
 * A sign-in event: { action: 'auth.login' | 'auth.logout', outcome, user (when the account is known), ip, reason }.
 * Never blocks and never throws. The name typed for an unknown account is NOT stored: people type passwords there.
 */
function recordSignIn({ action, outcome, user = null, ip = null, reason, via = 'password' }) {
    return track((async () => {
        const at = new Date();
        const actor = user ? { id: String(user._id ?? user.id), username: short(user.username, 64), via } : { id: null, username: null, via: 'none' };
        const details = reason ? { reason: short(reason, 64) } : undefined;
        const { own, all } = await withinSignInLimits(ip ?? 'unknown', at);
        if (own <= SIGN_IN_LIMITS.address && all <= SIGN_IN_LIMITS.total) {
            await AuditEvent.create({ at, actor, action, target: { kind: 'user', id: actor.id, name: actor.username }, outcome, ip: address(ip), details, expiresAt: expiresAt(at) });
            return;
        }
        // Over a limit: counted in a summary. While the total is within its limit, one summary per address (the
        // events and summaries of a minute together stay within that limit); over the total, ONE summary for the
        // minute, whatever the number of addresses (Gordon's review: a flood from many addresses stays bounded).
        const minute = Math.floor(at.getTime() / MINUTE);
        const overall = all > SIGN_IN_LIMITS.total;
        await AuditEvent.updateOne(
            { bucket: overall ? digest('suppressed-all', minute) : digest('suppressed', ip ?? 'unknown', minute) },
            {
                $inc: { 'details.count': 1 },
                $max: { 'details.lastAt': at },
                $setOnInsert: { at, actor: { id: null, username: null, via: 'none' }, action: 'auth.suppressed', outcome: 'suppressed', ip: overall ? null : address(ip), expiresAt: expiresAt(at) },
            },
            { upsert: true }
        );
    })());
}

/** Events that stayed pending longer than a request can take: the server stopped in between. */
async function sweep(now = Date.now()) {
    const { modifiedCount } = await AuditEvent.updateMany({ outcome: 'pending', at: { $lt: new Date(now - PENDING_FOR) } }, { $set: { outcome: 'unknown' } });
    if (modifiedCount) logService.addSecurityLogWarnEntry('Audit: ', modifiedCount, ' change(s) without a known outcome (the server stopped while making them)');
    return modifiedCount;
}

function startSchedule() {
    sweep().catch((err) => logService.addErrorLogErrorEntry('Audit sweep: ', err.message));
    return cron.schedule('*/5 * * * *', () => sweep().catch((err) => logService.addErrorLogErrorEntry('Audit sweep: ', err.message)));
}

const OUTCOMES = new Set(['pending', 'ok', 'denied', 'failed', 'unknown', 'suppressed']);
const parseDate = (value, field) => {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) throw new HttpError(400, `${field} must be a date`);
    return date;
};

function toPublic(event) {
    const { _id, bucket, expiresAt: _expires, ...rest } = event;
    return { id: String(_id), ...rest };
}

// query: from, to (dates), actor (user name), actorId, action (a prefix: 'zone' or 'zone.update'), kind, targetId,
// outcome, page, limit. Newest first.
async function listEvents(query = {}) {
    const filter = {};
    if (query.from || query.to) {
        filter.at = {};
        if (query.from) filter.at.$gte = parseDate(query.from, 'from');
        if (query.to) filter.at.$lte = parseDate(query.to, 'to');
    }
    if (typeof query.actor === 'string' && query.actor) filter['actor.username'] = query.actor.trim().toLowerCase();
    if (typeof query.actorId === 'string' && query.actorId) filter['actor.id'] = query.actorId;
    if (typeof query.action === 'string' && query.action) filter.action = { $regex: `^${escapeRegex(query.action.slice(0, 64))}` };
    if (typeof query.kind === 'string' && query.kind) filter['target.kind'] = query.kind;
    if (typeof query.targetId === 'string' && query.targetId) filter['target.id'] = query.targetId;
    if (query.outcome !== undefined) {
        if (!OUTCOMES.has(query.outcome)) throw new HttpError(400, `outcome must be one of: ${[...OUTCOMES].join(', ')}`);
        filter.outcome = query.outcome;
    }
    return findPage(AuditEvent, filter, parsePaging(query), { at: -1, _id: -1 }, toPublic);
}

module.exports = {
    recordEvent,
    audited, begin, run, recordSignIn, sweep, startSchedule, listEvents, settled, describe, SIGN_IN_LIMITS, PENDING_FOR };
