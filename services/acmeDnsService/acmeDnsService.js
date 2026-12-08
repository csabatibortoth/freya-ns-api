// An endpoint compatible with acme-dns (AES-4, https://github.com/joohoi/acme-dns): certbot, lego, acme.sh, Caddy and
// Traefik can prove a name through a zone of this server. The owner of a name points _acme-challenge.<name> (CNAME) at
// <subdomain>.<FREYA_ACMEDNS_ZONE>, and the client writes the proof there with a credential that can do nothing else.
//
// Unlike acme-dns, registering is not open: an admin makes the credentials. Off unless FREYA_ACMEDNS_ZONE is set.
// The records are transient (zonesProvider): served, but hidden from the lists, the export and the backup.
const crypto = require('crypto');

const config = require('../../config/config');
const Account = require('../../model/mongoDB/acmeDnsAccountModel');
const Record = require('../../model/mongoDB/recordModel');
const zones = require('../certificateService/zonesProvider');
const { parseNetwork, fromNetworks } = require('../apiTokenService/apiTokenService');
const HttpError = require('../httpError');
const logService = require('../logService/logService');

const VALUE = /^[A-Za-z0-9_-]{43}$/;
const MAX_ACCOUNTS = 200;
const MAX_NETWORKS = 16;
const TTL = 1;

const hash = (key) => crypto.createHash('sha256').update(String(key)).digest();
const enabled = () => Boolean(config.acmeDnsZone);
const fulldomain = (subdomain) => `${subdomain}.${config.acmeDnsZone}`;

const present = (account) => ({
    id: String(account._id),
    label: account.label,
    username: account.username,
    subdomain: account.subdomain,
    fulldomain: fulldomain(account.subdomain),
    allowfrom: account.allowfrom,
    createdAt: account.createdAt,
    createdBy: account.createdBy,
    lastUsedAt: account.lastUsedAt,
});

// The zone must be one of this server that it may write: said when a credential is made, not first at an order
async function assertZone() {
    await zones.zoneFor(fulldomain('check')).catch((err) => {
        throw new HttpError(409, `The zone of FREYA_ACMEDNS_ZONE can not be used: ${err.message}`);
    });
}

async function register({ label = '', allowfrom = [] } = {}, user) {
    if (typeof label !== 'string' || label.length > 100) throw new HttpError(400, 'Validation failed', { label: 'a text of at most 100 characters' });
    if (!Array.isArray(allowfrom) || allowfrom.length > MAX_NETWORKS || !allowfrom.every((entry) => typeof entry === 'string' && parseNetwork(entry))) {
        throw new HttpError(400, 'Validation failed', { allowfrom: `at most ${MAX_NETWORKS} addresses or networks, e.g. 192.168.1.0/24` });
    }
    await assertZone();
    if ((await Account.countDocuments()) >= MAX_ACCOUNTS) throw new HttpError(409, `There are ${MAX_ACCOUNTS} credentials already: delete one first`);

    const password = crypto.randomBytes(30).toString('base64url');
    const account = await Account.create({
        username: crypto.randomUUID(), keyHash: hash(password).toString('hex'), subdomain: crypto.randomUUID(),
        label: label.trim(), allowfrom: allowfrom.map((entry) => entry.trim()), createdBy: user?.username ?? null,
    });
    // the fields of acme-dns; the password is shown this once
    return { id: String(account._id), username: account.username, password, fulldomain: fulldomain(account.subdomain), subdomain: account.subdomain, allowfrom: account.allowfrom };
}

const queues = new Map(); // account id -> the publish that runs or waits last

// The name server answers what the account holds now, and nothing else, at its name. One at a time for an account, and
// what is stored when its turn comes: a slower, older update must not take back a newer value, or revive a deleted one.
function publish({ _id, subdomain }) {
    const id = String(_id);
    const run = (queues.get(id) ?? Promise.resolve()).catch(() => {}).then(async () => write(subdomain, (await Account.findById(id))?.values ?? []));
    queues.set(id, run);
    return run.finally(() => queues.get(id) === run && queues.delete(id));
}

async function write(subdomain, values) {
    const name = fulldomain(subdomain);
    const zone = await zones.zoneFor(name);
    await Record.deleteMany({ name, type: 'TXT', transient: true, 'data.target': { $nin: values } });
    for (const value of values) {
        const record = { zone: zone._id, name, type: 'TXT', 'data.target': value };
        await Record.updateOne(record, { $setOnInsert: { ttl: TTL, active: true, transient: true } }, { upsert: true });
    }
    await zones.touch(zone);
}

const refused = () => new HttpError(401, 'Unauthorized');

/** The account of X-Api-User / X-Api-Key. The same answer for an unknown user, a wrong key and a wrong address. */
async function accountOf({ username, key, ip }) {
    if (typeof username !== 'string' || typeof key !== 'string') throw refused();
    const account = await Account.findOne({ username });
    if (!account || !crypto.timingSafeEqual(hash(key), Buffer.from(account.keyHash, 'hex')) || !fromNetworks(ip, account.allowfrom)) {
        logService.addInfoLogBasicInfoEntry('acme-dns: an update was refused, from ', ip);
        throw refused();
    }
    return account;
}

/** POST /update of acme-dns, by the account that signed in. */
async function update(account, { ip, subdomain, txt }) {
    if (subdomain !== account.subdomain) throw refused();
    if (typeof txt !== 'string' || !VALUE.test(txt)) throw new HttpError(400, 'bad_txt');
    await assertZone();

    const kept = await Account.findOneAndUpdate(
        { _id: account._id },
        [{ $set: { values: { $slice: [{ $concatArrays: [{ $filter: { input: '$values', cond: { $ne: ['$$this', txt] } } }, [txt]] }, -2] }, lastUsedAt: new Date() } }],
        { returnDocument: 'after', updatePipeline: true }
    );
    if (!kept) throw refused(); // deleted meanwhile
    await publish(kept);
    logService.addInfoLogBasicInfoEntry('acme-dns: ', fulldomain(account.subdomain), ' was updated, from ', ip);
    return { txt };
}

const list = async () => (await Account.find().sort({ createdAt: 1 })).map(present);

async function remove(id) {
    const account = /^[0-9a-f]{24}$/.test(id) ? await Account.findByIdAndDelete(id) : null;
    if (!account) throw new HttpError(404, 'Credential not found');
    await publish(account).catch(() => {}); // a zone that is gone answers nothing anyway
}

module.exports = { enabled, register, accountOf, update, list, remove };
