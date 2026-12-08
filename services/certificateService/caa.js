// CAA for the names of this server's own certificate (AES-3, RFC 8659). A CAA record says which authority may issue for a
// name; with accounturi (RFC 8657) only with this server's account. Nothing is written here: the answer says what holds
// now and which record would restrict a name; the admin adds it through the records API like any other record.
//
// Only the names of the certificate, never a whole zone: other services of a zone may use another account or authority.
const CA = 'letsencrypt.org';

const suffixes = (name) => {
    const parts = name.split('.');
    return parts.map((_, at) => parts.slice(at).join('.')).slice(0, -1);
};

// "letsencrypt.org; accounturi=https://...; validationmethods=dns-01" -> { issuer, accountUri, methods }
function parse(value) {
    const [issuer = '', ...parts] = String(value ?? '').split(';').map((part) => part.trim());
    const params = Object.fromEntries(parts.filter(Boolean).map((part) => {
        const at = part.indexOf('=');
        return [part.slice(0, at).trim().toLowerCase(), part.slice(at + 1).trim()];
    }));
    return { issuer: issuer.toLowerCase(), accountUri: params.accounturi, methods: params.validationmethods?.split(',').map((m) => m.trim()) };
}

const valueFor = ({ accountUri, challenge }) =>
    [CA, accountUri && `accounturi=${accountUri}`, challenge === 'dns-01' && 'validationmethods=dns-01'].filter(Boolean).join('; ');

/**
 * One entry per domain of the certificate:
 *   { domain, name, zone: { id, name } | null, state, existing: [{ at, tag, value }], record | null, anyAccount | null }
 * state: 'outside' (no zone of this server holds it), 'open' (any authority may issue: `record` restricts it),
 * 'restricted' (only Let's Encrypt, and this server may), 'shared' (others may as well), 'blocked' (this server could NOT
 * renew), 'cname' (a CNAME is there: no CAA record can stand beside it), 'unknown' (a record names an account, and the
 * address of this server's account is not known).
 * zones: [{ _id, name }] active zones; records: [{ zone, name, type: 'CAA' | 'CNAME', data }] active records of them.
 */
function evaluate({ domains, zones, records, accountUri, challenge }) {
    const byName = new Map(zones.map((zone) => [zone.name, zone]));
    const zoneOf = (name) => suffixes(name).map((suffix) => byName.get(suffix)).find(Boolean);
    const at = (name, type) => records.filter((r) => r.type === type && r.name === name && String(r.zone) === String(zoneOf(name)?._id));

    return domains.map((domain) => {
        const wildcard = domain.startsWith('*.');
        const name = wildcard ? domain.slice(2) : domain;
        const zone = zoneOf(name);
        const entry = { domain, name, zone: zone ? { id: String(zone._id), name: zone.name } : null, state: 'outside', existing: [], record: null, anyAccount: null };
        if (!zone) return entry;
        if (at(name, 'CNAME').length) return { ...entry, state: 'cname' };

        // RFC 8659 3: the records of the closest name that has any count; for a wildcard issuewild, if there is one
        const found = suffixes(name).find((suffix) => at(suffix, 'CAA').length);
        const set = found ? at(found, 'CAA').map((r) => ({ at: found, tag: r.data.tag, value: r.data.value })) : [];
        const tag = wildcard && set.some((r) => r.tag === 'issuewild') ? 'issuewild' : 'issue';
        const rules = set.filter((r) => r.tag === tag).map((r) => parse(r.value));
        if (!rules.length) {
            const own = (account) => ({ name, type: 'CAA', data: { flags: 0, tag: wildcard ? 'issuewild' : 'issue', value: valueFor({ accountUri: account, challenge }) } });
            return { ...entry, state: 'open', existing: set, record: own(accountUri), anyAccount: own(null) };
        }
        // what this server uses to prove the name
        const method = challenge === 'auto' ? (wildcard ? 'dns-01' : 'http-01') : challenge;
        const mayAllow = (rule) => rule.issuer === CA && (!rule.methods || rule.methods.includes(method));
        const allows = (rule) => mayAllow(rule) && (!rule.accountUri || rule.accountUri === accountUri);
        // without the account's address a record that names one can not be judged
        const state = !rules.some(allows)
            ? !accountUri && rules.some(mayAllow) ? 'unknown' : 'blocked'
            : rules.every((rule) => rule.issuer === CA) ? 'restricted' : 'shared';
        return { ...entry, state, existing: set };
    });
}

module.exports = { evaluate, parse, suffixes, valueFor };
