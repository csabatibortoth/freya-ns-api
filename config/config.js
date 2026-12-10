// Every value can be overridden with an environment variable, so secrets
// do not have to live in this file outside of development.
const env = process.env;
// AES-103: login tokens are never signed with a key that anyone can know. "Test" was the default of older versions.
const ownSecret = env.FREYA_SECRET && env.FREYA_SECRET !== 'Test' ? env.FREYA_SECRET : null;

const bool = (value, fallback) =>
    value === undefined ? fallback : ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());

// A number that is not negative; unlike `Number(value) || fallback`, 0 is a value of its own.
const number = (value, fallback) => {
    const parsed = value === undefined || value === '' ? NaN : Number(value);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
};

// "user", the role of older versions, is read as "reader" (AES-21): a setting that named it keeps its meaning
// "https://dns.home.lan:8443/" -> "https://dns.home.lan:8443"; anything that is not an http(s) origin -> null
const origin = (value) => {
    try {
        const url = new URL(String(value ?? '').trim());
        return ['http:', 'https:'].includes(url.protocol) ? url.origin : null;
    } catch {
        return null;
    }
};
const roles = (value) => [...new Set(value.split(',').map((role) => role.trim()).filter(Boolean).map((role) => (role === 'user' ? 'reader' : role)))];

module.exports = Object.freeze({
    serverName: env.FREYA_SERVER_NAME || 'freya-ns-api-1',
    companyName: env.FREYA_COMPANY_NAME || 'YourCompany',

    // without one of its own a random key for this run: signing in lasts until the server is restarted
    secret: ownSecret ?? require('crypto').randomBytes(32).toString('hex'),
    secretIsPrivate: ownSecret !== null,
    tokenExpiresIn: env.FREYA_TOKEN_EXPIRES_IN || '1h',
    httpServerPort: Number(env.FREYA_HTTP_PORT) || 45451,
    httpsServerPort: Number(env.FREYA_HTTPS_PORT) || 45452,
    httpEnabled: bool(env.FREYA_HTTP_ENABLED, true),
    httpsEnabled: bool(env.FREYA_HTTPS_ENABLED, false),
    // acme-dns compatible endpoint (AES-4): the zone (of this server) the names of its clients are in. Empty: off.
    acmeDnsZone: (env.FREYA_ACMEDNS_ZONE || '').trim().toLowerCase().replace(/\.$/, ''),
    // the update key of that endpoint travels in a header: plain HTTP only when asked for
    acmeDnsAllowHttp: env.FREYA_ACMEDNS_ALLOW_HTTP === 'true',
    // dynamic DNS, dyndns2 /nic/update (AES-38): off unless enabled; HTTPS only, there is no setting for plain HTTP.
    // It also needs MongoDB as a replica set (transactions): without that it stays off and says why.
    dynDnsEnabled: env.FREYA_DYNDNS_ENABLED === 'true',
    // AES-103: plain HTTP carries passwords and tokens, so only this machine reaches it unless an address is set.
    // "*" is every address. HTTPS listens on every address.
    httpAddress: (env.FREYA_HTTP_ADDRESS || '').trim() || '127.0.0.1',
    // Where the certificate of HTTPS comes from. letsencrypt: requested and renewed by the server itself.
    // custom: a private key and a certificate from anywhere else, in the two files below.
    httpsCertSource: (env.FREYA_HTTPS_CERT_SOURCE || 'letsencrypt').trim().toLowerCase(),
    // custom: the certificate file may hold the chain as well. The passphrase is for a key that is encrypted.
    httpsKeyFile: env.FREYA_HTTPS_KEY || 'sslcert/server.key',
    httpsCertFile: env.FREYA_HTTPS_CERT || 'sslcert/server.crt',
    httpsKeyPassphrase: env.FREYA_HTTPS_KEY_PASSPHRASE || '',
    // letsencrypt: the public names of this server the certificate is requested for, comma separated.
    httpsDomains: roles(env.FREYA_HTTPS_DOMAINS || '').map((domain) => domain.toLowerCase()),
    // letsencrypt: where the warnings about the certificate are sent. Optional.
    acmeEmail: env.FREYA_ACME_EMAIL || '',
    // letsencrypt: production, staging (for trying it out: no strict limits, but not trusted by browsers),
    // or the URL of the directory of another certificate authority that speaks ACME.
    acmeDirectory: (env.FREYA_ACME_DIRECTORY || 'production').trim(),
    // letsencrypt: the port that answers the challenge. The authority always connects to port 80 of the name:
    // change this only when that port is forwarded to another one.
    acmeHttpPort: number(env.FREYA_ACME_HTTP_PORT, 80),
    // letsencrypt: how the names are proven to be this server's. http-01 (default): the authority connects to port 80.
    // dns-01: a TXT record is written (needed for wildcard names; no port 80). auto: dns-01 for a wildcard, http-01 for the rest.
    acmeChallenge: (env.FREYA_ACME_CHALLENGE || 'http-01').trim().toLowerCase(),
    // dns-01: where the TXT record is written, e.g. zones (the zones of this server). See the README.
    acmeDnsProvider: (env.FREYA_ACME_DNS_PROVIDER || '').trim().toLowerCase(),
    // dns-01, provider delegation: a zone hosted on this server (e.g. acme.example.net). The owner of each domain adds
    // _acme-challenge.<domain> CNAME _acme-challenge.<domain>.<this zone> at the real DNS, once.
    acmeDelegationZone: (env.FREYA_ACME_DELEGATION_ZONE || '').trim().toLowerCase(),
    // dns-01, provider cloudflare: an API token limited to one zone (permission DNS: Edit, and Zone: Read), given directly
    // or as a file (the first line). The zone id is optional: without it the zone is found by name.
    acmeCloudflareToken: env.FREYA_ACME_CLOUDFLARE_TOKEN || '',
    acmeCloudflareTokenFile: env.FREYA_ACME_CLOUDFLARE_TOKEN_FILE || '',
    acmeCloudflareZoneId: (env.FREYA_ACME_CLOUDFLARE_ZONE_ID || '').trim(),
    // dns-01, provider rfc2136: a DNS UPDATE (RFC 2136) signed with a TSIG key (RFC 8945) sent over TCP to the master name server of the
    // zone. The key secret is base64, given directly or as a file (the first line); the algorithm is hmac-sha256, -sha384 or -sha512.
    acmeRfc2136Server: (env.FREYA_ACME_RFC2136_SERVER || '').trim(),
    acmeRfc2136Zone: (env.FREYA_ACME_RFC2136_ZONE || '').trim().toLowerCase(),
    acmeRfc2136KeyName: (env.FREYA_ACME_RFC2136_KEY_NAME || '').trim().toLowerCase(),
    acmeRfc2136KeyAlgorithm: (env.FREYA_ACME_RFC2136_KEY_ALGORITHM || 'hmac-sha256').trim().toLowerCase(),
    acmeRfc2136KeySecret: env.FREYA_ACME_RFC2136_KEY_SECRET || '',
    acmeRfc2136KeyFile: env.FREYA_ACME_RFC2136_KEY_FILE || '',
    // dns-01, provider hook: the absolute path of a program of the administrator, called as `<program> create|remove <name> <value>`.
    // Environment only, on purpose: it is a program that runs with the rights of this server, so no setting of the API may point to it.
    acmeHook: (env.FREYA_ACME_HOOK || '').trim(),
    acmeHookTimeout: number(env.FREYA_ACME_HOOK_TIMEOUT, 60),
    // dns-01: seconds to wait after the record is visible, before the authority is asked (it validates from several places
    // with caches of their own). 0 switches it off.
    acmeDnsSettle: number(env.FREYA_ACME_DNS_SETTLE, 60),
    // dns-01: seconds to wait for the record to be answered before giving up.
    acmeDnsWait: number(env.FREYA_ACME_DNS_WAIT, 120),
    // letsencrypt: where the account key, the private key and the certificate are kept.
    acmeFolder: env.FREYA_ACME_FOLDER || 'sslcert/letsencrypt',
    // from package.json, so it never falls behind the release (it said 2.10.0 through 2.11.0 and 2.12.0)
    version: require('../package.json').version,
    type: env.FREYA_TYPE || 'DEV',

    modelServerType: 'MNG',
    // A full connection string; when set it wins over the separate fields below.
    modelServerUri: env.FREYA_DB_URI || '',
    modelServerAddress: env.FREYA_DB_ADDRESS || '127.0.0.1',
    modelServerPort: env.FREYA_DB_PORT || '27017',
    // Leave the user empty to connect without authentication.
    modelServerUser: env.FREYA_DB_USER ?? 'Test',
    modelServerPwd: env.FREYA_DB_PWD ?? 'Test',
    modelServerDataBase: env.FREYA_DB_NAME || 'freya-ns-api-1',

    logingEnabled: bool(env.FREYA_LOGGING_ENABLED, true),
    basicLogFolder: env.FREYA_LOG_FOLDER || 'services/logService/logs',

    authEnabled: bool(env.FREYA_AUTH_ENABLED, true),
    // Proxies in front of the API whose X-Forwarded-For is believed, comma separated addresses or networks
    // (e.g. 127.0.0.1, 10.0.0.0/8). Empty: the address of the connection is the client (AES-18).
    trustedProxies: String(env.FREYA_TRUSTED_PROXIES ?? '').split(',').map((item) => item.trim()).filter(Boolean),
    // The address of this server as a browser opens it, e.g. https://dns.home.lan (AES-17): a change that comes with
    // the session cookie must come from exactly this origin. Empty: the origin of the request itself.
    publicOrigin: origin(env.FREYA_PUBLIC_ORIGIN),
    // Two-factor sign-in (AES-19): the key that encrypts the TOTP secrets, 32 bytes in base64 (openssl rand -base64 32).
    // Only from the environment. Without it 2FA is not offered; an enrolled account then signs in with a recovery code.
    totpKey: env.FREYA_TOTP_KEY || '',
    // DNSSEC (AES-34): the key that encrypts the private keys of the signed zones, 32 bytes in base64
    // (openssl rand -base64 32). Only from the environment. Without it no zone can be signed.
    dnssecKey: env.FREYA_DNSSEC_KEY || '',
    // Admins must use two-factor sign-in: an admin without it can only set it up after the password
    totpRequiredForAdmins: bool(env.FREYA_TOTP_REQUIRED_FOR_ADMINS, false),
    // The name of the session cookie of the browser (__Host-<name> on HTTPS)
    sessionCookie: /^[A-Za-z0-9_-]{1,64}$/.test(env.FREYA_SESSION_COOKIE ?? '') ? env.FREYA_SESSION_COOKIE : 'freya_session',

    // Roles that may change zones, records and the blocking, comma separated. Every signed-in user may read them.
    // editor is the role that changes them (AES-21): always in the list
    dnsWriteRoles: [...new Set([...roles(env.FREYA_DNS_WRITE_ROLES || 'admin'), 'editor'])],

    // When the block lists are downloaded again, as a cron expression. Empty: only on request.
    blockListRefreshCron: env.FREYA_BLOCKLIST_REFRESH_CRON ?? '0 4 * * *',
    // A download that is larger than this is refused.
    blockListMaxSizeMb: Number(env.FREYA_BLOCKLIST_MAX_SIZE_MB) || 64,
    // Block lists are downloaded from public addresses only (AES-24). Networks of the own LAN that may serve them too,
    // comma separated, e.g. 192.168.2.0/24, fd00::/8. Empty: none.
    blockListAllowNetworks: env.FREYA_BLOCKLIST_ALLOW_NETWORKS ?? '',

    // Roles that may use the monitoring: record and read the queries, the clients and the metrics.
    // The queries show what every client looks up, so this is not open to every signed-in user.
    monitoringRoles: roles(env.FREYA_MONITORING_ROLES || 'admin'),
    // How long a recorded query is kept, in days. 0: the queries are counted in the metrics, but not stored.
    queryLogRetentionDays: number(env.FREYA_QUERY_LOG_RETENTION_DAYS, 30),
    // How long the hourly metrics are kept, in days. 0: forever.
    metricsRetentionDays: number(env.FREYA_METRICS_RETENTION_DAYS, 365),

    // The audit trail (AES-22): how long an event is kept, in days (0: forever), and the roles that may read it.
    auditRetentionDays: number(env.FREYA_AUDIT_RETENTION_DAYS, 365),
    auditRoles: roles(env.FREYA_AUDIT_ROLES || 'admin'),

    // An import that is larger than this is refused.
    importMaxSizeMb: number(env.FREYA_IMPORT_MAX_SIZE_MB, 50) || 50,

    // The Swagger UI at /api/docs. It only describes the API; using the API still requires signing in.
    docsEnabled: bool(env.FREYA_DOCS_ENABLED, true),

    // Created on startup when the user collection is empty. Without a password
    // a random one is generated and printed once to the console.
    defaultAdminUser: env.FREYA_ADMIN_USER || 'admin',
    defaultAdminEmail: env.FREYA_ADMIN_EMAIL || 'admin@localhost',
    defaultAdminPwd: env.FREYA_ADMIN_PWD || '',
});
