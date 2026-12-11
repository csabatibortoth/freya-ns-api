// The OpenAPI 3 description of the API, shown by Swagger UI at /api/docs and served as JSON at
// /api/docs/openapi.json. It is written by hand: a change to a route must be made here as well.
const config = require('../config/config');
const { RECORD_TYPES } = require('../services/dnsService/dnsData');

const WRITERS = `Requires one of the roles that may change the DNS data: \`${config.dnsWriteRoles.join('`, `')}\`.`;

// ---- helpers ----------------------------------------------------------------------------------------------

const ref = (name) => ({ $ref: `#/components/schemas/${name}` });
const json = (schema) => ({ 'application/json': { schema } });
const body = (schema) => ({ required: true, content: json(schema) });
const ok = (description, schema) => ({ description, content: json(schema) });
const error = (description) => ({ description, content: json(ref('Error')) });

const ERRORS = {
    400: error('The request is malformed or a value is not valid'),
    401: error('Not signed in, or the token is expired or revoked'),
    403: error('Signed in, but not allowed to do this'),
    404: error('Not found'),
    409: error('Conflicts with what is already stored'),
    503: error('The change was not made: the audit trail can not be written'),
};

// The answers of an operation: its own, the 401 every operation has, and the listed errors.
const responses = (own, ...errors) => ({
    ...own,
    401: ERRORS[401],
    ...Object.fromEntries(errors.map((status) => [status, ERRORS[status]])),
});

const pathParam = (name, description) => ({
    name,
    in: 'path',
    required: true,
    description,
    schema: { type: 'string', pattern: '^[0-9a-f]{24}$' },
});
const queryParam = (name, schema, description) => ({ name, in: 'query', description, schema });

const PAGING = [
    queryParam('page', { type: 'integer', minimum: 1, default: 1 }, 'The page to return'),
    queryParam('limit', { type: 'integer', minimum: 1, maximum: 100, default: 20 }, 'The number of items of a page'),
];
const sortParam = (fields, fallback) =>
    queryParam(
        'sort',
        { type: 'string', enum: fields.flatMap((field) => [field, `-${field}`]), default: fallback },
        'The field to sort by, prefixed with `-` for descending'
    );
const ACTIVE = queryParam('active', { type: 'boolean' }, 'Only the active, or only the inactive ones');
const search = (where) => queryParam('q', { type: 'string' }, `Text search in ${where}`);

// The envelope every list endpoint answers with.
const page = (items) => ({
    type: 'object',
    properties: {
        items: { type: 'array', items },
        page: { type: 'integer' },
        limit: { type: 'integer' },
        total: { type: 'integer', description: 'The number of items on all pages' },
        pages: { type: 'integer' },
    },
});

const TIMESTAMPS = {
    createdAt: { type: 'string', format: 'date-time', readOnly: true },
    updatedAt: { type: 'string', format: 'date-time', readOnly: true },
};
const ID = { type: 'string', readOnly: true, example: '6af57c22d39258fa75d366fa' };
const TTL = { type: 'integer', minimum: 0, maximum: 2147483647 };

// ---- schemas ----------------------------------------------------------------------------------------------

const RECORD_DATA = {
    type: 'object',
    description:
        'The value of the record. Its fields depend on the type: `{ target }` for A, AAAA, CNAME, NS, PTR, TXT and DNAME; ' +
        '`{ exchange, priority? }` for MX; `{ target, port, priority?, weight? }` for SRV; `{ value, flags?, tag? }` for CAA; ' +
        '`{ certificate, usage?, selector?, matchingType? }` for TLSA; `{ fingerprint, algorithm?, fingerprintType? }` for SSHFP; ' +
        '`{ replacement?, order?, preference?, flags?, service?, regexp? }` for NAPTR; `{ target?, priority?, params? }` for SVCB and HTTPS; ' +
        '`{ rdata }` (hex) for any other data type (RFC 3597). Host names must be fully qualified.',
    properties: {
        target: { type: 'string', description: 'An address, a host name or a text, by the type' },
        exchange: { type: 'string', description: 'MX: the host name of the mail server' },
        priority: { type: 'integer', minimum: 0, maximum: 65535, description: 'MX and SRV; 0 when left out' },
        weight: { type: 'integer', minimum: 0, maximum: 65535, description: 'SRV; 10 when left out' },
        port: { type: 'integer', minimum: 1, maximum: 65535, description: 'SRV' },
        value: { type: 'string', description: 'CAA: the value, e.g. letsencrypt.org' },
        tag: { type: 'string', description: 'CAA: issue, issuewild or iodef; issue when left out' },
        flags: { description: 'CAA: an integer, 128 critical (0 when left out); NAPTR: a text (S, A, U, P)' },
        certificate: { type: 'string', description: 'TLSA: hex' },
        usage: { type: 'integer', minimum: 0, maximum: 3, description: 'TLSA; 3 when left out' },
        selector: { type: 'integer', minimum: 0, maximum: 1, description: 'TLSA; 1 when left out' },
        matchingType: { type: 'integer', minimum: 0, maximum: 2, description: 'TLSA; 1 (SHA-256) when left out' },
        fingerprint: { type: 'string', description: 'SSHFP: hex' },
        algorithm: { type: 'integer', description: 'SSHFP: 1 RSA, 2 DSA, 3 ECDSA, 4 Ed25519 (when left out), 6 Ed448' },
        fingerprintType: { type: 'integer', enum: [1, 2], description: 'SSHFP: 1 SHA-1, 2 SHA-256 (when left out)' },
        order: { type: 'integer', description: 'NAPTR; 100 when left out' },
        preference: { type: 'integer', description: 'NAPTR; 10 when left out' },
        service: { type: 'string', description: 'NAPTR' },
        regexp: { type: 'string', description: 'NAPTR' },
        replacement: { type: 'string', description: 'NAPTR: a domain name, "." when left out' },
        params: { type: 'object', description: 'SVCB, HTTPS: mandatory, alpn, no-default-alpn, port, ipv4hint, ech, ipv6hint, dohpath, key<n> (RFC 9460)' },
        rdata: { type: 'string', description: 'Another data type: its data as hex' },
    },
    example: { target: '192.0.2.1' },
};

const recordInput = (name, required) => ({
    type: 'object',
    ...(required ? { required: ['name', 'type', 'data'] } : {}),
    properties: {
        name,
        ...(required ? { type: { type: 'string', description: `One of ${Object.keys(RECORD_TYPES).join(', ')}, or another data type as TYPE<number> or by its name (HINFO): its data as hex`, example: 'A' } } : {}),
        data: RECORD_DATA,
        ttl: { ...TTL, nullable: true, description: 'In seconds; `null` for the default' },
        active: { type: 'boolean', default: true },
        activeFrom: { type: 'string', format: 'date-time', nullable: true, description: 'Switch the record on at this time (AES-42): with its offset or Z, in the future; until then it is off, and `active: true` switches it on now and cancels the start. `null`: nothing planned. Done within a minute, as a change of the zone (the serial rises), then cleared. 409 for an A or AAAA record that dynamic DNS updates' },
        activeUntil: { type: 'string', format: 'date-time', nullable: true, description: 'Switch the record off at this time; after `activeFrom` when both are given. A time sent back unchanged is kept' },
        ...(required ? {
            ptr: {
                type: 'boolean',
                description:
                    'For an A or AAAA record: `true` also creates its PTR record in the most specific active reverse zone of this server. ' +
                    'The answer then has `ptr`: `{ created: true, record }`, or `{ created: false, reason }` with `no-reverse-zone` (and `zone`, the one to create), ' +
                    '`exists`, `other-ptr` (the address has a PTR of another name, left as it is), `read-only` or `failed`. The record itself is saved in any case.',
            },
        } : {}),
    },
});
const ZONE_RECORD_NAME = {
    type: 'string',
    description: '`@` for the zone itself, a name relative to the zone (`www`), or a fully qualified name. The first label may be `*`.',
    example: 'www',
};
const STANDALONE_RECORD_NAME = {
    type: 'string',
    description: 'A fully qualified name. The first label may be `*`.',
    example: 'nas.home.lan',
};

const SOA_PROPERTIES = {
    host: { type: 'string', description: 'Host name of the primary name server', example: 'ns1.example.com' },
    admin: {
        type: 'string',
        description: 'Mailbox of the administrator, written as a domain name. An e-mail address is converted. Default: `hostmaster.<name>`',
        example: 'hostmaster.example.com',
    },
    serial: {
        type: 'integer',
        minimum: 0,
        maximum: 4294967295,
        description: 'Raised automatically on every change to the zone or its records',
        example: 2026111200,
    },
    refresh: { type: 'integer', default: 3600 },
    retry: { type: 'integer', default: 600 },
    expire: { type: 'integer', default: 604800 },
    ttl: { type: 'integer', default: 3600 },
};

const BLOCK_LIST_INPUT = {
    name: { type: 'string', minLength: 1, maxLength: 100, example: 'StevenBlack hosts' },
    url: {
        type: 'string',
        format: 'uri',
        description: 'An http or https address of a hosts file, a list of domains, or a list of `||domain^` adblock rules. It is downloaded from a public address only (see FREYA_BLOCKLIST_ALLOW_NETWORKS). '
            + 'A user outside FREYA_DNS_WRITE_ROLES gets only its scheme and host (`https://example.com/…`): an address can hold a download token.',
        example: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
    },
    description: { type: 'string', maxLength: 500 },
    active: { type: 'boolean', default: true, description: 'The domains of an inactive list are kept, but not blocked' },
};

const BLOCK_RULE_INPUT = {
    domain: { type: 'string', description: 'A fully qualified domain name', example: 'ads.example.com' },
    action: { type: 'string', enum: ['block', 'allow'], description: '`allow` takes a domain out of the block lists' },
    includeSubdomains: { type: 'boolean', default: false, description: 'Whether the rule holds for every name below the domain as well' },
    comment: { type: 'string', maxLength: 500 },
    active: { type: 'boolean', default: true },
};

const BLOCK_SETTINGS = {
    enabled: { type: 'boolean', description: 'The switch of all blocking: when false, nothing is blocked' },
    mode: {
        type: 'string',
        enum: ['NULL_IP', 'NXDOMAIN'],
        description: 'How a blocked name is answered: with `0.0.0.0` and `::`, or as a name that does not exist',
    },
};

const schemas = {
    Error: {
        type: 'object',
        properties: {
            error: { type: 'string', example: 'Validation failed' },
            details: { type: 'object', additionalProperties: { type: 'string' }, description: 'The message of each field that is not valid' },
        },
    },
    Welcome: { type: 'object', properties: { message: { type: 'string' }, version: { type: 'string' } } },
    Credentials: {
        type: 'object',
        required: ['username', 'password'],
        properties: {
            username: { type: 'string', description: 'The username or the e-mail address', example: 'admin' },
            password: { type: 'string', format: 'password' },
            session: { type: 'string', enum: ['cookie'], description: 'A browser: the token is set as an HttpOnly cookie and not answered; needs the header X-CSRF-Protection: 1' },
        },
    },
    Login: {
        type: 'object',
        properties: {
            token: { type: 'string', description: 'Send it with every request as `Authorization: Bearer <token>`' },
            tokenType: { type: 'string', example: 'Bearer' },
            expiresIn: { type: 'string', example: '1h' },
            user: ref('User'),
        },
    },
    ApiToken: {
        type: 'object',
        properties: {
            id: ID,
            name: { type: 'string', example: 'secondary dns2' },
            scopes: { type: 'array', items: { type: 'string', enum: ['zones:read', 'zones:write', 'blocking:read', 'blocking:write', 'monitoring:read', 'backup:export', 'users:export'] } },
            zones: { type: 'array', items: ID, description: 'Empty: every zone the owner may use; else only these' },
            networks: { type: 'array', items: { type: 'string', example: '192.168.1.0/24' }, description: 'Empty: from everywhere; else only from these addresses' },
            expiresAt: { type: 'string', format: 'date-time' },
            createdAt: { type: 'string', format: 'date-time' },
            lastUsedAt: { type: 'string', format: 'date-time', nullable: true },
            revokedAt: { type: 'string', format: 'date-time', nullable: true },
            state: { type: 'string', enum: ['active', 'expired', 'revoked'], description: 'In lists' },
        },
    },
    ApiTokenCreate: {
        type: 'object',
        required: ['name', 'scopes', 'expiresAt'],
        properties: {
            name: { type: 'string', maxLength: 100 },
            scopes: { type: 'array', items: { type: 'string' }, description: 'Only what you may do yourself; users:export needs backup:export, both need the admin role' },
            zones: { type: 'array', items: ID },
            networks: { type: 'array', items: { type: 'string' }, maxItems: 16 },
            expiresAt: { type: 'string', format: 'date-time', description: 'At most 365 days ahead' },
        },
    },
    ApiTokenCreated: {
        allOf: [ref('ApiToken'), { type: 'object', properties: { token: { type: 'string', example: 'odin_65f0c0ffee0000000000abcd_…', description: 'Shown only in this answer: send it as `Authorization: Bearer <token>`' } } }],
    },
    User: {
        type: 'object',
        properties: {
            id: ID,
            username: { type: 'string', example: 'admin' },
            email: { type: 'string', format: 'email' },
            displayName: { type: 'string' },
            role: { type: 'string', enum: ['admin', 'editor', 'reader'] },
            allZones: { type: 'string', enum: ['none', 'read', 'edit'], description: 'What the user may do in every zone' },
            zones: { type: 'array', description: 'Grants of single zones', items: { type: 'object', properties: { zone: ID, rights: { type: 'string', enum: ['read', 'edit'] } } } },
            adminPending: { type: 'boolean', description: 'An admin change that was cut short: acts as a reader until the user is saved again' },
            active: { type: 'boolean' },
            lastLoginAt: { type: 'string', format: 'date-time', nullable: true },
            ...TIMESTAMPS,
        },
    },
    UserCreate: {
        type: 'object',
        required: ['username', 'email', 'password'],
        properties: {
            username: { type: 'string', minLength: 3, maxLength: 32, pattern: '^[a-z0-9._-]+$' },
            email: { type: 'string', format: 'email' },
            password: { type: 'string', format: 'password', minLength: 8, maxLength: 128 },
            displayName: { type: 'string', maxLength: 100 },
            role: { type: 'string', enum: ['admin', 'editor', 'reader', 'user'], default: 'reader', description: 'user: the old name of reader' },
            active: { type: 'boolean', default: true },
        },
    },
    UserUpdate: {
        type: 'object',
        description: 'Yourself: `email` and `displayName`. An admin also: `username`, `role` and `active`.',
        properties: {
            username: { type: 'string' },
            email: { type: 'string', format: 'email' },
            displayName: { type: 'string' },
            role: { type: 'string', enum: ['admin', 'editor', 'reader', 'user'], description: 'user: the old name of reader' },
            active: { type: 'boolean' },
        },
    },
    PasswordChange: {
        type: 'object',
        required: ['newPassword'],
        properties: {
            newPassword: { type: 'string', format: 'password', minLength: 8, maxLength: 128 },
            currentPassword: { type: 'string', format: 'password', description: 'Required when changing your own password' },
        },
    },
    Zone: {
        type: 'object',
        properties: {
            id: ID,
            name: { type: 'string', example: 'example.com' },
            ttl: { ...TTL, description: 'TTL of the records of the zone that do not set their own' },
            active: { type: 'boolean' },
            soa: { type: 'object', properties: SOA_PROPERTIES },
            secondary: {
                type: 'object',
                nullable: true,
                description: 'Set on a copy of the zone of another name server (Odin as a DNS secondary): changed only by zone transfers, read-only here (409). null for a zone of this server',
                properties: {
                    primary: { type: 'string', example: '192.0.2.53' },
                    transferredAt: { type: 'string', format: 'date-time', nullable: true },
                    checkedAt: { type: 'string', format: 'date-time', nullable: true },
                    error: { type: 'string', nullable: true },
                },
            },
            ...TIMESTAMPS,
        },
    },
    ZoneCreate: {
        type: 'object',
        required: ['name', 'soa'],
        properties: {
            name: { type: 'string', description: 'The domain of the zone. Cannot be changed afterwards', example: 'example.com' },
            soa: { type: 'object', required: ['host'], properties: SOA_PROPERTIES },
            ttl: { ...TTL, default: 3600 },
            active: { type: 'boolean', default: true },
        },
    },
    ZoneReverseCreate: {
        type: 'object',
        required: ['cidr', 'soa'],
        properties: {
            cidr: {
                type: 'string',
                description: 'The network. IPv4: /8, /16 or /24 (`192.168.1.0/24` is `1.168.192.in-addr.arpa`); IPv6: a multiple of 4 from /4 to /124 (`2001:db8::/32` is `8.b.d.0.1.0.0.2.ip6.arpa`). No host bits.',
                example: '192.168.1.0/24',
            },
            soa: { type: 'object', required: ['host'], properties: SOA_PROPERTIES },
            ttl: { ...TTL, default: 3600 },
            active: { type: 'boolean', default: true },
        },
    },
    ZoneUpdate: {
        type: 'object',
        properties: {
            soa: { type: 'object', description: 'The fields that are left out keep their value', properties: SOA_PROPERTIES },
            ttl: TTL,
            active: { type: 'boolean' },
        },
    },
    Record: {
        type: 'object',
        properties: {
            id: ID,
            zone: { type: 'string', nullable: true, description: 'The id of the zone; `null` for a standalone record' },
            name: { type: 'string', description: 'Fully qualified', example: 'www.example.com' },
            type: { type: 'string', description: `One of ${Object.keys(RECORD_TYPES).join(', ')}, or another data type as TYPE<number> or by its name (HINFO): its data as hex`, example: 'A' },
            ttl: { ...TTL, nullable: true },
            data: RECORD_DATA,
            active: { type: 'boolean' },
            activeFrom: { type: 'string', format: 'date-time', nullable: true, description: 'Planned: switched on at this time' },
            activeUntil: { type: 'string', format: 'date-time', nullable: true, description: 'Planned: switched off at this time' },
            ...TIMESTAMPS,
        },
    },
    ZoneRecordCreate: recordInput(ZONE_RECORD_NAME, true),
    ZoneRecordUpdate: recordInput(ZONE_RECORD_NAME, false),
    StandaloneRecordCreate: recordInput(STANDALONE_RECORD_NAME, true),
    StandaloneRecordUpdate: recordInput(STANDALONE_RECORD_NAME, false),
    BlockList: {
        type: 'object',
        properties: {
            id: ID,
            ...BLOCK_LIST_INPUT,
            status: {
                type: 'string',
                enum: ['pending', 'ok', 'error'],
                description: '`pending`: not downloaded yet; `ok` / `error`: the outcome of the last download',
            },
            lastError: { type: 'string', nullable: true, description: 'Why the last download failed' },
            refreshedAt: { type: 'string', format: 'date-time', nullable: true, description: 'The last successful download' },
            entryCount: { type: 'integer', description: 'The number of domains of the list' },
            refreshing: { type: 'boolean', description: 'Whether the list is being downloaded right now' },
            ...TIMESTAMPS,
        },
    },
    BlockListCreate: { type: 'object', required: ['name', 'url'], properties: BLOCK_LIST_INPUT },
    BlockListUpdate: { type: 'object', properties: BLOCK_LIST_INPUT },
    BlockRule: { type: 'object', properties: { id: ID, ...BLOCK_RULE_INPUT, ...TIMESTAMPS } },
    BlockRuleCreate: { type: 'object', required: ['domain', 'action'], properties: BLOCK_RULE_INPUT },
    BlockRuleUpdate: { type: 'object', properties: BLOCK_RULE_INPUT },
    BlockSettings: { type: 'object', properties: BLOCK_SETTINGS },
    HealthSettings: {
        type: 'object',
        description: 'The policy of the health checks (AES-43): off and empty at first. Loopback, link-local, metadata, multicast and the server\'s own addresses are never checked, whatever is listed.',
        properties: {
            enabled: { type: 'boolean', example: false },
            cidrs: { type: 'array', items: { type: 'string' }, maxItems: 64, example: ['192.168.1.0/24'] },
            ports: { type: 'object', properties: { tcp: { type: 'array', items: { type: 'integer' } }, http: { type: 'array', items: { type: 'integer' } }, https: { type: 'array', items: { type: 'integer' }, example: [443] } } },
            zones: { type: 'array', items: { type: 'string' }, description: 'ids of the zones where checks may be made' },
            privateCa: { type: 'string', nullable: true, description: 'a CA certificate (PEM) trusted for https checks besides the public roots' },
            revision: { type: 'integer', readOnly: true },
        },
    },
    HealthCheck: {
        type: 'object',
        properties: {
            id: ID,
            zone: { type: 'string' },
            name: { type: 'string', example: 'www.example.com' },
            type: { type: 'string', enum: ['A', 'AAAA'] },
            kind: { type: 'string', enum: ['tcp', 'http', 'https'] },
            port: { type: 'integer', minimum: 1, maximum: 65535 },
            path: { type: 'string', nullable: true, example: '/health', description: 'http and https: the path of the GET (origin form, at most 256 characters)' },
            accept3xx: { type: 'boolean', description: 'a 3xx answer is healthy too (never followed)' },
            intervalSeconds: { type: 'integer', minimum: 30, maximum: 3600, example: 60 },
            timeoutSeconds: { type: 'integer', minimum: 1, maximum: 10, example: 5 },
            enabled: { type: 'boolean' },
            revision: { type: 'integer', readOnly: true },
            history: { type: 'array', readOnly: true, items: { type: 'object', properties: { at: { type: 'string', format: 'date-time' }, address: { type: 'string' }, from: { type: 'string' }, to: { type: 'string' }, reason: { type: 'string' } } } },
        },
    },
    BlockCheck: {
        type: 'object',
        properties: {
            domain: { type: 'string', example: 'ads.example.com' },
            blocked: { type: 'boolean', description: 'Always false while the blocking is switched off' },
            ...BLOCK_SETTINGS,
            rule: { allOf: [ref('BlockRule')], nullable: true, description: 'The rule that decides, if there is one' },
            lists: {
                type: 'array',
                description: 'The active block lists that hold the domain',
                items: { type: 'object', properties: { id: ID, name: { type: 'string' } } },
            },
        },
    },
    QueryInput: {
        type: 'object',
        required: ['client', 'name', 'type'],
        properties: {
            time: { type: 'string', format: 'date-time', description: 'When the query was answered; now when left out' },
            client: { type: 'string', description: 'The IPv4 or IPv6 address of the client', example: '192.168.1.5' },
            name: { type: 'string', description: 'The name that was asked for', example: 'www.example.com' },
            type: { type: 'string', description: 'The record type that was asked for', example: 'A' },
            status: { type: 'string', default: 'NOERROR', description: 'The response code of the answer', example: 'NOERROR' },
            blocked: { type: 'boolean', default: false, description: 'Whether the name was blocked' },
            durationMs: { type: 'number', minimum: 0, nullable: true, description: 'How long the answer took' },
        },
    },
    Query: {
        type: 'object',
        properties: {
            id: ID,
            time: { type: 'string', format: 'date-time' },
            client: { type: 'string', example: '192.168.1.5' },
            name: { type: 'string', example: 'www.example.com' },
            type: { type: 'string', example: 'A' },
            status: { type: 'string', example: 'NOERROR' },
            blocked: { type: 'boolean' },
            durationMs: { type: 'number', nullable: true },
        },
    },
    Client: {
        type: 'object',
        properties: {
            id: ID,
            address: { type: 'string', example: '192.168.1.5' },
            name: { type: 'string', description: 'Set by hand', example: 'Living room TV' },
            firstSeenAt: { type: 'string', format: 'date-time' },
            lastSeenAt: { type: 'string', format: 'date-time' },
            queries: { type: 'integer', description: 'Counted since the client was first seen' },
            blocked: { type: 'integer' },
        },
    },
    Metrics: {
        type: 'object',
        properties: {
            from: { type: 'string', format: 'date-time' },
            to: { type: 'string', format: 'date-time' },
            interval: { type: 'string', enum: ['hour', 'day'] },
            totals: {
                type: 'object',
                properties: {
                    queries: { type: 'integer' },
                    blocked: { type: 'integer' },
                    blockedPercent: { type: 'number' },
                    averageDurationMs: { type: 'number', nullable: true },
                    clients: { type: 'integer', description: 'The clients that were seen in the period' },
                    statuses: { type: 'object', additionalProperties: { type: 'integer' }, example: { NOERROR: 120, NXDOMAIN: 4 } },
                    types: { type: 'object', additionalProperties: { type: 'integer' }, example: { A: 90, AAAA: 34 } },
                },
            },
            series: {
                type: 'array',
                description: 'One point for every hour or day of the period, also for those without queries',
                items: {
                    type: 'object',
                    properties: {
                        time: { type: 'string', format: 'date-time', description: 'The start of the hour or day, in UTC' },
                        queries: { type: 'integer' },
                        blocked: { type: 'integer' },
                        averageDurationMs: { type: 'number', nullable: true },
                    },
                },
            },
        },
    },
    Top: {
        type: 'object',
        properties: {
            from: { type: 'string', format: 'date-time' },
            to: { type: 'string', format: 'date-time' },
            domains: { type: 'array', items: ref('TopName'), description: 'The names that were answered the most' },
            blockedDomains: { type: 'array', items: ref('TopName'), description: 'The names that were blocked the most' },
            clients: {
                type: 'array',
                items: {
                    type: 'object',
                    properties: { address: { type: 'string' }, name: { type: 'string' }, count: { type: 'integer' } },
                },
            },
        },
    },
    TopName: { type: 'object', properties: { name: { type: 'string' }, count: { type: 'integer' } } },
    Export: {
        type: 'object',
        required: ['format', 'formatVersion', 'data'],
        properties: {
            format: { type: 'string', enum: ['freya-ns-api-export'] },
            formatVersion: { type: 'integer', enum: [1] },
            version: { type: 'string', description: 'The version of the system that made the export' },
            exportedAt: { type: 'string', format: 'date-time' },
            data: {
                type: 'object',
                description: 'The sections of the export. An import reads the sections that are there.',
                properties: {
                    zones: { type: 'array', description: 'The zones, each with its `records`', items: { type: 'object' } },
                    records: { type: 'array', description: 'The standalone records', items: { type: 'object' } },
                    blocking: {
                        type: 'object',
                        properties: {
                            settings: ref('BlockSettings'),
                            lists: { type: 'array', description: 'Without their domains: they are downloaded again', items: { type: 'object' } },
                            rules: { type: 'array', items: { type: 'object' } },
                        },
                    },
                    users: { type: 'array', description: 'With their password hashes', items: { type: 'object' } },
                },
            },
        },
    },
    CertificateStatus: {
        type: 'object',
        properties: {
            enabled: { type: 'boolean', description: 'Whether the API is served over HTTPS' },
            source: { type: 'string', enum: ['letsencrypt', 'custom'], description: 'Where the certificate comes from' },
            domains: {
                type: 'array',
                items: { type: 'string' },
                description: "The names the certificate is requested for from Let's Encrypt. Empty for a custom certificate",
            },
            automaticRenewal: { type: 'boolean', description: 'Whether the server renews the certificate by itself' },
            certificate: {
                type: 'object',
                nullable: true,
                description: 'The certificate that is served. `null` when HTTPS is not enabled',
                properties: {
                    subject: { type: 'string', example: 'CN=dns.example.com' },
                    issuer: { type: 'string', example: "C=US, O=Let's Encrypt, CN=E7" },
                    altNames: { type: 'array', items: { type: 'string' }, description: 'The names and addresses the certificate is valid for' },
                    validFrom: { type: 'string', format: 'date-time' },
                    validTo: { type: 'string', format: 'date-time' },
                    daysLeft: { type: 'integer', description: 'Negative when the certificate is expired' },
                    serialNumber: { type: 'string' },
                    fingerprint256: { type: 'string', description: 'The SHA-256 fingerprint' },
                },
            },
            challenge: {
                type: 'object',
                nullable: true,
                description: "How the names are proven to Let's Encrypt. `null` for a custom certificate",
                properties: {
                    type: { type: 'string', enum: ['http-01', 'dns-01', 'auto'] },
                    provider: { type: 'string', nullable: true, example: 'delegation', description: 'dns-01: where the TXT record is written (`zones`, `cloudflare`, `delegation`, `rfc2136`, `hook`). `null` for http-01' },
                    recordsToAdd: {
                        type: 'array',
                        description: 'Provider `delegation`: the records the owner of each name adds, once, at the real DNS. Empty for the others',
                        items: {
                            type: 'object',
                            properties: {
                                type: { type: 'string', example: 'CNAME' },
                                name: { type: 'string', example: '_acme-challenge.example.com' },
                                target: { type: 'string', example: '_acme-challenge.example.com.acme.example.net' },
                            },
                        },
                    },
                },
            },
            lastCheckAt: { type: 'string', format: 'date-time', nullable: true, description: 'When a renewal was last considered or tried' },
            lastError: { type: 'string', nullable: true, description: 'Why the last renewal failed. `null` after one that succeeded' },
            lastTest: {
                type: 'object',
                nullable: true,
                description: "The outcome of the last test against the staging authority (`POST /certificate/test`) since the start. `null` before one",
                properties: {
                    at: { type: 'string', format: 'date-time' },
                    ok: { type: 'boolean' },
                    error: { type: 'string', nullable: true },
                    directory: { type: 'string' },
                },
            },
        },
    },
    CertificateTest: {
        type: 'object',
        properties: {
            ok: { type: 'boolean', description: 'Whether the staging authority issued a certificate' },
            directory: { type: 'string', example: 'https://acme-staging-v02.api.letsencrypt.org/directory' },
            challenge: {
                type: 'object',
                properties: { type: { type: 'string', example: 'dns-01' }, provider: { type: 'string', nullable: true, example: 'cloudflare' } },
            },
            steps: {
                type: 'array',
                description: 'What happened, in order',
                items: {
                    type: 'object',
                    properties: {
                        step: { type: 'string', example: 'record visible' },
                        ok: { type: 'boolean' },
                        detail: { type: 'string', example: '_acme-challenge.example.com' },
                        ms: { type: 'integer', description: 'Milliseconds since the test started' },
                    },
                },
            },
            error: { type: 'string', description: 'Why it failed. Left out when it passed' },
            at: { type: 'string', format: 'date-time' },
        },
    },
    CertificateUpload: {
        type: 'object',
        required: ['certificate', 'privateKey'],
        properties: {
            certificate: { type: 'string', description: 'The certificate in PEM format, optionally followed by its chain' },
            privateKey: { type: 'string', description: 'The private key of the certificate, in PEM format' },
        },
    },
    AuditEvent: {
        type: 'object',
        description: 'One change, or one sign-in. Values of secrets and of DNS records are never stored: only the names of the fields that were sent.',
        properties: {
            id: ID,
            at: { type: 'string', format: 'date-time' },
            actor: {
                type: 'object',
                properties: {
                    id: { type: 'string', nullable: true },
                    username: { type: 'string', nullable: true },
                    via: { type: 'string', enum: ['token', 'password', 'system', 'anonymous', 'none'] },
                },
            },
            action: { type: 'string', example: 'zone.update' },
            target: {
                type: 'object',
                properties: { kind: { type: 'string', nullable: true }, id: { type: 'string', nullable: true }, name: { type: 'string', nullable: true } },
            },
            outcome: {
                type: 'string',
                enum: ['pending', 'ok', 'denied', 'failed', 'unknown', 'suppressed'],
                description: '`unknown`: the server stopped while making the change; it may or may not have happened. `suppressed`: a summary of sign-ins over the limit of a minute (`details.count`)',
            },
            status: { type: 'integer', nullable: true, description: 'The HTTP status of the answer' },
            ip: { type: 'string', nullable: true },
            details: { type: 'object', description: 'body.fields / query.fields: the names sent; values only of ttl, type, active, enabled, role, name, username, mode, include, existing' },
        },
    },
    ImportReport: {
        type: 'object',
        properties: {
            existing: { type: 'string', enum: ['skip', 'overwrite'] },
            zones: ref('ImportCounts'),
            records: ref('ImportCounts'),
            blockSettings: { type: 'string', enum: ['updated', 'skipped', 'failed'] },
            blockLists: ref('ImportCounts'),
            blockRules: ref('ImportCounts'),
            users: ref('ImportCounts'),
            secondaryZones: { type: 'array', items: { type: 'string' }, description: 'Copies of the zones of another name server that the import left as they are (only when there are any)' },
            errors: {
                type: 'array',
                description: 'Why items failed; at most 100 are listed',
                items: {
                    type: 'object',
                    properties: {
                        section: { type: 'string' },
                        item: { type: 'string', nullable: true },
                        error: { type: 'string' },
                        details: { type: 'object', additionalProperties: { type: 'string' } },
                    },
                },
            },
        },
    },
    ImportCounts: {
        type: 'object',
        properties: {
            created: { type: 'integer' },
            updated: { type: 'integer' },
            skipped: { type: 'integer' },
            failed: { type: 'integer' },
        },
    },
};

// ---- paths ------------------------------------------------------------------------------------------------

const USER_ID = pathParam('id', 'The id of the user');
const ZONE_ID = pathParam('zoneId', 'The id of the zone');
const RECORD_ID = pathParam('recordId', 'The id of the record');
const LIST_ID = pathParam('listId', 'The id of the block list');
const RULE_ID = pathParam('ruleId', 'The id of the block rule');
const CLIENT_ID = pathParam('clientId', 'The id of the client');

const MONITORS = `Requires one of the roles of the monitoring: \`${config.monitoringRoles.join('`, `')}\`.`;
const RANGE = [
    queryParam('from', { type: 'string', format: 'date-time' }, 'The start of the period; 24 hours before `to` when left out'),
    queryParam('to', { type: 'string', format: 'date-time' }, 'The end of the period; now when left out'),
];

const RECORD_FILTERS = [
    ...PAGING,
    queryParam('type', { type: 'string', example: 'A' }, 'Only the records of this type'),
    queryParam('name', { type: 'string' }, 'Only the records of this name'),
    ACTIVE,
    search('the name and the target'),
    sortParam(['name', 'type', 'ttl', 'active', 'createdAt', 'updatedAt'], 'name'),
];

// The five operations of a collection of records: those of a zone, and the standalone ones.
function recordPaths(base, tag, parameters, schemaPrefix, what) {
    return {
        [base]: {
            parameters,
            get: {
                tags: [tag],
                summary: `List ${what}`,
                parameters: RECORD_FILTERS,
                responses: responses({ 200: ok('A page of records', page(ref('Record'))) }, 400, 404),
            },
            post: {
                tags: [tag],
                summary: `Create one of ${what}`,
                description: WRITERS,
                requestBody: body(ref(`${schemaPrefix}RecordCreate`)),
                responses: responses({ 201: ok('The created record', ref('Record')) }, 400, 403, 404, 409),
            },
        },
        [`${base}/bulk`]: {
            parameters,
            post: {
                tags: [tag],
                summary: `Bulk work on selected ${what} (AES-40)`,
                description: `${WRITERS} \`action\`: \`ttl\` (with \`ttl\`, null for the TTL of the zone), \`enable\`, \`disable\`, \`delete\`, or \`move\` `
                    + '(with `zone`: the id of a zone you may change; every name must be inside it). 1 to 500 `ids`, each once. Every check runs first: one record '
                    + 'that is not here (404), a name outside the target zone (400) or a record that is already in the target zone (409) refuses the whole request, '
                    + 'and nothing is changed. `dryRun: true` runs the checks only. The serial of each changed zone is raised once.',
                requestBody: body({
                    type: 'object',
                    required: ['ids', 'action'],
                    additionalProperties: false,
                    properties: {
                        ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 500 },
                        action: { type: 'string', enum: ['ttl', 'enable', 'disable', 'delete', 'move'] },
                        ttl: { type: ['integer', 'null'] },
                        zone: { type: 'string', description: 'move: the id of the target zone' },
                        dryRun: { type: 'boolean' },
                    },
                }),
                responses: responses({
                    200: ok('What was (or, with dryRun, would be) changed', {
                        type: 'object',
                        properties: {
                            action: { type: 'string' },
                            count: { type: 'integer' },
                            names: { type: 'array', items: { type: 'string' }, description: 'the first 20, as "name (TYPE)"' },
                            zone: { type: 'string', description: 'move: the name of the target zone' },
                            dryRun: { type: 'boolean' },
                        },
                    }),
                }, 400, 403, 404, 409),
            },
        },
        [`${base}/{recordId}`]: {
            parameters: [...parameters, RECORD_ID],
            get: {
                tags: [tag],
                summary: `Read one of ${what}`,
                responses: responses({ 200: ok('The record', ref('Record')) }, 404),
            },
            patch: {
                tags: [tag],
                summary: `Update one of ${what}`,
                description: `${WRITERS} The type cannot be changed. The fields of \`data\` that are left out keep their value.`,
                requestBody: body(ref(`${schemaPrefix}RecordUpdate`)),
                responses: responses({ 200: ok('The updated record', ref('Record')) }, 400, 403, 404, 409),
            },
            delete: {
                tags: [tag],
                summary: `Delete one of ${what}`,
                description: `${WRITERS} A record of a copy of the zone of another name server answers 409.`,
                responses: responses({ 204: { description: 'Deleted' } }, 403, 404, 409),
            },
        },
    };
}

const paths = {
    '/': {
        get: {
            tags: ['Authentication'],
            summary: 'Welcome message and version',
            responses: responses({ 200: ok('The name and the version of the server', ref('Welcome')) }),
        },
    },
    '/auth/login': {
        post: {
            tags: ['Authentication'],
            summary: 'Log in',
            description: 'The only endpoint that can be used without a token. Answers with the token for all the others. '
                + 'Failed sign-ins are limited (see the README, Sign-in protection): while an account waits, the answer is the 401 of a wrong password, also for the right one; '
                + 'while an address waits (too many failures for any accounts), the answer is 429 with Retry-After.',
            security: [],
            requestBody: body(ref('Credentials')),
            responses: {
                200: ok('The token and the user', ref('Login')),
                400: ERRORS[400],
                401: error('Invalid username or password (also while the account waits)'),
                429: error('Too many failed sign-ins from this address; the Retry-After header says when to try again'),
            },
        },
    },
    '/auth/login/2fa': {
        post: {
            tags: ['Authentication'],
            summary: 'Log in: the second factor',
            description: 'When the account has two-factor sign-in, `POST /auth/login` answers `{ twoFactor: true, challenge, expiresIn, recoveryOnly }` instead of a token. '
                + 'This step sends the challenge with the code of the authenticator app or with a recovery code. A challenge lasts 5 minutes, ends after 5 wrong codes and works once; '
                + 'a code works once. When the code can not be checked on this server (no key, or the secret does not decrypt) the answer is 403: only a recovery code works then. '
                + 'With `session: "cookie"` (and `X-CSRF-Protection: 1`) the session is set as a cookie, as with `/auth/login`.',
            security: [],
            requestBody: body({ type: 'object', properties: { challenge: { type: 'string' }, code: { type: 'string', example: '123456' }, recoveryCode: { type: 'string', example: 'ABCD-EFGH-JKLM' }, session: { type: 'string', enum: ['cookie'] } } }),
            responses: {
                200: ok('The token and the user (with a recovery code also recoveryCodesLeft)', ref('Login')),
                400: ERRORS[400],
                401: error('A wrong code, or the sign-in has expired'),
                403: error('The code can not be checked on this server: use a recovery code'),
                429: error('Too many failed sign-ins from this address'),
            },
        },
    },
    '/auth/2fa': {
        get: {
            tags: ['Two-factor sign-in'],
            summary: 'Two-factor sign-in of the current user',
            description: '`{ available, required, enabled, enabledAt, recoveryCodesLeft, serverTime }`. Not with an API token.',
            responses: responses({ 200: ok('The state', { type: 'object' }) }, 403),
        },
    },
    '/auth/2fa/enrol': {
        post: {
            tags: ['Two-factor sign-in'],
            summary: 'Start the setup',
            description: 'With the password again. Answers the `otpauth://` address (for a QR code) and the setup key; nothing changes until `/auth/2fa/enrol/confirm` proves a code within 15 minutes.',
            requestBody: body({ type: 'object', properties: { password: { type: 'string' } } }),
            responses: responses({ 200: ok('The setup key', { type: 'object', properties: { uri: { type: 'string' }, key: { type: 'string' } } }) }, 400, 403, 409),
        },
    },
    '/auth/2fa/enrol/confirm': {
        post: {
            tags: ['Two-factor sign-in'],
            summary: 'Switch it on with a code of the app',
            description: 'Answers the 10 recovery codes, once. Every session of the user ends; the current one is issued again (the token in the answer, or the cookie).',
            requestBody: body({ type: 'object', properties: { code: { type: 'string' } } }),
            responses: responses({ 200: ok('The recovery codes', { type: 'object', properties: { recoveryCodes: { type: 'array', items: { type: 'string' } }, token: { type: 'string' } } }) }, 400, 403, 409),
        },
    },
    '/auth/2fa/disable': {
        post: {
            tags: ['Two-factor sign-in'],
            summary: 'Switch it off',
            description: 'With the password and a current code (or a recovery code). Every session of the user ends; the current one is issued again.',
            requestBody: body({ type: 'object', properties: { password: { type: 'string' }, code: { type: 'string' }, recoveryCode: { type: 'string' } } }),
            responses: responses({ 200: ok('Off', { type: 'object', properties: { token: { type: 'string' } } }) }, 400, 403, 409),
        },
    },
    '/auth/me': {
        get: {
            tags: ['Authentication'],
            summary: 'The current user',
            responses: responses({ 200: ok('The user of the token', ref('User')) }),
        },
    },
    '/auth/logout': {
        post: {
            tags: ['Authentication'],
            summary: 'Log out',
            description: 'Ends every session of the current user. With `{ "everywhere": true }` every API token of the user stops working too. An API token can not log out (403).',
            requestBody: { required: false, content: json({ type: 'object', properties: { everywhere: { type: 'boolean' } } }) },
            responses: responses({ 204: { description: 'Logged out' } }, 403),
        },
    },

    '/users': {
        get: {
            tags: ['Users'],
            summary: 'List users',
            description: 'Requires the `admin` role.',
            parameters: [
                ...PAGING,
                search('the username, the e-mail and the display name'),
                queryParam('role', { type: 'string', enum: ['admin', 'editor', 'reader', 'user'] }, 'Only the users of this role'),
                ACTIVE,
                queryParam('sort', { type: 'string', example: '-createdAt' }, 'The field to sort by, prefixed with `-` for descending'),
            ],
            responses: responses({ 200: ok('A page of users', page(ref('User'))) }, 400, 403),
        },
        post: {
            tags: ['Users'],
            summary: 'Create a user',
            description: 'Requires the `admin` role.',
            requestBody: body(ref('UserCreate')),
            responses: responses({ 201: ok('The created user', ref('User')) }, 400, 403, 409),
        },
    },
    '/users/{id}': {
        parameters: [USER_ID],
        get: {
            tags: ['Users'],
            summary: 'Read one user',
            description: 'Yourself, or anyone with the `admin` role.',
            responses: responses({ 200: ok('The user', ref('User')) }, 403, 404),
        },
        patch: {
            tags: ['Users'],
            summary: 'Update a user',
            description: 'Yourself, or anyone with the `admin` role. The last active admin cannot be demoted or deactivated.',
            requestBody: body(ref('UserUpdate')),
            responses: responses({ 200: ok('The updated user', ref('User')) }, 400, 403, 404, 409),
        },
        delete: {
            tags: ['Users'],
            summary: 'Delete a user',
            description: 'Requires the `admin` role. The last active admin cannot be deleted.',
            responses: responses({ 204: { description: 'Deleted' } }, 403, 404, 409),
        },
    },
    '/users/{id}/password': {
        parameters: [USER_ID],
        put: {
            tags: ['Users'],
            summary: 'Change a password',
            description: 'Yourself, or anyone with the `admin` role. Invalidates the tokens of the user.',
            requestBody: body(ref('PasswordChange')),
            responses: responses({ 204: { description: 'Changed' } }, 400, 403, 404),
        },
    },

    '/tokens': {
        get: {
            tags: ['API tokens'],
            summary: 'Your API tokens',
            description: 'Signed in as a person; an API token can not manage tokens.',
            responses: responses({ 200: ok('Your tokens, without their secrets', { type: 'object', properties: { items: { type: 'array', items: ref('ApiToken') } } }) }, 403),
        },
        post: {
            tags: ['API tokens'],
            summary: 'Create an API token',
            description: 'The answer holds the token: the only time it is shown. A token may do what its scopes allow AND you may do at the time of each request; never what only an admin may do (except `backup:export`).',
            requestBody: body(ref('ApiTokenCreate')),
            responses: responses({ 201: ok('The token, with its secret', ref('ApiTokenCreated')) }, 400, 403, 409),
        },
    },
    '/tokens/{tokenId}': {
        parameters: [pathParam('tokenId', 'The id of the token')],
        delete: {
            tags: ['API tokens'],
            summary: 'Revoke one of your tokens',
            responses: responses({ 204: { description: 'Revoked' } }, 403, 404),
        },
    },
    '/users/{id}/tokens': {
        parameters: [USER_ID],
        get: {
            tags: ['API tokens'],
            summary: "A user's API tokens",
            description: 'Requires the `admin` role.',
            responses: responses({ 200: ok('The tokens, without their secrets', { type: 'object', properties: { items: { type: 'array', items: ref('ApiToken') } } }) }, 403, 404),
        },
    },
    '/users/{id}/tokens/{tokenId}': {
        parameters: [USER_ID, pathParam('tokenId', 'The id of the token')],
        delete: {
            tags: ['API tokens'],
            summary: "Revoke a user's token",
            description: 'Requires the `admin` role.',
            responses: responses({ 204: { description: 'Revoked' } }, 403, 404),
        },
    },
    '/users/{id}/tokens/revoke-all': {
        parameters: [USER_ID],
        post: {
            tags: ['API tokens'],
            summary: 'Revoke every token of a user',
            description: 'Yourself, or anyone with the `admin` role.',
            responses: responses({ 204: { description: 'Revoked' } }, 403, 404),
        },
    },
    '/users/{id}/2fa/reset': {
        parameters: [USER_ID],
        post: {
            tags: ['Two-factor sign-in'],
            summary: 'Reset the two-factor sign-in of another user',
            description: 'Admins only, not of their own account. It is off and the sessions of the user end; their API tokens stay valid (`apiTokens` counts the active ones, revoke them with `/users/{id}/tokens/revoke-all`). On the server: `node scripts/reset-2fa.js <user>`.',
            responses: responses({ 200: ok('Reset', { type: 'object', properties: { id: { type: 'string' }, name: { type: 'string' }, wasOn: { type: 'boolean' }, apiTokens: { type: 'integer' } } }) }, 403, 404),
        },
    },

    '/zones': {
        get: {
            tags: ['Zones'],
            summary: 'List zones',
            parameters: [
                ...PAGING,
                search('the name'),
                ACTIVE,
                sortParam(['name', 'active', 'ttl', 'createdAt', 'updatedAt'], 'name'),
                queryParam('checks', { type: 'boolean' }, 'true: every zone carries `problems`, the number of problems its checks find'),
            ],
            responses: responses({ 200: ok('A page of zones', page(ref('Zone'))) }, 400),
        },
        post: {
            tags: ['Zones'],
            summary: 'Create a zone',
            description: WRITERS,
            requestBody: body(ref('ZoneCreate')),
            responses: responses({ 201: ok('The created zone', ref('Zone')) }, 400, 403, 409),
        },
    },
    '/zones/reverse': {
        post: {
            tags: ['Zones'],
            summary: 'Create the reverse zone of a network',
            description: `${WRITERS} The name is made from the network. A prefix between the label borders (IPv4 /26, IPv6 /33) needs classless delegation (RFC 2317) and answers 400.`,
            requestBody: body(ref('ZoneReverseCreate')),
            responses: responses({ 201: ok('The created zone', ref('Zone')) }, 400, 403, 409),
        },
    },
    '/zones/{zoneId}': {
        parameters: [ZONE_ID],
        get: {
            tags: ['Zones'],
            summary: 'Read one zone',
            responses: responses({ 200: ok('The zone', ref('Zone')) }, 404),
        },
        patch: {
            tags: ['Zones'],
            summary: 'Update a zone',
            description: `${WRITERS} A zone cannot be renamed. A copy of the zone of another name server answers 409.`,
            requestBody: body(ref('ZoneUpdate')),
            responses: responses({ 200: ok('The updated zone', ref('Zone')) }, 400, 403, 404, 409),
        },
        delete: {
            tags: ['Zones'],
            summary: 'Delete a zone and all of its records',
            description: `${WRITERS} A copy of the zone of another name server answers 409: it is removed from the secondary zones of the server that copies it.`,
            responses: responses({ 204: { description: 'Deleted' } }, 403, 404, 409),
        },
    },
    '/zones/{zoneId}/checks': {
        parameters: [ZONE_ID],
        get: {
            tags: ['Zones'],
            summary: 'The hygiene checks of a zone',
            description:
                'No NS record (`no-ns`, with the record that repairs it), a name server or the primary one that is a CNAME (`ns-cname`, `soa-host-cname`), or that is in a zone of this server without an A or AAAA record (`ns-no-address`, `soa-host-no-address`). Names outside the zones of this server are not looked up. A and PTR agree, where both zones are on this server: `a-no-ptr`, `ptr-mismatch` (a PTR of another name) and `ptr-no-address` (a PTR whose host has no such address). The TXT records of mail (SPF, DMARC, DKIM): `spf-multiple`, `dmarc-multiple`, `spf-syntax`, `spf-all-pass` (+all), `spf-all-neutral`, `spf-no-all`, `spf-after-all`, `spf-redirect-ignored`, `spf-ptr`, `spf-lookups` (more than 10, following the includes into zones of this server), `spf-include-none`, `dmarc-syntax`, `dmarc-unknown-tag`, `dmarc-pct-zero`, `dmarc-misplaced`, `dkim-syntax`, `dkim-revoked`, `dkim-weak-key` (under 2048 bits), `dkim-testing`, `dkim-misplaced`. A TTL of its own under 300 s that has not changed for 7 days: `ttl-low`.',
            responses: responses({
                200: ok('The problems', {
                    type: 'object',
                    properties: {
                        items: {
                            type: 'array',
                            items: {
                                type: 'object',
                                properties: {
                                    code: { type: 'string' },
                                    severity: { type: 'string', enum: ['error', 'warning'] },
                                    name: { type: 'string' },
                                    message: { type: 'string' },
                                    repair: { type: 'object', nullable: true, description: '{ record: { name, type, data } } to add as it is, or { form: { name, type } } when an address is needed' },
                                },
                            },
                        },
                    },
                }),
            }, 404),
        },
    },
    '/zones/{zoneId}/records/mail-check': {
        parameters: [ZONE_ID],
        post: {
            tags: ['Zone records'],
            summary: 'Check an SPF, DMARC or DKIM value before it is saved',
            description: 'The problems of one TXT value at a name of the zone, with the codes of the zone checks; `spf-multiple` and `dmarc-multiple` count the records of the zone at that name, without the record `id` (the one being edited). Other TXT values have kind null and no problems. Needs the right to read the zone. A POST, so that a draft value is not in a URL; it changes nothing. SPF includes are followed only into zones the caller may read, within a limit of work per request; beyond that, and for macros, `exact` is false.',
            requestBody: {
                required: true,
                content: { 'application/json': { schema: { type: 'object', required: ['value'], properties: {
                    name: { type: 'string', description: 'The name as in a record: relative to the zone, @, or absolute with a dot at the end' },
                    value: { type: 'string' },
                    id: { type: 'string', description: 'The record being edited' },
                } } } },
            },
            responses: responses({
                200: ok('The checks of the value', {
                    type: 'object',
                    properties: {
                        kind: { type: 'string', nullable: true, enum: ['spf', 'dmarc', 'dkim', null] },
                        name: { type: 'string' },
                        problems: { type: 'array', items: { type: 'object', properties: { code: { type: 'string' }, severity: { type: 'string', enum: ['error', 'warning'] }, message: { type: 'string' } } } },
                        lookups: { type: 'object', nullable: true, properties: { lookups: { type: 'integer' }, exact: { type: 'boolean', description: 'false: an include of a domain elsewhere counted as 1' } } },
                    },
                }),
            }, 400, 404),
        },
    },
    ...recordPaths('/zones/{zoneId}/records', 'Zone records', [ZONE_ID], 'Zone', 'the records of a zone'),
    ...recordPaths('/records', 'Standalone records', [], 'Standalone', 'the standalone records'),

    '/health-checks/settings': {
        get: { tags: ['Health checks'], summary: 'Read the policy of the health checks', description: 'Admins only.', responses: responses({ 200: ok('The policy', ref('HealthSettings')) }, 403) },
        patch: {
            tags: ['Health checks'],
            summary: 'Change the policy: the switch, the networks, the ports per kind, the zones, the private CA',
            description: 'Admins only. Needs MongoDB transactions (a replica set): 409 otherwise. Switching off, or taking a zone out, clears the states of its addresses (a zone change when one was down).',
            requestBody: body(ref('HealthSettings')),
            responses: responses({ 200: ok('The policy', ref('HealthSettings')) }, 400, 403, 409),
        },
    },
    '/health-checks': {
        get: {
            tags: ['Health checks'],
            summary: 'The checks with the addresses of their names and their states',
            description: 'Admins only. A state is up, down, denied (the policy does not allow the target: no connection was made), unknown or inactive; allDown: every address is down, so all are answered.',
            responses: responses({ 200: ok('The checks', { type: 'object', properties: { items: { type: 'array', items: ref('HealthCheck') } } }) }, 403),
        },
        post: {
            tags: ['Health checks'],
            summary: 'Make a health check for the A or AAAA records of a name',
            description: 'Admins only. Needs MongoDB transactions (409 otherwise). The zone must be in the policy, not a secondary zone, and the port allowed for the kind. One check per name and type.',
            requestBody: body(ref('HealthCheck')),
            responses: responses({ 201: ok('The check', ref('HealthCheck')) }, 400, 403, 409),
        },
    },
    '/health-checks/{checkId}': {
        parameters: [pathParam('checkId', 'The id of the check')],
        patch: { tags: ['Health checks'], summary: 'Change a check (zone, name and type stay); the states of its addresses start again', description: 'Admins only.', requestBody: body(ref('HealthCheck')), responses: responses({ 200: ok('The check', ref('HealthCheck')) }, 400, 403, 404, 409) },
        delete: { tags: ['Health checks'], summary: 'Delete a check: every address of the name is answered again', description: 'Admins only.', responses: responses({ 204: { description: 'Deleted' } }, 403, 404, 409) },
    },
    '/blocking/settings': {
        get: {
            tags: ['Blocking'],
            summary: 'Read the settings of the blocking',
            responses: responses({ 200: ok('The settings', ref('BlockSettings')) }),
        },
        patch: {
            tags: ['Blocking'],
            summary: 'Switch the blocking on or off, or change how a blocked name is answered',
            description: WRITERS,
            requestBody: body(ref('BlockSettings')),
            responses: responses({ 200: ok('The updated settings', ref('BlockSettings')) }, 400, 403),
        },
    },
    '/blocking/check': {
        get: {
            tags: ['Blocking'],
            summary: 'Tell whether a domain is blocked, and why',
            description:
                'A rule wins over the block lists: the rule of the domain itself, or else of the nearest domain above it ' +
                'that includes its subdomains. Without a rule, the domain is blocked when an active list holds exactly this name.',
            parameters: [{ ...queryParam('domain', { type: 'string' }, 'The domain to check'), required: true, example: 'ads.example.com' }],
            responses: responses({ 200: ok('The decision', ref('BlockCheck')) }, 400),
        },
    },
    '/blocking/lists': {
        get: {
            tags: ['Block lists'],
            summary: 'List block lists',
            parameters: [
                ...PAGING,
                search('the name, the url and the description (the url only for the roles in FREYA_DNS_WRITE_ROLES)'),
                ACTIVE,
                queryParam('status', { type: 'string', enum: ['pending', 'ok', 'error'] }, 'Only the lists of this status'),
                sortParam(['name', 'url', 'active', 'status', 'entryCount', 'refreshedAt', 'createdAt', 'updatedAt'], 'name'),
            ],
            responses: responses({ 200: ok('A page of block lists', page(ref('BlockList'))) }, 400),
        },
        post: {
            tags: ['Block lists'],
            summary: 'Add a block list',
            description: `${WRITERS} Answers at once with the status \`pending\`; the list is downloaded in the background.`,
            requestBody: body(ref('BlockListCreate')),
            responses: responses({ 201: ok('The created block list', ref('BlockList')) }, 400, 403, 409),
        },
    },
    '/blocking/lists/refresh': {
        post: {
            tags: ['Block lists'],
            summary: 'Download every active block list again',
            description: `${WRITERS} Answers at once; the lists are downloaded in the background, one after the other.`,
            responses: responses(
                {
                    202: ok('The number of lists whose download was started', {
                        type: 'object',
                        properties: { started: { type: 'integer' } },
                    }),
                },
                403
            ),
        },
    },
    '/blocking/lists/{listId}': {
        parameters: [LIST_ID],
        get: {
            tags: ['Block lists'],
            summary: 'Read one block list',
            responses: responses({ 200: ok('The block list', ref('BlockList')) }, 404),
        },
        patch: {
            tags: ['Block lists'],
            summary: 'Update a block list',
            description: `${WRITERS} A new \`url\` is downloaded in the background right away.`,
            requestBody: body(ref('BlockListUpdate')),
            responses: responses({ 200: ok('The updated block list', ref('BlockList')) }, 400, 403, 404, 409),
        },
        delete: {
            tags: ['Block lists'],
            summary: 'Delete a block list and all of its domains',
            description: WRITERS,
            responses: responses({ 204: { description: 'Deleted' } }, 403, 404),
        },
    },
    '/blocking/lists/{listId}/refresh': {
        parameters: [LIST_ID],
        post: {
            tags: ['Block lists'],
            summary: 'Download a block list again',
            description:
                `${WRITERS} Answers when the download is done. The answer is 200 for a failed download as well: ` +
                'its outcome is the `status` of the list, with the reason in `lastError`. A failed download keeps the domains the list had.',
            responses: responses({ 200: ok('The block list after the download', ref('BlockList')) }, 403, 404),
        },
    },
    '/blocking/lists/{listId}/entries': {
        parameters: [LIST_ID],
        get: {
            tags: ['Block lists'],
            summary: 'List the domains of a block list',
            parameters: [...PAGING, queryParam('q', { type: 'string' }, 'A part of the domain')],
            responses: responses({ 200: ok('A page of domains', page({ type: 'string', example: 'ads.example.com' })) }, 404),
        },
    },
    '/blocking/rules': {
        get: {
            tags: ['Block rules'],
            summary: 'List block rules',
            parameters: [
                ...PAGING,
                search('the domain and the comment'),
                queryParam('action', { type: 'string', enum: ['block', 'allow'] }, 'Only the rules of this action'),
                ACTIVE,
                sortParam(['domain', 'action', 'active', 'createdAt', 'updatedAt'], 'domain'),
            ],
            responses: responses({ 200: ok('A page of block rules', page(ref('BlockRule'))) }, 400),
        },
        post: {
            tags: ['Block rules'],
            summary: 'Block or allow a domain by hand',
            description: WRITERS,
            requestBody: body(ref('BlockRuleCreate')),
            responses: responses({ 201: ok('The created block rule', ref('BlockRule')) }, 400, 403, 409),
        },
    },
    '/blocking/rules/{ruleId}': {
        parameters: [RULE_ID],
        get: {
            tags: ['Block rules'],
            summary: 'Read one block rule',
            responses: responses({ 200: ok('The block rule', ref('BlockRule')) }, 404),
        },
        patch: {
            tags: ['Block rules'],
            summary: 'Update a block rule',
            description: WRITERS,
            requestBody: body(ref('BlockRuleUpdate')),
            responses: responses({ 200: ok('The updated block rule', ref('BlockRule')) }, 400, 403, 404, 409),
        },
        delete: {
            tags: ['Block rules'],
            summary: 'Delete a block rule',
            description: WRITERS,
            responses: responses({ 204: { description: 'Deleted' } }, 403, 404),
        },
    },

    '/monitoring/metrics': {
        get: {
            tags: ['Monitoring'],
            summary: 'The counters of a period, as totals and as a series over time',
            description: `${MONITORS} Counted by the hour from the recorded queries, and kept longer than the queries themselves.`,
            parameters: [
                ...RANGE,
                queryParam('interval', { type: 'string', enum: ['hour', 'day'], default: 'hour' }, 'The length of a point of the series; days are those of UTC'),
            ],
            responses: responses({ 200: ok('The metrics', ref('Metrics')) }, 400, 403),
        },
    },
    '/monitoring/top': {
        get: {
            tags: ['Monitoring'],
            summary: 'The most asked and most blocked names, and the busiest clients, of a period',
            description: `${MONITORS} Counted from the stored queries, so it reaches back as far as they are kept.`,
            parameters: [...RANGE, queryParam('limit', { type: 'integer', minimum: 1, maximum: 100, default: 10 }, 'The length of each list')],
            responses: responses({ 200: ok('The lists', ref('Top')) }, 400, 403),
        },
    },
    '/monitoring/queries': {
        get: {
            tags: ['Monitoring'],
            summary: 'List the recorded queries',
            description: MONITORS,
            parameters: [
                ...PAGING,
                queryParam('client', { type: 'string' }, 'Only the queries of this address'),
                queryParam('name', { type: 'string' }, 'Only the queries for this name'),
                queryParam('q', { type: 'string' }, 'A part of the name'),
                queryParam('type', { type: 'string' }, 'Only the queries of this record type'),
                queryParam('status', { type: 'string' }, 'Only the queries with this response code'),
                queryParam('blocked', { type: 'boolean' }, 'Only the blocked, or only the answered ones'),
                queryParam('from', { type: 'string', format: 'date-time' }, 'Only the queries from this time on'),
                queryParam('to', { type: 'string', format: 'date-time' }, 'Only the queries up to this time'),
                sortParam(['time', 'client', 'name', 'type', 'status', 'durationMs'], '-time'),
            ],
            responses: responses({ 200: ok('A page of queries', page(ref('Query'))) }, 400, 403),
        },
        post: {
            tags: ['Monitoring'],
            summary: 'Record queries the name server answered',
            description:
                `${MONITORS} This is what the name server calls. The queries are stored, counted in the metrics of their hour, ` +
                'and their clients are added to the list of clients. A batch with a query that is not valid is refused as a whole.',
            requestBody: body({
                type: 'object',
                required: ['queries'],
                properties: { queries: { type: 'array', minItems: 1, maxItems: 5000, items: ref('QueryInput') } },
            }),
            responses: responses(
                {
                    201: ok('The number of queries that were recorded', {
                        type: 'object',
                        properties: {
                            accepted: { type: 'integer' },
                            stored: { type: 'boolean', description: 'False when the queries are only counted, not kept' },
                        },
                    }),
                },
                400,
                403
            ),
        },
        delete: {
            tags: ['Monitoring'],
            summary: 'Delete the recorded queries',
            description: `${MONITORS} The metrics and the clients stay.`,
            parameters: [queryParam('before', { type: 'string', format: 'date-time' }, 'Only the queries before this time; all of them when left out')],
            responses: responses(
                { 200: ok('The number of queries that were deleted', { type: 'object', properties: { deleted: { type: 'integer' } } }) },
                400,
                403
            ),
        },
    },
    '/monitoring/clients': {
        get: {
            tags: ['Monitoring'],
            summary: 'List the clients of the name server',
            description: MONITORS,
            parameters: [
                ...PAGING,
                search('the address and the name'),
                sortParam(['address', 'name', 'firstSeenAt', 'lastSeenAt', 'queries', 'blocked'], '-lastSeenAt'),
            ],
            responses: responses({ 200: ok('A page of clients', page(ref('Client'))) }, 400, 403),
        },
    },
    '/monitoring/clients/{clientId}': {
        parameters: [CLIENT_ID],
        get: {
            tags: ['Monitoring'],
            summary: 'Read one client',
            description: MONITORS,
            responses: responses({ 200: ok('The client', ref('Client')) }, 403, 404),
        },
        patch: {
            tags: ['Monitoring'],
            summary: 'Give a client a name',
            description: MONITORS,
            requestBody: body({ type: 'object', required: ['name'], properties: { name: { type: 'string', maxLength: 100 } } }),
            responses: responses({ 200: ok('The updated client', ref('Client')) }, 400, 403, 404),
        },
        delete: {
            tags: ['Monitoring'],
            summary: 'Forget a client and its counters',
            description: `${MONITORS} Its stored queries stay, and it is listed again when it sends another.`,
            responses: responses({ 204: { description: 'Deleted' } }, 403, 404),
        },
    },

    '/zones/import': {
        post: {
            tags: ['Export and import'],
            summary: 'Import a zone file (RFC 1035, as BIND writes it) as a zone',
            description:
                'Requires the right to create zones. The body is the text of the file. A line that is wrong is listed in `problems` ' +
                'with its number, and the rest is read; `$INCLUDE`, `$GENERATE`, other classes and signed data are left out (`skipped`). ' +
                'The records go through the checks of the import of the configuration, and the report is the same, with `zone`, ' +
                '`readRecords` and `problems`.',
            parameters: [
                queryParam('origin', { type: 'string', example: 'example.com' }, 'The name of the zone for a file without `$ORIGIN`'),
                queryParam('existing', { type: 'string', enum: ['skip', 'overwrite'], default: 'skip' }, 'What happens to what is there already'),
                queryParam('dryRun', { type: 'string', enum: ['true', 'false'], default: 'false' }, 'The preview: every check, the same report, nothing is written'),
            ],
            requestBody: { required: true, content: { 'text/plain': { schema: { type: 'string' } } } },
            responses: responses({ 200: ok('What was done, and the problems of the file', ref('ImportReport')) }, 400, 403),
        },
    },
    '/zones/{zoneId}/records/import': {
        post: {
            tags: ['Export and import'],
            summary: 'Import records into a zone from a CSV file (AES-40)',
            description:
                'Requires the right to change the zone. The body is the text of the file (comma or semicolon separated, RFC 4180 quotes). ' +
                'The first row names the columns: `name`, `type` and `value` are needed, `ttl` and `active` may be there. The value is written as in a zone file ' +
                '(`10 mail.example.com` for MX), but the names in it are full names (a final dot is allowed) and `@` is the zone; TXT text without quotes is taken as it is. ' +
                'A ttl may be `3600` or `1h`; active is true or false. At most 5000 rows. A row that can not be read is listed in `problems` with its line, and the rest ' +
                'is read. The records go through the checks of the import of the configuration, and the report is the same, with `zone`, `readRows` and `problems`.',
            parameters: [
                ZONE_ID,
                queryParam('existing', { type: 'string', enum: ['skip', 'overwrite'], default: 'skip' }, 'What happens to a record that is there already (same name, type and value): kept, or its ttl and active overwritten'),
                queryParam('dryRun', { type: 'string', enum: ['true', 'false'], default: 'false' }, 'The preview: every check, the same report, nothing is written'),
            ],
            requestBody: { required: true, content: { 'text/csv': { schema: { type: 'string' }, example: 'name,type,value,ttl\nwww,A,192.0.2.10,3600\n@,MX,10 mail.example.com\n_dmarc,TXT,v=DMARC1; p=none\n' } } },
            responses: responses({ 200: ok('What was done, and the problems of the file', ref('ImportReport')) }, 400, 403, 404, 409),
        },
    },
    '/zones/{zoneId}/records/template': {
        post: {
            tags: ['Zone records'],
            summary: 'Add the records of a web or mail setup (AES-40)',
            description:
                'Requires the right to change the zone. `template: "web"` with `values: { ipv4?, ipv6?, www? }` (one address is needed): A/AAAA at the zone and www as a CNAME to it. ' +
                '`template: "mail"` with `values: { host?, ipv4?, ipv6?, spf?, policy?, report?, dkimSelector?, dkimKey? }`: MX at the zone to host (default mail.<zone>), ' +
                'its address when host is inside the zone, SPF (default `v=spf1 mx -all`), DMARC at `_dmarc` (policy none, quarantine or reject; reports to `report`), ' +
                'and DKIM at `<dkimSelector>._domainkey` (both or neither). A zone that has a different SPF or DMARC record keeps it: the template\'s is left out and listed in `problems`. ' +
                'The records go through the import of records: the same report, `existing` and `dryRun` (the preview), with `list` (the records of the template).',
            parameters: [
                ZONE_ID,
                queryParam('existing', { type: 'string', enum: ['skip', 'overwrite'], default: 'skip' }, 'What happens to a record that is there already'),
                queryParam('dryRun', { type: 'string', enum: ['true', 'false'], default: 'false' }, 'The preview: every check, the same report, nothing is written'),
            ],
            requestBody: body({
                type: 'object',
                required: ['template'],
                additionalProperties: false,
                properties: { template: { type: 'string', enum: ['web', 'mail'] }, values: { type: 'object' } },
            }),
            responses: responses({ 200: ok('What was done, the records of the template and the problems', ref('ImportReport')) }, 400, 403, 404, 409),
        },
    },
    '/zones/{zoneId}/export': {
        get: {
            tags: ['Export and import'],
            summary: 'The zone as a zone file',
            description: 'The SOA record and the records in the text format of RFC 1035, saved as `<zone>.zone`. A record that is switched off is a comment.',
            parameters: [ZONE_ID],
            responses: responses({ 200: { description: 'The zone file', content: { 'text/plain': { schema: { type: 'string' } } } } }, 403, 404),
        },
    },
    '/backup/export': {
        get: {
            tags: ['Export and import'],
            summary: 'Export the configuration of the system as one JSON document',
            description:
                'Requires the `admin` role, or an admin\'s API token with `backup:export` (the users only with `users:export`). The monitoring data is not exported. The domains of the block lists are not ' +
                'either: the importing system downloads the lists itself.',
            parameters: [
                queryParam(
                    'include',
                    { type: 'string', default: 'zones,records,blocking', example: 'zones,records,blocking,users' },
                    'The sections to export, comma separated: `zones` (with their records), `records` (the standalone ones), ' +
                        '`blocking` and `users`. The users are exported with their password hashes, and only when asked for.'
                ),
            ],
            responses: responses({ 200: ok('The export, sent as a file to save', ref('Export')) }, 400, 403),
        },
    },
    '/backup/import': {
        post: {
            tags: ['Export and import'],
            summary: 'Import an export',
            description:
                'Requires the `admin` role. What is not there yet is created. Nothing is ever deleted. The import is not ' +
                'all-or-nothing: an item that is refused is counted as failed and listed in `errors`, and the others are imported. ' +
                'The account that runs the import is never changed by it.',
            parameters: [
                queryParam(
                    'existing',
                    { type: 'string', enum: ['skip', 'overwrite'], default: 'skip' },
                    'What happens to what is there already: it is kept as it is, or updated from the export'
                ),
                queryParam('dryRun', { type: 'string', enum: ['true', 'false'], default: 'false' }, 'Every check, the same report (with `dryRun: true`), and nothing is written'),
            ],
            requestBody: body(ref('Export')),
            responses: responses({ 200: ok('What was done', ref('ImportReport')) }, 400, 403),
        },
    },

    '/certificate': {
        get: {
            tags: ['Certificate'],
            summary: 'Read the certificate of the HTTPS listener',
            description: 'Requires the `admin` role. The private key is never sent.',
            responses: responses({ 200: ok('The source and the certificate', ref('CertificateStatus')) }, 403),
        },
        put: {
            tags: ['Certificate'],
            summary: 'Replace the custom certificate',
            description:
                'Requires the `admin` role, and `FREYA_HTTPS_CERT_SOURCE=custom`. The certificate and its key are checked, written to ' +
                'the certificate files, and served to every new connection at once: no restart is needed. A certificate that is ' +
                'expired, or a key that does not belong to it, is refused.',
            requestBody: body(ref('CertificateUpload')),
            responses: {
                ...responses({ 200: ok('The certificate that is served now', ref('CertificateStatus')) }, 400, 403),
                409: error("HTTPS is not enabled, or the certificate comes from Let's Encrypt"),
            },
        },
    },
    '/certificate/renew': {
        post: {
            tags: ['Certificate'],
            summary: 'Renew the certificate now',
            description:
                "Requires the `admin` role. With Let's Encrypt a new certificate is requested, whether or not the current one is " +
                'due; mind the limits of the certificate authority. With a custom certificate the files are read again. ' +
                'The answer comes when it is done, which can take a minute.',
            responses: {
                ...responses({ 200: ok('The certificate that is served now', ref('CertificateStatus')) }, 403),
                409: error('HTTPS is not enabled, or the custom files cannot be used'),
                502: error('The certificate authority did not issue a certificate'),
            },
        },
    },
    '/acme-dns/health': {
        get: { tags: ['Certificate'], summary: 'acme-dns: is the endpoint there', description: 'Open. 404 while `FREYA_ACMEDNS_ZONE` is not set, as every `/acme-dns` address.', security: [], responses: { 200: { description: 'It is there' }, 404: error('The endpoint is off') } },
    },
    '/acme-dns/update': {
        post: {
            tags: ['Certificate'], summary: 'acme-dns: write the proof of a challenge', security: [],
            description: 'With the headers `X-Api-User` and `X-Api-Key` of a credential, and the body `{ subdomain, txt }` (the 43 characters of the challenge). Keeps the two newest values.',
            responses: { 200: ok('`{ txt }`', { type: 'object' }), 400: error('Not the value of a challenge'), 401: error('Unauthorized'), 404: error('The endpoint is off') },
        },
    },
    '/acme-dns/register': {
        post: {
            tags: ['Certificate'], summary: 'acme-dns: make a credential',
            description: 'Requires the `admin` role (unlike acme-dns, registering is not open). Body `{ label?, allowfrom? }`. The password is answered only this once.',
            responses: responses({ 201: ok('`{ id, username, password, fulldomain, subdomain, allowfrom }`', { type: 'object' }) }, 400, 403),
        },
    },
    '/acme-dns/accounts': {
        get: { tags: ['Certificate'], summary: 'acme-dns: the credentials', description: 'Requires the `admin` role. No keys.', responses: responses({ 200: ok('`{ items }`', { type: 'object' }) }, 403) },
    },
    '/acme-dns/accounts/{id}': {
        delete: { tags: ['Certificate'], summary: 'acme-dns: remove a credential and its records', description: 'Requires the `admin` role.', parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }], responses: responses({ 204: { description: 'Removed' } }, 403, 404) },
    },
    '/dyndns/status': {
        get: { tags: ['Dynamic DNS'], summary: 'Dynamic DNS: can it be used', description: 'Requires the `admin` role. `{ enabled, ready, reason }`: ready needs `FREYA_DYNDNS_ENABLED=true` and MongoDB as a replica set (transactions). 404 while it is off, as every `/dyndns` address. The update itself is `GET /nic/update` at the root of the server (not under /api): dyndns2, HTTP Basic with a credential below, HTTPS only; answers `good <ip>`, `nochg <ip>`, `badauth`, `notfqdn`, `nohost`, `numhost`, `abuse` (one change a minute), `badrequest` or `911`.', responses: responses({ 200: ok('`{ enabled, ready, reason }`', { type: 'object' }) }, 403) },
    },
    '/dyndns/credentials': {
        get: { tags: ['Dynamic DNS'], summary: 'Dynamic DNS: the credentials', description: 'Requires the `admin` role. Query `zone` (an id) for those of one zone. No keys.', parameters: [queryParam('zone', { type: 'string' }, 'The id of a zone')], responses: responses({ 200: ok('`{ items: [{ id, zone, zoneName, name, types, username, label, allowfrom, validUntil, createdBy, createdAt, lastChangeAt, lastUsedAt }] }`', { type: 'object' }) }, 403) },
        post: {
            tags: ['Dynamic DNS'], summary: 'Dynamic DNS: enroll a name (make a credential)',
            description: 'Requires the `admin` role. Body `{ zone, name, types: ["A"] | ["AAAA"] | ["A","AAAA"], label?, allowfrom?, validUntil? }`. The name must be inside the primary zone, not a wildcard, not at or below a delegation and not a CNAME (409). At most 50 per zone. The `key` is answered only this once; the client signs in with `username:key` (HTTP Basic). 409 also when MongoDB can not run transactions.',
            responses: responses({ 201: ok('the credential, and `key`', { type: 'object' }) }, 400, 403, 404, 409),
        },
    },
    '/dyndns/credentials/{id}': {
        delete: { tags: ['Dynamic DNS'], summary: 'Dynamic DNS: revoke a credential', description: 'Requires the `admin` role. The records it set stay. An update that runs meanwhile does not commit.', parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }], responses: responses({ 204: { description: 'Revoked' } }, 403, 404) },
    },
    '/certificate/caa': {
        get: {
            tags: ['Certificate'],
            summary: 'The CAA records of the names of the certificate',
            description:
                'Requires the `admin` role. For every name of the certificate: `state` is `outside` (no zone of this server holds it), `open` (any authority may issue), ' +
                "`restricted` (only Let's Encrypt, and this server may), `shared` (others may too), `blocked` (this server could not renew) or `cname`. For an open name `record` " +
                'is the record that restricts it to the account of this server, and `anyAccount` the one that allows every account of Let\'s Encrypt. Nothing is written: add ' +
                'the record with the records of the zone. `available` is false, with a `reason`, unless the certificate comes from the production directory of Let\'s Encrypt.',
            responses: responses({ 200: ok('`{ available, reason, accountUri, items: [{ domain, name, zone, state, existing, record, anyAccount }] }`', { type: 'object' }) }, 403),
        },
    },
    '/certificate/test': {
        post: {
            tags: ['Certificate'],
            summary: "Test the Let's Encrypt setup against the staging authority",
            description:
                "Requires the `admin` role. Runs a whole order with the settings of the real certificate (the names, the challenge, the provider) " +
                "against the STAGING authority of Let's Encrypt, whatever authority is configured for the real certificate, with a new account for every test (names that an account has proven are not asked again). " +
                'Nothing is installed and no file of the real certificate is touched; the certificate that staging issues is thrown away. ' +
                'The answer lists every step that was reached; a failed test ends the list with the reason (it is answered with 200 and `ok: false`, ' +
                'because the test itself ran). One test runs at a time: a call that comes meanwhile gets the answer of the one that runs. ' +
                'It takes one to two minutes (the settle wait of the DNS challenge is part of it). The result is remembered as `lastTest` of `GET /certificate`.',
            responses: {
                ...responses({ 200: ok('What the test did', ref('CertificateTest')) }, 403),
                409: error("HTTPS is not enabled, or the certificate does not come from Let's Encrypt"),
            },
        },
    },
    '/audit': {
        get: {
            tags: ['Audit'],
            summary: 'The audit trail, newest first',
            description:
                'Requires one of the roles of `FREYA_AUDIT_ROLES` (default `admin`). Every request that changes something is written ' +
                'here before the change is made (and refused with 503 when that can not be written), with who, when, from where, ' +
                'what, and how it ended; so are the sign-ins and an export. Events are kept for `FREYA_AUDIT_RETENTION_DAYS` days.',
            parameters: [
                queryParam('from', { type: 'string', format: 'date-time' }, 'Events at or after this time'),
                queryParam('to', { type: 'string', format: 'date-time' }, 'Events at or before this time'),
                queryParam('actor', { type: 'string' }, 'The user name of who did it'),
                queryParam('actorId', { type: 'string' }, 'The id of who did it'),
                queryParam('action', { type: 'string', example: 'zone' }, 'The action, or its beginning: `zone` finds zone.create, zone.update and zone.delete'),
                queryParam('kind', { type: 'string', example: 'record' }, 'The kind of the target'),
                queryParam('targetId', { type: 'string' }, 'The id of the target'),
                queryParam('outcome', { type: 'string', enum: ['pending', 'ok', 'denied', 'failed', 'unknown', 'suppressed'] }, 'How it ended'),
                ...PAGING,
            ],
            responses: responses({ 200: ok('A page of events', page(ref('AuditEvent'))) }, 400, 403),
        },
    },
};

module.exports = {
    openapi: '3.0.3',
    info: {
        title: 'Freya NS API',
        version: config.version,
        description:
            'Management API of the Freya DNS server: users, zones, records, the blocking of domains, monitoring, and export / import.\n\n' +
            'Every endpoint except `POST /auth/login` requires signing in. Log in, press **Authorize**, and paste the `token` of the answer.',
        license: { name: 'MIT' },
    },
    servers: [{ url: '/api' }],
    tags: [
        { name: 'Authentication' },
        { name: 'Users' },
        { name: 'API tokens', description: 'Named, scoped credentials for scripts and secondaries' },
        { name: 'Zones' },
        { name: 'Zone records', description: 'The records of a zone' },
        { name: 'Standalone records', description: 'Records that belong to no zone' },
        { name: 'Blocking', description: 'The settings of the blocking, and the check of a domain' },
        { name: 'Health checks', description: 'Checks of the addresses of a name, and failover: the policy, the checks, their states (admins only)' },
        { name: 'Block lists', description: 'Lists of domains to block, downloaded from a URL' },
        { name: 'Block rules', description: 'Domains blocked or allowed by hand; they win over the block lists' },
        { name: 'Monitoring', description: 'The queries the name server answered, its clients, and its metrics' },
        { name: 'Export and import', description: 'Moving the configuration to another system' },
        { name: 'Certificate', description: "The certificate of HTTPS: from Let's Encrypt, or a custom one" },
        { name: 'Dynamic DNS', description: 'dyndns2 updates (GET /nic/update) of the addresses of enrolled names, and their credentials' },
        { name: 'Audit', description: 'Who changed what, when and from where' },
    ],
    // Applies to every operation that does not say otherwise.
    security: [{ bearerAuth: [] }],
    components: {
        securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT or odin_ API token' } },
        schemas,
    },
    paths,
};
