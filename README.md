# freya-ns-api

Management API for the Freya DNS server, version 2.20.0. It is the administrative
side of the name server: the place where the people who run it are managed,
where the zones and records it serves and the domains it blocks are managed, and
where what it did can be looked up.

- **Zones and records** - create, change and delete DNS zones and their A, AAAA,
  CNAME, MX, NS, PTR, SRV and TXT records. The SOA record and its serial are
  kept for you.
- **Standalone records** - records that belong to no zone, for the names that
  need no zone of their own, such as the machines of a home network.
- **Blocking** - block lists downloaded from a URL, such as the
  [StevenBlack hosts file](https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts),
  and domains blocked or allowed by hand.
- **Users** - accounts with an `admin` or `user` role, and passwords.
- **Monitoring** - the queries the name server answered, its clients, and
  hourly metrics.
- **Export and import** - everything as one JSON document, to move it to
  another system.
- **Authentication** - login with a token, logout, and immediate revocation.
  Nothing but the login can be used without signing in.
- **Swagger UI** - the whole API, described and ready to try, at `/api/docs`.
- **HTTPS** - with a certificate from Let's Encrypt that renews itself, or with
  one of your own.

The server is built on Express 5 and MongoDB (Mongoose 9). The zones and records
are stored in MongoDB and checked with the validators of
[njord-ns-server](https://github.com/csabatibortoth/njord-ns-server), so
everything that is stored is something that name server can send. See
[Serving the zones with njord-ns-server](#serving-the-zones-with-njord-ns-server)
for the other half.

## Requirements

- Node.js 22 or newer
- A MongoDB server the API can reach

## Getting started

```
npm install
npm start        # or: npm run dev, which restarts on every change
```

By default the API listens on `http://localhost:45451` and connects to MongoDB
at `127.0.0.1:27017`.

On the first start, when there are no users yet, an admin account named `admin`
is created. Set `FREYA_ADMIN_PWD` beforehand to choose its password; otherwise a
random password is printed once to the console. Sign in with it and change it.

From there, three requests put a name on the air: log in, create a zone, and add
a record to it.

```
curl -X POST http://localhost:45451/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<password>"}'

curl -X POST http://localhost:45451/api/zones \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"name":"example.com","soa":{"host":"ns1.example.com"}}'

curl -X POST http://localhost:45451/api/zones/<zoneId>/records \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"name":"www","type":"A","data":{"target":"192.0.2.1"}}'
```

The first answer holds the `token`, the second the `id` of the zone.

The same can be done from the browser: open `http://localhost:45451/api/docs`,
log in with `POST /auth/login`, press **Authorize** and paste the token.

## Configuration

Defaults live in `config/config.js`. Every value can be overridden with an
environment variable, so secrets do not have to be stored in the file.

| Variable | Default | Purpose |
| --- | --- | --- |
| `FREYA_TYPE` | `DEV` | Environment type. Anything other than `DEV` requires a private `FREYA_SECRET` |
| `FREYA_SECRET` | a random one | Key used to sign login tokens. Without it (or with `Test`, the default of older versions) a new key is made at every start, so everybody signs in again after a restart |
| `FREYA_TOKEN_EXPIRES_IN` | `1h` | Lifetime of a login token |
| `FREYA_HTTP_ENABLED` / `FREYA_HTTP_PORT` | `true` / `45451` | Plain HTTP listener |
| `FREYA_ACMEDNS_ZONE` | – | The zone of the [acme-dns endpoint](#acme-dns-endpoint-for-other-servers-and-tools); empty: off |
| `FREYA_DYNDNS_ENABLED` | `false` | [Dynamic DNS](#dynamic-dns-dyndns2) (`GET /nic/update`, HTTPS only). Also needs MongoDB as a replica set |
| `FREYA_ACMEDNS_ALLOW_HTTP` | `false` | Accept registrations and updates of the acme-dns endpoint over plain HTTP: the key then travels unencrypted. Behind a proxy that ends TLS, set `FREYA_TRUSTED_PROXIES` instead |
| `FREYA_HTTP_ADDRESS` | `127.0.0.1` | The address plain HTTP listens on: only this machine unless set. `*` is every address (also in a container whose port is published). Passwords and tokens travel unencrypted over plain HTTP: use HTTPS for access over a network |
| `FREYA_HTTPS_ENABLED` / `FREYA_HTTPS_PORT` | `false` / `45452` | HTTPS listener; takes precedence over HTTP when enabled. See [HTTPS](#https) |
| `FREYA_HTTPS_CERT_SOURCE` | `letsencrypt` | Where the certificate comes from: `letsencrypt` or `custom` |
| `FREYA_HTTPS_DOMAINS` | – | `letsencrypt`: the public names of this server, comma separated. Required |
| `FREYA_ACME_EMAIL` | – | `letsencrypt`: an address for the account at the certificate authority. Optional |
| `FREYA_ACME_DIRECTORY` | `production` | `letsencrypt`: `production`, `staging`, or the directory URL of another ACME certificate authority |
| `FREYA_ACME_HTTP_PORT` | `80` | `letsencrypt`: the port that answers the challenge of the certificate authority |
| `FREYA_ACME_CHALLENGE` | `http-01` | `letsencrypt`: how the names are proven: `http-01`, `dns-01`, or `auto` (dns-01 for a wildcard name, http-01 for the rest). See [DNS validation](#dns-validation-dns-01) |
| `FREYA_ACME_DNS_PROVIDER` | – | `dns-01`: where the TXT record is written. `zones`: the zones of this server; `cloudflare`: the DNS of a domain hosted at Cloudflare; `rfc2136`: a DNS UPDATE with a TSIG key to the master name server of the zone (BIND, Knot, PowerDNS ...); `hook`: a program of yours sets and removes the record; `delegation`: any DNS, through one CNAME per name |
| `FREYA_ACME_DELEGATION_ZONE` | – | `delegation`: a zone hosted on this server, e.g. `acme.example.net`, that the challenge names point to |
| `FREYA_ACME_CLOUDFLARE_TOKEN` / `FREYA_ACME_CLOUDFLARE_TOKEN_FILE` | – | `cloudflare`: an API token limited to one zone, or a file whose first line is the token (preferred: the file can be mode 600) |
| `FREYA_ACME_RFC2136_SERVER` | – | `rfc2136`: the master name server of the zone, `host`, `host:port` or `[v6]:port` (port 53 if omitted) |
| `FREYA_ACME_RFC2136_ZONE` | – | `rfc2136`: the zone that is updated, e.g. `example.com` (every challenge name must be inside it) |
| `FREYA_ACME_RFC2136_KEY_NAME` | – | `rfc2136`: the name of the TSIG key, as in the `key "name"` of the name server |
| `FREYA_ACME_RFC2136_KEY_ALGORITHM` | `hmac-sha256` | `rfc2136`: `hmac-sha256`, `hmac-sha384` or `hmac-sha512` (MD5 and SHA-1 are refused) |
| `FREYA_ACME_RFC2136_KEY_SECRET` / `FREYA_ACME_RFC2136_KEY_FILE` | – | `rfc2136`: the base64 secret of the key, or a file whose first line is the secret (preferred). The file must be readable and writable by its owner only (mode 600 or 400, owned by root or the user of this server), or the provider refuses to start; symlinks are followed and the real file is checked. On Windows use the variable |
| `FREYA_ACME_HOOK` | – | `hook`: the absolute path of your program, called as `<program> create\|remove <name> <value>` (see [DNS validation](#dns-validation-dns-01)). Environment only |
| `FREYA_ACME_HOOK_TIMEOUT` | `60` | `hook`: seconds before the program is stopped (1 to 300) |
| `FREYA_ACME_CLOUDFLARE_ZONE_ID` | – | `cloudflare`: optional; without it the zone is found by name (the token then also needs `Zone: Read`) |
| `FREYA_ACME_DNS_WAIT` | `120` | `dns-01`: seconds to wait until the record is answered, before the authority is asked |
| `FREYA_ACME_DNS_SETTLE` | `60` | `dns-01`: seconds to wait after the record is visible, before the authority is asked (0 to 120; 0 switches it off) |
| `FREYA_ACME_FOLDER` | `sslcert/letsencrypt` | `letsencrypt`: where the account key, the private key and the certificate are kept |
| `FREYA_HTTPS_KEY` / `FREYA_HTTPS_CERT` | `sslcert/server.key` / `sslcert/server.crt` | `custom`: the private key and the certificate, in PEM. The certificate may be followed by its chain |
| `FREYA_HTTPS_KEY_PASSPHRASE` | – | `custom`: the passphrase of the private key, when it is encrypted |
| `FREYA_DB_URI` | – | Full MongoDB connection string; overrides the separate settings below |
| `FREYA_DB_ADDRESS` / `FREYA_DB_PORT` / `FREYA_DB_NAME` | `127.0.0.1` / `27017` / `freya-ns-api-1` | MongoDB location |
| `FREYA_DB_USER` / `FREYA_DB_PWD` | `Test` / `Test` | MongoDB credentials; set the user to an empty value to connect without authentication |
| `FREYA_ADMIN_USER` / `FREYA_ADMIN_EMAIL` / `FREYA_ADMIN_PWD` | `admin` / `admin@localhost` / random | The admin account created on first start |
| `FREYA_LOGGING_ENABLED` / `FREYA_LOG_FOLDER` | `true` / `services/logService/logs` | File logging |
| `FREYA_AUTH_ENABLED` | `true` | Set to `false` to skip token checks. For local development only: every request is then treated as an admin |
| `FREYA_PUBLIC_ORIGIN` | (empty) | The address of this server as a browser opens it, e.g. `https://dns.home.lan`: a change made with the session cookie must come from exactly this origin. Empty: the origin of the request |
| `FREYA_TOTP_KEY` | (empty) | The key that encrypts the secrets of [two-factor sign-in](#two-factor-sign-in): 32 bytes in base64 (`openssl rand -base64 32`). Only from the environment; back it up with the database. Empty: two-factor sign-in is not offered |
| `FREYA_TOTP_REQUIRED_FOR_ADMINS` | `false` | Admins must use two-factor sign-in: an admin without it gets a session that can only set it up. Needs `FREYA_TOTP_KEY` (the server does not start without it) |
| `FREYA_SESSION_COOKIE` | `freya_session` | The name of the browser's session cookie (`__Host-` is put before it on HTTPS) |
| `FREYA_TRUSTED_PROXIES` | (empty) | Proxies in front of the API whose `X-Forwarded-For` is believed, comma separated addresses or networks (e.g. `127.0.0.1, 10.0.0.0/8`). Empty: the address of the connection is the client. It decides which address the limits of failed sign-ins count |
| `FREYA_DNS_WRITE_ROLES` | `admin` | Roles that may change zones, records and the blocking, comma separated, e.g. `admin,user`. Every signed-in user may read them |
| `FREYA_BLOCKLIST_REFRESH_CRON` | `0 4 * * *` | When the block lists are downloaded again, as a cron expression. Set it to an empty value to download only on request |
| `FREYA_BLOCKLIST_MAX_SIZE_MB` | `64` | A block list that is larger than this is refused |
| `FREYA_BLOCKLIST_ALLOW_NETWORKS` | (empty) | Block lists are downloaded from public addresses only. Networks of your own LAN that may serve lists too, comma separated, e.g. `192.168.2.0/24, fd00::/8` |
| `FREYA_DOCS_ENABLED` | `true` | Set to `false` to switch off the Swagger UI at `/api/docs` |
| `FREYA_MONITORING_ROLES` | `admin` | Roles that may record and read the queries, the clients and the metrics, comma separated |
| `FREYA_QUERY_LOG_RETENTION_DAYS` | `30` | How long a recorded query is kept. `0`: the queries are counted, but not stored |
| `FREYA_METRICS_RETENTION_DAYS` | `365` | How long the hourly metrics are kept. `0`: forever |
| `FREYA_IMPORT_MAX_SIZE_MB` | `50` | An import that is larger than this is refused |
| `FREYA_AUDIT_RETENTION_DAYS` | `365` | How long an event of the [audit trail](#audit-trail) is kept. `0`: forever. A change applies to new events |
| `FREYA_AUDIT_ROLES` | `admin` | Roles that may read the audit trail, comma separated |
| `FREYA_SERVER_NAME` / `FREYA_COMPANY_NAME` | `freya-ns-api-1` / `YourCompany` | Shown in the welcome message |

## HTTPS

Set `FREYA_HTTPS_ENABLED=true` to serve the API over HTTPS, on port 45452 by
default. The plain HTTP listener is not started then. The certificate comes
from one of two sources, chosen with `FREYA_HTTPS_CERT_SOURCE`.

### Let's Encrypt

The default. The server requests a certificate from
[Let's Encrypt](https://letsencrypt.org) on the first start, and renews it by
itself when it has less than 30 days left, without a restart.

```
FREYA_HTTPS_ENABLED=true
FREYA_HTTPS_DOMAINS=dns.example.com
FREYA_ACME_EMAIL=admin@example.com      # optional
```

What it takes:

- Every name in `FREYA_HTTPS_DOMAINS` must lead to this server in the public
  DNS. IP addresses are not possible, and wildcards only with the
  [DNS validation](#dns-validation-dns-01) below.
- **Port 80 must reach this server from the internet.** Let's Encrypt checks
  each name by asking for a token over plain HTTP on port 80. The server
  answers on `FREYA_ACME_HTTP_PORT`, only while a certificate is being
  requested, and serves nothing else there. Where the process may not open
  port 80, forward it to another port and set `FREYA_ACME_HTTP_PORT` to that.
- Requesting a certificate means accepting the
  [Subscriber Agreement](https://letsencrypt.org/repository/) of Let's Encrypt.

Try it first with `FREYA_ACME_DIRECTORY=staging`: the staging certificates are
not trusted by a browser, but the strict
[rate limits](https://letsencrypt.org/docs/rate-limits/) of production do not
apply while the setup is being worked out. `FREYA_ACME_DIRECTORY` also takes
the directory URL of any other certificate authority that speaks ACME.

The account key, the private key and the certificate are kept in
`FREYA_ACME_FOLDER`, in one folder per certificate authority, and are used
again on the next start. Keep that folder private and out of version control;
`sslcert/` is in `.gitignore`.

When the first certificate cannot be obtained, the server does not start, and
says why. A renewal that fails is written to the error log and tried again
after six hours; the certificate that is there keeps being served.

#### DNS validation (dns-01)

Instead of port 80, the authority looks for a TXT record at
`_acme-challenge.<name>`. That works for wildcard names (`*.example.com`), for
a server that cannot be reached on port 80, and it needs no free port during
issue and renewal. Nothing changes until `FREYA_ACME_CHALLENGE` is set:
`http-01` stays the default.

```
FREYA_ACME_CHALLENGE=dns-01             # or auto
FREYA_ACME_DNS_PROVIDER=zones
FREYA_HTTPS_DOMAINS=example.com,*.example.com
```

- `dns-01`: every name is proven through DNS; port 80 is never opened.
  `auto`: a wildcard name through DNS, the other names over HTTP.
- A wildcard and its base name (`*.example.com` and `example.com`) need two
  values at the same record name; both are written, and each is removed alone.
- The record is written, and the authority is asked only when it is really
  answered; after `FREYA_ACME_DNS_WAIT` seconds without that, the order is
  given up with a clear error. The record is removed afterwards, also when the
  order fails.
- Provider `zones`: the name must belong to an active zone of this server
  (the longest matching zone is used). No account and no credentials. The
  provider can create and delete one kind of record only: a TXT record named
  `_acme-challenge.*`, marked transient. A transient record is answered by the
  name server, left out of the record lists, the export and the backup, does
  not raise the serial of the zone, and is deleted when the server starts.
- **Only this server has the record.** It is not copied to secondaries (they
  copy on a schedule, and a transient record is not exported). A certificate
  authority asks the public name servers of the zone: when a secondary is one
  of them, it can ask a server that does not know the record, and the check
  fails. Use this provider when this server is the one that answers for the
  names it certifies.
- Provider `rfc2136`: for a domain whose master name server accepts dynamic updates (BIND, Knot, PowerDNS, another Freya ...). Freya
  sends a DNS UPDATE (RFC 2136) over TCP, signed with a TSIG key (RFC 8945; hmac-sha256, -sha384 or -sha512). The answer must carry a
  valid signature of the same key, or the update counts as failed (an unsigned "success" is not believed). Only TXT records named
  `_acme-challenge.*` inside the configured zone are added, and only the exact value written is removed (never the whole record set).
  The secret is never written to a log or an error. On the name server, allow the key to change only what it needs, for example in BIND:

  ```
  key "acme-key" { algorithm hmac-sha256; secret "<base64>"; };          # tsig-keygen -a hmac-sha256 acme-key
  zone "example.com" { type master; file "example.com.db";
    update-policy { grant acme-key name _acme-challenge.example.com. TXT;
                    grant acme-key wildcard *.example.com. TXT; }; };   # wildcard names also cover _acme-challenge.www...
  ```

  ```
  FREYA_ACME_CHALLENGE=dns-01
  FREYA_ACME_DNS_PROVIDER=rfc2136
  FREYA_ACME_RFC2136_SERVER=ns1.example.com
  FREYA_ACME_RFC2136_ZONE=example.com
  FREYA_ACME_RFC2136_KEY_NAME=acme-key
  FREYA_ACME_RFC2136_KEY_FILE=/etc/freya/acme-key.secret
  FREYA_HTTPS_DOMAINS=example.com,*.example.com
  ```

  The server must be reachable over TCP on the port (the master, not a secondary), and the clocks of both sides within five minutes. The
  record counts as visible when the zone's own name servers have it (the public resolvers are the fallback), so a secondary that has
  not yet received the zone transfer delays the order until `FREYA_ACME_DNS_WAIT`.
- Provider `hook`: for DNS that has no other way in (a registrar with a script, an internal tool). Freya calls your program as
  `<program> create <name> <value>` and `<program> remove <name> <value>` (also in `ACME_ACTION`, `ACME_NAME`, `ACME_VALUE`, `ACME_DOMAIN`);
  exit code 0 means done (for `create`: the record is published at your name servers). Rules, all checked by the tests:
  the path is given in the environment only (`FREYA_ACME_HOOK`, no API setting can change it); it must be absolute, executable, and neither it, nor its
  folder, nor any folder above it up to the root may be writable by group or others (all owned by root or the user of this server; only a "sticky" folder of root like `/tmp`
  may be shared, and not the folder that holds the program), checked again at every call, and the checked (resolved) path is the one that is started; **not available on Windows**
  (the permissions there are ACLs, which are not checked yet); the program is started without a
  shell; name and value are validated first; the hook gets an empty environment (only `PATH` and the `ACME_*` variables, not the settings or tokens of
  this server); it is stopped after `FREYA_ACME_HOOK_TIMEOUT` seconds; only one call runs at a time (a wildcard and its base name write two values at one name).
  An error shows the exit code and the last line of the error output of the hook (200 characters). A sample:

  ```sh
  #!/bin/sh
  # /usr/local/lib/freya/acme-hook.sh  (chmod 755, owned by root)
  case "$1" in
    create) exec /usr/local/bin/my-dns-tool add-txt "$2" "$3" ;;
    remove) exec /usr/local/bin/my-dns-tool del-txt "$2" "$3" ;;
  esac
  ```
- Provider `cloudflare`: for a domain whose DNS is at Cloudflare. Create an
  API token (Cloudflare dashboard, My Profile, API Tokens) with the permissions
  `Zone: DNS: Edit` and `Zone: Zone: Read`, limited to the one zone. Never the
  global API key. Put it in a file that only the server can read and set
  `FREYA_ACME_CLOUDFLARE_TOKEN_FILE`. The token is sent only to
  `api.cloudflare.com` over HTTPS, never written to a log or an error. Only
  TXT records named `_acme-challenge.*` are created, and only a record with
  exactly the value written is removed. The name must belong to a zone of the
  account. Whether the proxy (orange cloud) is on does not matter: TXT records
  are not proxied. The authority is asked after the record is visible to
  public resolvers.

  ```
  FREYA_ACME_CHALLENGE=dns-01
  FREYA_ACME_DNS_PROVIDER=cloudflare
  FREYA_ACME_CLOUDFLARE_TOKEN_FILE=/etc/freya/cloudflare.token
  FREYA_HTTPS_DOMAINS=example.com,*.example.com
  ```
- Provider `delegation`: for a domain whose DNS is anywhere else (a registrar,
  any DNS host), with no API and no key of that provider. Host a zone on this
  server, e.g. `acme.example.net`, and make this server its public name server
  (NS record at the parent). Then the owner of each domain adds ONE record at
  the real DNS, once:

  ```
  _acme-challenge.example.com   CNAME   _acme-challenge.example.com.acme.example.net
  ```

  The certificate authority follows the CNAME and finds the TXT record, which
  this server writes into `acme.example.net` (through the provider `zones`).
  A wildcard counts as its base name: `*.example.com` and `example.com` use the
  same CNAME. The key of the real domain never reaches this machine. The status
  of the certificate (`challenge.recordsToAdd`) lists the exact records to add
  for `FREYA_HTTPS_DOMAINS`, and a failed wait says which one is missing:
  the CNAME, or the answer of this server.

  ```
  FREYA_ACME_CHALLENGE=dns-01
  FREYA_ACME_DNS_PROVIDER=delegation
  FREYA_ACME_DELEGATION_ZONE=acme.example.net
  FREYA_HTTPS_DOMAINS=example.com,*.example.com
  ```
- The record counts as visible when a public resolver has it (the Cloudflare provider asks the zone's own name servers instead:
  all that answer must have it); then `FREYA_ACME_DNS_SETTLE` seconds pass before the authority is asked, because it validates from several
  places with caches of their own. If a validation server still saw an older record, the error says so: wait two minutes (the
  challenge records live 60 seconds) before the next order for the same name; failed validations count against the limits of
  the authority.
- Try it with `FREYA_ACME_DIRECTORY=staging` first, or with the test below.

The record of the provider `zones` is served by the name server that shares the database: the
management API alone does not answer DNS queries. Odin does both.

#### Test the setup

`POST /api/certificate/test` (admin) runs a whole order with the settings of
the real certificate (the names, the challenge, the provider) against the
**staging** authority of Let's Encrypt, even when the real certificate comes
from production, and with a new account for every test (the authority does not ask again for names that an account has proven, so a reused
account would skip the very challenge that is being tried). Nothing is installed, no file
of the real certificate is touched, and the certificate that staging issues is
thrown away. The answer lists every step that was reached (`order placed`,
`record written`, `record visible`, `record removed`, `authority validated the
names`, ...); a failed test ends the list with the reason. Use it after changing
the names, the challenge or the provider, and before the first real order. One
test runs at a time; the result is remembered as `lastTest` in the certificate
status. A directory that you configured on purpose (not `production`) is used
as it is.

### CAA records

A CAA record says which authority may issue certificates for a name (RFC 8659). `GET /certificate/caa` tells for every
name of the certificate what holds now, and for a name that is still open the record that restricts it to Let's Encrypt
and to the account of this server (`accounturi`, RFC 8657; with `validationmethods=dns-01` when the challenge is
`dns-01`). Nothing is added by itself. It is about the names of the certificate only, never a whole zone.

With `accounturi`:

- the test against the staging authority is refused for that name (it uses a new account every time);
- a new account (the ACME folder lost, or another server) cannot renew until the record is changed.

The same answer says `blocked` when an existing record would stop the renewal.

### acme-dns endpoint (for other servers and tools)

Other programs (certbot, lego, acme.sh, Caddy, Traefik) can prove a name for Let's Encrypt through a zone of this
server, with an API compatible with [acme-dns](https://github.com/joohoi/acme-dns). It is off until
`FREYA_ACMEDNS_ZONE` names the zone (or a name inside a zone) the proofs live in, e.g. `auth.example.com`, delegated to
this server. The address of the endpoint is `https://<this server>:45452/api/acme-dns`. Registering and updating over plain HTTP are
refused, because the key is in the answer and in the request (see `FREYA_ACMEDNS_ALLOW_HTTP`).

1. An admin makes a credential: `POST /api/acme-dns/register` with `{ "label": "web server", "allowfrom": ["192.168.1.0/24"] }`
   (both optional). The answer has `username`, `password` (shown only this once), `subdomain` and `fulldomain`. Unlike
   acme-dns, **registering is not open**: a client that wants to register by itself gets 401, so give it the credential.
2. At the DNS of the name to certify, once: `_acme-challenge.www.example.org CNAME <fulldomain>`.
3. The client sends its proofs to `/api/acme-dns/update` (`X-Api-User`, `X-Api-Key`, `{ subdomain, txt }`).

A credential can write the two newest TXT values of its own name and nothing else. `GET /api/acme-dns/accounts` lists
the credentials, `DELETE /api/acme-dns/accounts/{id}` removes one. The records are served but not shown in the lists,
not in the backup and **not transferred to secondary servers**: the zone has to be answered by this server alone.
Use HTTPS: the key travels with every update.

### Dynamic DNS (dyndns2)

Routers, ddclient, inadyn and the like can keep the address of a name up to date: `GET /nic/update?hostname=<name>&myip=<address>[,<address>]`
at the root of the server (not under `/api`), as dyndns2 clients expect. It is off until `FREYA_DYNDNS_ENABLED=true`.

- **MongoDB has to be a replica set** (one node is enough): every update is one transaction (the records, the serial, the
  credential and the audit event together). On a standalone MongoDB the updates are answered `911` and nothing is written;
  `GET /api/dyndns/status` says why. With a replica set, the other writers of a zone's records (the API, imports, bulk work)
  run in transactions too, under one guard per zone, so they can not break its rules together (a CNAME next to an address).
- **HTTPS only**, from this server's TLS or a proxy of `FREYA_TRUSTED_PROXIES`; there is no setting for plain HTTP.
- **HTTP Basic only**: a key in the URL (`password=`, `token=` and the like) is refused, because URLs end up in logs. The
  URLs of `/nic/` are not written to the access log.
- An admin enrolls a name: `POST /api/dyndns/credentials` with `{ zone, name, types: ["A"] | ["AAAA"] | ["A", "AAAA"], label?, allowfrom?, validUntil? }`.
  The answer has `username` and `key` (shown only this once). The name must be inside the zone, not a wildcard, not a CNAME
  and not at or below a delegation; at most 50 per zone. `GET /api/dyndns/credentials?zone=<id>` lists them,
  `DELETE /api/dyndns/credentials/{id}` revokes one (its records stay). They go with their zone when it is deleted.
- A credential changes only the A and/or AAAA records of its own name. An address family left out of `myip` is kept;
  without `myip` the address of the client is used. The same addresses again answer `nochg` and change nothing; a change
  within a minute of the last one answers `abuse`. Wrong keys count like failed sign-ins.
- Answers: `good <addresses>`, `nochg <addresses>`, `badauth`, `notfqdn`, `nohost`, `numhost`, `abuse`, `badrequest`, `911`.

ddclient:

```
protocol=dyndns2
ssl=yes
server=dns.example.com
login=<username>
password='<key>'
home.example.com
```

### Custom certificate

A certificate from anywhere else: your own certificate authority, a commercial
one, or a self-signed one.

```
FREYA_HTTPS_ENABLED=true
FREYA_HTTPS_CERT_SOURCE=custom
FREYA_HTTPS_KEY=sslcert/server.key
FREYA_HTTPS_CERT=sslcert/server.crt
```

Both files are PEM. The certificate file may hold the chain after the
certificate. The server does not start without them, or when the key does not
belong to the certificate.

It can be replaced while the server runs, in two ways:

- Send the new one to `PUT /api/certificate`. It is checked, written to the
  two files, and served at once.
- Overwrite the two files, as a tool that renews them would. The server
  notices within the hour; `POST /api/certificate/renew` reads them right away.
  Files that cannot be used are left alone, and the certificate that is served
  stays.

### The certificate endpoints

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/certificate` | admin | The source, and the certificate that is served |
| PUT | `/certificate` | admin | Replace the custom certificate: `{ certificate, privateKey }`, both in PEM |
| POST | `/certificate/renew` | admin | Let's Encrypt: request a new certificate now. Custom: read the files again |
| POST | `/certificate/test` | admin | Let's Encrypt: run a whole order against the staging authority and list the steps. Installs nothing |

```
{
  "enabled": true,
  "source": "letsencrypt",
  "domains": ["dns.example.com"],
  "automaticRenewal": true,
  "certificate": {
    "subject": "CN=dns.example.com",
    "issuer": "C=US, O=Let's Encrypt, CN=E7",
    "altNames": ["dns.example.com"],
    "validFrom": "2026-11-13T09:12:44.000Z",
    "validTo": "2027-02-11T09:12:43.000Z",
    "daysLeft": 89,
    "serialNumber": "05A1...",
    "fingerprint256": "68:7B:A8:..."
  },
  "challenge": { "type": "http-01", "provider": null, "recordsToAdd": [] },
  "lastCheckAt": "2026-11-13T10:23:00.000Z",
  "lastError": null
}
```

`challenge` tells how the names are proven; with the provider `delegation`,
`recordsToAdd` lists the CNAME records to add at the real DNS.

The private key is never part of an answer. `PUT /certificate` answers 409
when the source is `letsencrypt`, and 400 for a certificate that is expired or
does not match its key. `POST /certificate/renew` answers 502 when the
certificate authority refused, with its reason.

## API

All paths are under `/api`. Requests and responses are JSON. After logging in,
send the token with every request as `Authorization: Bearer <token>`.

A browser signs in with `{ username, password, session: "cookie" }` instead: the token is then set as an
HttpOnly cookie (`freya_session`, or `__Host-freya_session` with `Secure` on HTTPS; `FREYA_SESSION_COOKIE` names it)
with `SameSite=Strict`, and is not in the answer, so a script in the page can not read it. Such a sign-in, and every
change (POST, PUT, PATCH, DELETE) that comes with the cookie, must carry the header `X-CSRF-Protection: 1`, and its
`Origin`, when the browser sends one, must be exactly the origin of this server: `FREYA_PUBLIC_ORIGIN` when set,
else the scheme and host of the request (behind a proxy of `FREYA_TRUSTED_PROXIES` from its `X-Forwarded-Proto` and
`X-Forwarded-Host`). An `Origin` of `null`, or one that can not be read, is refused. A Bearer header wins over the
cookie and needs neither. Signing out clears the cookie.

Every endpoint requires signing in, except `POST /auth/login`. Without a valid
token the answer is 401, also for a path that does not exist.

Failed sign-ins are limited, within a window of 15 minutes: one account from one
address may fail 5 times, then waits 1 minute, and the wait doubles with each
further failure up to 15 minutes; one account from all addresses together may
fail 30 times, then waits 5 minutes (short on purpose, so that somebody who knows
a user name can not lock its owner out for long); one address may fail 100 times
for any accounts, then waits 15 minutes. While an address waits, `POST /auth/login`
answers 429 with `Retry-After`, the same for every user name. While an account
waits, the sign-in is refused like a wrong password (401, "Invalid username or
password"), also for the right password, and it takes as long: a waiting account
looks like any other name, so the waits do not show which names belong to one
account. A refused try during a wait is not counted. A successful sign-in clears the counts of
its account. The user name and the e-mail address of an account share one count,
so switching between them gains nothing. The counts are kept in MongoDB (collection `loginattempts`, hashed
keys), so several API processes on one database count together. Behind a reverse
proxy set `FREYA_TRUSTED_PROXIES`, or every client counts as the proxy.

The API is described in OpenAPI 3: `/api/docs` shows it with Swagger UI, and
`/api/docs/openapi.json` serves it for other tools. These two hold no data and
are open without signing in; set `FREYA_DOCS_ENABLED=false` to switch them off.

### Authentication

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/` | signed in | Welcome message and version |
| POST | `/auth/login` | anyone | `{ username, password }` returns a token. The username may also be the e-mail address. With `session: "cookie"` (and the header `X-CSRF-Protection: 1`) the token is set as an HttpOnly cookie instead |
| POST | `/auth/login/2fa` | anyone | The second step when the account has [two-factor sign-in](#two-factor-sign-in): `{ challenge, code }` or `{ challenge, recoveryCode }` |
| GET | `/auth/me` | signed in | The current user (with an API token also `token`: its id, name, scopes, zones) |
| POST | `/auth/logout` | signed in (not an API token) | Ends every session of the current user; with `{ "everywhere": true }` also every API token |

### Two-factor sign-in

A user can add a second factor to the password: the six-digit codes of an authenticator app (TOTP, RFC 6238), and
10 recovery codes for when the phone is lost. It needs `FREYA_TOTP_KEY`, which encrypts the secrets in the database
(AES-256-GCM, bound to the user), so a copy of the database alone holds no usable secret; the recovery codes are
kept as hashes.

Each recovery code works once. A code is spent when it is checked, before the sign-in is finished: if two sign-ins
of one challenge are sent at the same moment with two different recovery codes, only one gets a session, but both
codes may be spent. Type one code at a time; when few are left, switch two-factor sign-in off and on again for 10 new
ones (or ask an admin to reset it).

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/auth/2fa` | signed in (not an API token) | `{ available, required, enabled, enabledAt, recoveryCodesLeft, serverTime }` |
| POST | `/auth/2fa/enrol` | signed in (not an API token) | `{ password }`: the `otpauth://` address and the setup key; pending for 15 minutes |
| POST | `/auth/2fa/enrol/confirm` | signed in (not an API token) | `{ code }`: on; the 10 recovery codes, once |
| POST | `/auth/2fa/disable` | signed in (not an API token) | `{ password, code }` or `{ password, recoveryCode }`: off |
| POST | `/users/:id/2fa/reset` | admin, not of the own account | Off for a user who lost the phone and the codes; `apiTokens` counts their active API tokens, which stay valid |

Signing in is then two steps: `POST /auth/login` answers `{ twoFactor: true, challenge }` instead of a token, and
`POST /auth/login/2fa` with the challenge and a code gives the session. A challenge lasts 5 minutes, ends after 5
wrong codes and works once; a code works once; wrong codes count with the failed sign-ins. Switching it on or off,
and the reset, end every session of the user (the current one is issued again); API tokens stay.

- **Never the password alone.** An account with two-factor sign-in is not signed in with its password when its code
  can not be checked: without `FREYA_TOTP_KEY`, or with another key than the one its secret was made with. Then only
  a recovery code signs it in, or an admin resets it. The server notes a changed key in its log at start.
- **Each server on its own.** The data of two-factor sign-in is never exported or synchronized: on a secondary,
  set it up there, with its own key.
- **The last admin lost everything:** on the server, with the server's environment, `node scripts/reset-2fa.js <user name>`
  (audited as `system:cli`).
- **A new key:** stop the server, then `FREYA_TOTP_KEY_OLD=... FREYA_TOTP_KEY_NEW=... node scripts/rotate-totp-key.js`
  (the keys from the environment, not the command line), then start it with the new key. A run that was cut short is
  simply run again.
- `FREYA_TOTP_REQUIRED_FOR_ADMINS=true`: an admin without two-factor sign-in signs in to a session of 15 minutes that
  may only read `/auth/me`, set it up and sign out.

### API tokens

Scripts and secondaries use an API token instead of a person's password: named, with scopes, an expiry of at most
365 days, optionally limited to some zones and to some networks. It looks like `odin_<id>_<secret>` and is sent like
a session: `Authorization: Bearer odin_...`. It is shown once, when it is made; the server keeps only a SHA-256 of
the secret.

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/tokens` | signed in | Your tokens (never their secrets), with `state`: active, expired, revoked |
| POST | `/tokens` | signed in | `{ name, scopes, expiresAt, zones?, networks? }`: the answer holds `token`, the only time it is shown |
| DELETE | `/tokens/:tokenId` | signed in | Revoke one of your tokens |
| GET | `/users/:id/tokens` | admin | A user's tokens |
| DELETE | `/users/:id/tokens/:tokenId` | admin | Revoke a user's token |
| POST | `/users/:id/tokens/revoke-all` | admin or self | Every token of the user stops working |

Scopes: `zones:read`, `zones:write` (the zones, their records and the standalone records), `blocking:read`,
`blocking:write`, `monitoring:read`, `backup:export` (a secondary's synchronization) and `users:export` (with
`backup:export`: the export may include the users with their password hashes). There is no admin scope.

Rules worth knowing:

- A token may do what its scopes allow **and** its owner may do at the time of the request: a demoted owner's
  tokens lose the rights at once. Nobody can give a token more than they may do themselves; `backup:export` and
  `users:export` are for admins only.
- A token never does what only an admin may do (users, settings, certificate, import, audit trail), except
  `backup:export`. A token can not make, list or revoke tokens, change a password or sign out: that needs a person
  who signed in.
- A token limited to `zones` sees only those zones, and nothing that belongs to no zone: not the standalone records,
  the blocking, the monitoring or the export. Such a token can not be given `blocking:*`, `monitoring:read`,
  `backup:export` or `users:export` (400).
- Every token of a user stops working when the user changes or gets a new password, is deactivated, deleted, signs
  out with `everywhere`, or when an admin revokes all their tokens. A role change does not end them (see above), and
  neither does a plain sign-out.
- A refused token is answered 401 with the same message, whatever the reason (unknown, wrong, expired, revoked, from
  another network), and audited as `token.use` denied with the reason. Making and revoking tokens are audited, and a
  change made with a token names it in the event (`actor.via: apiToken`, `details.apiToken`: its id).

### Users

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/users` | admin | List users |
| POST | `/users` | admin | Create a user: `{ username, email, password, displayName?, role?, active? }` |
| GET | `/users/:id` | admin or self | Read one user |
| PATCH | `/users/:id` | admin or self | Update a user. Self: `email`, `displayName`. Admin also: `username`, `role`, `active` |
| PUT | `/users/:id/password` | admin or self | `{ newPassword, currentPassword }`. `currentPassword` is required when changing your own password |
| DELETE | `/users/:id` | admin | Delete a user |

`GET /users` accepts these query parameters:

| Parameter | Meaning |
| --- | --- |
| `page`, `limit` | Paging; `limit` defaults to 20 and is capped at 100 |
| `q` | Text search in username, e-mail and display name |
| `role` | `admin`, `editor` or `reader` (`user` is read as `reader`) |
| `active` | `true` or `false` |
| `sort` | Field to sort by, prefixed with `-` for descending, e.g. `-createdAt` |

Rules worth knowing:

- There are three roles: `admin` (everything), `editor` (also changes the zones, the records and the blocking:
  it is always one of `FREYA_DNS_WRITE_ROLES`) and `reader`. New users get `reader` unless stated otherwise.
  `user`, the role of older versions, is a `reader`: such users are changed at start-up (an audited
  `user.migrate`), and the API still accepts `user` as the name of `reader`.
- What a user may see and change of the zones is set by an admin, on the user (default deny: a new user sees no
  zone until it is granted):
  - `allZones`: `none`, `read` or `edit` - in every zone;
  - `zones`: `[{ "zone": "<zone id>", "rights": "read" | "edit" }]` - in single zones.

  Changing needs, besides `edit`, a role of `FREYA_DNS_WRITE_ROLES` (`editor` is always one). The standalone
  records and the blocking belong to no zone: reading them needs `allZones` `read`, changing them, creating and
  deleting zones `allZones` `edit`. A zone a user may not read is answered as not found, and is not in their lists.
  An admin may do everything, by the role. Users of an older version keep the access they had (once, at start-up:
  `read` for every user, `edit` for the roles of `FREYA_DNS_WRITE_ROLES`). An export carries the grants by zone
  name, and an import gives them back by name.
- Passwords must be 8 to 128 characters long.
- An admin can not change their own role.
- The last admin can not be deleted, demoted or deactivated, also not by two changes at the same time (from two
  servers on one database, or a users import): the admins are counted in one document (`authguards`), which a
  removal changes first and only while another admin is left. A user is an admin only when their document says
  `admin` and the guard counts them. A change that was cut short between the two writes (the server stopped) leaves
  a user that is shown with `adminPending: true` and acts as a reader: saving it again, as admin or with another
  role, finishes it.
- Changing a password or the role, logging out, deactivating or deleting a user ends that user's sessions
  immediately. For the API tokens see [API tokens](#api-tokens).

### Zones

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/zones` | signed in | List zones; `checks=true` adds `problems`, the number of problems each zone has (see the next row) |
| POST | `/zones` | admin | Create a zone: `{ name, soa: { host, ... }, ttl?, active? }` |
| GET | `/zones/:zoneId` | signed in | Read one zone |
| GET | `/zones/:zoneId/export` | signed in | The zone as a zone file (RFC 1035, as BIND writes it), saved as `<zone>.zone`. A record that is switched off is a comment (since 2.16.0) |
| POST | `/zones/import` | admin | Read a zone file (the body, as text) as a zone: `?origin=` names the zone for a file without `$ORIGIN`, `?existing=skip\|overwrite` (since 2.19.2 an overwrite keeps a record's state and schedule, which a zone file can not give; the TTL follows the file), `?dryRun=true` is the preview. The report is that of `/backup/import`, with `zone`, `readRecords` and `problems` (`[{ line, message, skipped? }]`: what could not be read, or was left out on purpose). Since 2.16.0 |
| POST | `/zones/reverse` | admin | Create the reverse zone of a network: `{ cidr, soa: { host, ... }, ttl?, active? }`. `192.168.1.0/24` makes `1.168.192.in-addr.arpa`, `2001:db8::/32` makes `8.b.d.0.1.0.0.2.ip6.arpa`. IPv4 follows the label borders (/8, /16, /24), IPv6 the hex digits (a multiple of 4 from /4 to /124); a network with host bits set, or between the borders (classless delegation, RFC 2317), answers 400 with the reason (since 2.17.0) |
| POST | `/zones/:zoneId/records/mail-check` | signed in | One SPF, DMARC or DKIM value checked before it is saved, `{ name, value, id }` (a POST, so a draft value is not in a URL or the access log; it changes nothing): `{ kind, name, problems, lookups }` with the codes of the zone checks. `id` is the record being edited: it does not count as a second SPF or DMARC record. SPF includes are followed only into zones the caller may read |
| GET | `/zones/:zoneId/checks` | signed in | The hygiene of the zone: no NS record (with the record that repairs it), a name server that is a CNAME, or that is in a zone of this server without an A or AAAA record in that zone (the most specific active zone that holds the name). Names outside the zones of this server are not looked up. **A and PTR agree** (since 2.17.0, only where both zones are on this server): `a-no-ptr` (an A or AAAA record whose address has no PTR record in a reverse zone of this server; the message names the PTR to add), `ptr-mismatch` (the PTR of the address names another host) and `ptr-no-address` (a PTR record names a host of a zone of this server that has no A or AAAA record with that address). **The TXT records of mail** (since 2.18.0): two SPF or two DMARC records at a name (`spf-multiple`, `dmarc-multiple`), the syntax of SPF, DMARC and DKIM, `+all`, more than 10 DNS lookups of SPF (`spf-lookups`, following the includes into zones of this server that the caller may read; others count 1, and the count is then "at least"), an included domain served here without SPF, a DKIM key under 2048 bits, DMARC or DKIM records where nobody reads them; the codes are in the API documentation. At most 5000 records are read for this per page of zones. **A low TTL kept for long** (since 2.19.0): `ttl-low`, a record with a TTL of its own under 300 s that has not changed for 7 days. There is no serial check: every change through the API raises the serial; only a zone created by restoring a backup keeps its exported serial, and transient ACME challenge records do not raise it |
| PATCH | `/zones/:zoneId` | admin | Update `soa`, `ttl` or `active`. The fields of `soa` that are left out keep their value |
| DELETE | `/zones/:zoneId` | admin | Delete a zone **and all of its records** |

"admin" stands for the roles in `FREYA_DNS_WRITE_ROLES`.

A zone looks like this:

```
{
  "id": "6af57c22d39258fa75d366fa",
  "name": "example.com",
  "ttl": 3600,
  "active": true,
  "soa": {
    "host": "ns1.example.com",
    "admin": "hostmaster.example.com",
    "serial": 2026111200,
    "refresh": 3600,
    "retry": 600,
    "expire": 604800,
    "ttl": 3600
  }
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | required | The domain of the zone. Cannot be changed afterwards |
| `ttl` | `3600` | TTL, in seconds, of the records that do not set their own |
| `active` | `true` | An inactive zone is kept, but is not meant to be served |
| `soa.host` | required | Host name of the primary name server |
| `soa.admin` | `hostmaster.<name>` | Mailbox of the administrator, written as a domain name. An e-mail address is converted |
| `soa.serial` | today, as `YYYYMMDD00` | Raised automatically on every change to the zone or its records. May be set by hand |
| `soa.refresh` / `soa.retry` / `soa.expire` / `soa.ttl` | `3600` / `600` / `604800` / `3600` | The timers of the SOA record, in seconds |

The `soa` object has the properties of the `SOARecord` of njord-ns-server:
`new named.SOARecord(zone.soa.host, zone.soa)`.

A zone with `secondary` set is a **copy of the zone of another name server**
(Odin as a DNS secondary): `{ primary, transferredAt, checkedAt, error }` says
where it comes from and how its last transfer went. It is changed only by zone
transfers from that primary: changing it, deleting it, or adding, changing or
deleting its records answers `409` ("change it there"), no challenge record of
Let's Encrypt is written into it, and an import leaves it as it is (the report
lists it in `secondaryZones`). For a zone of this server `secondary` is `null`.

`GET /zones` accepts `page`, `limit`, `q` (text search in the name), `active`
and `sort` (`name`, `active`, `ttl`, `createdAt`, `updatedAt`), with the same
meaning as for `GET /users`.

### Records

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/zones/:zoneId/records` | signed in | List the records of a zone |
| POST | `/zones/:zoneId/records` | admin | Create a record: `{ name, type, data, ttl?, active?, ptr? }`. `ptr: true` on an A or AAAA record also creates its PTR record (see below) |
| GET | `/zones/:zoneId/records/:recordId` | signed in | Read one record |
| PATCH | `/zones/:zoneId/records/:recordId` | admin | Update `name`, `data`, `ttl` or `active`. The fields of `data` that are left out keep their value |
| DELETE | `/zones/:zoneId/records/:recordId` | admin | Delete a record |

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | required | The owner of the record: `@` for the zone itself, a name relative to the zone (`www`), or a fully qualified name (`www.example.com`). The first label may be `*`. Stored fully qualified |
| `type` | required | One of the types below. Cannot be changed afterwards |
| `data` | required | The value of the record; its fields depend on the type |
| `ttl` | `null` | TTL in seconds; `null` means the TTL of the zone |
| `active` | `true` | An inactive record is kept, but is not meant to be served |
| `activeFrom` | `null` | Switch the record on at this time (since 2.19.0): an ISO 8601 date and time with its offset (`2026-12-18T17:00:00+01:00`) or `Z`, in the future. Until then the record is off; `active: true` (by hand, or the bulk *enable*) switches it on now and cancels the start. Refused (409) for an A or AAAA record that dynamic DNS updates, and dynamic DNS refuses a name whose records have a plan |
| `activeUntil` | `null` | Switch the record off at this time ("this name points here until Friday"); after `activeFrom` when both are given |
| `ptr` | `false` | Only when creating an A or AAAA record: `true` also creates the PTR record in the most specific active reverse zone of this server (since 2.17.0) |

**The PTR record that comes with an address (since 2.17.0).** With `"ptr": true` the answer has a `ptr` field next to the record: `{ "created": true, "record": { ... } }`, or `{ "created": false, "reason": ... }` with `no-reverse-zone` (and `zone`, the reverse zone to create: the /24 of an IPv4 address, the /64 of an IPv6 address), `exists` (the same PTR is there), `other-ptr` (the address has a PTR of another name: it is left as it is, with its `target`), `read-only` (the reverse zone is a copy of another server's zone) or `failed`. The A or AAAA record is saved in any case; a refused PTR is never an error of the record. The same works for standalone records (`POST /records`).

The fields of `data` are the properties of the record classes of njord-ns-server:

| Type | `data` |
| --- | --- |
| `A` | `{ target }` - an IPv4 address |
| `AAAA` | `{ target }` - an IPv6 address |
| `CNAME`, `NS`, `PTR` | `{ target }` - a fully qualified host name |
| `MX` | `{ exchange, priority? }` - host name of the mail server; `priority` defaults to 0 |
| `SRV` | `{ target, port, priority?, weight? }` - `priority` defaults to 0, `weight` to 10 |
| `TXT` | `{ target }` - the text |
| `CAA` | `{ value, flags?, tag? }` - who may issue certificates, e.g. `letsencrypt.org`; `tag` `issue` (default), `issuewild` or `iodef`; `flags` 0, or 128 for critical |
| `TLSA` | `{ certificate, usage?, selector?, matchingType? }` - hex; defaults 3 1 1 (the service's own key, SHA-256: 64 digits) |
| `SSHFP` | `{ fingerprint, algorithm?, fingerprintType? }` - hex; defaults 4 (Ed25519) and 2 (SHA-256: 64 digits) |
| `NAPTR` | `{ replacement?, order?, preference?, flags?, service?, regexp? }` - defaults 100, 10, "", "", "", `.` |
| `SVCB`, `HTTPS` | `{ target?, priority?, params? }` - `target` `.` (the owner itself) and `priority` 1 by default, 0 is an alias without `params`; `params` e.g. `{ "alpn": ["h2", "h3"], "port": 8443 }` (RFC 9460 keys) |
| `DNAME` | `{ target }` - every name under the owner is answered as under the target |
| any other data type | `{ rdata }` - its data as hex (RFC 3597), the type as `TYPE<number>` or by its name (`HINFO`) |

Hex may be written with spaces or colons; it is stored without them, in lower case.

The SOA record is not in this list: it is the `soa` of the zone.

`GET /zones/:zoneId/records` accepts `page`, `limit`, `type`, `name`, `active`,
`q` (text search in the name and the target) and `sort` (`name`, `type`, `ttl`,
`active`, `createdAt`, `updatedAt`).

A record looks like this:

```
{
  "id": "6af57c22d39258fa75d366fc",
  "zone": "6af57c22d39258fa75d366fa",
  "name": "www.example.com",
  "type": "A",
  "ttl": null,
  "data": { "target": "192.0.2.1" },
  "active": true
}
```

Rules worth knowing:

- Host names in `data` must be fully qualified; they are not completed with the zone.
- A name that has a CNAME record cannot have any other record, and the name of
  a zone cannot be a CNAME. This holds across the zones and the standalone
  records.
- Two identical records (same name, type and data) cannot exist in a zone.
- Every change to a record raises the serial of its zone.

### Standalone records

A record does not need a zone. The standalone records are for the names that
are answered without being an authority for their domain: the machines of a
home network, or a single name that is overridden.

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/records` | signed in | List the standalone records |
| POST | `/records` | admin | Create a record: `{ name, type, data, ttl?, active? }` |
| GET | `/records/:recordId` | signed in | Read one record |
| PATCH | `/records/:recordId` | admin | Update `name`, `data`, `ttl` or `active` |
| DELETE | `/records/:recordId` | admin | Delete a record |

```
curl -X POST http://localhost:45451/api/records \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"name":"nas.home.lan","type":"A","data":{"target":"192.168.1.10"}}'
```

They work as the records of a zone, with the same types, `data`, query
parameters and rules. The differences:

- `name` must be fully qualified, as there is no zone to complete it with. It
  may be a single label (`nas`), and its first label may be `*`.
- `zone` is `null`.
- `ttl: null` means the default TTL of the name server, as there is no zone to
  take it from.
- There is no SOA record and no serial.

`/records` only holds the standalone records; the records of a zone are read
and changed under their zone.

### Blocking

The name server can refuse to resolve unwanted domains: advertising, trackers,
malware. What is blocked comes from two places:

- **Block lists** - lists of domains that are downloaded from a URL.
- **Block rules** - single domains that are blocked, or allowed, by hand.

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/blocking/settings` | signed in | Read the settings |
| PATCH | `/blocking/settings` | admin | Update `enabled` or `mode` |
| GET | `/blocking/check?domain=` | signed in | Tell whether a domain is blocked, and why |
| GET | `/blocking/lists` | signed in | List the block lists |
| POST | `/blocking/lists` | admin | Add a block list: `{ name, url, description?, active? }` |
| GET | `/blocking/lists/:listId` | signed in | Read one block list |
| PATCH | `/blocking/lists/:listId` | admin | Update `name`, `url`, `description` or `active` |
| DELETE | `/blocking/lists/:listId` | admin | Delete a block list **and all of its domains** |
| POST | `/blocking/lists/:listId/refresh` | admin | Download the list again, and wait for it |
| POST | `/blocking/lists/refresh` | admin | Download every active list again, in the background |
| GET | `/blocking/lists/:listId/entries` | signed in | List the domains of a block list |
| GET | `/blocking/rules` | signed in | List the block rules |
| POST | `/blocking/rules` | admin | Create a rule: `{ domain, action, includeSubdomains?, comment?, active? }` |
| GET | `/blocking/rules/:ruleId` | signed in | Read one rule |
| PATCH | `/blocking/rules/:ruleId` | admin | Update a rule |
| DELETE | `/blocking/rules/:ruleId` | admin | Delete a rule |

"admin" stands for the roles in `FREYA_DNS_WRITE_ROLES` here as well.

#### Block lists

```
curl -X POST http://localhost:45451/api/blocking/lists \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"name":"StevenBlack","url":"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"}'
```

The answer comes at once, with the status `pending`; the list is downloaded in
the background. Read the list again to see how it went. The whole `url` is shown
only to the roles in `FREYA_DNS_WRITE_ROLES`, because an address can hold a
download token; other users get its scheme and host (`https://raw.githubusercontent.com/…`),
and their `q` searches names and descriptions only; `sort=url` (or `-url`) sorts their lists by name, since the
order of the whole addresses would tell how the hidden parts compare. The logs show the short form too.

```
{
  "id": "6af6bca9beb489c32450fe0b",
  "name": "StevenBlack",
  "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
  "description": "",
  "active": true,
  "status": "ok",
  "lastError": null,
  "refreshedAt": "2026-11-13T04:00:03.512Z",
  "entryCount": 78215,
  "refreshing": false
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | required | A name for the list, of at most 100 characters |
| `url` | required | Where the list is downloaded from, with `http` or `https`. A URL can be added once |
| `description` | empty | A note, of at most 500 characters |
| `active` | `true` | The domains of an inactive list are kept, but are not blocked |
| `status` | | `pending`: not downloaded yet. `ok` or `error`: the outcome of the last download |
| `lastError` | | Why the last download failed |
| `refreshedAt` | | The time of the last successful download |
| `entryCount` | | The number of domains of the list |
| `refreshing` | | Whether the list is being downloaded right now |

Three formats are understood, and may be mixed in one list:

| Format | Line |
| --- | --- |
| hosts file | `0.0.0.0 ads.example.com` - an address followed by one or more names |
| list of domains | `ads.example.com` |
| adblock rule | `\|\|ads.example.com^` |

Comments (`#`, `!`), the `localhost` names of a hosts file, and the adblock
rules of any other form are skipped.

Rules worth knowing:

- The active lists are downloaded again on the schedule of
  `FREYA_BLOCKLIST_REFRESH_CRON`, every day at 04:00 by default.
- A list is downloaded from a public address only: when its name resolves to
  a private, loopback, link-local, multicast or reserved address (also in
  IPv6 or IPv4-mapped form), or one of its addresses does, the download is
  refused, unless that network is in `FREYA_BLOCKLIST_ALLOW_NETWORKS`. The
  connection goes to the address that was checked. Only `http` and `https`,
  no user name or password in the address, at most 3 redirects (each one
  checked again), 10 seconds to connect, 60 seconds for the whole download,
  and the size limit counts the bytes after decompression.
- A download only writes what changed, so a domain that stays on the list is
  blocked without a gap.
- A download that fails, or that holds no domains, keeps the domains the list
  had, and sets `status` to `error`. `POST .../refresh` answers with 200 in
  this case too: look at the `status` of the answer.
- Changing the `url` downloads the list again right away.
- A list is matched by the exact name: `ads.example.com` on a list does not
  block `www.ads.example.com`.
- The API downloads whatever URL it is given, from where it runs. Leave the
  write roles to the people who are trusted with that.

`GET /blocking/lists` accepts `page`, `limit`, `q` (text search in the name,
url and description), `active`, `status` and `sort` (`name`, `url`, `active`,
`status`, `entryCount`, `refreshedAt`, `createdAt`, `updatedAt`).
`GET /blocking/lists/:listId/entries` accepts `page`, `limit` and `q` (a part
of the domain); its items are the domains, as text.

#### Block rules

A rule blocks or allows one domain by hand, and wins over the block lists.

```
{
  "id": "6af6bcaabeb489c32450fe1a",
  "domain": "ads.example.com",
  "action": "allow",
  "includeSubdomains": false,
  "comment": "needed by the TV",
  "active": true
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `domain` | required | A fully qualified domain name. A domain can have one rule |
| `action` | required | `block`, or `allow` to take a domain out of the block lists |
| `includeSubdomains` | `false` | Whether the rule holds for every name below the domain as well |
| `comment` | empty | A note, of at most 500 characters |
| `active` | `true` | An inactive rule is kept, but is not applied |

`GET /blocking/rules` accepts `page`, `limit`, `q` (text search in the domain
and the comment), `action`, `active` and `sort` (`domain`, `action`, `active`,
`createdAt`, `updatedAt`).

#### Settings, and how a name is decided

```
{ "enabled": true, "mode": "NULL_IP" }
```

| Field | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | The switch of all blocking. When `false` nothing is blocked, and the lists and rules are kept |
| `mode` | `NULL_IP` | How a blocked name is answered: `NULL_IP` with `0.0.0.0` and `::`, `NXDOMAIN` as a name that does not exist |

Whether a name is blocked is decided in this order:

1. When the blocking is not enabled, it is not blocked.
2. The active rule of the name itself decides, or else that of the nearest
   domain above it that has `includeSubdomains`.
3. Without such a rule, the name is blocked when an active block list holds it.

`GET /blocking/check?domain=ads.example.com` makes this decision and shows what
it is based on:

```
{
  "domain": "ads.example.com",
  "blocked": true,
  "enabled": true,
  "mode": "NULL_IP",
  "rule": null,
  "lists": [{ "id": "6af6bca9beb489c32450fe0b", "name": "StevenBlack" }]
}
```

### Monitoring

What the name server did: the queries it answered, the clients that sent them,
and the metrics of every hour. The name server reports its queries to
`POST /monitoring/queries`; the clients and the metrics are derived from them.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/monitoring/queries` | Record queries: `{ queries: [{ client, name, type, ... }] }` |
| GET | `/monitoring/queries` | List the recorded queries, the newest first |
| DELETE | `/monitoring/queries` | Delete the recorded queries: all, or those `before` a time |
| GET | `/monitoring/metrics` | The counters of a period, as totals and as a series over time |
| GET | `/monitoring/top` | The most asked and most blocked names, and the busiest clients |
| GET | `/monitoring/clients` | List the clients, the last seen first |
| GET | `/monitoring/clients/:clientId` | Read one client |
| PATCH | `/monitoring/clients/:clientId` | Give a client a name: `{ name }` |
| DELETE | `/monitoring/clients/:clientId` | Forget a client and its counters |

The queries show what every client looks up, so all of the monitoring is for
the roles in `FREYA_MONITORING_ROLES` only, `admin` by default; other signed-in
users get 403.

#### Recording queries

```
curl -X POST http://localhost:45451/api/monitoring/queries \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"queries":[{"client":"192.168.1.5","name":"www.example.com","type":"A","durationMs":4}]}'
```

| Field | Default | Meaning |
| --- | --- | --- |
| `client` | required | The IPv4 or IPv6 address of the client |
| `name` | required | The name that was asked for |
| `type` | required | The record type that was asked for, e.g. `A` |
| `time` | now | When the query was answered |
| `status` | `NOERROR` | The response code of the answer, e.g. `NXDOMAIN` or `SERVFAIL` |
| `blocked` | `false` | Whether the name was blocked |
| `durationMs` | `null` | How long the answer took, in milliseconds |

Up to 5000 queries are taken in one request, so the name server can collect
them and send them every few seconds. A batch with a query that is not valid is
refused as a whole, and the answer says which ones. The name server needs an
account with a monitoring role, and has to log in again when its token expires
(`FREYA_TOKEN_EXPIRES_IN`). A name server that runs beside the API can skip
HTTP and call `recordQueries` of `services/monitoringService/monitoringService.js`
with the same object.

`GET /monitoring/queries` accepts `page`, `limit`, `client`, `name`, `q` (a
part of the name), `type`, `status`, `blocked`, `from`, `to` and `sort`
(`time`, `client`, `name`, `type`, `status`, `durationMs`; `-time` by default).

#### Metrics

`GET /monitoring/metrics` accepts `from` and `to` (the last 24 hours when left
out) and `interval` (`hour` or `day`; days are those of UTC):

```
{
  "from": "2026-11-12T10:00:00.000Z",
  "to": "2026-11-13T10:00:00.000Z",
  "interval": "hour",
  "totals": {
    "queries": 18230,
    "blocked": 2311,
    "blockedPercent": 12.68,
    "averageDurationMs": 3.41,
    "clients": 14,
    "statuses": { "NOERROR": 17650, "NXDOMAIN": 580 },
    "types": { "A": 11020, "AAAA": 6900, "HTTPS": 310 }
  },
  "series": [
    { "time": "2026-11-12T10:00:00.000Z", "queries": 640, "blocked": 71, "averageDurationMs": 3.2 }
  ]
}
```

The series has a point for every hour or day of the period, also for those
without queries. `clients` is the number of clients that were seen in the
period.

`GET /monitoring/top` accepts `from`, `to` and `limit` (10 by default, at most
100), and answers with `domains`, `blockedDomains` (`{ name, count }`) and
`clients` (`{ address, name, count }`).

#### Clients

A client is an address that sent at least one query. It is listed by itself
when its first query is recorded:

```
{
  "id": "6af6c1d2beb489c32450fe31",
  "address": "192.168.1.5",
  "name": "Living room TV",
  "firstSeenAt": "2026-11-02T18:04:11.000Z",
  "lastSeenAt": "2026-11-13T09:58:40.000Z",
  "queries": 48211,
  "blocked": 9120
}
```

Only the `name` is set by hand. `GET /monitoring/clients` accepts `page`,
`limit`, `q` (text search in the address and the name) and `sort` (`address`,
`name`, `firstSeenAt`, `lastSeenAt`, `queries`, `blocked`).

#### How long it is kept

| What | Kept for | Setting |
| --- | --- | --- |
| Queries | 30 days | `FREYA_QUERY_LOG_RETENTION_DAYS`. With `0` the queries are counted in the metrics and the clients, but not stored |
| Metrics | 365 days | `FREYA_METRICS_RETENTION_DAYS`. With `0` they are kept forever |
| Clients | until deleted | |

What is too old is deleted every hour. The metrics are counted when a query is
recorded, so they stay when the queries are deleted; `top` is counted from the
stored queries, and reaches back only as far as those are kept. The counters of
a client are counted since it was first seen.

### Health checks

Since 2.20.0 (AES-43). An admin can have the addresses of a name checked: every active A or AAAA record of the name is
checked at its own address, by `tcp` (a connection), `http` or `https` (`GET <path>` with the record name as `Host` and
SNI; healthy on 2xx, also 3xx when `accept3xx` is set; a redirect is never followed, the body is never read). An address
is `down` after 3 failed checks in a row and `up` after 2 good ones. **A `down` address is left out of the answers,
unless every address of the name is down: then all of them are answered** (fail open). A change that changes the
answers is a change of the zone (its serial is raised), so secondaries and DNSSEC follow.

**Needs a MongoDB replica set** (a single-node one is enough), as dynamic DNS: every change of a state, a check or the
policy is one transaction under the zone guard, and a change of the answers is committed together with the serial or
not at all. On a standalone MongoDB the policy and the checks can not be changed (409) and nothing is checked. A state
is written only while the record still has the address, the check its revision, the policy its revision and the runner
its lease (a write of the policy document in the same transaction fences it); before every connection the runner renews
its lease and finds the policy, the check and the record unchanged, otherwise the run stops, so a switch-off or a
narrower policy is followed by no new connection. Secondary zones (copies of another server's zones) can not have checks
and are never filtered.

Off by default, and **admins only**. Checks connect only where the policy (`/health-checks/settings`) allows: listed
networks (CIDR), listed ports per kind (`https` 443 only at first), listed zones. Loopback, link-local (also the cloud
metadata addresses), multicast, broadcast and the server's own addresses are never connected to, whatever is listed;
a target that the policy does not allow gets no connection and the state `denied` (it stays in the answers). HTTPS
verifies the certificate chain and the name; for internal servers an admin can add a private CA (`privateCa`, PEM).
Proxy settings of the environment are not used. Limits: 100 checks and 100 addresses, 10 probes at the same time,
interval 30 to 3600 s, timeout 1 to 10 s. One process runs the checks (a lease in the database). Limit the outgoing
traffic of the server with a firewall as well: the policy is not a replacement for one.

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/health-checks/settings` | admin | The policy |
| PATCH | `/health-checks/settings` | admin | `enabled`, `cidrs`, `ports: { tcp, http, https }`, `zones` (ids), `privateCa`; switching off or taking a zone out clears the states |
| GET | `/health-checks` | admin | The checks, every address with its `state` (`up`, `down`, `denied`, `unknown`, `inactive`), `reason` (a fixed code: `timeout`, `refused`, `reset`, `unreachable`, `tls-invalid`, `status`, `headers-too-large`, `bad-answer`, `denied-address`, `denied-port`, `error`), `since`; `allDown` |
| POST | `/health-checks` | admin | `{ zone, name, type, kind, port, path, accept3xx, intervalSeconds, timeoutSeconds, enabled }` |
| PATCH | `/health-checks/:id` | admin | Change a check (not its zone, name or type); its states start again |
| DELETE | `/health-checks/:id` | admin | Delete a check; all addresses are answered again |

The state is stored on the record (`health`); a name server built on this package answers with
`services/healthCheckService/serving.js` (`servedRecords`). The backup does not hold the checks or the policy yet.

### Export and import

Moves the configuration of a system to another one. Both are for the `admin`
role only; the export also for an admin's API token with `backup:export` (a secondary), and with the users only
when the token also has `users:export`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/backup/export` | Everything as one JSON document |
| POST | `/backup/import` | Read such a document into this system. With `?dryRun=true`: the same report, with `"dryRun": true`, and nothing is written (since 2.15.0; an older server ignores it and imports, so check the version first) |

```
curl -H "Authorization: Bearer <token>" \
  "http://old:45451/api/backup/export?include=zones,records,blocking,users" -o export.json

curl -X POST "http://new:45451/api/backup/import" \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  --data-binary @export.json
```

`include` chooses the sections of the export, comma separated:

| Section | Contents | In the export by default |
| --- | --- | --- |
| `zones` | The zones, each with its SOA record and its records | yes |
| `records` | The standalone records | yes |
| `blocking` | The settings, the block lists and the block rules | yes |
| `users` | The users, **with their password hashes** | no |

The export looks like this:

```
{
  "format": "freya-ns-api-export",
  "formatVersion": 1,
  "version": "2.3.1",
  "exportedAt": "2026-11-13T10:15:00.000Z",
  "data": {
    "zones": [{ "name": "example.com", "ttl": 3600, "active": true, "soa": { ... }, "records": [ ... ] }],
    "records": [{ "name": "nas.home.lan", "type": "A", "ttl": null, "data": { "target": "192.168.1.10" }, "active": true }],
    "blocking": { "settings": { ... }, "lists": [ ... ], "rules": [ ... ] },
    "users": [ ... ]
  }
}
```

The import reads the sections that are in the document, so a document can be
cut down, or written by hand, to import only a part. `existing` says what
happens to what this system has already:

| `existing` | Meaning |
| --- | --- |
| `skip` (default) | What is there already is kept as it is; only what is missing is created |
| `overwrite` | What is there already is updated from the export |

What counts as "there already": a zone with the same name, a record with the
same name, type and data (in the same zone), a block list with the same URL, a
block rule with the same domain, and a user with the same username.

The answer tells what was done:

```
{
  "existing": "skip",
  "zones": { "created": 2, "updated": 0, "skipped": 0, "failed": 0 },
  "records": { "created": 41, "updated": 0, "skipped": 0, "failed": 1 },
  "blockSettings": "updated",
  "blockLists": { "created": 1, "updated": 0, "skipped": 0, "failed": 0 },
  "blockRules": { "created": 3, "updated": 0, "skipped": 0, "failed": 0 },
  "users": { "created": 4, "updated": 0, "skipped": 1, "failed": 0 },
  "errors": [
    { "section": "records", "item": "A www in example.com", "error": "Validation failed", "details": { "data.target": "data.target must be an IPv4 address" } }
  ]
}
```

Rules worth knowing:

- An import never deletes anything.
- An import is not all-or-nothing. An item that is refused is counted as
  `failed` and listed in `errors` (the first 100), and the others are imported.
  Only a document that is not an export at all is refused as a whole, with 400.
- Everything is checked with the same rules as when it is created by hand.
- A zone that is created by the import keeps the serial it was exported with.
  The records that are missing from a zone that is there already are added to
  it, also with `skip`.
- The domains of the block lists are not exported. An imported list is
  downloaded by the new system right away.
- The block settings are imported when this system has never changed its own,
  or with `overwrite`.
- An imported user logs in with the password it had. The account that runs the
  import is never changed by it, and the last active admin cannot be demoted or
  deactivated.
- An export with users holds password hashes: keep the file as safe as the
  database itself.
- The monitoring data - the queries, the clients and the metrics - is not
  exported.
- An import may be up to `FREYA_IMPORT_MAX_SIZE_MB` large, 50 MB by default.

### Audit trail

Every request that changes something (zones, records, the blocking, users and their passwords, the certificate,
the monitoring data, an import) is written to the audit trail **before** the change is made: who, when, from which
address, what, and the target. When the answer has been sent, the event gets its outcome: `ok`, `denied` (not
allowed) or `failed`. If the event can not be written, the change is refused with **503** and nothing is changed.
Reading is never blocked by the audit. What the server changes by itself is audited the same way, as the server:
the first admin created at start-up (the start fails without its event), and the scheduled download of the block
lists and renewal of the certificate (not done without their event). Sign-ins and sign-outs are recorded too
(without blocking them), and so is an export, because it can hold the password hashes.

What is stored are the **names** of the fields that were sent, with the values of a few harmless ones only (`ttl`,
`type`, `active`, `enabled`, `role`, `name`, `username`, `mode`, and the `include` and `existing` of an export or import). Passwords, tokens, keys and the data of DNS records
(a TXT record can hold a verification token) are never stored. For a failed sign-in of an unknown account, the name
typed is not stored either: people type passwords into that field. Sign-in events are limited to 20 a minute per
address and 200 a minute in all; over that, an `auth.suppressed` event counts the rest: one per address and minute
while the total is within its limit, and one for the whole minute over it, however many addresses take part.

MongoDB here usually runs without transactions, so the event and the change are two steps. An event that is still
`pending` two minutes later (the server stopped in between) is marked `unknown`: the change may or may not have been
made, check its target. Events are removed after `FREYA_AUDIT_RETENTION_DAYS` (default 365 days). There is no route
that changes or deletes them.

```
GET /api/audit?action=zone&outcome=ok&from=2026-12-01&page=1&limit=20
```

Filters: `from`, `to`, `actor` (user name), `actorId`, `action` (or its beginning: `zone`, `user.password`),
`kind`, `targetId`, `outcome`. For the roles of `FREYA_AUDIT_ROLES` (default `admin`).

### Errors

Errors are returned with a matching HTTP status and this body:

```
{ "error": "Validation failed", "details": { "email": "email is not valid" } }
```

| Status | Meaning |
| --- | --- |
| 400 | The request is malformed or a value is not valid |
| 401 | Not signed in, wrong credentials, or the token is expired or revoked |
| 403 | Signed in, but not allowed to do this |
| 404 | No such path, user, zone, record, block list, block rule or client |
| 413 | The request body is too large |
| 502 | The certificate authority did not issue a certificate |
| 503 | The change was not made: the audit trail can not be written |
| 409 | The username, e-mail, zone name, block list URL or block rule domain is already taken, the record already exists or conflicts with a CNAME, or the change would remove the last admin |

## Serving the zones with njord-ns-server

This API only manages the zones and records; answering DNS queries is the work
of [njord-ns-server](https://github.com/csabatibortoth/njord-ns-server). That
server keeps no records of its own, so it looks them up in the `zones` and
`records` collections this API writes. The stored fields are the constructor
arguments of its record classes:

```javascript
const named = require('njord-ns-server');
const { connectToDB, Zone, Record } = require('./model/mongoDB/manager');

const server = named.createServer();
const build = {
  MX: (data) => new named.MXRecord(data.exchange, data),
  SRV: (data) => new named.SRVRecord(data.target, data.port, data),
};
const toRecord = ({ type, data }) =>
  (build[type] ? build[type](data) : new named[`${type}Record`](data.target));

server.on('query', async (query) => {
  const name = query.name().toLowerCase();
  if (query.type() === 'SOA') {
    const zone = await Zone.findOne({ name, active: true }).lean();
    if (zone) query.addAnswer(name, new named.SOARecord(zone.soa.host, zone.soa), zone.soa.ttl);
  } else {
    const records = await Record.find({ name, type: query.type(), active: true })
      .populate('zone', 'ttl active')
      .lean();
    for (const record of records) {
      // A standalone record has no zone: it is served by itself, with a default TTL.
      if (!record.zone) query.addAnswer(name, toRecord(record), record.ttl ?? 3600);
      else if (record.zone.active) query.addAnswer(name, toRecord(record), record.ttl ?? record.zone.ttl);
    }
  }
  server.send(query);
});

connectToDB().then(() => server.listen(9999, '127.0.0.1'));
```

This is the smallest server that works, not a complete one: wildcard names,
following a CNAME, answers for names that do not exist and zone transfers are
left to the server. The `active` flag of a zone or a record has no effect by
itself either; it is the server that must skip what is inactive, as above.

The same goes for the blocking: this API stores what is blocked, in the
`blockentries` (`{ list, domain }`), `blocklists`, `blockrules` and
`blocksettings` collections, and the name server is what must refuse the name
before it answers. `check` in `services/blockingService/blockingService.js` is
the decision to follow, and can be called as it is from a server that runs
beside the API:

```javascript
const { check } = require('./services/blockingService/blockingService');

// at the top of the query handler
const { blocked, mode } = await check(query.name());
if (blocked) {
  if (mode === 'NULL_IP' && query.type() === 'A') query.addAnswer(name, new named.ARecord('0.0.0.0'), 60);
  if (mode === 'NULL_IP' && query.type() === 'AAAA') query.addAnswer(name, new named.AAAARecord('::'), 60);
  // NXDOMAIN: set the response code the way your version of the server does it
  return server.send(query);
}
```

## Logs

When logging is enabled, three files are written per day to the log folder:
`log-<date>.log` (general), `error-<date>.log` (failures) and
`security-<date>.log` (logins and every change to a user). Changes to zones and
records are written to the general log, with the name of the user who made them.
So are the changes to the blocking and every download of a block list; a
download that fails is written to the error log.

## Project layout

| Path | Contents |
| --- | --- |
| `api.js` | Entry point: connects to the database and starts the server |
| `app.js` | Express application, routes and error handling |
| `config/` | Configuration |
| `routes/` | HTTP endpoints |
| `docs/` | The OpenAPI description behind `/api/docs`. Written by hand: change it together with the routes |
| `services/` | Authentication, users, zones and records, blocking, monitoring, export and import, the certificate of HTTPS, logging and server start-up |
| `model/mongoDB/` | Database connection and data models |

## DNSSEC

A zone is unsigned until signing is switched on for it. It needs `FREYA_DNSSEC_KEY` (32 bytes in base64, `openssl rand -base64 32`) in the environment: it encrypts the private keys, which are in no answer of the API and in no export. Keep a copy of it; without it the keys can not be read. This package stores the keys and makes the signatures; the name server has to serve them (Odin NS Manager).

| Method and path (under a zone) | |
|---|---|
| `GET /dnssec` | Whether the zone is signed, and per key the `DS` record for the parent zone or registrar |
| `POST /dnssec` | Switches signing on (ECDSA P-256, algorithm 13). Called again: adds the second key of a key change |
| `DELETE /dnssec/keys/:keyId` | Removes the old key of a key change |
| `DELETE /dnssec` | Switches signing off |

**Key change:** add the second key, wait for the TTL of the `DNSKEY` records, replace the `DS` record at the parent with the new one, wait for the TTL of the old `DS`, remove the old key. **Switching off:** remove the `DS` record at the parent first and wait for its TTL, or the zone stops resolving for validating resolvers.

### Zone files

`GET /zones/:zoneId/export` writes the text of a zone and `POST /zones/import` reads it, so that a zone moves from BIND,
Knot or a provider and back. Understood: `$ORIGIN` and `$TTL` (also `1h30m`), relative names and `@`, an owner left
out (the line before), records over several lines in parentheses, comments, `IN` as class, A, AAAA, CNAME, NS, PTR,
MX, SRV, TXT (the strings are joined), CAA, TLSA, SSHFP, NAPTR, SVCB, HTTPS, DNAME, DS, and any type in the form of
RFC 3597 (`\# 4 0a0b0c0d`). Left out, and listed as such: `$INCLUDE`, `$GENERATE`, other classes, and the signed data
(DNSKEY, RRSIG, NSEC...), which this server makes when the zone is signed. A line that is wrong is listed with its
number and the rest is read. The file goes through the checks of the import of the configuration: a record the zone has
is kept (`existing=skip`) or updated, nothing is deleted, and the serial of the file is kept for a new zone.

```
curl -H "Authorization: Bearer <token>" "http://old:45451/api/zones/<id>/export" -o example.com.zone
curl -X POST "http://new:45451/api/zones/import?dryRun=true" -H "Authorization: Bearer <token>" \
  -H "Content-Type: text/plain" --data-binary @example.com.zone
```

## Release notes

### 2.20.0

- **Health checks and failover** (AES-43): admin-only policy and checks (tcp, http, https) of the A and AAAA records of
  a name; a `down` address is left out of the answers unless all are down (fail open), and the serial is raised when
  the answers change. Off by default; checks reach only the networks, ports and zones of the policy, never loopback,
  link-local, metadata or the server's own addresses. See *Health checks*. A name server built on this package answers
  with `services/healthCheckService/serving.js`.
- **Upgrading from 2.19.x**: nothing changes until an admin switches the checks on. Health checks need MongoDB as a
  replica set (as dynamic DNS); on a standalone MongoDB the policy and the checks can not be changed (409). The
  check definitions and the policy are not in the backup yet (AES-125).

### 2.19.2

- **A zone file import keeps what the file can not say** (AES-122): `POST /zones/import` with `existing=overwrite`
  keeps a record's state (switched off by hand) and its schedule (`activeFrom`, `activeUntil`), as the CSV import does
  since 2.19.1; the TTL follows the file. A restore of a backup (`/backup/import`) sets the whole state, as before.

### 2.19.1

Fixes of the record templates and the CSV import of records (AES-40 review):

- **DKIM key of the mail template**: `dkimKey` must be an RSA public key of at least 1024 bits, checked as the record
  editor checks a DKIM value; anything else, a private key above all, is refused (400) and never repeated in the
  answer.
- **One SPF and one DMARC record, also at the same time**: a template checks and writes as one transaction of the zone
  (on a replica set). On a standalone MongoDB, templates of one zone run one after the other within one process (as
  Odin runs it); several processes on one standalone database are not covered. A preview (`dryRun=true`) does not
  hold up real changes of the zone.
- **Overwriting keeps what the file can not say**: a CSV import or a template with `existing=overwrite` keeps the
  record's state and its schedule (`activeFrom`, `activeUntil`) unless the file gives `active`. A restore of a backup
  sets the whole state, as before.
- **A CSV row that can not be read is not used**: text after a closing quote or a quote not closed leaves the row out
  of the preview and the import (it is in `problems`, under the line where it starts); a first row that can not be
  read refuses the file.

### 2.19.0

- **Records on a schedule** (AES-42): `activeFrom` and `activeUntil` of a record switch it on and off at those times.
  Every minute the server does what is due, zone by zone, as a change of the zone: under the zone guard, the serial
  raised once (the secondaries follow), audited as `record.schedule` by the server. The time is cleared when it is
  done; a server that was down does it when it is back. Each switch is done only while the record still has the time
  that was read and is still in that zone, so an edit or a move meanwhile wins; the switches are made first, then the
  serial is raised, then the times are cleared, so a name server never keeps the old records under the new serial,
  and a failure leaves the times for the next run. One run does at most 20 zones (due the longest first) and 50
  records of each (the ends first); a zone that failed goes after the others. Switching a record on by hand cancels a
  start still to come.
  Dynamic DNS and a plan exclude each other on an address RRset (409 both ways). A backup keeps the plan; a time that
  passed since is done on restore. An embedding server starts `recordScheduleService.startSchedule()` with the others.
- **A low TTL kept for long** (AES-42): the zone checks report `ttl-low`, a record with a TTL of its own under 300 s
  that has not changed for 7 days.

### 2.18.0

- **Dynamic DNS** (AES-38): dyndns2 `GET /nic/update` with credentials an admin makes (`/api/dyndns/credentials`), off unless
  `FREYA_DYNDNS_ENABLED=true`; HTTPS and HTTP Basic only. See [Dynamic DNS](#dynamic-dns-dyndns2).
- **One transaction per change on a replica set** (AES-38): with MongoDB as a replica set, every change of a zone's records
  (and of the zone) commits its records and its serial together, under a guard per zone. Nothing changes on a standalone MongoDB.
  `GET /api/dyndns/status` answers `{ enabled: false }` while dynamic DNS is off (not 404).
- **Mail records checked** (AES-41): SPF, DMARC and DKIM in the zone checks (two SPF records, `+all`, more than 10 lookups, syntax, weak DKIM keys, records in the wrong place), and `POST /zones/{id}/records/mail-check` for an editor. The SPF lookup count follows includes only into zones the caller may read, with a limit of work per request (beyond it: "at least").
- **Bulk work, CSV import, record templates** (AES-40): `POST /api/zones/{id}/records/bulk` (and `/api/records/bulk`),
  `POST /api/zones/{id}/records/import` (CSV, with a preview), `POST /api/zones/{id}/records/template` (web, mail).

### 2.17.0

- **Reverse zones from a network** (AES-39): `POST /zones/reverse` with `{ cidr, soa }` makes the zone, named from the network (`192.168.1.0/24` is `1.168.192.in-addr.arpa`, `2001:db8::/32` is `8.b.d.0.1.0.0.2.ip6.arpa`). IPv4 follows the label borders (/8, /16, /24), IPv6 the hex digits; a network between them (classless delegation, RFC 2317) answers 400 with the reason.
- **The PTR record that comes with an address**: `"ptr": true` on a new A or AAAA record (in a zone or standalone) also creates the PTR record in the most specific active reverse zone of this server. The answer has a `ptr` field with what became of it; the A or AAAA record is saved in any case.
- **Three new zone checks**: `a-no-ptr`, `ptr-mismatch`, `ptr-no-address` (A and PTR agree, only where both zones are on this server).
- No change needed to upgrade; njord-ns-server stays at 2.9.0.

### 2.16.0

- **DNSSEC signing of the zones** (AES-34, AES-36): off for every zone until it is switched on. `GET/POST/DELETE /zones/:zoneId/dnssec` and `DELETE /zones/:zoneId/dnssec/keys/:keyId`: ECDSA P-256 (algorithm 13), the DS record for the parent, a key change with two keys. **Needs `FREYA_DNSSEC_KEY`** (32 bytes in base64) to encrypt the private keys; keep a copy. The keys of a zone are one document and every change of them is a single write, so a failed or concurrent change never leaves a signed zone without keys.
- The export of the configuration holds the keys only with `include=dnssec` (encrypted; for an admin, not for an API token); the import restores them and needs the same `FREYA_DNSSEC_KEY`.
- **Zone files** (AES-37): `GET /zones/:zoneId/export` and `POST /zones/import` (with the preview and a list of the lines that were not read), see *Zone files*. A file whose SOA record is not at the top of the zone is refused as a whole.
- Needs njord-ns-server 2.9.0.

### 2.15.2

- A zone can no longer be created (through the API or the import) at a name that is a CNAME record (AES-31).

### 2.15.1

- njord-ns-server 2.7.0, which no longer brings `bunyan` and the old `mv`, `rimraf` and `glob` with it (`npm audit` advisories, AES-107). No change of the API.

### 2.15.0

**Check before upgrading** (security, only the standalone server):

- Plain HTTP listens on `127.0.0.1` only. For access from other machines, or in a container with a published port, set `FREYA_HTTP_ADDRESS` (`*` for every address), or switch HTTPS on.
- There is no default signing key any more. Without a private `FREYA_SECRET` (or with `Test`) a random one is made at every start; anything but `DEV` refuses to start without one.

New:

- CAA records: `GET /certificate/caa` says which authority may issue for each name of the certificate, and which record would restrict it.
- An acme-dns compatible endpoint at `/api/acme-dns` for the DNS-01 challenges of other servers, off unless `FREYA_ACMEDNS_ZONE` is set. Credentials are made by an admin; registering and updating need HTTPS.
- A dry run of the import: `POST /backup/import?dryRun=true` answers the report and writes nothing.

Fixed: an import that was refused while lowering the role of an admin no longer takes their admin rights away.

Package: only what is needed is shipped (no CI files or tests), and GitHub publishes it from the version tag, with provenance.

### 2.14.0

#### New

- **More record types** (todo 4.1, with njord-ns-server 2.6.0): `CAA`, `TLSA`, `SSHFP`, `NAPTR`, `SVCB`, `HTTPS`, `DNAME`, and any other data type as hex (RFC 3597: `TYPE65280`, or by its name: `HINFO`), so nothing of an imported zone is lost. Each field is checked, then the record as a whole (the size of a hash for its matching type, the rules of the SVCB parameters), and the reason is given at the field. See [Records](#records).

#### Changed

- Needs njord-ns-server 2.6.0 (`^2.6.0`).
- SVCB/HTTPS parameters with a name that is no parameter (`constructor`, `__proto__`) are refused by name.

### 2.13.0

#### New

- **Copies of the zones of another name server** (AES-28, for Odin as a DNS secondary): a zone can carry `secondary: { primary, transferredAt, checkedAt, error }`. Such a zone and its records are read-only through the API (409), the `zones` provider of Let's Encrypt writes no challenge into it, and an import leaves it (`report.secondaryZones`). See [Zones](#zones).

#### Fixed

- The version this API gives (the backup export, the log at start, the API docs) is read from `package.json`: it said 2.10.0 since 2.10.0. The README names the version again.
- API docs: `Zone.secondary`, the 409 of a copy's zone and records, `secondaryZones` of the import report.

### 2.12.0

#### New

- **Zone checks** (AES-32): `GET /zones/:zoneId/checks` finds a zone without an NS record and name servers without an address or that are a CNAME; `GET /zones?checks=true` counts them per zone, with three database queries for the whole page.

#### Fixed

- **Block lists:** a user outside `FREYA_DNS_WRITE_ROLES` who sorts the lists by `url` gets them by name (AES-87): the order of the whole addresses told how their hidden parts (a token in the path) compare. Writers still sort by the whole address.
- Development dependencies: minimatch 11.0.10 under nodemon (AES-80); `npm audit` reports nothing, also with the development dependencies.

#### Changed

- CI: the MongoDB service image is pinned by digest (AES-77).

### 2.11.0

#### New

- **Two-factor sign-in** (AES-19): TOTP codes of an authenticator app and 10 recovery codes, per user, with `FREYA_TOTP_KEY`. Sign-in in two steps (`POST /auth/login/2fa`), setup and switching off under `/auth/2fa`, the reset by an admin (`POST /users/:id/2fa/reset`) and on the server (`scripts/reset-2fa.js`), key rotation (`scripts/rotate-totp-key.js`). An enrolled account is never signed in with the password alone. Optional: `FREYA_TOTP_REQUIRED_FOR_ADMINS`. See [Two-factor sign-in](#two-factor-sign-in).
- Audit actions `auth.login.password`, `auth.login.2fa`, `user.2fa.enrol`, `user.2fa.enable`, `user.2fa.disable`, `user.2fa.reset`; a sign-in records how (`totp`, `recoveryCode`).

#### Upgrading

- Nothing changes until `FREYA_TOTP_KEY` is set. Back the key up with the database: without it, the enrolled users can sign in only with a recovery code.
- A client that signs in must handle the answer `{ twoFactor: true, challenge }` of `POST /auth/login` for users who switch it on.

### 2.10.0

#### New

- **The browser session as an HttpOnly cookie** (AES-17): `POST /auth/login` with `session: "cookie"` sets the token as a cookie that scripts can not read (`HttpOnly`, `SameSite=Strict`, `Secure` and the `__Host-` prefix on HTTPS) and does not send it in the answer. Changes made with the cookie need `X-CSRF-Protection: 1` and the exact origin of the server (`FREYA_PUBLIC_ORIGIN`, or the request's own; through a trusted proxy its forwarded scheme and host). Bearer tokens work as before and win over the cookie.
- Settings `FREYA_PUBLIC_ORIGIN` and `FREYA_SESSION_COOKIE`.

#### Upgrading

- Nothing to do for scripts. A client that wants the cookie signs in with `session: "cookie"` and sends `X-CSRF-Protection: 1` with its changes. Behind a reverse proxy with HTTPS, set `FREYA_TRUSTED_PROXIES` (or `FREYA_PUBLIC_ORIGIN`), or the browser's changes are refused as coming from another site.

### 2.9.0

#### New

- **API tokens** (AES-20): named credentials for scripts and secondaries, with scopes (`zones:read`, `zones:write`, `blocking:read`, `blocking:write`, `monitoring:read`, `backup:export`, `users:export`), an expiry of at most 365 days, optional zones and networks. Shown once, stored as a SHA-256. A token may do what its scopes allow and its owner may do at the time of the request; never what only an admin may do (except `backup:export`), and it can not manage tokens. `GET/POST/DELETE /api/tokens`, `GET /api/users/:id/tokens`, `DELETE /api/users/:id/tokens/:tokenId`, `POST /api/users/:id/tokens/revoke-all`. Made, revoked and refused tokens are audited; a change made with a token names it. See [API tokens](#api-tokens).
- A secondary can export with an admin's token with `backup:export` instead of an admin's password; the users only with `users:export`.

#### Changed

- **`POST /api/auth/logout` with `{ "everywhere": true }`** also ends every API token of the user; a plain sign-out ends the sessions only, as before.
- A password change, a deactivation and an import that overwrites a user end that user's API tokens.
- The blocking routes check the new actions `blocking.read` and `blocking.edit` (for a person the same as `global.read` and `global.edit`: `allZones` `read` or `edit`).

#### Upgrading

- Nothing to do. Existing sign-ins and scripts with a session token work as before.

### 2.8.0

#### New

- **Audit trail** (AES-22). Every change is written to `auditevents` BEFORE it is made, as pending, and gets its outcome afterwards (ok, denied, failed; unknown when the server stopped in between). If the event can not be written, the change is refused with 503 and nothing is changed. Changes of the server itself (the first admin, the scheduled block-list downloads and certificate renewals) are audited the same way. Sign-ins and sign-outs are recorded without blocking them, bounded per address and per minute. No secret and no value of a DNS record is stored. `GET /api/audit` for the roles of `FREYA_AUDIT_ROLES` (admin); kept `FREYA_AUDIT_RETENTION_DAYS` (365). See [Audit trail](#audit-trail).
- **Roles admin, editor, reader** and **zone access per user** (AES-21): `allZones` (none, read, edit) and grants of single zones; default deny for new users; a zone a user may not read is 404 and not in their lists; the standalone records and the blocking need access to every zone. Every route has a rule, and a test fails for a route without one. See [Users](#users).
- **Last-admin guard** that holds when two servers or an import change admins at the same time (`authguards`): the last admin can not be removed, demoted or deactivated. A change cut short shows the user with `adminPending` (acts as a reader until saved again).

#### Upgrading

- Nothing to do. At the first start: users with role `user` become `reader` (audited `user.migrate`), and every user of the older version keeps exactly the zone access they had (read everything; edit for the roles of `FREYA_DNS_WRITE_ROLES`). `user` is still accepted as the name of `reader` in the API and the role settings.
- **New users created after the update see no zone** until an admin gives them access (`allZones` or `zones`).
- An admin can not change their own role any more; a change of a user's role signs that user out.
- A client that matched `role === 'user'` sees `reader` now.

### 2.7.0

#### Security

- **Sign-in limits.** Failed sign-ins are counted per account from one address (5 free, then a wait from 1 minute that doubles up to 15), per account from all addresses (30, then 5 minutes) and per address (100, then 15 minutes), in MongoDB (new collection `loginattempts`, hashed keys). The user name and the e-mail address of an account share one count. While an account waits, the sign-in is refused like a wrong password, also for the right one and in the same time, so the waits do not show which accounts exist or which names belong together; while an address waits, the answer is 429 with `Retry-After`. See [Authentication](#authentication).
- **Behind a reverse proxy** set `FREYA_TRUSTED_PROXIES` (addresses or networks): only then is `X-Forwarded-For` believed. Without it every client counts as the proxy's address.
- **Block lists are downloaded safely.** Only `http`/`https`, from public addresses only (checked on every redirect, the connection goes to the address that was checked), at most 3 redirects, a time limit, and the size limit also counts what a compressed answer unpacks to. A list served from your own network needs `FREYA_BLOCKLIST_ALLOW_NETWORKS`. An address with a user name or password is refused.
- **Block-list addresses can hold a token:** the logs show only the scheme and host, and users outside `FREYA_DNS_WRITE_ROLES` get the short form (`https://example.com/…`) and can not search in the address. See [Block lists](#block-lists).
- **Dependencies:** node-forge 1.4.4, mongoose 9.13.1, mssql 12.8.4, nodemailer 10.6.3, router 2.3.0; `njord-ns-server` now comes from the npm registry (no git dependency); `bestzip` (unused) removed. `npm audit --omit=dev`: 0.

#### Upgrading

- An installation that reads block lists from the LAN must set `FREYA_BLOCKLIST_ALLOW_NETWORKS` (e.g. `192.168.2.0/24`), or those lists fail to download with "not a public address".
- Behind a reverse proxy, set `FREYA_TRUSTED_PROXIES`, or the sign-in limits count all clients as one address.
- Read-only API clients that used the `url` of a block list get only its scheme and host now.

#### Changed

- The repository no longer carries `node_modules`: `npm install` brings them. The published npm package never did.
- Tests run on Gitea Actions with MongoDB and report `npm audit` of the production dependencies; the logs of a test run go to the temp folder.

### 2.6.1

#### Fixed

- The copy of the dependencies that is kept in the repository had files of mongoose under names with the wrong letter case: a fresh clone on Linux could not load mongoose. The published npm package was not affected (it carries no dependencies).

### 2.6.0

#### Security

- The `hook` program: **every folder above it up to the root** is checked (owned by root or the server's user, not writable by group or others; a sticky folder of root like `/tmp` may be shared, the folder that holds the program may not), the resolved path is the one that is started, and the provider is **refused on Windows** until permissions can be checked there. (Review of 2026-11-24.)
- The `rfc2136` **key file** must be mode 600 or 400 and owned by root or the user of this server, or the provider refuses to start (before any connection); on Windows the key file is not supported, the environment variable is. (The Cloudflare token file is unchanged: a stricter rule there would break running installations.)

#### New

- **DNS validation through your own program** (`FREYA_ACME_DNS_PROVIDER=hook`, `FREYA_ACME_HOOK`): see [DNS validation](#dns-validation-dns-01) for the rules (absolute path from the environment only, not writable by others, no shell, empty environment, time limit, one call at a time).
- **DNS validation through RFC 2136 + TSIG** (`FREYA_ACME_DNS_PROVIDER=rfc2136`): the challenge record is written with a signed DNS UPDATE to the master name server of the zone,
  so any DNS server that accepts dynamic updates can be used. See [DNS validation](#dns-validation-dns-01).
  Checked against BIND 9.18 (create, remove, two values at one name, wrong key, wrong secret, wrong zone) and with a recorded, signed exchange in the tests.

### 2.5.1

Found by the first real order against the staging authority (Cloudflare, a wildcard and its base name): one of three orders failed
with `During secondary validation: Incorrect TXT record ... (and 1 more)`, close to the previous order for the same name. The
cause was not proven (the authority validates from several places with caches of their own). What changed:

- **The test uses a new account every time.** The authority remembers which names an account has proven and does not ask again, so a repeated test with the same account passed without trying DNS at all (it would have passed with a revoked token). It is a throwaway account now, kept nowhere.
- **The Cloudflare provider asks the zone's own name servers** whether the record is published (no cache in between); the public resolvers are the fallback. (A first idea, requiring every public resolver to agree, made a real order wait a minute longer for the negative answers that the polling had put into those caches, and was dropped.)
- **`FREYA_ACME_DNS_SETTLE`** (default 60 seconds, 0 switches it off): a wait after the record is visible, before the authority is asked. The authority validates from other places than this server, and a Cloudflare node there can still serve the previous order's removed records for up to about a minute. Measured against the staging authority with the Cloudflare provider: with 10 seconds, two orders for the same name in a row failed; with 60 seconds, a startup order and three tests in a row all passed. The test shows the wait as the step `settled`.
- **A clearer error** for that kind of failure: it says that an older record may still be cached and to wait two minutes. No automatic retry: failed validations count against the limits of the authority.

### 2.5.0

New in this release:

- **Test the Let's Encrypt setup**: `POST /api/certificate/test` runs a whole
  order against the staging authority with the real settings, lists every step,
  and installs nothing. The result is `lastTest` in the certificate status.
  See [Test the setup](#test-the-setup).

### 2.4.0

New in this release:

- **Let's Encrypt with DNS validation**: `FREYA_ACME_CHALLENGE=dns-01` (or
  `auto`) proves the names through a TXT record instead of port 80, which also
  makes wildcard names possible. With the provider `zones`
  (`FREYA_ACME_DNS_PROVIDER=zones`) a name that belongs to a zone of this
  server is validated without any account. Nothing changes by default
  (`http-01`). See [DNS validation](#dns-validation-dns-01).
- **Cloudflare provider**: `FREYA_ACME_DNS_PROVIDER=cloudflare` writes the
  challenge record through the API of Cloudflare, for domains whose DNS is
  hosted there. The provider interface is small (`create`, `remove`,
  `visible`), so others can follow.
- **CNAME delegation**: `FREYA_ACME_DNS_PROVIDER=delegation` works with any
  DNS host: one CNAME per name at the real DNS points to a zone of this server,
  which answers the challenge. The status lists the records to add.
- **Transient records**: a record the server makes for itself. It is answered,
  but hidden from the record lists, the export and the backup, and deleted at
  start.
- `npm test` runs the tests (some need a MongoDB on 127.0.0.1, or
  `FREYA_TEST_MONGO`; without one they are skipped).

### 2.3.1

New in this release:

- **HTTPS with Let's Encrypt**: with `FREYA_HTTPS_ENABLED=true` and
  `FREYA_HTTPS_DOMAINS`, the server requests its certificate from Let's Encrypt
  and renews it by itself. See [HTTPS](#https).
- **Custom certificates**: `FREYA_HTTPS_CERT_SOURCE=custom` serves a private
  key and a certificate from anywhere else. They can be replaced without a
  restart, through the API or by overwriting the files.
- **The certificate endpoints**: `/api/certificate`, to see the certificate
  that is served, to send a custom one, and to renew it on request.

Changed, and worth checking before updating:

- **Let's Encrypt is the default source of the certificate.** A server that
  already runs with `FREYA_HTTPS_ENABLED=true` and its own files in
  `FREYA_HTTPS_KEY` / `FREYA_HTTPS_CERT` has to set
  `FREYA_HTTPS_CERT_SOURCE=custom`, or it does not start. Nothing changes for a
  server that runs over plain HTTP.
- The key and the certificate are checked on start: a key that does not belong
  to the certificate stops the server with a message, instead of failing at the
  first connection.

Updating:

- Run `npm install`: `acme-client` is a new dependency.
- No data has to be migrated.
- New settings, all with a default except the first: `FREYA_HTTPS_DOMAINS`
  (required for Let's Encrypt), `FREYA_HTTPS_CERT_SOURCE`, `FREYA_ACME_EMAIL`,
  `FREYA_ACME_DIRECTORY`, `FREYA_ACME_HTTP_PORT`, `FREYA_ACME_FOLDER` and
  `FREYA_HTTPS_KEY_PASSPHRASE`.
- The keys are kept under `sslcert/`, which is now in `.gitignore`.

### 2.3.0

New in this release:

- **Standalone records**: `/api/records`, for records that belong to no zone.
- **Blocking**: `/api/blocking`, with block lists that are downloaded from a
  URL and refreshed on a schedule, block and allow rules for single domains, a
  switch for all blocking, and a check of a domain.
- **Monitoring**: `/api/monitoring`, where the name server records the queries
  it answered, and where the queries, the clients and the hourly metrics are
  read.
- **Export and import**: `/api/backup/export` and `/api/backup/import`, to
  move the zones, records, blocking and users to another system.
- **Swagger UI** at `/api/docs`, and the OpenAPI description at
  `/api/docs/openapi.json`.

Changed, and worth checking before updating:

- Every endpoint requires signing in, except `POST /api/auth/login`.
  **`GET /api/` now needs a token as well**, and a path that does not exist
  answers 401 instead of 404 to a request without one. A health check that
  calls `GET /api/` without a token has to be changed.
- A CNAME record is now refused when its name has records anywhere, not only in
  the same zone.
- The `zone` of a record can be `null`: a name server that reads the `records`
  collection must expect the standalone records. The example in
  [Serving the zones with njord-ns-server](#serving-the-zones-with-njord-ns-server)
  shows how.

Updating:

- Run `npm install`: `swagger-ui-express` is a new dependency.
- No data has to be migrated. The new collections and their indexes are created
  on the first start, and the existing records keep their zone.
- New settings, all with a default: `FREYA_BLOCKLIST_REFRESH_CRON`,
  `FREYA_BLOCKLIST_MAX_SIZE_MB`, `FREYA_DOCS_ENABLED`,
  `FREYA_MONITORING_ROLES`, `FREYA_QUERY_LOG_RETENTION_DAYS`,
  `FREYA_METRICS_RETENTION_DAYS` and `FREYA_IMPORT_MAX_SIZE_MB`.
- The blocking and the monitoring store what the name server needs and
  reports; njord-ns-server has to be taught to use them. See
  [Blocking](#blocking) and [Monitoring](#monitoring).

### 2.2.0

- Zones: `/api/zones`, with the SOA record of the zone and a serial that is
  raised on every change.
- Records: `/api/zones/:zoneId/records`, for A, AAAA, CNAME, MX, NS, PTR, SRV
  and TXT records, validated with njord-ns-server 2.1.0.
- `FREYA_DNS_WRITE_ROLES` chooses the roles that may change zones and records.
- New dependency: `njord-ns-server`, installed from GitHub. Run `npm install`
  after updating.

Nothing changes for the existing endpoints, and no data has to be migrated: the
two new collections and their indexes are created on the first start.

### 2.0.0

- All packages updated; rebuilt on Express 5 and Mongoose 9.
- User management and token authentication.

## License

MIT
