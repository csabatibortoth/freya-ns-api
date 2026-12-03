// AES-24: the block list download refuses the own network, too many redirects, slow servers and big lists.
// Every server here is local; a test that needs a "public" name gives the download its own resolver.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const zlib = require('node:zlib');

const { safeDownload, addressAllowed, parseNetworks, addressForLog } = require('../services/blockingService/safeDownload');

const LOOPBACK = '127.0.0.0/8';

function serve(handler) {
    return new Promise((resolve) => {
        const seen = [];
        const server = http.createServer((req, res) => { seen.push({ url: req.url, host: req.headers.host, auth: req.headers.authorization }); handler(req, res); });
        server.listen(0, '127.0.0.1', () => resolve({ server, seen, port: server.address().port, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) }));
    });
}

// A resolver that answers every name with the given addresses
const resolverOf = (...addresses) => (name, options, callback) => callback(null, addresses.map((address) => ({ address, family: address.includes(':') ? 6 : 4 })));

test('addresses: private, loopback, link-local, metadata, reserved, multicast and their IPv6 forms are not public', () => {
    for (const address of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.2.5', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1',
        '255.255.255.255', '198.18.0.1', '::1', '::', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', 'fe80::1', 'fd00::1',
        'ff02::1', '64:ff9b::a00:1', '2002:a00:1::', '2001:db8::1', '2001::1', 'fec0::1', '4000::1', 'not an address']) {
        assert.equal(addressAllowed(address, null), false, address);
    }
    for (const address of ['1.1.1.1', '93.184.216.34', '2606:4700:4700::1111', '::ffff:1.1.1.1']) assert.equal(addressAllowed(address, null), true, address);
});

test('addresses: an allowed network opens only itself; a wrong network is refused with its text', () => {
    const allowed = parseNetworks('192.168.2.0/24, fd00::/8');
    assert.equal(addressAllowed('192.168.2.10', allowed), true);
    assert.equal(addressAllowed('192.168.3.10', allowed), false);
    assert.equal(addressAllowed('fd00::5', allowed), true);
    assert.equal(addressAllowed('127.0.0.1', allowed), false);
    assert.throws(() => parseNetworks('192.168.2.0'), /192\.168\.2\.0/);
    assert.throws(() => parseNetworks('300.1.1.1/8'), /300/);
    assert.equal(parseNetworks('').count, 0);
});

test('a list on the own machine is refused unless its network is allowed; then it is downloaded with Host kept', async () => {
    const site = await serve((req, res) => res.end('0.0.0.0 ads.example\n'));
    try {
        await assert.rejects(safeDownload(`http://127.0.0.1:${site.port}/hosts`, { maxMb: 1 }), /not a public address/);
        await assert.rejects(safeDownload(`http://localhost:${site.port}/hosts`, { maxMb: 1 }), /not a public address/);
        assert.equal(site.seen.length, 0, 'no request reached the server');
        const text = await safeDownload(`http://lists.test:${site.port}/hosts`, { maxMb: 1, allowNetworks: LOOPBACK, resolve: resolverOf('127.0.0.1') });
        assert.equal(text, '0.0.0.0 ads.example\n');
        assert.equal(site.seen[0].host, `lists.test:${site.port}`, 'the name is kept in Host');
    } finally { await site.close(); }
});

test('the IPv6 and IPv4-mapped forms of the own machine and the metadata address are refused', async () => {
    for (const address of ['http://[::1]/x', 'http://[::ffff:127.0.0.1]/x', 'http://[::ffff:a9fe:a9fe]/x', 'http://169.254.169.254/latest/meta-data/', 'http://0.0.0.0/x', 'http://2130706433/x']) {
        await assert.rejects(safeDownload(address, { maxMb: 1 }), /not a public address/, address);
    }
});

test('a name with one public and one private address is refused (mixed DNS answer)', async () => {
    await assert.rejects(safeDownload('http://mixed.test/hosts', { maxMb: 1, resolve: resolverOf('1.1.1.1', '10.0.0.1') }), /10\.0\.0\.1/);
    await assert.rejects(safeDownload('http://mixed6.test/hosts', { maxMb: 1, resolve: resolverOf('2606:4700:4700::1111', 'fd00::1') }), /fd00::1/);
});

test('the socket connects to the address that was checked: a resolver that changes its answer is asked once per connection', async () => {
    const site = await serve((req, res) => (req.url === '/start' ? res.writeHead(302, { location: '/hosts' }).end() : res.end('0.0.0.0 a.example\n')));
    try {
        let calls = 0;
        // the first answer is allowed; the second (a "rebinding") is not
        const resolve = (name, options, callback) => { calls += 1; callback(null, [{ address: calls === 1 ? '127.0.0.1' : '10.0.0.7', family: 4 }]); };
        await assert.rejects(safeDownload(`http://rebind.test:${site.port}/start`, { maxMb: 1, allowNetworks: '127.0.0.1/32', resolve }), /10\.0\.0\.7/);
        assert.equal(calls, 2, 'one lookup for each connection');
        assert.deepEqual(site.seen.map((entry) => entry.url), ['/start'], 'the second request was never sent');
    } finally { await site.close(); }
});

test('redirects: at most 3, each one checked again, into the own network is refused, to another protocol is refused', async () => {
    const other = await serve((req, res) => res.end('inside\n'));
    const site = await serve((req, res) => {
        const hop = Number(new URL(req.url, 'http://x').searchParams.get('hop') ?? 0);
        if (req.url.startsWith('/chain')) return res.writeHead(301, { location: hop >= 4 ? '/done' : `/chain?hop=${hop + 1}` }).end();
        if (req.url === '/inside') return res.writeHead(307, { location: `http://127.0.0.2:${other.port}/` }).end();
        if (req.url === '/file') return res.writeHead(302, { location: 'file:///etc/passwd' }).end();
        if (req.url === '/creds') return res.writeHead(302, { location: `http://user:secret@lists.test:${site.port}/done` }).end();
        return res.end('0.0.0.0 ok.example\n');
    });
    try {
        const options = { maxMb: 1, allowNetworks: '127.0.0.1/32', resolve: resolverOf('127.0.0.1') };
        await assert.rejects(safeDownload(`http://lists.test:${site.port}/chain?hop=0`, options), /more than 3 times/);
        assert.equal(await safeDownload(`http://lists.test:${site.port}/chain?hop=2`, options), '0.0.0.0 ok.example\n', 'three redirects are fine');
        await assert.rejects(safeDownload(`http://lists.test:${site.port}/inside`, options), /127\.0\.0\.2/);
        assert.equal(other.seen.length, 0, 'the redirect into the own network was not followed');
        await assert.rejects(safeDownload(`http://lists.test:${site.port}/file`, options), /Only http and https/);
        await assert.rejects(safeDownload(`http://lists.test:${site.port}/creds`, options), /user name or password/);
        await assert.rejects(safeDownload(`http://user:secret@lists.test:${site.port}/done`, options), /user name or password/);
        assert.ok(site.seen.every((entry) => !entry.auth), 'no Authorization header was ever sent');
    } finally { await site.close(); await other.close(); }
});

test('size: a declared length, a streamed body and a gzip that unpacks beyond the limit are all refused', async () => {
    const big = Buffer.alloc(2 * 1024 * 1024, 'a');
    const site = await serve((req, res) => {
        if (req.url === '/declared') return res.writeHead(200, { 'content-length': String(big.length) }).end(big);
        if (req.url === '/streamed') { res.writeHead(200); res.write(big); return res.end(); }
        if (req.url === '/bomb') return res.writeHead(200, { 'content-encoding': 'gzip' }).end(zlib.gzipSync(big));
        if (req.url === '/small-gzip') return res.writeHead(200, { 'content-encoding': 'gzip' }).end(zlib.gzipSync('0.0.0.0 z.example\n'));
        if (req.url === '/odd') return res.writeHead(200, { 'content-encoding': 'compress' }).end('x');
        return res.end();
    });
    try {
        const options = { maxMb: 1, allowNetworks: LOOPBACK, resolve: resolverOf('127.0.0.1') };
        for (const path of ['/declared', '/streamed', '/bomb']) await assert.rejects(safeDownload(`http://lists.test:${site.port}${path}`, options), /larger than 1 MB/, path);
        assert.equal(await safeDownload(`http://lists.test:${site.port}/small-gzip`, options), '0.0.0.0 z.example\n');
        await assert.rejects(safeDownload(`http://lists.test:${site.port}/odd`, options), /not supported/);
    } finally { await site.close(); }
});

test('time: a server that does not finish within the deadline is left with a clear message; an error status is reported', async () => {
    const site = await serve((req, res) => { if (req.url === '/slow') { res.writeHead(200); res.write('0.0.0.0 '); return; } res.writeHead(404).end(); });
    try {
        const options = { maxMb: 1, allowNetworks: LOOPBACK, resolve: resolverOf('127.0.0.1') };
        await assert.rejects(safeDownload(`http://lists.test:${site.port}/slow`, { ...options, timeoutMs: 300 }), /longer than 0\.3 seconds/);
        await assert.rejects(safeDownload(`http://lists.test:${site.port}/missing`, options), /status 404/);
    } finally { await site.close(); }
});

test('a wrong FREYA_BLOCKLIST_ALLOW_NETWORKS says which setting is wrong; the log shows only the scheme and the host', async () => {
    await assert.rejects(safeDownload('http://lists.test/hosts', { maxMb: 1, allowNetworks: 'lan' }), /FREYA_BLOCKLIST_ALLOW_NETWORKS/);
    assert.equal(addressForLog('https://u:p@lists.example/hosts?token=abc'), 'https://lists.example/…');
    assert.equal(addressForLog('https://lists.example/dl/s3cr3t-token/hosts.txt#x'), 'https://lists.example/…', 'no part of the path');
    assert.equal(addressForLog('https://lists.example:8443/'), 'https://lists.example:8443');
});
