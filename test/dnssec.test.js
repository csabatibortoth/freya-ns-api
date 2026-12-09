// AES-34: the DNSSEC core against the values of the RFCs. The whole chain was also checked with delv.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const named = require('njord-ns-server');
const dnssec = require('../services/dnsService/dnssec');

test('key tag and DS of the example key of RFC 6605 6.1', () => {
    const rdata = Buffer.concat([Buffer.from([1, 1, 3, 13]), Buffer.from('GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==', 'base64')]);
    assert.equal(dnssec.keyTag(rdata), 55648);
    const digest = crypto.createHash('sha256').update(dnssec.wireName('example.net')).update(rdata).digest('hex');
    assert.equal(digest, 'b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17');
});

test('the canonical order of names of RFC 4034 6.1', () => {
    const order = ['example', 'a.example', 'yljkjljk.a.example', 'z.a.example', 'zabc.a.example', 'z.example', '*.z.example'];
    assert.deepEqual([...order].reverse().sort(dnssec.compareNames), order);
});

test('the type bitmap of the NSEC example of RFC 4034 4.3', () => {
    const data = dnssec.nsec('host.example.com', ['A', 'MX', 'RRSIG', 'NSEC', 'TYPE1234']);
    assert.equal(data.subarray(dnssec.wireName('host.example.com').length).toString('hex'), `0006400100000003041b${'0'.repeat(52)}20`);
});

test('a signature verifies with the public key, whatever the order and case of the records', () => {
    const key = dnssec.loadKey('example.test', dnssec.createKey());
    const rdatas = ['B.example.test', 'a.example.test'].map((target) => dnssec.rdataOf(new named.NSRecord(target)));
    const rrsig = dnssec.sign(key, { owner: '*.example.test', type: 'NS', ttl: 60, rdatas, inception: 1000, expiration: 2000 });
    assert.equal(rrsig[3], 2, 'the wildcard label is not counted');
    const head = rrsig.subarray(0, 18 + dnssec.wireName('example.test').length);
    const record = (rdata) => Buffer.concat([dnssec.wireName('*.example.test'), Buffer.from([0, 2, 0, 1, 0, 0, 0, 60, 0, rdata.length]), rdata]);
    const sorted = ['a.example.test', 'b.example.test'].map((target) => record(dnssec.wireName(target)));
    const publicKey = crypto.createPublicKey(key.privateKey);
    assert.ok(crypto.verify('sha256', Buffer.concat([head, ...sorted]), { key: publicKey, dsaEncoding: 'ieee-p1363' }, rrsig.subarray(head.length)));
});
