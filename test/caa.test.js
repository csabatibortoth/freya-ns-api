// AES-3: which CAA record restricts a name of the certificate, and when an existing one would stop the renewal.
const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluate } = require('../services/certificateService/caa');

const ACCOUNT = 'https://acme-v02.api.letsencrypt.org/acme/acct/42';
const zones = [{ _id: 'z1', name: 'example.test' }];
const caa = (name, value, tag = 'issue') => ({ zone: 'z1', name, type: 'CAA', data: { flags: 0, tag, value } });
const one = (domain, records = [], challenge = 'dns-01', accountUri = ACCOUNT) => evaluate({ domains: [domain], zones, records, accountUri, challenge })[0];

test('an open name gets a record for the name itself, not for the zone', () => {
    const entry = one('dns.example.test');
    assert.equal(entry.state, 'open');
    assert.deepEqual(entry.record, { name: 'dns.example.test', type: 'CAA', data: { flags: 0, tag: 'issue', value: `letsencrypt.org; accounturi=${ACCOUNT}; validationmethods=dns-01` } });
    assert.equal(entry.anyAccount.data.value, 'letsencrypt.org; validationmethods=dns-01');
    assert.equal(one('dns.example.test', [], 'http-01').record.data.value, `letsencrypt.org; accounturi=${ACCOUNT}`);
    assert.equal(one('*.example.test').record.data.tag, 'issuewild');
    assert.equal(one('*.example.test').record.name, 'example.test');
});

test('what holds for a name: itself, else the closest name above it', () => {
    const state = (records, domain = 'dns.example.test', challenge) => one(domain, records, challenge).state;
    assert.equal(state([caa('example.test', 'letsencrypt.org')]), 'restricted');
    assert.equal(state([caa('example.test', 'other-ca.test')]), 'blocked');
    assert.equal(state([caa('example.test', 'other-ca.test'), caa('dns.example.test', 'letsencrypt.org')]), 'restricted');
    assert.equal(state([caa('example.test', 'letsencrypt.org'), caa('example.test', 'other-ca.test')]), 'shared');
    assert.equal(state([caa('example.test', ';')]), 'blocked', 'nobody may issue');
    assert.equal(state([caa('example.test', 'mailto:a@example.test', 'iodef')]), 'open');
});

test('another account or another way of proving the name would stop the renewal', () => {
    assert.equal(one('dns.example.test', [caa('dns.example.test', `letsencrypt.org; accounturi=${ACCOUNT}9`)]).state, 'blocked');
    assert.equal(one('dns.example.test', [caa('dns.example.test', 'letsencrypt.org; validationmethods=dns-01')], 'http-01').state, 'blocked');
    assert.equal(one('dns.example.test', [caa('dns.example.test', 'letsencrypt.org; validationmethods=dns-01')], 'auto').state, 'blocked');
    assert.equal(one('*.example.test', [caa('example.test', 'letsencrypt.org; validationmethods=dns-01')], 'auto').state, 'restricted');
    assert.equal(one('*.example.test', [caa('example.test', 'letsencrypt.org'), caa('example.test', ';', 'issuewild')]).state, 'blocked');
});

test('a name elsewhere, or behind a CNAME, gets no record', () => {
    assert.equal(one('dns.elsewhere.test').state, 'outside');
    const entry = one('dns.example.test', [{ zone: 'z1', name: 'dns.example.test', type: 'CNAME', data: { target: 'x.test' } }]);
    assert.deepEqual([entry.state, entry.record], ['cname', null]);
});

test('without the address of the account a record that names one is not judged as fine', () => {
    const named = caa('dns.example.test', `letsencrypt.org; accounturi=${ACCOUNT}`);
    assert.equal(one('dns.example.test', [named], 'dns-01', null).state, 'unknown');
    assert.equal(one('dns.example.test', [named, caa('dns.example.test', 'letsencrypt.org')], 'dns-01', null).state, 'restricted');
    assert.equal(one('dns.example.test', [caa('dns.example.test', 'other-ca.test')], 'dns-01', null).state, 'blocked');
});

test('a record in a parent zone holds for a name of a child zone', () => {
    const both = [{ _id: 'p', name: 'example.test' }, { _id: 'c', name: 'sub.example.test' }];
    const records = [{ zone: 'p', name: 'example.test', type: 'CAA', data: { flags: 0, tag: 'issue', value: 'other-ca.test' } }];
    assert.equal(evaluate({ domains: ['host.sub.example.test'], zones: both, records, accountUri: ACCOUNT, challenge: 'dns-01' })[0].state, 'blocked');
});
