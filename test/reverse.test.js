// AES-39: the names of reverse zones and PTR records (pure functions, no database).
const test = require('node:test');
const assert = require('node:assert/strict');

const { ptrName, zoneNameForCidr, addressOfPtrName, candidateZones } = require('../services/dnsService/reverse');

const fails = (fn, field, pattern) => assert.throws(fn, (err) => err.status === 400 && pattern.test(err.details[field]), `${field} ${pattern}`);

test('the reverse zone of an IPv4 network at the label borders', () => {
    assert.equal(zoneNameForCidr('192.168.1.0/24'), '1.168.192.in-addr.arpa');
    assert.equal(zoneNameForCidr('10.1.0.0/16'), '1.10.in-addr.arpa');
    assert.equal(zoneNameForCidr('10.0.0.0/8'), '10.in-addr.arpa');
    assert.equal(zoneNameForCidr(' 172.16.5.0/24 '), '5.16.172.in-addr.arpa');
});

test('IPv4 prefixes between the borders, host bits and bad input are refused with a reason', () => {
    fails(() => zoneNameForCidr('192.168.1.0/26'), 'cidr', /\/8, \/16 or \/24/);
    fails(() => zoneNameForCidr('192.168.1.0/32'), 'cidr', /\/8, \/16 or \/24/);
    fails(() => zoneNameForCidr('0.0.0.0/0'), 'cidr', /\/8, \/16 or \/24/);
    fails(() => zoneNameForCidr('192.168.1.5/24'), 'cidr', /host bits set; the network is 192\.168\.1\.0\/24/);
    fails(() => zoneNameForCidr('192.168.0.0/8'), 'cidr', /host bits set; the network is 192\.0\.0\.0\/8/);
    fails(() => zoneNameForCidr('192.168.1.0'), 'cidr', /expected/);
    fails(() => zoneNameForCidr('192.168.1.0/24/1'), 'cidr', /prefix length/);
    fails(() => zoneNameForCidr('192.168.1.0/x'), 'cidr', /prefix length/);
    fails(() => zoneNameForCidr('300.1.1.0/24'), 'cidr', /not an IPv4 or IPv6/);
    fails(() => zoneNameForCidr(undefined), 'cidr', /expected/);
});

test('the reverse zone of an IPv6 network, a hex digit per label', () => {
    assert.equal(zoneNameForCidr('2001:db8::/32'), '8.b.d.0.1.0.0.2.ip6.arpa');
    assert.equal(zoneNameForCidr('2001:DB8:1::/48'), '1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa');
    assert.equal(zoneNameForCidr('fd00::/8'), 'd.f.ip6.arpa');
    assert.equal(zoneNameForCidr('2001:db8:0:0:0:0:0:0/32'), '8.b.d.0.1.0.0.2.ip6.arpa');
    fails(() => zoneNameForCidr('2001:db8::/33'), 'cidr', /multiple of 4/);
    fails(() => zoneNameForCidr('2001:db8::/0'), 'cidr', /multiple of 4/);
    fails(() => zoneNameForCidr('2001:db8::/128'), 'cidr', /multiple of 4/);
    fails(() => zoneNameForCidr('2001:db8::1/32'), 'cidr', /host bits set/);
    fails(() => zoneNameForCidr('::ffff:1.2.3.4/96'), 'cidr', /not an IPv4 or IPv6/);
    fails(() => zoneNameForCidr('fe80::1%eth0/64'), 'cidr', /not an IPv4 or IPv6/);
});

test('the name of a PTR record', () => {
    assert.equal(ptrName('192.168.1.10'), '10.1.168.192.in-addr.arpa');
    assert.equal(ptrName('2001:db8::1'), '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa');
    assert.equal(ptrName('2001:DB8::1'), ptrName('2001:db8:0:0:0:0:0:1'));
    assert.equal(ptrName('::1'), `1.${'0.'.repeat(31)}ip6.arpa`);
    assert.equal(ptrName('::'), `${'0.'.repeat(32)}ip6.arpa`);
    fails(() => ptrName('host.example.com'), 'address', /not an IPv4 or IPv6/);
    fails(() => ptrName('1.2.3'), 'address', /not an IPv4 or IPv6/);
    fails(() => ptrName(5), 'address', /expected/);
});

test('a PTR name and its address are the same thing, in both directions', () => {
    for (const ip of ['192.168.1.10', '10.0.0.1', '255.255.255.255']) assert.equal(addressOfPtrName(ptrName(ip)), ip);
    assert.equal(addressOfPtrName(ptrName('2001:db8::1')), '2001:0db8:0000:0000:0000:0000:0000:0001');
    for (const name of ['1.168.192.in-addr.arpa', '300.1.1.10.in-addr.arpa', '010.1.1.1.in-addr.arpa', 'host.example.com', '1.0.ip6.arpa', undefined]) {
        assert.equal(addressOfPtrName(name), null, String(name));
    }
});

test('the zones that can hold a PTR record, the most specific first', () => {
    assert.deepEqual(candidateZones('192.168.1.10'), ['1.168.192.in-addr.arpa', '168.192.in-addr.arpa', '192.in-addr.arpa']);
    const v6 = candidateZones('2001:db8::1');
    assert.equal(v6.length, 31);
    assert.equal(v6.at(-1), '2.ip6.arpa');
    assert.ok(v6.includes('8.b.d.0.1.0.0.2.ip6.arpa'));
    assert.equal(v6[0].split('.').length, 31 + 2);
});
