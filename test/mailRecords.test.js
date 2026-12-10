// The checks of SPF, DMARC and DKIM values (AES-41): no database.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const mail = require('../services/dnsService/mailRecords');

const codes = (problems) => problems.map((item) => item.code).sort();
const spfCodes = (value) => codes(mail.parseSpf(value).problems);
const dmarcCodes = (value) => codes(mail.parseDmarc(value).problems);
const dkimCodes = (value) => codes(mail.parseDkim(value).problems);
const rsaKey = (bits) => crypto.generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

test('kinds: by the start of the value; DKIM also by its name', () => {
    assert.equal(mail.kindOf('v=spf1 -all'), 'spf');
    assert.equal(mail.kindOf('V=SPF1 mx -all'), 'spf');
    assert.equal(mail.kindOf('v=spf10 -all'), null);
    assert.equal(mail.kindOf('v=DMARC1; p=none'), 'dmarc');
    assert.equal(mail.kindOf('v=DKIM1; p=abc'), 'dkim');
    assert.equal(mail.kindOf('k=rsa; p=abc', 'sel._domainkey.example.com'), 'dkim');
    assert.equal(mail.kindOf('google-site-verification=abc', 'example.com'), null);
});

test('SPF: good records have no problems', () => {
    for (const value of [
        'v=spf1 -all',
        'v=spf1 mx a ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.net ~all',
        'v=spf1 a:mail.example.com/24//64 mx/28 -all',
        'v=spf1 redirect=_spf.example.com',
        'v=spf1 exists:%{i}._spf.%{d} -all',
        'v=spf1 mx -all exp=explain.example.com',
    ]) assert.deepEqual(spfCodes(value), [], value);
});

test('SPF: syntax errors', () => {
    assert.deepEqual(spfCodes('v=spf1 ip4:192.0.2.300 -all'), ['spf-syntax']);
    assert.deepEqual(spfCodes('v=spf1 ip4:192.0.2.0/33 -all'), ['spf-syntax']);
    assert.deepEqual(spfCodes('v=spf1 ip6:192.0.2.1 -all'), ['spf-syntax']);
    assert.deepEqual(spfCodes('v=spf1 include -all'), ['spf-syntax']);
    assert.deepEqual(spfCodes('v=spf1 mxx -all'), ['spf-syntax']);
    assert.deepEqual(spfCodes('v=spf1 a/33 -all'), ['spf-syntax']);
    assert.deepEqual(spfCodes('v=spf1 redirect=a.example redirect=b.example'), ['spf-syntax']);
    assert.deepEqual(spfCodes('v=spf1 -all/24'), ['spf-syntax']);
});

test('SPF: the all policy and the order', () => {
    assert.deepEqual(spfCodes('v=spf1 mx +all'), ['spf-all-pass']);
    assert.deepEqual(spfCodes('v=spf1 mx all'), ['spf-all-pass']);
    assert.deepEqual(spfCodes('v=spf1 mx ?all'), ['spf-all-neutral']);
    assert.deepEqual(spfCodes('v=spf1 mx'), ['spf-no-all']);
    assert.deepEqual(spfCodes('v=spf1 -all mx'), ['spf-after-all']);
    assert.deepEqual(spfCodes('v=spf1 mx -all redirect=x.example'), ['spf-redirect-ignored']);
    assert.deepEqual(spfCodes('v=spf1 ptr -all'), ['spf-ptr']);
});

test('SPF: lookups are counted, with the included domains served here', async () => {
    assert.equal(mail.parseSpf('v=spf1 a mx ptr exists:x.example include:a.example redirect=b.example ip4:192.0.2.1 exp=e.example').lookups, 6);
    const here = {
        'a.example': 'v=spf1 include:b.example include:c.example mx -all', // 3
        'b.example': 'v=spf1 a mx -all', // 2
        'c.example': 'v=spf1 ip4:192.0.2.0/24 -all', // 0
        'twice.example': 'v=spf1 include:b.example include:b.example -all', // 2 + 2 + 2: counted each time, as receivers do
        'loop.example': 'v=spf1 mx include:loop.example -all', // runs into the limit
        'none.example': null, // served here, no SPF
    };
    let asked = 0;
    const spfOf = async (domain) => { asked += 1; return here[domain]; };
    assert.deepEqual(await mail.countLookups('v=spf1 include:a.example -all', spfOf), { lookups: 6, exact: true, missing: [] });
    assert.deepEqual(await mail.countLookups('v=spf1 include:twice.example -all', spfOf), { lookups: 7, exact: true, missing: [] });
    asked = 0;
    const loop = await mail.countLookups('v=spf1 include:loop.example -all', spfOf);
    assert.deepEqual([loop.lookups > 10, loop.exact], [true, false], 'over the limit: a lower bound');
    assert.ok(asked <= 11, `the walk stops at the limit (${asked} asked)`);
    assert.deepEqual(await mail.countLookups('v=spf1 include:%{d}._spf.a.example -all', spfOf), { lookups: 1, exact: false, missing: [] }, 'a macro: not exact');
    assert.deepEqual(await mail.countLookups('v=spf1 redirect=%{d}.x.example', spfOf), { lookups: 1, exact: false, missing: [] });
    assert.deepEqual(await mail.countLookups('v=spf1 include:outside.example mx -all', spfOf), { lookups: 2, exact: false, missing: [] });
    assert.deepEqual(await mail.countLookups('v=spf1 include:none.example -all', spfOf), { lookups: 1, exact: true, missing: ['none.example'] });
    const eleven = `v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:s${i}.outside.example`).join(' ')} -all`;
    const result = await mail.countLookups(eleven, spfOf);
    assert.deepEqual(codes(mail.lookupProblems(result)), ['spf-lookups']);
    assert.match(mail.lookupProblems(result)[0].message, /at least 11/);
    assert.deepEqual(codes(mail.lookupProblems({ lookups: 10, exact: true, missing: [] })), []);
    assert.deepEqual(codes(mail.lookupProblems({ lookups: 1, exact: true, missing: ['none.example'] })), ['spf-include-none']);
});

test('DMARC', () => {
    assert.deepEqual(dmarcCodes('v=DMARC1; p=none'), []);
    assert.deepEqual(dmarcCodes('v=DMARC1; p=reject; sp=quarantine; pct=50; adkim=s; aspf=r; fo=1:d; rua=mailto:dmarc@example.com,mailto:x@example.net!10m; ri=86400'), []);
    assert.deepEqual(dmarcCodes('v=DMARC1'), ['dmarc-syntax']);
    assert.deepEqual(dmarcCodes('p=none; v=DMARC1'), ['dmarc-syntax']);
    assert.deepEqual(dmarcCodes('v=DMARC1; p=block'), ['dmarc-syntax']);
    assert.deepEqual(dmarcCodes('v=DMARC1; p=none; pct=200'), ['dmarc-syntax']);
    assert.deepEqual(dmarcCodes('v=DMARC1; p=none; rua=dmarc@example.com'), ['dmarc-syntax']);
    assert.deepEqual(dmarcCodes('v=DMARC1; p=none; p=reject'), ['dmarc-syntax']);
    assert.deepEqual(dmarcCodes('v=DMARC1; p=none; rue=mailto:a@example.com'), ['dmarc-unknown-tag']);
    assert.deepEqual(dmarcCodes('v=DMARC1; p=reject; pct=0'), ['dmarc-pct-zero']);
});

test('DKIM: keys, their size and their place', () => {
    assert.deepEqual(dkimCodes(`v=DKIM1; k=rsa; p=${rsaKey(2048)}`), []);
    assert.deepEqual(dkimCodes(`v=DKIM1; k=rsa; p=${rsaKey(1024)}`), ['dkim-weak-key']);
    assert.deepEqual(dkimCodes(`v=DKIM1; k=rsa; p=${rsaKey(512)}`), ['dkim-syntax']);
    assert.deepEqual(dkimCodes(`v=DKIM1; p=${rsaKey(2048).replace(/(.{60})/g, '$1 ')}`), [], 'spaces in the key are allowed');
    assert.deepEqual(dkimCodes('v=DKIM1; p='), ['dkim-revoked']);
    assert.deepEqual(dkimCodes('v=DKIM1; p=not*base64'), ['dkim-syntax']);
    assert.deepEqual(dkimCodes('v=DKIM1; p=QUJD'), ['dkim-syntax'], 'base64, but no key');
    assert.deepEqual(dkimCodes('v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='), []);
    assert.deepEqual(dkimCodes('v=DKIM1; k=ed25519; p=QUJD'), ['dkim-syntax']);
    assert.deepEqual(dkimCodes('v=DKIM1; k=dsa; p=QUJD'), ['dkim-syntax']);
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    assert.deepEqual(dkimCodes(`v=DKIM1; k=rsa; p=${ec}`), ['dkim-syntax'], 'a public key of another algorithm is not RSA');
    assert.match(mail.parseDkim(`v=DKIM1; p=${ec}`).problems[0].message, /an ec key, k= says rsa/);
    assert.deepEqual(dkimCodes('k=rsa; v=DKIM1; p='), ['dkim-revoked', 'dkim-syntax']);
    assert.deepEqual(dkimCodes(`v=DKIM1; t=y; p=${rsaKey(2048)}`), ['dkim-testing']);
    assert.equal(mail.parseDkim(`p=${rsaKey(2048)}`).bits, 2048);
});

test('the place of DMARC and DKIM records', () => {
    assert.deepEqual(codes(mail.checkValue('_dmarc.example.com', 'v=DMARC1; p=none').problems), []);
    assert.deepEqual(codes(mail.checkValue('example.com', 'v=DMARC1; p=none').problems), ['dmarc-misplaced']);
    assert.deepEqual(codes(mail.checkValue('mail._domainkey.example.com', 'v=DKIM1; p=').problems), ['dkim-revoked']);
    assert.deepEqual(codes(mail.checkValue('example.com', 'v=DKIM1; p=').problems), ['dkim-misplaced', 'dkim-revoked']);
    assert.deepEqual(mail.checkValue('example.com', 'hello'), { kind: null, problems: [] });
});
