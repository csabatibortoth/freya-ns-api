// AES-103: plain HTTP is served to this machine only, unless an address is set on purpose.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

// where the HTTP server of a freshly configured process listens
const boundTo = (value) => {
    const env = { ...process.env, FREYA_HTTP_PORT: '1', FREYA_LOGGING_ENABLED: 'false' };
    delete env.FREYA_HTTP_ADDRESS;
    if (value !== undefined) env.FREYA_HTTP_ADDRESS = value;
    const code = `const s = require('./services/serverService/serverService');
        s.startHTTPServer((q, r) => r.end(), 0).then((server) => { process.stdout.write('\\n' + server.address().address); server.close(); });`;
    return execFileSync(process.execPath, ['-e', code], { cwd: path.join(__dirname, '..'), env, encoding: 'utf8' }).trim().split('\n').pop();
};

test('by default only this machine reaches the HTTP listener', () => {
    assert.equal(boundTo(), '127.0.0.1');
    assert.equal(boundTo(''), '127.0.0.1', 'an empty variable opens nothing');
});

test('an address, or * for every one, is a choice', () => {
    assert.equal(boundTo('0.0.0.0'), '0.0.0.0');
    assert.ok(['::', '0.0.0.0'].includes(boundTo('*')));
});
