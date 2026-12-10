const express = require('express');

const { requireRole } = require('../services/authService/authService');
const { audited } = require('../services/auditService/auditService');
const dynDns = require('../services/dynDnsService/dynDnsService');
const HttpError = require('../services/httpError');

// Dynamic DNS (AES-38a). Both routers answer 404 while it is off (FREYA_DYNDNS_ENABLED), except the status: a user
// interface asks it on every zone page, and learns "off" from { enabled: false } rather than from a failed request.
const off = (req, res, next) => next(dynDns.enabled() ? undefined : new HttpError(404, 'Not found'));

// /api/dyndns: the credentials, for admins only (mounted after the sign-in of the API)
const admin = express.Router();

admin.get('/status', requireRole('admin'), async (req, res) => {
    res.json(dynDns.enabled() ? await dynDns.status() : { enabled: false, ready: false, reason: 'Dynamic DNS is off (FREYA_DYNDNS_ENABLED)' });
});

admin.use(off);

admin.get('/credentials', requireRole('admin'), async (req, res) => {
    res.json({ items: await dynDns.list({ zone: req.query.zone }) });
});

// the key is in this answer, once: never stored by a cache
admin.post('/credentials', audited('dyndns.create', { kind: 'dyndns' }), requireRole('admin'), async (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.status(201).json(await dynDns.create(req.body ?? {}, req.user));
});

admin.delete('/credentials/:id', audited('dyndns.revoke', { kind: 'dyndns', param: 'id' }), requireRole('admin'), async (req, res) => {
    res.locals.auditTarget = await dynDns.remove(req.params.id);
    res.status(204).end();
});

// /nic/update: the dyndns2 update, with a credential of its own (HTTP Basic). Mounted before everything else, at the
// root of the server, where the clients look for it. HTTPS only (req.secure: TLS of this server, or of a proxy of
// FREYA_TRUSTED_PROXIES), and there is no setting for plain HTTP: the key would travel unencrypted.
const nic = express.Router();
nic.use(off);
nic.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.type('text/plain');
    next();
});

const credential = (req, res, next) => next();
credential.authorizes = ['a dynamic DNS credential (HTTP Basic), checked by dynDnsService.update'];

nic.get('/update', credential, async (req, res) => {
    if (!req.secure) return res.status(403).send('badauth HTTPS is needed');
    const answer = await dynDns.update({ authorization: req.get('authorization'), ip: req.ip, query: req.query });
    if (answer.challenge) res.set('WWW-Authenticate', 'Basic realm="dyndns", charset="UTF-8"');
    res.status(answer.status).send(answer.text);
});

module.exports = { admin, nic };
