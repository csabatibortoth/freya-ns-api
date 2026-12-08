const express = require('express');

const config = require('../config/config');
const { authenticate, requireRole } = require('../services/authService/authService');
const { audited } = require('../services/auditService/auditService');
const acmeDns = require('../services/acmeDnsService/acmeDnsService');
const HttpError = require('../services/httpError');

// Mounted before the sign-in of the API: /update has credentials of its own (X-Api-User, X-Api-Key), the rest is for admins.
const router = express.Router();
const admin = [authenticate, requireRole('admin')];

router.use((req, res, next) => next(acmeDns.enabled() ? undefined : new HttpError(404, 'Not found')));

// the marks (authorizes) are what the route inventory test looks for
const open = (req, res, next) => next();
open.authorizes = ['everybody: says only that the endpoint is there'];
// Where the key of a credential travels: in an update, and in the answer that makes it.
// req.secure: TLS of this server, or of a proxy of FREYA_TRUSTED_PROXIES
const encrypted = (req, res, next) => {
    if (!req.secure && !config.acmeDnsAllowHttp) throw new HttpError(403, 'HTTPS is needed: the key would travel unencrypted (FREYA_ACMEDNS_ALLOW_HTTP=true allows it)');
    next();
};
const credential = async (req, res, next) => {
    req.acmeAccount = await acmeDns.accountOf({ username: req.get('x-api-user'), key: req.get('x-api-key'), ip: req.ip });
    next();
};
credential.authorizes = ['a credential of this endpoint'];

router.get('/health', open, (req, res) => res.status(200).end());

router.post('/update', encrypted, credential, async (req, res) => {
    const { subdomain, txt } = req.body ?? {};
    res.json(await acmeDns.update(req.acmeAccount, { ip: req.ip, subdomain, txt }));
});

router.post('/register', authenticate, audited('acmedns.register', { kind: 'acmedns' }), requireRole('admin'), encrypted, async (req, res) => {
    res.status(201).json(await acmeDns.register(req.body ?? {}, req.user));
});

router.get('/accounts', ...admin, async (req, res) => {
    res.json({ items: await acmeDns.list() });
});

router.delete('/accounts/:id', authenticate, audited('acmedns.delete', { kind: 'acmedns', param: 'id' }), requireRole('admin'), async (req, res) => {
    await acmeDns.remove(req.params.id);
    res.status(204).end();
});

module.exports = router;
