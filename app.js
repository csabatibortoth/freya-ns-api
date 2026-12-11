const express = require('express');
const helmet = require('helmet');
const morgan = require('morgan');

const config = require('./config/config');
const { authenticate } = require('./services/authService/authService');
const HttpError = require('./services/httpError');
const logService = require('./services/logService/logService');

// These take a body that is larger than the limit of the rest, and read it in their own route:
// after the token and the role are checked, so that nobody else can make the server parse it.
const READS_OWN_BODY = new Set(['/api/backup/import', '/api/zones/import', '/api/monitoring/queries']);

function createApp() {
    const app = express();
    app.disable('x-powered-by');
    // The client address (req.ip) is taken from X-Forwarded-For only when it comes from one of these proxies (AES-18).
    // Not set: the address of the connection; a parent application's setting is kept then.
    if (config.trustedProxies.length) app.set('trust proxy', config.trustedProxies);

    app.use(helmet());
    // The URL of a dynamic DNS update is not logged (AES-38): dynDnsService logs what was done, without credentials
    app.use(morgan(config.type === 'DEV' ? 'dev' : 'combined', { skip: (req) => req.path.toLowerCase().startsWith('/nic/') }));
    const parseJson = express.json({ limit: '100kb' });
    // and the CSV import of the records of a zone (AES-40): its path holds the id of the zone
    const readsOwnBody = (path) => READS_OWN_BODY.has(path) || /^\/api\/zones\/[^/]+\/records\/import$/.test(path);
    app.use((req, res, next) => (readsOwnBody(req.path.toLowerCase().replace(/\/$/, '')) ? next() : parseJson(req, res, next)));
    app.use(express.urlencoded({ extended: false, limit: '100kb' }));

    // dynamic DNS, dyndns2 (AES-38a): at the root, where its clients look for it; a credential of its own
    app.use('/nic', require('./routes/dynDnsRoutes').nic);

    const router = express.Router();
    if (config.docsEnabled) router.use('/docs', require('./routes/docsRoutes'));
    // Logging in is the only thing that can be done without a token; the rest of /auth checks it by itself.
    router.use('/auth', require('./routes/authRoutes'));

    // acme-dns compatible (AES-4): its clients sign in with a credential of their own
    router.use('/acme-dns', require('./routes/acmeDnsRoutes'));

    // Everything below this line requires signing in, including the paths that do not exist.
    router.use(authenticate);
    router.get('/', require('./services/authService/access').signedIn, (req, res) => {
        res.json({
            message: `Welcome to ${config.serverName} server by ${config.companyName}!`,
            version: config.version,
        });
    });
    router.use('/users', require('./routes/userRoutes'));
    router.use('/tokens', require('./routes/tokenRoutes'));
    router.use('/zones', require('./routes/zoneRoutes'));
    router.use('/records', require('./routes/recordRoutes'));
    router.use('/blocking', require('./routes/blockingRoutes'));
    router.use('/monitoring', require('./routes/monitoringRoutes'));
    router.use('/health-checks', require('./routes/healthCheckRoutes'));
    router.use('/backup', require('./routes/backupRoutes'));
    router.use('/certificate', require('./routes/certificateRoutes'));
    router.use('/audit', require('./routes/auditRoutes'));
    router.use('/dyndns', require('./routes/dynDnsRoutes').admin);
    app.use('/api', router);

    app.use((req, res, next) => next(new HttpError(404, 'Not found')));
    app.use(errorHandler);

    return app;
}

// Express 5 forwards rejected promises from async handlers here.
// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
    let status = err.status || err.statusCode || 500;
    let message = err.message;
    let details = err.details;

    if (err.name === 'ValidationError' && err.errors) {
        status = 400;
        message = 'Validation failed';
        details = Object.fromEntries(Object.entries(err.errors).map(([field, e]) => [field, e.message]));
    } else if (err.code === 11000) {
        status = 409;
        message = `Already in use: ${Object.keys(err.keyPattern || {}).join(', ') || 'value'}`;
    }

    if (status >= 500) {
        logService.addErrorLogErrorEntry(`${req.method} ${req.originalUrl} - `, err.stack || err);
        if (config.type === 'DEV') console.error(err);
        // an error marked `expose` was made for the client (503 when the audit can not be written, AES-22);
        // any other may carry internals
        if (!err.expose) {
            message = 'Internal server error';
            details = undefined;
        }
    }

    if (status === 429 && err.retryAfter) res.set('Retry-After', String(err.retryAfter));
    res.status(status).json({ error: message, details });
}

module.exports = { createApp };
