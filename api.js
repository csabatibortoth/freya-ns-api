/* Freya NS API v2.11.0 Server */

const config = require('./config/config');
const logService = require('./services/logService/logService');
const serverService = require('./services/serverService/serverService');
const userService = require('./services/userService/userService');
const blockListService = require('./services/blockingService/blockListService');
const monitoringService = require('./services/monitoringService/monitoringService');
const certificateService = require('./services/certificateService/certificateService');
const auditService = require('./services/auditService/auditService');
const { createApp } = require('./app');

function loadModelService() {
    switch (config.modelServerType) {
        case 'MNG':
        default:
            return require('./model/mongoDB/manager');
    }
}

async function main() {
    if (config.type !== 'DEV' && !config.secretIsPrivate) {
        throw new Error('Set FREYA_SECRET to a private value before running outside of DEV.');
    }

    if (!config.secretIsPrivate) {
        logService.addInfoLogBasicInfoEntry('FREYA_SECRET is not set - ', 'login tokens are signed with a random key: everybody signs in again after a restart');
    }

    const modelService = loadModelService();
    await modelService.connectToDB();
    await userService.prepareRoles();
    // two-factor sign-in: the key is checked before the first sign-in (AES-19)
    await require('./services/totpService/totpService').prepare();
    await userService.ensureDefaultAdmin();

    const server = await serverService.startServer(createApp());
    const schedules = [
        blockListService.startSchedule(),
        monitoringService.startSchedule(),
        certificateService.startSchedule(),
        auditService.startSchedule(),
        require('./services/recordScheduleService/recordScheduleService').startSchedule(),
        require('./services/healthCheckService/healthCheckService').startSchedule(),
    ].filter(Boolean);
    logService.serverStartedLog();

    let stopping = false;
    const shutDown = async (signal) => {
        if (stopping) return;
        stopping = true;
        logService.addInfoLogBasicInfoEntry('Server stopping - ', signal);
        await Promise.all(schedules.map((schedule) => schedule.stop()));
        await serverService.stopServer(server);
        await modelService.disconnectFromDB();
        process.exit(0);
    };
    process.on('SIGINT', shutDown);
    process.on('SIGTERM', shutDown);
}

main().catch((err) => {
    console.error('Server failed to start:', err.message);
    logService.addErrorLogErrorEntry('Server failed to start: ', err.stack || err);
    // Give the file logger a moment to flush before exiting.
    setTimeout(() => process.exit(1), 500);
});
