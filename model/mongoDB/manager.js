const mongoose = require('mongoose');
const config = require('../../config/config');

function buildUri() {
    if (config.modelServerUri) return config.modelServerUri;

    const credentials = config.modelServerUser
        ? `${encodeURIComponent(config.modelServerUser)}:${encodeURIComponent(config.modelServerPwd)}@`
        : '';
    return `mongodb://${credentials}${config.modelServerAddress}:${config.modelServerPort}/${config.modelServerDataBase}`;
}

async function connectToDB(uri = buildUri()) {
    // Fail fast instead of buffering queries while the server is unreachable.
    await mongoose.connect(uri, { serverSelectionTimeoutMS: 5000 });
    // Unique indexes must exist before the first write relies on them.
    await Promise.all(Object.values(mongoose.models).map((model) => model.init()));
    return mongoose.connection;
}

function disconnectFromDB() {
    return mongoose.disconnect();
}

module.exports = {
    connectToDB,
    disconnectFromDB,
    User: require('./userModel'),
    Zone: require('./zoneModel'),
    Record: require('./recordModel'),
    AcmeDnsAccount: require('./acmeDnsAccountModel'),
    BlockList: require('./blockListModel'),
    BlockEntry: require('./blockEntryModel'),
    BlockRule: require('./blockRuleModel'),
    BlockSettings: require('./blockSettingsModel'),
    QueryLog: require('./queryLogModel'),
    Client: require('./clientModel'),
    Metric: require('./metricModel'),
    AuditEvent: require('./auditEventModel'),
    AuditCounter: require('./auditCounterModel'),
    AuthGuard: require('./authGuardModel'),
    ApiToken: require('./apiTokenModel'),
    AuthChallenge: require('./authChallengeModel'),
};
