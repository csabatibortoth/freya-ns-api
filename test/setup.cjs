// Loaded before every test file (npm test: node --require ./test/setup.cjs): the logs of a test run go to the temp folder,
// never into the repository (AES-86). A test that sets FREYA_LOG_FOLDER or FREYA_LOGGING_ENABLED itself keeps its own.
const os = require('os');
const path = require('path');

if (process.env.FREYA_LOG_FOLDER === undefined) process.env.FREYA_LOG_FOLDER = path.join(os.tmpdir(), 'freya-ns-api-test-logs');
