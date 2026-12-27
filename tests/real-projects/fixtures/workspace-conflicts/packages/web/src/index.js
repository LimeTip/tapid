'use strict';
const semver = require('semver');
const api = require('@fixture/api');
const major = (s) => Number(String(s).split('.')[0]);
const own = major(require('semver/package.json').version);
const apis = api.semverMajor();
if (require.main === module) console.log(`TAPID_REAL_PROJECT_ACCEPTANCE_V1 web=${own} api=${apis}`);
module.exports = { own, apis, valid: semver.valid('6.3.1') };
