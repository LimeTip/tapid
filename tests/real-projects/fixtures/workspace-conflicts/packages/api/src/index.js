'use strict';
const semver = require('semver');
const { chunk } = require('lodash');
module.exports = {
  semverMajor: () => Number(semver.valid('5.7.2').split('.')[0]),
  chunks: chunk([1, 2, 3, 4], 2),
};
