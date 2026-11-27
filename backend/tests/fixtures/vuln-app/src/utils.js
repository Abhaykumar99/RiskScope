// Reachability fixture: lodash imported here too (reachable via index.js).
const _ = require("lodash");
function clone(input) { return _.cloneDeep(input); }
module.exports = { clone };
