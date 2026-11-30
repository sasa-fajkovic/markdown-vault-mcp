const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { visible } = require("../sync/observer.cjs");

const rules = JSON.parse(fs.readFileSync(path.join(__dirname, "path_rules.json"), "utf8"));
for (const accepted of rules.accepted) assert.equal(visible(accepted), true, `observer refused ${JSON.stringify(accepted)}`);
for (const rejected of rules.rejected) assert.equal(visible(rejected), false, `observer accepted ${JSON.stringify(rejected)}`);
const longest = "a/".repeat((rules.observer_max_path_bytes - 1) / 2) + "b";
assert.equal(Buffer.byteLength(longest), rules.observer_max_path_bytes);
assert.equal(visible(longest), true, "observer refused a path of the longest allowed length");
assert.equal(visible(longest + "c"), false, "observer accepted a path one byte too long");
assert.equal(visible(null), false, "observer accepted a path that is not a string");
console.log(`Observer path rule agrees with ${rules.accepted.length} accepted and ${rules.rejected.length} rejected shared cases.`);
