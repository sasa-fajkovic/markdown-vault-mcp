const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { visible } = require("../sync/observer.cjs");

const rules = JSON.parse(fs.readFileSync(path.join(__dirname, "path_rules.json"), "utf8"));
const repeats = rules.rejected_repeats.map(([text, times, tail]) => text.repeat(times) + tail);
const longest = bytes => "a/".repeat(Math.floor((bytes - 1) / 2)) + "b".repeat(bytes - 2 * Math.floor((bytes - 1) / 2));
for (const accepted of rules.accepted) assert.equal(visible(accepted), true, `observer refused ${JSON.stringify(accepted)}`);
for (const rejected of [...rules.rejected, ...repeats])
    assert.equal(visible(rejected), false, `observer accepted ${JSON.stringify(rejected.slice(0, 40))}, ${Buffer.byteLength(rejected)} bytes`);
for (const bytes of [rules.observer_max_path_bytes, rules.gateway_max_path_bytes])
    assert.equal(Buffer.byteLength(longest(bytes)), bytes);
assert.equal(visible(longest(rules.observer_max_path_bytes)), true, "observer refused a path of the longest allowed length");
assert.equal(visible(longest(rules.observer_max_path_bytes) + "c"), false, "observer accepted a path one byte too long");
assert.equal(visible(longest(rules.gateway_max_path_bytes)), true, "observer refused the longest path the gateway accepts");
assert.equal(visible(null), false, "observer accepted a path that is not a string");
console.log(`Observer path rule agrees with ${rules.accepted.length} accepted and ${rules.rejected.length + repeats.length} rejected shared cases.`);
