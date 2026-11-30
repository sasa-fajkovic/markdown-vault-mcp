const { execFileSync } = require("node:child_process");
const { mkdtempSync } = require("node:fs");
const { randomBytes } = require("node:crypto");

const note = process.argv[2] ?? `Examples/Conflict-${randomBytes(16).toString("hex")}/Note.md`;
if (!/^Examples\/(Conflict|Listing)-[0-9a-f]{32}\/Note\.md$/.test(note)) throw Error("Pass a note path like Examples/Listing-<32 hex digits>/Note.md");
const first = mkdtempSync("/tmp/first-");
const second = mkdtempSync("/tmp/second-");

function cli(database, command, input) {
    return execFileSync("node", ["/app/dist/index.cjs", database, "--settings", "/data/settings.json", ...command],
        { input, stdio: ["pipe", command[0] === "info" ? "pipe" : "ignore", "inherit"], timeout: 120000 });
}

cli(first, ["put", note], "# Conflict test\n\nstatus: base\n");
cli(first, ["sync"]);
const base = JSON.parse(cli(first, ["info", note])).revision;
cli(second, ["sync"]);
cli(second, ["put", note], "# Conflict test\n\nstatus: second writer\n");
cli(first, ["put", note], "# Conflict test\n\nstatus: first writer\n");
cli(first, ["sync"]);
cli(second, ["sync"]);
console.log(note + "\n" + base);
