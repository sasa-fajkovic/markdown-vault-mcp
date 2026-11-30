const { execFileSync } = require("node:child_process");
const { mkdtempSync } = require("node:fs");

const [note, , base] = (process.argv[2] ?? "").split("\n");
if (!/^Examples\/Retry-[0-9a-f]{32}\/Note\.md$/.test(note) || !/^1-[0-9a-f]{32}$/.test(base))
    throw Error("Pass the lines printed by tests/delete_retry.py start");
const device = mkdtempSync("/tmp/device-");

function cli(command, input) {
    return execFileSync("node", ["/app/dist/index.cjs", device, "--settings", "/data/settings.json", ...command],
        { input, stdio: ["pipe", ["info", "cat"].includes(command[0]) ? "pipe" : "ignore", "inherit"], timeout: 120000 });
}

cli(["sync"]);
if (JSON.parse(cli(["info", note])).revision !== base) throw Error("The device did not pull the revision the delete was based on");
const original = cli(["cat", note]);
cli(["put", note], "# Delete retry\n\nchanged on a device\n");
cli(["put", note], original);
cli(["put", note.replace(/Note\.md$/, "Synced.md")], "Saved after the note was changed back.\n");
cli(["sync"]);
