const assert = require("node:assert/strict");
const fs = require("node:fs");
const { spawnSync } = require("node:child_process");
const { randomBytes } = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");

const MARKER = /\/vault\/_local\/vault_owner_[0-9a-f]{64}$/;
const MIRROR_UID = 16842;

function failMarkerWrite() {
    const forward = globalThis.fetch;
    let failed = false;
    globalThis.fetch = (url, options = {}) => {
        if (failed || options.method !== "PUT" || !MARKER.test(String(url))) return forward(url, options);
        failed = true;
        return Promise.resolve(new Response('{"error":"unknown_error"}', { status: 500 }));
    };
}

function provision(env = {}, fault = false) {
    const result = spawnSync("node", [...(fault ? ["--require", __filename] : []), "/setup.cjs"],
        { env: { ...process.env, ...env }, encoding: "utf8", timeout: 60000 });
    return { status: result.status, said: (result.status === 0 ? result.stdout : result.stderr).trim().split("\n").at(-1) };
}

async function couch(method, path) {
    const login = Buffer.from(`${process.env.COUCHDB_USER}:${process.env.COUCHDB_PASSWORD}`).toString("base64");
    const response = await fetch("http://couchdb:5984" + path,
        { method, headers: { authorization: "Basic " + login }, signal: AbortSignal.timeout(5000) });
    return { status: response.status, body: await response.json() };
}

function emptied(folder) {
    for (const name of fs.readdirSync(folder)) fs.rmSync(`${folder}/${name}`, { recursive: true });
}

async function reset() {
    await couch("DELETE", "/vault");
    for (const person of ["mirror", "device"]) {
        const user = await couch("GET", `/_users/org.couchdb.user:vault_${person}`);
        if (user.status === 200) await couch("DELETE", `/_users/org.couchdb.user:vault_${person}?rev=${user.body._rev}`);
    }
    emptied("/pairing");
    emptied("/data");
}

function secret(file) {
    const info = fs.statSync(file);
    assert.equal(info.mode & 0o777, 0o600, `${file} is private`);
    return info;
}

async function provisioned() {
    const keys = JSON.parse(fs.readFileSync("/pairing/keys.json", "utf8"));
    secret("/pairing/keys.json");
    for (const file of ["device.uri", "device.passphrase"]) secret(`/pairing/${file}`);
    assert.ok(fs.readFileSync("/pairing/device.passphrase", "utf8") === keys.people.device.wrap,
        "device.passphrase holds the device key from keys.json");
    const settings = secret("/data/settings.json");
    assert.deepEqual([settings.uid, settings.gid, fs.statSync("/data").uid], [MIRROR_UID, MIRROR_UID, MIRROR_UID],
        "the mirror owns its settings");
    assert.equal((await couch("GET", `/vault/_local/vault_owner_${keys.ownership}`)).status, 200, "the ownership marker exists");
    const security = (await couch("GET", "/vault/_security")).body;
    assert.deepEqual(security.members, { names: ["vault_mirror", "vault_device"], roles: [] });
    assert.deepEqual(security.admins, { names: [], roles: ["_admin"] });
    return keys;
}

function snapshot() {
    return Object.fromEntries(["/pairing/keys.json", "/pairing/device.uri", "/pairing/device.passphrase", "/data/settings.json"]
        .map(file => [file, fs.readFileSync(file, "utf8")]));
}

const VERIFIED = "Vault membership and local pairing profile verified";

async function main() {
    assert.equal((await couch("GET", "/vault")).status, 404, "Run this on a CouchDB without a vault database");
    for (const folder of ["/pairing", "/data"]) assert.deepEqual(fs.readdirSync(folder), [], `${folder} starts empty`);

    assert.deepEqual(provision({ COUCHDB_PASSWORD: "wrong-" + randomBytes(8).toString("hex") }),
        { status: 1, said: "CouchDB rejected the administrator login. Check COUCHDB_USER and COUCHDB_PASSWORD." });
    assert.deepEqual(fs.readdirSync("/pairing"), [], "a rejected login writes no keys");
    assert.equal((await couch("GET", "/vault")).status, 404, "a rejected login creates no database");

    assert.deepEqual(provision(), { status: 0, said: VERIFIED }, "fresh database");
    const keys = await provisioned();
    const files = snapshot();

    assert.deepEqual(provision(), { status: 0, said: VERIFIED }, "rerun with the same keys");
    assert.ok(isDeepStrictEqual(snapshot(), files), "a rerun keeps the pairing files and mirror settings");

    const fresh = () => randomBytes(32).toString("hex");
    const other = { idKey: fresh(), passphrase: fresh(), ownership: fresh(), people: Object.fromEntries(
        Object.keys(keys.people).map(person => [person, { password: fresh(), wrap: fresh() }])) };
    fs.writeFileSync("/pairing/keys.json", JSON.stringify(other));
    assert.deepEqual(provision(), { status: 1, said: "Existing vault does not match the local pairing keys" });
    assert.equal((await couch("GET", `/vault/_local/vault_owner_${other.ownership}`)).status, 404,
        "a rerun with other keys does not claim the vault");
    fs.rmSync("/pairing/keys.json");
    assert.deepEqual(provision(), { status: 1, said: "The vault database already exists without matching pairing keys" });
    assert.equal(fs.existsSync("/pairing/keys.json"), false, "no new keys for an existing vault");
    fs.writeFileSync("/pairing/keys.json", files["/pairing/keys.json"], { mode: 0o600 });
    assert.deepEqual(provision(), { status: 0, said: VERIFIED }, "the original keys still match");

    await reset();
    assert.deepEqual(provision({}, true), { status: 1, said: "Could not mark the vault database as owned by the local pairing keys" });
    const partial = JSON.parse(fs.readFileSync("/pairing/keys.json", "utf8"));
    assert.equal((await couch("GET", "/vault")).status, 200, "the database was created before the marker write failed");
    assert.deepEqual((await couch("GET", "/vault/_local_docs")).body.rows, [], "the failed run left no marker");
    assert.deepEqual(provision(), { status: 0, said: VERIFIED }, "a rerun resumes after the failed marker write");
    assert.ok((await provisioned()).ownership === partial.ownership, "the rerun keeps the keys of the failed run");

    await reset();
    console.log("Passed provisioning a fresh database, reruns with the same, other and missing keys, a rejected " +
        "administrator login, and a rerun after the ownership marker write failed.");
}

if (require.main === module) main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
else failMarkerWrite();
