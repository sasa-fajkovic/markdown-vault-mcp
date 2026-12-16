const fs = require("node:fs");
const { randomBytes, createHash } = require("node:crypto");
const Module = require("node:module");
const { join } = require("node:path");

const local = "http://couchdb:5984";
const secret = () => randomBytes(32).toString("hex");

function library() {
    const file = "/app/dist/index.cjs";
    const source = fs.readFileSync(file, "utf8");
    if (createHash("sha256").update(source).digest("hex") !== "7dcae03150ec0503ac6520eefc4185a56b6c9df2b8981a49a33807686be80972")
        throw Error("Unsupported CLI build");
    const lib = new Module(file);
    lib.filename = file;
    lib.paths = Module._nodeModulePaths("/app/dist");
    lib._compile(source.split("//#region entrypoint.ts")[0] +
        "\nmodule.exports={SettingService,prepareSettingsForLoad,encryptString,configURIBase,decodeSettingsFromSetupURI};", file);
    return lib.exports;
}

async function send(path, method, auth, body) {
    return fetch(local + path, { method, redirect: "error", headers: {
        authorization: "Basic " + Buffer.from(auth.join(":")).toString("base64"), "content-type": "application/json"
    }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(5000) });
}

async function request(path, method, auth, body) {
    return (await send(path, method, auth, body)).status;
}

async function read(path, auth) {
    const response = await send(path, "GET", auth);
    return response.ok ? response.json() : null;
}

async function checkAdministrator(admin) {
    const session = await send("/_session", "GET", admin);
    if (session.status === 401) throw Error("CouchDB rejected the administrator login. Check COUCHDB_USER and COUCHDB_PASSWORD.");
    if (!session.ok) throw Error("Could not check the CouchDB administrator login (HTTP " + session.status + ")");
    if (!(await session.json()).userCtx?.roles?.includes("_admin")) throw Error("COUCHDB_USER is not a CouchDB server administrator");
}

async function unclaimed(db, admin) {
    const [info, locals, security] = await Promise.all([db, db + "/_local_docs", db + "/_security"].map(path => read(path, admin)));
    const untouched = group => !group?.names?.length && (group?.roles ?? []).every(role => role === "_admin");
    return info?.doc_count === 0 && info.doc_del_count === 0 && String(info.update_seq).split("-")[0] === "0" &&
        Array.isArray(locals?.rows) && !locals.rows.length && !!security && untouched(security.admins) && untouched(security.members);
}

function writeNew(path, value) {
    fs.writeFileSync(path, value, { flag: "wx", mode: 0o600 });
}

async function provision(api, admin, remote) {
    const dir = "/pairing";
    const db = "/vault";
    const ownerPath = db + "/_local/vault_owner";
    const keysPath = join(dir, "keys.json");
    await checkAdministrator(admin);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!fs.existsSync(keysPath)) {
        if (await request(db, "GET", admin) !== 404) throw Error("The vault database already exists without matching pairing keys");
        const people = Object.fromEntries(["mirror", "device"].map(name => [name, { password: secret(), wrap: secret() }]));
        writeNew(keysPath, JSON.stringify({ idKey: secret(), passphrase: secret(), ownership: secret(), people }));
    }
    const keys = JSON.parse(fs.readFileSync(keysPath));
    const ownerId = ownerPath + "_" + keys.ownership;
    if (await request(db, "GET", admin) === 404 && await request(db, "PUT", admin) !== 201)
        throw Error("Could not initialize the vault database");
    if (await request(ownerId, "GET", admin) === 404 && await unclaimed(db, admin) &&
        await request(ownerId, "PUT", admin, { owned: true }) !== 201)
        throw Error("Could not mark the vault database as owned by the local pairing keys");
    if (await request(ownerId, "GET", admin) !== 200) throw Error("Existing vault does not match the local pairing keys");
    const names = Object.keys(keys.people).map(person => "vault_" + person);
    const security = { admins: { names: [], roles: ["_admin"] }, members: { names, roles: [] } };
    if (await request(db + "/_security", "PUT", admin, security) !== 200) throw Error("Could not set database membership");
    for (const [person, credentials] of Object.entries(keys.people)) {
        const username = "vault_" + person;
        const userDoc = "/_users/org.couchdb.user:" + username;
        if (await request(userDoc, "GET", admin) === 404 &&
            await request(userDoc, "PUT", admin, { name: username, password: credentials.password, roles: [], type: "user" }) !== 201)
            throw Error("Login creation failed: " + username);
        if (await request(db, "GET", [username, credentials.password]) !== 200) throw Error("Login check failed: " + username);
        const mirror = person === "mirror";
        const settings = Object.assign(api.prepareSettingsForLoad({}).settings, {
            settingVersion: 10, isConfigured: true, liveSync: true, syncOnStart: true,
            encrypt: true, encryptInternalMetadata: true, acceptUnencryptedContent: false, E2EEAlgorithm: "v2", usePathObfuscation: true,
            idDerivationVersion: 1, idDerivationKey: keys.idKey, pathNormalizationVersion: 0, handleFilenameCaseSensitive: false,
            enableCompression: false,
            passphrase: keys.passphrase, couchDB_URI: mirror ? local : remote, couchDB_DBNAME: db.slice(1),
            couchDB_USER: username, couchDB_PASSWORD: credentials.password, configPassphraseStore: ""
        });
        if (mirror) {
            const folder = "/data";
            fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
            const file = join(folder, "settings.json");
            if (!fs.existsSync(file)) {
                const service = new api.SettingService({ translate: v => v }, { APIService: { addLog() {} }, deviceValues: {} });
                service.settings = { ...settings };
                const { persisted } = await service.prepareSettingSave(settings, await service.collectSaveHookPatches(settings));
                writeNew(file, JSON.stringify(persisted));
            }
            fs.chownSync(folder, 16842, 16842);
            fs.chownSync(file, 16842, 16842);
        } else {
            const file = join(dir, person + ".uri");
            if (!fs.existsSync(file)) writeNew(file, api.configURIBase + encodeURIComponent(
                await api.encryptString(JSON.stringify(settings), credentials.wrap)));
            const wrapFile = join(dir, person + ".passphrase");
            if (!fs.existsSync(wrapFile)) writeNew(wrapFile, credentials.wrap);
            const decoded = await api.decodeSettingsFromSetupURI(fs.readFileSync(file, "utf8"), fs.readFileSync(wrapFile, "utf8"));
            for (const field of ["couchDB_URI", "couchDB_DBNAME", "couchDB_USER", "couchDB_PASSWORD", "passphrase",
                "idDerivationKey", "encrypt", "encryptInternalMetadata", "usePathObfuscation", "acceptUnencryptedContent"]) {
                if (decoded[field] !== settings[field]) throw Error("Enrollment profile mismatch: " + username);
            }
        }
    }
}

async function main() {
    process.umask(0o077);
    const remote = new URL(process.env.DEVICE_URL);
    if (remote.protocol !== "https:" || remote.username || remote.password) throw Error("Expected HTTPS device endpoint");
    const admin = [process.env.COUCHDB_USER, process.env.COUCHDB_PASSWORD];
    if (admin.some(x => !x)) throw Error("Missing CouchDB administrator environment");
    const api = library();
    await provision(api, admin, remote.origin);
    console.log("Vault membership and local pairing profile verified");
}
if (require.main === module) main().catch(err => { console.error(err.message); process.exitCode = 1; });
