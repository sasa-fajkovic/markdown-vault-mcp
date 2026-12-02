const fs = require("node:fs");
const http = require("node:http");
const Module = require("node:module");
const { AsyncLocalStorage } = require("node:async_hooks");
const { createHash } = require("node:crypto");

const SOCKET = "/run/brain-conflicts/status.sock";
const DEADLINES = { "/delete": 15000, "/delete-base": 60000, "/versions": 60000, "/merge": 60000 };
const deadline = new AsyncLocalStorage();

class Unavailable extends Error {
    constructor(reason, message, cause) {
        super(message, { cause });
        this.reason = reason;
    }
}

async function attempt(reason, message, action) {
    try {
        return await action();
    } catch (error) {
        throw new Unavailable(reason, message, error);
    }
}

async function loadLiveSync() {
    const file = "/app/dist/index.cjs";
    const source = await attempt("bundle_unsupported", "Cannot read the LiveSync bundle", () => fs.readFileSync(file, "utf8"));
    const marker = "//#region entrypoint.ts";
    const hash = createHash("sha256").update(source).digest("hex");
    if (hash !== "06f86277f33b8be0500b5abc1dabd87a224213d0e5d38a25e2e9092f5cdfff45" ||
        source.split(marker).length !== 2) throw new Unavailable("bundle_unsupported", "LiveSync bundle differs from the pinned build");
    const library = new Module(file);
    library.filename = file;
    library.paths = Module._nodeModulePaths("/app/dist");
    await attempt("bundle_unsupported", "Cannot load the LiveSync private API", () => library._compile(source.slice(0, source.indexOf(marker)) +
        "\nmodule.exports={SettingService,PathServiceCompat,prepareSettingsForLoad,activateRemoteConfiguration,decryptMetaWithHKDF,incomingEncryptHKDF,outgoingDecryptHKDF,HashManager,decodeBinary,setGlobalLogFunction};", file));
    library.exports.setGlobalLogFunction(() => {});
    return library.exports;
}

function readSettings() {
    try {
        return JSON.parse(fs.readFileSync("/data/settings.json", "utf8"));
    } catch (error) {
        throw error.code === "ENOENT" ? new Unavailable("settings_missing", "Mirror settings are missing; run provisioning", error)
            : new Unavailable("settings_unreadable", "Cannot read the mirror settings", error);
    }
}

function visible(path) {
    return typeof path === "string" && Buffer.byteLength(path) <= 4095 &&
        path.split("/").every(part => part && !part.startsWith(".") && !/[\\\x00-\x1f]/.test(part));
}

const LIMIT = 4 * 1024 * 1024;

class RecoveryError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

async function openVault() {
    const api = await loadLiveSync();
    const context = { translate: value => value };
    const service = new api.SettingService(context, { APIService: { addLog() {} }, deviceValues: {} });
    const stored = readSettings();
    const prepared = await attempt("settings_unreadable", "Cannot load the mirror settings", () => api.prepareSettingsForLoad(stored));
    if (prepared.isFromFutureSchema || prepared.requiresSyncReview) throw new Unavailable("settings_review", "Mirror settings require review");
    const settings = await attempt("settings_decrypt", "Cannot decrypt the mirror settings", () => service.decryptSettings(prepared.settings));
    if (settings.activeConfigurationId && !api.activateRemoteConfiguration(settings, settings.activeConfigurationId))
        throw new Unavailable("profile_unsupported", "Cannot activate the remote profile");
    if (!settings.encrypt || !settings.usePathObfuscation || settings.E2EEAlgorithm !== "v2" ||
        settings.idDerivationVersion !== 1 || !/^[a-f0-9]{64}$/.test(settings.idDerivationKey) ||
        !settings.passphrase || settings.couchDB_URI !== "http://couchdb:5984" ||
        !settings.couchDB_DBNAME || !settings.couchDB_USER || !settings.couchDB_PASSWORD)
        throw new Unavailable("profile_unsupported", "Unsupported vault configuration");
    const paths = new api.PathServiceCompat(context, { settingService: service });
    const root = settings.couchDB_URI + "/" + encodeURIComponent(settings.couchDB_DBNAME);
    const authorization = "Basic " + Buffer.from(settings.couchDB_USER + ":" + settings.couchDB_PASSWORD).toString("base64");

    async function request(endpoint, options = {}) {
        const limit = deadline.getStore();
        const response = await fetch(root + "/" + endpoint, {
            ...options, headers: { authorization, accept: "application/json", "content-type": "application/json" },
            redirect: "error", signal: AbortSignal.any([AbortSignal.timeout(3500), ...(limit ? [limit] : [])]),
        }).catch(error => {
            throw limit?.aborted ? new Unavailable("deadline_exceeded", "The observer request deadline expired", error)
                : error.name === "TimeoutError" ? new Unavailable("couchdb_timeout", "CouchDB did not answer in time", error)
                    : new Unavailable("couchdb_unreachable", "Cannot reach CouchDB", error);
        });
        if (response.status === 401) {
            await response.body?.cancel();
            throw new Unavailable("couchdb_auth", "CouchDB rejected the mirror login");
        }
        if (response.status === 403) {
            const body = await response.json().catch(() => null);
            throw /temporarily locked/.test(body?.reason) ? new Unavailable("couchdb_locked", "CouchDB locked the mirror login after repeated failed logins")
                : new Unavailable("couchdb_forbidden", "The mirror login cannot access the vault database");
        }
        return response;
    }

    function failed(response, message) {
        return new Unavailable("couchdb_error", message + " (HTTP " + response.status + ")");
    }

    function absent() {
        return new Unavailable("database_missing", "The vault database does not exist");
    }

    async function health() {
        const response = await request("");
        if (response.status === 404) throw absent();
        if (!response.ok) throw failed(response, "Cannot read the vault database");
        if ((await response.json()).db_name !== settings.couchDB_DBNAME) throw new Unavailable("invalid_data", "Unexpected database information");
        return { ok: true };
    }

    async function documentId(path) {
        if (!visible(path)) throw new RecoveryError(422, "Invalid vault path");
        const id = await paths.path2idWithSettings(path, settings);
        if (!/^f:[a-f0-9]{64}$/.test(id)) throw new Unavailable("invalid_data", "Unsupported document identifier");
        return id;
    }

    async function head(id) {
        const response = await request(encodeURIComponent(id) + "?conflicts=true");
        const doc = await response.json();
        if (response.status === 404 && doc.error === "not_found" && ["missing", "deleted"].includes(doc.reason))
            return null;
        if (response.status === 404) throw absent();
        if (!response.ok) throw failed(response, "Cannot read document status");
        if (doc._id !== id || !doc._rev) throw new Unavailable("invalid_data", "Unexpected document status");
        return doc;
    }

    function revisions(doc) {
        return doc ? [doc._rev, ...(doc._conflicts || [])].sort() : [];
    }

    async function status(path) {
        const doc = await head(await documentId(path));
        const branches = revisions(doc).length;
        if (!branches) return { state: "no_known_conflict", remote_document: false };
        return { state: branches > 1 ? "conflict" : "no_known_conflict", remote_document: true, remote_deleted: !!doc.deleted, remote_revision: doc._rev, branches };
    }

    const hashes = new api.HashManager({ settingService: { currentSettings: () => settings } });
    const chunkId = async data => "h:" + await hashes.computeHash(data);

    async function vaultSalt() {
        const response = await request("_local/obsidian_livesync_sync_parameters");
        if (response.status === 404 && !["missing", "deleted"].includes((await response.json()).reason)) throw absent();
        if (!response.ok) throw new Unavailable("vault_parameters", "Cannot load vault encryption parameters (HTTP " + response.status + ")");
        return Buffer.from((await response.json()).pbkdf2salt ?? "", "base64");
    }

    async function codecs() {
        const salt = await vaultSalt();
        if (settings.enableCompression) throw new RecoveryError(422, "Recovery requires the supported uncompressed vault profile.");
        if (salt.length !== 32) throw new Unavailable("vault_parameters", "Invalid vault encryption parameters");
        return {
            encrypt: doc => api.incomingEncryptHKDF(doc, settings.passphrase, false, async () => salt, false),
            decrypt: doc => attempt("decrypt_failed", "Cannot decrypt a stored document", () => api.outgoingDecryptHKDF(doc, false,
                new Set(), settings.passphrase, false, async () => salt, () => {}, settings.E2EEAlgorithm, false)),
        };
    }

    async function load(endpoint, codec) {
        const response = await request(endpoint);
        if (!response.ok) throw failed(response, "Cannot read stored content");
        return codec.decrypt(await response.json());
    }

    async function piece(id, doc, codec) {
        if (!/^h:\+[0-9a-f]{64}$/.test(id)) throw new Unavailable("invalid_data", "Invalid chunk identifier");
        let data = doc.eden?.[id]?.data;
        if (data === undefined) {
            const chunk = await load(encodeURIComponent(id), codec);
            if (chunk.type !== "leaf" || chunk._id !== id) throw new Unavailable("invalid_data", "Invalid chunk");
            data = chunk.data;
        }
        if (typeof data !== "string" || await chunkId(data) !== id) throw new Unavailable("invalid_data", "Invalid chunk content");
        return data;
    }

    function assertRevisions(actual, expected) {
        if (actual.length !== expected.length || actual.some((v, i) => v !== expected[i]))
            throw new RecoveryError(409, "The branches changed. Read the current versions again.");
    }

    async function untouchedSince(id, current, base) {
        const generation = Number(base.slice(0, base.indexOf("-")));
        const hash = base.slice(base.indexOf("-") + 1);
        const response = await request(encodeURIComponent(id) + "?open_revs=all&revs=true");
        if (!response.ok) throw failed(response, "Cannot verify revision history");
        const leaves = await response.json();
        if (!Array.isArray(leaves)) throw new Unavailable("invalid_data", "Unexpected revision history");
        const depth = doc => doc?._revisions?.start - generation;
        const [branch, ...others] = leaves.map(leaf => leaf?.ok).filter(doc =>
            Number.isSafeInteger(depth(doc)) && depth(doc) >= 0 && doc._revisions.ids?.[depth(doc)] === hash);
        if (!branch || others.length || branch._rev !== current) return false;
        if (depth(branch) === 1) return true;
        const next = await request(encodeURIComponent(id) + "?rev=" +
            encodeURIComponent((generation + 1) + "-" + branch._revisions.ids[depth(branch) - 1]));
        if (next.status === 404) {
            await next.body?.cancel();
            return false;
        }
        if (!next.ok) throw failed(next, "Cannot verify revision history");
        const child = await next.json();
        return !child.deleted && !child._deleted;
    }

    async function deletionBase(path, digest, base) {
        if (!/^[a-f0-9]{64}$/.test(digest)) throw new RecoveryError(422, "Invalid file digest");
        if (base !== null && !/^[1-9][0-9]*-[a-f0-9]{1,64}$/.test(base)) throw new RecoveryError(422, "Invalid base revision");
        const id = await documentId(path);
        const raw = await head(id);
        if (!raw || raw.deleted) return { ready: false };
        assertRevisions(revisions(raw), [raw._rev]);
        if (base !== null && base !== raw._rev && !await untouchedSince(id, raw._rev, base)) return { ready: false };
        const codec = await codecs();
        const doc = await codec.decrypt(raw);
        if (doc.path !== path || !["plain", "newnote"].includes(doc.type))
            throw new RecoveryError(409, "Remote path or file type differs from the mirror.");
        if (!Number.isSafeInteger(doc.size) || doc.size < 0 || doc.size > LIMIT ||
            !Array.isArray(doc.children) || doc.children.length > 16384)
            throw new RecoveryError(413, "Remote file exceeds the supported limit.");
        const chunks = [];
        let encodedSize = 0;
        for (const child of doc.children) {
            const chunk = await piece(child, doc, codec);
            encodedSize += Buffer.byteLength(chunk);
            if (encodedSize > LIMIT * 4) throw new RecoveryError(413, "Remote content exceeds the supported limit.");
            chunks.push(chunk);
        }
        const data = doc.type === "plain" ? Buffer.from(chunks.join(""), "utf8") : Buffer.from(api.decodeBinary(chunks));
        return data.length === doc.size && createHash("sha256").update(data).digest("hex") === digest
            ? { ready: true, revision: raw._rev, ...(base !== null && { base }) } : { ready: false };
    }

    async function applyDeletion(path, revision) {
        const id = await documentId(path);
        const raw = await head(id);
        if (!raw) throw new RecoveryError(409, "The remote file is missing. Inspect the path before retrying.");
        assertRevisions(revisions(raw), [raw._rev]);
        if (raw.deleted) {
            const history = await request(encodeURIComponent(id) + "?revs=true");
            if (!history.ok) throw failed(history, "Cannot verify deletion ancestry");
            const doc = await history.json();
            if (doc._rev === raw._rev && doc._revisions?.ids[1] &&
                revision === (doc._revisions.start - 1) + "-" + doc._revisions.ids[1])
                return { remote_revision: raw._rev };
            throw new RecoveryError(409, "The remote deletion belongs to another revision.");
        }
        assertRevisions([raw._rev], [revision]);
        const codec = await codecs();
        const doc = await codec.decrypt(raw);
        if (doc.path !== path || !["plain", "newnote"].includes(doc.type))
            throw new RecoveryError(409, "Remote path or file type differs from the mirror.");
        doc.deleted = true;
        doc.mtime = Math.max(Date.now(), doc.mtime + 1);
        const saved = await request(encodeURIComponent(id), {
            method: "PUT", body: JSON.stringify(await codec.encrypt(doc)),
        });
        if (saved.status === 409) throw new RecoveryError(409, "The remote revision changed. Read the path again.");
        if (!saved.ok) throw failed(saved, "Cannot store deletion");
        const rev = (await saved.json()).rev;
        const current = await head(id);
        assertRevisions(revisions(current), [rev]);
        if (!current.deleted) throw new RecoveryError(409, "The remote deletion is no longer current.");
        return { remote_revision: rev };
    }

    async function inspect(path, expected) {
        if (!visible(path) || !path.toLowerCase().endsWith(".md"))
            throw new RecoveryError(422, "Choose a visible Markdown note");
        const id = await documentId(path);
        const current = await head(id);
        const refs = revisions(current);
        if (expected) assertRevisions(refs, expected);
        if (refs.length < 2) throw new RecoveryError(409, "This note has no current conflict.");
        if (refs.length > 16) throw new RecoveryError(413, "Too many branches for one recovery.");
        const codec = await codecs();
        const versions = [];
        let total = 0;
        for (const revision of refs) {
            const doc = await load(encodeURIComponent(id) + "?rev=" + encodeURIComponent(revision), codec);
            if (doc._id !== id || doc._rev !== revision || doc.path !== path ||
                doc.type !== "plain" && !doc.deleted)
                throw new RecoveryError(422, "The branch format or exact path is unsupported.");
            let content = null;
            if (!doc.deleted) {
                if (!Number.isSafeInteger(doc.size) || doc.size < 0 || doc.size > LIMIT ||
                    (total += doc.size) > 2 * LIMIT || !Array.isArray(doc.children) || doc.children.length > 16384)
                    throw new RecoveryError(413, "The conflict exceeds the recovery size limit.");
                const buffers = [];
                let size = 0;
                for (const child of doc.children) {
                    const value = await piece(child, doc, codec);
                    const bytes = Buffer.from(value, "utf8");
                    size += bytes.length;
                    if (size > doc.size) throw new Unavailable("invalid_data", "Branch exceeds recorded size");
                    buffers.push(bytes);
                }
                if (size !== doc.size) throw new Unavailable("invalid_data", "Incomplete branch");
                content = await attempt("invalid_data", "Branch is not valid UTF-8",
                    () => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(buffers)));
            }
            versions.push({ revision, deleted: !!doc.deleted, content, ctime: doc.ctime, mtime: doc.mtime });
        }
        assertRevisions(revisions(await head(id)), refs);
        return { id, codec, refs, winner: current._rev, versions };
    }

    async function readVersions(path) {
        const { refs, versions } = await inspect(path);
        return { path, revisions: refs, versions };
    }

    async function merge(path, refs, content) {
        if (!Array.isArray(refs) || refs.length < 2 || refs.length > 16 ||
            refs.some(r => typeof r !== "string" || !/^[1-9][0-9]*-[a-f0-9]{1,64}$/.test(r)) ||
            new Set(refs).size !== refs.length || typeof content !== "string" || !content.isWellFormed())
            throw new RecoveryError(422, "Supply the distinct reviewed revisions and merged Markdown text.");
        const size = Buffer.byteLength(content);
        if (size > LIMIT) throw new RecoveryError(413, "The merged note exceeds 4 MiB.");
        const { id, codec, winner, versions } = await inspect(path, refs.slice().sort());
        const children = [];
        for (let start = 0; start < content.length;) {
            let end = Math.min(start + 16384, content.length);
            if (end < content.length && /[\uD800-\uDBFF]/.test(content[end - 1])) end--;
            const data = content.slice(start, end);
            const child = await chunkId(data);
            const response = await request(encodeURIComponent(child), { method: "PUT",
                body: JSON.stringify(await codec.encrypt({ _id: child, type: "leaf", data })) });
            if (response.status === 409) {
                if (await piece(child, {}, codec) !== data) throw new Unavailable("invalid_data", "Chunk content mismatch");
            }
            else if (!response.ok) throw failed(response, "Cannot store merged chunk");
            await response.arrayBuffer();
            children.push(child);
            start = end;
        }
        const endpoint = encodeURIComponent(id);
        const mtime = Math.max(Date.now(), ...versions.map(v => v.mtime + 1));
        const note = { _id: id, _rev: winner, path, type: "plain", children, ctime: Math.min(...versions.map(v => v.ctime)),
            mtime, size, eden: {} };
        const body = JSON.stringify(await codec.encrypt(note));
        assertRevisions(revisions(await head(id)), refs.slice().sort());
        const saved = await request(endpoint, { method: "PUT", body });
        if (saved.status === 409) throw new RecoveryError(409, "The branches changed. Read the current versions again.");
        if (!saved.ok) throw failed(saved, "Cannot store merged note");
        const { rev } = await saved.json();
        try {
            const remaining = refs.filter(r => r !== winner);
            assertRevisions(revisions(await head(id)), [rev, ...remaining].sort());
            for (const old of remaining) {
                const branch = await request(endpoint + "?rev=" + encodeURIComponent(old));
                if (!branch.ok) throw Error("Cannot load the reviewed branch");
                const retired = await branch.json();
                if (retired._id !== id || retired._rev !== old) throw Error("Branch changed");
                const removed = await request(endpoint, { method: "PUT", body: JSON.stringify({ ...retired, _deleted: true }) });
                if (!removed.ok) throw Error("Branch changed");
                await removed.arrayBuffer();
            }
            assertRevisions(revisions(await head(id)), [rev]);
        } catch {
            throw new RecoveryError(409, "Merged text was published. Check sync_status and reread any remaining branches.");
        }
        return { path, remote_revision: rev, sha256: createHash("sha256").update(content).digest("hex"), branches: 1 };
    }

    let scanning = null;

    async function branchedDocuments() {
        const candidates = new Set();
        for (let since = "0", more = true; more;) {
            const response = await request("_changes?style=all_docs&limit=10000&seq_interval=10000&since=" +
                encodeURIComponent(since));
            if (response.status === 404) throw absent();
            if (!response.ok) throw failed(response, "Cannot list conflicts");
            const changes = await response.json();
            for (const row of changes.results)
                if (!row.deleted && row.changes.length > 1 && !row.id.startsWith("_design/")) candidates.add(row.id);
            since = changes.last_seq;
            more = changes.results.length === 10000;
        }
        return candidates;
    }

    async function list(bookmark) {
        const after = bookmark ? Buffer.from(bookmark, "base64url").toString() : "";
        if (bookmark && Buffer.from(after).toString("base64url") !== bookmark) throw new RecoveryError(422, "Invalid bookmark");
        scanning ??= branchedDocuments().finally(() => { scanning = null; });
        const keys = [...await scanning].filter(id => id > after).sort();
        const found = [];
        for (let start = 0; start < keys.length && found.length < 50; start += 50) {
            const response = await request("_all_docs?include_docs=true&conflicts=true", {
                method: "POST", body: JSON.stringify({ keys: keys.slice(start, start + 50) }) });
            if (!response.ok) throw failed(response, "Cannot list conflicts");
            for (const row of (await response.json()).rows) if (row.doc?._conflicts?.length) found.push(row.doc);
        }
        const page = found.slice(0, 50);
        const entries = [];
        let unclassified = 0;
        if (page.length) {
            const salt = await vaultSalt();
            for (const doc of page) {
                if (!doc._conflicts?.length) throw new Unavailable("invalid_data", "Invalid conflict response");
                if (!/^f:[a-f0-9]{64}$/.test(doc._id)) { unclassified++; continue; }
                const { path } = await attempt("decrypt_failed", "Cannot decrypt a conflict path",
                    () => api.decryptMetaWithHKDF(doc.path, settings.passphrase, salt));
                if (!visible(path)) { unclassified++; continue; }
                if (await paths.path2idWithSettings(path, settings) !== doc._id) throw new Unavailable("invalid_data", "Path mismatch");
                entries.push({ path, branches: 1 + doc._conflicts.length });
            }
        }
        return { conflicts: entries, unclassified,
            next: page.length === 50 ? Buffer.from(page[49]._id).toString("base64url") : null };
    }
    return { health, status, list, readVersions, merge, deletionBase, applyDeletion };
}

function reasonFor(error, signal) {
    if (error instanceof Unavailable) return error.reason;
    if (signal?.aborted) return "deadline_exceeded";
    if (error?.name === "TimeoutError") return "couchdb_timeout";
    if (error?.name === "SyntaxError" || error?.name === "TypeError" && error.message === "terminated") return "couchdb_error";
    return "internal";
}

function report(scope, reason, error) {
    const name = value => /^[A-Za-z]{1,40}$/.test(value?.name) ? value.name : "Error";
    const own = error instanceof Unavailable;
    let line = "observer " + scope + " failed: reason=" + reason + (own ? ' message="' + error.message + '"' : "");
    const cause = own ? error.cause : error;
    if (cause) line += (own ? " cause=" : " error=") + name(cause);
    for (let item = cause, depth = 0; item && depth < 4; item = item.cause, depth++) {
        if (/^[A-Z][A-Z0-9_]{1,63}$/.test(item.code)) {
            line += " code=" + item.code;
            break;
        }
    }
    console.error(line);
}

async function readJson(req, limit) {
    const buffers = [];
    let size = 0;
    for await (const buffer of req) {
        size += buffer.length;
        if (size > limit) throw new RecoveryError(413, "Request too large");
        buffers.push(buffer);
    }
    return attempt("bad_request", "Invalid request body", () => JSON.parse(Buffer.concat(buffers).toString("utf8")));
}

async function serve() {
    const vault = await openVault();
    const routes = {
        "GET /health": () => vault.health(),
        "GET /status": url => vault.status(url.searchParams.get("path")),
        "GET /conflicts": url => vault.list(url.searchParams.get("bookmark")),
        "GET /versions": url => vault.readVersions(url.searchParams.get("path")),
        "GET /delete-base": url => vault.deletionBase(url.searchParams.get("path"), url.searchParams.get("digest"),
            url.searchParams.get("base")),
        "POST /merge": async (url, req) => {
            const { path, revisions, content } = await readJson(req, 6 * LIMIT + 32768);
            return vault.merge(path, revisions, content);
        },
        "POST /delete": async (url, req) => {
            const { path, revision } = await readJson(req, 32768);
            return vault.applyDeletion(path, revision);
        },
    };
    const server = http.createServer(async (req, res) => {
        let route, signal;
        try {
            const url = new URL(req.url, "http://localhost");
            const handler = routes[req.method + " " + url.pathname];
            if (!handler) throw new Unavailable("bad_request", "Unknown request");
            route = url.pathname;
            signal = AbortSignal.timeout(DEADLINES[route] ?? 7000);
            const result = await deadline.run(signal, () => handler(url, req));
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify(result));
        } catch (error) {
            if (error instanceof RecoveryError) {
                res.writeHead(error.status);
                res.end(error.message);
                return;
            }
            const reason = reasonFor(error, signal);
            report(route || "request", reason, error);
            res.writeHead(503, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ reason }));
        }
    });
    try { fs.unlinkSync(SOCKET); } catch (e) { if (e.code !== "ENOENT") throw new Unavailable("socket_unavailable", "Cannot replace the status socket", e); }
    process.umask(0o177);
    server.on("error", error => {
        report("startup", "socket_unavailable", new Unavailable("socket_unavailable", "Cannot listen on the status socket", error));
        process.exitCode = 1;
    });
    server.listen(SOCKET);
}

function probe() {
    http.get({ socketPath: SOCKET, path: "/health" }, async response => {
        let body = "";
        for await (const chunk of response) body += chunk;
        console.log(response.statusCode === 200 ? "healthy" : "unhealthy " + response.statusCode + " " + body.slice(0, 200));
        process.exitCode = response.statusCode === 200 ? 0 : 1;
    }).on("error", error => {
        console.log("unreachable " + (error.code ?? error.name));
        process.exitCode = 1;
    });
}

if (require.main === module) {
    if (process.argv[2] === "health") probe();
    else serve().catch(error => {
        report("startup", reasonFor(error), error);
        process.exitCode = 1;
    });
}
module.exports = { openVault, visible };
