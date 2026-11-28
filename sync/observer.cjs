const fs = require("node:fs");
const http = require("node:http");
const Module = require("node:module");
const { createHash } = require("node:crypto");

function loadLiveSync() {
    const file = "/app/dist/index.cjs";
    const source = fs.readFileSync(file, "utf8");
    const marker = "//#region entrypoint.ts";
    const hash = createHash("sha256").update(source).digest("hex");
    if (hash !== "c877066c778123cdced3e97337a05b5cf2a8f7eda3abe1e748bcfa4486cdc9f1" ||
        source.split(marker).length !== 2) throw Error("Unsupported LiveSync build");
    const library = new Module(file);
    library.filename = file;
    library.paths = Module._nodeModulePaths("/app/dist");
    library._compile(source.slice(0, source.indexOf(marker)) +
        "\nmodule.exports={SettingService,PathServiceCompat,prepareSettingsForLoad,activateRemoteConfiguration,decryptMetaWithHKDF,incomingEncryptHKDF,outgoingDecryptHKDF,HashManager,decodeBinary};", file);
    return library.exports;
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
    const api = loadLiveSync();
    const context = { translate: value => value };
    const service = new api.SettingService(context, { APIService: { addLog() {} }, deviceValues: {} });
    const prepared = api.prepareSettingsForLoad(JSON.parse(fs.readFileSync("/data/settings.json", "utf8")));
    if (prepared.isFromFutureSchema || prepared.requiresSyncReview) throw Error("Settings require review");
    const settings = await service.decryptSettings(prepared.settings);
    if (settings.activeConfigurationId && !api.activateRemoteConfiguration(settings, settings.activeConfigurationId))
        throw Error("Cannot activate remote profile");
    if (!settings.encrypt || !settings.usePathObfuscation || settings.E2EEAlgorithm !== "v2" ||
        settings.idDerivationVersion !== 1 || !/^[a-f0-9]{64}$/.test(settings.idDerivationKey) ||
        !settings.passphrase || settings.couchDB_URI !== "http://couchdb:5984" ||
        !settings.couchDB_DBNAME || !settings.couchDB_USER || !settings.couchDB_PASSWORD)
        throw Error("Unsupported vault configuration");
    const paths = new api.PathServiceCompat(context, { settingService: service });
    const root = settings.couchDB_URI + "/" + encodeURIComponent(settings.couchDB_DBNAME);
    const authorization = "Basic " + Buffer.from(settings.couchDB_USER + ":" + settings.couchDB_PASSWORD).toString("base64");

    async function request(endpoint, options = {}) {
        return fetch(root + "/" + endpoint, {
            ...options, headers: { authorization, "content-type": "application/json" },
            redirect: "error", signal: AbortSignal.timeout(3500),
        });
    }

    async function documentId(path) {
        if (!visible(path)) throw new RecoveryError(422, "Invalid vault path");
        const id = await paths.path2idWithSettings(path, settings);
        if (!/^f:[a-f0-9]{64}$/.test(id)) throw Error("Unsupported document identifier");
        return id;
    }

    async function head(id) {
        const response = await request(encodeURIComponent(id) + "?conflicts=true");
        const doc = await response.json();
        if (response.status === 404 && doc.error === "not_found" && ["missing", "deleted"].includes(doc.reason))
            return null;
        if (!response.ok || doc._id !== id || !doc._rev) throw Error("Cannot read document status");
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

    async function codecs() {
        const response = await request("_local/obsidian_livesync_sync_parameters");
        if (!response.ok) throw Error("Cannot load vault encryption parameters");
        const salt = Buffer.from((await response.json()).pbkdf2salt, "base64");
        if (settings.enableCompression) throw new RecoveryError(422, "Recovery requires the supported uncompressed vault profile.");
        if (salt.length !== 32) throw Error("Invalid vault encryption parameters");
        return {
            encrypt: doc => api.incomingEncryptHKDF(doc, settings.passphrase, false, async () => salt, false),
            decrypt: doc => api.outgoingDecryptHKDF(doc, false, new Set(), settings.passphrase, false,
                async () => salt, () => {}, settings.E2EEAlgorithm, false),
        };
    }

    async function load(endpoint, codec) {
        const response = await request(endpoint);
        if (!response.ok) throw Error("Cannot read stored content");
        return codec.decrypt(await response.json());
    }

    async function piece(id, doc, codec) {
        if (!/^h:\+[0-9a-f]{64}$/.test(id)) throw Error("Invalid chunk identifier");
        let data = doc.eden?.[id]?.data;
        if (data === undefined) {
            const chunk = await load(encodeURIComponent(id), codec);
            if (chunk.type !== "leaf" || chunk._id !== id) throw Error("Invalid chunk");
            data = chunk.data;
        }
        if (typeof data !== "string" || await chunkId(data) !== id) throw Error("Invalid chunk content");
        return data;
    }

    function assertRevisions(actual, expected) {
        if (actual.length !== expected.length || actual.some((v, i) => v !== expected[i]))
            throw new RecoveryError(409, "The branches changed. Read the current versions again.");
    }

    async function deletionBase(path, digest) {
        if (!/^[a-f0-9]{64}$/.test(digest)) throw new RecoveryError(422, "Invalid file digest");
        const id = await documentId(path);
        const raw = await head(id);
        if (!raw || raw.deleted) return { ready: false };
        assertRevisions(revisions(raw), [raw._rev]);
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
            ? { ready: true, revision: raw._rev } : { ready: false };
    }

    async function applyDeletion(path, revision) {
        const id = await documentId(path);
        const raw = await head(id);
        if (!raw) throw new RecoveryError(409, "The remote file is missing. Inspect the path before retrying.");
        assertRevisions(revisions(raw), [raw._rev]);
        if (raw.deleted) {
            const history = await request(encodeURIComponent(id) + "?revs=true");
            if (!history.ok) throw Error("Cannot verify deletion ancestry");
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
        if (!saved.ok) throw Error("Cannot store deletion");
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
                    if (size > doc.size) throw Error("Branch exceeds recorded size");
                    buffers.push(bytes);
                }
                if (size !== doc.size) throw Error("Incomplete branch");
                content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(buffers));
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
                if (await piece(child, {}, codec) !== data) throw Error("Chunk content mismatch");
            }
            else if (!response.ok) throw Error("Cannot store merged chunk");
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
        if (!saved.ok) throw Error("Cannot store merged note");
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

    async function list(bookmark) {
        const query = { selector: { _conflicts: { $exists: true } }, conflicts: true,
            fields: ["_id", "_conflicts", "path"], limit: 50 };
        if (bookmark) query.bookmark = bookmark;
        const response = await request("_find", { method: "POST", body: JSON.stringify(query) });
        if (!response.ok) throw Error("Cannot list conflicts");
        const page = await response.json();
        const entries = [];
        let unclassified = 0;
        if (page.docs.length) {
            const params = await request("_local/obsidian_livesync_sync_parameters");
            if (!params.ok) throw Error("Cannot read vault salt");
            const salt = Buffer.from((await params.json()).pbkdf2salt, "base64");
            for (const doc of page.docs) {
                if (!doc._conflicts?.length) throw Error("Invalid conflict response");
                if (!/^f:[a-f0-9]{64}$/.test(doc._id)) { unclassified++; continue; }
                const { path } = await api.decryptMetaWithHKDF(doc.path, settings.passphrase, salt);
                if (!visible(path)) { unclassified++; continue; }
                if (await paths.path2idWithSettings(path, settings) !== doc._id) throw Error("Path mismatch");
                entries.push({ path, branches: 1 + doc._conflicts.length });
            }
        }
        return { conflicts: entries, unclassified, next: page.docs.length === 50 ? page.bookmark : null };
    }
    return { status, list, readVersions, merge, deletionBase, applyDeletion };
}

async function serve() {
    const vault = await openVault();
    const socket = "/run/brain-conflicts/status.sock";
    const server = http.createServer(async (req, res) => {
        try {
            const url = new URL(req.url, "http://localhost");

            let result;
            if (req.method === "POST" && url.pathname === "/merge") {
                const buffers = [];
                let size = 0;
                for await (const buffer of req) {
                    size += buffer.length;
                    if (size > 6 * LIMIT + 32768) throw new RecoveryError(413, "Request too large");
                    buffers.push(buffer);
                }
                const {path, revisions, content} = JSON.parse(Buffer.concat(buffers).toString("utf8"));
                result = await vault.merge(path, revisions, content);
            }
            else if (req.method === "POST" && url.pathname === "/delete") {
                const input = [];
                let size = 0;
                for await (const buffer of req) {
                    size += buffer.length;
                    if (size > 32768) throw new RecoveryError(413, "Request too large");
                    input.push(buffer);
                }
                const { path, revision } = JSON.parse(Buffer.concat(input));
                result = await vault.applyDeletion(path, revision);
            }
            else if (req.method !== "GET") throw Error("Invalid method");
            else if (url.pathname === "/delete-base") result = await vault.deletionBase(url.searchParams.get("path"), url.searchParams.get("digest"));
            else if (url.pathname === "/versions") result = await vault.readVersions(url.searchParams.get("path"));
            else if (url.pathname === "/status") result = await vault.status(url.searchParams.get("path"));
            else if (url.pathname === "/conflicts") result = await vault.list(url.searchParams.get("bookmark"));
            else throw Error("Unknown request");
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify(result));
        } catch (error) {
            res.writeHead(error instanceof RecoveryError ? error.status : 503);
            res.end(error instanceof RecoveryError ? error.message : undefined);
        }
    });
    try { fs.unlinkSync(socket); } catch (e) { if (e.code !== "ENOENT") throw e; }
    process.umask(0o117);
    server.listen(socket, () => {
        fs.chownSync(socket, 0, 16842);
        fs.chmodSync(socket, 0o660);
    });
}

if (require.main === module) serve().catch(() => { console.error("Conflict observer unavailable"); process.exitCode = 1; });
module.exports = { openVault };
