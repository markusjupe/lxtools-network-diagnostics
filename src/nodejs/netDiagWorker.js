/*
 * LXTools Network Diagnostics - iControl LX worker (v1.0.0)
 * Authored by Markus Jupe - for lab / debug use only
 *
 * Endpoint: /mgmt/shared/lxtools/network-diagnostics
 *   GET    -> package info and Applications LX registration status
 *   POST   -> audit entry {tool, target, detail, jobId}; written to the
 *             restnoded log (/var/log/restnoded/restnoded.log)
 *   DELETE -> removes the Applications LX entry (run before UNINSTALL)
 *
 * On start the worker registers an iApps LX block so the UI appears under
 * iApps > Application Services > Applications LX. The block uses the noop
 * configuration processor and only links to the presentation page.
 *
 * The worker does NOT execute any diagnostic command itself. The UI runs
 * the commands through /mgmt/tm/util/bash with the caller's own session
 * and role (Administrator required), so the extension adds no privileges.
 */
"use strict";

var VERSION = "1.0.0";
var MAX_LEN = 512;
var BLOCK_NAME = "LXTools Network Diagnostics";
var PRESENTATION = "https://localhost/iapps/lxtools-network-diagnostics/index.html";
var NOOP_PROCESSOR = "https://localhost/mgmt/shared/iapp/processors/noop";
var TOOLS = ["overview", "quick", "ping", "pmtu", "latency", "traceroute", "dns", "tcp", "http", "tls", "job-delete", "other"];

function NetDiagWorker() {
    this.state = { blockId: null, blockError: null };
}

NetDiagWorker.prototype.WORKER_URI_PATH = "shared/lxtools/network-diagnostics";
NetDiagWorker.prototype.isPublic = true;

/* ---------------------------- helpers ---------------------------- */
NetDiagWorker.prototype.blocksUri = function (suffix) {
    var p = "/shared/iapp/blocks" + (suffix || "");
    if (this.restHelper && typeof this.restHelper.makeRestjavadUri === "function") {
        return this.restHelper.makeRestjavadUri(p);
    }
    return require("url").parse("http://localhost:8100/mgmt" + p);
};

NetDiagWorker.prototype.op = function (uri, body) {
    var o = this.restOperationFactory.createRestOperationInstance().setUri(uri);
    if (typeof o.setIsSetBasicAuthHeader === "function") { o.setIsSetBasicAuthHeader(true); }
    if (typeof o.setIdentifiedDeviceRequest === "function") { o.setIdentifiedDeviceRequest(true); }
    if (typeof o.setReferer === "function" && this.getUri) { o.setReferer(this.getUri().href); }
    if (body !== undefined) { o.setContentType("application/json").setBody(body); }
    return o;
};

NetDiagWorker.prototype.findBlocks = function () {
    return this.restRequestSender.sendGet(this.op(this.blocksUri())).then(function (resp) {
        var b = resp.getBody() || {};
        return (b.items || []).filter(function (i) { return i.name === BLOCK_NAME; });
    });
};

NetDiagWorker.prototype.registerBlock = function () {
    var self = this;
    return this.findBlocks().then(function (found) {
        if (found.length) {
            self.state.blockId = found[0].id;
            self.logger.info("[lxtools-network-diagnostics] Applications LX entry exists: " + found[0].id);
            return null;
        }
        var block = {
            name: BLOCK_NAME,
            state: "BOUND",
            configurationProcessorReference: { link: NOOP_PROCESSOR },
            presentationHtmlReference: { link: PRESENTATION },
            inputProperties: [],
            dataProperties: []
        };
        return self.restRequestSender.sendPost(self.op(self.blocksUri(), block)).then(function (resp) {
            var b = resp.getBody() || {};
            self.state.blockId = b.id || null;
            self.logger.info("[lxtools-network-diagnostics] Applications LX entry registered: " + self.state.blockId);
        });
    }).then(null, function (err) {
        self.state.blockError = String(err && err.message ? err.message : err);
        self.logger.warning("[lxtools-network-diagnostics] could not register Applications LX entry: " + self.state.blockError);
    });
};

/* --------------------------- lifecycle --------------------------- */
NetDiagWorker.prototype.onStart = function (success) {
    this.logger.info("[lxtools-network-diagnostics] worker started, version " + VERSION);
    success();
};

NetDiagWorker.prototype.onStartCompleted = function (success) {
    var self = this;
    // give restjavad a moment after restnoded start, then register (non-blocking)
    setTimeout(function () { self.registerBlock(); }, 5000);
    success();
};

/* ---------------------------- handlers --------------------------- */
NetDiagWorker.prototype.onGet = function (restOperation) {
    restOperation.setBody({
        name: "lxtools-network-diagnostics",
        version: VERSION,
        audit: true,
        applicationsLx: { blockId: this.state.blockId, error: this.state.blockError }
    });
    this.completeRestOperation(restOperation);
};

function clean(v) {
    if (v === undefined || v === null) { return ""; }
    return String(v).replace(/[\x00-\x1f\x7f]/g, " ").substring(0, MAX_LEN);
}

NetDiagWorker.prototype.onPost = function (restOperation) {
    var body = restOperation.getBody() || {};
    var tool = clean(body.tool);

    if (TOOLS.indexOf(tool) < 0) {
        restOperation.setStatusCode(400);
        restOperation.setBody({ code: 400, message: "invalid tool" });
        this.completeRestOperation(restOperation);
        return;
    }

    var user = "unknown";
    try {
        if (restOperation.getAuthUsername) { user = restOperation.getAuthUsername() || user; }
        else if (restOperation.remoteSender) { user = restOperation.remoteSender; }
    } catch (e) { /* ignore */ }

    var entry = {
        ts: new Date().toISOString(),
        user: clean(user),
        tool: tool,
        target: clean(body.target),
        detail: clean(body.detail),
        jobId: /^[a-z0-9]{6,40}$/.test(String(body.jobId || "")) ? String(body.jobId) : ""
    };

    this.logger.info("[lxtools-network-diagnostics][AUDIT] " + JSON.stringify(entry));
    restOperation.setBody({ code: 200, logged: entry });
    this.completeRestOperation(restOperation);
};

NetDiagWorker.prototype.onDelete = function (restOperation) {
    var self = this;
    this.findBlocks().then(function (found) {
        var chain = Promise.resolve();
        found.forEach(function (b) {
            chain = chain.then(function () {
                return self.restRequestSender.sendDelete(self.op(self.blocksUri("/" + b.id)));
            });
        });
        return chain.then(function () { return found.length; });
    }).then(function (n) {
        self.state.blockId = null;
        self.logger.info("[lxtools-network-diagnostics] removed " + n + " Applications LX entr(y/ies)");
        restOperation.setBody({ code: 200, removed: n });
        self.completeRestOperation(restOperation);
    }, function (err) {
        restOperation.setStatusCode(500);
        restOperation.setBody({ code: 500, message: String(err && err.message ? err.message : err) });
        self.completeRestOperation(restOperation);
    });
};

module.exports = NetDiagWorker;
