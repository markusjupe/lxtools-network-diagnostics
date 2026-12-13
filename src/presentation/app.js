/*
 * TMOS Network Diagnostics - UI controller
 * Authored by Markus Jupe - for lab / debug use only
 *
 * Talks to iControl REST with the caller's GUI session:
 *   /mgmt/tm/util/bash        runs the scripts built by NetDiagLib
 *   /mgmt/tm/net/*, /sys/*    device data (self IPs, VLANs, NTP, DNS ...)
 *   /mgmt/shared/net-diag     version + audit log entries
 */
(function () {
"use strict";
var L = window.NetDiagLib;

/* ------------------------------------------------------------------ */
/* state                                                               */
/* ------------------------------------------------------------------ */
var S = {
    token: ss("get", "netdiag.token") || "",
    sources: [], selfs: [], vlans: [], rds: [], links: [], addrs: [], ifs: [],
    sysDns: { nameServers: [], search: [] }, ntp: { servers: [] },
    jobs: {},      /* tool -> {id, off, out, t0, meta, timer, fails} */
    last: {},      /* tool -> {out, script, done, rc, meta} */
    tools: {}, dev: {}, view: "overview", capId: null, capSize: 0
};
var TOOLS = ["quick", "ping", "latency", "trace", "dns", "tcp", "http", "tls", "capture"];
var AUDIT_NAME = { trace: "traceroute" };
var SERVICES = { 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 49: "tacacs", 53: "dns", 80: "http", 88: "kerberos", 110: "pop3",
    123: "ntp", 135: "msrpc", 139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog",
    587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1812: "radius", 3268: "gc", 3269: "gc-ssl",
    3306: "mysql", 3389: "rdp", 4353: "f5 iquery", 5432: "postgres", 5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elastic" };

function ss(op, k, v) { try { if (op === "get") { return sessionStorage.getItem(k); } if (op === "set") { sessionStorage.setItem(k, v); } else { sessionStorage.removeItem(k); } } catch (e) { /* ignore */ } return null; }
function ls(op, k, v) { try { if (op === "get") { return JSON.parse(localStorage.getItem(k) || "null"); } if (op === "set") { localStorage.setItem(k, JSON.stringify(v)); } else { localStorage.removeItem(k); } } catch (e) { /* ignore */ } return null; }

/* ------------------------------------------------------------------ */
/* DOM helpers                                                         */
/* ------------------------------------------------------------------ */
function $(id) { return document.getElementById(id); }
function qa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
function esc(s) { return String(s === undefined || s === null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]; }); }
function val(id) { var e = $(id); return e ? (e.type === "checkbox" ? e.checked : e.value.trim()) : ""; }
function badge(text, cls) { return "<span class=\"badge " + (cls ? "b-" + cls : "") + "\">" + esc(text) + "</span>"; }
function card(k, v, cls, small) { return "<div class=\"card " + (cls || "") + "\"><div class=\"k\">" + esc(k) + "</div><div class=\"v\">" + v + (small ? " <small>" + esc(small) + "</small>" : "") + "</div></div>"; }
function ms(x, d) { return x === null || x === undefined || isNaN(x) ? "\u2013" : L.r2(x, d === undefined ? 2 : d); }
function kv(pairs) {
    return "<div class=\"kv\">" + pairs.filter(function (p) { return p && p[1] !== undefined && p[1] !== null && p[1] !== ""; })
        .map(function (p) { return "<div>" + esc(p[0]) + "</div><div>" + (p[2] ? p[1] : esc(p[1])) + "</div>"; }).join("") + "</div>";
}
function table(head, rows, numCols) {
    numCols = numCols || [];
    return "<div class=\"tablewrap\"><table><thead><tr>" + head.map(function (h, i) { return "<th" + (numCols.indexOf(i) >= 0 ? " class=\"num\"" : "") + ">" + esc(h) + "</th>"; }).join("") +
        "</tr></thead><tbody>" + (rows.length ? rows.map(function (r) {
            return "<tr>" + r.map(function (c, i) { return "<td" + (numCols.indexOf(i) >= 0 ? " class=\"num\"" : "") + ">" + c + "</td>"; }).join("") + "</tr>";
        }).join("") : "<tr><td colspan=\"" + head.length + "\" class=\"muted\">none</td></tr>") + "</tbody></table></div>";
}
function fmtTime(t) { if (!t) { return "\u2013"; } var d = new Date(t); return d.toLocaleString(); }
function dur(msec) { var s = Math.round(msec / 1000); return s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s"; }
function log(msg) {
    var e = $("log"); if (!e) { return; }
    var d = document.createElement("div");
    d.textContent = new Date().toLocaleTimeString() + "  " + msg;
    e.insertBefore(d, e.firstChild);
    while (e.childNodes.length > 200) { e.removeChild(e.lastChild); }
}
function download(name, data, type) {
    var b = data instanceof Blob ? data : new Blob([data], { type: type || "text/plain" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(b); a.download = name;
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
}
function stamp() { var d = new Date(), p = function (n) { return (n < 10 ? "0" : "") + n; }; return d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + "-" + p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds()); }
function showDialog(title, text) { $("dlgTitle").textContent = title; $("dlgBody").textContent = text; var d = $("dlg"); if (d.showModal) { d.showModal(); } else { d.setAttribute("open", ""); } }

/* ------------------------------------------------------------------ */
/* REST + session                                                      */
/* ------------------------------------------------------------------ */
function api(method, path, body) {
    var h = { "Content-Type": "application/json" };
    if (S.token) { h["X-F5-Auth-Token"] = S.token; }
    return fetch("/mgmt" + path, { method: method, headers: h, credentials: "same-origin", cache: "no-store",
        body: body === undefined ? undefined : JSON.stringify(body) }).then(function (r) {
        return r.text().then(function (t) {
            var j; try { j = t ? JSON.parse(t) : {}; } catch (e) { j = { message: t.slice(0, 300) }; }
            if (!r.ok) {
                var err = new Error((j && j.message) || ("HTTP " + r.status));
                err.status = r.status;
                if (r.status === 401) { sessionLost(); }
                throw err;
            }
            sessionOk();
            return j;
        });
    });
}
function bash(script) {
    return api("POST", "/tm/util/bash", { command: "run", utilCmdArgs: L.utilBashArgs(script) }).then(function (j) {
        return j.commandResult || "";
    }, function (e) {
        if (e.status === 400 || e.status === 403) {
            showBanner("Running commands via /mgmt/tm/util/bash failed (" + esc(e.message) + "). An Administrator role with Advanced Shell / bash access is required; appliance mode disables bash.");
        }
        throw e;
    });
}
function audit(tool, target, detail, jobId) {
    api("POST", "/shared/net-diag", { tool: AUDIT_NAME[tool] || tool, target: target || "", detail: detail || "", jobId: jobId || "" }).then(null, function () { /* optional */ });
}

function showBanner(html) { var b = $("sessBanner"); b.innerHTML = html; b.classList.remove("hidden"); }
function hideBanner() { $("sessBanner").classList.add("hidden"); }
var sessState = null;
function sessionOk() {
    if (sessState === "ok") { return; }
    sessState = "ok";
    var c = $("connBadge"); c.textContent = "REST session OK"; c.classList.remove("bad");
    hideBanner();
}
function sessionLost() {
    sessState = "lost";
    S.token = ""; ss("del", "netdiag.token");
    var c = $("connBadge"); c.textContent = "no REST session"; c.classList.add("bad");
    showBanner("The GUI session is not accepted by iControl REST (expired, or the page was opened outside the BIG-IP GUI). " +
        "Log in again in the Configuration utility and reload, or request a token here: " +
        "<input type=\"text\" id=\"lgUser\" placeholder=\"user\" style=\"width:120px\" autocomplete=\"username\"> " +
        "<input type=\"password\" id=\"lgPass\" placeholder=\"password\" style=\"width:140px\" autocomplete=\"current-password\"> " +
        "<button class=\"small\" id=\"lgBtn\">Get token</button> <span id=\"lgErr\"></span>");
    $("lgBtn").onclick = login;
    $("lgPass").onkeydown = function (ev) { if (ev.key === "Enter") { login(); } };
}
function login() {
    var u = $("lgUser").value.trim(), p = $("lgPass").value;
    if (!u || !p) { $("lgErr").textContent = "user and password required"; return; }
    fetch("/mgmt/shared/authn/login", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: u, password: p, loginProviderName: "tmos" }) }).then(function (r) {
        return r.json().then(function (j) {
            if (!r.ok || !j.token || !j.token.token) { throw new Error(j.message || ("HTTP " + r.status)); }
            S.token = j.token.token; ss("set", "netdiag.token", S.token);
            $("lgPass").value = "";
            sessState = null; sessionOk(); log("token obtained for user " + u);
            refreshDevice(); resumeJobs();
        });
    }).then(null, function (e) { var x = $("lgErr"); if (x) { x.textContent = "login failed: " + e.message; } });
}

/* ------------------------------------------------------------------ */
/* views                                                               */
/* ------------------------------------------------------------------ */
var VIEW_LABEL = { overview: "Overview", quick: "Quick check", ping: "Ping / MTU", latency: "Latency & Jitter", trace: "Traceroute", dns: "DNS",
    tcp: "TCP / HTTP", tls: "TLS", capture: "Packet capture", ifaces: "Interfaces & routes", jobs: "Jobs & files", info: "Info" };
var NO_SRC = ["overview", "capture", "ifaces", "jobs", "info"];
function showView(v) {
    S.view = v;
    qa("#tabs button").forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-view") === v); });
    qa(".view").forEach(function (e) { e.classList.toggle("hidden", e.id !== "v-" + v); });
    $("crumbView").textContent = VIEW_LABEL[v] || v;
    $("srcbar").classList.toggle("hidden", NO_SRC.indexOf(v) >= 0);
    if (v === "jobs") { loadJobs(); }
    if (v === "latency") { setTimeout(function () { renderLatency(); }, 0); }
    try { history.replaceState(null, "", "#" + v); } catch (e) { /* ignore */ }
}
function markTabs() {
    qa("#tabs button").forEach(function (b) {
        var v = b.getAttribute("data-view"), dot = b.querySelector(".run");
        var running = !!S.jobs[v] || (v === "tcp" && !!S.jobs.http) || (v === "ping" && false);
        if (running && !dot) { dot = document.createElement("span"); dot.className = "run"; b.appendChild(dot); }
        if (!running && dot) { dot.remove(); }
    });
}

/* ------------------------------------------------------------------ */
/* device data                                                         */
/* ------------------------------------------------------------------ */
function soft(p) { return p.then(function (x) { return x; }, function (e) { return { __err: e }; }); }
function items(x) { return x && !x.__err && x.items ? x.items : []; }

function refreshDevice() {
    log("loading device data");
    $("ntpBadge").innerHTML = "<span class=\"spin\"></span>";
    var clk = { t0: Date.now() };
    var clock = soft(bash("date -u +%s.%N").then(function (t) { clk.t1 = Date.now(); clk.dev = parseFloat(t) * 1000; return clk; }));
    return Promise.all([
        soft(bash(L.overviewScript())),
        soft(api("GET", "/tm/net/self")),
        soft(api("GET", "/tm/net/vlan?expandSubcollections=true")),
        soft(api("GET", "/tm/net/route-domain")),
        soft(api("GET", "/tm/sys/management-ip")),
        soft(api("GET", "/tm/sys/ntp")),
        soft(api("GET", "/tm/sys/dns")),
        soft(api("GET", "/tm/sys/global-settings")),
        soft(api("GET", "/tm/sys/version")),
        soft(api("GET", "/tm/net/interface")),
        soft(api("GET", "/shared/net-diag")),
        clock
    ]).then(function (r) {
        var ovTxt = typeof r[0] === "string" ? r[0] : "";
        var sec = L.sections(ovTxt);
        S.selfs = items(r[1]); S.vlans = items(r[2]); S.rds = items(r[3]); S.ifs = items(r[9]);
        S.mgmt = items(r[4]);
        S.ntp = r[5] && !r[5].__err ? r[5] : { servers: [] };
        S.sysDns = r[6] && !r[6].__err ? r[6] : { nameServers: [], search: [] };
        S.dev.hostname = r[7] && !r[7].__err ? r[7].hostname : "";
        S.dev.version = parseVersion(r[8]);
        S.links = L.parseIpLink(sec.IPLINK ? sec.IPLINK.lines : []);
        S.addrs = L.parseIpAddr(sec.IPADDR ? sec.IPADDR.lines : []);
        S.tools = {};
        (sec.TOOLS ? sec.TOOLS.lines : []).forEach(function (l) { var m = /^(\S+) (yes|no)$/.exec(l); if (m) { S.tools[m[1]] = m[2] === "yes"; } });
        if (r[10] && !r[10].__err) { $("verInfo").textContent = "v" + r[10].version; $("infoVer").textContent = "v" + r[10].version; S.worker = r[10]; }
        else { $("verInfo").textContent = "v" + L.VERSION + " (worker not reachable)"; }
        if (!ovTxt) {
            var e = r[0] && r[0].__err;
            $("ntpBody").innerHTML = "<div class=\"err\">Could not run commands: " + esc(e ? e.message : "no output") + "</div>";
            $("ntpBadge").innerHTML = badge("unknown", "bad");
        } else {
            renderNtp(sec);
            renderDevice(sec, r[11] && !r[11].__err ? r[11] : null);
        }
        renderDnsRes(sec);
        renderTools(sec);
        buildSources();
        buildCaptureIfaces();
        renderIfaces();
        $("hostInfo").textContent = (S.dev.hostname || "") + (S.dev.version ? "  \u00b7  " + S.dev.version : "");
        log("device data loaded" + (ovTxt ? "" : " (commands failed)"));
    });
}

function parseVersion(v) {
    if (!v || v.__err || !v.entries) { return ""; }
    var out = "";
    Object.keys(v.entries).forEach(function (k) {
        var e = v.entries[k].nestedStats && v.entries[k].nestedStats.entries;
        if (e) { out = (e.Product ? e.Product.description + " " : "") + (e.Version ? e.Version.description : "") + (e.Build ? " build " + e.Build.description : ""); }
    });
    return out;
}

function renderNtp(sec) {
    var v = L.ntpVerdict(sec, S.ntp.servers || []);
    S.ntpVerdict = v;
    $("ntpBadge").innerHTML = badge(v.synced ? "synchronized" : (v.daemon === "none" ? "unknown" : "not synchronized"), v.level);
    var h = "<div class=\"cards\">" +
        card("Status", v.synced ? "synced" : "NOT synced", v.level) +
        card("Daemon", esc(v.daemon)) +
        card("Stratum", v.stratum === null || v.stratum === undefined ? "\u2013" : v.stratum) +
        card("Offset", ms(v.offsetMs, 3), Math.abs(v.offsetMs || 0) > 100 ? "warn" : "", "ms") +
        card("Jitter", ms(v.jitterMs, 3), "", "ms") + "</div>";
    h += kv([
        ["System peer", v.peer ? v.peer.remote + (v.peer.refid ? " (refid " + v.peer.refid + ")" : "") : "none"],
        ["Configured servers", (S.ntp.servers || []).join(", ") || "none"],
        ["Time zone", S.ntp.timezone || (sec.TZ ? sec.TZ.arg : "")]
    ]);
    if (v.notes.length) { h += "<div class=\"note\">" + v.notes.map(esc).join("<br>") + "</div>"; }
    if (v.peers.length) {
        h += "<h3>Peers (ntpq -pn)</h3>" + table(["", "Remote", "Refid", "St", "Reach", "Delay ms", "Offset ms", "Jitter ms", "State"], v.peers.map(function (p) {
            var cls = p.tally === "*" ? "ok" : (p.tally === "+" ? "info" : (p.tally === "x" || p.tally === " " ? "bad" : ""));
            var reachPct = Math.round((p.reachBits.replace(/0/g, "").length) * 100 / 8);
            return [esc(p.tally), "<span class=\"mono\">" + esc(p.remote) + "</span>", esc(p.refid), p.stratum,
                "<span title=\"" + esc(("00000000" + p.reachBits).slice(-8)) + "\">" + esc(p.reach) + " (" + reachPct + "%)</span>",
                ms(p.delay, 3), ms(p.offset, 3), ms(p.jitter, 3), badge(p.state || "?", cls)];
        }), [3, 5, 6, 7]);
    } else if (v.chrony.sources.length) {
        h += "<h3>Sources (chronyc)</h3>" + table(["", "Name", "St", "Poll", "Reach", "Last sample"], v.chrony.sources.map(function (s) {
            return [esc(s.mode + s.state), esc(s.name), s.stratum, s.poll, esc(s.reach), esc(s.sample)];
        }));
    }
    $("ntpBody").innerHTML = h;
}

function renderDevice(sec, clk) {
    var dev = sec.DATE ? parseFloat(sec.DATE.arg) * 1000 : null, h = [];
    var delta = null, unc = null;
    if (clk && clk.dev && clk.t1) { delta = clk.dev - (clk.t0 + clk.t1) / 2; unc = (clk.t1 - clk.t0) / 2; }
    var up = sec.UPTIME ? parseFloat(sec.UPTIME.arg) : null;
    h.push(["Hostname", S.dev.hostname || ""]);
    h.push(["Software", S.dev.version || ""]);
    h.push(["Device time (UTC)", dev ? new Date(dev).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC") : ""]);
    h.push(["Time zone", sec.TZ ? sec.TZ.arg : ""]);
    if (delta !== null) {
        var cls = Math.abs(delta) > 5000 ? "bad" : (Math.abs(delta) > 1000 ? "warn" : "ok");
        h.push(["Clock vs. this browser", badge((delta >= 0 ? "+" : "") + (delta / 1000).toFixed(2) + " s (\u00b1" + (unc / 1000).toFixed(2) + " s)", cls) +
            " <span class=\"muted\">indicative; assumes the PC clock is correct</span>", true]);
    }
    if (up) { h.push(["Uptime", Math.floor(up / 86400) + " d " + Math.floor((up % 86400) / 3600) + " h"]); }
    h.push(["Management IP", S.mgmt.map(function (m) { return m.name; }).join(", ")]);
    h.push(["Self IPs / VLANs / RDs", S.selfs.length + " / " + S.vlans.length + " / " + S.rds.length]);
    if (sec.TIMEDATECTL && sec.TIMEDATECTL.lines.join("").trim()) {
        var sync = sec.TIMEDATECTL.lines.filter(function (l) { return /synchronized|NTP/i.test(l); }).map(function (l) { return l.trim(); }).join(" \u00b7 ");
        if (sync) { h.push(["timedatectl", sync]); }
    }
    $("devBody").innerHTML = kv(h);
}

function renderDnsRes(sec) {
    var rc = sec.RESOLV ? sec.RESOLV.lines.filter(function (l) { return l.trim(); }) : [];
    var h = kv([
        ["sys dns name-servers", (S.sysDns.nameServers || []).join(", ") || "none"],
        ["sys dns search", (S.sysDns.search || []).join(", ") || "none"]
    ]);
    h += "<h3>/etc/resolv.conf</h3><pre>" + esc(rc.join("\n") || "(empty)") + "</pre>";
    h += "<div class=\"note\">The host resolver is used by dig (default), curl, ping and traceroute for names.</div>";
    $("dnsResBody").innerHTML = h;
}

function renderTools(sec) {
    var need = { ping: "Ping", traceroute: "Traceroute", dig: "DNS", curl: "HTTP", openssl: "TLS", tcpdump: "Capture", perl: "TCP test", rdexec: "route domains", ntpq: "NTP", tracepath: "PMTU", setsid: "jobs" };
    var h = Object.keys(S.tools).map(function (t) {
        return badge(t + (need[t] ? " (" + need[t] + ")" : ""), S.tools[t] ? "ok" : (need[t] && t !== "chronyc" && t !== "ntpq" ? "warn" : ""));
    }).join(" ");
    h += kv([["OpenSSL", sec.OPENSSL ? sec.OPENSSL.arg : ""], ["curl", sec.CURL ? sec.CURL.arg : ""]]);
    $("toolsBody").innerHTML = h || "<span class=\"muted\">unknown</span>";
}

function buildSources() {
    var mg = S.mgmt.map(function (m) { return m.name; });
    S.sources = L.buildSources(S.selfs, mg, S.links);
    var sel = $("srcSel"), cur = sel.value || ls("get", "netdiag.src") || "auto";
    sel.innerHTML = "";
    S.sources.forEach(function (s) {
        var o = document.createElement("option");
        o.value = s.id; o.textContent = s.label;
        sel.appendChild(o);
    });
    sel.value = S.sources.some(function (s) { return s.id === cur; }) ? cur : "auto";
    srcHint();
}
function getSrc() {
    var id = $("srcSel").value;
    for (var i = 0; i < S.sources.length; i++) { if (S.sources[i].id === id) { return S.sources[i]; } }
    return { id: "auto", iface: "", addr: "", rd: 0 };
}
function srcHint() {
    var s = getSrc(), t;
    if (s.id === "auto") { t = "Source chosen by the routing table of route domain 0 (or the %RD of the target)."; }
    else if (s.kind === "mgmt") { t = "Tests leave via the management interface (" + (s.iface || "mgmt") + "), source " + s.addr + "."; }
    else { t = "Source self IP " + s.addr + " on VLAN " + s.vlan + (s.rd ? ", route domain " + s.rd + " (commands run with rdexec " + s.rd + ")" : "") + ". The egress VLAN still follows the routing table."; }
    $("srcHint").textContent = t + " Targets accept host%RD.";
    ls("set", "netdiag.src", s.id);
}

function buildCaptureIfaces() {
    var sel = $("x_iface"), cur = sel.value || "0.0";
    var opts = [["0.0", "0.0 \u2013 all TMM interfaces / VLANs"]];
    S.vlans.forEach(function (v) {
        var n = v.partition === "Common" ? v.name : v.fullPath;
        opts.push([n, "VLAN " + v.fullPath + (v.tag ? " (tag " + v.tag + ")" : "")]);
    });
    S.ifs.forEach(function (i) { if (/^\d+\.\d+$/.test(i.name)) { opts.push([i.name, "interface " + i.name + (i.enabled === false || i.disabled ? " (disabled)" : "")]); } });
    var mg = S.links.filter(function (k) { return k.name === "mgmt" || k.name === "eth0"; })[0];
    opts.push([mg ? mg.name : "eth0", (mg ? mg.name : "eth0") + " \u2013 management (host)"]);
    sel.innerHTML = opts.map(function (o) { return "<option value=\"" + esc(o[0]) + "\">" + esc(o[1]) + "</option>"; }).join("");
    sel.value = opts.some(function (o) { return o[0] === cur; }) ? cur : "0.0";
}

function renderIfaces() {
    $("if-self").innerHTML = table(["Name", "Address", "VLAN", "RD", "Traffic group", "Floating", "Port lockdown"], S.selfs.map(function (s) {
        var m = /%(\d+)/.exec(s.address || "");
        var allow = s.allowService === undefined ? "none" : (Array.isArray(s.allowService) ? s.allowService.join(", ") : s.allowService);
        return [esc(s.fullPath || s.name), "<span class=\"mono\">" + esc(s.address) + "</span>", esc(s.vlan), m ? m[1] : "0", esc(s.trafficGroup || ""),
            s.floating === "enabled" ? badge("floating", "info") : "", esc(allow)];
    }));
    var vrows = S.vlans.map(function (v) {
        var ifc = (v.interfacesReference && v.interfacesReference.items ? v.interfacesReference.items : []).map(function (i) { return i.name + (i.tagged ? " (tagged)" : ""); }).join(", ");
        return [esc(v.fullPath), v.tag || "", v.mtu || "", esc(ifc)];
    });
    var rrows = S.rds.map(function (r) { return [r.id, esc(r.fullPath), esc((r.vlans || []).join(", ")), esc(r.parent || ""), esc(r.strict || "")]; });
    $("if-vlan").innerHTML = "<h3 style=\"margin-top:0\">VLANs</h3>" + table(["VLAN", "Tag", "MTU", "Interfaces"], vrows, [1, 2]) +
        "<h3>Route domains</h3>" + table(["ID", "Name", "VLANs", "Parent", "Strict"], rrows, [0]);
    var byIf = {};
    S.addrs.forEach(function (a) { (byIf[a.name] = byIf[a.name] || []).push(a.addr + "/" + a.prefix); });
    $("if-linux").innerHTML = table(["Name", "State", "MTU", "MAC", "Addresses"], S.links.map(function (k) {
        return [esc(k.name), badge(k.state || (k.flags.indexOf("UP") >= 0 ? "UP" : "DOWN"), /UP|UNKNOWN/.test(k.state || "UP") ? "ok" : "bad"), k.mtu, "<span class=\"mono\">" + esc(k.mac) + "</span>",
            "<span class=\"mono\">" + esc((byIf[k.name] || []).join(" ")) + "</span>"];
    }), [2]);
}

var SHOW = {
    route: "ip -4 route show table all 2>&1 | grep -v '^local\\|^broadcast' | head -500\necho\nip -6 route show 2>&1 | head -300\n",
    tmmroute: "tmsh show net route 2>&1 | head -1000\n",
    arp: "tmsh show net arp 2>&1 | head -1000\n",
    ndp: "tmsh show net ndp 2>&1 | head -1000\n",
    neigh: "ip neigh show 2>&1 | head -500\n",
    ifstat: "tmsh show net interface 2>&1 | head -500\n"
};
function showIf(which) {
    $("if-out").textContent = "loading\u2026";
    bash("export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH\n" + SHOW[which]).then(function (t) { $("if-out").textContent = t || "(no output)"; },
        function (e) { $("if-out").textContent = "error: " + e.message; });
}

/* ------------------------------------------------------------------ */
/* job runner                                                          */
/* ------------------------------------------------------------------ */
var POLL_MS = { latency: 1000, capture: 2000 };

function setRunning(tool, on) {
    qa("[data-run=\"" + tool + "\"]").forEach(function (b) { b.disabled = on; });
    qa("[data-stop=\"" + tool + "\"]").forEach(function (b) { b.disabled = !on; });
    markTabs();
}
function setStatus(tool, html) { var e = $(tool + "-status"); if (e) { e.innerHTML = html; } }
function setErr(tool, msg) { var e = $(tool + "-err"); if (e) { e.textContent = msg || ""; } }

function startJob(tool, built, meta) {
    setErr(tool, "");
    if (S.jobs[tool]) { setErr(tool, "A job is already running for this tool."); return; }
    var id = L.newJobId(tool);
    meta = meta || {};
    meta.tool = tool; meta.started = Date.now();
    S.last[tool] = { out: "", script: built.script, done: false, rc: null, meta: meta, id: id };
    S.jobs[tool] = { id: id, off: 0, out: "", t0: Date.now(), meta: meta, fails: 0 };
    setRunning(tool, true);
    setStatus(tool, "<span class=\"spin\"></span> starting\u2026");
    clearOutput(tool);
    bash(L.jobStartScript(id, built.script, meta, built.maxSeconds)).then(function (r) {
        if (r.indexOf("==STARTED " + id) < 0) { throw new Error("job start failed: " + r.slice(0, 400)); }
        var act = ls("get", "netdiag.active") || {}; act[tool] = { id: id, meta: meta }; ls("set", "netdiag.active", act);
        audit(tool, meta.target, meta.summary, id);
        log(tool + ": job " + id + " started \u2013 " + (meta.summary || ""));
        poll(tool);
    }).then(null, function (e) {
        delete S.jobs[tool];
        setRunning(tool, false);
        setStatus(tool, badge("failed", "bad"));
        setErr(tool, e.message);
    });
}

function poll(tool) {
    var j = S.jobs[tool]; if (!j) { return; }
    bash(L.jobPollScript(j.id, j.off)).then(function (t) {
        if (!S.jobs[tool] || S.jobs[tool] !== j) { return; }
        j.fails = 0;
        var p = L.parsePoll(t);
        if (p.missing) { finish(tool, null, "job directory no longer exists"); return; }
        if (p.data) { j.out += p.data; j.off += L.utf8len(p.data); }
        var done = p.done && j.off >= p.size;
        S.last[tool].out = j.out;
        render(tool, j.out, done, p.rc);
        if (done) { finish(tool, p.rc); return; }
        setStatus(tool, "<span class=\"spin\"></span> running " + dur(Date.now() - j.t0) + " \u00b7 job <span class=\"mono\">" + esc(j.id) + "</span>");
        j.timer = setTimeout(function () { poll(tool); }, p.data.length >= 262144 ? 50 : (POLL_MS[tool] || 1000));
    }, function (e) {
        if (!S.jobs[tool] || S.jobs[tool] !== j) { return; }
        j.fails++;
        if (j.fails > 6) { finish(tool, null, "polling failed: " + e.message + " (the job keeps running on the device, see Jobs & files)"); return; }
        setStatus(tool, badge("retrying (" + esc(e.message) + ")", "warn"));
        j.timer = setTimeout(function () { poll(tool); }, 2000 * j.fails);
    });
}

function finish(tool, rc, err) {
    var j = S.jobs[tool]; if (!j) { return; }
    clearTimeout(j.timer);
    delete S.jobs[tool];
    var act = ls("get", "netdiag.active") || {}; delete act[tool]; ls("set", "netdiag.active", act);
    S.last[tool].done = true; S.last[tool].rc = rc;
    setRunning(tool, false);
    if (err) { setErr(tool, err); }
    var lbl = j.stopReq ? badge("stopped by user", "warn") : rc === 0 ? badge("finished", "ok") : (rc === 130 ? badge("stopped", "warn") : (rc === 124 ? badge("watchdog timeout", "warn") : badge("finished, rc " + (rc === null ? "?" : rc), rc === 1 && (tool === "ping" || tool === "latency" || tool === "dns") ? "warn" : "bad")));
    setStatus(tool, lbl + " " + dur(Date.now() - j.t0));
    render(tool, j.out, true, rc);
    log(tool + ": job " + j.id + " finished (rc " + rc + ")");
    if (tool === "capture") { captureDone(j.id); }
}

function stopJob(tool) {
    var j = S.jobs[tool]; if (!j) { return; }
    j.stopReq = true;
    setStatus(tool, "<span class=\"spin\"></span> stopping\u2026");
    qa("[data-stop=\"" + tool + "\"]").forEach(function (b) { b.disabled = true; });
    bash(L.jobStopScript(j.id)).then(function () { log(tool + ": stop requested"); }, function (e) { setErr(tool, "stop failed: " + e.message); });
}

function resumeJobs() {
    var act = ls("get", "netdiag.active") || {};
    Object.keys(act).forEach(function (tool) {
        if (TOOLS.indexOf(tool) < 0 || S.jobs[tool]) { return; }
        var a = act[tool];
        try { L.jobId(a.id); } catch (e) { return; }
        S.last[tool] = { out: "", script: null, done: false, rc: null, meta: a.meta || {}, id: a.id };
        S.jobs[tool] = { id: a.id, off: 0, out: "", t0: (a.meta && a.meta.started) || Date.now(), meta: a.meta || {}, fails: 0 };
        restoreForm(tool, a.meta || {});
        setRunning(tool, true);
        log(tool + ": resuming job " + a.id);
        poll(tool);
    });
}
function restoreForm(tool, meta) {
    if (meta.form) { Object.keys(meta.form).forEach(function (k) { var e = $(k); if (!e) { return; } if (e.type === "checkbox") { e.checked = !!meta.form[k]; } else { e.value = meta.form[k]; } }); }
    if (tool === "ping") { pingModeUi(); }
    if (tool === "latency") { latModeUi(); }
}

function clearOutput(tool) {
    var c = $(tool + "-cmd"), r = $(tool + "-raw");
    if (c) { c.textContent = ""; c.classList.add("hidden"); }
    if (r) { r.textContent = ""; }
}

function cleanRaw(out) {
    return String(out || "").split("\n").map(function (l) {
        var m = /^==([A-Z0-9_]+)(?: (.*))?$/.exec(l);
        if (!m) { return l; }
        if (m[1] === "CMD") { return null; }
        var names = { DIG: "dig", SCLIENT: "openssl s_client", CERT: "certificate", SCAN: "protocol scan", TRACEPATH: "tracepath", RESOLVCONF: "resolv.conf",
            Q_DNS: "DNS", Q_PING: "ICMP", Q_TCP: "TCP", Q_TLS: "TLS" };
        if (names[m[1]]) { return "\u2500\u2500\u2500 " + names[m[1]] + (m[2] ? " " + m[2] : "") + " \u2500\u2500\u2500"; }
        if (m[1] === "Q_END") { return null; }
        return "# " + m[1].toLowerCase() + (m[2] ? " " + m[2] : "");
    }).filter(function (l) { return l !== null; }).join("\n");
}

function render(tool, out, done, rc) {
    var c = $(tool + "-cmd");
    if (c) {
        var cmds = String(out).split("\n").filter(function (l) { return /^==CMD /.test(l); }).map(function (l) { return "# " + l.slice(6); });
        if (cmds.length) { c.textContent = cmds.join("\n"); c.classList.remove("hidden"); c.title = "click to show the complete script"; }
    }
    var r = $(tool + "-raw");
    if (r) {
        var atBottom = r.scrollTop + r.clientHeight >= r.scrollHeight - 20;
        r.textContent = cleanRaw(out); r.classList.remove("hidden");
        if (atBottom) { r.scrollTop = r.scrollHeight; }
    }
    try { (RENDER[tool] || function () { })(out, done, rc); }
    catch (e) { setErr(tool, "render error: " + e.message); if (window.console) { console.error(e); } }
}

/* ------------------------------------------------------------------ */
/* run handlers (build + start)                                        */
/* ------------------------------------------------------------------ */
function formOf(ids) { var o = {}; ids.forEach(function (k) { o[k] = val(k); }); return o; }

var RUN = {
    quick: function () {
        var f = formOf(["q_target", "q_port", "q_tls"]);
        var b = L.quickCmd({ target: f.q_target, port: f.q_port, tls: !!f.q_tls, family: val("famSel") }, getSrc());
        startJob("quick", b, { target: f.q_target, summary: "quick check port " + b.port, form: f });
    },
    ping: function () {
        var f = formOf(["p_target", "p_mode", "p_count", "p_interval", "p_size", "p_timeout", "p_ttl", "p_tos", "p_df", "p_maxmtu"]);
        var b;
        if (f.p_mode === "pmtu") {
            b = L.pmtuCmd({ target: f.p_target, maxMtu: f.p_maxmtu, family: val("famSel") }, getSrc());
        } else {
            b = L.pingCmd({ target: f.p_target, count: f.p_count, interval: f.p_interval, size: f.p_size, timeout: f.p_timeout, ttl: f.p_ttl, tos: f.p_tos, df: f.p_df, family: val("famSel") }, getSrc());
        }
        startJob("ping", b, { target: f.p_target, mode: f.p_mode, summary: f.p_mode === "pmtu" ? "PMTU " + f.p_target : "ping " + f.p_target + " x" + f.p_count, form: f });
    },
    latency: function () {
        var f = formOf(["l_target", "l_mode", "l_port", "l_count", "l_interval", "l_size", "l_tos"]);
        var b;
        if (f.l_mode === "tcp") {
            b = L.tcpCmd({ target: f.l_target, ports: f.l_port, count: f.l_count, interval: f.l_interval, timeout: 3, family: val("famSel") }, getSrc());
        } else {
            b = L.pingCmd({ target: f.l_target, count: f.l_count, interval: f.l_interval, size: f.l_size, timeout: 2, tos: f.l_tos, family: val("famSel") }, getSrc());
        }
        S.latSeries = [];
        startJob("latency", b, { target: f.l_target, mode: f.l_mode, summary: "latency " + f.l_mode + " " + f.l_target + " x" + f.l_count, form: f });
    },
    trace: function () {
        var f = formOf(["t_target", "t_proto", "t_port", "t_max", "t_q", "t_wait", "t_first", "t_names"]);
        var b = L.traceCmd({ target: f.t_target, proto: f.t_proto, port: f.t_port, maxHops: f.t_max, queries: f.t_q, wait: f.t_wait, firstTtl: f.t_first, resolveNames: f.t_names, family: val("famSel") }, getSrc());
        startJob("trace", b, { target: f.t_target, summary: "traceroute " + f.t_proto + " " + f.t_target, form: f });
    },
    dns: function () {
        var f = formOf(["d_name", "d_type", "d_servers", "d_port", "d_timeout", "d_tcp", "d_dnssec", "d_norec", "d_trace", "d_nsid"]);
        var src = getSrc();
        var b = L.dnsCmd({ name: f.d_name, type: f.d_type, servers: f.d_servers, port: f.d_port, timeout: f.d_timeout, tcp: f.d_tcp, dnssec: f.d_dnssec,
            norecurse: f.d_norec, trace: f.d_trace, nsid: f.d_nsid, family: val("famSel") }, src);
        startJob("dns", b, { target: f.d_name, qtype: f.d_type, summary: "dig " + f.d_name + " " + f.d_type + (f.d_servers ? " @" + f.d_servers : ""), form: f });
    },
    tcp: function () {
        var f = formOf(["c_target", "c_ports", "c_count", "c_timeout", "c_banner"]);
        var b = L.tcpCmd({ target: f.c_target, ports: f.c_ports, count: f.c_count, interval: 0, timeout: f.c_timeout, banner: f.c_banner, family: val("famSel") }, getSrc());
        startJob("tcp", b, { target: f.c_target, summary: "tcp " + f.c_target + " ports " + f.c_ports, form: f });
    },
    http: function () {
        var f = formOf(["h_url", "h_method", "h_http", "h_resolve", "h_proxy", "h_timeout", "h_follow", "h_insecure", "h_verbose"]);
        var b = L.httpCmd({ url: f.h_url, method: f.h_method, http: f.h_http, resolveIp: f.h_resolve, proxy: f.h_proxy, timeout: f.h_timeout,
            follow: f.h_follow, insecure: f.h_insecure, verbose: f.h_verbose, family: val("famSel") }, getSrc());
        startJob("http", b, { target: f.h_url, summary: f.h_method + " " + f.h_url, form: f });
    },
    tls: function () {
        var f = formOf(["s_target", "s_port", "s_sni", "s_ver", "s_alpn", "s_starttls", "s_timeout", "s_scan", "s_ocsp"]);
        var b = L.tlsCmd({ target: f.s_target, port: f.s_port, sni: f.s_sni, version: f.s_ver, alpn: f.s_alpn, starttls: f.s_starttls, timeout: f.s_timeout,
            scan: f.s_scan, status: f.s_ocsp, family: val("famSel") }, getSrc());
        startJob("tls", b, { target: f.s_target + ":" + b.port, summary: "tls " + f.s_target + ":" + b.port + (b.sni ? " sni " + b.sni : ""), form: f });
    },
    capture: function () {
        var f = formOf(["x_iface", "x_noise", "x_host", "x_port", "x_proto", "x_filter", "x_count", "x_dur", "x_snap", "x_maxmb"]);
        if (!f.x_filter) { f.x_filter = buildBpf(); }
        var mgmtIf = /^(eth0|mgmt)$/.test(f.x_iface);
        var b = L.tcpdumpCmd({ iface: f.x_iface, noise: mgmtIf ? "" : f.x_noise, filter: f.x_filter, count: f.x_count, duration: f.x_dur, snaplen: f.x_snap, maxMb: f.x_maxmb });
        if (!b.filter && !window.confirm("No capture filter set. Capture ALL traffic on " + b.iface + " (max " + f.x_dur + " s / " + f.x_maxmb + " MB)?")) { return; }
        S.capId = null; S.capSize = 0; capButtons(false);
        $("capture-preview").textContent = "Waiting for packets\u2026";
        startJob("capture", b, { target: b.iface, summary: "tcpdump -i " + b.iface + (b.filter ? " '" + b.filter + "'" : "") + " (" + f.x_dur + " s, " + f.x_maxmb + " MB)", form: f });
    }
};

function buildBpf() {
    var parts = [], h = val("x_host"), p = val("x_port"), pr = val("x_proto");
    if (h) {
        if (!L.isIP(h)) { throw L.VErr("Host must be an IPv4 or IPv6 address."); }
        parts.push("host " + h);
    }
    if (pr) { parts.push(L.oneOf(pr, ["tcp", "udp", "icmp", "icmp6", "arp"], "Protocol")); }
    if (p) { parts.push("port " + L.int(p, 1, 65535, "Port")); }
    return parts.join(" and ");
}

/* ------------------------------------------------------------------ */
/* renderers                                                           */
/* ------------------------------------------------------------------ */
var RENDER = {};

RENDER.quick = function (out) {
    var r = L.parseQuick(out);
    $("quick-res").innerHTML = r.checks.length ? "<div class=\"cards\">" + r.checks.map(function (c) {
        return card(c.name, "<span style=\"font-size:13px\">" + esc(c.text) + "</span>", c.level);
    }).join("") + "</div>" : "<span class=\"muted\">waiting for results\u2026</span>";
};

RENDER.ping = function (out, done) {
    var meta = (S.last.ping && S.last.ping.meta) || {};
    if (meta.mode === "pmtu") { renderPmtu(out, done); return; }
    var p = L.parsePing(out), series = L.pingSeries(p, done), st = L.stats(series);
    var loss = done && p.lossPct !== null ? p.lossPct : st.lossPct;
    var h = "<div class=\"cards\">" +
        card("Target", esc(p.target || "") + (p.ip && p.ip !== p.target ? " <small>" + esc(p.ip) + "</small>" : "")) +
        card("Replies", (done && p.received !== null ? p.received + "/" + p.sent : st.received + "/" + st.sent)) +
        card("Loss", L.r2(loss, 1), loss > 0 ? (loss >= 100 ? "bad" : "warn") : "ok", "%") +
        card("min / avg / max", p.rtt ? p.rtt.min + " / " + p.rtt.avg + " / " + p.rtt.max : ms(st.min) + " / " + ms(st.avg) + " / " + ms(st.max), "", "ms") +
        card("mdev / jitter", (p.rtt ? p.rtt.mdev : ms(st.stddev)) + " / " + ms(st.jitter), "", "ms") + "</div>";
    if (p.errors.length) {
        h += "<h3>Errors / ICMP messages</h3>" + table(["Seq", "From", "Message"], p.errors.slice(-30).map(function (e) { return [e.seq === null ? "" : e.seq, esc(e.from), esc(e.msg)]; }));
    }
    var rows = p.replies.slice(-100).reverse().map(function (r) {
        return [r.seq, "<span class=\"mono\">" + esc(r.from) + "</span>", r.ttl === null ? "" : r.ttl, ms(r.rtt, 3), r.ts ? new Date(r.ts * 1000).toLocaleTimeString() : ""];
    });
    h += "<h3>Replies (newest first, max 100)</h3>" + table(["Seq", "From", "TTL", "RTT ms", "Time"], rows, [0, 2, 3]);
    if (done && p.received === 0) { h += "<div class=\"note\">No replies: host down, ICMP filtered, or no route. Try the TCP port test or a TCP traceroute.</div>"; }
    $("ping-res").innerHTML = h;
};

function renderPmtu(out, done) {
    var m = /==PMTU (\d+) payload=(\d+) header=(\d+)/.exec(out), f = /==PMTU_FAIL (.*)/.exec(out);
    var steps = String(out).split("\n").filter(function (l) { return /^size \d+ /.test(l); });
    var tp = String(out).split("==TRACEPATH\n")[1] || "";
    var h = "";
    if (m) {
        var mtu = parseInt(m[1], 10), cls = mtu >= 1500 ? "ok" : (mtu >= 1400 ? "warn" : "bad");
        h += "<div class=\"cards\">" + card("Path MTU", mtu, cls, "bytes") + card("Max ICMP payload", m[2], "", "bytes") + card("IP+ICMP header", m[3], "", "bytes") + card("Probes", steps.length + 2) + "</div>";
        if (mtu < 1500) { h += "<div class=\"note\">Path MTU below 1500: typical for tunnels (IPsec, GRE, VXLAN, PPPoE). Check MSS clamping / TCP profile MSS and fragmentation handling on the path.</div>"; }
    } else if (f) {
        h += "<div class=\"cards\">" + card("Path MTU", "n/a", "bad") + "</div><div class=\"err\">" + esc(f[1]) + "</div>";
    } else if (!done) {
        h += "<span class=\"muted\">searching\u2026 " + steps.length + " probes so far</span>";
    }
    if (steps.length) { h += "<h3>Binary search</h3><pre>" + esc(steps.join("\n")) + "</pre>"; }
    if (tp.trim()) { h += "<h3>tracepath</h3><pre>" + esc(tp.trim()) + "</pre>"; }
    $("ping-res").innerHTML = h || "<span class=\"muted\">No result yet.</span>";
}

/* ---- latency ---- */
function latSeries(out, done) {
    var meta = (S.last.latency && S.last.latency.meta) || {};
    if (meta.mode === "tcp") {
        var t = L.parseTcp(out);
        return { series: t.probes.map(function (p) { return { seq: p.seq, rtt: p.state === "open" ? p.time : null, state: p.state, err: p.err }; }), err: t.error };
    }
    var p = L.parsePing(out);
    return { series: L.pingSeries(p, done), err: p.errors.length && !p.replies.length ? p.errors[0].msg : null, ping: p };
}
RENDER.latency = function (out, done) {
    var r = latSeries(out, done);
    S.latSeries = r.series;
    if (r.err) { setErr("latency", r.err); }
    renderLatency();
};
/* in-place updates: the containers and card slots stay in the DOM, and an element is
 * only rewritten when its HTML actually changed. Rebuilding the whole block on every
 * poll (once a second) replaced nodes under the scroll position and made the page jump. */
function setHtml(el, html) {
    if (!el || el._last === html) { return; }
    el._last = html;
    el.innerHTML = html;
}
function setCards(el, list) {
    while (el.children.length > list.length) { el.removeChild(el.lastChild); }
    while (el.children.length < list.length) { el.appendChild(document.createElement("div")); }
    list.forEach(function (html, i) {
        var d = el.children[i];
        if (d._last === html) { return; }
        d._last = html;
        var tmp = document.createElement("div");
        tmp.innerHTML = html;
        d.className = tmp.firstChild.className;
        d.innerHTML = tmp.firstChild.innerHTML;
    });
}
function renderLatency() {
    var series = S.latSeries || [];
    var st = L.stats(series);
    var lv = function (x, w, b) { return x === undefined ? "" : (x >= b ? "bad" : (x >= w ? "warn" : "ok")); };
    setCards($("latency-cards"), [
        card("Probes", st.received + "/" + st.sent),
        card("Loss", L.r2(st.lossPct, 2), lv(st.lossPct, 0.5, 2), "%"),
        card("min", ms(st.min), "", "ms"),
        card("avg", ms(st.avg), "", "ms"),
        card("p95", ms(st.p95), "", "ms"),
        card("max", ms(st.max), "", "ms"),
        card("Jitter (IPDV)", ms(st.jitter), lv(st.jitter, 10, 30), "ms"),
        card("Jitter RFC 3550", ms(st.jitterRfc3550), "", "ms"),
        card("Std dev", ms(st.stddev), "", "ms"),
        card("MOS (est.)", st.mos ? L.r2(st.mos, 2) : "\u2013", st.mos ? (st.mos >= 4 ? "ok" : (st.mos >= 3.6 ? "warn" : "bad")) : "")
    ]);
    var h = "";
    if (st.received) {
        h = "<h3>Percentiles</h3>" + table(["p50", "p90", "p95", "p99", "max IPDV", "longest loss burst"],
            [[ms(st.p50), ms(st.p90), ms(st.p95), ms(st.p99), ms(st.ipdvMax), st.maxLossBurst]], [0, 1, 2, 3, 4, 5]);
        var errs = series.filter(function (x) { return x.err; }).slice(-5);
        if (errs.length) { h += "<div class=\"note\">Last TCP errors: " + errs.map(function (x) { return "#" + x.seq + " " + esc(x.state) + " " + esc(x.err); }).join(" \u00b7 ") + "</div>"; }
    }
    setHtml($("latency-res"), h);
    drawLatChart(series, st);
    drawHist(series);
}

function canvasCtx(cv) {
    var dpr = window.devicePixelRatio || 1;
    /* the logical height comes from the HTML attribute once. Setting cv.height below rewrites
     * that attribute to the device-pixel height, so reading it again on the next poll made the
     * canvas grow by dpr on every draw (visible at 125-150 % scaling) until it hit the max size. */
    if (!cv._logicalH) { cv._logicalH = parseInt(cv.getAttribute("height"), 10) || 120; }
    var w = cv.clientWidth || 600, h = cv._logicalH;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr); cv.style.height = h + "px"; }
    var c = cv.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
    c.font = "10px Verdana, sans-serif";
    return { c: c, w: w, h: h };
}
function niceMax(x) { if (x <= 0) { return 1; } var p = Math.pow(10, Math.floor(Math.log10(x))), n = x / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; }

function drawLatChart(series, st) {
    var cv = $("latChart"); if (!cv || !cv.offsetParent) { return; }
    var g = canvasCtx(cv), c = g.c, W = g.w, H = g.h, pl = 44, pr = 8, pt = 8, pb = 18;
    var n = series.length;
    if (!n) { c.fillStyle = "#666"; c.fillText("no data yet", W / 2 - 25, H / 2); return; }
    var ymax = niceMax((st.max || 1) * 1.1);
    var x = function (i) { return pl + (n <= 1 ? 0 : i * (W - pl - pr) / (n - 1)); };
    var y = function (v) { return H - pb - v / ymax * (H - pt - pb); };
    c.strokeStyle = "#e3e2de"; c.fillStyle = "#666"; c.lineWidth = 1;
    for (var k = 0; k <= 4; k++) {
        var v = ymax * k / 4, yy = Math.round(y(v)) + 0.5;
        c.beginPath(); c.moveTo(pl, yy); c.lineTo(W - pr, yy); c.stroke();
        c.fillText(L.r2(v, v < 10 ? 2 : 0) + " ms", 2, yy + 3);
    }
    c.fillText("#" + series[0].seq, pl, H - 4);
    c.fillText("#" + series[n - 1].seq, W - pr - 40, H - 4);
    /* lost probes */
    c.strokeStyle = "rgba(192,57,43,.55)";
    series.forEach(function (s, i) { if (s.rtt === null) { var xx = Math.round(x(i)) + 0.5; c.beginPath(); c.moveTo(xx, pt); c.lineTo(xx, H - pb); c.stroke(); } });
    /* reference lines */
    if (st.p95 !== undefined) { c.strokeStyle = "#9fc0f0"; c.setLineDash([4, 3]); c.beginPath(); c.moveTo(pl, y(st.p95)); c.lineTo(W - pr, y(st.p95)); c.stroke(); }
    if (st.avg !== undefined) { c.strokeStyle = "#e0a800"; c.beginPath(); c.moveTo(pl, y(st.avg)); c.lineTo(W - pr, y(st.avg)); c.stroke(); }
    c.setLineDash([]);
    /* RTT line (downsampled to min/max per pixel column when dense) */
    c.strokeStyle = "#3366cc"; c.lineWidth = 1.2;
    var cols = Math.max(1, Math.floor(W - pl - pr));
    if (n > cols * 2) {
        var per = n / cols;
        for (var col = 0; col < cols; col++) {
            var a = Math.floor(col * per), b = Math.floor((col + 1) * per), lo = Infinity, hi = -Infinity;
            for (var i2 = a; i2 < b; i2++) { var r = series[i2].rtt; if (r !== null) { if (r < lo) { lo = r; } if (r > hi) { hi = r; } } }
            if (hi >= lo) { c.beginPath(); c.moveTo(pl + col + 0.5, y(lo)); c.lineTo(pl + col + 0.5, y(hi) - 0.5); c.stroke(); }
        }
    } else {
        c.beginPath(); var pen = false;
        series.forEach(function (s, i) { if (s.rtt === null) { pen = false; return; } if (!pen) { c.moveTo(x(i), y(s.rtt)); pen = true; } else { c.lineTo(x(i), y(s.rtt)); } });
        c.stroke();
        if (n <= 300) { c.fillStyle = "#3366cc"; series.forEach(function (s, i) { if (s.rtt !== null) { c.fillRect(x(i) - 1.5, y(s.rtt) - 1.5, 3, 3); } }); }
    }
}
function drawHist(series) {
    var cv = $("latHist"); if (!cv || !cv.offsetParent) { return; }
    var g = canvasCtx(cv), c = g.c, W = g.w, H = g.h, hist = L.histogram(series, 30);
    if (!hist.length) { return; }
    var mx = Math.max.apply(null, hist.map(function (b) { return b.count; })), bw = (W - 20) / hist.length;
    c.fillStyle = "#3366cc";
    hist.forEach(function (b, i) { var bh = b.count / mx * (H - 22); c.fillRect(10 + i * bw + 1, H - 14 - bh, Math.max(1, bw - 2), bh); });
    c.fillStyle = "#666";
    c.fillText(L.r2(hist[0].from, 2) + " ms", 10, H - 2);
    var t = L.r2(hist[hist.length - 1].to, 2) + " ms"; c.fillText(t, W - 10 - c.measureText(t).width, H - 2);
}
function latencyCsv() {
    var s = S.latSeries || [];
    if (!s.length) { return; }
    var meta = (S.last.latency && S.last.latency.meta) || {};
    var rows = ["seq,rtt_ms,status"].concat(s.map(function (x) { return x.seq + "," + (x.rtt === null ? "" : x.rtt) + "," + (x.rtt === null ? (x.state || "lost") : "ok"); }));
    download("latency-" + String(meta.target || "target").replace(/[^A-Za-z0-9._-]/g, "_") + "-" + stamp() + ".csv", rows.join("\n") + "\n", "text/csv");
}

/* ---- traceroute ---- */
RENDER.trace = function (out, done) {
    var t = L.parseTrace(out);
    var dst = t.header ? (/\(([^)]+)\)/.exec(t.header) || [])[1] : null;
    var maxAvg = Math.max.apply(null, [1].concat(t.hops.map(function (h) { return h.max || 0; })));
    var reached = false;
    var rows = t.hops.map(function (h) {
        var ips = h.hosts.map(function (x) { return x.ip; });
        if (dst && ips.indexOf(dst) >= 0) { reached = true; }
        var hostTxt = h.hosts.length ? h.hosts.map(function (x) { return esc(x.name) + (x.name !== x.ip ? " <span class=\"muted\">(" + esc(x.ip) + ")</span>" : ""); }).join("<br>") : "<span class=\"muted\">*</span>";
        var probes = h.probes.map(function (p) { return p.rtt === null ? "*" : L.r2(p.rtt, 2) + (p.flag ? " " + p.flag : ""); }).join("  ");
        var bar = h.avg !== undefined ? "<span class=\"bar\" style=\"width:" + Math.max(1, Math.round(h.avg / maxAvg * 120)) + "px\"></span>" : "";
        var flags = h.probes.filter(function (p) { return p.flag; }).map(function (p) { return p.flag; });
        return [h.ttl, hostTxt, "<span class=\"mono\">" + esc(probes) + "</span>", ms(h.avg), bar,
            h.loss === 100 ? badge("no reply", "warn") : (h.loss > 0 ? badge(L.r2(h.loss, 0) + "% loss", "warn") : "") + (flags.length ? badge(flags[0], "bad") : "")];
    });
    var h = (t.header ? "<div class=\"note\" style=\"margin-top:0\">" + esc(t.header) + "</div>" : "") +
        (done ? "<div class=\"row\" style=\"margin:4px 0 8px\">" + (reached ? badge("destination reached in " + t.hops.length + " hops", "ok") : badge("destination not reached", "warn")) + "</div>" : "") +
        table(["TTL", "Hop", "Probes (ms)", "avg ms", "", "Note"], rows, [0, 3]);
    if (t.errors.length) { h += "<div class=\"err\">" + esc(t.errors.slice(0, 5).join("\n")) + "</div>"; }
    if (done && !reached) { h += "<div class=\"note\">A sequence of * at the end often means a firewall drops the probe type. Try TCP SYN to the service port. !H/!N/!X = host/net unreachable / administratively prohibited.</div>"; }
    $("trace-res").innerHTML = h;
};

/* ---- DNS ---- */
RENDER.dns = function (out, done) {
    var d = L.parseDig(out), meta = (S.last.dns && S.last.dns.meta) || {};
    var qtype = String(meta.qtype || "").toUpperCase();
    var sig = function (r) {
        return r.answers.filter(function (a) { return !qtype || qtype === "ANY" || a.type === qtype || a.type === "CNAME"; })
            .map(function (a) { return a.type + " " + a.data.toLowerCase(); }).sort().join("|");
    };
    var sigs = {}, ok = d.runs.filter(function (r) { return r.status; });
    ok.forEach(function (r) { sigs[sig(r)] = (sigs[sig(r)] || 0) + 1; });
    var differ = Object.keys(sigs).length > 1;
    var h = "";
    if (d.runs.length > 1) {
        h += "<h3 style=\"margin-top:0\">Comparison</h3>" + table(["Server", "Status", "Time ms", "Flags", "Answer"], d.runs.map(function (r) {
            var st = r.status || (r.error ? "ERROR" : (done ? "?" : "\u2026"));
            return [esc(r.server), badge(st, dnsLvl(st)), r.queryMs === null ? "" : r.queryMs, flagsHtml(r.flags),
                "<span class=\"mono\">" + esc(r.answers.filter(function (a) { return !qtype || a.type === qtype || qtype === "ANY"; }).map(function (a) { return a.data; }).join(", ") || (r.error || "")) + "</span>"];
        }), [2]);
        if (done && ok.length > 1) { h += "<div class=\"row\" style=\"margin:6px 0\">" + (differ ? badge("answers differ between servers", "warn") : badge("all servers return the same answer", "ok")) + "</div>"; }
    }
    d.runs.forEach(function (r) {
        var st = r.status || (r.error ? "ERROR" : "");
        h += "<h3>" + esc(r.server) + (r.usedServer ? " <span class=\"muted\" style=\"text-transform:none\">via " + esc(r.usedServer) + "</span>" : "") + "</h3>";
        h += "<div class=\"row\" style=\"margin:0 0 6px\">" + (st ? badge(st, dnsLvl(st)) : "") + flagsHtml(r.flags) + (r.queryMs !== null ? badge(r.queryMs + " ms") : "") +
            (r.flags.indexOf("ad") >= 0 ? badge("DNSSEC validated (AD)", "ok") : "") + (r.error ? badge(r.error, "bad") : "") + "</div>";
        var recs = r.answers.length ? r.answers : r.trace;
        if (recs.length) {
            h += table(["Name", "TTL", "Type", "Data"], recs.slice(0, 300).map(function (a) {
                return ["<span class=\"mono\">" + esc(a.name) + "</span>", a.ttl, esc(a.type), "<span class=\"mono\">" + esc(a.data) + "</span>"];
            }), [1]);
        } else if (r.authority.length) {
            h += "<div class=\"note\">No answer. Authority section:</div>" + table(["Name", "TTL", "Type", "Data"], r.authority.map(function (a) { return [esc(a.name), a.ttl, esc(a.type), "<span class=\"mono\">" + esc(a.data) + "</span>"]; }), [1]);
        }
    });
    if (d.resolv.length && !(meta.form && meta.form.d_servers)) { h += "<div class=\"note\">System resolver: " + esc(d.resolv.join(" \u00b7 ")) + "</div>"; }
    $("dns-res").innerHTML = h || "<span class=\"muted\">waiting\u2026</span>";
};
function dnsLvl(s) { return s === "NOERROR" ? "ok" : (s === "NXDOMAIN" ? "warn" : (s ? "bad" : "")); }
function flagsHtml(f) { return (f || []).map(function (x) { return badge(x, "info"); }).join(""); }

/* ---- TCP ---- */
RENDER.tcp = function (out, done) {
    var t = L.parseTcp(out), byPort = {}, order = [];
    t.probes.forEach(function (p) {
        if (!byPort[p.port]) { byPort[p.port] = { port: p.port, list: [] }; order.push(p.port); }
        byPort[p.port].list.push(p);
    });
    var cnt = { open: 0, closed: 0, filtered: 0, error: 0 };
    var rows = order.map(function (port) {
        var x = byPort[port], last = x.list[x.list.length - 1];
        var opens = x.list.filter(function (p) { return p.state === "open"; }).map(function (p) { return p.time; });
        cnt[last.state] = (cnt[last.state] || 0) + 1;
        var lvl = { open: "ok", closed: "bad", filtered: "warn", error: "bad" }[last.state] || "";
        var times = opens.length ? L.r2(opens.reduce(function (a, b) { return a + b; }, 0) / opens.length, 2) + (opens.length > 1 ? " <span class=\"muted\">(" + L.r2(Math.min.apply(null, opens), 2) + "\u2013" + L.r2(Math.max.apply(null, opens), 2) + ")</span>" : "") : "\u2013";
        var states = x.list.length > 1 ? " <span class=\"muted\">" + opens.length + "/" + x.list.length + " open</span>" : "";
        return [port, esc(SERVICES[port] || ""), badge(last.state, lvl) + states, times, "<span class=\"mono\">" + esc(last.banner || last.err || "") + "</span>"];
    });
    var h = "<div class=\"cards\">" + card("open", cnt.open, cnt.open ? "ok" : "") + card("closed (RST)", cnt.closed, cnt.closed ? "bad" : "") +
        card("filtered (timeout)", cnt.filtered, cnt.filtered ? "warn" : "") + (cnt.error ? card("error", cnt.error, "bad") : "") +
        (t.resolved ? card("Resolved", esc(t.resolved.addr), "", L.r2(t.resolved.time, 1) + " ms") : "") + "</div>";
    if (t.error) { h += "<div class=\"err\">" + esc(t.error) + "</div>"; }
    h += table(["Port", "Service", "State", "Connect ms", "Banner / error"], rows, [0, 3]);
    $("tcp-res").innerHTML = h;
};

/* ---- HTTP ---- */
RENDER.http = function (out, done) {
    if (!done) { $("http-res").innerHTML = "<span class=\"muted\">waiting for response\u2026</span>"; return; }
    var r = L.parseCurl(out), m = r.metrics, h = "";
    var code = m.http_code || 0;
    var lvl = code >= 500 ? "bad" : (code >= 400 ? "warn" : (code >= 300 ? "info" : (code >= 200 ? "ok" : "bad")));
    h += "<div class=\"cards\">" + card("Status", code ? code : "\u2013", lvl, r.status ? r.status.replace(/^HTTP\/[\d.]+ \d+ ?/, "") : "") +
        card("Total", ms((m.time_total || 0) * 1000, 1), "", "ms") +
        card("HTTP", esc(m.http_version || "\u2013")) +
        card("Remote", esc((m.remote_ip || "\u2013") + (m.remote_port ? ":" + m.remote_port : ""))) +
        (m.ssl_verify_result !== undefined && /^https/i.test(m.url_effective || "") ? card("Cert verify", m.ssl_verify_result === 0 ? "OK" : "code " + m.ssl_verify_result, m.ssl_verify_result === 0 ? "ok" : "warn") : "") + "</div>";
    if (r.error) { h += "<div class=\"err\">curl: " + esc(r.error) + (r.rc ? " (exit " + r.rc + ")" : "") + "</div>"; }
    if (r.phases) {
        var total = Math.max(1, r.phases.reduce(function (a, b) { return a + b.ms; }, 0)), off = 0;
        h += "<h3>Timing</h3><div class=\"wf\">" + r.phases.map(function (p) {
            var s = "<div>" + esc(p.name) + "</div><div class=\"track\"><div class=\"seg\" style=\"left:" + (off / total * 100) + "%;width:" + Math.max(0.3, p.ms / total * 100) + "%\"></div></div><div class=\"num\" style=\"text-align:right\">" + L.r2(p.ms, 1) + " ms</div>";
            off += p.ms; return s;
        }).join("") + "</div>";
    }
    h += "<h3>Details</h3>" + kv([["Effective URL", m.url_effective], ["Local IP", m.local_ip], ["Connections", m.num_connects], ["Redirects", m.num_redirects],
        ["Downloaded", m.size_download !== undefined ? L.fmtBytes(m.size_download) : ""], ["Content type", m.content_type]]);
    if (r.headers.length) { h += "<h3>Response headers</h3><pre>" + esc(r.headers.join("\n")) + "</pre>"; }
    $("http-res").innerHTML = h;
};

/* ---- TLS ---- */
RENDER.tls = function (out, done) {
    var r = L.parseTls(out), i = r.info, h = "";
    if (!done && !i.protocol && !r.certs.length) { $("tls-res").innerHTML = "<span class=\"muted\">handshake running\u2026</span>"; return; }
    var hs = !!(i.protocol && i.cipher);
    var weak = /TLSv1(\.0|\.1)?$|SSLv/.test(i.protocol || "");
    h += "<div class=\"cards\">" + card("Handshake", hs ? "OK" : "failed", hs ? "ok" : "bad") +
        card("Protocol", esc(i.protocol || "\u2013"), weak ? "warn" : "") +
        card("Cipher", "<span style=\"font-size:12px\">" + esc(i.cipher || "\u2013") + "</span>") +
        card("Verify", i.verifyCode === undefined ? "\u2013" : (i.verifyCode === 0 ? "OK" : "code " + i.verifyCode), i.verifyCode === 0 ? "ok" : (i.verifyCode === undefined ? "" : "warn")) +
        (r.certs[0] && r.certs[0].daysLeft !== undefined ? card("Leaf expires", r.certs[0].daysLeft, r.certs[0].daysLeft < 0 ? "bad" : (r.certs[0].daysLeft < 30 ? "warn" : "ok"), "days") : "") + "</div>";
    if (i.errors && !hs) { h += "<div class=\"err\">" + esc(i.errors.join("\n")) + "</div>"; }
    var hostOk = r.checkhost === null ? null : /does match/.test(r.checkhost);
    h += kv([
        ["Verify result", i.verify ? i.verify + " (" + i.verifyCode + ")" : ""],
        ["Name check", r.checkhost === null ? "" : badge(hostOk ? "match" : "NO match", hostOk ? "ok" : "bad") + " " + esc(r.checkhost), true],
        ["ALPN", i.alpn], ["Server temp key", i.tempKey], ["Peer signature", [i.sigType, i.sigDigest].filter(Boolean).join(" / ")],
        ["Public key", i.pubKeyBits ? i.pubKeyBits + " bit" : ""], ["Secure renegotiation", i.secureReneg === undefined ? "" : (i.secureReneg ? "supported" : "NOT supported")],
        ["OCSP", [i.ocsp, i.ocspCert].filter(Boolean).join(", ")], ["Local OpenSSL", r.local]
    ]);
    if (r.scan.length) {
        h += "<h3>Protocol versions</h3>" + table(["Version", "Result", "Negotiated cipher / detail"], r.scan.map(function (s) {
            var old = s.version === "tls1" || s.version === "tls1_1";
            var lv = s.result === "OK" ? (old ? "warn" : "ok") : (s.result === "UNSUPPORTED_LOCAL" ? "" : "info");
            var lbl = s.result === "OK" ? "accepted" + (old ? " (deprecated)" : "") : (s.result === "UNSUPPORTED_LOCAL" ? "not testable (local OpenSSL policy)" : "rejected by server");
            return [{ tls1: "TLS 1.0", tls1_1: "TLS 1.1", tls1_2: "TLS 1.2", tls1_3: "TLS 1.3" }[s.version] || esc(s.version), badge(lbl, lv), "<span class=\"mono\">" + esc(s.result === "OK" ? s.cipher : s.detail) + "</span>"];
        }));
    }
    if (i.chain && i.chain.length) {
        h += "<h3>Chain sent by server</h3>" + table(["#", "Subject", "Issuer"], i.chain.map(function (c) { return [c.depth, "<span class=\"mono\">" + esc(c.subject) + "</span>", "<span class=\"mono\">" + esc(c.issuer || "") + "</span>"]; }), [0]);
    }
    if (r.certs.length) {
        h += "<h3>Certificates</h3>" + r.certs.map(function (c, idx) {
            var dl = c.daysLeft, lv = dl === undefined ? "" : (dl < 0 ? "bad" : (dl < 30 ? "warn" : "ok"));
            return "<div class=\"cert\"><div class=\"row\" style=\"margin:0 0 6px\">" + badge(idx === 0 ? "leaf" : "chain #" + idx, "info") + (dl !== undefined ? badge(dl < 0 ? "expired " + (-dl) + " days ago" : dl + " days left", lv) : "") +
                (c.selfSigned ? badge("self-signed", "warn") : "") + "</div>" +
                kv([["Subject", c.subject], ["Issuer", c.issuer], ["Valid", (c.notBefore || "") + "  \u2192  " + (c.notAfter || "")], ["SAN", c.san], ["Key", [c.key, c.curve].filter(Boolean).join(", ")],
                    ["Signature", c.sigalg], ["Serial", c.serial], ["SHA-256", c.sha256]]) + "</div>";
        }).join("");
    }
    $("tls-res").innerHTML = h;
};

/* ---- capture ---- */
var capPoll = 0;
RENDER.capture = function (out, done) {
    var st = {}, m;
    if ((m = /(\d+) packets? captured/.exec(out))) { st.captured = parseInt(m[1], 10); }
    if ((m = /(\d+) packets? received by filter/.exec(out))) { st.received = parseInt(m[1], 10); }
    if ((m = /(\d+) packets? dropped by kernel/.exec(out))) { st.dropped = parseInt(m[1], 10); }
    if ((m = /==PCAP (\d+)/.exec(out))) { S.capSize = parseInt(m[1], 10); }
    var listening = /listening on (\S+)/.exec(out);
    var j = S.jobs.capture, meta = (S.last.capture && S.last.capture.meta) || {};
    $("capture-cards").innerHTML =
        card("State", done ? "finished" : (listening ? "capturing" : "starting"), done ? "" : "ok") +
        card("Interface", esc(listening ? listening[1].replace(/,$/, "") : (meta.target || ""))) +
        card("Captured", st.captured === undefined ? (S.capPkts === undefined ? "\u2013" : S.capPkts) : st.captured) +
        (st.dropped !== undefined ? card("Dropped by kernel", st.dropped, st.dropped ? "warn" : "") : "") +
        card("File", S.capSize ? L.fmtBytes(S.capSize) : "\u2013") +
        (j ? card("Elapsed", dur(Date.now() - j.t0)) : "");
    var errs = String(out).split("\n").filter(function (l) { return /error|not enough|syntax|no such device|permission/i.test(l); });
    $("capture-res").innerHTML = errs.length ? "<div class=\"err\">" + esc(errs.slice(0, 5).join("\n")) + "</div>" : "";
    if (!done && j) {
        capPoll++;
        if (val("x_live") && capPoll % 2 === 0) { capturePreview(j.id); }
        S.capId = j.id; capButtons(true, true);
    }
};
function capturePreview(id) {
    id = id || S.capId; if (!id) { return; }
    bash(L.pcapPreviewScript(id, val("x_lines"), val("x_verbose"))).then(function (t) {
        if (/==NOPCAP/.test(t)) { $("capture-preview").textContent = "No capture file (yet)."; return; }
        var c = /==COUNT (\d+)/.exec(t), body = t.split("==LINES\n")[1] || "";
        if (c) { S.capPkts = parseInt(c[1], 10); }
        var pre = $("capture-preview"), atBottom = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
        pre.textContent = (c ? "# " + c[1] + " packets in file, showing the last " + val("x_lines") + "\n" : "") + (body || "(no packets yet)");
        if (atBottom) { pre.scrollTop = pre.scrollHeight; }
    }, function (e) { $("capture-preview").textContent = "preview failed: " + e.message; });
}
function capButtons(on, running) {
    $("x_dl").disabled = !on || !!running;
    $("x_top").disabled = !on;
    $("x_del").disabled = !on || !!running;
}
function captureDone(id) {
    S.capId = id; capButtons(true, false);
    capturePreview(id);
}
function captureDownload(id, size) {
    id = id || S.capId; size = size || S.capSize;
    if (!id) { return; }
    var chunk = 1048576, n = Math.max(1, Math.ceil(size / chunk)), parts = [], i = 0;
    var btn = $("x_dl"); var lbl = btn.textContent;
    audit("capture-download", id, L.fmtBytes(size), id);
    function next() {
        btn.textContent = "Downloading " + (i + 1) + "/" + n + "\u2026";
        return bash(L.pcapChunkScript(id, i, chunk)).then(function (b64) {
            b64 = b64.replace(/\s+/g, "");
            var bin = atob(b64), u = new Uint8Array(bin.length);
            for (var k = 0; k < bin.length; k++) { u[k] = bin.charCodeAt(k); }
            parts.push(u); i++;
            if (u.length === chunk && i < 10000 && (i < n || !size)) { return next(); }
            return null;
        });
    }
    btn.disabled = true;
    next().then(function () {
        download("netdiag-" + id + ".pcap", new Blob(parts, { type: "application/vnd.tcpdump.pcap" }));
        log("capture " + id + " downloaded (" + L.fmtBytes(parts.reduce(function (a, b) { return a + b.length; }, 0)) + ")");
    }, function (e) { setErr("capture", "download failed: " + e.message); }).then(function () { btn.textContent = lbl; btn.disabled = false; });
}
function captureTop() {
    if (!S.capId) { return; }
    bash(L.pcapTopScript(S.capId)).then(function (t) {
        showDialog("Top conversations \u2013 " + S.capId, t.trim() ? "packets  source > destination\n" + t : "no packets");
    }, function (e) { setErr("capture", e.message); });
}
function deleteJob(id, cb) {
    audit("job-delete", id, "", id);
    return bash(L.jobDeleteScript(id)).then(function () { log("job " + id + " deleted"); if (cb) { cb(); } }, function (e) { alert("delete failed: " + e.message); });
}

/* ------------------------------------------------------------------ */
/* jobs view                                                           */
/* ------------------------------------------------------------------ */
var JOBS = [];
function loadJobs() {
    $("jobsBody").innerHTML = "<span class=\"spin\"></span>";
    bash(L.jobListScript()).then(function (t) {
        var r = L.parseJobList(t);
        JOBS = r.jobs;
        var rows = r.jobs.map(function (j, idx) {
            var running = j.rc === null;
            var st = running ? badge("running", "ok") : (j.rc === 0 ? badge("done", "") : badge("rc " + j.rc, j.rc === 130 ? "warn" : "bad"));
            var act = "<button class=\"small\" data-jv=\"" + idx + "\">Output</button> " +
                (j.pcapBytes ? "<button class=\"small\" data-jd=\"" + idx + "\"" + (running ? " disabled" : "") + ">pcap</button> " : "") +
                (running ? "<button class=\"small\" data-js=\"" + idx + "\">Stop</button> " : "") +
                "<button class=\"small danger\" data-jx=\"" + idx + "\"" + (running ? " disabled" : "") + ">Delete</button>";
            return ["<span class=\"mono\">" + esc(j.id) + "</span>", esc(j.meta.tool || ""), esc(j.meta.summary || ""), fmtTime(j.meta.started || j.mtime), st,
                L.fmtBytes(j.outBytes), j.pcapBytes ? L.fmtBytes(j.pcapBytes) : "", act];
        });
        $("jobsBody").innerHTML = table(["Job", "Tool", "Summary", "Started", "State", "Output", "pcap", ""], rows, [5, 6]) +
            "<div class=\"note\">Free space on /shared: " + L.fmtBytes(r.freeBytes) + "</div>";
    }, function (e) { $("jobsBody").innerHTML = "<div class=\"err\">" + esc(e.message) + "</div>"; });
}
function jobsClick(ev) {
    var b = ev.target.closest("button"); if (!b) { return; }
    var j;
    if (b.hasAttribute("data-jv")) {
        j = JOBS[+b.getAttribute("data-jv")];
        bash(L.jobPollScript(j.id, Math.max(0, j.outBytes - 1048576), 1048576)).then(function (t) {
            var p = L.parsePoll(t); showDialog("Output \u2013 " + j.id + (j.outBytes > 1048576 ? " (last 1 MB)" : ""), cleanRaw(p.data) || "(empty)");
        });
    } else if (b.hasAttribute("data-jd")) {
        j = JOBS[+b.getAttribute("data-jd")]; S.capId = j.id; captureDownload(j.id, j.pcapBytes);
    } else if (b.hasAttribute("data-js")) {
        j = JOBS[+b.getAttribute("data-js")];
        var tool = Object.keys(S.jobs).filter(function (k) { return S.jobs[k].id === j.id; })[0];
        if (tool) { stopJob(tool); setTimeout(loadJobs, 3000); }
        else { bash(L.jobStopScript(j.id)).then(loadJobs); }
    } else if (b.hasAttribute("data-jx")) {
        j = JOBS[+b.getAttribute("data-jx")];
        if (window.confirm("Delete job " + j.id + (j.pcapBytes ? " including its capture file" : "") + "?")) { deleteJob(j.id, loadJobs); }
    }
}
function cleanFinished() {
    var fin = JOBS.filter(function (j) { return j.rc !== null; });
    if (!fin.length || !window.confirm("Delete " + fin.length + " finished job(s) and their files?")) { return; }
    fin.reduce(function (p, j) { return p.then(function () { return deleteJob(j.id); }); }, Promise.resolve()).then(loadJobs);
}

/* ------------------------------------------------------------------ */
/* misc UI behaviour                                                   */
/* ------------------------------------------------------------------ */
function pingModeUi() {
    var pm = $("p_mode").value === "pmtu";
    qa(".pm").forEach(function (e) { e.classList.toggle("hidden", pm); });
    qa(".mm").forEach(function (e) { e.classList.toggle("hidden", !pm); });
}
function latModeUi() {
    var tcp = $("l_mode").value === "tcp";
    qa(".lt").forEach(function (e) { e.classList.toggle("hidden", !tcp); });
    qa(".li").forEach(function (e) { e.classList.toggle("hidden", tcp); });
}

function init() {
    if (window.self !== window.top) {
        document.documentElement.classList.add("embedded");
        $("btnPopout").classList.remove("hidden");
    }
    $("btnPopout").onclick = function () { window.open(location.href.replace(/#.*$/, "") + "#" + S.view, "_blank"); };
    $("btnRefresh").onclick = function () { refreshDevice(); };
    qa("#tabs button").forEach(function (b) { b.onclick = function () { showView(b.getAttribute("data-view")); }; });
    $("srcSel").onchange = srcHint;
    $("d_type").innerHTML = L.DNS_TYPES.map(function (t) { return "<option" + (t === "A" ? " selected" : "") + ">" + t + "</option>"; }).join("");
    $("s_starttls").innerHTML = L.STARTTLS.map(function (t) { return "<option value=\"" + t + "\">" + (t || "none") + "</option>"; }).join("");
    $("q_port").addEventListener("input", function () {
        $("q_tls").checked = [443, 8443, 465, 636, 993, 995, 990, 3269, 4433, 5061, 6443, 9443].indexOf(parseInt($("q_port").value, 10)) >= 0;
    });
    $("p_mode").onchange = pingModeUi; $("l_mode").onchange = latModeUi;
    $("d_useSys").onclick = function () { $("d_servers").value = (S.sysDns.nameServers || []).join(","); };
    $("d_usePub").onclick = function () {
        var cur = $("d_servers").value.split(/[\s,;]+/).filter(Boolean);
        if (!cur.length) { cur = (S.sysDns.nameServers || []).slice(); }
        ["1.1.1.1", "8.8.8.8", "9.9.9.9"].forEach(function (x) { if (cur.indexOf(x) < 0) { cur.push(x); } });
        $("d_servers").value = cur.slice(0, 8).join(",");
    };

    qa("[data-run]").forEach(function (b) {
        b.onclick = function () {
            var tool = b.getAttribute("data-run");
            setErr(tool, "");
            try { RUN[tool](); }
            catch (e) { setErr(tool, e.validation ? e.message : "error: " + e.message); if (!e.validation && window.console) { console.error(e); } }
        };
    });
    qa("[data-stop]").forEach(function (b) { b.onclick = function () { stopJob(b.getAttribute("data-stop")); }; });
    qa("[data-copy]").forEach(function (b) {
        b.onclick = function () {
            var t = cleanRaw((S.last[b.getAttribute("data-copy")] || {}).out || "");
            if (navigator.clipboard) { navigator.clipboard.writeText(t).then(function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1200); }); }
        };
    });
    qa("[data-save]").forEach(function (b) {
        b.onclick = function () {
            var tool = b.getAttribute("data-save"), l = S.last[tool]; if (!l || !l.out) { return; }
            var head = "# TMOS Network Diagnostics " + L.VERSION + " \u2013 " + tool + "\n# device: " + (S.dev.hostname || "") + "\n# date: " + new Date().toISOString() + "\n\n";
            download("netdiag-" + tool + "-" + stamp() + ".txt", head + String(l.out).replace(/^==CMD /mg, "# ") + "\n");
        };
    });
    qa("pre.cmd").forEach(function (p) { p.style.cursor = "pointer"; });
    document.addEventListener("click", function (ev) {
        var p = ev.target.closest && ev.target.closest("pre.cmd"); if (!p) { return; }
        var tool = p.id.replace(/-cmd$/, ""), l = S.last[tool];
        showDialog("Executed script \u2013 " + tool, l && l.script ? l.script : p.textContent + "\n\n(full script not available for a resumed job)");
    });
    $("dlgClose").onclick = function () { var d = $("dlg"); if (d.close) { d.close(); } else { d.removeAttribute("open"); } };
    qa("[data-csv]").forEach(function (b) { b.onclick = latencyCsv; });
    qa("[data-show]").forEach(function (b) { b.onclick = function () { showIf(b.getAttribute("data-show")); }; });
    $("j_reload").onclick = loadJobs; $("j_clean").onclick = cleanFinished;
    $("jobsBody").addEventListener("click", jobsClick);
    $("x_dl").onclick = function () { captureDownload(); };
    $("x_top").onclick = captureTop;
    $("x_del").onclick = function () {
        if (S.capId && window.confirm("Delete capture job " + S.capId + " and its pcap file?")) {
            deleteJob(S.capId, function () { S.capId = null; capButtons(false); $("capture-preview").textContent = "Deleted."; $("capture-cards").innerHTML = ""; });
        }
    };
    $("x_refresh").onclick = function () { capturePreview(); };
    ["x_host", "x_port", "x_proto"].forEach(function (k) {
        $(k).addEventListener("change", function () { try { $("x_filter").value = buildBpf(); setErr("capture", ""); } catch (e) { setErr("capture", e.message); } });
    });
    window.addEventListener("resize", function () { if (S.view === "latency") { renderLatency(); } });

    pingModeUi(); latModeUi();
    var h = (location.hash || "").replace("#", "");
    showView(VIEW_LABEL[h] ? h : "overview");
    resumeJobs();
    refreshDevice();
}

if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
})();
