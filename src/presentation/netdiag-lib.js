/*
 * TMOS Network Diagnostics - core library (pure functions, no DOM)
 * Authored by Markus Jupe - for lab / debug use only
 *
 * - input validation (every value that ends up in a shell command)
 * - bash script builders for every tool (run on the BIG-IP via
 *   POST /mgmt/tm/util/bash under the caller's own session and role)
 * - job wrapper (background jobs in /shared/tmp/netdiag/<id>)
 * - parsers for ping, traceroute, dig, openssl, curl, ntpq/chrony, ip
 * - statistics (latency, jitter, loss, percentiles, MOS estimate)
 *
 * Works in the browser (window.NetDiagLib) and in Node.js (module.exports)
 * so that the logic can be unit tested off-box.
 */
(function (root) {
"use strict";

var L = {};
L.VERSION = "1.0.0";
L.JOBROOT = "/shared/tmp/netdiag";
L.MAX_PCAP_MB_LIMIT = 200;

/* ------------------------------------------------------------------ */
/* quoting / encoding                                                  */
/* ------------------------------------------------------------------ */
function sq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
L.sq = sq;

L.b64 = function (s) {
    if (typeof Buffer !== "undefined" && typeof window === "undefined") {
        return Buffer.from(String(s), "utf8").toString("base64");
    }
    return btoa(unescape(encodeURIComponent(String(s))));
};

/* wrap a script so util/bash can run it without any quoting issues:
 * util/bash receives:  -c 'echo <b64> | base64 -d | bash'            */
L.utilBashArgs = function (script) {
    return "-c 'echo " + L.b64(script) + " | base64 -d | bash'";
};

/* ------------------------------------------------------------------ */
/* validation                                                          */
/* ------------------------------------------------------------------ */
function VErr(msg) { var e = new Error(msg); e.validation = true; return e; }
L.VErr = VErr;

var RE_V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
var RE_V6 = /^[0-9A-Fa-f:.]{2,45}$/;
var RE_NAME = /^(?=.{1,253}\.?$)(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))*\.?$/;

L.isV4 = function (s) { return RE_V4.test(s); };
L.isV6 = function (s) {
    if (!RE_V6.test(s) || s.indexOf(":") < 0) { return false; }
    var dbl = s.split("::").length - 1;
    if (dbl > 1) { return false; }
    var parts = s.split(":");
    if (parts.length > 8) { return false; }
    for (var i = 0; i < parts.length; i++) {
        var p = parts[i];
        if (p === "") { continue; }
        if (i === parts.length - 1 && p.indexOf(".") >= 0) { if (!RE_V4.test(p)) { return false; } continue; }
        if (!/^[0-9A-Fa-f]{1,4}$/.test(p)) { return false; }
    }
    return true;
};
L.isIP = function (s) { return L.isV4(s) || L.isV6(s); };
L.isHostname = function (s) { return RE_NAME.test(s) && !/^\d+(\.\d+){0,3}$/.test(s.replace(/\.$/, "")); };

/* target: hostname, IPv4, IPv6, optional %rd suffix, optional [v6] */
L.parseTarget = function (raw, label) {
    label = label || "Target";
    var s = String(raw == null ? "" : raw).trim();
    if (!s) { throw VErr(label + " is required."); }
    if (s.length > 260) { throw VErr(label + " is too long."); }
    if (s[0] === "-") { throw VErr(label + " must not start with '-'."); }
    var rd = null, m;
    m = /^\[([^\]]+)\](?:%(\d{1,5}))?$/.exec(s);
    if (m) { s = m[1]; if (m[2] !== undefined) { rd = parseInt(m[2], 10); } }
    m = /^(.+)%(\d{1,5})$/.exec(s);
    if (m) { s = m[1]; rd = parseInt(m[2], 10); }
    if (rd !== null && rd > 65534) { throw VErr(label + ": route domain must be 0-65534."); }
    var fam = 0;
    if (L.isV4(s)) { fam = 4; }
    else if (L.isV6(s)) { fam = 6; }
    else if (L.isHostname(s)) { fam = 0; }
    else { throw VErr(label + " '" + s + "' is not a valid hostname, IPv4 or IPv6 address."); }
    return { host: s, rd: rd, family: fam };
};

L.int = function (v, min, max, name, def) {
    if ((v === "" || v === undefined || v === null) && def !== undefined) { return def; }
    var s = String(v).trim();
    if (!/^-?\d+$/.test(s)) { throw VErr(name + " must be an integer."); }
    var n = parseInt(s, 10);
    if (n < min || n > max) { throw VErr(name + " must be between " + min + " and " + max + "."); }
    return n;
};
L.num = function (v, min, max, name, def) {
    if ((v === "" || v === undefined || v === null) && def !== undefined) { return def; }
    var s = String(v).trim();
    if (!/^\d+(\.\d+)?$/.test(s)) { throw VErr(name + " must be a number."); }
    var n = parseFloat(s);
    if (n < min || n > max) { throw VErr(name + " must be between " + min + " and " + max + "."); }
    return n;
};
L.oneOf = function (v, list, name) {
    if (list.indexOf(v) < 0) { throw VErr(name + ": invalid value '" + v + "'."); }
    return v;
};

/* "22,80,443,8000-8010" -> [22,80,443,8000..8010] */
L.parsePorts = function (raw, maxCount) {
    maxCount = maxCount || 256;
    var s = String(raw || "").replace(/\s+/g, "");
    if (!s) { throw VErr("Port(s) required."); }
    if (!/^[\d,-]+$/.test(s)) { throw VErr("Ports: only digits, ',' and '-' are allowed."); }
    var out = [], seen = {};
    s.split(",").forEach(function (part) {
        if (!part) { return; }
        var m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
        if (!m) { throw VErr("Ports: invalid entry '" + part + "'."); }
        var a = parseInt(m[1], 10), b = m[2] ? parseInt(m[2], 10) : a;
        if (a < 1 || b > 65535 || a > b) { throw VErr("Ports: invalid range '" + part + "'."); }
        for (var p = a; p <= b; p++) {
            if (!seen[p]) { seen[p] = 1; out.push(p); }
            if (out.length > maxCount) { throw VErr("Ports: at most " + maxCount + " ports per test."); }
        }
    });
    if (!out.length) { throw VErr("Port(s) required."); }
    return out;
};

L.iface = function (v, name) {
    var s = String(v || "").trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._\/-]{0,63}$/.test(s)) { throw VErr((name || "Interface") + ": invalid name '" + s + "'."); }
    return s;
};

L.bpf = function (v) {
    var s = String(v || "").trim();
    if (s.length > 512) { throw VErr("Filter is too long (max 512 characters)."); }
    if (s && !/^[A-Za-z0-9 .:\/()!&|<>=\[\]_*+-]*$/.test(s)) {
        throw VErr("Filter contains characters that are not allowed. Allowed: letters, digits, space and . : / ( ) ! & | < > = [ ] _ * + -");
    }
    if (s[0] === "-") { throw VErr("Filter must not start with '-'."); }
    return s;
};

L.dnsName = function (v) {
    var s = String(v || "").trim();
    if (s === ".") { return s; }
    if (L.isIP(s)) { return s; }
    if (s[0] === "-" || !/^[A-Za-z0-9._*-]{1,253}$/.test(s)) { throw VErr("DNS name '" + s + "' is invalid."); }
    return s;
};

L.url = function (v) {
    var s = String(v || "").trim();
    if (!/^https?:\/\/[^\s"'`\\<>]{1,2000}$/i.test(s)) { throw VErr("URL must start with http:// or https:// and must not contain spaces or quotes."); }
    var m = /^https?:\/\/(\[[^\]]+\]|[^\/:?#]+)(?::(\d{1,5}))?/i.exec(s);
    if (!m) { throw VErr("URL host is invalid."); }
    var h = m[1].replace(/^\[|\]$/g, "");
    if (!L.isIP(h) && !L.isHostname(h)) { throw VErr("URL host '" + h + "' is invalid."); }
    return s;
};

L.jobId = function (v) {
    var s = String(v || "");
    if (!/^[a-z0-9]{6,40}$/.test(s)) { throw VErr("invalid job id"); }
    return s;
};
L.newJobId = function (tool) {
    var t = new Date(), p = function (n) { return (n < 10 ? "0" : "") + n; };
    var r = Math.random().toString(36).slice(2, 8);
    return String(tool || "job").replace(/[^a-z]/g, "").slice(0, 8) +
        t.getFullYear() + p(t.getMonth() + 1) + p(t.getDate()) + p(t.getHours()) + p(t.getMinutes()) + p(t.getSeconds()) + r;
};

/* ------------------------------------------------------------------ */
/* source / route domain                                               */
/* ------------------------------------------------------------------ */
/* src = { id, label, iface, addr, rd, family }  ("auto": all empty) */
L.normSource = function (src) {
    src = src || {};
    var o = { iface: "", addr: "", rd: 0, family: 0 };
    if (src.iface) { o.iface = L.iface(src.iface, "Source interface"); }
    if (src.addr) {
        if (!L.isIP(src.addr)) { throw VErr("Source address '" + src.addr + "' is invalid."); }
        o.addr = src.addr; o.family = L.isV4(src.addr) ? 4 : 6;
    }
    if (src.rd) { o.rd = L.int(src.rd, 0, 65534, "Route domain"); }
    return o;
};

/* combine target and source; returns {host, rd, family, src} */
L.resolveCtx = function (targetRaw, src, famOpt) {
    var t = L.parseTarget(targetRaw);
    var s = L.normSource(src);
    var rd = s.rd;
    if (t.rd !== null) {
        if (s.rd && t.rd !== s.rd) { throw VErr("Route domain of target (%" + t.rd + ") differs from the selected source (RD " + s.rd + ")."); }
        rd = t.rd;
    }
    var fam = t.family;
    if (!fam && (famOpt === "4" || famOpt === "6")) { fam = parseInt(famOpt, 10); }
    if (fam && s.family && fam !== s.family) {
        throw VErr("Address family mismatch: target is IPv" + fam + ", source address " + s.addr + " is IPv" + s.family + ".");
    }
    if (!fam && s.family) { fam = s.family; }
    return { host: t.host, rd: rd, family: fam, src: s };
};

function rdx(rd) { return rd ? "rdexec " + rd + " " : ""; }
L.rdx = rdx;
function hostPort(h, p) { return (h.indexOf(":") >= 0 ? "[" + h + "]" : h) + ":" + p; }
L.hostPort = hostPort;

var HDR = "export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin:$PATH\n";

/* ------------------------------------------------------------------ */
/* job wrapper                                                         */
/* ------------------------------------------------------------------ */
/*  /shared/tmp/netdiag/<id>/run.sh   tool script, receives $1 = job dir
 *                            out      stdout+stderr
 *                            rc       exit code (written when finished)
 *                            pid      session id of the job (setsid)
 *                            meta.json  tool, summary, start time
 *  jobs older than 24h are removed when a new job starts             */
L.jobStartScript = function (id, runBody, meta, maxSeconds) {
    id = L.jobId(id);
    maxSeconds = maxSeconds || 600;
    var D = L.JOBROOT + "/" + id;
    var wrap =
        "echo $$ > \"$1/pid\"\n" +
        "( sleep " + maxSeconds + "; if [ ! -f \"$1/rc\" ]; then echo \"watchdog: job exceeded " + maxSeconds + " s and was terminated\" >> \"$1/out\"; " +
        "echo 124 > \"$1/rc\"; kill -KILL -- -$(cat \"$1/pid\") 2>/dev/null; fi ) >/dev/null 2>&1 &\n" +
        "W=$!\n" +
        "bash \"$1/run.sh\" \"$1\" > \"$1/out\" 2>&1\n" +
        "rc=$?; [ -f \"$1/rc\" ] || { echo $rc > \"$1/rc.tmp\"; mv \"$1/rc.tmp\" \"$1/rc\"; }\n" +
        "pkill -P $W sleep 2>/dev/null; kill $W 2>/dev/null\n";
    return HDR +
        "umask 077\n" +
        "mkdir -p " + L.JOBROOT + " && chmod 700 " + L.JOBROOT + " || exit 1\n" +
        "find " + L.JOBROOT + " -mindepth 1 -maxdepth 1 -type d -mmin +1440 -exec rm -rf {} + 2>/dev/null\n" +
        "D=" + D + "\n" +
        "mkdir -p \"$D\" || exit 1\n" +
        "echo " + L.b64(HDR + runBody) + " | base64 -d > \"$D/run.sh\"\n" +
        "echo " + L.b64(wrap) + " | base64 -d > \"$D/wrap.sh\"\n" +
        "echo " + L.b64(JSON.stringify(meta || {})) + " | base64 -d > \"$D/meta.json\"\n" +
        ": > \"$D/out\"\n" +
        "setsid bash \"$D/wrap.sh\" \"$D\" > /dev/null 2>&1 < /dev/null &\n" +
        "echo \"==STARTED " + id + "\"\n";
};

L.jobPollScript = function (id, offset, maxBytes) {
    id = L.jobId(id);
    offset = Math.max(0, parseInt(offset, 10) || 0);
    maxBytes = maxBytes || 262144;
    var D = L.JOBROOT + "/" + id;
    return HDR +
        "D=" + D + "\n" +
        "[ -d \"$D\" ] || { echo \"==NOJOB\"; exit 0; }\n" +
        "if [ -f \"$D/rc\" ]; then echo \"==RC $(cat \"$D/rc\")\"; " +
        "elif [ -f \"$D/pid\" ] && ! kill -0 $(cat \"$D/pid\") 2>/dev/null; then echo \"==RC 137\"; " +
        "else echo \"==RC -\"; fi\n" +
        "echo \"==SIZE $(stat -c %s \"$D/out\" 2>/dev/null || echo 0)\"\n" +
        "echo \"==DATA\"\n" +
        "tail -c +" + (offset + 1) + " \"$D/out\" 2>/dev/null | head -c " + maxBytes + "\n";
};

/* stop: signal INT to every non-shell process of the job session, so that
 * ping prints its summary and tcpdump flushes the pcap; hard kill after 5 s */
L.jobStopScript = function (id) {
    id = L.jobId(id);
    var D = L.JOBROOT + "/" + id;
    return HDR +
        "D=" + D + "\n" +
        "[ -f \"$D/pid\" ] || { echo \"==NOJOB\"; exit 0; }\n" +
        "S=$(cat \"$D/pid\")\n" +
        "touch \"$D/stop\"\n" +
        "for p in $(ps -e -o pid=,sid=,comm= | awk -v s=\"$S\" '$2==s && $3!=\"bash\" && $3!=\"sleep\" {print $1}'); do kill -INT $p 2>/dev/null; done\n" +
        "for i in 1 2 3 4 5 6 7 8 9 10; do [ -f \"$D/rc\" ] && break; sleep 0.5; done\n" +
        "if [ ! -f \"$D/rc\" ]; then kill -KILL -- -$S 2>/dev/null; echo 130 > \"$D/rc\"; echo \"(stopped by user)\" >> \"$D/out\"; fi\n" +
        "echo \"==STOPPED $(cat \"$D/rc\")\"\n";
};

L.jobListScript = function () {
    return HDR +
        "for d in " + L.JOBROOT + "/*/; do [ -d \"$d\" ] || continue; id=$(basename \"$d\");\n" +
        "  rc=-; [ -f \"$d/rc\" ] && rc=$(cat \"$d/rc\");\n" +
        "  ps=0; [ -f \"$d/capture.pcap\" ] && ps=$(stat -c %s \"$d/capture.pcap\");\n" +
        "  echo \"==JOB $id $rc $(stat -c %Y \"$d\") $ps $(stat -c %s \"$d/out\" 2>/dev/null || echo 0)\";\n" +
        "  head -c 2000 \"$d/meta.json\" 2>/dev/null; echo;\n" +
        "done\n" +
        "echo \"==DF $(df -Pk /shared 2>/dev/null | awk 'NR==2{print $4}')\"\n";
};

L.jobDeleteScript = function (id) {
    id = L.jobId(id);
    return HDR + "rm -rf " + L.JOBROOT + "/" + id + " && echo \"==DELETED " + id + "\"\n";
};

L.parseJobList = function (txt) {
    var jobs = [], cur = null, df = null;
    String(txt || "").split("\n").forEach(function (line) {
        var m = /^==JOB (\S+) (\S+) (\d+) (\d+) (\d+)/.exec(line);
        if (m) {
            cur = { id: m[1], rc: m[2] === "-" ? null : parseInt(m[2], 10), mtime: parseInt(m[3], 10) * 1000,
                pcapBytes: parseInt(m[4], 10), outBytes: parseInt(m[5], 10), meta: {} };
            jobs.push(cur); return;
        }
        m = /^==DF (\d+)/.exec(line);
        if (m) { df = parseInt(m[1], 10) * 1024; cur = null; return; }
        if (cur && line.trim().charAt(0) === "{") { try { cur.meta = JSON.parse(line); } catch (e) { /* ignore */ } }
    });
    jobs.sort(function (a, b) { return b.mtime - a.mtime; });
    return { jobs: jobs, freeBytes: df };
};

/* poll result: "==RC x\n==SIZE n\n==DATA\n<data>" */
L.parsePoll = function (txt) {
    txt = String(txt || "");
    if (/^==NOJOB/m.test(txt)) { return { missing: true }; }
    var i = txt.indexOf("==DATA\n");
    var head = i >= 0 ? txt.slice(0, i) : txt;
    var data = i >= 0 ? txt.slice(i + 7) : "";
    var rc = /==RC (\S+)/.exec(head), size = /==SIZE (\d+)/.exec(head);
    return {
        done: !!(rc && rc[1] !== "-"),
        rc: rc && rc[1] !== "-" ? parseInt(rc[1], 10) : null,
        size: size ? parseInt(size[1], 10) : 0,
        data: data
    };
};
L.utf8len = function (s) {
    if (typeof TextEncoder !== "undefined") { return new TextEncoder().encode(s).length; }
    return Buffer.byteLength(s, "utf8");
};

/* ------------------------------------------------------------------ */
/* tool: overview (system, NTP, interfaces, routes, tools)             */
/* ------------------------------------------------------------------ */
L.overviewScript = function () {
    return HDR +
        "echo \"==DATE $(date -u +%s.%N)\"\n" +
        "echo \"==TZ $(date +'%Z %z')\"\n" +
        "echo \"==UPTIME $(cut -d' ' -f1 /proc/uptime 2>/dev/null)\"\n" +
        "echo \"==NTPQ\"\n" +
        "if command -v ntpq >/dev/null 2>&1; then timeout 8 ntpq -pn 2>&1 | head -40; fi\n" +
        "echo \"==NTPRV\"\n" +
        "if command -v ntpq >/dev/null 2>&1; then timeout 8 ntpq -c 'rv 0' 2>&1 | tr '\\n' ' '; echo; fi\n" +
        "echo \"==CHRONY\"\n" +
        "if command -v chronyc >/dev/null 2>&1; then timeout 8 chronyc -n tracking 2>&1; fi\n" +
        "echo \"==CHRONYSRC\"\n" +
        "if command -v chronyc >/dev/null 2>&1; then timeout 8 chronyc -n sources 2>&1; fi\n" +
        "echo \"==TIMEDATECTL\"\n" +
        "if command -v timedatectl >/dev/null 2>&1; then timeout 5 timedatectl 2>&1 | head -12; fi\n" +
        "echo \"==IPLINK\"\n" +
        "ip -o link show 2>&1\n" +
        "echo \"==IPADDR\"\n" +
        "ip -o addr show 2>&1\n" +
        "echo \"==ROUTE4\"\n" +
        "ip -4 route show 2>&1 | head -200\n" +
        "echo \"==ROUTE6\"\n" +
        "ip -6 route show 2>&1 | head -200\n" +
        "echo \"==RESOLV\"\n" +
        "grep -E '^(nameserver|search|domain|options)' /etc/resolv.conf 2>&1\n" +
        "echo \"==TOOLS\"\n" +
        "for t in ping ping6 traceroute tracepath dig curl openssl tcpdump perl rdexec ntpq chronyc setsid timeout base64 tmsh; do " +
        "if command -v $t >/dev/null 2>&1; then echo \"$t yes\"; else echo \"$t no\"; fi; done\n" +
        "echo \"==OPENSSL $(openssl version 2>&1 | head -1)\"\n" +
        "echo \"==CURL $(curl --version 2>&1 | head -1)\"\n" +
        "echo \"==END\"\n";
};

function sections(txt) {
    var out = {}, cur = null;
    String(txt || "").split("\n").forEach(function (line) {
        var m = /^==([A-Z0-9_]+)(?: (.*))?$/.exec(line);
        if (m && cur && (m[1] === "CMD" || m[1] === "RC")) { out[cur].lines.push(line); return; }
        if (m) { cur = m[1]; out[cur] = out[cur] || { arg: m[2] || "", lines: [] }; if (m[2] !== undefined && out[cur].arg === "") { out[cur].arg = m[2]; } return; }
        if (cur) { out[cur].lines.push(line); }
    });
    return out;
}
L.sections = sections;

/* ntpq -pn */
L.parseNtpq = function (lines) {
    var peers = [];
    (lines || []).forEach(function (l) {
        if (/^\s*remote\s+refid/.test(l) || /^=+$/.test(l.trim()) || !l.trim()) { return; }
        var m = /^([ *+#o.x-])(\S+)\s+(\S+)\s+(\d+)\s+(\S)\s+(\S+)\s+(\d+)\s+([0-7]+)\s+(-?[\d.]+)\s+(-?[\d.]+)\s+(-?[\d.]+)/.exec(l);
        if (!m) { return; }
        var tally = m[1];
        var states = { "*": "system peer", "+": "candidate", "-": "outlier", "x": "falseticker", ".": "excess", "#": "backup", "o": "pps peer", " ": "rejected" };
        peers.push({
            tally: tally, state: states[tally] || "", remote: m[2], refid: m[3], stratum: parseInt(m[4], 10), type: m[5],
            when: m[6], poll: parseInt(m[7], 10), reach: m[8], reachBits: parseInt(m[8], 8).toString(2),
            delay: parseFloat(m[9]), offset: parseFloat(m[10]), jitter: parseFloat(m[11])
        });
    });
    return peers;
};

L.parseNtpRv = function (s) {
    s = String(s || "");
    var o = { raw: s.trim() };
    var m;
    if ((m = /\b(leap_\w+)/.exec(s))) { o.leap = m[1]; }
    if ((m = /\b(sync_\w+)/.exec(s))) { o.sync = m[1]; }
    if ((m = /\bstratum=(\d+)/.exec(s))) { o.stratum = parseInt(m[1], 10); }
    if ((m = /\boffset=(-?[\d.]+)/.exec(s))) { o.offset = parseFloat(m[1]); }
    if ((m = /\bsys_jitter=(-?[\d.]+)/.exec(s)) || (m = /\bjitter=(-?[\d.]+)/.exec(s))) { o.jitter = parseFloat(m[1]); }
    if ((m = /\brefid=([^,\s]+)/.exec(s))) { o.refid = m[1]; }
    if ((m = /\bversion="([^"]+)"/.exec(s))) { o.version = m[1]; }
    return o;
};

L.parseChrony = function (tracking, sources) {
    var o = { tracking: {}, sources: [] };
    (tracking || []).forEach(function (l) {
        var m = /^([A-Za-z ()]+?)\s*:\s*(.*)$/.exec(l);
        if (m) { o.tracking[m[1].trim()] = m[2].trim(); }
    });
    (sources || []).forEach(function (l) {
        var m = /^([\^=#])([*+\-?x~ ])\s+(\S+)\s+(\d+)\s+(\d+)\s+([0-7]+)\s+(\S+)\s+(.*)$/.exec(l);
        if (m) { o.sources.push({ mode: m[1], state: m[2], name: m[3], stratum: parseInt(m[4], 10), poll: parseInt(m[5], 10), reach: m[6], last: m[7], sample: m[8].trim() }); }
    });
    return o;
};

/* NTP verdict: {daemon, synced, level: ok|warn|bad, text, offsetMs, peer} */
L.ntpVerdict = function (sec, configuredServers) {
    var peers = L.parseNtpq(sec.NTPQ ? sec.NTPQ.lines : []);
    var rv = L.parseNtpRv(sec.NTPRV ? sec.NTPRV.lines.join(" ") : "");
    var ch = L.parseChrony(sec.CHRONY ? sec.CHRONY.lines : [], sec.CHRONYSRC ? sec.CHRONYSRC.lines : []);
    var v = { daemon: "none", synced: false, level: "bad", text: "", offsetMs: null, jitterMs: null, stratum: null, peer: null, peers: peers, rv: rv, chrony: ch, notes: [] };
    var sys = null;
    peers.forEach(function (p) { if (p.tally === "*" || p.tally === "o") { sys = p; } });
    if (peers.length || rv.leap || rv.sync) {
        v.daemon = "ntpd";
        v.peer = sys;
        v.stratum = rv.stratum !== undefined ? rv.stratum : (sys ? sys.stratum + 1 : null);
        v.offsetMs = rv.offset !== undefined ? rv.offset : (sys ? sys.offset : null);
        v.jitterMs = rv.jitter !== undefined ? rv.jitter : (sys ? sys.jitter : null);
        var leapOk = !rv.leap || rv.leap !== "leap_alarm";
        var syncOk = rv.sync ? rv.sync !== "sync_unspec" : !!sys;
        v.synced = !!(sys && leapOk && syncOk && (v.stratum === null || v.stratum < 16));
        if (!sys) { v.notes.push("No system peer selected (no '*' in ntpq -pn)."); }
        if (rv.leap === "leap_alarm") { v.notes.push("ntpd reports leap_alarm (clock not synchronized)."); }
    } else if (ch.tracking["Leap status"] || ch.sources.length) {
        v.daemon = "chronyd";
        var src = null;
        ch.sources.forEach(function (s) { if (s.state === "*") { src = s; } });
        v.peer = src ? { remote: src.name, stratum: src.stratum, reach: src.reach } : null;
        var ls = ch.tracking["Leap status"] || "";
        v.synced = /Normal/i.test(ls) && !!src;
        var m = /([-+]?[\d.]+) seconds (fast|slow)/.exec(ch.tracking["System time"] || "");
        if (m) { v.offsetMs = parseFloat(m[1]) * 1000 * (m[2] === "slow" ? -1 : 1); }
        if (ch.tracking.Stratum) { v.stratum = parseInt(ch.tracking.Stratum, 10); }
        if (!src) { v.notes.push("No selected source ('^*') in chronyc sources."); }
    } else {
        v.notes.push("Neither ntpq nor chronyc returned data - NTP daemon not running or tools missing.");
    }
    if (configuredServers && !configuredServers.length) { v.notes.push("No NTP servers configured (tmsh list sys ntp servers)."); }
    if (v.synced) {
        var off = Math.abs(v.offsetMs || 0);
        if (off > 1000) { v.level = "bad"; v.text = "synchronized, but offset is large (" + fmtMs(v.offsetMs) + ")"; }
        else if (off > 100) { v.level = "warn"; v.text = "synchronized, offset " + fmtMs(v.offsetMs); }
        else { v.level = "ok"; v.text = "synchronized (offset " + fmtMs(v.offsetMs) + ", stratum " + v.stratum + ")"; }
        if (v.peer && v.peer.reach && v.peer.reach !== "377") { v.notes.push("Reach of the system peer is " + v.peer.reach + " (377 = last 8 polls answered)."); if (v.level === "ok") { v.level = "warn"; } }
    } else {
        v.level = "bad"; v.text = v.daemon === "none" ? "unknown" : "NOT synchronized";
    }
    return v;
};
function fmtMs(x) { if (x === null || x === undefined || isNaN(x)) { return "n/a"; } return (Math.round(x * 1000) / 1000) + " ms"; }
L.fmtMs = fmtMs;

/* ip -o link / ip -o addr */
L.parseIpLink = function (lines) {
    var out = [];
    (lines || []).forEach(function (l) {
        var m = /^\d+:\s+([^:@\s]+)(?:@[^:]+)?:\s+<([^>]*)>.*?\bmtu (\d+).*?(?:state (\S+))?/.exec(l);
        if (m) {
            var st = /state (\S+)/.exec(l), mac = /link\/\S+ ([0-9a-f:]{17})/.exec(l);
            out.push({ name: m[1], flags: m[2].split(","), mtu: parseInt(m[3], 10), state: st ? st[1] : "", mac: mac ? mac[1] : "" });
        }
    });
    return out;
};
L.parseIpAddr = function (lines) {
    var out = [];
    (lines || []).forEach(function (l) {
        var m = /^\d+:\s+(\S+)\s+(inet6?)\s+(\S+)/.exec(l);
        if (m) { var a = m[3].split("/"); out.push({ name: m[1].replace(/@.*$/, ""), family: m[2] === "inet" ? 4 : 6, addr: a[0], prefix: parseInt(a[1], 10), scope: (/scope (\S+)/.exec(l) || [])[1] || "" }); }
    });
    return out;
};

/* build source list from REST objects + linux interfaces */
L.buildSources = function (selfIps, mgmtIps, links) {
    var linkNames = {};
    (links || []).forEach(function (k) { linkNames[k.name] = true; });
    var list = [{ id: "auto", label: "auto (routing table)", iface: "", addr: "", rd: 0 }];
    (mgmtIps || []).forEach(function (m) {
        var addr = String(m.name || m).split("/")[0];
        if (!L.isIP(addr)) { return; }
        var ifn = linkNames.mgmt ? "mgmt" : (linkNames.eth0 ? "eth0" : "");
        list.push({ id: "mgmt-" + addr, label: "mgmt \u2013 " + addr + " (management)", iface: ifn, addr: addr, rd: 0, kind: "mgmt" });
    });
    (selfIps || []).forEach(function (s) {
        var a = String(s.address || "");
        var m = /^([^%\/]+)(?:%(\d+))?(?:\/(\d+))?$/.exec(a);
        if (!m || !L.isIP(m[1])) { return; }
        var vlan = String(s.vlan || "").split("/").pop();
        var ifn = linkNames[vlan] ? vlan : "";
        var rd = m[2] ? parseInt(m[2], 10) : 0;
        list.push({
            id: "self-" + (s.fullPath || s.name), label: vlan + " \u2013 " + m[1] + (rd ? " (RD " + rd + ")" : "") + " [" + (s.name || "") + (s.floating === "enabled" ? ", floating" : "") + "]",
            iface: ifn, addr: m[1], rd: rd, kind: "self", vlan: vlan, floating: s.floating === "enabled"
        });
    });
    return list;
};

/* ------------------------------------------------------------------ */
/* tool: ping                                                          */
/* ------------------------------------------------------------------ */
/* o: {target, family, count, interval, size, timeout, ttl, df, tos, timestamps} */
L.pingCmd = function (o, src) {
    var c = L.resolveCtx(o.target, src, o.family);
    var count = L.int(o.count, 1, 10000, "Count", 5);
    var iv = L.num(o.interval, 0.2, 60, "Interval", 1);
    var size = L.int(o.size, 0, 65000, "Payload size", 56);
    var wait = L.int(o.timeout, 1, 30, "Reply timeout", 2);
    var ttl = (o.ttl === "" || o.ttl === undefined) ? null : L.int(o.ttl, 1, 255, "TTL");
    var tos = (o.tos === "" || o.tos === undefined) ? null : L.int(o.tos, 0, 255, "TOS/DSCP byte");
    var deadline = Math.ceil(count * iv + wait + 2);
    var a = ["-n", "-c " + count, "-i " + iv, "-s " + size, "-W " + wait, "-w " + deadline];
    if (o.timestamps !== false) { a.push("-D"); }
    if (ttl !== null) { a.push((c.family === 6 ? "-t " : "-t ") + ttl); }
    if (tos !== null) { a.push("-Q " + tos); }
    if (o.df) { a.push("-M do"); }
    if (c.src.addr) { a.push("-I " + c.src.addr); } else if (c.src.iface) { a.push("-I " + sq(c.src.iface)); }
    var bin = "ping" + (c.family === 4 ? " -4" : "");
    if (c.family === 6) { bin = "$P6"; }
    var pre = c.family === 6 ? "if command -v ping6 >/dev/null 2>&1; then P6=ping6; else P6='ping -6'; fi\n" : "";
    if (c.family === 4) { pre = "if ping -4 -c 1 -W 1 127.0.0.1 >/dev/null 2>&1; then P4='ping -4'; else P4=ping; fi\n"; bin = "$P4"; }
    return {
        script: pre + "echo \"==CMD " + rdx(c.rd) + bin.replace(/\$P[46]/, "ping") + " " + a.join(" ") + " " + c.host + "\"\n" +
            rdx(c.rd) + bin + " " + a.join(" ") + " " + sq(c.host) + "\n",
        maxSeconds: deadline + 30, ctx: c, count: count, interval: iv
    };
};

/* parse ping output incrementally; returns {replies:[{seq,rtt,ttl,ts}], errors:[], summary} */
L.parsePing = function (txt) {
    var res = { replies: [], errors: [], sent: null, received: null, lossPct: null, rtt: null, target: null, ip: null, maxSeq: 0, dup: 0 };
    String(txt || "").split("\n").forEach(function (l) {
        var m;
        if ((m = /^PING (\S+) \(([^)]+)\)/.exec(l))) { res.target = m[1]; res.ip = m[2]; return; }
        if ((m = /^PING (\S+)\((\S+)\) /.exec(l))) { res.target = m[1]; res.ip = m[2].replace(/\)$/, ""); return; }
        if ((m = /^(?:\[(\d+\.\d+)\] )?\d+ bytes from ([^:]+): icmp_seq=(\d+)(?: ttl=(\d+))?(?: hlim=(\d+))? time=([\d.]+) ms( \(DUP!\))?/.exec(l))) {
            var seq = parseInt(m[3], 10);
            if (m[7]) { res.dup++; return; }
            res.replies.push({ seq: seq, rtt: parseFloat(m[6]), ttl: m[4] ? parseInt(m[4], 10) : (m[5] ? parseInt(m[5], 10) : null), ts: m[1] ? parseFloat(m[1]) : null, from: m[2] });
            if (seq > res.maxSeq) { res.maxSeq = seq; }
            return;
        }
        if ((m = /^(?:\[(\d+\.\d+)\] )?From (\S+)(?: \S+)? icmp_seq=(\d+) (.+)$/.exec(l))) {
            res.errors.push({ seq: parseInt(m[3], 10), from: m[2], msg: m[4] });
            if (parseInt(m[3], 10) > res.maxSeq) { res.maxSeq = parseInt(m[3], 10); }
            return;
        }
        if ((m = /no answer yet for icmp_seq=(\d+)/.exec(l))) { if (parseInt(m[1], 10) > res.maxSeq) { res.maxSeq = parseInt(m[1], 10); } return; }
        if ((m = /(\d+) packets transmitted, (\d+) (?:packets )?received(?:, \+(\d+) errors)?(?:, \+\d+ duplicates)?, ([\d.]+)% packet loss/.exec(l))) {
            res.sent = parseInt(m[1], 10); res.received = parseInt(m[2], 10); res.lossPct = parseFloat(m[4]); return;
        }
        if ((m = /(?:rtt|round-trip) min\/avg\/max\/(?:mdev|stddev) = ([\d.]+)\/([\d.]+)\/([\d.]+)\/([\d.]+)/.exec(l))) {
            res.rtt = { min: parseFloat(m[1]), avg: parseFloat(m[2]), max: parseFloat(m[3]), mdev: parseFloat(m[4]) };
            return;
        }
        if (/unknown host|Name or service not known|Temporary failure in name resolution|Network is unreachable|Cannot assign requested address|invalid argument|Operation not permitted|bind: |sendmsg: |Message too long|local error/i.test(l)) {
            res.errors.push({ seq: null, from: "", msg: l.trim() });
        }
    });
    return res;
};

/* series of {seq, rtt|null} from parsed ping (lost probes = null) */
L.pingSeries = function (p, finished) {
    var bySeq = {};
    p.replies.forEach(function (r) { bySeq[r.seq] = r.rtt; });
    var last = p.maxSeq;
    if (finished && p.sent) { last = Math.max(last, p.sent); }
    var out = [];
    for (var s = 1; s <= last; s++) { out.push({ seq: s, rtt: bySeq.hasOwnProperty(s) ? bySeq[s] : null }); }
    /* the newest probes may still be in flight: do not count the tail as lost */
    if (!finished) { while (out.length && out[out.length - 1].rtt === null) { out.pop(); } }
    return out;
};

/* ------------------------------------------------------------------ */
/* statistics                                                          */
/* ------------------------------------------------------------------ */
function pct(sorted, p) {
    if (!sorted.length) { return null; }
    var idx = (sorted.length - 1) * p, lo = Math.floor(idx), hi = Math.ceil(idx);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo);
}
L.stats = function (series) {
    var rtts = [], n = series.length, lost = 0, ipdv = [], jit = 0, prev = null, maxLossBurst = 0, burst = 0;
    series.forEach(function (x) {
        if (x.rtt === null || x.rtt === undefined) { lost++; burst++; if (burst > maxLossBurst) { maxLossBurst = burst; } return; }
        burst = 0;
        rtts.push(x.rtt);
        if (prev !== null) {
            var d = Math.abs(x.rtt - prev);
            ipdv.push(d);
            jit += (d - jit) / 16;           /* RFC 3550 interarrival jitter estimator */
        }
        prev = x.rtt;
    });
    var s = { sent: n, received: rtts.length, lost: lost, lossPct: n ? lost * 100 / n : 0, maxLossBurst: maxLossBurst };
    if (!rtts.length) { return s; }
    var sorted = rtts.slice().sort(function (a, b) { return a - b; });
    var sum = rtts.reduce(function (a, b) { return a + b; }, 0), avg = sum / rtts.length;
    var v = rtts.reduce(function (a, b) { return a + (b - avg) * (b - avg); }, 0) / rtts.length;
    s.min = sorted[0]; s.max = sorted[sorted.length - 1]; s.avg = avg; s.stddev = Math.sqrt(v);
    s.p50 = pct(sorted, 0.5); s.p90 = pct(sorted, 0.9); s.p95 = pct(sorted, 0.95); s.p99 = pct(sorted, 0.99);
    s.jitter = ipdv.length ? ipdv.reduce(function (a, b) { return a + b; }, 0) / ipdv.length : 0;   /* mean |RTT(i)-RTT(i-1)| */
    s.jitterRfc3550 = jit;
    s.ipdvMax = ipdv.length ? Math.max.apply(null, ipdv) : 0;
    /* simplified E-model (ITU-T G.107 inspired) - rough estimate for voice quality only */
    var eff = s.avg / 2 + s.jitter * 2 + 10;   /* one-way delay approximated as RTT/2 */
    var R = eff < 160 ? 93.2 - eff / 40 : 93.2 - (eff - 120) / 10;
    R = R - s.lossPct * 2.5;
    R = Math.max(0, Math.min(100, R));
    s.rFactor = R;
    s.mos = R <= 0 ? 1 : 1 + 0.035 * R + 0.000007 * R * (R - 60) * (100 - R);
    s.mos = Math.max(1, Math.min(4.5, s.mos));
    return s;
};
L.histogram = function (series, bins) {
    var r = series.filter(function (x) { return x.rtt !== null && x.rtt !== undefined; }).map(function (x) { return x.rtt; });
    if (!r.length) { return []; }
    bins = bins || 20;
    var mn = Math.min.apply(null, r), mx = Math.max.apply(null, r);
    if (mx === mn) { return [{ from: mn, to: mx, count: r.length }]; }
    var w = (mx - mn) / bins, h = [];
    for (var i = 0; i < bins; i++) { h.push({ from: mn + i * w, to: mn + (i + 1) * w, count: 0 }); }
    r.forEach(function (x) { var i = Math.min(bins - 1, Math.floor((x - mn) / w)); h[i].count++; });
    return h;
};

/* ------------------------------------------------------------------ */
/* tool: PMTU discovery (DF ping binary search + tracepath)            */
/* ------------------------------------------------------------------ */
L.pmtuCmd = function (o, src) {
    var c = L.resolveCtx(o.target, src, o.family);
    var maxMtu = L.int(o.maxMtu, 576, 9216, "Max MTU", 1500);
    var hdr = c.family === 6 ? 48 : 28;
    var I = c.src.addr ? "-I " + c.src.addr + " " : (c.src.iface ? "-I " + sq(c.src.iface) + " " : "");
    var P = c.family === 6 ? "$P6" : "$P4";
    var s = "if command -v ping6 >/dev/null 2>&1; then P6=ping6; else P6='ping -6'; fi\n" +
        "if ping -4 -c 1 -W 1 127.0.0.1 >/dev/null 2>&1; then P4='ping -4'; else P4=ping; fi\n" +
        "H=" + sq(c.host) + "\n" +
        "probe() { " + rdx(c.rd) + P + " -n -c 1 -W 2 -M do -s $1 " + I + "\"$H\" >/dev/null 2>&1; }\n" +
        "echo \"==CMD binary search with DF ping: " + rdx(c.rd) + "ping -M do -s <size> " + I + c.host + "\"\n" +
        "lo=" + (c.family === 6 ? 1232 : 548) + "; hi=" + (maxMtu - hdr) + "\n" +
        "if ! probe $lo; then echo \"==PMTU_FAIL no reply even with $((lo + " + hdr + ")) byte packets (host unreachable, ICMP filtered or MTU below minimum)\"; else\n" +
        "  if probe $hi; then lo=$hi; else\n" +
        "    while [ $((hi - lo)) -gt 1 ]; do mid=$(( (lo + hi) / 2 )); if probe $mid; then echo \"size $((mid + " + hdr + ")) ok\"; lo=$mid; else echo \"size $((mid + " + hdr + ")) too big / no reply\"; hi=$mid; fi; done\n" +
        "  fi\n" +
        "  echo \"==PMTU $((lo + " + hdr + ")) payload=$lo header=" + hdr + "\"\n" +
        "fi\n";
    if (o.tracepath !== false) {
        s += "echo \"==TRACEPATH\"\n" +
            "if command -v tracepath >/dev/null 2>&1; then " + rdx(c.rd) + "timeout 60 tracepath -n " + (c.family === 6 ? "-6 " : "") + "-m 20 \"$H\" 2>&1 | head -40; else echo 'tracepath not available'; fi\n";
    }
    return { script: s, maxSeconds: 180, ctx: c };
};

/* ------------------------------------------------------------------ */
/* tool: TCP latency / port test (perl, available on every BIG-IP)     */
/* ------------------------------------------------------------------ */
var PERL_TCP =
    "use strict; use warnings; use Socket; use Time::HiRes qw(time sleep);\n" +
    "my ($h,$plist,$n,$iv,$to,$src,$banner)=@ARGV; $|=1;\n" +
    "my $cls='IO::Socket::INET';\n" +
    "if (eval { require IO::Socket::IP; 1 }) { $cls='IO::Socket::IP'; } else { require IO::Socket::INET; }\n" +
    "my $addr=$h;\n" +
    "if ($h !~ /^[0-9.]+$/ && $h !~ /:/) {\n" +
    "  my $t0=time; my $ok=0;\n" +
    "  eval { my ($err,@res)=Socket::getaddrinfo($h,undef,{socktype=>SOCK_STREAM}); if(!$err && @res){ my ($e2,$ip)=Socket::getnameinfo($res[0]{addr}, Socket::NI_NUMERICHOST()); if(!$e2 && $ip){$addr=$ip;$ok=1;} } };\n" +
    "  if(!$ok){ my $p=gethostbyname($h); if($p){ $addr=inet_ntoa($p); $ok=1; } }\n" +
    "  if(!$ok){ print \"resolve_error host=$h\\n\"; exit 2; }\n" +
    "  printf \"resolved host=%s addr=%s time=%.3f\\n\", $h, $addr, (time-$t0)*1000;\n" +
    "}\n" +
    "print \"impl=$cls\\n\";\n" +
    "my @ports=split /,/, $plist;\n" +
    "for my $i (1..$n) {\n" +
    "  for my $p (@ports) {\n" +
    "    my %o=(PeerHost=>$addr, PeerPort=>$p, Proto=>'tcp', Timeout=>$to);\n" +
    "    $o{LocalHost}=$src if $src ne '-';\n" +
    "    $! = 0; $@ = '';\n" +
    "    my $t0=time; my $s=$cls->new(%o); my $dt=(time-$t0)*1000;\n" +
    "    if ($s) {\n" +
    "      my $b='';\n" +
    "      if ($banner) { my $rin=''; vec($rin,fileno($s),1)=1; if (select(my $rout=$rin,undef,undef,1.5)) { sysread($s,$b,256); } $b =~ s/[^\\x20-\\x7e]/./g; }\n" +
    "      printf \"probe seq=%d port=%d state=open time=%.3f%s\\n\", $i, $p, $dt, ($b ne '' ? \" banner=$b\" : '');\n" +
    "      close $s;\n" +
    "    } else {\n" +
    "      my $e = \"$!\" || \"$@\"; $e =~ s/\\s+/ /g; $e =~ s/^IO::Socket::\\w+: //;\n" +
    "      my $st = ($e =~ /refused/i) ? 'closed' : (($e =~ /timed? ?out|timeout/i) ? 'filtered' : 'error');\n" +
    "      printf \"probe seq=%d port=%d state=%s time=%.3f err=%s\\n\", $i, $p, $st, $dt, $e;\n" +
    "    }\n" +
    "  }\n" +
    "  sleep($iv) if $i < $n && $iv > 0;\n" +
    "}\n";
L.PERL_TCP = PERL_TCP;

/* o: {target, ports, count, interval, timeout, banner, family} */
L.tcpCmd = function (o, src) {
    var c = L.resolveCtx(o.target, src, o.family);
    var ports = L.parsePorts(o.ports, o.maxPorts || 256);
    var count = L.int(o.count, 1, 10000, "Count", 1);
    var iv = L.num(o.interval, 0, 60, "Interval", 0);
    var to = L.num(o.timeout, 0.2, 30, "Connect timeout", 3);
    var srcA = c.src.addr || "-";
    var est = Math.ceil(count * (iv + ports.length * to)) + 30;
    var s = "echo \"==CMD perl TCP connect " + rdx(c.rd) + c.host + " ports " + (ports.length > 12 ? ports.slice(0, 12).join(",") + ",..." : ports.join(",")) +
        " (count " + count + ", timeout " + to + "s" + (c.src.addr ? ", source " + c.src.addr : "") + ")\"\n" +
        "cat > \"$1/tcp.pl\" <<'NETDIAG_PL'\n" + PERL_TCP + "NETDIAG_PL\n" +
        rdx(c.rd) + "perl \"$1/tcp.pl\" " + sq(c.host) + " " + ports.join(",") + " " + count + " " + iv + " " + to + " " + sq(srcA) + " " + (o.banner ? 1 : 0) + "\n";
    return { script: s, maxSeconds: Math.min(est, 3600), ctx: c, ports: ports, count: count };
};

L.parseTcp = function (txt) {
    var r = { probes: [], resolved: null, error: null, impl: null };
    String(txt || "").split("\n").forEach(function (l) {
        var m;
        if ((m = /^probe seq=(\d+) port=(\d+) state=(\w+) time=([\d.]+)(?: banner=(.*))?(?: err=(.*))?$/.exec(l))) {
            var p = { seq: parseInt(m[1], 10), port: parseInt(m[2], 10), state: m[3], time: parseFloat(m[4]) };
            if (m[5] !== undefined) { p.banner = m[5]; }
            var em = / err=(.*)$/.exec(l); if (em) { p.err = em[1]; p.banner = undefined; }
            r.probes.push(p); return;
        }
        if ((m = /^resolved host=(\S+) addr=(\S+) time=([\d.]+)/.exec(l))) { r.resolved = { host: m[1], addr: m[2], time: parseFloat(m[3]) }; return; }
        if ((m = /^resolve_error host=(\S+)/.exec(l))) { r.error = "Could not resolve " + m[1]; return; }
        if ((m = /^impl=(\S+)/.exec(l))) { r.impl = m[1]; }
        if (/^Can't locate|^perl: /.test(l)) { r.error = l; }
    });
    return r;
};

/* ------------------------------------------------------------------ */
/* tool: HTTP(S) probe (curl timing)                                   */
/* ------------------------------------------------------------------ */
var CURL_W = "\\n==CURL\\nhttp_code=%{http_code}\\nhttp_version=%{http_version}\\nremote_ip=%{remote_ip}\\nremote_port=%{remote_port}\\n" +
    "local_ip=%{local_ip}\\nnum_connects=%{num_connects}\\nnum_redirects=%{num_redirects}\\nssl_verify_result=%{ssl_verify_result}\\n" +
    "size_download=%{size_download}\\ncontent_type=%{content_type}\\nurl_effective=%{url_effective}\\n" +
    "time_namelookup=%{time_namelookup}\\ntime_connect=%{time_connect}\\ntime_appconnect=%{time_appconnect}\\n" +
    "time_pretransfer=%{time_pretransfer}\\ntime_starttransfer=%{time_starttransfer}\\ntime_redirect=%{time_redirect}\\ntime_total=%{time_total}\\n";

/* o: {url, method, insecure, follow, timeout, resolveIp, headersOnly, verbose, family, http} */
L.httpCmd = function (o, src) {
    var url = L.url(o.url);
    var s = L.normSource(src);
    var to = L.int(o.timeout, 1, 120, "Timeout", 15);
    var a = ["-sS", "-o /dev/null", "-D -", "--max-time " + to, "--connect-timeout " + Math.min(to, 10)];
    var method = L.oneOf(o.method || "GET", ["GET", "HEAD"], "Method");
    if (method === "HEAD") { a.push("-I"); }
    if (o.insecure) { a.push("-k"); }
    if (o.follow) { a.push("-L --max-redirs 5"); }
    if (o.verbose) { a.push("-v"); }
    if (o.family === "4") { a.push("-4"); } else if (o.family === "6") { a.push("-6"); }
    if (o.http === "1.1") { a.push("--http1.1"); } else if (o.http === "2") { a.push("--http2"); }
    if (s.addr) { a.push("--interface " + s.addr); }
    if (o.proxy) {
        var px = String(o.proxy).trim();
        if (!/^(https?|socks5h?|socks4a?):\/\/[A-Za-z0-9.\-_:\[\]]{1,255}$/i.test(px)) { throw VErr("Proxy must look like http://host:port (no credentials)."); }
        a.push("-x " + sq(px));
    } else { a.push("--noproxy " + sq("*")); }
    if (o.resolveIp) {
        var ip = String(o.resolveIp).trim();
        if (!L.isIP(ip)) { throw VErr("Resolve-to IP '" + ip + "' is invalid."); }
        var m = /^(https?):\/\/(\[[^\]]+\]|[^\/:?#]+)(?::(\d{1,5}))?/i.exec(url);
        var port = m[3] || (m[1].toLowerCase() === "https" ? "443" : "80");
        a.push("--resolve " + sq(m[2].replace(/^\[|\]$/g, "") + ":" + port + ":" + ip));
    }
    a.push("-A " + sq("TMOS-net-diag/" + L.VERSION));
    var cmd = rdx(s.rd) + "curl " + a.join(" ") + " -w '" + CURL_W + "' " + sq(url);
    return { script: "echo \"==CMD " + (rdx(s.rd) + "curl " + a.join(" ") + " " + url).replace(/"/g, "\\\"").replace(/\$/g, "\\$") + "\"\n" + cmd + "\necho \"==RC $?\"\n", maxSeconds: to + 30 };
};

L.parseCurl = function (txt) {
    txt = String(txt || "");
    var r = { headers: [], status: null, metrics: {}, rc: null, verbose: [], error: null };
    var i = txt.lastIndexOf("==CURL\n");
    var head = i >= 0 ? txt.slice(0, i) : txt, tail = i >= 0 ? txt.slice(i + 7) : "";
    tail.split("\n").forEach(function (l) {
        var m = /^([a-z_]+)=(.*)$/.exec(l);
        if (m) { r.metrics[m[1]] = /^time_|^size_|^num_|^http_code$|^remote_port$|^ssl_verify_result$/.test(m[1]) ? parseFloat(m[2]) : m[2]; }
        m = /^==RC (\d+)/.exec(l); if (m) { r.rc = parseInt(m[1], 10); }
    });
    head.split("\n").forEach(function (l) {
        var m;
        if ((m = /^==RC (\d+)/.exec(l))) { r.rc = parseInt(m[1], 10); return; }
        if (/^==CMD /.test(l)) { return; }
        if (/^[*<>{}] ?/.test(l)) { r.verbose.push(l); return; }
        if ((m = /^curl: \(\d+\) (.*)$/.exec(l))) { r.error = m[1]; return; }
        if ((m = /^(HTTP\/[\d.]+ \d{3}.*?)\r?$/.exec(l))) { r.status = m[1]; r.headers.push(m[1]); return; }
        if (/^[A-Za-z0-9-]+: /.test(l)) { r.headers.push(l.replace(/\r$/, "")); }
    });
    var t = r.metrics;
    if (t.time_total !== undefined) {
        var tls = t.time_appconnect > 0 ? t.time_appconnect : t.time_connect;
        r.phases = [
            { name: "DNS", ms: t.time_namelookup * 1000 },
            { name: "TCP connect", ms: Math.max(0, t.time_connect - t.time_namelookup) * 1000 },
            { name: "TLS handshake", ms: t.time_appconnect > 0 ? Math.max(0, t.time_appconnect - t.time_connect) * 1000 : 0 },
            { name: "Request / server (TTFB)", ms: Math.max(0, t.time_starttransfer - Math.max(tls, t.time_pretransfer)) * 1000 },
            { name: "Transfer", ms: Math.max(0, t.time_total - t.time_starttransfer) * 1000 }
        ];
        if (t.num_redirects > 0) { r.phases.unshift({ name: "Redirects", ms: t.time_redirect * 1000 }); }
    }
    return r;
};

/* ------------------------------------------------------------------ */
/* tool: traceroute                                                    */
/* ------------------------------------------------------------------ */
/* o: {target, proto icmp|udp|tcp, port, maxHops, queries, wait, firstTtl, family, resolveNames} */
L.traceCmd = function (o, src) {
    var c = L.resolveCtx(o.target, src, o.family);
    var proto = L.oneOf(o.proto || "icmp", ["icmp", "udp", "tcp"], "Protocol");
    var maxH = L.int(o.maxHops, 1, 64, "Max hops", 30);
    var q = L.int(o.queries, 1, 10, "Queries per hop", 3);
    var w = L.num(o.wait, 0.5, 10, "Wait", 2);
    var f = L.int(o.firstTtl, 1, 64, "First TTL", 1);
    var a = [];
    if (!o.resolveNames) { a.push("-n"); }
    if (c.family === 6) { a.push("-6"); } else if (c.family === 4) { a.push("-4"); }
    if (proto === "icmp") { a.push("-I"); }
    if (proto === "tcp") { a.push("-T"); }
    if (proto !== "icmp" && o.port !== "" && o.port !== undefined) { a.push("-p " + L.int(o.port, 1, 65535, "Port")); }
    a.push("-m " + maxH, "-q " + q, "-w " + w, "-f " + f);
    if (c.src.addr) { a.push("-s " + c.src.addr); } else if (c.src.iface) { a.push("-i " + sq(c.src.iface)); }
    var s = "echo \"==CMD " + rdx(c.rd) + "traceroute " + a.join(" ") + " " + c.host + "\"\n" +
        rdx(c.rd) + "traceroute " + a.join(" ") + " " + sq(c.host) + "\n";
    return { script: s, maxSeconds: Math.ceil(maxH * q * w) + 60, ctx: c };
};

L.parseTrace = function (txt) {
    var r = { header: null, hops: [], errors: [] };
    String(txt || "").split("\n").forEach(function (l) {
        if (/^traceroute to /.test(l)) { r.header = l; return; }
        if (/^==CMD /.test(l)) { return; }
        var m = /^\s*(\d+)\s+(.*)$/.exec(l);
        if (!m) { if (l.trim()) { r.errors.push(l.trim()); } return; }
        var hop = { ttl: parseInt(m[1], 10), probes: [], hosts: [] };
        var toks = m[2].trim().split(/\s+/), curHost = null;
        for (var i = 0; i < toks.length; i++) {
            var t = toks[i];
            if (t === "*") { hop.probes.push({ host: curHost, rtt: null }); continue; }
            if (/^[\d.]+$/.test(t) && toks[i + 1] === "ms") {
                var pr = { host: curHost, rtt: parseFloat(t) }; i++;
                if (toks[i + 1] && /^![A-Za-z0-9<>]*$/.test(toks[i + 1])) { pr.flag = toks[i + 1]; i++; }
                hop.probes.push(pr); continue;
            }
            if (/^\(.*\)$/.test(t)) { if (curHost) { curHost.ip = t.slice(1, -1); } continue; }
            if (/^![A-Za-z0-9<>]*$/.test(t)) { continue; }
            curHost = { name: t, ip: t };
            hop.hosts.push(curHost);
        }
        var rtts = hop.probes.filter(function (p) { return p.rtt !== null; }).map(function (p) { return p.rtt; });
        hop.loss = hop.probes.length ? (hop.probes.length - rtts.length) * 100 / hop.probes.length : 100;
        if (rtts.length) { hop.min = Math.min.apply(null, rtts); hop.max = Math.max.apply(null, rtts); hop.avg = rtts.reduce(function (a, b) { return a + b; }, 0) / rtts.length; }
        r.hops.push(hop);
    });
    return r;
};

/* ------------------------------------------------------------------ */
/* tool: DNS (dig)                                                     */
/* ------------------------------------------------------------------ */
L.DNS_TYPES = ["A", "AAAA", "ANY", "CAA", "CNAME", "DNSKEY", "DS", "HTTPS", "MX", "NAPTR", "NS", "PTR", "SOA", "SRV", "SSHFP", "SVCB", "TLSA", "TXT"];

/* o: {name, type, servers "a,b", tcp, dnssec, trace, norecurse, timeout, port, family} */
L.dnsCmd = function (o, src) {
    var name = L.dnsName(o.name);
    var type = L.oneOf(String(o.type || "A").toUpperCase(), L.DNS_TYPES, "Record type");
    var s = L.normSource(src);
    var servers = String(o.servers || "").split(/[\s,;]+/).filter(Boolean);
    if (servers.length > 8) { throw VErr("At most 8 DNS servers per query."); }
    var srvList = servers.map(function (x) {
        var t = L.parseTarget(x, "DNS server");
        if (t.rd !== null && s.rd && t.rd !== s.rd) { throw VErr("Route domain of DNS server differs from source."); }
        return t.host;
    });
    var to = L.int(o.timeout, 1, 15, "Timeout", 3);
    var port = (o.port === "" || o.port === undefined) ? 53 : L.int(o.port, 1, 65535, "Port");
    var a = ["+time=" + to, "+tries=1"];
    if (port !== 53) { a.push("-p " + port); }
    if (o.tcp) { a.push("+tcp"); }
    if (o.dnssec) { a.push("+dnssec"); }
    if (o.norecurse) { a.push("+norecurse"); }
    if (o.trace) { a.push("+trace"); }
    if (o.nsid) { a.push("+nsid"); }
    if (o.family === "4") { a.push("-4"); } else if (o.family === "6") { a.push("-6"); }
    if (s.addr) { a.push("-b " + s.addr); }
    var q = (type === "PTR" && L.isIP(name)) ? "-x " + sq(name) : sq(name) + " " + type;
    var qShow = (type === "PTR" && L.isIP(name)) ? "-x " + name : name + " " + type;
    var script = "echo \"==RESOLVCONF\"\ngrep -E '^(nameserver|search|domain|options)' /etc/resolv.conf 2>/dev/null\n";
    var list = srvList.length ? srvList : [""];
    list.forEach(function (srv) {
        script += "echo \"==DIG " + (srv || "(system resolver)") + "\"\n" +
            "echo \"==CMD " + rdx(s.rd) + "dig " + (srv ? "@" + srv + " " : "") + a.join(" ") + " " + qShow + "\"\n" +
            rdx(s.rd) + "dig " + (srv ? sq("@" + srv) + " " : "") + a.join(" ") + " " + q + " 2>&1\n" +
            "echo \"==DIGRC $?\"\n";
    });
    return { script: script, maxSeconds: (o.trace ? 60 : to * 3 + 10) * list.length + 20 };
};

L.parseDig = function (txt) {
    var res = { resolv: [], runs: [] }, cur = null, sec = null;
    String(txt || "").split("\n").forEach(function (l) {
        var m;
        if (/^==RESOLVCONF/.test(l)) { sec = "resolv"; return; }
        if ((m = /^==DIG (.*)$/.exec(l))) { cur = { server: m[1], status: null, flags: [], answers: [], authority: [], additional: [], queryMs: null, usedServer: null, raw: [], rc: null, error: null, trace: [] }; res.runs.push(cur); sec = null; return; }
        if ((m = /^==DIGRC (\d+)/.exec(l))) { if (cur) { cur.rc = parseInt(m[1], 10); } return; }
        if (/^==CMD /.test(l)) { if (cur) { cur.cmd = l.slice(6); } return; }
        if (sec === "resolv" && !cur) { if (l.trim()) { res.resolv.push(l.trim()); } return; }
        if (!cur) { return; }
        cur.raw.push(l);
        if ((m = /status: (\w+)/.exec(l))) { cur.status = m[1]; }
        if ((m = /^;; flags: ([^;]*);/.exec(l))) { cur.flags = m[1].trim().split(/\s+/); }
        if ((m = /^;; Query time: (\d+) msec/.exec(l))) { cur.queryMs = parseInt(m[1], 10); }
        if ((m = /^;; SERVER: (\S+)/.exec(l))) { cur.usedServer = m[1]; }
        if (/^;; ANSWER SECTION/.test(l)) { sec = "answers"; return; }
        if (/^;; AUTHORITY SECTION/.test(l)) { sec = "authority"; return; }
        if (/^;; ADDITIONAL SECTION/.test(l)) { sec = "additional"; return; }
        if (/^;; (QUESTION SECTION|OPT PSEUDOSECTION)/.test(l)) { sec = null; return; }
        if (/connection timed out|no servers could be reached|communications error|couldn't get address|network unreachable/i.test(l)) { cur.error = l.replace(/^;;\s*/, "").trim(); }
        if (!l.trim()) { sec = null; return; }
        if (l[0] === ";") { return; }
        var rr = /^(\S+)\s+(\d+)\s+(IN|CH|HS)\s+(\S+)\s+(.*)$/.exec(l);
        if (rr) {
            var rec = { name: rr[1], ttl: parseInt(rr[2], 10), cls: rr[3], type: rr[4], data: rr[5] };
            if (sec) { cur[sec].push(rec); } else { cur.trace.push(rec); }
        }
    });
    res.runs.forEach(function (r) { if (!r.status && !r.error && r.rc === 9) { r.error = "no response (timeout)"; } });
    return res;
};

/* ------------------------------------------------------------------ */
/* tool: TLS (openssl s_client)                                        */
/* ------------------------------------------------------------------ */
L.STARTTLS = ["", "smtp", "pop3", "imap", "ftp", "xmpp", "ldap", "postgres", "mysql", "lmtp", "nntp", "sieve"];
L.TLS_VERS = ["auto", "tls1", "tls1_1", "tls1_2", "tls1_3"];

/* o: {target, port, sni, version, alpn, starttls, showcerts, status(ocsp), scan, cafile, timeout} */
L.tlsCmd = function (o, src) {
    var c = L.resolveCtx(o.target, src, o.family);
    var port = L.int(o.port, 1, 65535, "Port", 443);
    var sni = String(o.sni || "").trim();
    if (sni === "" && c.family === 0) { sni = c.host; }
    if (sni && !L.isHostname(sni)) { throw VErr("SNI '" + sni + "' is not a valid hostname."); }
    var ver = L.oneOf(o.version || "auto", L.TLS_VERS, "TLS version");
    var st = L.oneOf(o.starttls || "", L.STARTTLS, "STARTTLS");
    var alpn = String(o.alpn || "").trim();
    if (alpn && !/^[A-Za-z0-9.\/_-]+(,[A-Za-z0-9.\/_-]+)*$/.test(alpn)) { throw VErr("ALPN must be a comma separated list, e.g. h2,http/1.1"); }
    var to = L.int(o.timeout, 2, 60, "Timeout", 10);
    var hp = hostPort(c.host, port);
    var base = ["-connect " + sq(hp)];
    if (sni) { base.push("-servername " + sq(sni)); }
    if (alpn) { base.push("-alpn " + sq(alpn)); }
    if (st) { base.push("-starttls " + st); }
    var full = base.slice();
    if (ver !== "auto") { full.push("-" + ver); }
    full.push("-showcerts");
    if (o.status) { full.push("-status"); }
    var s =
        "T=$1/tls; mkdir -p $T\n" +
        "CA=''; for f in /config/ssl/ssl.crt/ca-bundle.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt; do [ -f $f ] && { CA=$f; break; }; done\n" +
        "CAOPT=''; [ -n \"$CA\" ] && CAOPT=\"-CAfile $CA\"\n" +
        "echo \"==LOCAL $(openssl version 2>&1 | head -1) CA=$CA\"\n" +
        "echo \"==CMD " + rdx(c.rd) + "openssl s_client " + full.join(" ").replace(/'/g, "") + " $CAOPT\"\n" +
        rdx(c.rd) + "timeout " + to + " openssl s_client " + full.join(" ") + " $CAOPT < /dev/null > $T/s.txt 2>&1\n" +
        "echo \"==RC $?\"\n" +
        "echo \"==SCLIENT\"\ncat $T/s.txt\n" +
        "awk -v d=$T '/-----BEGIN CERTIFICATE-----/{n++; f=sprintf(\"%s/c%02d.pem\",d,n)} f{print > f} /-----END CERTIFICATE-----/{close(f); f=\"\"}' $T/s.txt\n" +
        "for c in $T/c*.pem; do [ -f \"$c\" ] || continue\n" +
        "  echo \"==CERT $(basename $c .pem)\"\n" +
        "  openssl x509 -in $c -noout -subject -issuer -startdate -enddate -serial 2>&1\n" +
        "  openssl x509 -in $c -noout -fingerprint -sha256 2>&1\n" +
        "  openssl x509 -in $c -noout -text 2>/dev/null | awk '/Subject Alternative Name/{getline; gsub(/^ +/,\"\"); print \"SAN=\" $0} /Public-Key:/{gsub(/^ +/,\"\"); print \"KEY=\" $0} /Signature Algorithm/ && !sa {gsub(/^ +/,\"\"); print \"SIGALG=\" $0; sa=1} /ASN1 OID:|NIST CURVE:/{gsub(/^ +/,\"\"); print \"CURVE=\" $0}'\n" +
        "done\n";
    if (sni) {
        s += "if [ -f $T/c01.pem ]; then echo \"==CHECKHOST $(openssl x509 -in $T/c01.pem -noout -checkhost " + sq(sni) + " 2>&1 | head -1)\"; fi\n";
    }
    if (o.scan) {
        s += "echo \"==SCAN\"\n" +
            "HELP=$(openssl s_client -help 2>&1)\n" +
            "for v in tls1 tls1_1 tls1_2 tls1_3; do\n" +
            "  if ! echo \"$HELP\" | grep -q -- \"-$v \"; then echo \"==VER $v UNSUPPORTED_LOCAL\"; continue; fi\n" +
            "  " + rdx(c.rd) + "timeout " + to + " openssl s_client " + base.join(" ") + " -$v < /dev/null > $T/v.txt 2>&1\n" +
            "  P=$(awk -F': *' '/^ *Protocol *:/{print $2; exit}' $T/v.txt); C=$(awk -F': *' '/^ *Cipher *:/{print $2; exit}' $T/v.txt)\n" +
            "  NP=$(sed -n 's/^New, \\([^,]*\\), Cipher is \\(.*\\)/\\1/p' $T/v.txt | head -1); NC=$(sed -n 's/^New, [^,]*, Cipher is \\(.*\\)/\\1/p' $T/v.txt | head -1)\n" +
            "  [ -z \"$P\" ] && P=$NP; [ -z \"$C\" ] && C=$NC\n" +
            "  if [ -n \"$C\" ] && [ \"$C\" != \"0000\" ] && [ \"$C\" != \"(NONE)\" ]; then echo \"==VER $v OK $P $C\"; else echo \"==VER $v NO $(grep -m1 -iE 'alert|error|refused|unsupported|no protocols' $T/v.txt | tr -s ' ' | head -c 160)\"; fi\n" +
            "done\n";
    }
    return { script: s, maxSeconds: to * (o.scan ? 6 : 2) + 30, ctx: c, sni: sni, port: port };
};

L.parseTls = function (txt) {
    var sec = sections(txt);
    var r = { local: sec.LOCAL ? sec.LOCAL.arg : "", rc: sec.RC ? parseInt(sec.RC.arg, 10) : null, certs: [], scan: [], checkhost: sec.CHECKHOST ? sec.CHECKHOST.arg : null, info: {} };
    var sc = sec.SCLIENT ? sec.SCLIENT.lines : [];
    r.raw = sc.join("\n");
    sc.forEach(function (l) {
        var m;
        if ((m = /^\s*Protocol\s*:\s*(\S+)/.exec(l))) { r.info.protocol = m[1]; }
        if ((m = /^\s*Cipher\s*:\s*(\S+)/.exec(l))) { r.info.cipher = m[1]; }
        if ((m = /^New, (\S+), Cipher is (\S+)/.exec(l))) { r.info.newProto = m[1].replace(/,$/, ""); if (!r.info.cipher) { r.info.cipher = m[2]; } }
        if ((m = /^\s*Verify return code: (\d+) \((.*)\)/.exec(l))) { r.info.verifyCode = parseInt(m[1], 10); r.info.verify = m[2]; }
        if ((m = /^ALPN protocol: (\S+)/.exec(l))) { r.info.alpn = m[1]; }
        if (/^No ALPN negotiated/.test(l)) { r.info.alpn = "none"; }
        if ((m = /^Server Temp Key: (.*)$/.exec(l))) { r.info.tempKey = m[1]; }
        if ((m = /^Peer signing digest: (.*)$/.exec(l))) { r.info.sigDigest = m[1]; }
        if ((m = /^Peer signature type: (.*)$/.exec(l))) { r.info.sigType = m[1]; }
        if ((m = /^Server public key is (\d+) bit/.exec(l))) { r.info.pubKeyBits = parseInt(m[1], 10); }
        if ((m = /^Secure Renegotiation IS (NOT )?supported/.exec(l))) { r.info.secureReneg = !m[1]; }
        if ((m = /^OCSP response: (.*)$/.exec(l))) { r.info.ocsp = m[1]; }
        if (/OCSP Response Status: successful/.test(l)) { r.info.ocsp = "stapled (successful)"; }
        if ((m = /^Cert Status: (\S+)/.exec(l))) { r.info.ocspCert = m[1]; }
        if (/^\s*Verification: OK/.test(l)) { r.info.verification = "OK"; }
        if ((m = /^(connect: .*|.*errno=\d+.*|.*Connection refused.*|.*Name or service not known.*|.*gethostbyname failure.*|.*no peer certificate available.*|.*handshake failure.*|.*wrong version number.*|.*alert.*)$/.exec(l)) && !/^\s*(SSL-Session|Protocol|Cipher)/.test(l)) {
            r.info.errors = r.info.errors || []; if (r.info.errors.length < 6) { r.info.errors.push(m[1].trim()); }
        }
        if ((m = /^\s*(\d+) s:(.*)$/.exec(l))) { r.info.chain = r.info.chain || []; r.info.chain.push({ depth: parseInt(m[1], 10), subject: m[2].trim() }); }
        if ((m = /^\s+i:(.*)$/.exec(l)) && r.info.chain && r.info.chain.length) { r.info.chain[r.info.chain.length - 1].issuer = m[1].trim(); }
    });
    if ((!r.info.protocol || r.info.protocol === "") && r.info.newProto && !/SSLv3|NONE/.test(r.info.newProto)) { r.info.protocol = r.info.newProto; }
    if (r.info.cipher === "(NONE)" || r.info.cipher === "0000") { r.info.cipher = null; }
    var rcm = /^==RC (\d+)/m.exec(String(txt || "")); if (rcm) { r.rc = parseInt(rcm[1], 10); }
    /* certs: sections named CERT appear multiple times; parse manually */
    var cur = null;
    String(txt || "").split("\n").forEach(function (l) {
        var m;
        if ((m = /^==CERT (\S+)/.exec(l))) { cur = { id: m[1] }; r.certs.push(cur); return; }
        if (/^==/.test(l)) { cur = null; }
        if ((m = /^==VER (\S+) (\S+)\s*(.*)$/.exec(l))) {
            var p = m[3].split(/\s+/);
            /* "no protocols available" = the LOCAL OpenSSL refused to offer this version (policy / SECLEVEL), not the server */
            if (m[2] === "NO" && /no protocols available|unsupported protocol|version too low/i.test(m[3])) { m[2] = "UNSUPPORTED_LOCAL"; }
            r.scan.push({ version: m[1], result: m[2], protocol: m[2] === "OK" ? p[0] : "", cipher: m[2] === "OK" ? p.slice(1).join(" ") : "", detail: m[2] !== "OK" ? m[3] : "" });
            return;
        }
        if (!cur) { return; }
        if ((m = /^subject=\s*(.*)$/.exec(l))) { cur.subject = m[1]; }
        else if ((m = /^issuer=\s*(.*)$/.exec(l))) { cur.issuer = m[1]; }
        else if ((m = /^notBefore=(.*)$/.exec(l))) { cur.notBefore = m[1]; }
        else if ((m = /^notAfter=(.*)$/.exec(l))) { cur.notAfter = m[1]; }
        else if ((m = /^serial=(.*)$/.exec(l))) { cur.serial = m[1]; }
        else if ((m = /^(?:SHA256 Fingerprint|sha256 Fingerprint)=(.*)$/i.exec(l))) { cur.sha256 = m[1]; }
        else if ((m = /^SAN=(.*)$/.exec(l))) { cur.san = m[1]; }
        else if ((m = /^KEY=(.*)$/.exec(l))) { cur.key = m[1]; }
        else if ((m = /^SIGALG=(.*)$/.exec(l))) { cur.sigalg = m[1].replace(/^Signature Algorithm:\s*/, ""); }
        else if ((m = /^CURVE=(.*)$/.exec(l))) { cur.curve = m[1]; }
    });
    r.certs.forEach(function (c) {
        if (c.notAfter) {
            var t = Date.parse(c.notAfter.replace(/ GMT$/, " UTC"));
            if (!isNaN(t)) { c.expires = t; c.daysLeft = Math.floor((t - Date.now()) / 86400000); }
        }
        if (c.notBefore) { var b = Date.parse(c.notBefore.replace(/ GMT$/, " UTC")); if (!isNaN(b)) { c.validFrom = b; } }
        c.selfSigned = !!(c.subject && c.issuer && c.subject === c.issuer);
    });
    return r;
};

/* ------------------------------------------------------------------ */
/* tool: packet capture (tcpdump)                                      */
/* ------------------------------------------------------------------ */
L.NOISE = ["", ":n", ":nn", ":nnn", ":nnnp"];
/* o: {iface, noise, filter, count, duration, snaplen, maxMb} */
L.tcpdumpCmd = function (o) {
    var ifc = L.iface(o.iface || "0.0", "Capture interface");
    var noise = L.oneOf(o.noise || "", L.NOISE, "Noise level");
    var filter = L.bpf(o.filter);
    var count = L.int(o.count, 1, 10000000, "Packet count", 10000);
    var dur = L.int(o.duration, 1, 3600, "Duration (s)", 60);
    var snap = L.int(o.snaplen, 0, 65535, "Snap length", 0);
    var maxMb = L.int(o.maxMb, 1, L.MAX_PCAP_MB_LIMIT, "Max file size (MB)", 50);
    var rd = (o.rd === "" || o.rd === undefined || o.rd === null) ? 0 : L.int(o.rd, 0, 65534, "Route domain");
    var maxB = maxMb * 1048576;
    var args = "-nn -U -i " + sq(ifc + noise) + " -s " + snap + " -c " + count + " -w \"$F\"" + (filter ? " " + sq(filter) : "");
    var s =
        "F=\"$1/capture.pcap\"\n" +
        "FREE=$(df -Pk /shared | awk 'NR==2{print $4}')\n" +
        "if [ \"${FREE:-0}\" -lt $(( " + maxMb + " * 1024 * 2 )) ]; then echo \"Not enough free space on /shared (${FREE} KB free, need 2x max file size)\"; exit 3; fi\n" +
        "echo \"==CMD " + rdx(rd) + "timeout -s INT " + dur + " tcpdump " + args.replace(/"/g, "").replace(/\$F/, "capture.pcap") + "\"\n" +
        "echo \"capture running: max " + dur + " s, max " + count + " packets, max " + maxMb + " MB\"\n" +
        "SID=$(cat \"$1/pid\")\n" +
        "( while [ ! -f \"$1/capdone\" ]; do sleep 1; s=$(stat -c %s \"$F\" 2>/dev/null || echo 0); " +
        "if [ \"$s\" -gt " + maxB + " ]; then echo \"size limit reached ($s bytes) - stopping capture\"; " +
        "for p in $(ps -e -o pid=,sid=,comm= | awk -v s=\"$SID\" '$2==s && $3==\"tcpdump\"{print $1}'); do kill -INT $p; done; break; fi; done ) &\n" +
        "MON=$!\n" +
        rdx(rd) + "timeout -s INT " + dur + " tcpdump " + args + "\n" +
        "rc=$?\n" +
        "touch \"$1/capdone\"; kill $MON 2>/dev/null\n" +
        "[ -f \"$F\" ] && chmod 600 \"$F\"\n" +
        "echo \"==PCAP $(stat -c %s \"$F\" 2>/dev/null || echo 0)\"\n" +
        "[ $rc -eq 124 ] && rc=0\n" +
        "exit $rc\n";
    return { script: s, maxSeconds: dur + 60, iface: ifc + noise, filter: filter, maxMb: maxMb };
};

/* text preview of a running / finished capture */
L.pcapPreviewScript = function (id, lines, verbose) {
    id = L.jobId(id);
    var n = L.int(lines, 10, 2000, "Lines", 200);
    var F = L.JOBROOT + "/" + id + "/capture.pcap";
    return HDR + "[ -f " + F + " ] || { echo '==NOPCAP'; exit 0; }\n" +
        "echo \"==COUNT $(tcpdump -nn -r " + F + " 2>/dev/null | wc -l)\"\n" +
        "echo \"==LINES\"\n" +
        "tcpdump -nn " + (verbose ? "-v " : "") + "-tttt -r " + F + " 2>/dev/null | tail -n " + n + "\n";
};
/* top conversations from a pcap (by IP/port pairs) */
L.pcapTopScript = function (id) {
    id = L.jobId(id);
    var F = L.JOBROOT + "/" + id + "/capture.pcap";
    return HDR + "[ -f " + F + " ] || { echo '==NOPCAP'; exit 0; }\n" +
        "tcpdump -nn -q -r " + F + " 2>/dev/null | awk '{ for(i=1;i<=NF;i++) if($i==\">\"){ s=$(i-1); d=$(i+1); sub(/:$/,\"\",d); k=s\" > \"d; c[k]++; break } } END { for(k in c) print c[k], k }' | sort -rn | head -n 25\n";
};
L.pcapChunkScript = function (id, idx, chunkSize) {
    id = L.jobId(id);
    idx = L.int(idx, 0, 100000, "chunk");
    chunkSize = chunkSize || 1048576;
    var F = L.JOBROOT + "/" + id + "/capture.pcap";
    return HDR + "dd if=" + F + " bs=" + chunkSize + " skip=" + idx + " count=1 2>/dev/null | base64 | tr -d '\\n'\n";
};

/* ------------------------------------------------------------------ */
/* tool: quick path check                                              */
/* ------------------------------------------------------------------ */
L.quickCmd = function (o, src) {
    var c = L.resolveCtx(o.target, src, o.family);
    var port = L.int(o.port, 1, 65535, "Port", 443);
    var tls = o.tls !== false && (port === 443 || port === 8443 || o.tls === true);
    var s = "";
    if (c.family === 0) {
        s += "echo \"==Q_DNS\"\n" + rdx(c.rd) + "dig +time=3 +tries=1 +short " + (c.src.addr ? "-b " + c.src.addr + " " : "") + sq(c.host) + " A 2>&1 | head -10\n" +
            rdx(c.rd) + "dig +time=3 +tries=1 +short " + (c.src.addr ? "-b " + c.src.addr + " " : "") + sq(c.host) + " AAAA 2>&1 | head -10\n";
    }
    var pc = L.pingCmd({ target: o.target, count: 4, interval: 0.3, size: 56, timeout: 2, family: o.family }, src);
    s += "echo \"==Q_PING\"\n" + pc.script;
    var tc = L.tcpCmd({ target: o.target, ports: String(port), count: 3, interval: 0.2, timeout: 3, family: o.family }, src);
    s += "echo \"==Q_TCP\"\n" + tc.script;
    if (tls) {
        s += "echo \"==Q_TLS\"\n" +
            rdx(c.rd) + "timeout 10 openssl s_client -connect " + sq(hostPort(c.host, port)) + (c.family === 0 ? " -servername " + sq(c.host) : "") +
            " < /dev/null 2>&1 | grep -E '^(subject=|issuer=|Verify return code|New, |\\s*Protocol\\s*:|\\s*Cipher\\s*:)|errno|refused|failure' | head -12\n" +
            "echo | " + rdx(c.rd) + "timeout 10 openssl s_client -connect " + sq(hostPort(c.host, port)) + (c.family === 0 ? " -servername " + sq(c.host) : "") +
            " 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null\n";
    }
    s += "echo \"==Q_END\"\n";
    return { script: s, maxSeconds: 90, ctx: c, port: port, tls: tls };
};

L.parseQuick = function (txt) {
    var sec = sections(txt), r = { checks: [] };
    if (sec.Q_DNS) {
        var ips = sec.Q_DNS.lines.filter(function (l) { return L.isIP(l.trim()); });
        var err = sec.Q_DNS.lines.filter(function (l) { return /timed out|not found|unreachable|error/i.test(l); });
        r.checks.push({ name: "DNS", level: ips.length ? "ok" : "bad", text: ips.length ? ips.join(", ") : (err[0] || "no A/AAAA record") });
    }
    if (sec.Q_PING) {
        var p = L.parsePing(sec.Q_PING.lines.join("\n"));
        var lv = p.received === null ? "bad" : (p.received === 0 ? "bad" : (p.lossPct > 0 ? "warn" : "ok"));
        r.checks.push({ name: "ICMP", level: lv === "bad" ? "warn" : lv, text: p.received === null ? (p.errors[0] ? p.errors[0].msg : "no result") :
            p.received + "/" + p.sent + " replies" + (p.rtt ? ", avg " + p.rtt.avg + " ms" : "") + (p.received === 0 ? " (ICMP may be filtered)" : "") });
    }
    if (sec.Q_TCP) {
        var t = L.parseTcp(sec.Q_TCP.lines.join("\n"));
        var open = t.probes.filter(function (x) { return x.state === "open"; });
        var st = t.probes.length ? t.probes[t.probes.length - 1].state : (t.error || "no result");
        var avg = open.length ? open.reduce(function (a, b) { return a + b.time; }, 0) / open.length : null;
        r.checks.push({ name: "TCP", level: open.length ? (open.length < t.probes.length ? "warn" : "ok") : "bad",
            text: open.length ? open.length + "/" + t.probes.length + " connects, avg " + avg.toFixed(2) + " ms" : st + (t.probes[0] && t.probes[0].err ? " (" + t.probes[0].err + ")" : "") });
    }
    if (sec.Q_TLS) {
        var lines = sec.Q_TLS.lines, txt2 = lines.join("\n");
        var proto = /Protocol\s*:\s*(\S+)/.exec(txt2) || /New, (TLSv[\d.]+)/.exec(txt2);
        var ver = /Verify return code: (\d+) \(([^)]*)\)/.exec(txt2);
        var na = /notAfter=(.*)/.exec(txt2);
        var days = na ? Math.floor((Date.parse(na[1].replace(/ GMT$/, " UTC")) - Date.now()) / 86400000) : null;
        var lvl = !proto ? "bad" : (ver && ver[1] !== "0") || (days !== null && days < 30) ? "warn" : "ok";
        r.checks.push({ name: "TLS", level: lvl, text: proto ? proto[1] + (ver ? ", verify: " + ver[2] : "") + (days !== null ? ", cert expires in " + days + " days" : "") : "handshake failed" });
    }
    return r;
};

/* ------------------------------------------------------------------ */
/* misc formatters                                                     */
/* ------------------------------------------------------------------ */
L.fmtBytes = function (b) {
    if (b === null || b === undefined) { return "n/a"; }
    var u = ["B", "KB", "MB", "GB"], i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(1) : b) + " " + u[i];
};
L.r2 = function (x, d) { if (x === null || x === undefined || isNaN(x)) { return "\u2013"; } var f = Math.pow(10, d === undefined ? 2 : d); return String(Math.round(x * f) / f); };

if (typeof module !== "undefined" && module.exports) { module.exports = L; }
else { root.NetDiagLib = L; }
})(this);
