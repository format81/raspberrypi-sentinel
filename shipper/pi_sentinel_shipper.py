#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pi-sentinel-shipper: tail Pi-hole, OpenSSH and OpenVPN logs on a Raspberry Pi
and send them to Microsoft Sentinel through the Azure Monitor Logs Ingestion API.

* Python 3.5+ standard library only (runs on Raspbian 9 Stretch).
* Authenticates to Microsoft Entra ID with a certificate (client assertion),
  the private key never leaves the device. Signing is done by the openssl CLI.
* Normalization to ASIM happens in the Data Collection Rule (KQL transformations);
  this script only parses, correlates and ships.

Streams sent to the DCR:
  Custom-PiDns        -> ASimDnsActivityLogs          (one record per DNS query)
  Custom-PiAuth       -> ASimAuthenticationEventLogs  (SSH, sudo, OpenVPN sessions)
  Custom-PiNetSession -> ASimNetworkSessionLogs       (packets dropped by OpenVPN tls-auth)
  Custom-PiHealth     -> PiShipperHealth_CL           (heartbeat every 5 minutes)
"""

import base64
import datetime
import gzip
import hashlib
import json
import os
import re
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

VERSION = "1.0.0"


def log(msg):
    sys.stderr.write("%s\n" % msg)
    sys.stderr.flush()


# --------------------------------------------------------------------------- time

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) ")


def syslog_time(line, now=None):
    """'Dec  4 18:11:19 ...' (local time, no year) -> (epoch seconds, rest of line)."""
    m = SYSLOG_TS.match(line)
    if not m:
        return None, line
    now = now or time.time()
    year = time.localtime(now).tm_year
    mon, day = MONTHS.get(m.group(1), 1), int(m.group(2))
    hh, mi, ss = int(m.group(3)), int(m.group(4)), int(m.group(5))
    ts = time.mktime((year, mon, day, hh, mi, ss, 0, 0, -1))
    if ts > now + 86400:  # December line read in January
        ts = time.mktime((year - 1, mon, day, hh, mi, ss, 0, 0, -1))
    return ts, line[m.end():]


def iso(ts):
    return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --------------------------------------------------------------------------- tailing

class Tail(object):
    """Follows a log file across logrotate 'create' (rename) and 'copytruncate'."""

    def __init__(self, name, path, state, start_at_end=True):
        self.name, self.path = name, path
        self.fh, self.inode, self.offset = None, None, 0
        self.partial = b""
        self.lines_read = 0
        self.pending_old = []
        saved = state.get(path)
        if saved is None and not start_at_end:
            saved = {"inode": None, "offset": 0, "from_start": True}
        self._open(saved)

    def _open(self, saved):
        try:
            st = os.stat(self.path)
        except OSError:
            return
        self.fh = open(self.path, "rb")
        self.inode = st.st_ino
        if saved is None:
            self.offset = st.st_size          # first run: start at the end, no backfill
        elif saved.get("from_start"):
            self.offset = 0                   # test mode: read the whole file
        elif saved.get("inode") == st.st_ino and saved.get("offset", 0) <= st.st_size:
            self.offset = saved["offset"]
        else:
            # rotated (or truncated) while we were stopped: finish the old file first
            self.pending_old = self._read_rotated(saved)
            self.offset = 0
        self.fh.seek(self.offset)

    def _read_rotated(self, saved):
        old = self.path + ".1"
        out = []
        try:
            st = os.stat(old)
            if st.st_ino == saved.get("inode") or st.st_size >= saved.get("offset", 0):
                with open(old, "rb") as f:
                    f.seek(saved.get("offset", 0))
                    out = f.read().splitlines()
        except OSError:
            pass
        # offsets of the rotated file mean nothing for the new one: report 0
        return [(l.decode("utf-8", "replace"), 0) for l in out if l]

    def read(self, max_bytes=262144):
        lines, self.pending_old = self.pending_old, []
        if self.fh is None:
            self._open(None)
            if self.fh is None:
                return lines
            self.fh.seek(0)
            self.offset = 0
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        if st is not None and st.st_ino != self.inode:
            # renamed by logrotate: drain the old handle, then switch to the new file
            lines += self._drain(self.fh.read())
            self.fh.close()
            self.fh = open(self.path, "rb")
            self.inode, self.offset, self.partial = st.st_ino, 0, b""
        elif st is not None and st.st_size < self.offset:
            # copytruncate: the tail we did not read yet is in <path>.1
            lines += self._read_rotated({"inode": None, "offset": self.offset})
            self.fh.seek(0)
            self.offset, self.partial = 0, b""
        data = self.fh.read(max_bytes)
        lines += self._drain(data)
        return lines

    def _drain(self, data):
        """Split new bytes into (line, start_offset) tuples; keep an incomplete last line."""
        if not data:
            return []
        pos = self.offset - len(self.partial)    # file offset where self.partial starts
        self.offset += len(data)
        parts = (self.partial + data).split(b"\n")
        self.partial = parts.pop()
        self.lines_read += len(parts)
        out = []
        for p in parts:
            if p:
                out.append((p.decode("utf-8", "replace"), pos))
            pos += len(p) + 1
        return out

    def checkpoint(self):
        return {"inode": self.inode, "offset": self.offset - len(self.partial)}


# --------------------------------------------------------------------------- DNS (dnsmasq)

DNS_LINE = re.compile(r"^dnsmasq\[\d+\]: (\d+) ([0-9a-fA-F.:]+)/(\d+) (.*)$")
BLOCK_REASONS = ("gravity blocked", "regex blacklisted", "exactly blacklisted",
                 "blacklisted", "special domain", "regex denied", "exactly denied")
RCODES = ("NXDOMAIN", "SERVFAIL", "REFUSED", "NOTIMP", "FORMERR")


class DnsCorrelator(object):
    """Joins the query/forwarded/cached/reply lines of one dnsmasq query id into one record."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.pending = {}            # qid -> transaction dict
        self.exclude = [d.lower() for d in cfg.get("exclude_domains", [])]

    def feed(self, ts, rest, offset):
        m = DNS_LINE.match(rest)
        if not m:
            return
        qid, cip, cport, msg = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
        t = self.pending.get(qid)
        if msg.startswith("query["):
            qm = re.match(r"query\[([A-Za-z0-9=]+)\] (\S+) from (\S+)", msg)
            if not qm:
                return
            qtype = qm.group(1).upper()
            if qtype.startswith("TYPE="):         # older dnsmasq: query[type=65]
                qtype = {"64": "SVCB", "65": "HTTPS"}.get(qtype[5:], "TYPE" + qtype[5:])
            self.pending[qid] = {
                "qid": qid, "start": ts, "end": ts, "seen": time.time(), "offset": offset,
                "src": cip, "sport": cport, "qtype": qtype, "query": qm.group(2),
                "outcome": "", "reason": "", "upstream": "", "answers": [], "cnames": [], "rcode": ""}
            return
        if t is None:
            return
        t["end"], t["seen"] = ts, time.time()
        if msg.startswith("forwarded "):
            fm = re.match(r"forwarded \S+ to (\S+)", msg)
            t["upstream"] = fm.group(1) if fm else ""
            if t["outcome"] in ("", "cached"):
                t["outcome"] = "forwarded"
            return
        am = re.match(r"(.+?) (\S+) is (.+)$", msg)
        if not am:
            return
        kind, name, value = am.group(1), am.group(2), am.group(3).strip()
        if kind in BLOCK_REASONS:
            t["outcome"], t["reason"] = "blocked", kind
        elif kind == "cached":
            if not t["outcome"]:
                t["outcome"] = "cached"
        elif kind == "reply":
            if not t["outcome"]:
                t["outcome"] = "forwarded"
        elif kind in ("config", "DHCP", "Pi-hole hostname") or kind.startswith("/"):
            if t["outcome"] != "blocked":
                t["outcome"], t["reason"] = "local", kind
        else:
            return
        if value == "<CNAME>":
            if name.lower() != t["query"].lower() and name not in t["cnames"]:
                t["cnames"].append(name)
        elif value.startswith("NODATA"):
            t["rcode"] = t["rcode"] or "NODATA"
        elif value in RCODES:
            t["rcode"] = value
        elif value not in t["answers"]:
            t["answers"].append(value)       # an IP, or a placeholder such as <HTTPS>, <TXT>

    def flush(self, force=False, idle=2.0):
        out, now = [], time.time()
        for qid in list(self.pending):
            t = self.pending[qid]
            if force or now - t["seen"] >= idle:
                del self.pending[qid]
                rec = self._record(t)
                if rec:
                    out.append(rec)
        return out

    def _record(self, t):
        q = t["query"].lower()
        if t["src"] in ("127.0.0.1", "::1") and any(q == d or q.endswith("." + d) for d in self.exclude):
            return None                      # our own lookups of Entra / ingestion endpoints
        rcode = t["rcode"]
        if not rcode:
            if t["answers"] or t["cnames"]:
                rcode = "NOERROR"
            elif t["outcome"]:
                rcode = "NODATA"             # answered, but with no records
            # else: no answer seen at all -> empty, mapped to Failure by the DCR
        return {
            "TimeGenerated": iso(t["end"]), "EventStartTime": iso(t["start"]),
            "QueryId": t["qid"], "SrcIp": t["src"], "SrcPort": t["sport"],
            "Query": t["query"], "QueryType": t["qtype"],
            "Outcome": t["outcome"] or "unanswered", "BlockReason": t["reason"],
            "Upstream": t["upstream"], "Answers": ",".join(t["answers"]),
            "Cnames": ",".join(t["cnames"]), "Rcode": rcode, "DurationMs": None,
            "Hostname": self.cfg["hostname"], "DvcIp": self.cfg["dvc_ip"],
            "ProductVersion": self.cfg.get("product_version", "")}

    def oldest_offset(self):
        offs = [t["offset"] for t in self.pending.values()]
        return min(offs) if offs else None


# --------------------------------------------------------------------------- SSH / sudo (auth.log)

SSH_ACCEPTED = re.compile(r"^sshd\[(\d+)\]: Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: \S+(?:: (.*))?)?$")
SSH_FAILED = re.compile(r"^sshd\[(\d+)\]: Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)")
SSH_INVALID = re.compile(r"^sshd\[(\d+)\]: Invalid user (\S*) from (\S+) port (\d+)")
SSH_CLOSED = re.compile(r"^sshd\[(\d+)\]: pam_unix\(sshd:session\): session closed for user (\S+)")
SUDO_CMD = re.compile(r"^sudo: +(\S+) : (?:(.*?) ; )?TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; COMMAND=(.*)$")
SUDO_FAIL = re.compile(r"^sudo: +(\S+) : (.*(?:incorrect password|NOT in sudoers|authentication failure).*)$")

LOGON_METHOD = {"publickey": "PKI", "password": "Username & password",
                "keyboard-interactive/pam": "Username & password", "keyboard-interactive": "Username & password",
                "hostbased": "PKI"}


class AuthParser(object):
    def __init__(self, cfg):
        self.cfg = cfg
        self.sessions = {}                   # sshd pid -> (user, ip, port)

    def base(self, ts, product, action, result, line):
        return {"TimeGenerated": iso(ts), "Product": product, "Action": action, "Result": result,
                "ResultDetails": "", "OriginalReason": "", "User": "", "Actor": "",
                "SrcIp": "", "SrcPort": None, "Method": "", "Protocol": "", "TargetPort": None,
                "SessionId": "", "TunnelIp": "", "KeyFingerprint": "", "Command": "",
                "Hostname": self.cfg["hostname"], "DvcIp": self.cfg["dvc_ip"], "Message": line[:1024]}

    def parse(self, ts, rest, line):
        m = SSH_ACCEPTED.match(rest)
        if m:
            pid, method, user, ip, port, key = m.groups()
            self.sessions[pid] = (user, ip, int(port))
            e = self.base(ts, "OpenSSH", "Logon", "Success", line)
            e.update({"User": user, "SrcIp": ip, "SrcPort": int(port), "SessionId": "sshd-" + pid,
                      "Method": LOGON_METHOD.get(method, method), "Protocol": "SSH",
                      "TargetPort": self.cfg.get("ssh_port"), "KeyFingerprint": key or "",
                      "OriginalReason": "Accepted " + method})
            return [e]
        m = SSH_FAILED.match(rest)
        if m:
            pid, method, invalid, user, ip, port = m.groups()
            if invalid:
                return []                    # already reported by the 'Invalid user' line
            e = self.base(ts, "OpenSSH", "Logon", "Failure", line)
            e.update({"User": user, "SrcIp": ip, "SrcPort": int(port), "SessionId": "sshd-" + pid,
                      "Method": LOGON_METHOD.get(method, method), "Protocol": "SSH",
                      "TargetPort": self.cfg.get("ssh_port"),
                      "ResultDetails": "Incorrect password" if method == "password" else "Other",
                      "OriginalReason": "Failed " + method})
            return [e]
        m = SSH_INVALID.match(rest)
        if m:
            pid, user, ip, port = m.groups()
            e = self.base(ts, "OpenSSH", "Logon", "Failure", line)
            e.update({"User": user, "SrcIp": ip, "SrcPort": int(port), "SessionId": "sshd-" + pid,
                      "Protocol": "SSH", "TargetPort": self.cfg.get("ssh_port"),
                      "ResultDetails": "No such user or password", "OriginalReason": "Invalid user"})
            return [e]
        m = SSH_CLOSED.match(rest)
        if m:
            pid, user = m.groups()
            user0, ip, port = self.sessions.pop(pid, (user, "", None))
            e = self.base(ts, "OpenSSH", "Logoff", "Success", line)
            e.update({"User": user, "SrcIp": ip, "SrcPort": port, "SessionId": "sshd-" + pid,
                      "Protocol": "SSH", "TargetPort": self.cfg.get("ssh_port")})
            return [e]
        m = SUDO_CMD.match(rest)
        if m:
            actor, note, tty, pwd, target, cmd = m.groups()
            failed = bool(note)              # 'user NOT in sudoers ; TTY=...' or 'incorrect password attempts'
            e = self.base(ts, "sudo", "Elevate", "Failure" if failed else "Success", line)
            e.update({"Actor": actor, "User": target, "Command": cmd[:512],
                      "ResultDetails": "Logon violates policy" if failed else "",
                      "OriginalReason": note or "", "SessionId": tty})
            return [e]
        m = SUDO_FAIL.match(rest)
        if m:
            e = self.base(ts, "sudo", "Elevate", "Failure", line)
            e.update({"Actor": m.group(1), "User": "root", "ResultDetails": "Incorrect password",
                      "OriginalReason": m.group(2)[:256]})
            return [e]
        return []


# --------------------------------------------------------------------------- OpenVPN (syslog)

VPN_INIT = re.compile(r"^ovpn-server\[\d+\]: ([0-9a-fA-F.:]+):(\d+) \[([^\]]+)\] Peer Connection Initiated")
VPN_POOL = re.compile(r"^ovpn-server\[\d+\]: (?:(\S+)/([0-9a-fA-F.:]+):(\d+) )?MULTI_sva: pool returned IPv4=([0-9.]+)")
VPN_END = re.compile(r"^ovpn-server\[\d+\]: (\S+)/([0-9a-fA-F.:]+):(\d+) (?:\[[^\]]*\] )?"
                     r"(Inactivity timeout.*|SIG\S+ received, client-instance (?:exiting|restarting)|"
                     r"Connection reset, restarting.*)$")
VPN_HMAC = re.compile(r"^ovpn-server\[\d+\]: TLS Error: cannot locate HMAC in incoming packet from \[AF_INET6?\]([0-9a-fA-F.:]+):(\d+)")
VPN_TLSFAIL = re.compile(r"^ovpn-server\[\d+\]: ([0-9a-fA-F.:]+):(\d+) (TLS Error: TLS handshake failed|VERIFY ERROR.*|TLS_ERROR.*)$")


class VpnParser(object):
    def __init__(self, cfg, auth):
        self.cfg, self.auth = cfg, auth
        self.last_logon = None
        self.closed = set()

    def parse(self, ts, rest, line):
        m = VPN_INIT.match(rest)
        if m:
            ip, port, cn = m.groups()
            e = self.auth.base(ts, "OpenVPN", "Logon", "Success", line)
            e.update({"User": cn, "SrcIp": ip, "SrcPort": int(port), "Method": "PKI",
                      "Protocol": "OpenVPN", "TargetPort": self.cfg.get("vpn_port"),
                      "SessionId": "%s/%s:%s" % (cn, ip, port), "OriginalReason": "Peer Connection Initiated"})
            self.last_logon = e
            return [("auth", e)]
        m = VPN_POOL.match(rest)
        if m and self.last_logon is not None:
            self.last_logon["TunnelIp"] = m.group(4)   # still buffered: enrich before it is sent
            return []
        m = VPN_END.match(rest)
        if m:
            cn, ip, port, why = m.groups()
            sid = "%s/%s:%s" % (cn, ip, port)
            if sid in self.closed:
                return []                    # timeout + SIGUSR1 lines describe the same logoff
            self.closed.add(sid)
            if len(self.closed) > 1000:
                self.closed = set()
            e = self.auth.base(ts, "OpenVPN", "Logoff", "Success", line)
            e.update({"User": cn, "SrcIp": ip, "SrcPort": int(port), "Protocol": "OpenVPN",
                      "TargetPort": self.cfg.get("vpn_port"), "SessionId": sid,
                      "OriginalReason": why[:256]})
            return [("auth", e)]
        m = VPN_TLSFAIL.match(rest)
        if m:
            ip, port, why = m.groups()
            e = self.auth.base(ts, "OpenVPN", "Logon", "Failure", line)
            e.update({"SrcIp": ip, "SrcPort": int(port), "Method": "PKI", "Protocol": "OpenVPN",
                      "TargetPort": self.cfg.get("vpn_port"), "OriginalReason": why[:256],
                      "ResultDetails": "Other"})
            return [("auth", e)]
        m = VPN_HMAC.match(rest)
        if m:
            ip, port = m.groups()
            return [("net", {"TimeGenerated": iso(ts), "SrcIp": ip, "SrcPort": int(port),
                             "DstPort": self.cfg.get("vpn_port"),
                             "Reason": "tls-auth: cannot locate HMAC in incoming packet",
                             "Hostname": self.cfg["hostname"], "DvcIp": self.cfg["dvc_ip"],
                             "Message": line[:1024]})]
        return []


# --------------------------------------------------------------------------- Entra ID + ingestion

def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Client(object):
    SCOPE = "https://monitor.azure.com//.default"

    def __init__(self, cfg):
        self.cfg = cfg
        self.token, self.token_exp = None, 0
        with open(cfg["cert_path"]) as f:
            der = ssl.PEM_cert_to_DER_cert(f.read())
        self.x5t = b64url(hashlib.sha1(der).digest())
        self.ctx = ssl.create_default_context()

    def _assertion(self):
        aud = "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % self.cfg["tenant_id"]
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT", "x5t": self.x5t}
        claims = {"aud": aud, "iss": self.cfg["client_id"], "sub": self.cfg["client_id"],
                  "jti": str(uuid.uuid4()), "nbf": now - 60, "iat": now, "exp": now + 600}
        signing_input = (b64url(json.dumps(header).encode()) + "." +
                         b64url(json.dumps(claims).encode())).encode("ascii")
        p = subprocess.Popen(["openssl", "dgst", "-sha256", "-sign", self.cfg["key_path"]],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        sig, err = p.communicate(signing_input)
        if p.returncode != 0:
            raise RuntimeError("openssl sign failed: %s" % err.decode("utf-8", "replace").strip())
        return signing_input.decode("ascii") + "." + b64url(sig)

    def get_token(self):
        if self.token and time.time() < self.token_exp - 300:
            return self.token
        body = urllib.parse.urlencode({
            "client_id": self.cfg["client_id"], "scope": self.SCOPE, "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self._assertion()}).encode()
        url = "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % self.cfg["tenant_id"]
        req = urllib.request.Request(url, data=body, method="POST")
        with urllib.request.urlopen(req, timeout=30, context=self.ctx) as r:
            data = json.loads(r.read().decode())
        self.token = data["access_token"]
        self.token_exp = time.time() + int(data.get("expires_in", 3600))
        return self.token

    def send(self, stream, records):
        """POST records (list of dicts) to one DCR stream. Raises on failure."""
        url = "%s/dataCollectionRules/%s/streams/%s?api-version=2023-01-01" % (
            self.cfg["endpoint"].rstrip("/"), self.cfg["dcr_immutable_id"], stream)
        payload = gzip.compress(json.dumps(records, separators=(",", ":")).encode("utf-8"))
        for attempt in (1, 2):
            req = urllib.request.Request(url, data=payload, method="POST", headers={
                "Authorization": "Bearer " + self.get_token(),
                "Content-Type": "application/json", "Content-Encoding": "gzip"})
            try:
                with urllib.request.urlopen(req, timeout=60, context=self.ctx) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:300]
                if e.code == 401 and attempt == 1:
                    self.token = None        # expired or revoked token: get a new one once
                    continue
                raise RuntimeError("HTTP %s on %s: %s" % (e.code, stream, detail))


# --------------------------------------------------------------------------- main loop

STREAMS = {"dns": "Custom-PiDns", "auth": "Custom-PiAuth",
           "net": "Custom-PiNetSession", "health": "Custom-PiHealth"}
MAX_BATCH_BYTES = 800000
MAX_BUFFER = 20000


class Shipper(object):
    def __init__(self, cfg, dry_run=False):
        self.cfg, self.dry_run = cfg, dry_run
        self.state_path = cfg.get("state_path", "/var/lib/sentinel-shipper/state.json")
        state = {}
        try:
            with open(self.state_path) as f:
                state = json.load(f)
        except (IOError, OSError, ValueError):
            pass
        sae = cfg.get("start_at_end", True)
        self.tails = {
            "dns": Tail("pihole", cfg.get("pihole_log", "/var/log/pihole.log"), state, sae),
            "auth": Tail("auth", cfg.get("auth_log", "/var/log/auth.log"), state, sae),
            "vpn": Tail("syslog", cfg.get("syslog", "/var/log/syslog"), state, sae)}
        self.dns = DnsCorrelator(cfg)
        self.auth = AuthParser(cfg)
        self.vpn = VpnParser(cfg, self.auth)
        self.buf = {k: [] for k in STREAMS}
        self.sent = {k: 0 for k in STREAMS}
        self.client = None if dry_run else Client(cfg)
        self.errors, self.last_error = 0, ""
        self.started = time.time()
        self.last_send, self.last_health, self.backoff_until = 0, 0, 0
        self.backoff, self.last_save = 0, 0
        self.last_event_ts = None
        self.stop = False

    def buffered(self):
        return sum(len(v) for k, v in self.buf.items())

    def collect(self):
        if self.buffered() >= MAX_BUFFER:
            return                           # backpressure: the log files are our buffer
        for key, tail in self.tails.items():
            for line, offset in tail.read():
                ts, rest = syslog_time(line)
                if ts is None:
                    continue
                self.last_event_ts = ts
                if key != "dns":                 # rsyslog files carry the hostname, dnsmasq's does not
                    rest = rest.split(" ", 1)[1] if " " in rest else ""
                if key == "dns":
                    self.dns.feed(ts, rest, offset)
                elif key == "auth":
                    self.buf["auth"].extend(self.auth.parse(ts, rest, line))
                elif key == "vpn" and rest.startswith("ovpn-server["):
                    for kind, e in self.vpn.parse(ts, rest, line):
                        self.buf[kind].append(e)
        self.buf["dns"].extend(self.dns.flush())

    def health(self):
        try:
            pihole_bytes = os.path.getsize(self.tails["dns"].path)
        except OSError:
            pihole_bytes = None
        lag = int(time.time() - self.last_event_ts) if self.last_event_ts else None
        self.buf["health"].append({
            "TimeGenerated": iso(time.time()), "Computer": self.cfg["hostname"],
            "ShipperVersion": VERSION, "UptimeSec": int(time.time() - self.started),
            "LinesRead": {t.name: t.lines_read for t in self.tails.values()},
            "EventsSent": dict(self.sent), "Errors": self.errors, "LastError": self.last_error[:500],
            "BufferedEvents": self.buffered(), "PiholeLogBytes": pihole_bytes, "LagSec": lag})

    def ship(self, force=False):
        now = time.time()
        if now < self.backoff_until and not force:
            return
        if not force and now - self.last_send < self.cfg.get("send_interval_sec", 10) \
                and self.buffered() < 1000:
            return
        self.last_send = now
        if self.buffered() == 0:
            if now - self.last_save >= 60:       # nothing to send: persist offsets once a minute
                self.save_state()
            return
        try:
            for key, stream in STREAMS.items():
                recs = self.buf[key]
                while recs:
                    batch, size = [], 2
                    for r in recs:
                        size += len(json.dumps(r)) + 1
                        if batch and size > MAX_BATCH_BYTES:
                            break
                        batch.append(r)
                    if self.dry_run:
                        for r in batch:
                            print(json.dumps({"stream": stream, "record": r}))
                    else:
                        self.client.send(stream, batch)
                    self.sent[key] += len(batch)
                    del recs[:len(batch)]
            self.save_state()
            self.backoff = 0
        except Exception as e:               # network down, throttling, token problems...
            self.errors += 1
            self.last_error = "%s: %s" % (type(e).__name__, e)
            self.backoff = min(300, max(10, getattr(self, "backoff", 0) * 2))
            self.backoff_until = time.time() + self.backoff
            log("send failed (retry in %ss): %s" % (self.backoff, self.last_error))

    def save_state(self):
        state = {}
        for key, tail in self.tails.items():
            cp = tail.checkpoint()
            if key == "dns":
                oldest = self.dns.oldest_offset()
                if oldest is not None:   # restart re-reads DNS transactions still open
                    cp["offset"] = min(cp["offset"], oldest)
            state[tail.path] = cp
        if self.dry_run:
            return
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f)
        os.replace(tmp, self.state_path)
        self.last_save = time.time()

    def run(self, once=False):
        log("pi-sentinel-shipper %s started (dry_run=%s)" % (VERSION, self.dry_run))
        while not self.stop:
            self.collect()
            if time.time() - self.last_health >= self.cfg.get("health_interval_sec", 300):
                self.last_health = time.time()
                self.health()
            self.ship()
            if once:
                break
            time.sleep(1)
        self.buf["dns"].extend(self.dns.flush(force=True))
        self.ship(force=True)
        log("stopped; sent %s" % json.dumps(self.sent))


def main():
    import argparse
    ap = argparse.ArgumentParser(description="Ship Pi-hole/SSH/OpenVPN logs to Microsoft Sentinel")
    ap.add_argument("-c", "--config", default="/etc/sentinel-shipper/config.json")
    ap.add_argument("--dry-run", action="store_true", help="print records instead of sending them")
    ap.add_argument("--test-token", action="store_true", help="get an Entra token and exit")
    args = ap.parse_args()
    with open(args.config) as f:
        cfg = json.load(f)
    if args.test_token:
        Client(cfg).get_token()
        print("token ok")
        return
    s = Shipper(cfg, dry_run=args.dry_run)

    def _stop(signum, frame):
        s.stop = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    s.run()


if __name__ == "__main__":
    main()
