#!/usr/bin/env python3
"""Live end-to-end check for suzumectl against a real SuzumeMCP Server.

The script drives the real suzumectl binary against an already running server
over HTTPS (or the loopback http:// exception) and the local console.sock. It
uses only the Python standard library. Running it needs a server administrator
principal with at least one active TOTP credential (the Console has no
password login), and a POSIX host for the no-echo TTY prompts (pty).

Steps mirror docs/live-e2e.md:
  1. suzumectl meta (human + --json)
  2. key generate: 2 RFC 9421 keys + 1 DPoP key, key list
  3. register the first RFC 9421 key through a Cookie session + TOTP reauth
     (POST /console/v0/auth/device-keys)
  4. auth status with the RFC 9421 key (per-request, no session/cookie)
  5. key register the DPoP key (RFC 9421 auth + TOTP reauth keys.manage)
  6. auth status with the DPoP key (two-step DPoP-Nonce automatic retry)
  7. overview / nodes list / credentials list / activity list / audit list /
     logs tail (human + --json)
  8. credentials revoke (disable) the DPoP key (TOTP reauth admin.credential.manage)
  9. auth status with the disabled key -> 401, exit 3
 10. (optional) credentials delete, then auth status -> 401, exit 3
 11. (optional with --socket) local IPC: oauth dcr pending and admin recover

A test CA for a self-signed server is trusted through --ca FILE (passed to
suzumectl as SSL_CERT_FILE). TLS verification is never disabled.
"""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import pty
import ssl
import subprocess
import sys
import time
import urllib.parse

RESULTS = []


def record(step, name, ok, exit_code=None, detail=""):
    RESULTS.append({"step": step, "name": name, "ok": ok, "exit_code": exit_code, "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] step {step}: {name} (exit={exit_code}) {detail}", flush=True)


def totp_code(secret_b32, step):
    key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8))
    mac = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    val = ((mac[off] & 0x7F) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3]
    return f"{val % 1000000:06d}"


class Totp:
    """Generates the next unused RFC 6238 step for each shared secret.

    The server rejects a step already used by the same credential, so the
    generator tracks the last step used per secret and waits for the next
    30-second window when it runs out of the +1 accepted step.
    """

    def __init__(self, secrets):
        if not secrets:
            raise SystemExit("at least one TOTP secret is required")
        self.secrets = secrets
        self.used = [-1] * len(secrets)

    def code(self, idx):
        idx %= len(self.secrets)
        now_step = int(time.time()) // 30
        step = max(now_step, self.used[idx] + 1)
        while step > int(time.time()) // 30 + 1:
            time.sleep(0.5)
            now_step = int(time.time()) // 30
            step = max(now_step, self.used[idx] + 1)
        self.used[idx] = step
        return totp_code(self.secrets[idx], step)


class Runner:
    def __init__(self, args):
        self.args = args
        self.env = dict(os.environ)
        if args.ca:
            self.env["SSL_CERT_FILE"] = os.path.abspath(args.ca)
        self.totp = Totp(args.totp_secrets)
        u = urllib.parse.urlsplit(args.server)
        self.origin = f"{u.scheme}://{u.netloc}"
        self.scheme = u.scheme
        self.host = u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.base_path = u.path.rstrip("/")
        self.ssl_ctx = None
        if u.scheme == "https":
            self.ssl_ctx = ssl.create_default_context(cafile=args.ca if args.ca else None)

    def cli(self, argv, totp=None, timeout=60):
        full = [self.args.suzumectl] + argv
        if totp is not None:
            master, slave = pty.openpty()
            p = subprocess.Popen(full, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 close_fds=True, env=self.env)
            os.close(slave)
            time.sleep(0.3)
            os.write(master, (totp + "\n").encode())
            try:
                out, err = p.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                p.kill()
                out, err = p.communicate()
            os.close(master)
        else:
            p = subprocess.run(full, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=self.env, timeout=timeout)
            out, err = p.stdout, p.stderr
        return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")

    def http(self, method, path, body=None, headers=None):
        if self.scheme == "https":
            conn = http.client.HTTPSConnection(self.host, self.port, context=self.ssl_ctx, timeout=30)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=30)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, self.base_path + path, body=data, headers=hdrs)
        resp = conn.getresponse()
        rbody = resp.read()
        rhdrs = resp.getheaders()
        status = resp.status
        conn.close()
        return status, rhdrs, rbody

    def run(self):
        a = self.args
        base = a.server.rstrip("/")
        key_args = ["--key-dir", a.key_dir]
        os.makedirs(a.key_dir, exist_ok=True)
        if os.stat(a.key_dir).st_mode & 0o777 != 0o700:
            raise SystemExit(f"--key-dir {a.key_dir} must be mode 0700 (fail-closed)")

        # 1. meta
        c1, o1, e1 = self.cli(["meta", "--server", base])
        c2, o2, e2 = self.cli(["meta", "--server", base, "--json"])
        try:
            meta = json.loads(o2)
        except Exception:
            meta = {}
        record(1, "suzumectl meta (human + --json)", c1 == 0 and c2 == 0 and bool(meta.get("api_version")),
               c1, f"api_version={meta.get('api_version')} json_exit={c2}")

        # 2. key generate
        keys = {}
        for label, alg in (("live-rfc9421-a", "rfc9421"), ("live-rfc9421-b", "rfc9421"), ("live-dpop", "dpop")):
            c, o, e = self.cli(["key", "generate", "--alg", alg, "--label", label, "--json"] + key_args)
            if c != 0:
                record(2, f"key generate {alg}", False, c, e.strip())
                return 1
            keys[label] = json.loads(o)
        cl, ol, el = self.cli(["key", "list", "--json"] + key_args)
        listing = json.loads(ol) if cl == 0 else []
        rfc = [k for k in listing if k["alg"] == "ecdsa-p256-sha256"]
        dp = [k for k in listing if k["alg"] == "ES256"]
        record(2, "key generate x3 (RFC 9421 x2 + DPoP x1) + key list",
               cl == 0 and len(rfc) >= 2 and len(dp) >= 1, cl,
               f"rfc9421={len(rfc)} dpop={len(dp)}")
        rfc1 = keys["live-rfc9421-a"]
        dpop = keys["live-dpop"]

        # 3. first RFC 9421 key via Cookie session + TOTP reauth
        ua = "suzumectl-live-e2e-cookie/1.0"
        st, hdrs, rbody = self.http("POST", "/console/v0/auth/login",
                                    {"method": "totp", "principal": a.principal, "code": self.totp.code(0)},
                                    {"User-Agent": ua})
        hmap = {k.lower(): v for k, v in hdrs}
        cookie = ""
        for part in hmap.get("set-cookie", "").split(";"):
            if part.strip().startswith("__Host-suzume_session="):
                cookie = part.strip()
        lj = json.loads(rbody) if rbody else {}
        csrf = lj.get("csrf_token", "")
        if st != 200 or not cookie or not csrf:
            record(3, "cookie TOTP login", False, st, f"status={st} body={rbody[:200]!r}")
            return 1
        common = {"User-Agent": ua, "Cookie": cookie, "X-Suzume-CSRF": csrf,
                  "Origin": self.origin, "Sec-Fetch-Site": "same-origin"}
        st, hdrs, rbody = self.http("POST", "/console/v0/auth/reauth",
                                    {"action_scope": "keys.manage", "target_id": "new",
                                     "mfa_proof": {"method": "totp", "code": self.totp.code(1)}}, common)
        ra = json.loads(rbody) if rbody else {}
        token = ra.get("reauth_token", "")
        if st != 200 or not token:
            record(3, "cookie TOTP reauth (keys.manage, target_id=new)", False, st, f"status={st} body={rbody[:200]!r}")
            return 1
        reg_h = dict(common)
        reg_h["X-Suzume-Reauth"] = token
        st, hdrs, rbody = self.http("POST", "/console/v0/auth/device-keys",
                                    {"label": "live-rfc9421-first", "alg": rfc1["alg"], "public_key": rfc1["public_key"]},
                                    reg_h)
        reg = json.loads(rbody) if rbody else {}
        record(3, "first RFC 9421 key registered via Cookie session + TOTP reauth",
               st == 201 and reg.get("key_id") == rfc1["key_id"] and reg.get("jkt") == rfc1["jkt"], st,
               f"device_key_id={reg.get('id')} key_id={reg.get('key_id')}")

        # 4. auth status RFC 9421
        c, o, e = self.cli(["auth", "status", "--server", base, "--key", rfc1["name"], "--json"] + key_args)
        aj = json.loads(o) if c == 0 else {}
        record(4, "suzumectl auth status (RFC 9421 per-request)",
               c == 0 and aj.get("session", {}).get("auth_method") == "device_key_rfc9421"
               and aj.get("key_id") == rfc1["key_id"], c,
               f"auth_method={aj.get('session', {}).get('auth_method')}")

        # 5. key register DPoP key
        c, o, e = self.cli(["key", "register", "--server", base, "--key", dpop["name"],
                            "--auth-key", rfc1["name"], "--label", "live-dpop", "--json"] + key_args,
                           totp=self.totp.code(0))
        r2 = json.loads(o) if c == 0 else {}
        record(5, "suzumectl key register (DPoP key, RFC 9421 auth + TOTP reauth keys.manage)",
               c == 0 and r2.get("registered") is True and r2.get("key_id") == dpop["key_id"]
               and bool(r2.get("id")), c,
               f"device_key_id={r2.get('id')} key_id={r2.get('key_id')}")
        dpop_cred_id = r2.get("id", "")
        if c != 0:
            print("  stderr: " + e.strip(), flush=True)

        # 6. auth status DPoP
        c, o, e = self.cli(["auth", "status", "--server", base, "--key", dpop["name"], "--json"] + key_args)
        aj = json.loads(o) if c == 0 else {}
        record(6, "suzumectl auth status (DPoP, two-step DPoP-Nonce retry)",
               c == 0 and aj.get("session", {}).get("auth_method") == "device_key_dpop"
               and aj.get("key_id") == dpop["key_id"], c,
               f"auth_method={aj.get('session', {}).get('auth_method')}")

        # 7. Console API reads
        cmds = [
            ("overview", ["overview"]),
            ("nodes list", ["nodes", "list"]),
            ("credentials list", ["credentials", "list"]),
            ("activity list", ["activity", "list", "--limit", "10"]),
            ("audit list", ["audit", "list", "--limit", "10"]),
            ("logs tail", ["logs", "tail", "--limit", "10"]),
            ("pairing list", ["pairing", "list"]),
            ("approvals list", ["approvals", "list"]),
            ("jobs list", ["jobs", "list", "--limit", "10"]),
        ]
        all_ok = True
        detail = []
        for name, sub in cmds:
            argv = sub + ["--server", base, "--key", rfc1["name"]] + key_args
            ch, oh, eh = self.cli(argv)
            cj, oj, ej = self.cli(argv + ["--json"])
            try:
                j = json.loads(oj)
                json_ok = cj == 0
            except Exception:
                j = None
                json_ok = False
            if name == "credentials list" and isinstance(j, dict):
                for dk in j.get("device_keys", []):
                    if dk.get("key_id") == dpop["key_id"]:
                        dpop_cred_id = dk.get("id") or dpop_cred_id
            ok = ch == 0 and cj == 0 and json_ok
            all_ok = all_ok and ok
            detail.append(f"{name}:{ch}/{cj},json={json_ok}")
            if not ok:
                print(f"  FAIL {name}: human={eh.strip()} json={ej.strip()}", flush=True)
        record(7, "overview / nodes list / credentials list / activity list / audit list / logs tail (human + --json)",
               all_ok, None, "; ".join(detail))

        if not dpop_cred_id:
            record(8, "credentials revoke", False, None, "credential id of the DPoP key was not found")
            return 1

        # 8. credentials revoke (disable) the DPoP key
        c, o, e = self.cli(["credentials", "revoke", dpop_cred_id, "--server", base,
                            "--key", rfc1["name"], "--yes", "--json"] + key_args,
                           totp=self.totp.code(1))
        rv = json.loads(o) if c == 0 else {}
        record(8, "suzumectl credentials revoke (disable DPoP key, TOTP reauth admin.credential.manage)",
               c == 0 and rv.get("credential_id") == dpop_cred_id and rv.get("status") == "disabled", c,
               f"credential_id={rv.get('credential_id')} status={rv.get('status')}")
        if c != 0:
            print("  stderr: " + e.strip(), flush=True)

        # 9. disabled key -> 401 exit 3
        c, o, e = self.cli(["auth", "status", "--server", base, "--key", dpop["name"]] + key_args)
        cj, oj, ej = self.cli(["auth", "status", "--server", base, "--key", dpop["name"], "--json"] + key_args)
        try:
            env = json.loads(ej or oj)
            http_status = env.get("error", {}).get("http_status")
        except Exception:
            http_status = None
        record(9, "suzumectl auth status after revoke -> 401, exit 3",
               c == 3 and cj == 3 and http_status == 401, c,
               f"json_exit={cj} http_status={http_status}")

        # 10. credentials delete + auth status
        c, o, e = self.cli(["credentials", "delete", dpop_cred_id, "--server", base,
                            "--key", rfc1["name"], "--yes", "--json"] + key_args,
                           totp=self.totp.code(0))
        dl = json.loads(o) if c == 0 else {}
        record("10a", "suzumectl credentials delete (disabled DPoP key, TOTP reauth)",
               c == 0 and dl.get("credential_id") == dpop_cred_id and dl.get("status") == "deleted", c,
               f"status={dl.get('status')}")
        c, o, e = self.cli(["auth", "status", "--server", base, "--key", dpop["name"]] + key_args)
        record("10b", "suzumectl auth status after delete -> 401, exit 3", c == 3, c, "")

        # 11. local IPC
        if a.socket:
            c, o, e = self.cli(["oauth", "dcr", "pending", "--socket", a.socket, "--json"])
            try:
                pend = json.loads(o)
            except Exception:
                pend = None
            record(11, "local IPC: suzumectl oauth dcr pending via console.sock",
                   c == 0 and isinstance(pend, list), c, f"pending={0 if pend is None else len(pend)}")
            if a.principal_id:
                c, o, e = self.cli(["admin", "recover", a.principal_id, "--socket", a.socket, "--yes", "--json"])
                try:
                    rec = json.loads(o)
                except Exception:
                    rec = {}
                record(11, "local IPC: suzumectl admin recover via console.sock",
                       c == 0 and rec.get("principal_id") == a.principal_id and bool(rec.get("action")), c,
                       f"sessions_revoked={rec.get('sessions_revoked')} tokens_revoked={rec.get('tokens_revoked')} action={rec.get('action')}")
        return 0 if all(r["ok"] for r in RESULTS) else 1


def main():
    p = argparse.ArgumentParser(description="Live E2E check for suzumectl against a real SuzumeMCP Server")
    p.add_argument("--suzumectl", default=os.environ.get("SUZUMECTL_LIVE_BIN", "suzumectl"))
    p.add_argument("--server", default=os.environ.get("SUZUMECTL_LIVE_SERVER"), required=False,
                   help="Server base URL (or SUZUMECTL_LIVE_SERVER)")
    p.add_argument("--ca", default=os.environ.get("SUZUMECTL_LIVE_CA_FILE"),
                   help="Test CA PEM passed to suzumectl as SSL_CERT_FILE")
    p.add_argument("--key-dir", default=os.environ.get("SUZUMECTL_LIVE_KEY_DIR"),
                   help="Device key directory (created/checked as mode 0700)")
    p.add_argument("--principal", default=os.environ.get("SUZUMECTL_LIVE_PRINCIPAL", "admin"))
    p.add_argument("--totp-secret", action="append", default=[],
                   help="Base32 TOTP secret of an active admin credential (repeatable; or SUZUMECTL_LIVE_TOTP_SECRETS comma-separated)")
    p.add_argument("--socket", default=os.environ.get("SUZUMECTL_LIVE_SOCKET"), help="console.sock path for IPC checks")
    p.add_argument("--principal-id", default=os.environ.get("SUZUMECTL_LIVE_PRINCIPAL_ID"),
                   help="Principal id for admin recover IPC check")
    args = p.parse_args()
    if not args.server or not args.key_dir:
        p.error("--server and --key-dir (or SUZUMECTL_LIVE_SERVER / SUZUMECTL_LIVE_KEY_DIR) are required")
    args.totp_secrets = args.totp_secret
    if not args.totp_secrets:
        env = os.environ.get("SUZUMECTL_LIVE_TOTP_SECRETS", "")
        args.totp_secrets = [s.strip() for s in env.split(",") if s.strip()]
    if not args.totp_secrets:
        p.error("--totp-secret or SUZUMECTL_LIVE_TOTP_SECRETS is required")

    # Create a new key directory with mode 0700. An existing directory is never
    # chmod-ed here: Runner.run() checks its mode and stops fail-closed when it
    # is not 0700.
    if not os.path.exists(args.key_dir):
        os.makedirs(args.key_dir, mode=0o700)
        os.chmod(args.key_dir, 0o700)

    rc = Runner(args).run()
    passed = sum(1 for r in RESULTS if r["ok"])
    print(f"SUMMARY: {passed}/{len(RESULTS)} checks passed", flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
