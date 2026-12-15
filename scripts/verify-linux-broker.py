#!/usr/bin/env python3
import ctypes
import errno
import glob
import hashlib
import json
import os
import stat
import sys

ZERO_CAP = "0" * 16
CAP_KEYS = ("CapInh", "CapPrm", "CapEff", "CapAmb")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(
            f"ERROR: {message}\nRepair: Inspect broker diagnostics and fix the failing check."
        )


def write_owned(path: str, text: str, uid: int, gid: int, mode: int) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def cmd_write_fixtures(args: list[str]) -> None:
    etc_dir, var_dir, opt_dir, run_dir, agent_uid_raw = args
    agent_uid = int(agent_uid_raw)

    trust_anchor = {
        "kind": "broker-client",
        "socketPath": f"{run_dir}/broker.sock",
        "brokerUid": 2001,
        "timeoutMs": 15000,
    }
    write_owned(
        f"{etc_dir}/trust-anchor.json",
        json.dumps(trust_anchor) + "\n",
        0,
        0,
        0o644,
    )

    op_src = f"""#!/usr/bin/python3
import json
import os
import sys

status = {{
    k.strip(): v.strip()
    for line in open("/proc/self/status", encoding="utf-8")
    if ":" in line
    for k, v in [line.split(":", 1)]
}}
expected_token = open({var_dir + "/token"!r}, encoding="utf-8").read().rstrip("\\r\\n")
if os.environ.get("OP_SERVICE_ACCOUNT_TOKEN", "") != expected_token:
    sys.exit(1)

payload = {{
    "uid": os.getuid(),
    "gid": os.getgid(),
    "groups": [int(x) for x in status.get("Groups", "").split()],
    "noNewPrivs": status.get("NoNewPrivs"),
    **{{k: status[k] for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")}},
}}
with open({var_dir + "/op-proof/op.json"!r}, "w", encoding="utf-8") as handle:
    json.dump(payload, handle)

argv = sys.argv[1:]
if len(argv) >= 2 and argv[0] == "read":
    sys.stdout.write(open({var_dir + "/fixture-secret"!r}, encoding="utf-8").read())
    sys.exit(0)
if len(argv) >= 3 and argv[0] in ("vault", "item") and argv[1] == "get":
    sys.stdout.write('{{"id":"ok"}}\\n')
    sys.exit(0)
sys.exit(2)
"""

    probe_src = f"""#!/usr/bin/python3
import errno
import hashlib
import json
import os
import sys

status = {{
    k.strip(): v.strip()
    for line in open("/proc/self/status", encoding="utf-8")
    if ":" in line
    for k, v in [line.split(":", 1)]
}}


def try_setuid(uid: int) -> str:
    try:
        os.setuid(uid)
        return "OK"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))


def try_open(path: str) -> str:
    try:
        with open(path, "rb"):
            return "OK"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))


secret_sha256 = hashlib.sha256(sys.stdin.buffer.read()).hexdigest()
payload = {{
    "secretSha256": secret_sha256,
    "uid": os.getuid(),
    "gid": os.getgid(),
    "pgidEqualsPid": os.getpgrp() == os.getpid(),
    "groups": [int(x) for x in status.get("Groups", "").split()],
    "noNewPrivs": status.get("NoNewPrivs"),
    **{{k: status[k] for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")}},
    "setuid0": try_setuid(0),
    "setuid2001": try_setuid(2001),
    "openToken": try_open({var_dir + "/token"!r}),
    "openManifest": try_open({etc_dir + "/broker-manifest.json"!r}),
    "openPolicy": try_open({etc_dir + "/policy.json"!r}),
}}
with open({var_dir + "/runner-proof/probe.json"!r}, "w", encoding="utf-8") as handle:
    json.dump(payload, handle)
"""

    hang_src = f"""#!/usr/bin/python3
import json
import os
import signal
import time


def on_sigterm(_signum, _frame):
    payload = {{"signal": "SIGTERM", "pid": os.getpid(), "pgid": os.getpgrp()}}
    with open({var_dir + "/runner-proof/hang-signal.json"!r}, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
        handle.flush()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    os.kill(os.getpid(), signal.SIGTERM)


signal.signal(signal.SIGTERM, on_sigterm)
with open({var_dir + "/runner-proof/hang.pid"!r}, "w", encoding="utf-8") as handle:
    handle.write(str(os.getpid()))
    handle.flush()
time.sleep(60)
"""

    for name, source in (
        ("op", op_src),
        ("probe-child", probe_src),
        ("hang-child", hang_src),
    ):
        write_owned(f"{opt_dir}/bin/{name}", source, 0, 0, 0o755)

    vault_id = "a" * 26
    item_id = "b" * 26
    reference = "op" + "://" + vault_id + "/" + item_id + "/secret"

    def make_rule(label: str, name: str, program: str, timeout_ms: int) -> dict:
        return {
            "label": label,
            "name": name,
            "program": f"{opt_dir}/bin/{program}",
            "args": [],
            "cwd": f"{opt_dir}/work",
            "secrets": [
                {
                    "scope": "sa-scope",
                    "reference": reference,
                    "delivery": {"kind": "stdin"},
                }
            ],
            "timeoutMs": timeout_ms,
        }

    policy = {
        "scopes": {
            "sa-scope": {
                "adapter": "service-account",
                "vaultId": vault_id,
                "tokenSource": {
                    "kind": "host-secret-file",
                    "path": f"{var_dir}/token",
                },
            }
        },
        "rules": [
            make_rule("probe-rule", "Probe", "probe-child", 10000),
            make_rule("hang-rule", "Hang", "hang-child", 2000),
        ],
    }
    policy_text = json.dumps(policy) + "\n"
    write_owned(f"{etc_dir}/policy.json", policy_text, 0, 2001, 0o440)

    manifest = {
        "policyPath": f"{etc_dir}/policy.json",
        "policySha256": hashlib.sha256(policy_text.encode("utf-8")).hexdigest(),
        "stateRoot": f"{var_dir}/state",
        "socketPath": f"{run_dir}/broker.sock",
        "socketMode": 438,
        "brokerUid": 2001,
        "runnerUid": 2002,
        "runnerGid": 2002,
        "allowedPeerUids": [agent_uid],
        "opPath": f"{opt_dir}/bin/op",
        "opSha256": hashlib.sha256(op_src.encode("utf-8")).hexdigest(),
    }
    write_owned(
        f"{etc_dir}/broker-manifest.json",
        json.dumps(manifest) + "\n",
        0,
        2001,
        0o440,
    )

    for path in (f"{etc_dir}/policy.json", f"{etc_dir}/broker-manifest.json"):
        st = os.lstat(path)
        check(
            stat.S_IMODE(st.st_mode) == 0o440,
            f"Expected 0440 on {path}, got {oct(stat.S_IMODE(st.st_mode))}",
        )
        check(
            st.st_uid == 0 and st.st_gid == 2001,
            f"Expected 0:2001 on {path}, got {st.st_uid}:{st.st_gid}",
        )
        try:
            xattrs = os.listxattr(path)
        except OSError:
            xattrs = []
        check(
            "system.posix_acl_access" not in xattrs,
            f"Unexpected POSIX ACL xattr on {path}: {xattrs}",
        )


def cmd_verify_proofs(args: list[str]) -> None:
    work_tmp, var_dir, secret, token, secret_sha = args

    for name in ("c.out", "c.err", "e.out", "e.err"):
        text = open(f"{work_tmp}/{name}", encoding="utf-8").read()
        check(secret not in text, f"Secret leaked in {name}")
        check(token not in text, f"Service-account token leaked in {name}")
        if name.endswith(".out"):
            parsed = json.loads(text)
            check("result" in parsed, f"Missing result envelope in {name}: {parsed}")

    probe = json.load(open(f"{var_dir}/runner-proof/probe.json", encoding="utf-8"))
    check(
        probe["secretSha256"] == secret_sha,
        f"probe secretSha256 mismatch: expected {secret_sha}, got {probe['secretSha256']}",
    )
    check(
        probe["uid"] == 2002 and probe["gid"] == 2002,
        f"probe expected 2002:2002, got {probe['uid']}:{probe['gid']}",
    )
    check(
        probe["pgidEqualsPid"] is True,
        f"probe expected pgid == pid, got {probe['pgidEqualsPid']}",
    )
    check(
        probe["groups"] == [],
        f"probe expected empty supplementary groups, got {probe['groups']}",
    )
    check(
        probe["noNewPrivs"] == "1",
        f"probe expected NoNewPrivs=1, got {probe['noNewPrivs']}",
    )
    for cap in CAP_KEYS:
        check(
            probe[cap] == ZERO_CAP,
            f"probe expected {cap}={ZERO_CAP}, got {probe[cap]}",
        )
    check(
        probe["setuid0"] == "EPERM",
        f"probe expected setuid(0)=EPERM, got {probe['setuid0']}",
    )
    check(
        probe["setuid2001"] == "EPERM",
        f"probe expected setuid(2001)=EPERM, got {probe['setuid2001']}",
    )
    check(
        probe["openToken"] == "EACCES",
        f"probe expected open(token)=EACCES, got {probe['openToken']}",
    )
    check(
        probe["openManifest"] == "EACCES",
        f"probe expected open(manifest)=EACCES, got {probe['openManifest']}",
    )
    check(
        probe["openPolicy"] == "EACCES",
        f"probe expected open(policy)=EACCES, got {probe['openPolicy']}",
    )

    op_proof = json.load(open(f"{var_dir}/op-proof/op.json", encoding="utf-8"))
    check(
        op_proof["uid"] == 2001,
        f"op expected uid 2001, got {op_proof['uid']}",
    )
    check(
        op_proof["noNewPrivs"] == "1",
        f"op expected NoNewPrivs=1, got {op_proof['noNewPrivs']}",
    )
    for cap in CAP_KEYS:
        check(
            op_proof[cap] == ZERO_CAP,
            f"op expected {cap}={ZERO_CAP}, got {op_proof[cap]}",
        )


def check_eacces_open(path: str, label: str) -> None:
    try:
        with open(path, "rb"):
            check(False, f"agent unexpectedly opened {label} ({path})")
    except OSError as exc:
        check(
            exc.errno == errno.EACCES,
            f"Expected EACCES opening {label} ({path}), got {errno.errorcode.get(exc.errno, exc.errno)}",
        )


def cmd_verify_agent_attacks(args: list[str]) -> None:
    broker_pid = int(args[0])
    etc_dir = args[1]
    var_dir = args[2]

    check_eacces_open(f"{var_dir}/token", "Service-account token")
    check_eacces_open(f"{etc_dir}/policy.json", "Credential policy")
    check_eacces_open(f"{etc_dir}/broker-manifest.json", "Broker manifest")

    try:
        os.listdir(f"{var_dir}/state")
        check(False, f"agent unexpectedly listed {var_dir}/state")
    except OSError as exc:
        check(
            exc.errno == errno.EACCES,
            f"Expected EACCES listing {var_dir}/state, got {errno.errorcode.get(exc.errno, exc.errno)}",
        )

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.ptrace.argtypes = [
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    libc.ptrace.restype = ctypes.c_long
    res = libc.ptrace(16, broker_pid, None, None)
    err = ctypes.get_errno()
    check(
        res == -1 and err == errno.EPERM,
        f"Expected ptrace(PTRACE_ATTACH, {broker_pid}) to fail with EPERM, got res={res} errno={err}",
    )


def read_proc_status(path: str) -> dict[str, str]:
    status: dict[str, str] = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if ":" in line:
                key, value = line.split(":", 1)
                status[key.strip()] = value.strip()
    return status


def cmd_verify_agent_caps(_args: list[str]) -> None:
    status = read_proc_status("/proc/self/status")
    for cap in CAP_KEYS:
        val = status.get(cap)
        check(val == ZERO_CAP, f"agent expected {cap}={ZERO_CAP}, got {val}")


def cmd_verify_broker_caps(args: list[str]) -> None:
    broker_pid = int(args[0])
    status = read_proc_status(f"/proc/{broker_pid}/status")
    for cap in ("CapAmb", "CapInh"):
        val = status.get(cap)
        check(val == ZERO_CAP, f"broker expected {cap}={ZERO_CAP}, got {val}")
    required_mask = (1 << 5) | (1 << 6) | (1 << 7)
    for cap in ("CapPrm", "CapEff"):
        raw = status.get(cap, "")
        check(bool(raw), f"broker missing {cap} in /proc/{broker_pid}/status")
        bits = int(raw, 16)
        check(
            (bits & required_mask) == required_mask,
            f"broker {cap}={raw} missing required caps mask {required_mask:#x}",
        )


def cmd_verify_hang_timeout(args: list[str]) -> None:
    path = args[0]
    check(os.path.isfile(path), f"Expected hang output missing: {path}")
    raw = open(path, encoding="utf-8").read()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        check(False, f"Failed to parse hang output JSON ({path}): {exc}")
        return
    result = data.get("result") if isinstance(data, dict) else None
    cause_code = result.get("causeCode") if isinstance(result, dict) else None
    check(
        cause_code == "DOMAIN_CREDENTIALS_TIMED_OUT",
        f"Expected result.causeCode=DOMAIN_CREDENTIALS_TIMED_OUT in {path}, got {cause_code!r}",
    )


def cmd_verify_hang_signal(args: list[str]) -> None:
    var_dir, hang_pid_raw = args
    hang_pid = int(hang_pid_raw)
    path = f"{var_dir}/runner-proof/hang-signal.json"
    check(os.path.isfile(path), f"Expected hang-signal.json missing: {path}")
    payload = json.load(open(path, encoding="utf-8"))
    check(
        payload.get("signal") == "SIGTERM",
        f"Expected signal=SIGTERM, got {payload.get('signal')}",
    )
    check(
        payload.get("pid") == hang_pid,
        f"Expected pid={hang_pid}, got {payload.get('pid')}",
    )
    check(
        payload.get("pgid") == hang_pid,
        f"Expected pgid={hang_pid}, got {payload.get('pgid')}",
    )


def cmd_verify_no_hang_child(_args: list[str]) -> None:
    me = os.getpid()
    for path in glob.glob("/proc/[0-9]*/cmdline"):
        if int(path.split("/")[2]) == me:
            continue
        try:
            cmdline = open(path, "rb").read()
        except OSError:
            continue
        check(
            b"hang-child" not in cmdline,
            f"Found lingering hang-child process at {path}: {cmdline!r}",
        )


def cmd_write_nc2(args: list[str]) -> None:
    etc_dir = args[0]
    manifest = json.load(
        open(f"{etc_dir}/broker-manifest.json", encoding="utf-8")
    )
    manifest["runnerUid"] = 2001
    manifest["socketPath"] = "/run/agent-credentials/nc2.sock"
    write_owned(f"{etc_dir}/nc2.json", json.dumps(manifest) + "\n", 0, 2001, 0o440)


def cmd_scan_leaks(args: list[str]) -> None:
    work_tmp, var_dir, secret, token = args
    secret_bytes = secret.encode("utf-8")
    token_bytes = token.encode("utf-8")

    output_files = (
        "broker.log",
        "c.out",
        "c.err",
        "e.out",
        "e.err",
        "h.out",
        "h.err",
        "p5.out",
        "p5.err",
        "nc1.out",
        "nc1.err",
        "nc2.out",
        "nc2.err",
        "nc3.out",
        "nc3.err",
        "nc4.out",
        "nc4.err",
        "nc4-restore.out",
        "nc4-restore.err",
    )
    for name in output_files:
        path = f"{work_tmp}/{name}"
        check(os.path.isfile(path), f"Expected log/output file missing: {path}")
        raw = open(path, "rb").read()
        check(secret_bytes not in raw, f"Secret leaked in {path}")
        check(token_bytes not in raw, f"Service-account token leaked in {path}")

    state_dir = f"{var_dir}/state"
    check(os.path.isdir(state_dir), f"Expected state directory missing: {state_dir}")

    def on_walk_error(exc: OSError) -> None:
        failed_path = exc.filename or state_dir
        check(False, f"Unreadable state path during leak scan: {failed_path} ({exc})")

    for root, _dirs, files in os.walk(state_dir, onerror=on_walk_error):
        for fname in files:
            fpath = os.path.join(root, fname)
            raw = open(fpath, "rb").read()
            check(secret_bytes not in raw, f"Secret leaked in state file {fpath}")
            check(
                token_bytes not in raw,
                f"Service-account token leaked in state file {fpath}",
            )


COMMANDS = {
    "write-fixtures": cmd_write_fixtures,
    "verify-agent-caps": cmd_verify_agent_caps,
    "verify-broker-caps": cmd_verify_broker_caps,
    "verify-proofs": cmd_verify_proofs,
    "verify-agent-attacks": cmd_verify_agent_attacks,
    "verify-hang-timeout": cmd_verify_hang_timeout,
    "verify-hang-signal": cmd_verify_hang_signal,
    "verify-no-hang-child": cmd_verify_no_hang_child,
    "write-nc2": cmd_write_nc2,
    "scan-leaks": cmd_scan_leaks,
}


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.stderr.write(
            f"ERROR: Unknown helper command: {sys.argv[1:]}\n"
            f"Repair: Invoke via scripts/verify-linux-broker.sh.\n"
        )
        sys.exit(1)
    COMMANDS[sys.argv[1]](sys.argv[2:])


if __name__ == "__main__":
    main()
