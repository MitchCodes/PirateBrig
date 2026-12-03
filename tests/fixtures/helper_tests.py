#!/usr/bin/python3 -I
# Tests for the target-side helpers that need no Docker daemon and no privileges.
# usage: helper_tests.py <repo-root>
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import sys

REPO = sys.argv[1]
failures = []


def load(name):
    path = os.path.join(REPO, "target", name)
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def check(name, condition):
    print(("PASS " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


def run_helper(name, verb, stdin):
    env = {"PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": verb}
    p = subprocess.run(["/usr/bin/python3", "-I", os.path.join(REPO, "target", name)], input=stdin, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env=env, timeout=30)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


observe = load("piratebrig-observe")

# ---- docker inspect projection: only allowlisted fields leave the host
inspect = {
    "Id": "a" * 64,
    "Name": "/web",
    "Path": "/bin/sh",
    "Args": ["-c", "run --password=ARGS-SECRET"],
    "Image": "sha256:" + "b" * 64,
    "RestartCount": 3,
    "State": {"Status": "running", "StartedAt": "2026-11-25T08:00:00.123456789Z", "Health": {"Status": "healthy", "Log": [{"Output": "HEALTH-LOG-SECRET"}]}},
    "Config": {
        "Env": ["DB_PASSWORD=ENV-SECRET", "API_TOKEN=ENV-TOKEN"],
        "Cmd": ["serve", "--key", "CMD-SECRET"],
        "Labels": {"com.docker.compose.project": "apps", "com.docker.compose.service": "web", "traefik.http.middlewares.auth.basicauth.users": "LABEL-SECRET"},
    },
    "HostConfig": {"Binds": ["/etc/shadow:/host-shadow:ro"], "Privileged": True},
    "Mounts": [{"Source": "/srv/secrets", "Destination": "/run/secrets"}],
    "NetworkSettings": {"Ports": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "80"}], "9090/udp": None, "bogus": None},
                        "Networks": {"bridge": {"IPAddress": "172.17.0.2", "MacAddress": "02:42:ac:11:00:02"}}},
}
projected = observe.project_container(inspect)
text = json.dumps(projected)
check("projection keeps identity, state, digest, ports", projected["nativeId"] == "a" * 64 and projected["name"] == "web" and projected["state"] == "running"
      and projected["healthStatus"] == "healthy" and projected["imageDigest"] == "sha256:" + "b" * 64 and projected["restartCount"] == 3)
check("projection maps port exposure", {"port": 8080, "protocol": "tcp", "exposure": "host"} in projected["ports"]
      and {"port": 9090, "protocol": "udp", "exposure": "internal"} in projected["ports"] and len(projected["ports"]) == 2)
check("projection keeps only the two compose identity labels", projected["composeProject"] == "apps" and projected["composeService"] == "web")
for secret in ("ENV-SECRET", "ENV-TOKEN", "CMD-SECRET", "ARGS-SECRET", "LABEL-SECRET", "HEALTH-LOG-SECRET", "shadow", "/srv/secrets", "172.17.0.2", "02:42", "Privileged"):
    check("projection omits " + secret, secret not in text)
check("projection has exactly the allowlisted keys", sorted(projected) == sorted(
    ["nativeId", "name", "state", "healthStatus", "imageDigest", "restartCount", "ports", "startedAt", "composeProject", "composeService"]))

hostile = observe.project_container({"Id": "x", "Name": "/evil\x1b[31m\nname", "Image": "latest; rm -rf /", "State": {"Status": "run\x00ning"}, "RestartCount": "many",
                                     "NetworkSettings": {"Ports": {"99999999999999999999/tcp": None}}})
check("hostile values are cleaned or dropped", hostile["imageDigest"] is None and hostile["restartCount"] is None and "\x1b" not in hostile["name"] and "\n" not in hostile["name"]
      and "\x00" not in hostile["state"])
check("empty inspect does not raise", observe.project_container({})["nativeId"] == "")

# ---- size parsing
check("parse_size binary and decimal units", observe.parse_size("256MiB") == 256 * 1024 ** 2 and observe.parse_size(" 1.5GiB ") == int(1.5 * 1024 ** 3)
      and observe.parse_size("12kB") == 12000 and observe.parse_size("0B") == 0)
check("parse_size rejects junk", observe.parse_size("lots") is None and observe.parse_size("") is None and observe.parse_size("1 parsec") is None and observe.parse_size(None) is None)

# ---- validators
for bad in ("-rf", "a b", "a;b", "$(id)", "../x", "", "a" * 200, "--file=/etc/shadow", None, 5):
    try:
        observe.check_unit(bad)
        check("unit rejected: %r" % (bad,), False)
    except observe.Refused:
        check("unit rejected: %r" % (bad,), True)
for bad in ("web", "A" * 64, "a" * 11, "a" * 65, "abc; id", None):
    try:
        observe.check_container(bad)
        check("container id rejected: %r" % (bad,), False)
    except observe.Refused:
        check("container id rejected: %r" % (bad,), True)
check("clean strips control characters and bounds length", observe.clean("a\x00b\x1bc\nd" + "x" * 10000, 16) == "a b c d" + "x" * 9)

# ---- end to end through the real entry point
code, out, err = run_helper("piratebrig-observe", "version", b"{}\n")
check("version verb works and prints nothing on stderr", code == 0 and json.loads(out)["schema"] == 1 and err == "")
code, out, err = run_helper("piratebrig-observe", "metrics", b"{}\n")
m = json.loads(out)
check("metrics verb returns numbers", code == 0 and m["memoryTotalBytes"] > 0 and isinstance(m["disks"], list) and m["uptimeSeconds"] >= 0)
code, out, err = run_helper("piratebrig-observe", "metrics", b"")
check("empty stdin is treated as no arguments", code == 0)
for verb in ("", "metrics; id", "sh", "bash -c id", "version --help", "../version", "VERSION"):
    code, out, err = run_helper("piratebrig-observe", verb, b"{}\n")
    check("unknown verb refused: %r" % verb, code == 2 and "uid=" not in out and err == "")
code, out, err = run_helper("piratebrig-observe", "services", b'{"units":["cron.service"],"exec":"id"}\n')
check("unknown argument refused", code == 2)
code, out, err = run_helper("piratebrig-observe", "services", b"{" + b'"a":' * 5000 + b"1}\n")
check("oversized request refused", code == 2)
code, out, err = run_helper("piratebrig-observe", "logs", b'{"source":"service","subject":"cron.service","since":1,"until":2,"max":999999}\n')
check("out of range max refused", code == 2)
code, out, err = run_helper("piratebrig-observe", "services", b"\xff\xfe not utf8\n")
check("non utf-8 input refused without a traceback", code == 2 and "Traceback" not in out and err == "")

# ---- operate helper refuses everything without a protected allowlist
for verb in ("service-restart", "service-stop", "container-restart"):
    code, out, err = run_helper("piratebrig-operate", verb, b'{"subject":"cron.service"}\n')
    check("operate %s refused without allowlist" % verb, code in (2, 3) and json.loads(out)["ok"] is False and err == "")
for verb in ("reboot", "service-restart; reboot", "exec", "container-rm", "container-exec", ""):
    code, out, err = run_helper("piratebrig-operate", verb, b'{"subject":"cron.service"}\n')
    check("operate unknown verb refused: %r" % verb, code == 2)

print("RESULT: %d failure(s)" % len(failures))
sys.exit(1 if failures else 0)
