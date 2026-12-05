#!/usr/bin/python3 -I
# Tests for the file operations (fs.*) of target/piratebrig-exec. They need no privileges and make no change outside a scratch folder under /tmp.
# usage: helper_fs_tests.py <repo-root>
import base64
import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading

REPO = sys.argv[1]
failures = []


def check(name, condition):
    print(("PASS " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


HELPER_PATH = os.path.join(REPO, "target", "piratebrig-exec")
loader = importlib.machinery.SourceFileLoader("piratebrig_exec", HELPER_PATH)
spec = importlib.util.spec_from_loader(loader.name, loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)

TMP = os.path.realpath(tempfile.mkdtemp(prefix="pbfs"))
HOME = TMP + "/home"
AREA = TMP + "/area"
OUTSIDE = TMP + "/outside"
os.makedirs(HOME + "/.ssh")
os.makedirs(HOME + "/data")
os.makedirs(AREA + "/sub")
os.makedirs(OUTSIDE)
# The account's home is the scratch folder's, so nothing here can reach the real one.
helper.account_home = lambda: HOME


def put(path, data=b"", mode=None):
    with open(path, "wb") as f:
        f.write(data)
    if mode is not None:
        os.chmod(path, mode)


def get(path):
    with open(path, "rb") as f:
        return f.read()


def attempt(op, **fields):
    data = {"v": 2, "op": op}
    data.update(fields)
    try:
        return "ok", helper.HANDLERS[op](data)
    except helper.FsError as exc:
        return exc.code, None


def code(op, **fields):
    return attempt(op, **fields)[0]


def general(op, path, **more):
    return attempt(op, path=path, mode="general", **more)


def entry(op, root, path, **more):
    return attempt(op, path=path, mode="entry", root=root, **more)


try:
    # ---- the path syntax is the one the broker has
    vectors = json.load(open(os.path.join(REPO, "tests", "fixtures", "fs_paths.json"), encoding="utf-8"))["vectors"]
    for v in vectors:
        check("syntax %r allowRoot=%s -> %s" % (v["path"], v["allowRoot"], v["valid"]), helper.path_problem(v["path"], v["allowRoot"]) == (not v["valid"]))
    check("syntax: a lone surrogate is refused", helper.path_problem("/a\ud800b", False))
    check("syntax: 255 characters in a part", not helper.path_problem("/" + "a" * 255, False) and helper.path_problem("/" + "a" * 256, False))
    check("syntax: 40 parts", not helper.path_problem("/" + "/".join(["a"] * 40), False) and helper.path_problem("/" + "/".join(["a"] * 41), False))
    long_ok = "/" + "/".join(["a" * 255] * 3 + ["a" * 255])
    check("syntax: 1024 characters in all", len(long_ok) == 1024 and not helper.path_problem(long_ok, False) and helper.path_problem(long_ok + "/b", False))
    check("syntax: not text", helper.path_problem(None, True) or helper.path_problem(5, True))
    check("the operations the helper names are the operations it has", sorted(helper.OPERATIONS) == sorted(helper.HANDLERS))

    # ---- general mode: reads
    put(AREA + "/a.txt", b"alpha\n", 0o640)
    put(AREA + "/sub/b.txt", b"bravo")
    put(OUTSIDE + "/secret.txt", b"outside secret")
    os.symlink("../outside", AREA + "/link")
    os.symlink("../outside/secret.txt", AREA + "/linkfile")
    os.link(OUTSIDE + "/secret.txt", AREA + "/hl")
    os.mkfifo(AREA + "/fifo")
    r = general("fs.read", AREA + "/a.txt")
    check("read a file", r[0] == "ok" and r[1]["content"] == "alpha\n" and r[1]["encoding"] == "utf8" and r[1]["eof"] and r[1]["size"] == 6)
    r = general("fs.read", AREA + "/a.txt", offset=2, length=2)
    check("read a range", r[0] == "ok" and r[1]["content"] == "ph" and not r[1]["eof"] and r[1]["offset"] == 2)
    put(TMP + "/bin.dat", b"\x00\x01\xff\xfe")
    r = general("fs.read", TMP + "/bin.dat")
    check("binary content comes back as base64", r[0] == "ok" and r[1]["encoding"] == "base64" and base64.b64decode(r[1]["content"]) == b"\x00\x01\xff\xfe")
    put(TMP + "/big.dat", b"x" * 100_000)
    r = general("fs.read", TMP + "/big.dat")
    check("a read is bounded", r[0] == "ok" and r[1]["length"] == helper.FS_MAX_READ and not r[1]["eof"])
    check("a read over the limit is refused", code("fs.read", path=TMP + "/big.dat", mode="general", length=helper.FS_MAX_READ + 1) == "bad_path")
    check("a negative offset is refused", code("fs.read", path=TMP + "/big.dat", mode="general", offset=-1) == "bad_path")
    check("a read of a directory", general("fs.read", AREA + "/sub")[0] == "not_file")
    check("a read of a missing file", general("fs.read", AREA + "/missing")[0] == "not_found")
    check("a read of a pipe does not block", general("fs.read", AREA + "/fifo")[0] == "not_file")
    check("a read through a link goes where the link goes in general mode", general("fs.read", AREA + "/linkfile")[1]["content"] == "outside secret")
    r = general("fs.stat", AREA + "/link")
    check("stat does not follow a link", r[0] == "ok" and r[1]["entry"]["type"] == "symlink")
    r = general("fs.stat", AREA + "/a.txt")
    check("stat of a file", r[0] == "ok" and r[1]["entry"]["type"] == "file" and r[1]["entry"]["size"] == 6 and r[1]["entry"]["mode"] == "0640")
    r = general("fs.list", AREA)
    names = [e["name"] for e in r[1]["entries"]]
    check("list is sorted and typed", r[0] == "ok" and names == sorted(names) and "a.txt" in names and {e["name"]: e["type"] for e in r[1]["entries"]}["sub"] == "directory")
    os.makedirs(TMP + "/many")
    for i in range(520):
        put(TMP + "/many/f%03d" % i)
    r = general("fs.list", TMP + "/many")
    check("a listing is bounded", r[0] == "ok" and len(r[1]["entries"]) == 500 and r[1]["truncated"])
    check("list of a file", general("fs.list", AREA + "/a.txt")[0] in ("not_dir", "not_file"))
    r = general("fs.list", "/")
    check("the root can be listed", r[0] == "ok" and any(e["name"] == "etc" for e in r[1]["entries"]))

    # ---- entry mode: nothing leads out of the root
    check("entry: a file inside", entry("fs.read", AREA, AREA + "/a.txt")[1]["content"] == "alpha\n")
    check("entry: a file in a folder inside", entry("fs.read", AREA, AREA + "/sub/b.txt")[1]["content"] == "bravo")
    check("entry: through a link to a folder", entry("fs.read", AREA, AREA + "/link/secret.txt")[0] == "is_link")
    check("entry: a link to a file", entry("fs.read", AREA, AREA + "/linkfile")[0] == "is_link")
    check("entry: a hard link to a file that is also elsewhere", entry("fs.read", AREA, AREA + "/hl")[0] == "hard_link")
    check("entry: a pipe", entry("fs.read", AREA, AREA + "/fifo")[0] == "not_file")
    check("entry: a path outside the root", entry("fs.read", AREA, OUTSIDE + "/secret.txt")[0] == "outside_scope")
    check("entry: a path that only starts like the root", entry("fs.read", AREA, AREA + "x/a")[0] == "outside_scope")
    check("entry: a root that is not there", entry("fs.read", TMP + "/nothing", TMP + "/nothing/a")[0] == "not_found")
    check("entry: listing a link is refused", entry("fs.list", AREA, AREA + "/link")[0] == "is_link")
    os.symlink(AREA, TMP + "/rootlink")
    check("entry: a root the owner spelled with a link is followed once", entry("fs.read", TMP + "/rootlink", TMP + "/rootlink/a.txt")[1]["content"] == "alpha\n")
    put(HOME + "/data/x", b"home data")
    check("entry: ~ is the account's home", entry("fs.read", "~/data", "~/data/x")[1]["content"] == "home data")
    check("general: ~ is the account's home", general("fs.read", "~/data/x")[1]["content"] == "home data")
    put(TMP + "/single.txt", b"one file")
    check("entry: a root that is one file", entry("fs.read", TMP + "/single.txt", TMP + "/single.txt")[1]["content"] == "one file")
    check("entry: a path below a root that is one file", entry("fs.read", TMP + "/single.txt", TMP + "/single.txt/x")[0] == "outside_scope")
    check("entry: the root's own listing", [e["name"] for e in entry("fs.list", AREA, AREA)[1]["entries"]].count("a.txt") == 1)

    # ---- changes in an entry
    r = entry("fs.create", AREA, AREA + "/new.txt", content=base64.b64encode(b"fresh").decode(), encoding="base64")
    check("create a file", r[0] == "ok" and get(AREA + "/new.txt") == b"fresh" and stat.S_IMODE(os.stat(AREA + "/new.txt").st_mode) == 0o600)
    check("create does not replace", entry("fs.create", AREA, AREA + "/new.txt", content="", encoding="base64")[0] == "exists")
    check("create through a link goes nowhere", entry("fs.create", AREA, AREA + "/link/planted", content="", encoding="base64")[0] == "is_link" and not os.path.exists(OUTSIDE + "/planted"))
    r = entry("fs.create", AREA, AREA + "/made", directory=True, fmode="0750")
    check("create a directory", r[0] == "ok" and os.path.isdir(AREA + "/made") and stat.S_IMODE(os.stat(AREA + "/made").st_mode) == 0o750)
    check("create with a world-writable mode", entry("fs.create", AREA, AREA + "/ww", content="", encoding="base64", fmode="0666")[0] == "bad_mode")
    check("create with a setuid mode", entry("fs.create", AREA, AREA + "/su", content="", encoding="base64", fmode="4755")[0] == "bad_mode")
    check("create of a directory with content", entry("fs.create", AREA, AREA + "/d2", directory=True, content="")[0] == "bad_path")
    check("create where the parent is missing", entry("fs.create", AREA, AREA + "/nope/x", content="", encoding="base64")[0] == "not_found")

    before = os.stat(AREA + "/a.txt")
    r = entry("fs.write", AREA, AREA + "/a.txt", content=base64.b64encode(b"ALPHA\n").decode(), encoding="base64")
    after = os.stat(AREA + "/a.txt")
    check("write replaces the content", r[0] == "ok" and get(AREA + "/a.txt") == b"ALPHA\n")
    check("write keeps the permissions", stat.S_IMODE(after.st_mode) == 0o640)
    check("write leaves no temporary file", not [n for n in os.listdir(AREA) if n.startswith(".piratebrig-")])
    check("write is by renaming a new file into place", after.st_ino != before.st_ino)
    check("write of a missing file", entry("fs.write", AREA, AREA + "/gone", content="", encoding="base64")[0] == "not_found")
    check("write of a link", entry("fs.write", AREA, AREA + "/linkfile", content="", encoding="base64")[0] == "is_link" and get(OUTSIDE + "/secret.txt") == b"outside secret")
    check("write of a hard-linked file", entry("fs.write", AREA, AREA + "/hl", content="", encoding="base64")[0] == "hard_link" and get(OUTSIDE + "/secret.txt") == b"outside secret")
    check("write of a directory", entry("fs.write", AREA, AREA + "/sub", content="", encoding="base64")[0] == "not_file")
    check("write over the size limit", entry("fs.write", AREA, AREA + "/a.txt", content=base64.b64encode(b"x" * (helper.FS_MAX_WRITE + 1)).decode(), encoding="base64")[0] == "too_large" and get(AREA + "/a.txt") == b"ALPHA\n")
    check("write with content that is not base64", entry("fs.write", AREA, AREA + "/a.txt", content="***", encoding="base64")[0] == "bad_path")
    check("write at the size limit", entry("fs.write", AREA, AREA + "/a.txt", content=base64.b64encode(b"y" * helper.FS_MAX_WRITE).decode(), encoding="base64")[0] == "ok")
    entry("fs.write", AREA, AREA + "/a.txt", content=base64.b64encode(b"one two one\n").decode(), encoding="base64")

    check("append", entry("fs.modify", AREA, AREA + "/a.txt", action="append", content=base64.b64encode(b"three\n").decode(), encoding="base64")[0] == "ok" and get(AREA + "/a.txt") == b"one two one\nthree\n")
    check("replace text with the right count", entry("fs.modify", AREA, AREA + "/a.txt", action="replace_text", old="one", new="1", expected=2)[1] == {"replaced": 2, "size": len(b"1 two 1\nthree\n")} and get(AREA + "/a.txt") == b"1 two 1\nthree\n")
    check("replace text with the wrong count changes nothing", entry("fs.modify", AREA, AREA + "/a.txt", action="replace_text", old="1", new="x", expected=1)[0] == "count_mismatch" and get(AREA + "/a.txt") == b"1 two 1\nthree\n")
    put(AREA + "/bin", b"\xff\xfe")
    check("replace text in a file that is not text", entry("fs.modify", AREA, AREA + "/bin", action="replace_text", old="a", new="b", expected=1)[0] == "not_text")
    check("replace text with nothing to find", entry("fs.modify", AREA, AREA + "/a.txt", action="replace_text", old="", new="b", expected=1)[0] == "bad_path")
    check("modify with an action it does not have", entry("fs.modify", AREA, AREA + "/a.txt", action="truncate")[0] == "bad_path")
    check("modify with a field of another action", entry("fs.modify", AREA, AREA + "/a.txt", action="append", content="", encoding="base64", old="x")[0] == "bad_path")
    check("append to a link", entry("fs.modify", AREA, AREA + "/linkfile", action="append", content="", encoding="base64")[0] == "is_link")
    check("append to a pipe does not block", entry("fs.modify", AREA, AREA + "/fifo", action="append", content="", encoding="base64")[0] == "not_file")

    check("rename onto something that is there", entry("fs.modify", AREA, AREA + "/a.txt", action="rename", to=AREA + "/sub/b.txt")[0] == "exists")
    check("rename out of the root", entry("fs.modify", AREA, AREA + "/a.txt", action="rename", to=OUTSIDE + "/a.txt")[0] == "outside_scope" and os.path.exists(AREA + "/a.txt"))
    check("rename", entry("fs.modify", AREA, AREA + "/a.txt", action="rename", to=AREA + "/sub/moved.txt")[0] == "ok" and not os.path.exists(AREA + "/a.txt") and get(AREA + "/sub/moved.txt") == b"1 two 1\nthree\n")
    check("rename of a hard-linked file", entry("fs.modify", AREA, AREA + "/hl", action="rename", to=AREA + "/hl2")[0] == "hard_link")
    check("rename of a directory", entry("fs.modify", AREA, AREA + "/made", action="rename", to=AREA + "/made2")[0] == "ok" and os.path.isdir(AREA + "/made2"))
    check("rename to a link's folder", entry("fs.modify", AREA, AREA + "/sub/moved.txt", action="rename", to=AREA + "/link/moved.txt")[0] == "is_link" and not os.path.exists(OUTSIDE + "/moved.txt"))

    put(AREA + "/m.txt", b"m", 0o600)
    check("chmod", entry("fs.modify", AREA, AREA + "/m.txt", action="chmod", fmode="0640")[0] == "ok" and stat.S_IMODE(os.stat(AREA + "/m.txt").st_mode) == 0o640)
    check("chmod with three digits", entry("fs.modify", AREA, AREA + "/m.txt", action="chmod", fmode="644")[0] == "ok" and stat.S_IMODE(os.stat(AREA + "/m.txt").st_mode) == 0o644)
    for bad in ("4755", "2755", "1755", "0666", "0777", "0002", "abc", "09", "", "0x1ff"):
        check("chmod %r is refused" % bad, entry("fs.modify", AREA, AREA + "/m.txt", action="chmod", fmode=bad)[0] == "bad_mode")
    check("chmod without a mode", entry("fs.modify", AREA, AREA + "/m.txt", action="chmod")[0] == "bad_mode")
    check("chmod leaves the mode alone when refused", stat.S_IMODE(os.stat(AREA + "/m.txt").st_mode) == 0o644)
    check("chmod of a link", entry("fs.modify", AREA, AREA + "/linkfile", action="chmod", fmode="0600")[0] == "is_link")
    check("chmod of the root itself", entry("fs.modify", AREA, AREA, action="chmod", fmode="0755")[0] == "outside_scope")

    put(AREA + "/del.txt", b"x")
    check("delete a file", entry("fs.delete", AREA, AREA + "/del.txt")[0] == "ok" and not os.path.exists(AREA + "/del.txt"))
    check("delete a folder with things in it", entry("fs.delete", AREA, AREA + "/sub")[0] == "not_empty" and os.path.exists(AREA + "/sub/b.txt"))
    os.mkdir(AREA + "/empty")
    check("delete an empty folder", entry("fs.delete", AREA, AREA + "/empty")[0] == "ok" and not os.path.exists(AREA + "/empty"))
    check("delete a link leaves what it points to", entry("fs.delete", AREA, AREA + "/linkfile")[0] == "is_link" and get(OUTSIDE + "/secret.txt") == b"outside secret")
    check("delete through a link", entry("fs.delete", AREA, AREA + "/link/secret.txt")[0] == "is_link" and os.path.exists(OUTSIDE + "/secret.txt"))
    check("delete a pipe", entry("fs.delete", AREA, AREA + "/fifo")[0] == "not_file")
    check("delete the root itself", entry("fs.delete", AREA, AREA)[0] == "outside_scope")
    check("delete something that is not there", entry("fs.delete", AREA, AREA + "/gone")[0] == "not_found")

    # ---- general mode changes
    check("general: create, write, delete", general("fs.create", TMP + "/g.txt", content=base64.b64encode(b"g").decode(), encoding="base64")[0] == "ok"
          and general("fs.write", TMP + "/g.txt", content=base64.b64encode(b"G").decode(), encoding="base64")[0] == "ok" and get(TMP + "/g.txt") == b"G"
          and general("fs.delete", TMP + "/g.txt")[0] == "ok")
    os.symlink(OUTSIDE + "/secret.txt", TMP + "/gl")
    check("general: a link at the end is never written through", general("fs.write", TMP + "/gl", content="", encoding="base64")[0] == "is_link" and get(OUTSIDE + "/secret.txt") == b"outside secret")
    check("general: a link at the end is never deleted as its target", general("fs.delete", TMP + "/gl")[0] == "is_link")
    os.symlink(OUTSIDE, TMP + "/gd")
    check("general: a link in the middle is resolved once and the real place is judged", general("fs.read", TMP + "/gd/secret.txt")[1]["content"] == "outside secret")
    check("general: a link in the middle for a change", general("fs.create", TMP + "/gd/made-through-link", content="", encoding="base64")[0] == "ok" and os.path.exists(OUTSIDE + "/made-through-link"))
    os.unlink(OUTSIDE + "/made-through-link")

    # ---- floors that no request lifts
    put(HOME + "/.ssh/key", b"PRIVATE")
    put(HOME + "/.bashrc", b"# rc")
    os.symlink(HOME + "/.ssh", TMP + "/alias")
    for path in ("~/.ssh/key", "~/.ssh", "~/.kube/config", "~/.aws/credentials", "~/.gnupg/x", "~/.netrc", "~/.git-credentials", "~/.pgpass", "~/.bash_history", "/etc/shadow", "/etc/gshadow",
                 "/proc/self/environ", "/proc", "/sys/kernel", "/dev/null", "/etc/ssh/ssh_host_ed25519_key", "/etc/sudoers", "/etc/sudoers.d/x", TMP + "/alias/key", HOME + "/.ssh/key"):
        check("read floor: %s" % path, general("fs.read", path)[0] == "protected")
        check("read floor in an entry: %s" % path, entry("fs.read", path if path != TMP + "/alias/key" else HOME + "/.ssh", path)[0] in ("protected", "outside_scope"))
    check("a public host key is not protected", general("fs.stat", "/etc/ssh/ssh_host_ed25519_key.pub")[0] in ("ok", "not_found"))
    check("the shell start-up file can be read", general("fs.read", "~/.bashrc")[1]["content"] == "# rc")
    for op, extra in (("fs.write", {"content": "", "encoding": "base64"}), ("fs.create", {"content": "", "encoding": "base64"}), ("fs.delete", {}), ("fs.modify", {"action": "chmod", "fmode": "0600"})):
        for path in ("~/.bashrc", "~/.profile", "~/.zshrc", "~/.config/fish/config.fish", "~/.ssh/authorized_keys", "/etc/passwd", "/etc/pam.d/sshd", "/etc/ssh/sshd_config", "/etc/ld.so.preload",
                     "/usr/local/sbin/piratebrig-exec", "/boot/vmlinuz", "/etc/sudoers.d/piratebrig", TMP + "/alias/key"):
            check("write floor %s %s" % (op, path), general(op, path, **extra)[0] == "protected")
    check("the helper itself cannot be changed", general("fs.write", os.path.realpath(os.path.abspath(sys.argv[0])), content="", encoding="base64")[0] == "protected")
    check("the shell start-up file is untouched", get(HOME + "/.bashrc") == b"# rc")
    check("a rename into a floor", general("fs.modify", AREA + "/m.txt", action="rename", to="~/.ssh/moved")[0] == "protected" and os.path.exists(AREA + "/m.txt"))
    check("a rename from a floor", general("fs.modify", "~/.bashrc", action="rename", to=TMP + "/stolen")[0] == "protected" and os.path.exists(HOME + "/.bashrc"))
    check("entry on a floor", entry("fs.write", "~/.ssh", "~/.ssh/authorized_keys", content="", encoding="base64")[0] == "protected")

    # ---- the never-touch list
    os.symlink(AREA + "/sub", TMP + "/alias2")
    check("deny: a path under a listed one", general("fs.read", AREA + "/sub/moved.txt", deny=[AREA + "/sub"])[0] == "denied")
    check("deny: the listed path itself", general("fs.stat", AREA + "/sub", deny=[AREA + "/sub"])[0] == "denied")
    check("deny: reached through a link", general("fs.read", TMP + "/alias2/moved.txt", deny=[AREA + "/sub"])[0] == "denied")
    check("deny: a listing of the folder that holds it is not denied", general("fs.list", AREA, deny=[AREA + "/sub"])[0] == "ok")
    check("deny: in an entry", entry("fs.read", AREA, AREA + "/sub/moved.txt", deny=[AREA + "/sub"])[0] == "denied")
    check("deny: a change", general("fs.delete", AREA + "/sub/moved.txt", deny=[AREA + "/sub"])[0] == "denied" and os.path.exists(AREA + "/sub/moved.txt"))
    check("deny: ~ is the account's home", general("fs.read", "~/data/x", deny=["~/data"])[0] == "denied")
    check("deny: a rename out of it", general("fs.modify", AREA + "/sub/moved.txt", action="rename", to=TMP + "/out.txt", deny=[AREA + "/sub"])[0] == "denied")
    check("deny: not a list", code("fs.read", path=AREA + "/m.txt", mode="general", deny=AREA) == "bad_path")
    check("deny: a bad path in it", code("fs.read", path=AREA + "/m.txt", mode="general", deny=["relative"]) == "bad_path")
    check("deny: too many", code("fs.read", path=AREA + "/m.txt", mode="general", deny=["/a%d" % i for i in range(51)]) == "bad_path")

    # ---- the shape of a request
    check("an unknown field", code("fs.read", path=AREA + "/m.txt", mode="general", recursive=True) == "bad_path")
    check("no scope", code("fs.read", path=AREA + "/m.txt") == "bad_path")
    check("a scope that does not exist", code("fs.read", path=AREA + "/m.txt", mode="root") == "bad_path")
    check("a root in general mode", code("fs.read", path=AREA + "/m.txt", mode="general", root=AREA) == "bad_path")
    check("entry mode without a root", code("fs.read", path=AREA + "/m.txt", mode="entry") in ("bad_path", "outside_scope"))
    check("a relative path", code("fs.read", path="a.txt", mode="general") == "bad_path")
    check("a path with ..", code("fs.read", path=AREA + "/../area/m.txt", mode="general") == "bad_path")
    check("a path with ~user", code("fs.read", path="~root/x", mode="general") == "bad_path")
    check("a path that is not text", code("fs.read", path=5, mode="general") == "bad_path")
    check("create with a field of another operation", code("fs.create", path=AREA + "/zz", mode="general", old="x") == "bad_path")
    check("delete with content", code("fs.delete", path=AREA + "/zz", mode="general", content="") == "bad_path")

    # ---- a link swapped in while the helper works never leads outside
    os.makedirs(AREA + "/d")
    os.makedirs(TMP + "/raceout")
    put(AREA + "/d/f", b"inside")
    put(TMP + "/raceout/f", b"outside-race")
    stop = threading.Event()

    def swap():
        while not stop.is_set():
            try:
                os.rename(AREA + "/d", AREA + "/d.real")
                os.symlink(TMP + "/raceout", AREA + "/d")
                os.unlink(AREA + "/d")
                os.rename(AREA + "/d.real", AREA + "/d")
            except OSError:
                pass

    worker = threading.Thread(target=swap)
    worker.start()
    leaked = False
    try:
        for i in range(600):
            r = entry("fs.read", AREA, AREA + "/d/f")
            if r[0] == "ok" and r[1]["content"] != "inside":
                leaked = True
            entry("fs.create", AREA, AREA + "/d/n%d" % i, content="", encoding="base64")
    finally:
        stop.set()
        worker.join()
    check("a swapped link never reads outside", not leaked)
    check("a swapped link never creates outside", sorted(os.listdir(TMP + "/raceout")) == ["f"])

    # ---- through the real entry point
    def run(request):
        word = base64.b64encode(json.dumps(request).encode()).decode()
        p = subprocess.run(["/usr/bin/python3", "-I", HELPER_PATH, word], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"}, timeout=30)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    rc, out, err = run({"v": 2, "op": "fs.read", "path": AREA + "/m.txt", "mode": "general"})
    answer = json.loads(out)
    check("entry point: a read", rc == 0 and answer["ok"] is True and answer["v"] == 2 and answer["result"]["content"] == "m" and err == "")
    rc, out, err = run({"v": 2, "op": "fs.read", "path": AREA + "/nothing", "mode": "general"})
    check("entry point: an error is a closed code", rc == 3 and json.loads(out) == {"v": 2, "helper": helper.VERSION, "error": "not_found"} and err == "")
    rc, out, err = run({"v": 2, "op": "fs.read", "path": "~/.ssh/key", "mode": "general"})
    check("entry point: a floor", rc == 3 and json.loads(out)["error"] == "protected" and "PRIVATE" not in out)
    rc, out, err = run({"v": 2, "op": "fs.read", "path": AREA + "/m.txt", "mode": "general", "extra": 1})
    check("entry point: an unknown field", rc == 3 and json.loads(out)["error"] == "bad_path")
    rc, out, err = run({"v": 2, "op": "fs.chown", "path": AREA + "/m.txt", "mode": "general"})
    check("entry point: an operation it does not have", rc == 2 and json.loads(out)["error"] == "bad_request")
    rc, out, err = run({"v": 2, "op": "hello"})
    check("entry point: hello names the file operations", rc == 0 and {"fs.list", "fs.stat", "fs.read", "fs.create", "fs.write", "fs.modify", "fs.delete"} <= set(json.loads(out)["result"]["operations"]))
    rc, out, err = run({"v": 2, "op": "fs.read", "path": TMP + "/bin.dat", "mode": "general"})
    check("entry point: the answer is ASCII", rc == 0 and out.isascii())
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print("RESULT: %d failure(s)" % len(failures))
sys.exit(1 if failures else 0)
