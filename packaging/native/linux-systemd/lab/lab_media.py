#!/usr/bin/env python3
"""Lab hooks for the enrolled mount on happy-d-wave.

  prepare   create two ext4 loop images, mount A at /srv/happy-media, enroll the folder library
            on it with v0.1.3's own `happy folders-enroll` on a real controlling terminal
  break     unmount A and mount B at the same path (the replaced disk)
  restore   unmount B and mount A again
  status    print what is mounted and the registration file digest
The owner password is read from the root-owned D1 file and written only into a 0600 file the
service user owns; it is never printed.
"""
import json, os, pty, re, stat, subprocess, sys, time

REL = "/opt/happy/releases/candidate-v2-479caea8b14fc81d9cd80da6b883cd15f5648c7f-9595f938f32d50ca"
POINT = "/srv/happy-media"
IMAGES = {"A": "/root/d2/media-a.img", "B": "/root/d2/media-b.img"}
OWNER = "/root/d1-lab/owner-password"


def sh(*argv, check=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    if check and done.returncode:
        sys.exit("failed: %s\n%s%s" % (" ".join(argv), done.stdout, done.stderr))
    return done.stdout


def mounted_image():
    try:
        return subprocess.run(["findmnt", "-n", "-o", "SOURCE", "-T", POINT], capture_output=True, text=True).stdout.strip()
    except OSError:
        return ""


def make(image):
    if os.path.exists(image):
        return
    sh("dd", "if=/dev/zero", "of=" + image, "bs=1M", "count=96", "status=none")
    sh("mkfs.ext4", "-q", "-F", image)


def mount(letter):
    sh("mkdir", "-p", POINT)
    loop = sh("losetup", "--find", "--show", IMAGES[letter]).strip()
    sh("mount", "-o", "loop", IMAGES[letter], POINT) if False else sh("mount", loop, POINT)
    sh("chown", "happy:happy", POINT)
    sh("chmod", "0700", POINT)
    sh("chown", "happy:happy", IMAGES[letter]) if False else None


def unmount():
    if mounted_image():
        sh("umount", POINT)
    for line in sh("losetup", "-j", IMAGES["A"]).splitlines() + sh("losetup", "-j", IMAGES["B"]).splitlines():
        name = line.split(":", 1)[0]
        sh("losetup", "-d", name)


def prepare():
    for image in IMAGES.values():
        make(image)
    unmount()
    mount("A")
    sh("chown", "happy:happy", POINT)
    private = "/home/happy/d2-media"
    sh("install", "-d", "-m", "700", "-o", "happy", "-g", "happy", private + "/policy".replace("/policy", ""))
    target = private + "/owner-input.json"
    password = open(OWNER).read().strip()
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump({"username": "owner", "password": password}, stream)
    os.chown(target, *[int(x) for x in sh("id", "-u", "happy").strip().split()[:1] + sh("id", "-g", "happy").strip().split()[:1]])
    before = set(sh("find", "/var/lib/happy", "-maxdepth", "3").split("\n"))
    pid, master = pty.fork()
    if pid == 0:
        os.execvp("sudo", ["sudo", "-u", "happy", "--", REL + "/happy", "folders-enroll", "--data=/var/lib/happy",
                           "--owner-input=" + target, "--media-root=" + POINT, "--media-profile=mounted-media-v1"])
    os.set_blocking(master, False)
    out, plan, sent, deadline = bytearray(), "", False, time.time() + 120
    while time.time() < deadline:
        try:
            chunk = os.read(master, 65536)
            if not chunk:
                break
            out += chunk
        except BlockingIOError:
            pass
        except OSError:
            break
        if not sent:
            found = re.search(rb"typing this exact plan ID: ([0-9a-f]{32,64})", bytes(out))
            if found:
                plan = found.group(1).decode()
                os.write(master, plan.encode() + b"\n")
                sent = True
        time.sleep(0.05)
    _, status = os.waitpid(pid, 0)
    os.unlink(target)
    text = bytes(out).decode("utf-8", "replace").replace(password, "<redacted>")
    print("exit status %d; plan confirmed: %s" % (status, sent))
    for line in text.splitlines():
        print("  " + re.sub(r"\s+", " ", line)[:700])
    after = set(sh("find", "/var/lib/happy", "-maxdepth", "3").split("\n"))
    for path in sorted(after - before):
        st = os.lstat(path)
        print("new: %s %o %d bytes" % (path, stat.S_IMODE(st.st_mode), st.st_size))
    status_line()


def status_line():
    print("mounted:", mounted_image() or "nothing")
    found = sh("find", "/var/lib/happy", "-name", "file-folders-enrolled-v1.json").split()
    for path in found:
        print("registration: %s sha256 %s" % (path, sh("sha256sum", path).split()[0]))


{"prepare": prepare, "break": lambda: (unmount(), mount("B"), status_line()),
 "restore": lambda: (unmount(), mount("A"), status_line()), "status": status_line}[sys.argv[1]]()
