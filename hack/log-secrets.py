#!/usr/bin/env python3
"""Do container logs hold secrets? Used by hack/e2e-rollout.sh, for a throwaway cluster only.

log-secrets.py watch KNOWN                 until killed: every value that any Secret of a test namespace ever had, to the file KNOWN
log-secrets.py add KNOWN NAME              the same for one value that is in no Secret, read from standard input
log-secrets.py search KNOWN LOGS EXPECTED  one row per container of LOGS (<namespace>_<pod>_<uid>/<container>/*.log); EXPECTED is a file
                                           with one pattern per line of rows that have to be there. A secret is never printed.

Searched for: the known values, as they are and in base64, a key file also line by line; and by their form: a store token, a
ServiceAccount token (any JWT), a private key. Certificates, public keys and Helm's own release records are not secrets.
"""
import base64, collections, glob, gzip, json, os, re, subprocess, sys, time

FORMS = {
    "store token": re.compile(rb"(?<![A-Za-z0-9_.-])(?:s|b|r|hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}"),
    "ServiceAccount token": re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "private key": re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
NAMESPACES = re.compile(r"^(bao-(?!planted)|e2e-(s3|logins)$)")
QUIET = ("/last-backup",)   # prints only when it fails


def record(path, seen, name, value):
    line = json.dumps({"name": name, "value": base64.b64encode(value).decode()})
    if line not in seen:
        seen.add(line)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as f:
            f.write(line + "\n")


def watch(path):
    seen = set()
    while True:
        r = subprocess.run(["kubectl", "get", "secret", "-A", "-o", "json"], capture_output=True)
        for s in json.loads(r.stdout)["items"] if r.returncode == 0 else []:
            if not NAMESPACES.match(s["metadata"]["namespace"]) or s.get("type", "").startswith("helm.sh/"):
                continue
            for k, v in (s.get("data") or {}).items():
                value = base64.b64decode(v)
                if k.endswith(".crt") or (b"-----BEGIN" in value and b"PRIVATE KEY" not in value):
                    continue
                record(path, seen, "%s/%s:%s" % (s["metadata"]["namespace"], s["metadata"]["name"], k), value)
        time.sleep(2)


def parts(value):
    """What to look for: the value, its lines if it has several, and its base64 form."""
    value = value.strip()
    lines = [x for x in value.split(b"\n") if len(x) >= 24 and not x.startswith(b"-----")]
    found = lines if b"\n" in value else [value]
    return [x for x in found + [base64.b64encode(value).rstrip(b"=")] if len(x) >= 8]


def text(directory):
    """All log files of one container, without the runtime's prefix; a line the runtime has split is put together again."""
    out = []
    for f in sorted(glob.glob(directory + "/*")):
        with (gzip.open if f.endswith(".gz") else open)(f, "rb") as h:
            for raw in h:
                p = raw.rstrip(b"\n").split(b" ", 3)
                out.append(p[3] + (b"" if p[2] == b"P" else b"\n") if len(p) == 4 and p[2] in (b"P", b"F") else raw)
    return b"".join(out)


def search(known, logs, expected):
    want = {}
    short = 0
    for line in open(known):
        r = json.loads(line)
        p = parts(base64.b64decode(r["value"]))
        short += not p
        for x in p:
            want[x] = r["name"]
    rows = collections.defaultdict(lambda: [0, 0, collections.Counter(), 0])
    for d in sorted(glob.glob(logs + "/*_*_*/*/")):
        pod, container = d.rstrip("/").split("/")[-2:]
        ns, pod = pod.split("_")[:2]
        owner = re.sub(r"(-\d{6,})?-[a-z0-9]{5}$|-\d+$", "", pod)
        row = rows[("bao-planted " if ns == "bao-planted" else "") + owner + "/" + container]
        t = text(d)
        row[0] += 1
        row[1] += t.count(b"\n")
        row[3] += not t
        for name, form in FORMS.items():
            row[2][name] += len(form.findall(t))
        for x, name in want.items():
            if x in t:
                row[2]["the value of " + name] += 1
    bad = 0
    for name, (pods, lines, hits, empty) in sorted(rows.items()):
        hits = +hits
        planted = name.startswith("bao-planted ")
        silent = not lines and not name.endswith(QUIET)
        ok = bool(hits) == planted and not silent
        bad += not ok
        print("[logs] %s %s: %d pods, %d of them without a line, %d lines, %s" % ("ok  " if ok else "FAIL", name, pods, empty, lines, ", ".join("%s (%d)" % h for h in sorted(hits.items())) or ("no line at all" if silent else "no secret")))
    for p in open(expected).read().split("\n"):
        if p and not any(re.search(p, n) for n in rows):
            bad += 1
            print("[logs] FAIL no log of a container that matches %s was seen" % p)
    print("[logs] searched for %d known values and %d forms; %d values are too short to search for" % (len(set(want.values())), len(FORMS), short))
    if not want:
        bad += 1
        print("[logs] FAIL no known value: the watch saw no Secret")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1] == "watch":
        watch(sys.argv[2])
    elif sys.argv[1] == "add":
        record(sys.argv[2], set(), sys.argv[3], sys.stdin.buffer.read())
    else:
        sys.exit(search(*sys.argv[2:5]))
