#!/usr/bin/env python3
"""Do container logs hold secrets? Used by hack/e2e-rollout.sh, for a throwaway cluster only.

log-secrets.py watch KNOWN                 until killed: every value that any Secret of a test namespace ever had, to the file KNOWN
log-secrets.py add KNOWN NAME              the same for one value that is in no Secret, read from standard input
log-secrets.py search KNOWN LOGS EXPECTED BEFORE AFTER  one row per container of LOGS (<namespace>_<pod>_<uid>/<container>/*.log); EXPECTED is a file
                                           with one pattern per line of rows that have to be there; BEFORE and AFTER say how many lines
                                           Kubernetes itself counts for a container, before and after LOGS was taken: nothing may be
                                           missing in between. A secret is never printed.

Searched for: the known values, as they are and in base64, a key file also line by line; and by their form: a store token, a
ServiceAccount token (any JWT), a private key. Certificates, public keys and Helm's own release records are not secrets.
"""
import base64, collections, glob, json, os, re, subprocess, sys, time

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


def text(directory, run="*"):
    """All log files of one container (of its run number `run`, after a restart), without the runtime's prefix; a line the runtime has split
    is put together again. A packed file is left out: the one it was made from is kept too."""
    out = []
    for f in sorted(x for x in glob.glob("%s/%s.log*" % (directory, run)) if ".gz." not in x):
        with open(f, "rb") as h:
            for raw in h:
                p = raw.rstrip(b"\n").split(b" ", 3)
                out.append(p[3] + (b"" if p[2] == b"P" else b"\n") if len(p) == 4 and p[2] in (b"P", b"F") else raw)
    return b"".join(out)


def own(path):
    """What Kubernetes counts: container -> (run number, lines)."""
    return {k: (r, int(n)) for k, r, n in (line.split() for line in open(path))}


def search(known, logs, expected, before, after):
    before, after = own(before), own(after)
    wrong = []
    compared = collections.defaultdict(lambda: [0, 0, 0])   # containers, kept lines, Kubernetes' lines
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
        row_name = ("bao-planted " if ns == "bao-planted" else "") + owner + "/" + container
        row = rows[row_name]
        t = text(d)
        row[0] += 1
        row[1] += t.count(b"\n")
        row[3] += not t
        key = "/".join(d.rstrip("/").split("/")[-2:])
        if key in before:
            run, low = before[key]
            kept = text(d, run).count(b"\n")
            high = after[key][1] if after.get(key, ("", 0))[0] == run else None
            c = compared[row_name]
            c[0], c[1], c[2] = c[0] + 1, c[1] + kept, c[2] + low
            if kept < low or (high is not None and kept > high):
                wrong.append("%s: %d lines kept, Kubernetes counts %d before and %s after" % (key, kept, low, high))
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
        n, kept, counted = compared[name]
        print("[logs]      lines: %d of %d pods still there: %d kept, Kubernetes counted %d just before; %d gone, kept as the file itself" % (n, pods, kept, counted, pods - n))
    lost = sorted(k for k in before if not glob.glob("%s/%s" % (logs, k)) and before[k][1])
    for w in wrong + ["%s: nothing was kept" % k for k in lost]:
        bad += 1
        print("[logs] FAIL line count: " + w)
    if not before:
        bad += 1
        print("[logs] FAIL line count: Kubernetes named no container")
    print("[logs] %s for %d containers the kept lines match Kubernetes' own count" % ("ok  " if before and not wrong and not lost else "FAIL", len(before) - len(wrong) - len(lost)))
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
        sys.exit(search(*sys.argv[2:7]))
