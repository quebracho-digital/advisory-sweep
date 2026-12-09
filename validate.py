"""Measure whether the rules catch real, already-fixed Drupal bugs.

For each sampled advisory: download the last vulnerable release and the fixing release
from git.drupalcode.org, scan both (offline), and check whether a finding present in the
vulnerable release disappears in the fixed one. That disappearing finding is the rule
catching the bug the security team fixed.

Usage: python3 -I validate.py <sample.json> <workdir>
sample.json: [[advisory_id, project, [fixed versions], [classes], main_class], ...]
"""
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
API = "https://git.drupalcode.org/api/v4/projects/"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "advisory-sweep"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def norm(tag):
    t = re.sub(r"^\d+\.x-", "", tag)
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-(.+))?$", t)
    if not m:
        return None
    pre = m.group(4)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0), 0 if pre else 1, pre or "")


def tags(project):
    pid = urllib.parse.quote("project/" + project, safe="")
    out, page = [], 1
    while True:
        data = json.loads(get(f"{API}{pid}/repository/tags?per_page=100&page={page}"))
        out += [t["name"] for t in data]
        if len(data) < 100:
            return out
        page += 1


def pick(project, fixed):
    ts = [(norm(t), t) for t in tags(project)]
    ts = [x for x in ts if x[0]]
    f = norm(fixed)
    fixed_tag = next((t for v, t in ts if v[:3] == f[:3] and v[3] == 1), None)
    older = sorted((v, t) for v, t in ts if v[:3] < f[:3] and v[0] == f[0] and v[3] == 1)
    return (older[-1][1] if older else None), fixed_tag


def fetch(project, tag, dest):
    if os.path.isdir(dest):
        return
    pid = urllib.parse.quote("project/" + project, safe="")
    raw = get(f"{API}{pid}/repository/archive.tar.gz?sha={urllib.parse.quote(tag)}")
    os.makedirs(dest)
    with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
        tf.extractall(dest, filter="data")


def line_text(root, rel, n):
    """Semgrep CE no longer returns the matched line without a login: read it ourselves."""
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i == n:
                    return re.sub(r"\s+", " ", line.strip())[:160]
    except OSError:
        pass
    return ""


def scan(path):
    found = set()
    r = subprocess.run([os.path.join(HERE, "sg.sh"), path, "--json", "--quiet"],
                       capture_output=True, text=True)
    try:
        for x in json.loads(r.stdout)["results"]:
            inside = x["path"][len("/src/"):] if x["path"].startswith("/src/") else x["path"]
            rel = re.sub(r"^[^/]+/", "", inside)  # drop the archive's top folder
            found.add((x["check_id"].split(".")[-1], rel, line_text(path, inside, x["start"]["line"]),
                       x["extra"]["metadata"].get("class", "")))
    except (json.JSONDecodeError, KeyError):
        print("   semgrep failed:", r.stderr[-300:])
    r = subprocess.run([os.path.join(HERE, "routes.sh"), path], capture_output=True, text=True)
    for line in r.stdout.splitlines():
        x = json.loads(line)
        rel = re.sub(r"^[^/]+/", "", x["path"])
        found.add((x["check_id"], rel, x["route"], x["class"]))
    return found


def main(sample_path, work):
    sample = json.load(open(sample_path))
    report = []
    for adv, project, fixed, classes, main_class in sample:
        try:
            vuln_tag, fixed_tag = pick(project, fixed[0])
            if not vuln_tag or not fixed_tag:
                print(f"{adv} {project}: no tag pair for {fixed[0]}")
                report.append({"id": adv, "project": project, "class": main_class, "status": "no-tags"})
                continue
            base = os.path.join(work, adv)
            fetch(project, vuln_tag, os.path.join(base, "vuln"))
            fetch(project, fixed_tag, os.path.join(base, "fixed"))
            v, f = scan(os.path.join(base, "vuln")), scan(os.path.join(base, "fixed"))
            gone = sorted(v - f)
            hit_class = [g for g in gone if g[3] in classes]
            status = "caught" if hit_class else ("changed" if gone else "missed")
            print(f"{adv} {project} {vuln_tag}->{fixed_tag} [{main_class}] {status}"
                  + "".join(f"\n   - {g[0]} {g[1]}: {g[2][:100]}" for g in (hit_class or gone)[:4]))
            report.append({"id": adv, "project": project, "class": main_class, "classes": classes,
                           "vuln": vuln_tag, "fixed": fixed_tag, "status": status,
                           "gone": [list(g) for g in gone]})
        except Exception as e:  # noqa: BLE001 - one bad advisory must not stop the run
            print(f"{adv} {project}: error {e}")
            report.append({"id": adv, "project": project, "class": main_class, "status": "error", "error": str(e)})
    json.dump(report, open(os.path.join(work, "report.json"), "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
