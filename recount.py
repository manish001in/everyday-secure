#!/usr/bin/env python3
"""Judge the release again, by other means, and compare every line.

This shares nothing with the Go program on purpose: Python's own zip reader
goes by the archive's table of contents, Python's own JSON reader reads the
records, and the rules of DESIGN.md are written down here a second time.
For the malware lists Datadog's file lies beside the archive.
Usage: python3 -I recount.py ARCHIVE EDITION-FOLDER LAST-FOLDER
Give -first instead of LAST-FOLDER for the very first edition only.
"""
import gzip
import hashlib
import json
import os
import re
import sys
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import reduce

CISA = ("134c704f-9b21-4f2e-91b3-4a467353bcc0", "CISA-ADP")
VERSION, ROLE = "2.0.3", "CISA Coordinator"
NOT_JUDGEMENTS = ("kev", "Red Hat severity rating")
NEVER = datetime.min.replace(tzinfo=timezone.utc)
DATE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]\d\d:\d\d)", re.A)
UNCLEAR = ("unknown", "unknown")


class Named(dict):
    """A JSON object that says so when it is asked and had a name twice."""

    def __init__(self, pairs):
        super().__init__(pairs)
        self.twice = len(self) != len(pairs)

    def get(self, name, default=None):
        if self.twice:
            sys.exit("a record has a name twice where it matters")
        return super().get(name, default)


def moment(text, end):
    try:
        date = datetime.fromisoformat(text) if DATE.fullmatch(text) else NEVER
    except (TypeError, ValueError):
        return NEVER
    return date if date < end else NEVER


def asked_once(options, question, words):
    answers = [o.get(question) for o in options if question in o]
    return answers[0] if len(answers) == 1 and answers[0] in words else "unknown"


def judgements(cve, container, end):
    """Yield moment, date, answers and what is wrong of each judgement by CISA."""
    provider = container.get("providerMetadata")
    who = (provider.get("orgId"), provider.get("shortName"))
    if who[0] != CISA[0] and who[1] != CISA[1]:
        return
    for metric in container.get("metrics") or []:
        metric.get("other")
        for key, value in metric.items():
            if key.startswith("cvssV") or key in ("format", "scenarios"):
                continue
            kind = value.get("type") if key == "other" else None
            if kind in NOT_JUDGEMENTS:
                continue
            content = value.get("content") if key == "other" else None
            content = content if isinstance(content, dict) else {}
            options = content.get("options")
            options = [] if options is None else options if isinstance(options, list) else [None]
            for option in options:
                if isinstance(option, dict):
                    option.get("")
            at = moment(content.get("timestamp"), end)
            wrong = (
                "form" if kind != "ssvc" or who != CISA or content.get("id") != cve
                else "version" if content.get("version") != VERSION
                else "role" if content.get("role") != ROLE
                else "date" if at == NEVER
                else "" if all(isinstance(o, dict) and all(isinstance(a, (str, type(None))) for a in o.values()) for o in options)
                else "form"
            )
            answers = UNCLEAR if wrong else (
                asked_once(options, "Automatable", ("yes", "no")),
                asked_once(options, "Technical Impact", ("total", "partial")),
            )
            yield at, content.get("timestamp"), answers, letter(answers, wrong)[1]


def letter(answers, wrong):
    """The letter, and what speaks against a definite one."""
    if wrong:
        return "U", wrong
    if answers == ("yes", "total"):
        return "Y", ""
    return ("N", "") if answers[0] == "no" or answers[1] == "partial" else ("U", "question")


def together(one, other):
    """Two judgements of one moment. Different known answers cancel for good."""
    pairs = list(zip(one[0], other[0]))
    if "disagreement" in (one[1], other[1]) or any(a != b and "unknown" not in (a, b) for a, b in pairs):
        return UNCLEAR, "disagreement"
    return tuple(b if a == "unknown" else a for a, b in pairs), max(one[1], other[1])


def newest(found, day):
    """The date, answers and trouble of the newest judgement, understood or not."""
    top = max(found, key=lambda f: f[0])[:2]
    start = f"{day}T00:00:00Z"
    if any(f[0] == NEVER for f in found) and top[0] < datetime.fromisoformat(start):
        top = datetime.fromisoformat(start), start
    return top[1], *reduce(together, (f[2:] for f in found if f[0] in (top[0], NEVER)))


def settle(seen, shown, lost):
    """The newest judgement ever seen stays. It counts only while it is shown."""
    ahead = seen and shown and datetime.fromisoformat(shown[0]) - datetime.fromisoformat(seen[0])
    if not seen or ahead and ahead > timedelta():
        date, answers, wrong = shown
    elif shown and not ahead:
        date = seen[0]
        answers, wrong = together((seen[1], seen[2] if seen[2] == "disagreement" else ""), shown[1:])
    else:
        date, answers, wrong = seen[0], seen[1], seen[2] or ("older" if shown else lost)
    code, wrong = letter(answers, wrong)
    return "R" if lost == "rejected" else code, date, answers, wrong


def remembered(folder):
    """The date, answers and trouble of every hole in the last evidence."""
    with open(os.path.join(folder, "risk-evidence.tsv"), encoding="utf-8") as f:
        lines = (line.rstrip("\n").split("\t") for line in f)
        return {p[0]: (p[2], (p[3], p[4]), p[5].strip("-")) for p in lines if len(p) == 6}


def risk(archive, edition, last):
    day = os.path.basename(archive)[:10]
    end = datetime.fromisoformat(day).replace(tzinfo=timezone.utc) + timedelta(days=1)
    shown, lost, years, updated = {}, {}, Counter(), NEVER
    with zipfile.ZipFile(archive) as outer, outer.open("cves.zip") as f, zipfile.ZipFile(f) as records:
        for item in sorted(records.infolist(), key=lambda i: i.header_offset):
            name = item.filename
            m = re.fullmatch(r"cves/(\d{4})/(\d+)xxx/(CVE-(\d{4})-(\d{4,19}))\.json", name, re.A)
            if not m:
                if re.fullmatch(r"cves/((\d{4}/)?(\d+xxx/)?|delta\.json|deltaLog\.json)", name, re.A):
                    continue
                sys.exit(f"something unexpected in the archive: {name!r}")
            cve = m[3]
            if m[1] != m[4] or int(m[2]) != int(m[5]) // 1000:
                sys.exit(f"{cve} is in the wrong place")
            record = json.loads(records.read(item), object_pairs_hook=Named)
            meta, containers = record.get("cveMetadata"), record.get("containers")
            if meta.get("cveId") != cve or meta.get("state") not in ("PUBLISHED", "REJECTED"):
                sys.exit(f"{cve} does not say what it is")
            years[m[1]] += 1
            updated = max(updated, moment(meta.get("dateUpdated"), end))
            lost[cve] = "vanished" if meta.get("state") == "PUBLISHED" else "rejected"
            if lost[cve] == "rejected":
                continue
            found = [j for c in containers.get("adp") or [] for j in judgements(cve, c, end)]
            if found:
                shown[cve] = newest(found, day)

    seen = {} if last == "-first" else remembered(last)
    rows = {c: settle(seen.get(c), shown.get(c), lost.get(c, "missing")) for c in sorted(seen.keys() | shown.keys())}
    rejected = list(lost.values()).count("rejected")
    judged = [c for c in rows if rows[c][0] != "R"]

    with open(archive, "rb") as f:
        digest = "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()
    with gzip.open(os.path.join(edition, "risk.tsv.gz")) as f:
        published = f.read().decode().split("\n")
    with open(os.path.join(edition, "risk-evidence.tsv"), "rb") as f:
        evidence = f.read().decode().split("\n")

    top = ["source\t" + day, "digest\t" + digest, f"count\t{len(judged)}"]
    mine = ["format\trisk-list-1"] + top + [f"{cve}\t{rows[cve][0]}" for cve in judged] + [""]
    proof = ["format\trisk-evidence-1"] + top
    proof += [f"records\t{year}\t{years[year]}" for year in sorted(years)] + [f"rejected\t{rejected}"]
    proof += ["\t".join((cve, code, date, *answers, wrong or "-")) for cve, (code, date, answers, wrong) in rows.items()] + [""]
    # Not compared: the notice and the program's own mark. The latest change is
    # written with other digits.
    wrong = differences(published, mine, 4, 5, "list") + differences(evidence, proof, 4, 7, "evidence")
    if not evidence[6].startswith("updated\t") or datetime.fromisoformat(evidence[6][8:]) != updated:
        wrong.append("the latest change")
    tally = Counter(row[0] for row in rows.values())
    print(f"counted again: published {years.total() - rejected}, rejected {rejected}, judged {len(judged)}:"
          f" yes {tally['Y']}, no {tally['N']}, incomplete {tally['U']}")
    finish(wrong)


PLACEHOLDER = re.compile(r"0\.0\.1-security(\.\d+)?", re.A)
VERSION_FORM = re.compile(r"(?!unknown$)[0-9A-Za-z][0-9A-Za-z.+_!-]*")
NAME_FORM = re.compile(r"[!-~]+")
PLAIN = re.compile(r"\d{1,18}(\.\d{1,18})*", re.A)
MAX_BYTES, MAX_VERSIONS, MAX_EVENTS = 8 << 20, 5000, 500
BELIEVED, MAX_LESS = 7, 500  # days of silence, and entries for each day
FIELDS = {
    "record": "schema_version id modified published withdrawn aliases related upstream summary details severity affected references credits database_specific",
    "record's own": "iocs malicious-packages-origins",
    "package": "package ranges versions severity database_specific",
    "package's own": "source cwes indicators iocs ghsa",
    "name": "name ecosystem purl",
    "range": "type events",
}
# What a source says is a set of texts, or one of these words if it says nothing.
UNKNOWN, WITHDRAWN, HARMLESS = "unknown", "-", "(placeholder)"


def only(value, kind):
    return set(value) <= set(FIELDS[kind].split())


def canonical(eco, name):
    """Names as the registry compares them, PyPI's by PEP 503."""
    if not isinstance(name, str) or not NAME_FORM.fullmatch(name):
        sys.exit(f"a package cannot be called {name!r}")
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def key(version):
    """A plain version as numbers without zeros at the end, or None."""
    if not PLAIN.fullmatch(version):
        return None
    numbers = [int(n) for n in version.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def ends(text):
    """Both ends of a span as comparable pairs, or None if no plain
    numbers prove them. The second number says whether the end is included."""
    low, high = ((), -1), None
    for bound in text.split(","):
        number = key(bound.lstrip("<>="))
        if number is None:
            return None
        if bound[0] == ">":
            low = number, 0
        else:
            high = number, int(bound.startswith("<="))
    return low, high


def span_texts(events):
    """The spans of one range, or None if they could mean something else."""
    pairs = [next(iter(e.items())) if isinstance(e, dict) and len(e) == 1 and not e.twice else ("", "") for e in events]
    if not pairs or any(not isinstance(v, str) or not VERSION_FORM.fullmatch(v) for _, v in pairs):
        return None
    if len(pairs) == 1 and pairs[0][0] == "introduced":
        return {"*"} if pairs[0][1] == "0" else {">=" + pairs[0][1]}
    if len(pairs) % 2 or any(a != "introduced" or b not in ("fixed", "last_affected") for (a, _), (b, _) in zip(pairs[::2], pairs[1::2])):
        return None
    spans = []
    for (_, low), (how, high) in zip(pairs[::2], pairs[1::2]):
        text = ("" if low == "0" else f">={low},") + ("<" if how == "fixed" else "<=") + high
        reach = ends(text)
        if reach is None or low != "0" and not reach[0] < reach[1]:
            return None
        spans.append((reach, text))
    spans.sort(key=lambda s: (s[0][0][0], s[0][1]))
    for (one, _), (other, _) in zip(spans, spans[1:]):
        if one[1] != other[1] and one[1] > (other[0][0], 0):
            return None
    return {text for _, text in spans}


def meant(affected, range_type):
    """The versions a record means and, if they are not known, why."""
    versions, ranges = ([] if affected.get(k) is None else affected.get(k) for k in ("versions", "ranges"))
    objects = [r for r in ranges if isinstance(r, dict) and not r.twice] if isinstance(ranges, list) else []
    if not only(affected, "package") or not all(only(r, "range") for r in objects):
        return UNKNOWN, "part"
    unread = UNKNOWN, "form"
    if not isinstance(versions, list) or not isinstance(ranges, list) or len(objects) < len(ranges) or len(versions) > MAX_VERSIONS:
        return unread
    if not all(isinstance(v, str) and VERSION_FORM.fullmatch(v) for v in versions):
        return unread
    said, events = set(versions), 0
    for r in ranges:
        if r.get("type") != range_type or not isinstance(r.get("events"), list):
            return unread
        events += len(r["events"])
        spans = span_texts(r["events"]) if events <= MAX_EVENTS else None
        if spans is None:
            return unread
        said |= spans
    return (said, "") if said else unread


def malware_record(eco, name, data, end):
    if len(data) > MAX_BYTES:
        sys.exit(f"{name} is too big")
    record = json.loads(data, object_pairs_hook=Named)
    date, back = (re.sub(r"(\.\d{6})\d{1,3}", r"\1", str(record.get(k)), flags=re.A) for k in ("modified", "withdrawn"))
    at, affected = moment(date, end), record.get("affected")
    if record.get("id") != name or at == NEVER or not isinstance(affected, list) or len(affected) != 1:
        sys.exit(f"{name} does not say what it is")
    affected = affected[0]
    package = affected.get("package")
    if package.get("ecosystem") != eco:
        sys.exit(f"{name} is about another registry")
    if "withdrawn" in record:
        if moment(back, end) == NEVER:
            sys.exit(f"{name} was withdrawn at no time")
        said, why = WITHDRAWN, ""
    else:
        said, why = meant(affected, "SEMVER" if eco == "npm" else "ECOSYSTEM")
        own = record.get("database_specific"), affected.get("database_specific")
        for extra in own:
            if extra is not None:
                extra.get("")
        if not only(record, "record") or not only(package, "name") or not only(own[0] or (), "record's own") or not only(own[1] or (), "package's own"):
            said, why = UNKNOWN, "part"
    return at, date, canonical(eco, package.get("name")), said, why


def words(said):
    return said if isinstance(said, str) else " ".join(sorted(said))


def says(row):
    """What a row accuses, as a set of parts."""
    return row[2] if row and isinstance(row[2], set) else set()


def follow(before, shown, day):
    """What is known of a row that was known before. A silent source is believed
    for some days, but the newest date counts at once."""
    there = shown and (shown[0] == "-" or datetime.fromisoformat(shown[0]) >= datetime.fromisoformat(before[0]))
    if there and not (says(before) and (shown[3] == "form" or shown[2] == HARMLESS)):
        both = shown[0] == "-" and "*" in says(shown)
        return (*shown[:2], says(before) | {"*"} if both else shown[2], shown[3])
    if there:
        before = shown[0], *before[1:]
    since = before[3] if before[3][:1].isdigit() else day
    if datetime.fromisoformat(day) - datetime.fromisoformat(since) < timedelta(days=BELIEVED):
        return (*before[:3], since)
    if there:
        return shown
    return None if before[0] == "-" else (*before[:2], WITHDRAWN, since)


def still_narrow(narrowed, kept, rows):
    """Packages of which Datadog named versions while OpenSSF meant them all,
    until one of them newly says so of the whole package."""
    whole = {n: r for n, r in rows.items() if "*" in says(r)}
    fresh = set()
    for number, (date, name, _, _) in whole.items():
        old = kept.get(number)
        again = old and "*" in says(old) and old[1] == name
        if not again and (not old or date == "-" or datetime.fromisoformat(date) > datetime.fromisoformat(old[0])):
            fresh.add(name)
    limited = {r[1] for r in rows.values() if r[0] == "-" and says(r) and "*" not in says(r)}
    return narrowed - fresh | {r[1] for r in whole.values() if r[0] != "-"} & limited


def entries(rows, narrowed):
    """What is published of each package, as sets of parts."""
    about, lines = {}, {}
    for row in rows.values():
        about.setdefault(row[1], []).append(row)
    for name, mine in about.items():
        ours = set().union(*(says(r) for r in mine if r[0] != "-"))
        theirs = [says(r) for r in mine if r[0] == "-" and says(r)]
        if "*" in ours and name not in narrowed:
            lines[name] = {"*"}
            continue
        unsure = any(r[2] == UNKNOWN for r in mine) or any("*" in t for t in theirs) or "*" in ours and all("*" in t for t in theirs)
        said = ours.union(*theirs) - {"*"} | ({"?"} if unsure else set())
        if said:
            lines[name] = said
    return lines


def lost(before, after):
    """How many entries of one edition say something that the other does not."""
    return sum(after.get(n) != {"*"} and bool(said - {"?"} - after.get(n, set())) for n, said in before.items())


def malware(archive, edition, last, eco):
    """OpenSSF's records and Datadog's names, joined by the rules of DESIGN.md."""
    day = os.path.basename(archive)[:10]
    end = datetime.fromisoformat(day).replace(tzinfo=timezone.utc) + timedelta(days=1)

    def clean(said):
        if eco == "npm" and isinstance(said, set):
            return {v for v in said if not PLACEHOLDER.fullmatch(v)} or HARMLESS
        return said

    # A row is a date, a package, what is said of it, and what is wrong with that.
    kept, since, before, narrowed = {}, day, day, set()
    with open(archive[: -len(".zip")] + "_datadog.json", "rb") as f:
        manifest = f.read()
    digests = ["sha256:" + hashlib.sha256(manifest).hexdigest()]
    with open(archive, "rb") as f:
        digests.insert(0, "sha256:" + hashlib.file_digest(f, "sha256").hexdigest())
    list_name = f"malware-{eco.lower()}"
    if last != "-first":
        with open(os.path.join(last, f"{list_name}-evidence.tsv"), encoding="utf-8") as f:
            for parts in (line.rstrip("\n").split("\t") for line in f):
                if parts[0] == "datadog" and parts[1] == digests[1]:
                    since = parts[2]
                elif parts[0] == "source":
                    before = parts[1]
                elif parts[0] == "narrowed":
                    narrowed.add(parts[1])
                elif len(parts) == 6:
                    number, _, date, name, says, why = parts
                    kept[number] = date, name, says if says in (UNKNOWN, WITHDRAWN, HARMLESS) else set(says.split(" ")), why.strip("-")

    rows, updated = {}, NEVER
    with zipfile.ZipFile(archive) as records:
        for item in records.infolist():
            if re.fullmatch(r"[A-LN-Z][A-Za-z0-9._:-]*\.json", item.filename):
                continue
            m = re.fullmatch(r"(MAL-\d{4}-\d+)\.json", item.filename, re.A)
            if not m or m[1] in rows:
                sys.exit(f"something unexpected in the archive: {item.filename!r}")
            at, date, name, said, why = malware_record(eco, m[1], records.read(item), end)
            updated = max(updated, at)
            rows[m[1]] = date, name, clean(said), why
    named = json.loads(manifest, object_pairs_hook=Named)
    named.get("")
    for spelling, versions in named.items():
        said, name, why = UNKNOWN, canonical(eco, spelling), "form"
        if versions is None:
            said, why = {"*"}, ""
        elif isinstance(versions, list) and 0 < len(versions) <= MAX_VERSIONS and all(isinstance(v, str) and VERSION_FORM.fullmatch(v) for v in versions):
            said, why = clean(set(versions)), ""
        if said != HARMLESS:
            rows["datadog:" + spelling] = "-", name, said, why
    was = entries(kept, narrowed)
    for number, old in kept.items():
        rows[number] = follow(old, rows.get(number), day)
    rows = {n: r for n, r in rows.items() if r}
    narrowed = still_narrow(narrowed, kept, rows)
    now = entries(rows, narrowed)

    lines = [f"{name}\t{words(now[name])}" for name in sorted(now)]
    top = [f"source\t{day}", f"digest\t{digests[0]}", f"datadog\t{digests[1]}\t{since}", f"count\t{len(lines)}"]
    proof = [f"narrowed\t{name}" for name in sorted(narrowed)]
    code = lambda said: "Y" if isinstance(said, set) else "U" if said == UNKNOWN else "R"
    proof += [f"{n}\t{code(said)}\t{date}\t{name}\t{words(said)}\t{why or '-'}" for n, (date, name, said, why) in sorted(rows.items())]
    with gzip.open(os.path.join(edition, f"{list_name}.tsv.gz")) as f:
        published = f.read().decode().split("\n")
    with open(os.path.join(edition, f"{list_name}-evidence.tsv"), "rb") as f:
        evidence = f.read().decode().split("\n")
    wrong = differences(published, [f"format\t{list_name}-list-1"] + top + lines + [""], 5, 6, "list")
    wrong += differences(evidence, [f"format\t{list_name}-evidence-1"] + top + proof + [""], 5, 8, "evidence")
    if not evidence[7].startswith("updated\t") or datetime.fromisoformat(evidence[7][8:]) != updated:
        wrong.append("the latest change")
    print(f"counted again: records {sum(n.startswith('MAL-') for n in rows)}, Datadog's names {len(named)}, packages {len(lines)}")
    finish(wrong)
    if last != "-first":
        quiet = sum(r[3][:1].isdigit() and not (n in kept and kept[n][3][:1].isdigit()) for n, r in rows.items())
        less, days = lost(was, now), min((datetime.fromisoformat(day) - datetime.fromisoformat(before)).days, BELIEVED)
        print(f"since the last edition: {lost(now, was)} say more, {less} say less, {quiet} rows newly silent")
        if less > MAX_LESS * days:
            sys.exit("too many say less")


def differences(theirs, mine, start, stop, what):
    """Compare all lines but those from start to stop."""
    theirs = theirs[:start] + theirs[stop:]
    return [] if theirs == mine else [f"{len(set(theirs) ^ set(mine))} lines of the {what}"]


def finish(wrong):
    if wrong:
        sys.exit("the second count disagrees about " + ", ".join(wrong))


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}$", re.A)
GHSA_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$", re.A)
SHA256_RE = re.compile(r"sha256:([0-9a-f]{64})$", re.A)
DAY_RE = re.compile(r"\d{4}-\d\d-\d\d$", re.A)
PLAIN_VER = re.compile(r"\d+(?:\.\d+)*$", re.A)
NAMED_VER = re.compile(r"\d[0-9A-Za-z.+_-]*$", re.A)
PUB_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$", re.A)
LINK_NEXT = re.compile(r'<([^>]+)>\s*;\s*[^,]*\brel="?next"?', re.I)
MM_BRANCH_RE = re.compile(r"^(\d+)\.(\d+)\.[xX]\s*<=\s*(\d+)\.(\d+)\.(\d+)$", re.A)
MM_ID_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,95}$", re.A)
GH_REPO_ID_PREFIX_RE = re.compile(r"^https://api\.github\.com/repositories/\d+/security-advisories\?", re.A)
GO_MAJOR_RE = re.compile(r"/v([2-9]|[1-9]\d+)$", re.A)
DASH_RANGE_RE = re.compile(r"^(\S+)\s+-\s+(\S+)$")
TWO_BOUND_RE = re.compile(r"^(>=|<=|>|<)\s*(\S+)\s+(>=|<=|>|<)\s*(\S+)$")
CLAUSE_RE = re.compile(r"^(>=|<=|>|<|=)?\s*(\S+)$")
TEST_VER = {
    "pep440": re.compile(r"^(\d+(?:\.\d+)*)(?:[-.]?(?:alpha|beta|nightly|dev|pre|rc|a|b)\d*)+$", re.I | re.A),
    "semver": re.compile(r"^(\d+(?:\.\d+)*)(?:(?:[-.]?(?:alpha|beta|milestone|nightly|pre|dev|rc|ea|m|ci)(?:\.?\d+)?)+|(?:-(?:0\.)?\d{14}-[0-9a-f]{12}))$", re.I | re.A),
    "numeric": re.compile(r"^(\d+(?:\.\d+)*)-(?:alpha|beta|nightly|pre|dev|rc)(?:[._]?\d+)?$", re.I | re.A),
}
OMIT_ORDER = ("no-finished-version", "other-edition", "only-windows", "not-the-app", "rejected", "other-number", "corrected")
MAX_PAGES, MAX_ANSWER_BYTES, UTF8 = 100, 64 << 20, lambda s: s.encode("utf-8")


class _PartAway(Exception):
    pass


def _req(cond):
    if not cond:
        raise _PartAway()


def _take(answers, used, q):
    _req(q in answers and q not in used)
    used.add(q)
    return answers[q]


def parse_pub_time(text):
    if not isinstance(text, str):
        return None
    s = text.strip()
    try:
        if DAY_RE.fullmatch(s):
            return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        m = PUB_TIME.fullmatch(s)
        return datetime.fromisoformat(m[1] + (f".{m[2][:6]}" if m[2] else "") + (m[3] or "Z")).astimezone(timezone.utc) if m else None
    except ValueError:
        return None


def parse_cal_day(text, max_day):
    if not isinstance(text, str):
        return None
    s = text.strip()
    d = s.split("T", 1)[0] if "T" in s else s
    if not DAY_RE.fullmatch(d) or d.startswith("0000-"):
        return None
    try:
        datetime.strptime(d, "%Y-%m-%d")
    except ValueError:
        return None
    return d if d <= max_day else None


def _ver_order(v):
    return key(v), UTF8(v)


def go_major_bounds(name):
    m = GO_MAJOR_RE.search(name)
    return (f"{m[1]}.0.0", f"{int(m[1]) + 1}.0.0") if m else None


def join_doubt(a, b):
    if not a or not b:
        return a or b
    if a == "U!" or b == "U!":
        return "U!"
    if a == "U" or b == "U":
        return "U"
    return a if _ver_order(a[2:]) >= _ver_order(b[2:]) else b


def min_day(a, b):
    return a if (a and (not b or a <= b)) else b


def parse_doubt_token(tok, max_day):
    if "@" not in tok:
        sys.exit(f"doubt token missing publication day: {tok!r}")
    head, suffix = tok.split("@", 1)
    if head not in ("U", "U!") and not (head.startswith("U<") and PLAIN_VER.fullmatch(head[2:])):
        sys.exit(f"bad doubt token: {tok!r}")
    if suffix == "-":
        return head, None
    d = parse_cal_day(suffix, max_day)
    if d is None:
        sys.exit(f"bad publication day in doubt token: {tok!r}")
    return head, d


def parse_corr_val(val):
    tokens = val.split()
    vs, doubt = set(), None
    for tok in tokens:
        if "@" in tok:
            sys.exit(f"correction must be undated: {val!r}")
        if tok in ("U", "U!") or tok.startswith("U<"):
            if doubt is not None or (tok not in ("U", "U!") and not PLAIN_VER.fullmatch(tok[2:])):
                sys.exit(f"bad doubt in correction: {val!r}")
            doubt = tok
        else:
            vs.add(tok)
    if not vs and doubt is None:
        sys.exit(f"empty correction: {val!r}")
    return vs, doubt


def _docker_inputs(list_name, archive, last, apps_path, corrs_path):
    day = os.path.basename(archive)[:10]
    if not DAY_RE.fullmatch(day):
        sys.exit(f"bad archive day: {day!r}")
    base = os.path.dirname(os.path.abspath(__file__))
    with open(apps_path or os.path.join(base, "docker_apps.json"), encoding="utf-8") as f:
        apps = json.load(f)
    corrs, seen_corrs, cpath = {}, set(), corrs_path or os.path.join(base, "corrections.tsv")
    if os.path.exists(cpath):
        with open(cpath, encoding="utf-8") as f:
            for line in (r.rstrip("\n") for r in f):
                if line and not line.startswith("#"):
                    p = line.split("\t")
                    if len(p) != 7 or not p[6]:
                        sys.exit(f"bad corrections.tsv line: {line!r}")
                    if (p[0], p[1]) in seen_corrs:
                        sys.exit(f"duplicate corrections.tsv ID: {p[0]} {p[1]!r}")
                    seen_corrs.add((p[0], p[1]))
                    if p[0] == list_name:
                        corrs[p[1]] = (p[2], p[6])
    prev_parts, prev_rows = {}, []
    if last != "-first":
        with open(os.path.join(last, f"{list_name}-evidence.tsv"), encoding="utf-8") as f:
            _, prev_parts, _, prev_rows = parse_header_and_rows(f.read().split("\n"), "evidence")
    return day, apps, corrs, prev_parts, prev_rows


def parse_ver(text, scheme):
    if not isinstance(text, str) or not text:
        return "bad", None
    v = text[1:] if text.startswith("v") and len(text) > 1 and text[1].isdigit() else text
    v = v[:-13] if v.endswith("+incompatible") else v
    if PLAIN_VER.fullmatch(v):
        return "plain", v
    m = TEST_VER[scheme].fullmatch(v)
    return ("test", m[1]) if m else ("named", v) if NAMED_VER.fullmatch(v) else ("bad", None)


def make_range(low_op, low_v, high_op, high_v, scheme):
    had_test = False
    if low_op is not None:
        k, val = parse_ver(low_v, scheme)
        if k not in ("plain", "test"):
            return "bad", None
        if low_op == ">=" and k == "plain" and val == "0":
            low_op, low_v = None, None
        else:
            low_op, low_v, had_test = (">=", val, True) if k == "test" else (low_op, val, had_test)
    k, val = parse_ver(high_v, scheme)
    if k not in ("plain", "test"):
        return "bad", None
    high_op, high_v, had_test = ("<", val, True) if k == "test" else (high_op, val, had_test)
    hk = key(high_v)
    empty = (high_op == "<" and hk == ()) if low_op is None else (key(low_v) > hk if (low_op == ">=" and high_op == "<=") else key(low_v) >= hk)
    if empty:
        return ("empty-test" if had_test else "bad"), None
    if low_op == ">=" and high_op == "<=" and key(low_v) == hk:
        return "ok", high_v
    return "ok", (f"{high_op}{high_v}" if low_op is None else f"{low_op}{low_v},{high_op}{high_v}")


def spec_intervals(specs):
    intervals, named = [], set()
    for tok in specs:
        if "," in tok or tok[0] in "<>":
            lo, hi = (0, (), 0), None
            for p in tok.split(","):
                if p.startswith(">="): lo = (1, key(p[2:]), 0)
                elif p.startswith(">"): lo = (1, key(p[1:]), 1)
                elif p.startswith("<="): hi = (1, key(p[2:]), 0)
                elif p.startswith("<"): hi = (1, key(p[1:]), -1)
            intervals.append((lo, hi))
        elif PLAIN_VER.fullmatch(tok):
            pt = (1, key(tok), 0)
            intervals.append((pt, pt))
        else:
            named.add(tok)
    merged = []
    for lo, hi in sorted(intervals):
        if merged and (merged[-1][1] >= lo or (merged[-1][1][0] == lo[0] == 1 and merged[-1][1][1] == lo[1] and merged[-1][1][2] + 1 == lo[2])):
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return merged, named


def covers(new_specs, old_specs):
    (ni, nn), (oi, on) = spec_intervals(new_specs), spec_intervals(old_specs)
    return on <= nn and all(any(nl <= ol and oh <= nh for nl, nh in ni) for ol, oh in oi)


def read_docker_archive(archive, valid_parts, day):
    with open(archive, "rb") as f:
        digest = "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()
    raw_parts, seen = {p: [] for p in valid_parts}, set()
    with zipfile.ZipFile(archive) as zf:
        for item in zf.infolist():
            m = re.fullmatch(r"([a-z0-9-]+)/(\d{4,})\.json", item.filename, re.A)
            if item.filename in seen or not m or int(m[2]) < 1 or m[1] not in raw_parts:
                sys.exit(f"unexpected or duplicate file in archive: {item.filename!r}")
            seen.add(item.filename)
            raw_parts[m[1]].append(zf.read(item))
    parts = {}
    for part, blobs in raw_parts.items():
        by_asked = {}
        try:
            _req(bool(blobs))
            for blob in blobs:
                _req(len(blob) <= MAX_ANSWER_BYTES)
                obj = json.loads(blob, object_pairs_hook=Named)
                _req(isinstance(obj, dict) and not obj.twice and obj.get("day") == day)
                asked, body = obj.get("asked"), obj.get("body")
                _req(isinstance(asked, str) and asked not in by_asked)
                by_asked[asked] = {"link": obj.get("link") or "", "digest": obj.get("digest") or "", "body": json.loads(body, object_pairs_hook=Named) if isinstance(body, str) else body}
            parts[part] = by_asked
        except (ValueError, _PartAway):
            parts[part] = None
    return digest, parts


def parse_header_and_rows(lines, kind):
    meta, parts, aways, rows, in_rows = {}, {}, {}, [], False
    for line in (lines[:-1] if lines and lines[-1] == "" else lines):
        if not in_rows:
            f = line.split("\t")
            if f[0] in ("format", "source", "digest", "count", "notice", "rules"):
                meta[f[0]], in_rows = (f[1] if len(f) > 1 else ""), (f[0] == "notice" and kind == "list")
                continue
            if f[0] == "part": parts[f[1]] = tuple(f[2:]); continue
            if f[0] == "away": aways[f[1]] = f[2]; continue
            in_rows = True
        rows.append(line.split("\t"))
    return meta, parts, aways, rows


def diff_docker(pub_path, ev_path, exp_fmt, day, digest, exp_parts, exp_aways, exp_pub, exp_ev, row_app, ignore_u_word=False):
    with gzip.open(pub_path) as f: pub_lines = f.read().decode("utf-8").split("\n")
    with open(ev_path, encoding="utf-8") as f: ev_lines = f.read().split("\n")
    diffs, per_app = [], {}
    for label, lines, fmt, want_aways, want_rows in (("list", pub_lines, f"{exp_fmt}-list-1", None, exp_pub), ("evidence", ev_lines, f"{exp_fmt}-evidence-1", exp_aways, exp_ev)):
        meta, got_parts, got_aways, got_rows = parse_header_and_rows(lines, label)
        for k, v in (("format", fmt), ("source", day), ("digest", digest), ("count", str(len(exp_pub)))):
            if meta.get(k) != v: diffs.append(f"{label} {k}: got {meta.get(k)!r}, expected {v!r}")
        for name in sorted(set(got_parts) | set(exp_parts)):
            if got_parts.get(name) != exp_parts.get(name): per_app.setdefault(name, []).append(f"{label} part: got {got_parts.get(name)}, expected {exp_parts.get(name)}")
        if want_aways is not None:
            for name in sorted(set(got_aways) | set(want_aways)):
                if got_aways.get(name) != want_aways.get(name): per_app.setdefault(name, []).append(f"away: got {got_aways.get(name)!r}, expected {want_aways.get(name)!r}")
        got_map, exp_map = {r[0]: tuple(r) for r in got_rows if r}, {r[0]: tuple(r) for r in want_rows}
        if len(got_map) != len(got_rows): diffs.append(f"{label} has duplicate keys")
        if [r[0] for r in got_rows] != sorted([r[0] for r in got_rows], key=UTF8): diffs.append(f"{label} rows not sorted by UTF-8 bytes")
        for key_id in sorted(set(got_map) | set(exp_map)):
            g, e = got_map.get(key_id), exp_map.get(key_id)
            if g == e or (ignore_u_word and label == "evidence" and g and e and len(g) == len(e) == 6 and g[1] == e[1] == "U" and g[:5] == e[:5] and (g[5] == "kept") == (e[5] == "kept") and (g[5] == "changed") == (e[5] == "changed")):
                continue
            per_app.setdefault(row_app(key_id, g, e), []).append(f"{label} {key_id}: got {g}, expected {e}")
    if diffs or per_app:
        short = lambda s: s if len(s) <= 200 else s[:197] + "..."
        out = [short(d) for d in diffs] + [f"[{a}] {len(ms)} diff(s): {'; '.join(short(m) for m in ms[:3])}" + (f" (+{len(ms) - 3} more)" if len(ms) > 3 else "") for a, ms in sorted(per_app.items())]
        sys.exit("docker recount disagrees:\n" + "\n".join(out))


# --- docker-vulns ---

def cpe_matches_any(configs, cpes):
    prefixes = tuple(c + ":" for c in cpes)
    return any(isinstance(m, dict) and isinstance(m.get("criteria"), str) and m["criteria"].startswith(prefixes) for cfg in (configs or []) if isinstance(cfg, dict) for node in (cfg.get("nodes") or []) if isinstance(node, dict) for m in (node.get("cpeMatch") or []))


def walk_kev(answers):
    try:
        q = "GET https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
        _req(answers and set(answers) == {q} and isinstance(answers[q]["body"], dict))
        count, vulns = answers[q]["body"].get("count"), answers[q]["body"].get("vulnerabilities")
        _req(type(count) is int and count > 0 and isinstance(vulns, list) and len(vulns) == count)
        ids = set()
        for v in vulns:
            cid = v.get("cveID") if isinstance(v, dict) else None
            _req(isinstance(cid, str) and CVE_RE.fullmatch(cid) and cid not in ids)
            ids.add(cid)
        return ids
    except _PartAway:
        return None


def walk_vulns_app(app, answers, day):
    try:
        _req(bool(answers))
        used, osv_recs, nvd_recs, maker_recs = set(), [], [], []
        for pkg in app.get("osv") or []:
            eco, name = pkg["ecosystem"], pkg["name"]
            want = canonical(eco, name) if eco == "PyPI" else name
            base = f'POST https://api.osv.dev/v1/query {{"package":{{"ecosystem":{json.dumps(eco)},"name":{json.dumps(name)}}}}}'
            tok, seen_tok, seen_ids, count = None, set(), set(), 0
            for _ in range(MAX_PAGES):
                body = _take(answers, used, base if tok is None else base[:-1] + f',"page_token":{json.dumps(tok)}}}')["body"]
                _req(isinstance(body, dict))
                vulns, nxt = body.get("vulns"), body.get("next_page_token")
                _req((vulns or nxt) and (vulns is None or isinstance(vulns, list)))
                for rec in vulns or []:
                    _req(isinstance(rec, dict))
                    rid, mod = rec.get("id"), rec.get("modified")
                    _req(isinstance(rid, str) and rid and rid not in seen_ids and isinstance(mod, str) and mod)
                    seen_ids.add(rid)
                    _req(any(isinstance(a, dict) and isinstance(a.get("package"), dict) and a["package"].get("ecosystem") == eco and isinstance(a["package"].get("name"), str) and (canonical(eco, a["package"]["name"]) if eco == "PyPI" else a["package"]["name"]) == want for a in (rec.get("affected") or [])))
                    osv_recs.append((eco, want, pkg.get("before"), rec)); count += 1
                if not nxt: break
                _req(isinstance(nxt, str) and nxt not in seen_tok)
                seen_tok.add(nxt); tok = nxt
            else:
                raise _PartAway()
            _req(count > 0)

        min_ts = datetime.fromisoformat(day).replace(tzinfo=timezone.utc) - timedelta(days=1)
        for cpe in ([app["nvd_cpe"]] if app.get("nvd_cpe") else []) + list(app.get("nvd_extra_cpes") or []):
            start, total, seen_cves = 0, None, set()
            for _ in range(MAX_PAGES):
                body = _take(answers, used, f"GET https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex={start}&virtualMatchString={cpe}")["body"]
                _req(isinstance(body, dict))
                si, tr, ts, vulns = body.get("startIndex"), body.get("totalResults"), parse_pub_time(body.get("timestamp")), body.get("vulnerabilities")
                _req(type(si) is int and si == start and type(tr) is int and tr > 0 and (total is None or tr == total) and ts is not None and ts >= min_ts and isinstance(vulns, list) and bool(vulns))
                total = tr
                for item in vulns:
                    cve = item.get("cve") if isinstance(item, dict) else None
                    cid = cve.get("id") if isinstance(cve, dict) else None
                    _req(isinstance(cid, str) and CVE_RE.fullmatch(cid) and cid not in seen_cves and (not cve.get("configurations") or cpe_matches_any(cve["configurations"], [cpe])))
                    seen_cves.add(cid); nvd_recs.append(cve)
                start += len(vulns)
                _req(start <= total)
                if start == total: break
            else:
                raise _PartAway()
            _req(start == total)

        for maker in app.get("makers") or []:
            _req(isinstance(maker, str) and bool(maker))
            if maker == "mattermost":
                body = _take(answers, used, "GET https://securityupdates.mattermost.com/security_updates.json")["body"]
                _req(isinstance(body, list) and bool(body))
                for rec in body:
                    _req(isinstance(rec, dict))
                    if rec.get("issue_id") == "Issue Identifier" and rec.get("platform") == "Issue Platform":
                        continue
                    raw_iid, raw_cve = rec.get("issue_id"), rec.get("cve_id")
                    _req(isinstance(raw_iid, str) and bool(raw_iid.strip()) and (raw_cve is None or isinstance(raw_cve, str)))
                    parts = raw_iid.strip().split(",")
                    primary = parts[0].strip()
                    _req(bool(primary))
                    cves = set()
                    if isinstance(raw_cve, str):
                        c = raw_cve.strip()
                        if c and c.lower() != "n/a":
                            _req(bool(CVE_RE.fullmatch(c)))
                            cves.add(c)
                    for extra in parts[1:]:
                        e = extra.strip()
                        if CVE_RE.fullmatch(e):
                            cves.add(e)
                    if primary.upper() == "N/A":
                        plat, fdt = rec.get("platform"), rec.get("fix_release_date")
                        _req(isinstance(plat, str) and isinstance(fdt, str))
                        pn, fdt = re.sub(r"\s+", "", plat), fdt.strip()
                        _req(bool(pn) and bool(fdt))
                        primary = f"NA-{pn}-{fdt}"
                    _req(bool(MM_ID_RE.fullmatch(primary)))
                    if CVE_RE.fullmatch(primary):
                        cves.add(primary)
                    _req(len(cves) <= 1)
                    maker_recs.append(("mattermost", rec, sorted(cves), primary))
            else:
                _req(maker.count("/") == 1 and all(maker.split("/")))
                prefix = f"https://api.github.com/repos/{maker}/security-advisories?"
                url, repo_id_prefix, seen_ghsas = prefix + "per_page=100&state=published", None, set()
                for _ in range(MAX_PAGES):
                    ans = _take(answers, used, "GET " + url)
                    body = ans["body"]
                    _req(isinstance(body, list) and 1 <= len(body) <= 100)
                    for rec in body:
                        _req(isinstance(rec, dict) and rec.get("state") == "published")
                        ghsa, raw_cve = rec.get("ghsa_id"), rec.get("cve_id")
                        _req(isinstance(ghsa, str) and bool(GHSA_RE.fullmatch(ghsa)) and ghsa not in seen_ghsas)
                        seen_ghsas.add(ghsa)
                        _req(raw_cve is None or isinstance(raw_cve, str))
                        cves = []
                        if isinstance(raw_cve, str) and raw_cve.strip():
                            c = raw_cve.strip()
                            _req(bool(CVE_RE.fullmatch(c)))
                            cves.append(c)
                        maker_recs.append(("github", rec, cves, ghsa))
                    m = LINK_NEXT.search(ans["link"] or "")
                    if not m: break
                    nxt = m[1]
                    if not nxt.startswith(prefix):
                        if repo_id_prefix is None:
                            rm = GH_REPO_ID_PREFIX_RE.match(nxt)
                            _req(bool(rm))
                            repo_id_prefix = rm[0]
                        else:
                            _req(nxt.startswith(repo_id_prefix))
                    url = nxt
                else:
                    raise _PartAway()
        _req(used == set(answers))
        return osv_recs, nvd_recs, maker_recs
    except _PartAway:
        return None


def hole_ids_osv(rec):
    raw = [rec["id"]] + [a for a in (rec.get("aliases") or []) if isinstance(a, str)]
    cves, ghsas = sorted({x for x in raw if CVE_RE.fullmatch(x)}), sorted({x for x in raw if x.startswith("GHSA-")})
    return cves or ([ghsas[0]] if ghsas else [min(raw)])


def eval_osv_record(rec, eco, want, scheme, before=None):
    if rec.get("withdrawn"):
        return set(), "", {"rejected"}, False
    major = go_major_bounds(want) if eco == "Go" else None
    has_ceiling = bool(before) or major is not None
    is_rev_ghsa = rec["id"].startswith("GHSA-") and isinstance(rec.get("database_specific"), dict) and rec["database_specific"].get("github_reviewed") is True
    versions, unclear, reasons, has_fixed = set(), "", set(), False
    for aff in rec.get("affected") or []:
        p = aff.get("package") if isinstance(aff, dict) else None
        if not isinstance(p, dict) or p.get("ecosystem") != eco or not isinstance(p.get("name"), str) or (canonical(eco, p["name"]) if eco == "PyPI" else p["name"]) != want:
            continue
        vs, rs = aff.get("versions") or [], aff.get("ranges") or []
        if not isinstance(vs, list) or not isinstance(rs, list):
            unclear = unclear or "form"; continue
        usable = [r for r in rs if isinstance(r, dict) and r.get("type") in ("ECOSYSTEM", "SEMVER")]
        if any(not isinstance(r, dict) or r.get("type") not in ("ECOSYSTEM", "SEMVER", "GIT") for r in rs) or (not vs and not usable):
            unclear = unclear or "form"
        for v in vs:
            k, val = parse_ver(v, scheme)
            if k in ("plain", "named"): versions.add(val)
            elif k == "test": reasons.add("no-finished-version")
            else: unclear = unclear or "form"
        for r in usable:
            ev = r.get("events")
            if not isinstance(ev, list) or not ev: unclear = unclear or "form"; continue
            pairs = [next(iter(e.items())) if isinstance(e, dict) and len(e) == 1 else ("", "") for e in ev]
            if len(pairs) % 2:
                if pairs[-1][0] == "introduced" and major is not None:
                    floor_v, ceil_v = major
                    low_v = pairs[-1][1]
                    k, val = parse_ver(low_v, scheme)
                    if k in ("plain", "test") and key(val) < key(floor_v):
                        low_v = floor_v
                    pairs = pairs[:-1] + [("introduced", low_v), ("fixed", ceil_v)]
                elif pairs[-1][0] == "introduced" and before:
                    pairs = pairs + [("fixed", before)]
                else:
                    unclear = unclear or ("open-ended" if pairs[-1][0] == "introduced" else "form")
                    if pairs[-1][0] == "introduced":
                        pairs = pairs[:-1]
                    else:
                        continue
            for (k1, v1), (k2, v2) in zip(pairs[::2], pairs[1::2]):
                if k1 != "introduced" or k2 not in ("fixed", "last_affected"):
                    unclear = unclear or "form"
                else:
                    if k2 == "fixed" and isinstance(v2, str) and v2.strip():
                        has_fixed = True
                    st, txt = make_range(">=", v1, "<" if k2 == "fixed" else "<=", v2, scheme)
                    if st == "ok": versions.add(txt)
                    elif st == "empty-test": reasons.add("no-finished-version")
                    else: unclear = unclear or "form"
    no_repair = is_rev_ghsa and not has_ceiling and not has_fixed
    return versions, unclear, reasons, no_repair


def eval_nvd_record(cve, app):
    if cve.get("vulnStatus") == "Rejected": return set(), "", {"rejected"}
    cfgs = cve.get("configurations")
    if not cfgs: return set(), "awaiting", set()
    cpes = tuple(([app["nvd_cpe"]] if app.get("nvd_cpe") else []) + list(app.get("nvd_extra_cpes") or []))
    prefixes = tuple(c + ":" for c in cpes)
    ed_ok, ed_other = set(app.get("nvd_editions") or []), set(app.get("nvd_other_editions") or [])
    sw_ok, sw_other = set(app.get("nvd_target_sw") or []), set(app.get("nvd_other_target_sw") or [])
    scheme, versions, unclear, reasons = app["scheme"], set(), "", set()
    for cfg in cfgs:
        if not isinstance(cfg, dict) or not cpe_matches_any([cfg], cpes): continue
        cfg_op, cfg_neg, nodes = cfg.get("operator", "OR"), bool(cfg.get("negate")), cfg.get("nodes") or []
        for idx, node in enumerate(nodes):
            if not isinstance(node, dict): continue
            node_op, node_neg = node.get("operator", "OR"), bool(node.get("negate"))
            for m in node.get("cpeMatch") or []:
                crit = m.get("criteria") if isinstance(m, dict) else ""
                if not isinstance(crit, str) or not crit.startswith(prefixes): continue
                parts = crit.split(":")
                if len(parts) != 13: unclear = unclear or "form"; continue
                p5, p6, p7, p8, p9, p10, p11, p12 = parts[5:13]
                if p9 == "*" and p7 != "-":
                    p9, p7 = p7, "*"
                if not m.get("vulnerable") or p10 in sw_other: reasons.add("not-the-app"); continue
                if p9 in ed_other: reasons.add("other-edition"); continue
                if cfg_op == "AND":
                    other = nodes[1 - idx] if len(nodes) == 2 and not cfg_neg and not node_neg and node_op == "OR" else None
                    oms = other.get("cpeMatch") if isinstance(other, dict) and not other.get("negate") and other.get("operator", "OR") == "OR" else None
                    if not (oms and all(isinstance(o, dict) and not o.get("vulnerable") and isinstance(o.get("criteria"), str) and o["criteria"].startswith("cpe:2.3:o:") for o in oms)):
                        unclear = unclear or "form"; continue
                    if not any(o["criteria"].startswith(("cpe:2.3:o:linux:", "cpe:2.3:o:*:")) for o in oms):
                        if all(o["criteria"].startswith("cpe:2.3:o:microsoft:windows") for o in oms): reasons.add("only-windows")
                        else: unclear = unclear or "form"
                        continue
                elif node_op == "AND" or cfg_neg or node_neg: unclear = unclear or "form"; continue
                if (p9 != "*" and p9 not in ed_ok) or (p10 not in ("*", "-") and p10 not in sw_ok) or any(x not in ("*", "-") for x in (p7, p8, p11, p12)):
                    unclear = unclear or "form"; continue
                si, se, ei, ee = ("versionStartIncluding" in m, "versionStartExcluding" in m, "versionEndIncluding" in m, "versionEndExcluding" in m)
                if p6 not in ("*", "-", "stable"):
                    if not (si or se or ei or ee) and p5 not in ("*", "-") and parse_ver(f"{p5}-{p6}", scheme)[0] == "test": reasons.add("no-finished-version")
                    else: unclear = unclear or "form"
                elif ei or ee:
                    if (si and se) or (ei and ee) or p5 not in ("*", "-"): unclear = unclear or "form"
                    else:
                        st, txt = make_range(">=" if si else (">" if se else None), m.get("versionStartIncluding") if si else m.get("versionStartExcluding"), "<=" if ei else "<", m.get("versionEndIncluding") if ei else m.get("versionEndExcluding"), scheme)
                        if st == "ok": versions.add(txt)
                        elif st == "empty-test": reasons.add("no-finished-version")
                        else: unclear = unclear or "form"
                elif si or se or p5 in ("*", "-"): unclear = unclear or "open-ended"
                else:
                    k, val = parse_ver(p5, scheme)
                    if k == "plain": versions.add(val)
                    elif k == "test": reasons.add("no-finished-version")
                    else: unclear = unclear or "form"
    return versions, unclear, reasons


def parse_github_patches(patched, scheme, license_prefix=False):
    if not isinstance(patched, str) or not patched.strip():
        return False, [], [], "U"
    ok, finished, all_caps = True, [], []
    for piece in re.split(r",|\|\|", patched):
        s = piece.strip()
        if not s:
            ok = False; continue
        if s.startswith(">="):
            s = s[2:].strip()
        if s.endswith("-stable"):
            s = s[:-7]
        if license_prefix:
            if s.startswith(("vx.", "vX.")): s = "0." + s[3:]
            elif s.startswith(("x.", "X.")): s = "0." + s[2:]
        k, val = parse_ver(s, scheme)
        if k not in ("plain", "test"):
            ok = False; continue
        if license_prefix:
            if val.startswith("1."): continue
            if not val.startswith("0."):
                if "." not in val: ok = False; continue
                val = "0." + val
        all_caps.append(val)
        if k == "plain":
            finished.append(val)
    cap_doubt = f"U<{max(all_caps, key=_ver_order)}" if (ok and all_caps) else "U"
    return ok, finished, all_caps, cap_doubt


def parse_mattermost_fix_versions(fv):
    if not isinstance(fv, list) or not fv or not all(isinstance(x, str) for x in fv):
        return "U"
    caps = []
    for idx, elem in enumerate(fv):
        s = elem.strip()
        if idx > 0 and s.startswith("and "):
            s = s[4:].strip()
        for p in s.split(" and "):
            p = p.strip()
            if p.startswith("v"):
                p = p[1:]
            if not PLAIN_VER.fullmatch(p):
                return "U"
            caps.append(p)
    return f"U<{max(caps, key=_ver_order)}" if caps else "U"


def parse_maker_range(text, scheme, patched=None, allow_branch=False, license_prefix=False, is_github=False, major_bounds=None):
    p_ok, p_finished, p_all_caps, p_cap = parse_github_patches(patched, scheme, license_prefix) if is_github else (False, [], [], "U")
    no_patch = not (isinstance(patched, str) and patched.strip())
    if not isinstance(text, str) or not text.strip():
        return set(), p_cap, "form", set()

    def _norm_lic(ver):
        if not license_prefix or not isinstance(ver, str):
            return ver
        k, val = parse_ver(ver, scheme)
        if k in ("plain", "test") and "." in val and not val.startswith(("0.", "1.")):
            s = ver[1:] if ver.startswith("v") and len(ver) > 1 and ver[1].isdigit() else ver
            return "0." + s
        return ver

    raw = text.strip()
    if allow_branch:
        bm = MM_BRANCH_RE.fullmatch(raw)
        if bm:
            if (bm[1], bm[2]) != (bm[3], bm[4]):
                return set(), "U", "form", set()
            st, txt = make_range(">=", f"{bm[1]}.{bm[2]}.0", "<=", f"{bm[3]}.{bm[4]}.{bm[5]}", scheme)
            return ({txt}, None, "", set()) if st == "ok" else (set(), "U", "form", set())
    if is_github:
        dm = DASH_RANGE_RE.fullmatch(raw)
        if dm:
            ak, av = parse_ver(dm[1], scheme)
            bk, bv = parse_ver(dm[2], scheme)
            if ak == "plain" and bk == "plain" and "." in bv and p_ok and len(p_finished) == 1 and len(p_all_caps) == 1:
                b_prefix, b_last = bv.rsplit(".", 1)
                pv = p_finished[0]
                if pv.startswith(b_prefix + "."):
                    p_rest = pv[len(b_prefix) + 1:]
                    if "." not in p_rest and int(p_rest) == int(b_last) + 1:
                        st, txt = make_range(">=", av, "<=", bv, scheme)
                        if st == "ok":
                            return {txt}, None, "", set()
            return set(), p_cap, "form", set()
    arms = [a.strip() for a in raw.split("||")]
    versions, unc_word, reasons, excl_upper = set(), "", set(), None
    for arm in arms:
        if not arm:
            unc_word = unc_word or "form"; continue
        if "," in arm:
            clauses = [c.strip() for c in arm.split(",")]
            ms = [CLAUSE_RE.fullmatch(c) for c in clauses] if len(clauses) == 2 and all(clauses) else [None]
            if any(m is None for m in ms):
                unc_word = unc_word or "form"; continue
            parsed = [(ms[0][1], ms[0][2]), (ms[1][1], ms[1][2])]
        else:
            tm = TWO_BOUND_RE.fullmatch(arm)
            if tm:
                parsed = [(tm[1], tm[2]), (tm[3], tm[4])]
            else:
                m = CLAUSE_RE.fullmatch(arm)
                if m is None:
                    unc_word = unc_word or "form"; continue
                parsed = [(m[1] or "=", m[2])]
        if len(parsed) == 1:
            op, ver = parsed[0][0], _norm_lic(parsed[0][1])
            if op == "=":
                k, val = parse_ver(ver, scheme)
                if k == "plain": versions.add(val)
                elif k == "test": reasons.add("no-finished-version")
                else: unc_word = unc_word or "form"
            elif op in ("<", "<="):
                st, txt = make_range(None, None, op, ver, scheme)
                if st == "ok":
                    versions.add(txt)
                    if op == "<": excl_upper = txt[1:]
                elif st == "empty-test": reasons.add("no-finished-version")
                else: unc_word = unc_word or "form"
            elif op in (">", ">="):
                k, val = parse_ver(ver, scheme)
                if is_github and major_bounds is not None and no_patch:
                    if k in ("plain", "test"):
                        floor_v, ceil_v = major_bounds
                        lo_op, lo_v = (">=", floor_v) if key(val) < key(floor_v) else (op, ver)
                        st, txt = make_range(lo_op, lo_v, "<", ceil_v, scheme)
                        if st == "ok": versions.add(txt)
                        elif st == "empty-test": reasons.add("no-finished-version")
                        else: unc_word = unc_word or "form"
                    else:
                        unc_word = unc_word or "form"
                else:
                    unc_word = unc_word or ("open-ended" if k in ("plain", "test") else "form")
        else:
            (o1, v1), (o2, v2) = (parsed[0][0], _norm_lic(parsed[0][1])), (parsed[1][0], _norm_lic(parsed[1][1]))
            if o1 in (">", ">=") and o2 in ("<", "<="): lo_op, lo_v, hi_op, hi_v = o1, v1, o2, v2
            elif o2 in (">", ">=") and o1 in ("<", "<="): lo_op, lo_v, hi_op, hi_v = o2, v2, o1, v1
            else: unc_word = unc_word or "form"; continue
            st, txt = make_range(lo_op, lo_v, hi_op, hi_v, scheme)
            if st == "ok":
                versions.add(txt)
                if hi_op == "<": excl_upper = txt.split(",")[-1][1:]
            elif st == "empty-test": reasons.add("no-finished-version")
            else: unc_word = unc_word or "form"
    if is_github and versions:
        if len(arms) == 1 and excl_upper is not None and p_ok and len(p_finished) == 1 and len(p_all_caps) == 1 and key(p_finished[0]) != key(excl_upper):
            unc_word = unc_word or "form"
        if any(covers({v}, {pval}) for pval in p_finished for v in versions):
            unc_word = unc_word or "form"
    return versions, (p_cap if unc_word else None), unc_word, reasons


def eval_maker_record(kind, rec, app):
    pkg_ok = {s.strip().lower() for s in (app.get("maker_packages") or [])}
    pkg_other = {s.strip().lower() for s in (app.get("maker_other") or [])}
    scheme = app["scheme"]
    if kind == "github":
        w = rec.get("withdrawn_at")
        if isinstance(w, str) and w.strip():
            return set(), None, "", {"rejected"}, False
        vulns = rec.get("vulnerabilities")
        if not isinstance(vulns, list) or not vulns:
            return set(), "U", "form", set(), False
        go_osv_pkgs = {p["name"].lower() for p in (app.get("osv") or []) if p.get("ecosystem") == "Go"}
        before_pkgs = {p["name"].lower() for p in (app.get("osv") or []) if p.get("before")}
        versions, doubt, unc_word, reasons, no_repair = set(), None, "", set(), False
        lic = bool(app.get("maker_license_prefix"))
        for v in vulns:
            if not isinstance(v, dict):
                doubt = join_doubt(doubt, "U"); unc_word = unc_word or "form"; continue
            pkg = v.get("package")
            if pkg is None: pname = ""
            elif isinstance(pkg, dict) and (pkg.get("name") is None or isinstance(pkg.get("name"), str)):
                pname = (pkg.get("name") or "").strip().lower()
            else:
                doubt = join_doubt(doubt, "U"); unc_word = unc_word or "form"; continue
            if pname in pkg_other: reasons.add("not-the-app"); continue
            if pname not in pkg_ok: doubt = join_doubt(doubt, "U"); unc_word = unc_word or "form"; continue
            is_go_pkg = pname in go_osv_pkgs or (isinstance(pkg, dict) and isinstance(pkg.get("ecosystem"), str) and pkg["ecosystem"].strip().lower() == "go")
            major = go_major_bounds(pname) if is_go_pkg else None
            has_ceiling = major is not None or pname in before_pkgs
            patched = v.get("patched_versions")
            if not has_ceiling and not (isinstance(patched, str) and patched.strip()):
                no_repair = True
            vs, dbt, unc, rsn = parse_maker_range(v.get("vulnerable_version_range"), scheme, patched, license_prefix=lic, is_github=True, major_bounds=major)
            versions |= vs; doubt = join_doubt(doubt, dbt); unc_word = unc_word or unc; reasons |= rsn
        return versions, doubt, unc_word, reasons, no_repair
    plat = rec.get("platform")
    if plat is not None and not isinstance(plat, str):
        return set(), "U", "form", set(), False
    pname = (plat or "").strip().lower()
    if pname in pkg_other: return set(), None, "", {"not-the-app"}, False
    if pname not in pkg_ok: return set(), "U", "form", set(), False
    mm_cap = parse_mattermost_fix_versions(rec.get("fix_versions"))
    det = rec.get("details")
    if isinstance(det, str) and det.lstrip().startswith("Details on the security update"):
        return set(), mm_cap, "form", set(), False
    avs = rec.get("affected_versions")
    if not isinstance(avs, list) or not avs:
        return set(), mm_cap, "form", set(), False
    versions, doubt, unc_word, reasons = set(), None, "", set()
    for a in avs:
        vs, dbt, unc, rsn = parse_maker_range(a, scheme, allow_branch=True)
        versions |= vs
        if dbt is not None:
            doubt = join_doubt(doubt, mm_cap)
        unc_word = unc_word or unc; reasons |= rsn
    return versions, doubt, unc_word, reasons, False


def eval_vulns_app(app, osv_recs, nvd_recs, maker_recs=(), day="9999-12-31"):
    ghsa_to_cves = {}
    for _, _, _, rec in osv_recs:
        raw = [rec["id"]] + [a for a in (rec.get("aliases") or []) if isinstance(a, str)]
        cves = [x for x in raw if CVE_RE.fullmatch(x)]
        if cves:
            for g in raw:
                if g.startswith("GHSA-"):
                    ghsa_to_cves.setdefault(g, set()).update(cves)
    for kind, _, cves, primary in maker_recs:
        if kind == "github" and cves:
            ghsa_to_cves.setdefault(primary, set()).update(cves)

    def resolve_hids(hids):
        if len(hids) == 1 and hids[0].startswith("GHSA-") and hids[0] in ghsa_to_cves:
            return sorted(ghsa_to_cves[hids[0]])
        return hids

    reviewed_ghsa = {
        hid
        for _, _, _, r in osv_recs
        if r["id"].startswith("GHSA-") and not r.get("withdrawn")
        and isinstance(r.get("database_specific"), dict)
        and r["database_specific"].get("github_reviewed") is True
        for hid in resolve_hids(hole_ids_osv(r))
    }
    holes, pub_days, seen_nvd, other_nums = {}, {}, set(), {}

    def note_pub(hid, pday):
        if pday:
            pub_days[hid] = min_day(pub_days.get(hid), pday)

    def add(hid, vs, dbt, unc, rsn, dt, no_repair=False):
        s = holes.setdefault(hid, [set(), None, "", set(), None, False])
        s[0] |= vs; s[1] = join_doubt(s[1], dbt); s[2] = s[2] or unc; s[3] |= rsn
        if dt and (s[4] is None or dt > s[4]): s[4] = dt
        if no_repair: s[5] = True

    def note_alias(raw_id, dt):
        if raw_id not in other_nums or (dt and (other_nums[raw_id] is None or dt > other_nums[raw_id])):
            other_nums[raw_id] = dt

    for eco, want, before, rec in osv_recs:
        unrev_go = eco == "Go" and isinstance(rec.get("database_specific"), dict) and rec["database_specific"].get("review_status") == "UNREVIEWED"
        dt = parse_pub_time(rec.get("modified"))
        pday = parse_cal_day(rec.get("published"), day)
        vs, unc, rsn, no_rep = eval_osv_record(rec, eco, want, app["scheme"], before)
        hids = resolve_hids(hole_ids_osv(rec))
        for hid in hids:
            note_pub(hid, pday)
            if not (unrev_go and hid in reviewed_ghsa):
                add(hid, vs, "U" if unc else None, unc, rsn, dt, no_rep)
        for raw_id in [rec["id"]] + [a for a in (rec.get("aliases") or []) if isinstance(a, str)]:
            if raw_id not in hids: note_alias(raw_id, dt)
    for cve in nvd_recs:
        if cve["id"] not in seen_nvd:
            seen_nvd.add(cve["id"])
            note_pub(cve["id"], parse_cal_day(cve.get("published"), day))
            vs, unc, rsn = eval_nvd_record(cve, app)
            add(cve["id"], vs, "U" if unc else None, unc, rsn, parse_pub_time(cve.get("lastModified")) or parse_pub_time(cve.get("published")))
    for kind, rec, cves, primary in maker_recs:
        dt = parse_pub_time(rec.get("updated_at") if kind == "github" else rec.get("fix_release_date"))
        pday = parse_cal_day(rec.get("published_at") if kind == "github" else rec.get("fix_release_date"), day)
        hids = resolve_hids(cves or [primary])
        vs, dbt, unc, rsn, no_rep = eval_maker_record(kind, rec, app)
        for hid in hids:
            note_pub(hid, pday)
            add(hid, vs, dbt, unc, rsn, dt, no_rep)
        if primary not in hids: note_alias(primary, dt)
    return {
        hid: (
            ("U", dstr, vs, ("U!" if (dbt == "U" and no_rep) else dbt), pub_days.get(hid), unc) if dbt
            else (("Y", dstr, vs, None, pub_days.get(hid), "-") if vs
                  else ("R", dstr, set(), None, pub_days.get(hid), next((r for r in OMIT_ORDER if r in rsn), "not-the-app")))
        )
        for hid, (vs, dbt, unc, rsn, dt, no_rep) in holes.items()
        for dstr in (dt.strftime("%Y-%m-%d") if dt else "-",)
    }, {k: (dt.strftime("%Y-%m-%d") if dt else "-") for k, dt in other_nums.items()}


def _raw_vuln_ans(cur):
    if cur is None:
        return "absent"
    let, _, vs, dbt, _, _ = cur
    if let == "R":
        return "-"
    toks = sorted(vs, key=UTF8)
    if dbt is not None:
        toks.append(dbt)
    return " ".join(toks)


def _parse_prev_vuln_row(r, day):
    let, dt, km, vcol, word = r[1], r[2], r[3], r[4], r[5]
    if let == "R" or vcol == "-":
        return let, dt, km, set(), None, None, word
    vs, doubt, pday = set(), None, None
    tokens = vcol.split(" ")
    for idx, tok in enumerate(tokens):
        if tok.startswith("U") and (tok in ("U", "U!") or tok.startswith(("U<", "U@", "U!@"))):
            if idx != len(tokens) - 1 or doubt is not None or let != "U":
                sys.exit(f"misplaced doubt token in previous evidence: {r!r}")
            doubt, pday = parse_doubt_token(tok, day)
        else:
            if "@" in tok:
                sys.exit(f"unexpected @ in version token: {r!r}")
            vs.add(tok)
    if (let == "U") != (doubt is not None):
        sys.exit(f"evidence letter/doubt mismatch: {r!r}")
    return let, dt, km, vs, doubt, pday, word


def docker_vulns(archive, edition, last, apps_path=None, corrections_path=None):
    day, apps, corrs, prev_parts, prev_raw = _docker_inputs("docker-vulns", archive, last, apps_path, corrections_path)
    prev_dates = {k: v[0] for k, v in prev_parts.items()}
    prev_rows = {r[0]: _parse_prev_vuln_row(r, day) for r in prev_raw}
    digest, parts_raw = read_docker_archive(archive, {a["name"] for a in apps} | {"kev"}, day)

    kev_today, kev_away = walk_kev(parts_raw["kev"]), None
    if kev_today is None: kev_away = "away"
    elif last != "-first":
        old_kev = {k.split("/", 1)[1] for k, r in prev_rows.items() if r[2] == "K"}
        if sum(h not in kev_today for h in old_kev) > 2 + len(old_kev) // 10: kev_away, kev_today = "fewer", None
    if last == "-first" and kev_away: sys.exit(f"first edition cannot have kev {kev_away}")
    part_dates, aways, rows, raw_answers = {"kev": prev_dates.get("kev", "-") if kev_away else day}, ({"kev": kev_away} if kev_away else {}), {}, {}

    for app in apps:
        name = app["name"]
        app_prev = {k.split("/", 1)[1]: v for k, v in prev_rows.items() if k.startswith(name + "/")}
        walked = walk_vulns_app(app, parts_raw[name], day)
        if walked is None:
            if last == "-first": sys.exit(f"first edition cannot have {name} away")
            aways[name], part_dates[name] = "away", prev_dates.get(name, "-")
            rows.update({f"{name}/{h}": v for h, v in app_prev.items()}); continue
        (today_holes, other_nums), joined = eval_vulns_app(app, *walked, day=day), {}
        app_raw = {h: _raw_vuln_ans(cur) for h, cur in today_holes.items()}
        raw_answers[name] = app_raw
        for h in set(app_prev) | set(today_holes):
            old, cur = app_prev.get(h), today_holes.get(h)
            if cur is None and old is not None and h in other_nums:
                cur = ("R", other_nums[h], set(), None, None, "other-number")
            attacked = (kev_today is not None and h in kev_today) or (old is not None and old[2] == "K")
            old_vs = old[3] if old else set()
            old_dbt = old[4] if old else None
            old_pday = old[5] if (old and old_dbt is not None) else None
            if cur is None:
                if attacked and old_vs:
                    joined[h] = (old[0], old[1], set(old_vs), old_dbt, old_pday, "kept")
                elif old[0] in ("Y", "U"):
                    joined[h] = ("U", old[1], set(old_vs), "U!" if old_dbt == "U!" else "U", old_pday, "gone")
            elif cur[0] == "R":
                if attacked and old_vs:
                    joined[h] = (old[0], old[1], set(old_vs), old_dbt, old_pday, "kept")
                else:
                    joined[h] = cur
            elif cur[3] is not None:
                missing = bool(old_vs) and not covers(cur[2], old_vs)
                vs = (set(old_vs) | cur[2]) if missing else set(cur[2])
                dt = cur[1] if cur[1] != "-" else (old[1] if old else "-")
                pday = min_day(cur[4], old_pday)
                word = "kept" if (attacked and missing) else cur[5]
                joined[h] = ("U", dt, vs, cur[3], pday, word)
            else:
                if attacked and old_vs and not covers(cur[2], old_vs):
                    dt = cur[1] if cur[1] != "-" else old[1]
                    joined[h] = ("Y", dt, set(old_vs) | cur[2], None, cur[4], "kept")
                else:
                    joined[h] = cur

        matched_corrs = {h for h in set(app_prev) | set(today_holes) if f"{name}/{h}" in corrs and app_raw.get(h, "absent") == corrs[f"{name}/{h}"][1]}
        new_u = sum(c[0] == "U" and (h not in app_prev or app_prev[h][0] != "U") for h, c in joined.items() if h not in matched_corrs)
        prev_k = sum(bool(o[3]) for h, o in app_prev.items() if h not in matched_corrs)
        lost_k = sum(bool(o[3]) and (h not in joined or (not joined[h][2] and not (joined[h][0] == "R" and joined[h][5] == "other-number"))) for h, o in app_prev.items() if h not in matched_corrs)
        lim = None if last == "-first" else ("doubt" if new_u > 20 else ("fewer" if lost_k > 2 + prev_k // 10 else None))
        if lim:
            aways[name], part_dates[name] = lim, prev_dates.get(name, "-")
            rows.update({f"{name}/{h}": v for h, v in app_prev.items()})
        else:
            part_dates[name] = day
            rows.update({f"{name}/{h}": (let, dt, app_prev[h][2] if h in app_prev else "-", vs, dbt, pday, word) for h, (let, dt, vs, dbt, pday, word) in joined.items()})

    if kev_today is not None:
        rows = {k: (r[0], r[1], "K" if k.split("/", 1)[1] in kev_today else "-", r[3], r[4], r[5], r[6]) for k, r in rows.items()}
    for cid, (val, expected) in corrs.items():
        app_name, hid = cid.split("/", 1)
        if app_name in aways:
            continue
        cur, old = rows.get(cid), prev_rows.get(cid)
        km = ("K" if hid in kev_today else "-") if kev_today is not None else (cur[2] if cur else (old[2] if old else "-"))
        dt = cur[1] if cur else (old[1] if old else "-")
        got_raw = raw_answers.get(app_name, {}).get(hid, "absent")
        if got_raw != expected:
            if cid in rows:
                r = rows[cid]
                rows[cid] = (r[0], r[1], r[2], r[3], r[4], r[5], "changed")
            else:
                rows[cid] = ("U", dt, km, set(), "U", None, "changed")
            continue
        if val == "-":
            rows[cid] = ("R", dt, km, set(), None, None, "corrected")
        else:
            c_vs, c_dbt = parse_corr_val(val)
            if c_dbt is not None:
                pday = min_day(cur[5] if cur else None, old[5] if (old and old[4] is not None) else None)
                rows[cid] = ("U", dt, km, c_vs, c_dbt, pday, "corrected")
            else:
                rows[cid] = ("Y", dt, km, c_vs, None, None, "-")

    exp_pub, exp_ev = [], []
    for k in sorted(rows, key=UTF8):
        let, dt, km, vs, dbt, pday, word = rows[k]
        if let == "Y":
            vtxt = " ".join(sorted(vs, key=UTF8))
            exp_pub.append((k, f"{km} {vtxt}"))
            exp_ev.append((k, "Y", dt, km, vtxt, word))
        elif let == "U":
            dtok = f"{dbt}@{pday or '-'}"
            ans = " ".join(sorted(vs, key=UTF8) + [dtok])
            exp_pub.append((k, f"{km} {ans}"))
            exp_ev.append((k, "U", dt, km, ans, word))
        else:
            exp_ev.append((k, "R", dt, km, "-", word))
    diff_docker(os.path.join(edition, "docker-vulns.tsv.gz"), os.path.join(edition, "docker-vulns-evidence.tsv"), "docker-vulns", day, digest, {k: (v,) for k, v in part_dates.items()}, aways, exp_pub, exp_ev, lambda k, g, e: k.split("/", 1)[0], ignore_u_word=True)
    print(f"counted again: holes {len(exp_pub)}, known {sum(bool(r[3]) for r in rows.values())}, unclear {sum(r[0] == 'U' for r in rows.values())}")


def audit_corrections(archive, apps_path=None, corrections_path=None):
    """Compare each docker-vulns correction against raw sources; flag any line freeing an affected version."""
    day = os.path.basename(archive)[:10]
    base = os.path.dirname(os.path.abspath(__file__))
    with open(apps_path or os.path.join(base, "docker_apps.json"), encoding="utf-8") as f:
        apps = json.load(f)
    apps_by_name = {a["name"]: a for a in apps}
    _, parts_raw = read_docker_archive(archive, set(apps_by_name) | {"kev"}, day)
    eval_cache, flagged = {}, []
    cpath = corrections_path or os.path.join(base, "corrections.tsv")
    with open(cpath, encoding="utf-8") as f:
        for line in (r.rstrip("\n") for r in f):
            if not line or line.startswith("#"):
                continue
            p = line.split("\t")
            if p[0] != "docker-vulns":
                continue
            cid, val = p[1], p[2]
            why = p[3] if len(p) > 3 else ""
            url = p[4] if len(p) > 4 else ""
            app_name, hid = cid.split("/", 1)
            if app_name not in eval_cache:
                walked = walk_vulns_app(apps_by_name[app_name], parts_raw[app_name], day)
                eval_cache[app_name] = eval_vulns_app(apps_by_name[app_name], *walked, day=day)[0] if walked else {}
            cur = eval_cache[app_name].get(hid)
            src_ans = _raw_vuln_ans(cur)
            src_vs = cur[2] if cur else set()
            corr_vs = set() if val == "-" else parse_corr_val(val)[0]
            frees = bool(src_vs) and not covers(corr_vs, src_vs)
            tag = " [FREES-AFFECTED]" if frees else ""
            print(f"{cid}\tsource={src_ans}\tcorr={val}{tag}")
            if frees:
                flagged.append((cid, src_ans, val, url, why))
    return flagged


# --- docker-fingerprints ---

def _add_fp(raw, bucket):
    if not raw: return
    m = isinstance(raw, str) and SHA256_RE.fullmatch(raw)
    _req(bool(m)); bucket.add(m[1][:32])


def _hub_fps(item, bucket):
    _req(isinstance(item, dict)); _add_fp(item.get("digest"), bucket)
    for img in item.get("images") or []:
        _req(isinstance(img, dict))
        if img.get("os") == "linux" and img.get("architecture") in ("amd64", "arm64"): _add_fp(img.get("digest"), bucket)


def walk_fp_app(app, answers):
    try:
        _req(bool(answers))
        used, tag_fps = set(), {}
        for cfg in app.get("repos") or []:
            reg, repo, pat = cfg["registry"], cfg["repo"], re.compile(cfg["tag_re"])
            if reg == "hub":
                prefix, url, total = f"https://hub.docker.com/v2/repositories/{repo}/tags?", f"https://hub.docker.com/v2/repositories/{repo}/tags?page_size=100&ordering=last_updated", 0
                for _ in range(10):
                    body = _take(answers, used, "GET " + url)["body"]
                    res = body.get("results") if isinstance(body, dict) else None
                    _req(isinstance(res, list) and bool(res))
                    total += len(res)
                    for item in res:
                        tn = item.get("name") if isinstance(item, dict) else None
                        _req(isinstance(tn, str))
                        if pat.fullmatch(tn): _hub_fps(item, tag_fps.setdefault(f"{repo}:{tn}", set()))
                    nxt = body.get("next")
                    if not nxt: _req(type(body.get("count")) is int and body["count"] == total); break
                    _req(isinstance(nxt, str) and nxt.startswith(prefix)); url = nxt
                if cfg.get("github_releases"):
                    gh_p, rel_tags = f"https://api.github.com/repos/{cfg['github_releases']}/releases?per_page=100&page=", set()
                    for page in range(1, MAX_PAGES + 1):
                        ans = _take(answers, used, f"GET {gh_p}{page}")
                        _req(isinstance(ans["body"], list) and bool(ans["body"]))
                        for rel in ans["body"]:
                            if isinstance(rel, dict) and not rel.get("prerelease") and isinstance(rel.get("tag_name"), str):
                                tn = rel["tag_name"][4:] if rel["tag_name"].startswith("ray-") else rel["tag_name"]
                                if pat.fullmatch(tn): rel_tags.add(tn)
                        if not LINK_NEXT.search(ans["link"] or ""): break
                    else: raise _PartAway()
                    for tn in rel_tags:
                        q = f"GET https://hub.docker.com/v2/repositories/{repo}/tags/{tn}"
                        if q in answers:
                            body = _take(answers, used, q)["body"]
                            _req(isinstance(body, dict) and body.get("name") == tn)
                            _hub_fps(body, tag_fps.setdefault(f"{repo}:{tn}", set()))
            elif reg == "quay":
                for page in range(1, MAX_PAGES + 1):
                    body = _take(answers, used, f"GET https://quay.io/api/v1/repository/{repo}/tag/?limit=100&page={page}&onlyActiveTags=true")["body"]
                    tags = body.get("tags") if isinstance(body, dict) and body.get("page") == page else None
                    _req(isinstance(tags, list) and bool(tags))
                    for item in tags:
                        tn = item.get("name") if isinstance(item, dict) else None
                        _req(isinstance(tn, str))
                        if pat.fullmatch(tn):
                            b = tag_fps.setdefault(f"{repo}:{tn}", set())
                            _add_fp(item.get("manifest_digest"), b)
                            ch = item.get("child_manifests_presence") or {}
                            _req(isinstance(ch, dict))
                            for c in ch: _add_fp(c, b)
                    if not body.get("has_additional"): break
                else: raise _PartAway()
            elif reg == "ghcr":
                gp, url, matched = f"https://ghcr.io/v2/{repo}/tags/list?", f"https://ghcr.io/v2/{repo}/tags/list?n=1000", set()
                for _ in range(MAX_PAGES):
                    ans = _take(answers, used, "GET " + url)
                    tags = ans["body"].get("tags") if isinstance(ans["body"], dict) else None
                    _req(isinstance(tags, list) and bool(tags))
                    for tn in tags:
                        _req(isinstance(tn, str))
                        if pat.fullmatch(tn): matched.add(tn)
                    m = LINK_NEXT.search(ans["link"] or "")
                    if not m: break
                    nxt = "https://ghcr.io" + m[1] if m[1].startswith("/") else m[1]
                    _req(nxt.startswith(gp)); url = nxt
                else: raise _PartAway()
                for tn in matched:
                    q = f"GET https://ghcr.io/v2/{repo}/manifests/{tn}"
                    if q in answers:
                        ans = _take(answers, used, q)
                        _req(isinstance(ans["body"], dict) and (ans["body"].get("manifests") is not None or ans["body"].get("config") is not None))
                        b = tag_fps.setdefault(f"{repo}:{tn}", set())
                        _add_fp(ans["digest"], b)
                        for m in ans["body"].get("manifests") or []:
                            _req(isinstance(m, dict))
                            plat = m.get("platform") or {}
                            if isinstance(plat, dict) and plat.get("os") == "linux" and plat.get("architecture") in ("amd64", "arm64"): _add_fp(m.get("digest"), b)
            else:
                raise _PartAway()
        _req(used == set(answers))
        return tag_fps
    except _PartAway:
        return None


def resolve_fp(tags, repo_index, apps_by_name):
    claims = set()
    for rt in tags:
        repo, tn = rt.split(":", 1)
        info = repo_index.get(repo)
        m = info and info[1].fullmatch(tn)
        if not m: return "U", "unknown"
        claims.add((info[0], m[1]))
    app_names = {a for a, _ in claims}
    if len(app_names) != 1: return "U", "unknown"
    app_name, vers = next(iter(app_names)), {v for _, v in claims}
    if len(vers) == 1: return "Y", f"{app_name} {next(iter(vers))}"
    if apps_by_name[app_name].get("alias_prefix") and all(PLAIN_VER.fullmatch(v) for v in vers):
        sv = [(v.split("."), v) for v in vers]
        ml = max(len(p) for p, _ in sv)
        top = [x for x in sv if len(x[0]) == ml]
        if len(top) == 1 and all(top[0][0][: len(p)] == p for p, _ in sv): return "Y", f"{app_name} {top[0][1]}"
    return "U", "unknown"


def docker_fingerprints(archive, edition, last, apps_path=None, corrections_path=None):
    day, apps, corrs, prev_parts_raw, prev_raw = _docker_inputs("docker-fingerprints", archive, last, apps_path, corrections_path)
    apps_by_name = {a["name"]: a for a in apps}
    repo_index = {c["repo"]: (a["name"], re.compile(c["tag_re"])) for a in apps for c in (a.get("repos") or [])}
    prev_parts = {k: (v[0], int(v[1])) for k, v in prev_parts_raw.items()}
    state = {r[0]: (r[1], r[3], set() if r[4] == "-" else set(r[4].split(" ")), r[5]) for r in prev_raw}
    digest, parts_raw = read_docker_archive(archive, set(apps_by_name), day)

    part_info, aways = {}, {}
    for app in apps:
        name, app_repos = app["name"], {c["repo"] for c in (app.get("repos") or [])}
        walked = walk_fp_app(app, parts_raw[name])
        if walked is None:
            if last == "-first": sys.exit(f"first edition cannot have {name} away")
            aways[name], part_info[name] = "away", prev_parts.get(name, ("-", 0)); continue
        snap, touched = {fp: (let, ans, set(tags), word) for fp, (let, ans, tags, word) in state.items()}, set()
        for rt, fps in walked.items():
            for fp in fps:
                touched.add(fp)
                tags = state[fp][2] | {rt} if fp in state else {rt}
                state[fp] = (*resolve_fp(tags, repo_index, apps_by_name), tags, "-")
        new_u = sum(state[fp][0] == "U" and (fp not in snap or snap[fp][0] != "U") for fp in touched if not (fp in corrs and ("U" if state[fp][0] == "U" else state[fp][1]) == corrs[fp][1]))
        lim = None if last == "-first" else ("doubt" if new_u > 20 else None)
        if lim: state, aways[name], part_info[name] = snap, lim, prev_parts.get(name, ("-", 0))
        else: part_info[name] = (day, len({rt for _, _, tags, _ in state.values() for rt in tags if rt.split(":", 1)[0] in app_repos}))

    for fp, (val, expected) in corrs.items():
        held = (
            (fp in state and (any(repo_index.get(rt.split(":", 1)[0], (None,))[0] in aways for rt in state[fp][2]) or (state[fp][0] == "Y" and state[fp][1].split(" ", 1)[0] in aways)))
            or (val not in ("-", "U") and val.split(" ", 1)[0] in aways)
            or (expected not in ("-", "absent", "U") and expected.split(" ", 1)[0] in aways)
        )
        if held:
            continue
        got_raw = "absent" if fp not in state else ("U" if state[fp][0] == "U" else state[fp][1])
        if got_raw != expected:
            if fp in state:
                let, ans, tags, _ = state[fp]
                state[fp] = (let, ans, tags, "changed")
            else:
                state[fp] = ("U", "unknown", set(), "changed")
            continue
        if val == "-": state.pop(fp, None)
        else:
            tags = state[fp][2] if fp in state else set()
            state[fp] = ("U", "unknown", tags, "-") if val == "U" else ("Y", val, tags, "-")

    exp_pub = [(fp, "U" if let == "U" else ans) for fp, (let, ans, _, _) in sorted(state.items(), key=lambda kv: UTF8(kv[0]))]
    exp_ev = [(fp, let, "-", ans, " ".join(sorted(tags, key=UTF8)) if tags else "-", word) for fp, (let, ans, tags, word) in sorted(state.items(), key=lambda kv: UTF8(kv[0]))]

    def fp_app(fp, g, e):
        for row in (e, g):
            if row:
                val = row[1] if len(row) == 2 else row[3]
                if val not in ("U", "unknown") and " " in val: return val.split(" ", 1)[0]
                if len(row) == 6 and row[4] != "-" and row[4].split(" ", 1)[0].split(":", 1)[0] in repo_index:
                    return repo_index[row[4].split(" ", 1)[0].split(":", 1)[0]][0]
        return "unknown"

    diff_docker(os.path.join(edition, "docker-fingerprints.tsv.gz"), os.path.join(edition, "docker-fingerprints-evidence.tsv"), "docker-fingerprints", day, digest, {k: (d, str(c)) for k, (d, c) in part_info.items()}, aways, exp_pub, exp_ev, fp_app)
    print(f"counted again: fingerprints {len(exp_pub)}, known {sum(r[0] == 'Y' for r in state.values())}, unclear {sum(r[0] == 'U' for r in state.values())}")


def main(archive, edition, last):
    if archive.endswith("_docker-fingerprints.zip"):
        docker_fingerprints(archive, edition, last)
    elif archive.endswith("_docker-vulns.zip"):
        docker_vulns(archive, edition, last)
    else:
        m = re.search(r"_(npm|PyPI)\.zip$", archive)
        if m:
            malware(archive, edition, last, m[1])
        else:
            risk(archive, edition, last)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
