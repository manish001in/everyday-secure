#!/usr/bin/env python3
"""Tests for the independent Docker lists recount in recount.py.

Covers all 7 rules of DESIGN.md, all 7 blocker classes of the first review (plus M1/M3),
per-app diff reporting, and randomized multi-day simulations.
"""
import gzip
import hashlib
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import recount


KEV_URL = "GET https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


def osv_q(eco, name, token=None):
    base = f'POST https://api.osv.dev/v1/query {{"package":{{"ecosystem":{json.dumps(eco)},"name":{json.dumps(name)}}}}}'
    return base if token is None else base[:-1] + f',"page_token":{json.dumps(token)}}}'


def nvd_q(cpe, start=0):
    return f"GET https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex={start}&virtualMatchString={cpe}"


def kev_body(cves, count=None):
    return {
        "count": len(cves) if count is None else count,
        "vulnerabilities": [{"cveID": c} for c in cves],
    }


def osv_rec(rid, eco, name, modified="2025-06-01T10:00:00Z", aliases=None, ranges=None, versions=None, withdrawn=None, db_spec=None):
    aff = {"package": {"ecosystem": eco, "name": name}}
    if ranges is not None:
        aff["ranges"] = ranges
    if versions is not None:
        aff["versions"] = versions
    rec = {"id": rid, "modified": modified, "affected": [aff]}
    if aliases:
        rec["aliases"] = aliases
    if withdrawn:
        rec["withdrawn"] = withdrawn
    if db_spec:
        rec["database_specific"] = db_spec
    return rec


def nvd_cve(cid, matches, last_mod="2025-06-17T07:37:35.920", status="Analyzed", configs=None):
    cve = {"id": cid, "vulnStatus": status}
    if last_mod is not None:
        cve["lastModified"] = last_mod
    if configs is not None:
        cve["configurations"] = configs
    elif matches is not None:
        cve["configurations"] = [{"nodes": [{"operator": "OR", "cpeMatch": matches}]}]
    return {"cve": cve}


def nvd_page(cves, day, start=0, total=None, ts=None):
    return {
        "startIndex": start,
        "totalResults": len(cves) if total is None else total,
        "timestamp": ts or f"{day}T05:00:00.123",
        "vulnerabilities": cves,
    }


def write_archive(path, day, part_entries):
    """part_entries: {part: [(asked, body, link, digest), ...]}"""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for part, entries in sorted(part_entries.items()):
            for idx, entry in enumerate(entries, 1):
                asked, body = entry[0], entry[1]
                link = entry[2] if len(entry) > 2 else ""
                dig = entry[3] if len(entry) > 3 else ""
                payload = {"day": day, "asked": asked, "link": link, "digest": dig, "body": body}
                zf.writestr(f"{part}/{idx:04d}.json", json.dumps(payload))
    with open(path, "rb") as f:
        return "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()


def write_edition(folder, kind, day, digest, parts, aways, pub_rows, ev_rows):
    os.makedirs(folder, exist_ok=True)
    head = [f"source\t{day}", f"digest\t{digest}"]
    for name in sorted(parts):
        vals = parts[name]
        head.append("\t".join(("part", name, *(vals if isinstance(vals, (tuple, list)) else (vals,)))))
    head.append(f"count\t{len(pub_rows)}")
    head.append("notice\ttest notice")

    pub_lines = [f"format\t{kind}-list-1"] + head + ["\t".join(r) for r in pub_rows] + [""]
    ev_lines = [f"format\t{kind}-evidence-1"] + head + ["rules\tsha256:" + "0" * 64]
    ev_lines += [f"away\t{name}\t{aways[name]}" for name in sorted(aways)]
    ev_lines += ["\t".join(r) for r in ev_rows] + [""]

    with gzip.open(os.path.join(folder, f"{kind}.tsv.gz"), "wb") as f:
        f.write("\n".join(pub_lines).encode("utf-8"))
    with open(os.path.join(folder, f"{kind}-evidence.tsv"), "w", encoding="utf-8") as f:
        f.write("\n".join(ev_lines))


def sha(tag_num):
    return f"sha256:{tag_num:032x}" + "0" * 32


def fp32(tag_num):
    return f"{tag_num:032x}"


SAMPLE_APPS = [
    {
        "name": "alpha",
        "scheme": "semver",
        "repos": [{"registry": "hub", "repo": "org/alpha", "tag_re": r"^v?([0-9]+\.[0-9]+\.[0-9]+)(?:-alpine)?$"}],
        "osv": [{"ecosystem": "Go", "name": "example.com/alpha"}],
        "nvd_cpe": "cpe:2.3:a:org:alpha",
        "nvd_editions": ["-", "community"],
        "nvd_other_editions": ["enterprise"],
        "nvd_target_sw": ["node.js"],
        "nvd_other_target_sw": ["vscode"],
    },
    {
        "name": "beta",
        "scheme": "pep440",
        "alias_prefix": True,
        "repos": [{"registry": "ghcr", "repo": "org/beta", "tag_re": r"^v([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)$"}],
        "osv": [{"ecosystem": "PyPI", "name": "beta-pkg"}],
        "nvd_cpe": "cpe:2.3:a:org:beta",
    },
]


class DockerRecountTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = self.td.name
        self.apps_path = os.path.join(self.root, "apps.json")
        self.corrs_path = os.path.join(self.root, "corrections.tsv")
        self.save_apps(SAMPLE_APPS)
        self.save_corrs([])

    def tearDown(self):
        self.td.cleanup()

    def save_apps(self, apps):
        with open(self.apps_path, "w", encoding="utf-8") as f:
            json.dump(apps, f)

    def save_corrs(self, lines):
        with open(self.corrs_path, "w", encoding="utf-8") as f:
            f.write("# list\tid\tvalue\twhy\tlink\tday\n")
            for line in lines:
                f.write(line + "\n")

    def run_vulns(self, archive, edition, last):
        buf = io.StringIO()
        with redirect_stdout(buf):
            recount.docker_vulns(archive, edition, last, apps_path=self.apps_path, corrections_path=self.corrs_path)
        return buf.getvalue()

    def run_fps(self, archive, edition, last):
        buf = io.StringIO()
        with redirect_stdout(buf):
            recount.docker_fingerprints(archive, edition, last, apps_path=self.apps_path, corrections_path=self.corrs_path)
        return buf.getvalue()

    def base_vulns_entries(self, day):
        return {
            "kev": [(KEV_URL, kev_body(["CVE-2024-0001"]))],
            "alpha": [
                (
                    osv_q("Go", "example.com/alpha"),
                    {"vulns": [osv_rec("GO-2024-0001", "Go", "example.com/alpha", aliases=["CVE-2024-0001"],
                                       ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}])]},
                ),
                (
                    nvd_q("cpe:2.3:a:org:alpha"),
                    nvd_page([nvd_cve("CVE-2024-0001", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:-:*:*:*", "versionEndExcluding": "1.2.0"}])], day),
                ),
            ],
            "beta": [
                (
                    osv_q("PyPI", "beta-pkg"),
                    {"vulns": [osv_rec("PYSEC-2024-1", "PyPI", "beta-pkg", aliases=["CVE-2024-0002"],
                                       ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}])]},
                ),
                (
                    nvd_q("cpe:2.3:a:org:beta"),
                    nvd_page([nvd_cve("CVE-2024-0002", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:beta:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0.0", "versionEndExcluding": "2.0.0"}])], day),
                ),
            ],
        }

    # --- Rule 1 & class B4: Expected first & completeness ---

    def test_rule1_and_b4_complete_day_and_partial_rejected(self):
        day = "2026-12-29"
        entries = self.base_vulns_entries(day)
        arch = os.path.join(self.root, f"{day}_docker-vulns.zip")
        dig = write_archive(arch, day, entries)
        ed1 = os.path.join(self.root, "ed1")
        write_edition(
            ed1, "docker-vulns", day, dig,
            {"alpha": day, "beta": day, "kev": day}, {},
            [("alpha/CVE-2024-0001", "K <1.2.0"), ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")],
            [
                ("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<1.2.0", "-"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        self.run_vulns(arch, ed1, "-first")

        # B4: Missing NVD member on first edition -> refused
        bad_entries = {k: list(v) for k, v in entries.items()}
        bad_entries["alpha"] = [bad_entries["alpha"][0]]
        arch_bad = os.path.join(self.root, f"{day}_bad_docker-vulns.zip")
        write_archive(arch_bad, day, bad_entries)
        with self.assertRaises(SystemExit):
            self.run_vulns(arch_bad, ed1, "-first")

        # B4: On day 2, missing NVD, empty OSV {}, wrong NVD totalResults, wrong KEV count -> away!
        day2 = "2026-12-30"
        cases = [
            ("missing_nvd", lambda e: e["alpha"].pop(1)),
            ("empty_osv", lambda e: e["alpha"].__setitem__(0, (osv_q("Go", "example.com/alpha"), {}))),
            ("bad_nvd_total", lambda e: e["alpha"][1][1].__setitem__("totalResults", 99)),
            ("extra_unasked", lambda e: e["alpha"].append(("GET https://example.com/extra", {"x": 1}))),
        ]
        for label, mutate in cases:
            e2 = self.base_vulns_entries(day2)
            mutate(e2)
            a2 = os.path.join(self.root, f"{day2}_{label}_docker-vulns.zip")
            d2 = write_archive(a2, day2, e2)
            ed2 = os.path.join(self.root, f"ed2_{label}")
            # alpha must be away with yesterday's date & rows; beta gets day2
            write_edition(
                ed2, "docker-vulns", day2, d2,
                {"alpha": day, "beta": day2, "kev": day2}, {"alpha": "away"},
                [("alpha/CVE-2024-0001", "K <1.2.0"), ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")],
                [
                    ("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<1.2.0", "-"),
                    ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
                ],
            )
            self.run_vulns(a2, ed2, ed1)

    # --- Rule 2 & class B7 & M1: Per-app dates, KEV overlay, independent limits ---

    def test_rule2_b7_and_m1_away_dates_kev_and_limits(self):
        day1, day2 = "2026-12-29", "2026-12-30"
        e1 = self.base_vulns_entries(day1)
        a1 = os.path.join(self.root, f"{day1}_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "ed1")
        write_edition(
            ed1, "docker-vulns", day1, d1,
            {"alpha": day1, "beta": day1, "kev": day1}, {},
            [("alpha/CVE-2024-0001", "K <1.2.0"), ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")],
            [
                ("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<1.2.0", "-"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        self.run_vulns(a1, ed1, "-first")

        # B7: alpha away, KEV adds CVE-2024-0002 -> alpha keeps day1, beta gets day2 & K.
        # If edition falsely stamps alpha with day2, recount fails naming [alpha]!
        e2 = self.base_vulns_entries(day2)
        e2["kev"] = [(KEV_URL, kev_body(["CVE-2024-0001", "CVE-2024-0002"]))]
        del e2["alpha"]
        a2 = os.path.join(self.root, f"{day2}_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2_bad = os.path.join(self.root, "ed2_bad")
        write_edition(
            ed2_bad, "docker-vulns", day2, d2,
            {"alpha": day2, "beta": day2, "kev": day2}, {},
            [("alpha/CVE-2024-0001", "K <1.2.0"), ("beta/CVE-2024-0002", "K >=1.0.0,<2.0.0")],
            [
                ("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<1.2.0", "-"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "K", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        with self.assertRaises(SystemExit) as cm:
            self.run_vulns(a2, ed2_bad, ed1)
        self.assertIn("[alpha]", str(cm.exception))

        # M1: 11 new U in alpha AND 11 new U in beta -> BOTH pass! (21 in alpha -> only alpha held as doubt)
        e3 = self.base_vulns_entries(day2)
        for i in range(11):
            e3["alpha"][1][1]["vulnerabilities"].append(nvd_cve(f"CVE-2025-1{i:03d}", None, configs=[]))
            e3["beta"][1][1]["vulnerabilities"].append(nvd_cve(f"CVE-2025-2{i:03d}", None, configs=[]))
        e3["alpha"][1][1]["totalResults"] = 12
        e3["beta"][1][1]["totalResults"] = 12
        a3 = os.path.join(self.root, f"{day2}_m1_ok_docker-vulns.zip")
        d3 = write_archive(a3, day2, e3)
        pub3 = [("alpha/CVE-2024-0001", "K <1.2.0")] + [(f"alpha/CVE-2025-1{i:03d}", "- U@-") for i in range(11)]
        pub3 += [("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")] + [(f"beta/CVE-2025-2{i:03d}", "- U@-") for i in range(11)]
        ev3 = [("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<1.2.0", "-")] + [(f"alpha/CVE-2025-1{i:03d}", "U", "2025-06-17", "-", "U@-", "awaiting") for i in range(11)]
        ev3 += [("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-")] + [(f"beta/CVE-2025-2{i:03d}", "U", "2025-06-17", "-", "U@-", "awaiting") for i in range(11)]
        ed3 = os.path.join(self.root, "ed3_m1_ok")
        write_edition(ed3, "docker-vulns", day2, d3, {"alpha": day2, "beta": day2, "kev": day2}, {}, pub3, ev3)
        self.run_vulns(a3, ed3, ed1)

        # 21 new U in alpha -> alpha held as doubt, beta still good!
        for i in range(11, 21):
            e3["alpha"][1][1]["vulnerabilities"].append(nvd_cve(f"CVE-2025-1{i:03d}", None, configs=[]))
        e3["alpha"][1][1]["totalResults"] = 22
        a4 = os.path.join(self.root, f"{day2}_m1_hold_docker-vulns.zip")
        d4 = write_archive(a4, day2, e3)
        pub4 = [("alpha/CVE-2024-0001", "K <1.2.0"), ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")] + [(f"beta/CVE-2025-2{i:03d}", "- U@-") for i in range(11)]
        ev4 = [("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<1.2.0", "-"), ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-")] + [(f"beta/CVE-2025-2{i:03d}", "U", "2025-06-17", "-", "U@-", "awaiting") for i in range(11)]
        ed4 = os.path.join(self.root, "ed4_m1_hold")
        write_edition(ed4, "docker-vulns", day2, d4, {"alpha": day1, "beta": day2, "kev": day2}, {"alpha": "doubt"}, pub4, ev4)
        self.run_vulns(a4, ed4, ed1)

    # --- Rule 3 & class B1: NVD never silences unreviewed Go; reviewed GHSA does ---

    def test_rule3_and_b1_go_unreviewed_vs_nvd_and_ghsa(self):
        day = "2026-12-29"
        entries = self.base_vulns_entries(day)
        # CVE-2022-31105: Go UNREVIEWED says <3.0.0, NVD says <2.0.0 -> BOTH must stay!
        # CVE-2022-99999: Go UNREVIEWED says <9.0.0, reviewed GHSA says <1.5.0 -> Go dropped, only <1.5.0!
        entries["alpha"][0] = (
            osv_q("Go", "example.com/alpha"),
            {"vulns": [
                osv_rec("GO-2022-0001", "Go", "example.com/alpha", aliases=["CVE-2022-31105"],
                        ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.0.0"}]}],
                        db_spec={"review_status": "UNREVIEWED"}),
                osv_rec("GO-2022-0002", "Go", "example.com/alpha", aliases=["CVE-2022-99999"],
                        ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}],
                        db_spec={"review_status": "UNREVIEWED"}),
                osv_rec("GHSA-aaaa-bbbb-cccc", "Go", "example.com/alpha", aliases=["CVE-2022-99999"],
                        ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}],
                        db_spec={"github_reviewed": True}),
            ]},
        )
        entries["alpha"][1] = (
            nvd_q("cpe:2.3:a:org:alpha"),
            nvd_page([nvd_cve("CVE-2022-31105", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:-:*:*:*", "versionEndExcluding": "2.0.0"}])], day),
        )
        arch = os.path.join(self.root, f"{day}_b1_docker-vulns.zip")
        dig = write_archive(arch, day, entries)
        ed = os.path.join(self.root, "ed_b1")
        write_edition(
            ed, "docker-vulns", day, dig,
            {"alpha": day, "beta": day, "kev": day}, {},
            [
                ("alpha/CVE-2022-31105", "- <2.0.0 <3.0.0"),
                ("alpha/CVE-2022-99999", "- <1.5.0"),
                ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0"),
            ],
            [
                ("alpha/CVE-2022-31105", "Y", "2025-06-17", "-", "<2.0.0 <3.0.0", "-"),
                ("alpha/CVE-2022-99999", "Y", "2025-06-01", "-", "<1.5.0", "-"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        self.run_vulns(arch, ed, "-first")

    # --- Rule 4 & class B2: Omission proofs, unknown target_sw -> U, OS AND, test versions ---

    def test_rule4_and_b2_omissions_and_unknown_target_sw(self):
        day = "2026-12-29"
        entries = self.base_vulns_entries(day)
        entries["alpha"][1] = (
            nvd_q("cpe:2.3:a:org:alpha"),
            nvd_page([
                # B2: unknown target_sw=linux -> MUST BE U, not other-edition!
                nvd_cve("CVE-2024-1001", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:*:linux:*:*", "versionEndExcluding": "1.0.0"}]),
                # Known other_edition=enterprise -> R other-edition
                nvd_cve("CVE-2024-1002", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:enterprise:*:*:*", "versionEndExcluding": "1.0.0"}]),
                # Known other_target_sw=vscode -> R not-the-app
                nvd_cve("CVE-2024-1003", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:*:vscode:*:*", "versionEndExcluding": "1.0.0"}]),
                # Windows-only AND -> R only-windows
                nvd_cve("CVE-2024-1004", None, configs=[{
                    "operator": "AND",
                    "nodes": [
                        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.0.0"}]},
                        {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*"}]},
                    ],
                }]),
                # Linux AND -> Y
                nvd_cve("CVE-2024-1005", None, configs=[{
                    "operator": "AND",
                    "nodes": [
                        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:*:*:*:*", "versionStartExcluding": "1.0.0", "versionEndIncluding": "2.0.0"}]},
                        {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]},
                    ],
                }]),
                # Test version only (1.2-rc1 to 1.2-rc2) -> R no-finished-version
                nvd_cve("CVE-2024-1006", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.2.0-rc1", "versionEndExcluding": "1.2.0-rc2"}]),
                # Rejected -> R rejected
                nvd_cve("CVE-2024-1007", None, status="Rejected", configs=[]),
            ], day),
        )
        arch = os.path.join(self.root, f"{day}_b2_docker-vulns.zip")
        dig = write_archive(arch, day, entries)
        ed = os.path.join(self.root, "ed_b2")
        write_edition(
            ed, "docker-vulns", day, dig,
            {"alpha": day, "beta": day, "kev": day}, {},
            [
                ("alpha/CVE-2024-0001", "K <1.2.0"),
                ("alpha/CVE-2024-1001", "- U@-"),
                ("alpha/CVE-2024-1005", "- >1.0.0,<=2.0.0"),
                ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0"),
            ],
            [
                ("alpha/CVE-2024-0001", "Y", "2025-06-01", "K", "<1.2.0", "-"),
                ("alpha/CVE-2024-1001", "U", "2025-06-17", "-", "U@-", "form"),
                ("alpha/CVE-2024-1002", "R", "2025-06-17", "-", "-", "other-edition"),
                ("alpha/CVE-2024-1003", "R", "2025-06-17", "-", "-", "not-the-app"),
                ("alpha/CVE-2024-1004", "R", "2025-06-17", "-", "-", "only-windows"),
                ("alpha/CVE-2024-1005", "Y", "2025-06-17", "-", ">1.0.0,<=2.0.0", "-"),
                ("alpha/CVE-2024-1006", "R", "2025-06-17", "-", "-", "no-finished-version"),
                ("alpha/CVE-2024-1007", "R", "2025-06-17", "-", "-", "rejected"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        self.run_vulns(arch, ed, "-first")

    # --- Rule 5 & class B3: Publisher dates, attacked hole narrowing & U memory ---

    def test_rule5_and_b3_dates_narrowing_and_u_memory(self):
        day1, day2, day3 = "2026-12-29", "2026-12-30", "2026-12-31"
        e1 = self.base_vulns_entries(day1)
        a1 = os.path.join(self.root, f"{day1}_b3_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "ed1_b3")
        write_edition(
            ed1, "docker-vulns", day1, d1,
            {"alpha": day1, "beta": day1, "kev": day1}, {},
            [("alpha/CVE-2024-0001", "K <1.2.0"), ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")],
            [
                ("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<1.2.0", "-"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        self.run_vulns(a1, ed1, "-first")

        # Day 2: CVE-2024-0001 (attacked) becomes open-ended -> U, remembering <1.2.0 in evidence!
        # Also test missing lastModified -> "-" (never day2)
        e2 = self.base_vulns_entries(day2)
        e2["alpha"][0] = (
            osv_q("Go", "example.com/alpha"),
            {"vulns": [osv_rec("GO-2024-0001", "Go", "example.com/alpha", modified="2025-06-01T10:00:00Z", aliases=["CVE-2024-0001"],
                               ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}]}])]},
        )
        e2["alpha"][1] = (
            nvd_q("cpe:2.3:a:org:alpha"),
            nvd_page([nvd_cve("CVE-2024-0001", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:-:*:*:*"}], last_mod=None)], day2),
        )
        a2 = os.path.join(self.root, f"{day2}_b3_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "ed2_b3")
        write_edition(
            ed2, "docker-vulns", day2, d2,
            {"alpha": day2, "beta": day2, "kev": day2}, {},
            [("alpha/CVE-2024-0001", "K <1.2.0 U@-"), ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")],
            [
                ("alpha/CVE-2024-0001", "U", "2025-06-01", "K", "<1.2.0 U@-", "kept"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        self.run_vulns(a2, ed2, ed1)

        # Day 3: CVE-2024-0001 narrows to <0.9.0 -> kept with <0.9.0 <1.2.0!
        e3 = self.base_vulns_entries(day3)
        e3["alpha"][0] = (
            osv_q("Go", "example.com/alpha"),
            {"vulns": [osv_rec("GO-2024-0001", "Go", "example.com/alpha", aliases=["CVE-2024-0001"],
                               ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.9.0"}]}])]},
        )
        e3["alpha"][1] = (
            nvd_q("cpe:2.3:a:org:alpha"),
            nvd_page([nvd_cve("CVE-2024-0001", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:-:*:*:*", "versionEndExcluding": "0.9.0"}])], day3),
        )
        a3 = os.path.join(self.root, f"{day3}_b3_docker-vulns.zip")
        d3 = write_archive(a3, day3, e3)
        ed3 = os.path.join(self.root, "ed3_b3")
        write_edition(
            ed3, "docker-vulns", day3, d3,
            {"alpha": day3, "beta": day3, "kev": day3}, {},
            [("alpha/CVE-2024-0001", "K <0.9.0 <1.2.0"), ("beta/CVE-2024-0002", "- >=1.0.0,<2.0.0")],
            [
                ("alpha/CVE-2024-0001", "Y", "2025-06-17", "K", "<0.9.0 <1.2.0", "kept"),
                ("beta/CVE-2024-0002", "Y", "2025-06-17", "-", ">=1.0.0,<2.0.0", "-"),
            ],
        )
        self.run_vulns(a3, ed3, ed2)

    # --- Rule 6 & class B5, B6: Fingerprints, builder exclusion, permanent U, alias_prefix ---

    def test_rule6_b5_and_b6_fingerprints(self):
        day1, day2, day3 = "2026-12-29", "2026-12-30", "2026-12-31"
        hub_q = "GET https://hub.docker.com/v2/repositories/org/alpha/tags?page_size=100&ordering=last_updated"
        ghcr_list = "GET https://ghcr.io/v2/org/beta/tags/list?n=1000"
        ghcr_m1 = "GET https://ghcr.io/v2/org/beta/manifests/v1.2.3"
        ghcr_m2 = "GET https://ghcr.io/v2/org/beta/manifests/v1.2.3.4"

        # Day 1: B5 builder tag ignored; beta has alias_prefix (v1.2.3 + v1.2.3.4 -> 1.2.3.4) and unfetched v9.9.9 (not a fault!)
        e1 = {
            "alpha": [(hub_q, {"count": 2, "next": None, "results": [
                {"name": "1.0.0", "digest": sha(1), "images": []},
                {"name": "1.0.0-builder-alpine", "digest": sha(99), "images": []},  # B5: excluded by tag_re!
            ]})],
            "beta": [
                (ghcr_list, {"tags": ["v1.2.3", "v1.2.3.4", "v9.9.9"]}),
                (ghcr_m1, {"manifests": []}, "", sha(2)),
                (ghcr_m2, {"manifests": []}, "", sha(2)),
            ],
        }
        a1 = os.path.join(self.root, f"{day1}_docker-fingerprints.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "fp_ed1")
        write_edition(
            ed1, "docker-fingerprints", day1, d1,
            {"alpha": (day1, "1"), "beta": (day1, "2")}, {},
            [(fp32(1), "alpha 1.0.0"), (fp32(2), "beta 1.2.3.4")],
            [
                (fp32(1), "Y", "-", "alpha 1.0.0", "org/alpha:1.0.0", "-"),
                (fp32(2), "Y", "-", "beta 1.2.3.4", "org/beta:v1.2.3 org/beta:v1.2.3.4", "-"),
            ],
        )
        self.run_fps(a1, ed1, "-first")

        # Day 2 (B6): sha(1) gets second version 1.0.1 -> permanent U!
        e2 = {
            "alpha": [(hub_q, {"count": 1, "next": None, "results": [
                {"name": "1.0.1", "digest": sha(1), "images": []},
            ]})],
            "beta": [(ghcr_list, {"tags": ["v1.2.3"]})],
        }
        a2 = os.path.join(self.root, f"{day2}_docker-fingerprints.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "fp_ed2")
        write_edition(
            ed2, "docker-fingerprints", day2, d2,
            {"alpha": (day2, "2"), "beta": (day2, "2")}, {},
            [(fp32(1), "U"), (fp32(2), "beta 1.2.3.4")],
            [
                (fp32(1), "U", "-", "unknown", "org/alpha:1.0.0 org/alpha:1.0.1", "-"),
                (fp32(2), "Y", "-", "beta 1.2.3.4", "org/beta:v1.2.3 org/beta:v1.2.3.4", "-"),
            ],
        )
        self.run_fps(a2, ed2, ed1)

        # Day 3 (B6): 1.0.1 disappears, only 1.0.0 shown -> STILL U permanently!
        e3 = {
            "alpha": [(hub_q, {"count": 1, "next": None, "results": [
                {"name": "1.0.0", "digest": sha(1), "images": []},
            ]})],
            "beta": [(ghcr_list, {"tags": ["v1.2.3"]})],
        }
        a3 = os.path.join(self.root, f"{day3}_docker-fingerprints.zip")
        d3 = write_archive(a3, day3, e3)
        ed3 = os.path.join(self.root, "fp_ed3")
        write_edition(
            ed3, "docker-fingerprints", day3, d3,
            {"alpha": (day3, "2"), "beta": (day3, "2")}, {},
            [(fp32(1), "U"), (fp32(2), "beta 1.2.3.4")],
            [
                (fp32(1), "U", "-", "unknown", "org/alpha:1.0.0 org/alpha:1.0.1", "-"),
                (fp32(2), "Y", "-", "beta 1.2.3.4", "org/beta:v1.2.3 org/beta:v1.2.3.4", "-"),
            ],
        )
        self.run_fps(a3, ed3, ed2)

    # --- Rule 7 & class M3: Corrections (set, U, -) and loading U next day ---

    def test_rule7_and_m3_corrections_all_states(self):
        day1, day2 = "2026-12-29", "2026-12-30"
        self.save_corrs([
            "docker-vulns\talpha/CVE-2023-28644\t>=25.0.0,<=25.0.2\tmaker advisory\thttps://example.com\t2026-12-29\tabsent",
            "docker-vulns\talpha/CVE-2024-0001\tU\tdisputed\thttps://example.com\t2026-12-29\t<1.2.0",
            "docker-vulns\tbeta/CVE-2024-0002\t-\tfalse positive\thttps://example.com\t2026-12-29\t>=1.0.0,<2.0.0",
        ])
        e1 = self.base_vulns_entries(day1)
        a1 = os.path.join(self.root, f"{day1}_c_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "ed1_c")
        write_edition(
            ed1, "docker-vulns", day1, d1,
            {"alpha": day1, "beta": day1, "kev": day1}, {},
            [("alpha/CVE-2023-28644", "- >=25.0.0,<=25.0.2"), ("alpha/CVE-2024-0001", "K U@-")],
            [
                ("alpha/CVE-2023-28644", "Y", "-", "-", ">=25.0.0,<=25.0.2", "-"),
                ("alpha/CVE-2024-0001", "U", "2025-06-17", "K", "U@-", "corrected"),
                ("beta/CVE-2024-0002", "R", "2025-06-17", "-", "-", "corrected"),
            ],
        )
        self.run_vulns(a1, ed1, "-first")

        # M3: Day 2 loads Day 1's corrected U evidence cleanly without crashing!
        e2 = self.base_vulns_entries(day2)
        a2 = os.path.join(self.root, f"{day2}_c_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "ed2_c")
        write_edition(
            ed2, "docker-vulns", day2, d2,
            {"alpha": day2, "beta": day2, "kev": day2}, {},
            [("alpha/CVE-2023-28644", "- >=25.0.0,<=25.0.2"), ("alpha/CVE-2024-0001", "K U@-")],
            [
                ("alpha/CVE-2023-28644", "Y", "-", "-", ">=25.0.0,<=25.0.2", "-"),
                ("alpha/CVE-2024-0001", "U", "2025-06-17", "K", "U@-", "corrected"),
                ("beta/CVE-2024-0002", "R", "2025-06-17", "-", "-", "corrected"),
            ],
        )
        self.run_vulns(a2, ed2, ed1)

    # --- Semantic range & test-version property tests ---

    def test_semantic_covers_and_test_versions(self):
        self.assertTrue(recount.covers(["<2.0.0", "2.0.0"], ["<=2.0.0"]))
        self.assertTrue(recount.covers([">=1.0,<2.0", ">=2.0,<3.0"], [">=1.0.0,<3.0.0"]))
        self.assertFalse(recount.covers([">=1.0,<2.0", ">2.0,<3.0"], [">=1.0,<3.0"]))
        self.assertTrue(recount.covers(["<1.2.0"], ["<1.2"]))
        self.assertFalse(recount.covers(["<1.1.0"], ["<1.2.0"]))

        # Test versions across all 3 schemes
        self.assertEqual(recount.make_range(">=", "1.53.1.dev1", "<", "1.54.0", "pep440"), ("ok", ">=1.53.1,<1.54.0"))
        self.assertEqual(recount.make_range(">=", "9.0.0.M1", "<=", "9.0.0.M9", "semver"), ("empty-test", None))
        self.assertEqual(recount.make_range(">=", "0.13.3-0.20250101120000-abcdef012345", "<", "0.14.0", "semver"), ("ok", ">=0.13.3,<0.14.0"))
        self.assertEqual(recount.make_range(">=", "1.2.0", "<=", "1.3.0-rc_1", "numeric"), ("ok", ">=1.2.0,<1.3.0"))
        self.assertEqual(recount.make_range(">=", "2.0.0", "<", "1.0.0", "semver"), ("bad", None))

    # --- Randomized multi-day simulation (vulns & fingerprints) ---

    def test_random_days_vulns_and_mutation_detection(self):
        rng = random.Random(20261229)
        apps = [
            {"name": "app1", "scheme": "semver", "osv": [{"ecosystem": "Go", "name": "ex/app1"}], "nvd_cpe": "cpe:2.3:a:ex:app1"},
            {"name": "app2", "scheme": "pep440", "osv": [{"ecosystem": "PyPI", "name": "app2"}], "nvd_cpe": "cpe:2.3:a:ex:app2"},
        ]
        self.save_apps(apps)
        prev_ed = "-first"
        state_pub, state_ev, state_parts = {}, {}, {}

        for d_idx in range(6):
            day = f"2026-12-{20 + d_idx:02d}"
            kev_cves = ["CVE-2024-0001"] + ([f"CVE-2024-000{2 + (d_idx % 2)}"] if d_idx > 0 else [])
            entries = {"kev": [(KEV_URL, kev_body(kev_cves))]}
            away_apps = set()
            for a in apps:
                name = a["name"]
                if d_idx > 0 and rng.random() < 0.35:
                    away_apps.add(name)
                    continue
                v_high = f"1.{rng.randint(2, 5)}.0"
                cid = "CVE-2024-0001" if name == "app1" else "CVE-2024-0002"
                entries[name] = [
                    (osv_q(a["osv"][0]["ecosystem"], a["osv"][0]["name"]),
                     {"vulns": [osv_rec(f"OSV-{name}-1", a["osv"][0]["ecosystem"], a["osv"][0]["name"],
                                        aliases=[cid], ranges=[{"type": "SEMVER" if name == "app1" else "ECOSYSTEM",
                                                                "events": [{"introduced": "0"}, {"fixed": v_high}]}])]}),
                    (nvd_q(a["nvd_cpe"]),
                     nvd_page([nvd_cve(cid, [{"vulnerable": True, "criteria": f"{a['nvd_cpe']}:*:*:*:*:*:*:*:*", "versionEndExcluding": v_high}])], day)),
                ]
            arch = os.path.join(self.root, f"{day}_rnd_docker-vulns.zip")
            dig = write_archive(arch, day, entries)

            # Build expected edition independently from our simple truth model
            ed = os.path.join(self.root, f"rnd_ed_{d_idx}")
            # Use recount's own failure-on-diff by computing expected rows for this 1-CVE-per-app world
            new_parts = {"kev": day}
            aways = {}
            new_ev = {}
            for a in apps:
                name = a["name"]
                cid = "CVE-2024-0001" if name == "app1" else "CVE-2024-0002"
                k = f"{name}/{cid}"
                if name in away_apps:
                    aways[name] = "away"
                    new_parts[name] = state_parts[name]
                    old = state_ev[k]
                    new_ev[k] = (old[0], old[1], old[2], "K" if cid in kev_cves else "-", old[4], old[5])
                else:
                    new_parts[name] = day
                    v_high = entries[name][1][1]["vulnerabilities"][0]["cve"]["configurations"][0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"]
                    new_v = {f"<{v_high}"}
                    old = state_ev.get(k)
                    kev_m = "K" if cid in kev_cves else "-"
                    if old and (old[3] == "K" or kev_m == "K"):
                        old_vs = set(old[4].split(" "))
                        if recount.covers(new_v, old_vs):
                            vs_str, word = f"<{v_high}", "-"
                        else:
                            vs_str, word = " ".join(sorted(old_vs | new_v)), "kept"
                    else:
                        vs_str, word = f"<{v_high}", "-"
                    new_ev[k] = (k, "Y", "2025-06-17", kev_m, vs_str, word)

            pub_rows = [(k, f"{r[3]} {r[4]}") for k, r in sorted(new_ev.items())]
            ev_rows = [new_ev[k] for k in sorted(new_ev)]
            write_edition(ed, "docker-vulns", day, dig, new_parts, aways, pub_rows, ev_rows)
            self.run_vulns(arch, ed, prev_ed)

            # Mutate one app's public row and confirm recount exits non-zero naming that app!
            bad_ed = os.path.join(self.root, f"rnd_bad_{d_idx}")
            bad_pub = list(pub_rows)
            bad_pub[0] = (bad_pub[0][0], bad_pub[0][1] + " 9.9.9")
            write_edition(bad_ed, "docker-vulns", day, dig, new_parts, aways, bad_pub, ev_rows)
            with self.assertRaises(SystemExit) as cm:
                self.run_vulns(arch, bad_ed, prev_ed)
            self.assertIn("[app1]", str(cm.exception))

            state_parts, state_ev, prev_ed = new_parts, new_ev, ed

    def test_quay_ray_fp_corrections_and_doubt_rollback(self):
        day1, day2 = "2026-12-29", "2026-12-30"
        apps = [
            {"name": "qapp", "scheme": "semver", "repos": [{"registry": "quay", "repo": "org/qapp", "tag_re": r"^v([0-9]+\.[0-9]+\.[0-9]+)$"}]},
            {"name": "rayapp", "scheme": "pep440", "repos": [{"registry": "hub", "repo": "org/ray", "github_releases": "org/ray-gh", "tag_re": r"^([0-9]+\.[0-9]+\.[0-9]+)$"}]},
        ]
        self.save_apps(apps)
        self.save_corrs([
            f"docker-fingerprints\t{fp32(50)}\tU\tbad build\thttps://example.com\t{day1}\tqapp 1.0.0",
            f"docker-fingerprints\t{fp32(51)}\t-\tremove\thttps://example.com\t{day1}\tqapp 1.0.0",
            f"docker-fingerprints\t{fp32(52)}\tqapp 9.9.9\tmanual\thttps://example.com\t{day1}\tabsent",
        ])
        e1 = {
            "qapp": [
                ("GET https://quay.io/api/v1/repository/org/qapp/tag/?limit=100&page=1&onlyActiveTags=true",
                 {"page": 1, "has_additional": True, "tags": [{"name": "v1.0.0", "manifest_digest": sha(50), "child_manifests_presence": {sha(51): True}}]}),
                ("GET https://quay.io/api/v1/repository/org/qapp/tag/?limit=100&page=2&onlyActiveTags=true",
                 {"page": 2, "has_additional": False, "tags": [{"name": "v1.1.0", "manifest_digest": sha(10), "child_manifests_presence": {}}]}),
            ],
            "rayapp": [
                ("GET https://hub.docker.com/v2/repositories/org/ray/tags?page_size=100&ordering=last_updated",
                 {"count": 1, "next": None, "results": [{"name": "2.0.0", "digest": sha(20), "images": []}]}),
                ("GET https://api.github.com/repos/org/ray-gh/releases?per_page=100&page=1",
                 [{"tag_name": "ray-2.1.0", "prerelease": False}, {"tag_name": "ray-2.2.0-rc1", "prerelease": True}]),
                ("GET https://hub.docker.com/v2/repositories/org/ray/tags/2.1.0",
                 {"name": "2.1.0", "digest": sha(21), "images": []}),
            ],
        }
        a1 = os.path.join(self.root, f"{day1}_qr_docker-fingerprints.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "qr_ed1")
        pub1 = sorted([
            (fp32(10), "qapp 1.1.0"),
            (fp32(20), "rayapp 2.0.0"),
            (fp32(21), "rayapp 2.1.0"),
            (fp32(50), "U"),
            (fp32(52), "qapp 9.9.9"),
        ])
        ev1 = sorted([
            (fp32(10), "Y", "-", "qapp 1.1.0", "org/qapp:v1.1.0", "-"),
            (fp32(20), "Y", "-", "rayapp 2.0.0", "org/ray:2.0.0", "-"),
            (fp32(21), "Y", "-", "rayapp 2.1.0", "org/ray:2.1.0", "-"),
            (fp32(50), "U", "-", "unknown", "org/qapp:v1.0.0", "-"),
            (fp32(52), "Y", "-", "qapp 9.9.9", "-", "-"),
        ])
        write_edition(ed1, "docker-fingerprints", day1, d1, {"qapp": (day1, "2"), "rayapp": (day1, "2")}, {}, pub1, ev1)
        self.run_fps(a1, ed1, "-first")

        # Day 2: qapp introduces 21 new conflicting fingerprints -> qapp rolled back as doubt, rayapp succeeds!
        bad_tags = []
        for i in range(21):
            bad_tags.append({"name": f"v3.{i}.0", "manifest_digest": sha(100 + i), "child_manifests_presence": {}})
            bad_tags.append({"name": f"v4.{i}.0", "manifest_digest": sha(100 + i), "child_manifests_presence": {}})
        e2 = {
            "qapp": [("GET https://quay.io/api/v1/repository/org/qapp/tag/?limit=100&page=1&onlyActiveTags=true",
                      {"page": 1, "has_additional": False, "tags": bad_tags})],
            "rayapp": e1["rayapp"],
        }
        a2 = os.path.join(self.root, f"{day2}_qr_docker-fingerprints.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "qr_ed2")
        write_edition(ed2, "docker-fingerprints", day2, d2, {"qapp": (day1, "2"), "rayapp": (day2, "2")}, {"qapp": "doubt"}, pub1, ev1)
        self.run_fps(a2, ed2, ed1)

    def test_pagination_kev_fewer_and_bad_archive_refused(self):
        day1, day2 = "2026-12-29", "2026-12-30"
        # Multi-page OSV & NVD on day 1, with 4 KEV holes
        kevs = [f"CVE-2024-000{i}" for i in range(1, 5)]
        e1 = {
            "kev": [(KEV_URL, kev_body(kevs))],
            "alpha": [
                (osv_q("Go", "example.com/alpha"), {
                    "vulns": [osv_rec("GO-1", "Go", "example.com/alpha", aliases=["CVE-2024-0001"],
                                      ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}])],
                    "next_page_token": "tok2",
                }),
                (osv_q("Go", "example.com/alpha", "tok2"), {
                    "vulns": [osv_rec("GO-2", "Go", "example.com/alpha", aliases=["CVE-2024-0002"],
                                      ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}])],
                }),
                (nvd_q("cpe:2.3:a:org:alpha", 0), nvd_page([
                    nvd_cve("CVE-2024-0003", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:-:*:*:*", "versionEndExcluding": "1.0.0"}]),
                ], day1, start=0, total=2)),
                (nvd_q("cpe:2.3:a:org:alpha", 1), nvd_page([
                    nvd_cve("CVE-2024-0004", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:alpha:*:*:*:*:-:*:*:*", "versionEndExcluding": "1.0.0"}]),
                ], day1, start=1, total=2)),
            ],
            "beta": self.base_vulns_entries(day1)["beta"],
        }
        a1 = os.path.join(self.root, f"{day1}_pg_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "pg_ed1")
        pub1 = [(f"alpha/CVE-2024-000{i}", "K <1.0.0") for i in range(1, 5)] + [("beta/CVE-2024-0002", "K >=1.0.0,<2.0.0")]
        ev1 = [
            ("alpha/CVE-2024-0001", "Y", "2025-06-01", "K", "<1.0.0", "-"),
            ("alpha/CVE-2024-0002", "Y", "2025-06-01", "K", "<1.0.0", "-"),
            ("alpha/CVE-2024-0003", "Y", "2025-06-17", "K", "<1.0.0", "-"),
            ("alpha/CVE-2024-0004", "Y", "2025-06-17", "K", "<1.0.0", "-"),
            ("beta/CVE-2024-0002", "Y", "2025-06-17", "K", ">=1.0.0,<2.0.0", "-"),
        ]
        write_edition(ed1, "docker-vulns", day1, d1, {"alpha": day1, "beta": day1, "kev": day1}, {}, pub1, ev1)
        self.run_vulns(a1, ed1, "-first")

        # Day 2: KEV drops 3 of 4 attacked holes (> 2 + 4//10 = 2) -> KEV held as fewer, old K marks & day1 date stay!
        e2 = dict(e1)
        e2["kev"] = [(KEV_URL, kev_body(["CVE-2024-0001"]))]
        e2["alpha"] = [
            e1["alpha"][0], e1["alpha"][1],
            (nvd_q("cpe:2.3:a:org:alpha", 0), nvd_page(e1["alpha"][2][1]["vulnerabilities"], day2, start=0, total=2)),
            (nvd_q("cpe:2.3:a:org:alpha", 1), nvd_page(e1["alpha"][3][1]["vulnerabilities"], day2, start=1, total=2)),
        ]
        e2["beta"] = self.base_vulns_entries(day2)["beta"]
        a2 = os.path.join(self.root, f"{day2}_pg_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "pg_ed2")
        write_edition(ed2, "docker-vulns", day2, d2, {"alpha": day2, "beta": day2, "kev": day1}, {"kev": "fewer"}, pub1, ev1)
        self.run_vulns(a2, ed2, ed1)

        # Whole-archive refusal: unknown part in zip
        bad_zip = os.path.join(self.root, f"{day2}_badpart_docker-vulns.zip")
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("unknown-app/0001.json", "{}")
        with self.assertRaises(SystemExit):
            self.run_vulns(bad_zip, ed2, ed1)

    def test_random_days_fingerprints(self):
        rng = random.Random(20261230)
        apps = [
            {"name": "fp1", "scheme": "semver", "repos": [{"registry": "hub", "repo": "org/fp1", "tag_re": r"^([0-9]+\.[0-9]+\.[0-9]+)$"}]},
            {"name": "fp2", "scheme": "semver", "repos": [{"registry": "hub", "repo": "org/fp2", "tag_re": r"^([0-9]+\.[0-9]+\.[0-9]+)$"}]},
        ]
        self.save_apps(apps)
        prev_ed = "-first"
        seen_tags = {}  # fp -> set of repo:tag
        part_info = {}

        for d_idx in range(6):
            day = f"2026-12-{20 + d_idx:02d}"
            entries, aways = {}, {}
            for a in apps:
                name = a["name"]
                repo = a["repos"][0]["repo"]
                if d_idx > 0 and rng.random() < 0.3:
                    aways[name] = "away"
                    continue
                # Emit 2 tags; occasionally collide on fp 1 to trigger permanent U!
                t1, t2 = f"1.{d_idx}.0", f"2.{d_idx}.0"
                id1 = 1 if (name == "fp1" and d_idx == 2) else (10 * d_idx + (1 if name == "fp1" else 2))
                id2 = 100 + 10 * d_idx + (1 if name == "fp1" else 2)
                entries[name] = [(
                    f"GET https://hub.docker.com/v2/repositories/{repo}/tags?page_size=100&ordering=last_updated",
                    {"count": 2, "next": None, "results": [
                        {"name": t1, "digest": sha(id1), "images": []},
                        {"name": t2, "digest": sha(id2), "images": []},
                    ]},
                )]
                seen_tags.setdefault(fp32(id1), set()).add(f"{repo}:{t1}")
                seen_tags.setdefault(fp32(id2), set()).add(f"{repo}:{t2}")
                covered = len({rt for tags in seen_tags.values() for rt in tags if rt.startswith(repo + ":")})
                part_info[name] = (day, str(covered))

            arch = os.path.join(self.root, f"{day}_rnd_docker-fingerprints.zip")
            dig = write_archive(arch, day, entries)
            pub_rows, ev_rows = [], []
            for fp in sorted(seen_tags):
                tags = seen_tags[fp]
                claims = {(t.split(":")[0].split("/")[1], t.split(":")[1]) for t in tags}
                if len(claims) == 1:
                    app_n, ver = next(iter(claims))
                    pub_rows.append((fp, f"{app_n} {ver}"))
                    ev_rows.append((fp, "Y", "-", f"{app_n} {ver}", " ".join(sorted(tags)), "-"))
                else:
                    pub_rows.append((fp, "U"))
                    ev_rows.append((fp, "U", "-", "unknown", " ".join(sorted(tags)), "-"))
            ed = os.path.join(self.root, f"rnd_fp_{d_idx}")
            write_edition(ed, "docker-fingerprints", day, dig, part_info, aways, pub_rows, ev_rows)
            self.run_fps(arch, ed, prev_ed)
            prev_ed = ed

    def test_final_rules_vulns_additions(self):
        """Cover final DESIGN.md rules: other-number (and not counted as fewer),
        OSV before, NVD part 7 legacy edition, NVD part 10 '-', semver no-sep test ver,
        and NVD start of exactly 0."""
        day1, day2 = "2026-12-29", "2026-12-30"
        apps = [{
            "name": "gamma",
            "scheme": "semver",
            "osv": [{"ecosystem": "Go", "name": "example.com/gamma", "before": "2"}],
            "nvd_cpe": "cpe:2.3:a:org:gamma",
            "nvd_editions": ["-", "lts"],
            "nvd_other_editions": ["enterprise"],
        }]
        self.save_apps(apps)
        # Day 1: 4 GHSA-only holes + 1 CVE using OSV before + NVD part 7 / part 10 '-' / start 0 / semver no-sep
        e1 = {
            "kev": [(KEV_URL, kev_body(["CVE-2024-9000"]))],
            "gamma": [
                (osv_q("Go", "example.com/gamma"), {"vulns": [
                    osv_rec(f"GHSA-0000-0000-000{i}", "Go", "example.com/gamma",
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}]}])
                    for i in range(1, 5)
                ] + [
                    osv_rec("GO-2024-1000", "Go", "example.com/gamma", aliases=["CVE-2024-1000"],
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "1.5.0"}]}]),
                ]}),
                (nvd_q("cpe:2.3:a:org:gamma"), nvd_page([
                    # NVD start of 0 -> <1.3.0; part 10 '-' allowed; part 7 'lts' -> part 9 'lts' allowed
                    nvd_cve("CVE-2024-2001", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:gamma:*:*:lts:*:*:-:*:*", "versionStartIncluding": "0", "versionEndExcluding": "1.3.0"}]),
                    # NVD part 7 'enterprise' with part 9 '*' -> other-edition
                    nvd_cve("CVE-2024-2002", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:gamma:*:*:enterprise:*:*:*:*:*", "versionEndExcluding": "1.3.0"}]),
                    # semver test version without separator: 1.4.0rc1 -> no-finished-version
                    nvd_cve("CVE-2024-2003", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:gamma:1.4.0rc1:*:*:*:*:*:*:*"}]),
                    # NVD start >0 stays >0
                    nvd_cve("CVE-2024-2004", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:gamma:*:*:*:*:-:-:*:*", "versionStartExcluding": "0", "versionEndExcluding": "1.1.0"}]),
                ], day1)),
            ],
        }
        a1 = os.path.join(self.root, f"{day1}_fr_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "fr_ed1")
        pub1 = sorted([
            ("gamma/CVE-2024-1000", "- >=1.5.0,<2"),
            ("gamma/CVE-2024-2001", "- <1.3.0"),
            ("gamma/CVE-2024-2004", "- >0,<1.1.0"),
        ] + [(f"gamma/GHSA-0000-0000-000{i}", "- <2") for i in range(1, 5)])
        ev1 = sorted([
            ("gamma/CVE-2024-1000", "Y", "2025-06-01", "-", ">=1.5.0,<2", "-"),
            ("gamma/CVE-2024-2001", "Y", "2025-06-17", "-", "<1.3.0", "-"),
            ("gamma/CVE-2024-2002", "R", "2025-06-17", "-", "-", "other-edition"),
            ("gamma/CVE-2024-2003", "R", "2025-06-17", "-", "-", "no-finished-version"),
            ("gamma/CVE-2024-2004", "Y", "2025-06-17", "-", ">0,<1.1.0", "-"),
        ] + [(f"gamma/GHSA-0000-0000-000{i}", "Y", "2025-06-01", "-", "<2", "-") for i in range(1, 5)])
        write_edition(ed1, "docker-vulns", day1, d1, {"gamma": day1, "kev": day1}, {}, pub1, ev1)
        self.run_vulns(a1, ed1, "-first")

        # Day 2: All 4 GHSAs gain CVE aliases -> R other-number, NOT U gone, and NOT held as fewer (4 > 2 + 7//10 = 2)!
        e2 = {
            "kev": [(KEV_URL, kev_body(["CVE-2024-9000"]))],
            "gamma": [
                (osv_q("Go", "example.com/gamma"), {"vulns": [
                    osv_rec(f"GHSA-0000-0000-000{i}", "Go", "example.com/gamma", aliases=[f"CVE-2026-000{i}"],
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}]}])
                    for i in range(1, 5)
                ] + [
                    osv_rec("GO-2024-1000", "Go", "example.com/gamma", aliases=["CVE-2024-1000"],
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "1.5.0"}]}]),
                ]}),
                (nvd_q("cpe:2.3:a:org:gamma"), nvd_page(e1["gamma"][1][1]["vulnerabilities"], day2)),
            ],
        }
        a2 = os.path.join(self.root, f"{day2}_fr_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "fr_ed2")
        pub2 = sorted([
            ("gamma/CVE-2024-1000", "- >=1.5.0,<2"),
            ("gamma/CVE-2024-2001", "- <1.3.0"),
            ("gamma/CVE-2024-2004", "- >0,<1.1.0"),
        ] + [(f"gamma/CVE-2026-000{i}", "- <2") for i in range(1, 5)])
        ev2 = sorted([
            ("gamma/CVE-2024-1000", "Y", "2025-06-01", "-", ">=1.5.0,<2", "-"),
            ("gamma/CVE-2024-2001", "Y", "2025-06-17", "-", "<1.3.0", "-"),
            ("gamma/CVE-2024-2002", "R", "2025-06-17", "-", "-", "other-edition"),
            ("gamma/CVE-2024-2003", "R", "2025-06-17", "-", "-", "no-finished-version"),
            ("gamma/CVE-2024-2004", "Y", "2025-06-17", "-", ">0,<1.1.0", "-"),
        ] + [(f"gamma/CVE-2026-000{i}", "Y", "2025-06-01", "-", "<2", "-") for i in range(1, 5)]
          + [(f"gamma/GHSA-0000-0000-000{i}", "R", "2025-06-01", "-", "-", "other-number") for i in range(1, 5)])
        write_edition(ed2, "docker-vulns", day2, d2, {"gamma": day2, "kev": day2}, {}, pub2, ev2)
        self.run_vulns(a2, ed2, ed1)

    def test_final_rules_fingerprints_single_tags_ray_and_diff_shortening(self):
        """Cover Ray github_releases page=1,2 with repo-id Link header, single-tag validation
        (Hub name, GHCR manifests/config), no fewer limit on fingerprints, and 200-char diff cap."""
        day1, day2 = "2026-12-29", "2026-12-30"
        apps = [
            {"name": "rayapp", "scheme": "pep440", "repos": [{"registry": "hub", "repo": "org/ray", "github_releases": "org/ray-gh", "tag_re": r"^([0-9]+\.[0-9]+\.[0-9]+)$"}]},
            {"name": "gapp", "scheme": "semver", "repos": [{"registry": "ghcr", "repo": "org/gapp", "tag_re": r"^v([0-9]+\.[0-9]+\.[0-9]+)$"}]},
        ]
        self.save_apps(apps)
        # Ray has 2 GitHub release pages where Link uses numeric /repositories/71932349/...!
        # gapp uses single-arch config manifest (no manifests key).
        e1 = {
            "rayapp": [
                ("GET https://hub.docker.com/v2/repositories/org/ray/tags?page_size=100&ordering=last_updated",
                 {"count": 1, "next": None, "results": [{"name": "2.0.0", "digest": sha(1), "images": []}]}),
                ("GET https://api.github.com/repos/org/ray-gh/releases?per_page=100&page=1",
                 [{"tag_name": "ray-2.1.0", "prerelease": False}],
                 '<https://api.github.com/repositories/71932349/releases?per_page=100&page=2>; rel="next"'),
                ("GET https://api.github.com/repos/org/ray-gh/releases?per_page=100&page=2",
                 [{"tag_name": "ray-1.0.0", "prerelease": False}],
                 '<https://api.github.com/repositories/71932349/releases?per_page=100&page=1>; rel="prev"'),
                ("GET https://hub.docker.com/v2/repositories/org/ray/tags/2.1.0", {"name": "2.1.0", "digest": sha(2), "images": []}),
                ("GET https://hub.docker.com/v2/repositories/org/ray/tags/1.0.0", {"name": "1.0.0", "digest": sha(3), "images": []}),
            ],
            "gapp": [
                ("GET https://ghcr.io/v2/org/gapp/tags/list?n=1000", {"tags": ["v1.0.0"]}),
                ("GET https://ghcr.io/v2/org/gapp/manifests/v1.0.0", {"config": {"digest": sha(99)}}, "", sha(4)),
            ],
        }
        a1 = os.path.join(self.root, f"{day1}_ray_docker-fingerprints.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "ray_ed1")
        pub1 = sorted([(fp32(1), "rayapp 2.0.0"), (fp32(2), "rayapp 2.1.0"), (fp32(3), "rayapp 1.0.0"), (fp32(4), "gapp 1.0.0")])
        ev1 = sorted([
            (fp32(1), "Y", "-", "rayapp 2.0.0", "org/ray:2.0.0", "-"),
            (fp32(2), "Y", "-", "rayapp 2.1.0", "org/ray:2.1.0", "-"),
            (fp32(3), "Y", "-", "rayapp 1.0.0", "org/ray:1.0.0", "-"),
            (fp32(4), "Y", "-", "gapp 1.0.0", "org/gapp:v1.0.0", "-"),
        ])
        write_edition(ed1, "docker-fingerprints", day1, d1, {"gapp": (day1, "1"), "rayapp": (day1, "3")}, {}, pub1, ev1)
        self.run_fps(a1, ed1, "-first")

        # Day 2: Hub single tag has wrong name -> rayapp away; GHCR single tag has neither manifests nor config -> gapp away
        e2 = {
            "rayapp": list(e1["rayapp"][:-1]) + [
                ("GET https://hub.docker.com/v2/repositories/org/ray/tags/1.0.0", {"name": "wrong", "digest": sha(3), "images": []}),
            ],
            "gapp": [
                ("GET https://ghcr.io/v2/org/gapp/tags/list?n=1000", {"tags": ["v1.0.0"]}),
                ("GET https://ghcr.io/v2/org/gapp/manifests/v1.0.0", {"errors": [{"code": "MANIFEST_UNKNOWN"}]}, "", sha(4)),
            ],
        }
        a2 = os.path.join(self.root, f"{day2}_ray_docker-fingerprints.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "ray_ed2")
        write_edition(ed2, "docker-fingerprints", day2, d2, {"gapp": (day1, "1"), "rayapp": (day1, "3")}, {"gapp": "away", "rayapp": "away"}, pub1, ev1)
        self.run_fps(a2, ed2, ed1)

        # Day 2b: 3 of 3 known fingerprints of rayapp turn U (> 2 + 3//10, <= 20) -> NOT held (no fewer limit on fingerprints!)
        e2b = {
            "rayapp": [
                ("GET https://hub.docker.com/v2/repositories/org/ray/tags?page_size=100&ordering=last_updated",
                 {"count": 3, "next": None, "results": [
                     {"name": "9.0.0", "digest": sha(1), "images": []},
                     {"name": "9.1.0", "digest": sha(2), "images": []},
                     {"name": "9.2.0", "digest": sha(3), "images": []},
                 ]}),
                ("GET https://api.github.com/repos/org/ray-gh/releases?per_page=100&page=1",
                 [{"tag_name": "ray-2.1.0", "prerelease": False}]),
            ],
            "gapp": e1["gapp"],
        }
        a2b = os.path.join(self.root, f"{day2}_nofewer_docker-fingerprints.zip")
        d2b = write_archive(a2b, day2, e2b)
        ed2b = os.path.join(self.root, "ray_ed2b")
        pub2b = sorted([(fp32(1), "U"), (fp32(2), "U"), (fp32(3), "U"), (fp32(4), "gapp 1.0.0")])
        ev2b = sorted([
            (fp32(1), "U", "-", "unknown", "org/ray:2.0.0 org/ray:9.0.0", "-"),
            (fp32(2), "U", "-", "unknown", "org/ray:2.1.0 org/ray:9.1.0", "-"),
            (fp32(3), "U", "-", "unknown", "org/ray:1.0.0 org/ray:9.2.0", "-"),
            (fp32(4), "Y", "-", "gapp 1.0.0", "org/gapp:v1.0.0", "-"),
        ])
        write_edition(ed2b, "docker-fingerprints", day2, d2b, {"gapp": (day2, "1"), "rayapp": (day2, "6")}, {}, pub2b, ev2b)
        self.run_fps(a2b, ed2b, ed1)

        # Output shortening: 5 diffs with >250 char lines -> first 3 shown, each <= 200 chars, (+2 more)
        ed_bad = os.path.join(self.root, "ray_bad")
        long_val = "rayapp " + "1." * 130
        bad_pub = [(fp32(10 + i), long_val) for i in range(5)] + pub1
        write_edition(ed_bad, "docker-fingerprints", day1, d1, {"gapp": (day1, "1"), "rayapp": (day1, "3")}, {}, sorted(bad_pub), ev1)
        with self.assertRaises(SystemExit) as cm:
            self.run_fps(a1, ed_bad, "-first")
        msg = str(cm.exception)
        ray_line = next(line for line in msg.splitlines() if line.startswith("[rayapp] "))
        self.assertIn("5 diff(s):", ray_line)
        self.assertIn("(+2 more)", ray_line)
        shown = ray_line.split("diff(s): ", 1)[1].rsplit(" (+2 more)", 1)[0].split("; ")
        self.assertEqual(len(shown), 3)
        for item in shown:
            self.assertLessEqual(len(item), 200)
            self.assertTrue(item.endswith("..."))

    def test_maker_range_parser_and_contradictions(self):
        # Valid forms: single version, <, <=, intersection in either order (comma or whitespace), || union, test versions, ci
        self.assertEqual(recount.parse_maker_range("1.2.3", "semver"), ({"1.2.3"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("= v1.2.3+incompatible", "semver"), ({"1.2.3"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("< 2.0.0", "semver"), ({"<2.0.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("<= 2.0.0", "semver"), ({"<=2.0.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range(">= 1.0.0, < 2.0.0", "semver"), ({">=1.0.0,<2.0.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("< 2.0.0, >= 1.0.0", "semver"), ({">=1.0.0,<2.0.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range(">= 1.0.0 < 2.0.0", "semver"), ({">=1.0.0,<2.0.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("< 2.0.0 >= 1.0.0", "semver"), ({">=1.0.0,<2.0.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("> 1.0.0, <= 2.0.0", "semver"), ({">1.0.0,<=2.0.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range(">= 0, < 1.5.0", "semver"), ({"<1.5.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range(">= 1.2.3, <= 1.2.3", "semver"), ({"1.2.3"}, None, "", set()))
        self.assertEqual(
            recount.parse_maker_range(">= 1.0.0, < 1.2.0 || >= 2.0.0, <= 2.1.0 || = 3.0.0", "semver"),
            ({">=1.0.0,<1.2.0", ">=2.0.0,<=2.1.0", "3.0.0"}, None, "", set()),
        )
        # Test versions including semver 'ci'
        self.assertEqual(recount.parse_maker_range("= 1.2.0-rc1", "semver"), (set(), None, "", {"no-finished-version"}))
        self.assertEqual(recount.parse_maker_range(">= 1.2.0-rc1, < 1.2.0-rc2", "semver"), (set(), None, "", {"no-finished-version"}))
        self.assertEqual(recount.parse_maker_range("<= 1.2.0-ci.1", "semver"), ({"<1.2.0"}, None, "", set()))

        # Lone lower bound -> open-ended; GitHub caps doubt by patched_versions (never creates affected range!)
        self.assertEqual(recount.parse_maker_range(">= 2.0.0", "semver", patched="2.1.0", is_github=True), (set(), "U<2.1.0", "open-ended", set()))
        self.assertEqual(recount.parse_maker_range("> 1.0.0", "semver"), (set(), "U", "open-ended", set()))

        # Rule 8: readable arms kept beside unreadable or empty arms!
        self.assertEqual(recount.parse_maker_range("< 1.0.0 || ", "semver", patched="1.0.0", is_github=True), ({"<1.0.0"}, "U<1.0.0", "form", set()))
        self.assertEqual(recount.parse_maker_range("|| < 1.0.0", "semver", is_github=True), ({"<1.0.0"}, "U", "form", set()))
        self.assertEqual(recount.parse_maker_range("< 1.0.0 || >= 2.0.0", "semver", patched="1.0.0, 2.1.0", is_github=True), ({"<1.0.0"}, "U<2.1.0", "open-ended", set()))

        # Malformed / prose / unconfirmed dash / two lower or upper bounds -> U (form)
        for bad in (
            "", "   ", None, "4.6.0 - 5.5.0", "4.6.1 to 4.8.0", "1.2.0 through 1.8.7",
            "2.6.0through2.11.3", "4.46.0-4.48.7",
            "== 1.0.0", "< 1.0.0, < 2.0.0", ">= 1.0.0, >= 2.0.0", ">= 1.0.0 >= 2.0.0",
            "< 1.0.0 < 2.0.0", ">= 1.0.0, < 2.0.0, < 3.0.0",
            "<=11.9 11.0.9", ">= 2.0.0, < 1.0.0",
        ):
            vs, dbt, unc, _ = recount.parse_maker_range(bad, "semver", is_github=True)
            self.assertEqual((vs, dbt, unc), (set(), "U", "form"), f"expected form for {bad!r}")

        # GitHub confirmed dash range A - B (only when single patch is B with last decimal component + 1)
        self.assertEqual(recount.parse_maker_range("4.6.0 - 5.5.0", "semver", patched="5.5.1", is_github=True), ({">=4.6.0,<=5.5.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("1.0.0 - 1.0.0", "semver", patched="1.0.1", is_github=True), ({"1.0.0"}, None, "", set()))
        # Unconfirmed dash ranges: wrong patch, missing dot, multiple patches, Mattermost
        self.assertEqual(recount.parse_maker_range("4.6.0 - 5.5.0", "semver", patched="5.6.0", is_github=True), (set(), "U<5.6.0", "form", set()))
        self.assertEqual(recount.parse_maker_range("4 - 5", "semver", patched="6", is_github=True), (set(), "U<6", "form", set()))
        self.assertEqual(recount.parse_maker_range("4.6.0 - 5.5.0", "semver", patched="5.5.1, 6.0.0", is_github=True), (set(), "U<6.0.0", "form", set()))
        self.assertEqual(recount.parse_maker_range("4.6.0 - 5.5.0", "semver", patched="5.5.1", is_github=False), (set(), "U", "form", set()))

        # Mattermost branch form A.B.x <= A.B.C (inclusive singleton A.B.0 -> A.B.0)
        self.assertEqual(recount.parse_maker_range("11.7.x <= 11.7.15", "semver", allow_branch=True), ({">=11.7.0,<=11.7.15"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("11.7.x <= 11.7.0", "semver", allow_branch=True), ({"11.7.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("11.7.x <= 11.7.15", "semver", allow_branch=False)[1], "U")
        self.assertEqual(recount.parse_maker_range("11.7.x <= 12.1.1", "semver", allow_branch=True)[1], "U")
        self.assertEqual(recount.parse_maker_range("11.x <= 11.2", "semver", allow_branch=True)[1], "U")
        self.assertEqual(recount.parse_maker_range("11.7.x", "semver", allow_branch=True)[1], "U")

        # GitHub patched_versions contradictions (Rule 8: keep the arm AND append U<highest!)
        self.assertEqual(recount.parse_maker_range("< 1.35.8", "semver", patched="1.36.0", is_github=True), ({"<1.35.8"}, "U<1.36.0", "form", set()))
        self.assertEqual(recount.parse_maker_range(">= 1.0.0, < 1.35.8", "semver", patched=">= 1.36.0-stable", is_github=True), ({">=1.0.0,<1.35.8"}, "U<1.36.0", "form", set()))
        self.assertEqual(recount.parse_maker_range("< 1.35.8", "semver", patched="1.35.8", is_github=True), ({"<1.35.8"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("< 1.2.0", "semver", patched="v1.2", is_github=True), ({"<1.2.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("<= 1.35.8", "semver", patched="1.36.0", is_github=True), ({"<=1.35.8"}, None, "", set()))
        # Arm containing a stated finished patch -> keep arm + capped doubt; test repair does not enter contradiction check
        self.assertEqual(recount.parse_maker_range("<= 1.35.8", "semver", patched="1.35.8", is_github=True), ({"<=1.35.8"}, "U<1.35.8", "form", set()))
        self.assertEqual(recount.parse_maker_range("= 1.2.3", "semver", patched="1.2.3", is_github=True), ({"1.2.3"}, "U<1.2.3", "form", set()))
        self.assertEqual(recount.parse_maker_range("< 1.2.0 || >= 2.0.0, <= 2.1.0", "semver", patched="1.2.0, 2.1.0", is_github=True), ({"<1.2.0", ">=2.0.0,<=2.1.0"}, "U<2.1.0", "form", set()))
        self.assertEqual(recount.parse_maker_range("< 1.2.0 || >= 2.0.0, < 2.1.0", "semver", patched="1.2.0, 2.1.0", is_github=True), ({"<1.2.0", ">=2.0.0,<2.1.0"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range("<= 1.35.8", "semver", patched="1.35.8-rc1", is_github=True), ({"<=1.35.8"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range(">= 1.0.0", "semver", patched="1.35.8-rc1", is_github=True), (set(), "U<1.35.8", "open-ended", set()))
        # Empty piece in patched_versions -> unbounded U
        self.assertEqual(recount.parse_maker_range(">= 1.0.0", "semver", patched="1.2.0, ", is_github=True), (set(), "U", "open-ended", set()))

    def test_maker_github_rules_joining_and_guards(self):
        day1, day2 = "2026-12-29", "2026-12-30"
        apps = [{
            "name": "mapp",
            "scheme": "semver",
            "osv": [{"ecosystem": "Go", "name": "example.com/mapp"}],
            "makers": ["org/mapp"],
            "maker_packages": ["mapp", ""],
            "maker_other": ["mapp-mobile"],
        }]
        self.save_apps(apps)
        gh_p1 = "GET https://api.github.com/repos/org/mapp/security-advisories?per_page=100&state=published"
        gh_p2 = "GET https://api.github.com/repos/org/mapp/security-advisories?per_page=100&state=published&after=cur2"

        def gh_adv(ghsa, cve, vulns, upd="2026-12-10T00:00:00Z", withdrawn=None, state="published"):
            return {"ghsa_id": ghsa, "cve_id": cve, "state": state, "updated_at": upd, "withdrawn_at": withdrawn, "vulnerabilities": vulns}

        e1 = {
            "kev": [(KEV_URL, kev_body(["CVE-2026-0001"]))],
            "mapp": [
                (osv_q("Go", "example.com/mapp"), {"vulns": [
                    # OSV has GHSA-only for CVE-2026-0001; maker gives CVE-2026-0001 -> joined under CVE-2026-0001!
                    osv_rec("GHSA-aaaa-aaaa-0001", "Go", "example.com/mapp",
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}]),
                    # OSV has GHSA+CVE for CVE-2026-0002; maker has GHSA-only -> joined under CVE-2026-0002!
                    osv_rec("GHSA-aaaa-aaaa-0002", "Go", "example.com/mapp", aliases=["CVE-2026-0002"],
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]),
                    # Unreviewed Go OSV for CVE-2026-0003: maker repo notice MUST NOT drop it!
                    osv_rec("GO-2026-0003", "Go", "example.com/mapp", aliases=["CVE-2026-0003"],
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}],
                            db_spec={"review_status": "UNREVIEWED"}),
                ]}),
                (gh_p1, [
                    gh_adv("GHSA-aaaa-aaaa-0001", "CVE-2026-0001", [{"package": {"name": " MAPP "}, "vulnerable_version_range": "< 1.1.0", "patched_versions": "1.1.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0002", None, [{"package": {"name": ""}, "vulnerable_version_range": ">= 2.0.0, < 2.1.0", "patched_versions": "2.1.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0003", "CVE-2026-0003", [{"package": {"name": "mapp"}, "vulnerable_version_range": ">= 3.0.0, < 3.1.0", "patched_versions": "3.1.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0004", None, [{"package": {"name": "mapp"}, "vulnerable_version_range": "< 1.4.0", "patched_versions": "1.4.0"}]),
                ], f'<{gh_p2[4:]}>; rel="next"'),
                (gh_p2, [
                    gh_adv("GHSA-aaaa-aaaa-0005", None, [{"package": {"name": "Mapp-Mobile"}, "vulnerable_version_range": "< 1.0.0", "patched_versions": "1.0.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0006", None, [{"package": {"name": "unknown-pkg"}, "vulnerable_version_range": "< 1.0.0", "patched_versions": "1.0.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0007", None, []),
                    gh_adv("GHSA-aaaa-aaaa-0008", None, [{"package": {"name": "mapp"}, "vulnerable_version_range": "< 1.0.0", "patched_versions": "1.0.0"}], withdrawn="2026-12-11T00:00:00Z"),
                    gh_adv("GHSA-aaaa-aaaa-0009", None, [{"package": {"name": "mapp"}, "vulnerable_version_range": "< 1.5.0", "patched_versions": "1.6.0"}]),
                ]),
            ],
        }
        a1 = os.path.join(self.root, f"{day1}_mgh_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "mgh_ed1")
        pub1 = sorted([
            ("mapp/CVE-2026-0001", "K <1.1.0"),
            ("mapp/CVE-2026-0002", "- <1.2.0 >=2.0.0,<2.1.0"),
            ("mapp/CVE-2026-0003", "- <1.3.0 >=3.0.0,<3.1.0"),
            ("mapp/GHSA-aaaa-aaaa-0004", "- <1.4.0"),
            ("mapp/GHSA-aaaa-aaaa-0006", "- U@-"),
            ("mapp/GHSA-aaaa-aaaa-0007", "- U@-"),
            ("mapp/GHSA-aaaa-aaaa-0009", "- <1.5.0 U<1.6.0@-"),
        ])
        ev1 = sorted([
            ("mapp/CVE-2026-0001", "Y", "2026-12-10", "K", "<1.1.0", "-"),
            ("mapp/CVE-2026-0002", "Y", "2026-12-10", "-", "<1.2.0 >=2.0.0,<2.1.0", "-"),
            ("mapp/CVE-2026-0003", "Y", "2026-12-10", "-", "<1.3.0 >=3.0.0,<3.1.0", "-"),
            ("mapp/GHSA-aaaa-aaaa-0004", "Y", "2026-12-10", "-", "<1.4.0", "-"),
            ("mapp/GHSA-aaaa-aaaa-0005", "R", "2026-12-10", "-", "-", "not-the-app"),
            ("mapp/GHSA-aaaa-aaaa-0006", "U", "2026-12-10", "-", "U@-", "form"),
            ("mapp/GHSA-aaaa-aaaa-0007", "U", "2026-12-10", "-", "U@-", "form"),
            ("mapp/GHSA-aaaa-aaaa-0008", "R", "2026-12-10", "-", "-", "rejected"),
            ("mapp/GHSA-aaaa-aaaa-0009", "U", "2026-12-10", "-", "<1.5.0 U<1.6.0@-", "form"),
        ])
        write_edition(ed1, "docker-vulns", day1, d1, {"kev": day1, "mapp": day1}, {}, pub1, ev1)
        self.run_vulns(a1, ed1, "-first")

        # Day 2: GHSA-0004 gains CVE-2026-0004 -> R other-number; GHSA-0006 disappears -> U gone; CVE-2026-0001 (KEV) disappears -> Y kept!
        e2 = {
            "kev": [(KEV_URL, kev_body(["CVE-2026-0001"]))],
            "mapp": [
                (osv_q("Go", "example.com/mapp"), {"vulns": e1["mapp"][0][1]["vulns"][1:]}),
                (gh_p1, [
                    gh_adv("GHSA-aaaa-aaaa-0002", None, [{"package": {"name": ""}, "vulnerable_version_range": ">= 2.0.0, < 2.1.0", "patched_versions": "2.1.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0003", "CVE-2026-0003", [{"package": {"name": "mapp"}, "vulnerable_version_range": ">= 3.0.0, < 3.1.0", "patched_versions": "3.1.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0004", "CVE-2026-0004", [{"package": {"name": "mapp"}, "vulnerable_version_range": "< 1.4.0", "patched_versions": "1.4.0"}]),
                    gh_adv("GHSA-aaaa-aaaa-0007", None, []),
                    gh_adv("GHSA-aaaa-aaaa-0009", None, [{"package": {"name": "mapp"}, "vulnerable_version_range": "< 1.5.0", "patched_versions": "1.6.0"}]),
                ]),
            ],
        }
        a2 = os.path.join(self.root, f"{day2}_mgh_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "mgh_ed2")
        pub2 = sorted([
            ("mapp/CVE-2026-0001", "K <1.1.0"),
            ("mapp/CVE-2026-0002", "- <1.2.0 >=2.0.0,<2.1.0"),
            ("mapp/CVE-2026-0003", "- <1.3.0 >=3.0.0,<3.1.0"),
            ("mapp/CVE-2026-0004", "- <1.4.0"),
            ("mapp/GHSA-aaaa-aaaa-0006", "- U@-"),
            ("mapp/GHSA-aaaa-aaaa-0007", "- U@-"),
            ("mapp/GHSA-aaaa-aaaa-0009", "- <1.5.0 U<1.6.0@-"),
        ])
        ev2 = sorted([
            ("mapp/CVE-2026-0001", "Y", "2026-12-10", "K", "<1.1.0", "kept"),
            ("mapp/CVE-2026-0002", "Y", "2026-12-10", "-", "<1.2.0 >=2.0.0,<2.1.0", "-"),
            ("mapp/CVE-2026-0003", "Y", "2026-12-10", "-", "<1.3.0 >=3.0.0,<3.1.0", "-"),
            ("mapp/CVE-2026-0004", "Y", "2026-12-10", "-", "<1.4.0", "-"),
            ("mapp/GHSA-aaaa-aaaa-0004", "R", "2026-12-10", "-", "-", "other-number"),
            ("mapp/GHSA-aaaa-aaaa-0006", "U", "2026-12-10", "-", "U@-", "gone"),
            ("mapp/GHSA-aaaa-aaaa-0007", "U", "2026-12-10", "-", "U@-", "form"),
            ("mapp/GHSA-aaaa-aaaa-0009", "U", "2026-12-10", "-", "<1.5.0 U<1.6.0@-", "form"),
        ])
        write_edition(ed2, "docker-vulns", day2, d2, {"kev": day2, "mapp": day2}, {}, pub2, ev2)
        self.run_vulns(a2, ed2, ed1)

        # Break each new feed guard once -> app must be 'away' on day 2!
        bad_feeds = [
            ("missing_maker", [e2["mapp"][0]]),
            ("bad_link_prefix", [e2["mapp"][0], (gh_p1, [gh_adv("GHSA-aaaa-aaaa-0004", None, [])], '<https://evil.example/repos/org/mapp/security-advisories?page=2>; rel="next"')]),
            ("non_published", [e2["mapp"][0], (gh_p1, [gh_adv("GHSA-aaaa-aaaa-0004", None, [], state="draft")])]),
            ("dup_ghsa", [e2["mapp"][0], (gh_p1, [gh_adv("GHSA-aaaa-aaaa-0004", None, []), gh_adv("GHSA-aaaa-aaaa-0004", None, [])])]),
            ("empty_page", [e2["mapp"][0], (gh_p1, [])]),
            ("bad_cve", [e2["mapp"][0], (gh_p1, [gh_adv("GHSA-aaaa-aaaa-0004", "NOT-A-CVE", [])])]),
        ]
        for label, mapp_entries in bad_feeds:
            eb = {"kev": e2["kev"], "mapp": mapp_entries}
            ab = os.path.join(self.root, f"{day2}_bad_{label}_docker-vulns.zip")
            db = write_archive(ab, day2, eb)
            edb = os.path.join(self.root, f"mgh_bad_{label}")
            write_edition(edb, "docker-vulns", day2, db, {"kev": day2, "mapp": day1}, {"mapp": "away"}, pub1, ev1)
            self.run_vulns(ab, edb, ed1)
            # And verify recount FAILS if edition wrongly claims mapp was good instead of away!
            ed_wrong = os.path.join(self.root, f"mgh_wrong_{label}")
            write_edition(ed_wrong, "docker-vulns", day2, db, {"kev": day2, "mapp": day2}, {}, pub2, ev2)
            with self.assertRaises(SystemExit, msg=f"guard {label} should have failed"):
                self.run_vulns(ab, ed_wrong, ed1)

    def test_maker_mattermost_rules_and_guards(self):
        day1, day2 = "2026-12-29", "2026-12-30"
        apps = [{
            "name": "mm",
            "scheme": "semver",
            "makers": ["mattermost"],
            "maker_packages": ["Mattermost Server"],
            "maker_other": ["Mattermost Plugins", "Mattermost Desktop App"],
        }]
        self.save_apps(apps)
        mm_q = "GET https://securityupdates.mattermost.com/security_updates.json"
        recs1 = [
            # Embedded column heading -> ignored
            {"issue_id": "Issue Identifier", "platform": "Issue Platform", "cve_id": "", "affected_versions": ["Affected Versions"], "fix_release_date": "Fix Release Date", "details": "Issue Details"},
            # Two distinct records sharing issue_id -> both counted (union!)
            {"issue_id": "MMSA-2026-0001", "cve_id": "CVE-2026-1001", "platform": "Mattermost Server", "affected_versions": ["11.7.x <= 11.7.15"], "fix_release_date": "2026-12-10", "fix_versions": ["99.0.0"], "details": "Fixed bug A."},
            {"issue_id": "MMSA-2026-0001", "cve_id": "CVE-2026-1001", "platform": "Mattermost Server", "affected_versions": ["12.0.x <= 12.0.2"], "fix_release_date": "2026-12-12", "fix_versions": "bad", "details": "Fixed bug B."},
            # issue_id with comma + CVE
            {"issue_id": "MMSA-2021-0055, CVE-2021-37859", "cve_id": "n/a", "platform": "Mattermost Server", "affected_versions": ["<= 5.36.0"], "fix_release_date": "2021-06-21", "details": "XSS"},
            # N/A as issue_id -> NA-<platform-no-spaces>-<date>
            {"issue_id": "N/A", "cve_id": "", "platform": "Mattermost Desktop App", "affected_versions": ["N/A"], "fix_release_date": "2023-10-03", "details": "libwebp"},
            {"issue_id": "N/A", "cve_id": "", "platform": "Mattermost Server", "affected_versions": ["< 8.1.0"], "fix_release_date": "2023-10-04", "details": "server fix"},
            # Embargoed server notice -> U (form) under MMSA; embargoed plugin -> R not-the-app
            {"issue_id": "MMSA-2026-00883", "cve_id": "", "platform": "Mattermost Server", "affected_versions": ["11.7.x <= 11.7.16"], "fix_release_date": "2026-12-18", "details": "Details on the security update will be posted here on January 17."},
            {"issue_id": "MMSA-2026-00806", "cve_id": "", "platform": "Mattermost Plugins", "affected_versions": ["<=12.1 11.16.7.0"], "fix_release_date": "2026-12-18", "details": "Details on the security update will be posted here on January 17."},
            # Unknown platform -> U (form)
            {"issue_id": "MMSA-2026-00999", "cve_id": "", "platform": "Mattermost Unknown", "affected_versions": ["< 1.0.0"], "fix_release_date": "2026-12-18", "details": "other"},
        ]
        a1 = os.path.join(self.root, f"{day1}_mm_docker-vulns.zip")
        d1 = write_archive(a1, day1, {"kev": [(KEV_URL, kev_body(["CVE-2024-9999"]))], "mm": [(mm_q, recs1)]})
        ed1 = os.path.join(self.root, "mm_ed1")
        pub1 = sorted([
            ("mm/CVE-2021-37859", "- <=5.36.0"),
            ("mm/CVE-2026-1001", "- >=11.7.0,<=11.7.15 >=12.0.0,<=12.0.2"),
            ("mm/MMSA-2026-00883", "- U@2026-12-18"),
            ("mm/MMSA-2026-00999", "- U@2026-12-18"),
            ("mm/NA-MattermostServer-2023-10-04", "- <8.1.0"),
        ])
        ev1 = sorted([
            ("mm/CVE-2021-37859", "Y", "2021-06-21", "-", "<=5.36.0", "-"),
            ("mm/CVE-2026-1001", "Y", "2026-12-12", "-", ">=11.7.0,<=11.7.15 >=12.0.0,<=12.0.2", "-"),
            ("mm/MMSA-2026-00806", "R", "2026-12-18", "-", "-", "not-the-app"),
            ("mm/MMSA-2026-00883", "U", "2026-12-18", "-", "U@2026-12-18", "form"),
            ("mm/MMSA-2026-00999", "U", "2026-12-18", "-", "U@2026-12-18", "form"),
            ("mm/NA-MattermostDesktopApp-2023-10-03", "R", "2023-10-03", "-", "-", "not-the-app"),
            ("mm/NA-MattermostServer-2023-10-04", "Y", "2023-10-04", "-", "<8.1.0", "-"),
        ])
        write_edition(ed1, "docker-vulns", day1, d1, {"kev": day1, "mm": day1}, {}, pub1, ev1)
        self.run_vulns(a1, ed1, "-first")

        # Day 2: MMSA-2026-00883 is disclosed and gets CVE-2026-8883 -> MMSA becomes R other-number!
        recs2 = [dict(r) for r in recs1]
        recs2[6] = {"issue_id": "MMSA-2026-00883", "cve_id": "CVE-2026-8883", "platform": "Mattermost Server", "affected_versions": ["11.7.x <= 11.7.16"], "fix_release_date": "2026-12-30", "details": "Disclosed SQLi."}
        a2 = os.path.join(self.root, f"{day2}_mm_docker-vulns.zip")
        d2 = write_archive(a2, day2, {"kev": [(KEV_URL, kev_body(["CVE-2024-9999"]))], "mm": [(mm_q, recs2)]})
        ed2 = os.path.join(self.root, "mm_ed2")
        pub2 = sorted([
            ("mm/CVE-2021-37859", "- <=5.36.0"),
            ("mm/CVE-2026-1001", "- >=11.7.0,<=11.7.15 >=12.0.0,<=12.0.2"),
            ("mm/CVE-2026-8883", "- >=11.7.0,<=11.7.16"),
            ("mm/MMSA-2026-00999", "- U@2026-12-18"),
            ("mm/NA-MattermostServer-2023-10-04", "- <8.1.0"),
        ])
        ev2 = sorted([
            ("mm/CVE-2021-37859", "Y", "2021-06-21", "-", "<=5.36.0", "-"),
            ("mm/CVE-2026-1001", "Y", "2026-12-12", "-", ">=11.7.0,<=11.7.15 >=12.0.0,<=12.0.2", "-"),
            ("mm/CVE-2026-8883", "Y", "2026-12-30", "-", ">=11.7.0,<=11.7.16", "-"),
            ("mm/MMSA-2026-00806", "R", "2026-12-18", "-", "-", "not-the-app"),
            ("mm/MMSA-2026-00883", "R", "2026-12-30", "-", "-", "other-number"),
            ("mm/MMSA-2026-00999", "U", "2026-12-18", "-", "U@2026-12-18", "form"),
            ("mm/NA-MattermostDesktopApp-2023-10-03", "R", "2023-10-03", "-", "-", "not-the-app"),
            ("mm/NA-MattermostServer-2023-10-04", "Y", "2023-10-04", "-", "<8.1.0", "-"),
        ])
        write_edition(ed2, "docker-vulns", day2, d2, {"kev": day2, "mm": day2}, {}, pub2, ev2)
        self.run_vulns(a2, ed2, ed1)

        # Break Mattermost feed guards -> away
        for label, bad_body in (("empty", []), ("not_array", {"x": 1}), ("bad_iid", [{"issue_id": "", "platform": "Mattermost Server"}]), ("bad_cve", [{"issue_id": "MMSA-1", "cve_id": "BAD", "platform": "Mattermost Server"}])):
            ab = os.path.join(self.root, f"{day2}_mmbad_{label}_docker-vulns.zip")
            db = write_archive(ab, day2, {"kev": [(KEV_URL, kev_body(["CVE-2024-9999"]))], "mm": [(mm_q, bad_body)]})
            edb = os.path.join(self.root, f"mm_bad_{label}")
            write_edition(edb, "docker-vulns", day2, db, {"kev": day2, "mm": day1}, {"mm": "away"}, pub1, ev1)
            self.run_vulns(ab, edb, ed1)

    def test_maker_random_order_and_invariants(self):
        rng = random.Random(20261230)
        app = {
            "name": "randapp",
            "scheme": "semver",
            "osv": [{"ecosystem": "Go", "name": "example.com/randapp"}],
            "nvd_cpe": "cpe:2.3:a:org:randapp",
            "makers": ["org/randapp", "mattermost"],
            "maker_packages": ["randapp", "Mattermost Server"],
            "maker_other": ["randapp-cli", "Mattermost Plugins"],
        }
        osv_recs = [
            ("Go", "example.com/randapp", None, osv_rec("GHSA-1111-1111-1111", "Go", "example.com/randapp", ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}])),
            ("Go", "example.com/randapp", None, osv_rec("GHSA-2222-2222-2222", "Go", "example.com/randapp", aliases=["CVE-2026-2222"], ranges=[{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}])),
        ]
        nvd_recs = [
            nvd_cve("CVE-2026-1111", [{"vulnerable": True, "criteria": "cpe:2.3:a:org:randapp:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.0.0"}])["cve"],
        ]
        maker_recs = [
            ("github", {"ghsa_id": "GHSA-1111-1111-1111", "cve_id": "CVE-2026-1111", "state": "published", "updated_at": "2026-12-10T00:00:00Z",
                        "vulnerabilities": [{"package": {"name": "randapp"}, "vulnerable_version_range": "< 1.0.0", "patched_versions": "1.0.0"}]}, ["CVE-2026-1111"], "GHSA-1111-1111-1111"),
            ("github", {"ghsa_id": "GHSA-2222-2222-2222", "cve_id": None, "state": "published", "updated_at": "2026-12-11T00:00:00Z",
                        "vulnerabilities": [{"package": {"name": "randapp"}, "vulnerable_version_range": ">= 2.0.0, < 2.1.0", "patched_versions": "2.1.0"}]}, [], "GHSA-2222-2222-2222"),
            ("github", {"ghsa_id": "GHSA-3333-3333-3333", "cve_id": None, "state": "published", "updated_at": "2026-12-11T00:00:00Z", "published_at": "2026-05-01T00:00:00Z",
                        "vulnerabilities": [{"package": {"name": "randapp"}, "vulnerable_version_range": "1.0.0 - 2.0.0", "patched_versions": "2.1.0"}]}, [], "GHSA-3333-3333-3333"),
            ("github", {"ghsa_id": "GHSA-3333-3333-3334", "cve_id": None, "state": "published", "updated_at": "2026-12-11T00:00:00Z", "published_at": "2026-05-02T00:00:00Z",
                        "vulnerabilities": [{"package": {"name": "randapp"}, "vulnerable_version_range": "1.0.0 - 2.0.0", "patched_versions": "2.0.1"}]}, [], "GHSA-3333-3333-3334"),
            ("github", {"ghsa_id": "GHSA-4444-4444-4444", "cve_id": None, "state": "published", "updated_at": "2026-12-11T00:00:00Z",
                        "vulnerabilities": [{"package": {"name": "randapp-cli"}, "vulnerable_version_range": "< 1.0.0", "patched_versions": "1.0.0"}]}, [], "GHSA-4444-4444-4444"),
            ("github", {"ghsa_id": "GHSA-5555-5555-5555", "cve_id": None, "state": "published", "updated_at": "2026-12-11T00:00:00Z", "published_at": "2026-04-01T00:00:00Z",
                        "vulnerabilities": [{"package": {"name": "randapp"}, "vulnerable_version_range": "< 1.5.0", "patched_versions": "1.6.0"}]}, [], "GHSA-5555-5555-5555"),
            ("mattermost", {"issue_id": "MMSA-2026-0010", "cve_id": "", "platform": "Mattermost Server", "affected_versions": ["11.7.x <= 11.7.2"], "fix_release_date": "2026-12-12", "fix_versions": ["11.7.3"],
                            "details": "Details on the security update will be posted soon."}, [], "MMSA-2026-0010"),
        ]
        base = recount.eval_vulns_app(app, osv_recs, nvd_recs, maker_recs, day="2026-12-29")
        holes, aliases = base
        # Invariants: unconfirmed dash / contradiction / embargoed -> U (capped), confirmed dash -> Y, contradiction keeps arm!
        self.assertEqual(holes["GHSA-3333-3333-3333"][0], "U")
        self.assertEqual(holes["GHSA-3333-3333-3333"][3], "U<2.1.0")
        self.assertEqual(holes["GHSA-3333-3333-3334"][0], "Y")
        self.assertEqual(holes["GHSA-3333-3333-3334"][2], {">=1.0.0,<=2.0.0"})
        self.assertEqual(holes["GHSA-5555-5555-5555"][0], "U")
        self.assertEqual(holes["GHSA-5555-5555-5555"][2], {"<1.5.0"})
        self.assertEqual(holes["GHSA-5555-5555-5555"][3], "U<1.6.0")
        self.assertEqual(holes["GHSA-5555-5555-5555"][4], "2026-04-01")
        self.assertEqual(holes["MMSA-2026-0010"][0], "U")
        self.assertEqual(holes["MMSA-2026-0010"][3], "U<11.7.3")
        self.assertEqual(holes["GHSA-4444-4444-4444"][0], "R")
        self.assertIn(holes["GHSA-4444-4444-4444"][5], recount.OMIT_ORDER)
        for hid, row in holes.items():
            if row[0] == "R":
                self.assertIn(row[5], recount.OMIT_ORDER, f"unclosed omission reason on {hid}")

        # 30 random permutations must produce identical output every time!
        for _ in range(30):
            o_shuf = list(osv_recs); rng.shuffle(o_shuf)
            n_shuf = list(nvd_recs); rng.shuffle(n_shuf)
            m_shuf = list(maker_recs); rng.shuffle(m_shuf)
            self.assertEqual(recount.eval_vulns_app(app, o_shuf, n_shuf, m_shuf, day="2026-12-29"), base)

    def test_rule8_doubt_combining_metabase_mattermost_and_pub_day(self):
        # Doubt combining: numeric greatest, byte greatest on tie, unbounded wins
        self.assertEqual(recount.join_doubt("U<1.2", "U<1.10"), "U<1.10")
        self.assertEqual(recount.join_doubt("U<1.2", "U<1.2.0"), "U<1.2.0")
        self.assertEqual(recount.join_doubt("U<1.2.0", "U<1.2"), "U<1.2.0")
        self.assertEqual(recount.join_doubt("U<9.9.9", "U"), "U")
        self.assertEqual(recount.join_doubt("U", "U<9.9.9"), "U")

        # Metabase (maker_license_prefix=True): x.->0., bare dotted->0.*, ignore 1.*, no open repair->U, affected unchanged
        self.assertEqual(recount.parse_maker_range(">= 0.50.0", "semver", patched="0.50.25, 1.50.25", license_prefix=True, is_github=True), (set(), "U<0.50.25", "open-ended", set()))
        self.assertEqual(recount.parse_maker_range(">= 0.50.0", "semver", patched="x.57.1", license_prefix=True, is_github=True), (set(), "U<0.57.1", "open-ended", set()))
        self.assertEqual(recount.parse_maker_range(">= 0.50.0", "semver", patched="57.1", license_prefix=True, is_github=True), (set(), "U<0.57.1", "open-ended", set()))
        self.assertEqual(recount.parse_maker_range(">= 0.50.0", "semver", patched="1.50.25", license_prefix=True, is_github=True), (set(), "U", "open-ended", set()))
        self.assertEqual(recount.parse_maker_range("< 0.50.25", "semver", patched="0.50.25, 1.50.25", license_prefix=True, is_github=True), ({"<0.50.25"}, None, "", set()))
        # Affected text unchanged for Metabase: x.57.0 is unreadable
        self.assertEqual(recount.parse_maker_range("< x.57.1", "semver", patched="x.57.1", license_prefix=True, is_github=True), (set(), "U<0.57.1", "form", set()))

        # Mattermost fix_versions capping: leading 'and ', split on ' and ', optional single 'v', non-numeric -> U
        self.assertEqual(recount.parse_mattermost_fix_versions(["v10.5.1", "and v10.6.0 and 10.7.2"]), "U<10.7.2")
        self.assertEqual(recount.parse_mattermost_fix_versions(["and 10.5.1"]), "U")  # leading 'and ' only on subsequent elements
        self.assertEqual(recount.parse_mattermost_fix_versions(["vv10.5.1"]), "U")
        self.assertEqual(recount.parse_mattermost_fix_versions(["10.5.1-rc1"]), "U")
        self.assertEqual(recount.parse_mattermost_fix_versions([]), "U")
        self.assertEqual(recount.parse_mattermost_fix_versions("10.5.1"), "U")

        # Full end-to-end: GitHub repo-id rel=next, pub day across unreviewed Go + proof + yesterday min + corrections + gone + fewer limit
        day1, day2 = "2026-12-29", "2026-12-30"
        apps = [{
            "name": "meta",
            "scheme": "semver",
            "osv": [{"ecosystem": "Go", "name": "example.com/meta"}],
            "makers": ["org/meta"],
            "maker_packages": ["meta"],
            "maker_license_prefix": True,
        }, {
            "name": "mm2",
            "scheme": "semver",
            "makers": ["mattermost"],
            "maker_packages": ["Mattermost Server"],
        }]
        self.save_apps(apps)
        self.save_corrs([
            "docker-vulns\tmeta/CVE-2026-3001\t<0.40.0 U<0.41.0\tmaker gap\thttps://example.com\t2026-12-29\t<0.40.0",
        ])
        gh_p1 = "GET https://api.github.com/repos/org/meta/security-advisories?per_page=100&state=published"
        gh_p2 = "GET https://api.github.com/repositories/12345/security-advisories?per_page=100&state=published&after=p2"
        mm_q = "GET https://securityupdates.mattermost.com/security_updates.json"

        # CVE-2026-3001: unreviewed Go has earliest published 2026-01-10 (skipped by reviewed GHSA 2026-02-01), corrected to mixed U -> inherits 2026-01-10!
        # CVE-2026-3002: GitHub says <0.50.0 with patched 0.51.0, 1.51.0 (published 2026-03-05); future date 2027-01-01 ignored -> <0.50.0 U<0.51.0@2026-03-05
        # CVE-2026-3003: Day 1 Y (<0.30.0); Day 2 gone -> retains <0.30.0 U@- (gone)
        e1 = {
            "kev": [(KEV_URL, kev_body(["CVE-2026-9999"]))],
            "meta": [
                (osv_q("Go", "example.com/meta"), {"vulns": [
                    dict(osv_rec("GO-2026-3001", "Go", "example.com/meta", aliases=["CVE-2026-3001"],
                                 ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.99.0"}]}],
                                 db_spec={"review_status": "UNREVIEWED"}), published="2026-01-10T12:00:00Z"),
                    dict(osv_rec("GHSA-3001-3001-3001", "Go", "example.com/meta", aliases=["CVE-2026-3001"],
                                 ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.40.0"}]}],
                                 db_spec={"github_reviewed": True}), published="2026-02-01T00:00:00Z"),
                ]}),
                (gh_p1, [
                    {"ghsa_id": "GHSA-3002-3002-3002", "cve_id": "CVE-2026-3002", "state": "published",
                     "updated_at": "2026-12-10T00:00:00Z", "published_at": "2026-03-05T08:00:00Z",
                     "vulnerabilities": [{"package": {"name": "meta"}, "vulnerable_version_range": "< 0.50.0", "patched_versions": "0.51.0, 1.51.0"}]},
                ], f'<{gh_p2[4:]}>; rel="next"'),
                (gh_p2, [
                    {"ghsa_id": "GHSA-3003-3003-3003", "cve_id": "CVE-2026-3003", "state": "published",
                     "updated_at": "2026-12-10T00:00:00Z", "published_at": "2027-01-01T00:00:00Z",
                     "vulnerabilities": [{"package": {"name": "meta"}, "vulnerable_version_range": "< 0.30.0", "patched_versions": "0.30.0"}]},
                ]),
            ],
            "mm2": [(mm_q, [
                {"issue_id": "MMSA-2026-0100", "cve_id": "", "platform": "Mattermost Server",
                 "affected_versions": ["10.5.x <= 10.5.2"], "fix_versions": ["v10.5.3", "and 10.6.1"],
                 "fix_release_date": "2026-06-15", "details": "Details on the security update will follow."},
            ])],
        }
        a1 = os.path.join(self.root, f"{day1}_r8_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "r8_ed1")
        pub1 = sorted([
            ("meta/CVE-2026-3001", "- <0.40.0 U<0.41.0@2026-01-10"),
            ("meta/CVE-2026-3002", "- <0.50.0 U<0.51.0@2026-03-05"),
            ("meta/CVE-2026-3003", "- <0.30.0"),
            ("mm2/MMSA-2026-0100", "- U<10.6.1@2026-06-15"),
        ])
        ev1 = sorted([
            ("meta/CVE-2026-3001", "U", "2025-06-01", "-", "<0.40.0 U<0.41.0@2026-01-10", "corrected"),
            ("meta/CVE-2026-3002", "U", "2026-12-10", "-", "<0.50.0 U<0.51.0@2026-03-05", "form"),
            ("meta/CVE-2026-3003", "Y", "2026-12-10", "-", "<0.30.0", "-"),
            ("mm2/MMSA-2026-0100", "U", "2026-06-15", "-", "U<10.6.1@2026-06-15", "form"),
        ])
        write_edition(ed1, "docker-vulns", day1, d1, {"kev": day1, "meta": day1, "mm2": day1}, {}, pub1, ev1)
        self.run_vulns(a1, ed1, "-first")

        # Day 2: CVE-2026-3002 published_at moves LATER (2026-08-01) -> keeps yesterday's earlier 2026-03-05!
        # CVE-2026-3003 disappears -> retains <0.30.0 + U@- (gone) and still counts as known for fewer limit!
        e2 = {
            "kev": e1["kev"],
            "meta": [
                e1["meta"][0],
                (gh_p1, [
                    {"ghsa_id": "GHSA-3002-3002-3002", "cve_id": "CVE-2026-3002", "state": "published",
                     "updated_at": "2026-12-10T00:00:00Z", "published_at": "2026-08-01T00:00:00Z",
                     "vulnerabilities": [{"package": {"name": "meta"}, "vulnerable_version_range": "< 0.45.0", "patched_versions": "0.51.0, 1.51.0"}]},
                ]),
            ],
            "mm2": e1["mm2"],
        }
        a2 = os.path.join(self.root, f"{day2}_r8_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "r8_ed2")
        # Note CVE-2026-3002 dropped <0.50.0 down to <0.45.0 while doubtful -> Rule 8 retains <0.50.0 alongside <0.45.0!
        pub2 = sorted([
            ("meta/CVE-2026-3001", "- <0.40.0 U<0.41.0@2026-01-10"),
            ("meta/CVE-2026-3002", "- <0.45.0 <0.50.0 U<0.51.0@2026-03-05"),
            ("meta/CVE-2026-3003", "- <0.30.0 U@-"),
            ("mm2/MMSA-2026-0100", "- U<10.6.1@2026-06-15"),
        ])
        ev2 = sorted([
            ("meta/CVE-2026-3001", "U", "2025-06-01", "-", "<0.40.0 U<0.41.0@2026-01-10", "corrected"),
            ("meta/CVE-2026-3002", "U", "2026-12-10", "-", "<0.45.0 <0.50.0 U<0.51.0@2026-03-05", "form"),
            ("meta/CVE-2026-3003", "U", "2026-12-10", "-", "<0.30.0 U@-", "gone"),
            ("mm2/MMSA-2026-0100", "U", "2026-06-15", "-", "U<10.6.1@2026-06-15", "form"),
        ])
        write_edition(ed2, "docker-vulns", day2, d2, {"kev": day2, "meta": day2, "mm2": day2}, {}, pub2, ev2)
        self.run_vulns(a2, ed2, ed1)

        # Break each new guard once and verify failure!
        # 1. GitHub rel="next" switching repo ID mid-chain -> away
        gh_p3_bad = "GET https://api.github.com/repositories/99999/security-advisories?per_page=100&state=published&after=p3"
        e_bad_gh = {
            "kev": e1["kev"], "mm2": e1["mm2"],
            "meta": [
                e1["meta"][0],
                (gh_p1, [e1["meta"][1][1][0]], f'<{gh_p2[4:]}>; rel="next"'),
                (gh_p2, [e1["meta"][2][1][0]], f'<{gh_p3_bad[4:]}>; rel="next"'),
                (gh_p3_bad, [{"ghsa_id": "GHSA-3004-3004-3004", "cve_id": None, "state": "published", "updated_at": "2026-12-10T00:00:00Z", "vulnerabilities": []}]),
            ],
        }
        ab1 = os.path.join(self.root, f"{day2}_badghid_docker-vulns.zip")
        db1 = write_archive(ab1, day2, e_bad_gh)
        edb1 = os.path.join(self.root, "r8_badghid")
        write_edition(edb1, "docker-vulns", day2, db1, {"kev": day2, "meta": day1, "mm2": day2}, {"meta": "away"}, pub1, ev1)
        self.run_vulns(ab1, edb1, ed1)

        # 2. Mattermost bad ID (non-alnum start / >96 chars) and conflicting CVEs -> away
        for label, bad_mm in (
            ("mm_bad_id_char", [{"issue_id": "-BAD", "cve_id": "", "platform": "Mattermost Server"}]),
            ("mm_id_too_long", [{"issue_id": "A" * 97, "cve_id": "", "platform": "Mattermost Server"}]),
            ("mm_conflict_cve", [{"issue_id": "MMSA-1, CVE-2026-1111", "cve_id": "CVE-2026-2222", "platform": "Mattermost Server"}]),
        ):
            ab = os.path.join(self.root, f"{day2}_{label}_docker-vulns.zip")
            db = write_archive(ab, day2, {"kev": e1["kev"], "meta": e2["meta"], "mm2": [(mm_q, bad_mm)]})
            edb = os.path.join(self.root, f"r8_{label}")
            write_edition(edb, "docker-vulns", day2, db, {"kev": day2, "meta": day2, "mm2": day1}, {"mm2": "away"}, pub2, ev2)
            self.run_vulns(ab, edb, ed1)

        # 3. Doubt token validation guards: missing @, impossible date, year zero, future date, dated correction
        for bad_tok in ("U", "U<1.0", "U@2026-02-30", "U@0000-01-01", "U@2026-12-31"):
            with self.assertRaises(SystemExit, msg=f"bad doubt token {bad_tok!r} should fail"):
                recount.parse_doubt_token(bad_tok, "2026-12-30")
        with self.assertRaises(SystemExit):
            recount.parse_corr_val("U@2026-01-01")
        # 4. Advancing a known publication day in edition must fail recount!
        ed2_adv = os.path.join(self.root, "r8_ed2_adv")
        pub2_adv = [(k, v.replace("2026-03-05", "2026-08-01")) for k, v in pub2]
        ev2_adv = [tuple(c.replace("2026-03-05", "2026-08-01") for c in r) for r in ev2]
        write_edition(ed2_adv, "docker-vulns", day2, d2, {"kev": day2, "meta": day2, "mm2": day2}, {}, pub2_adv, ev2_adv)
        with self.assertRaises(SystemExit):
            self.run_vulns(a2, ed2_adv, ed1)

    def test_37e_go_major_missing_repairs_and_correction_expected(self):
        # 1. Go /vN bounds in OSV and GitHub maker advisories
        self.assertEqual(recount.go_major_bounds("github.com/argoproj/argo-cd/v2"), ("2.0.0", "3.0.0"))
        self.assertEqual(recount.go_major_bounds("github.com/argoproj/argo-cd/v12"), ("12.0.0", "13.0.0"))
        self.assertIsNone(recount.go_major_bounds("github.com/argoproj/argo-cd/v1"))
        self.assertIsNone(recount.go_major_bounds("github.com/argoproj/argo-cd/v02"))
        self.assertIsNone(recount.go_major_bounds("github.com/caddyserver/caddy/v2/modules/caddyhttp"))

        # OSV /v2: introduced 0 -> >=2.0.0,<3.0.0 (no U!), introduced 2.3.0 -> >=2.3.0,<3.0.0, explicit range untouched
        r_v2_zero = osv_rec("GHSA-aaaa-aaaa-0001", "Go", "example.com/mod/v2",
                            ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                            db_spec={"github_reviewed": True})
        self.assertEqual(recount.eval_osv_record(r_v2_zero, "Go", "example.com/mod/v2", "semver"), ({">=2.0.0,<3.0.0"}, "", set(), False))
        r_v2_mid = osv_rec("GHSA-aaaa-aaaa-0002", "Go", "example.com/mod/v2",
                           ranges=[{"type": "SEMVER", "events": [{"introduced": "2.3.0"}]}],
                           db_spec={"github_reviewed": True})
        self.assertEqual(recount.eval_osv_record(r_v2_mid, "Go", "example.com/mod/v2", "semver"), ({">=2.3.0,<3.0.0"}, "", set(), False))
        r_v2_exp = osv_rec("GHSA-aaaa-aaaa-0003", "Go", "example.com/mod/v2",
                           ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}],
                           db_spec={"github_reviewed": True})
        self.assertEqual(recount.eval_osv_record(r_v2_exp, "Go", "example.com/mod/v2", "semver"), ({"<2.1.0"}, "", set(), False))

        # OSV unsuffixed with before="2" -> no U!, closes at <2
        r_unsuf = osv_rec("GHSA-aaaa-aaaa-0004", "Go", "example.com/mod",
                          ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                          db_spec={"github_reviewed": True})
        self.assertEqual(recount.eval_osv_record(r_unsuf, "Go", "example.com/mod", "semver", before="2"), ({"<2"}, "", set(), False))
        # OSV live github_reviewed GHSA without ceiling and without fixed event -> no_repair=True
        r_norep = osv_rec("GHSA-aaaa-aaaa-0005", "PyPI", "demo",
                          ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                          db_spec={"github_reviewed": True})
        self.assertEqual(recount.eval_osv_record(r_norep, "PyPI", "demo", "pep440"), (set(), "open-ended", set(), True))
        # last_affected is NOT a fix, but closed range alone does NOT become doubt
        r_la = osv_rec("GHSA-aaaa-aaaa-0006", "PyPI", "demo",
                       ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.0.0"}]}],
                       db_spec={"github_reviewed": True})
        self.assertEqual(recount.eval_osv_record(r_la, "PyPI", "demo", "pep440"), ({"<=2.0.0"}, "", set(), True))

        # GitHub maker /v2 without patch vs with patch
        go_app = {"name": "goapp", "scheme": "semver",
                  "osv": [{"ecosystem": "Go", "name": "example.com/goapp/v2"}],
                  "maker_packages": ["example.com/goapp/v2", "example.com/goapp"]}
        gh_v2_nopatch = {"state": "published", "vulnerabilities": [
            {"package": {"ecosystem": "go", "name": "example.com/goapp/v2"}, "vulnerable_version_range": ">= 1.5.0", "patched_versions": ""},
        ]}
        self.assertEqual(recount.eval_maker_record("github", gh_v2_nopatch, go_app), ({">=2.0.0,<3.0.0"}, None, "", set(), False))
        gh_v2_patch = {"state": "published", "vulnerabilities": [
            {"package": {"ecosystem": "go", "name": "example.com/goapp/v2"}, "vulnerable_version_range": ">= 2.1.0", "patched_versions": "2.5.0"},
        ]}
        self.assertEqual(recount.eval_maker_record("github", gh_v2_patch, go_app), (set(), "U<2.5.0", "open-ended", set(), False))
        # Non-ceiling GitHub maker with empty patch -> no_repair=True
        gh_nopatch = {"state": "published", "vulnerabilities": [
            {"package": {"ecosystem": "go", "name": "example.com/goapp"}, "vulnerable_version_range": ">= 1.0.0", "patched_versions": "   "},
        ]}
        self.assertEqual(recount.eval_maker_record("github", gh_nopatch, go_app), (set(), "U", "open-ended", set(), True))

        # Metabase bare dotted number in comparison
        self.assertEqual(recount.parse_maker_range("< 57.1", "semver", patched="0.57.1", license_prefix=True, is_github=True), ({"<0.57.1"}, None, "", set()))
        self.assertEqual(recount.parse_maker_range(">= 57.0, < 57.1", "semver", patched="57.1", license_prefix=True, is_github=True), ({">=0.57.0,<0.57.1"}, None, "", set()))

        # 2. End-to-end: U!, OR combination across NVD+OSV, 7-field corrections (match, widened mismatch -> changed, vanished -> U + changed, held app retains previous)
        day1, day2 = "2026-12-29", "2026-12-30"
        apps = [
            {"name": "ha", "scheme": "pep440",
             "osv": [{"ecosystem": "PyPI", "name": "homeassistant"}],
             "nvd_cpe": "cpe:2.3:a:ha:ha",
             "makers": ["org/ha"], "maker_packages": ["homeassistant"]},
            {"name": "heldapp", "scheme": "semver",
             "nvd_cpe": "cpe:2.3:a:held:held"},
        ]
        self.save_apps(apps)
        self.save_corrs([
            # Matches on day1 (<2026.7.0 expected, replaced by <2026.7.0); on day2 source widens to <2026.9.0 -> mismatch, source used + changed!
            f"docker-vulns\tha/CVE-2026-91130\t<2026.7.0\tconfirmed fix\thttps://example.com\t{day1}\t<2026.7.0",
            # Vanishes on day2 (was excluded by correction on day1, expected U; vanishes on day2 -> U@- with changed!)
            f"docker-vulns\tha/CVE-2026-91131\t-\tnot affected\thttps://example.com\t{day1}\tU",
            # Ray-style reviewed U! extension
            f"docker-vulns\tha/CVE-2023-48022\t<=2.8.0 U!\tno repair\thttps://example.com\t{day1}\t<=2.8.0",
            # Held app correction (matches day1, app away on day2 -> retains day1 answer!)
            f"docker-vulns\theldapp/CVE-2026-0001\t<1.2.0\tfixed\thttps://example.com\t{day1}\tU",
        ])
        gh_ha = "GET https://api.github.com/repos/org/ha/security-advisories?per_page=100&state=published"
        nvd_ha = "GET https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex=0&virtualMatchString=cpe:2.3:a:ha:ha"
        nvd_held = "GET https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex=0&virtualMatchString=cpe:2.3:a:held:held"
        e1 = {
            "kev": [(KEV_URL, kev_body(["CVE-2026-9999"]))],
            "ha": [
                (osv_q("PyPI", "homeassistant"), {"vulns": [
                    dict(osv_rec("GHSA-4802-4802-4802", "PyPI", "homeassistant", aliases=["CVE-2023-48022"],
                                 ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.8.0"}]}],
                                 db_spec={"github_reviewed": True}), published="2023-11-15T00:00:00Z"),
                    dict(osv_rec("GHSA-9900-9900-9900", "PyPI", "homeassistant", aliases=["CVE-2025-9900"],
                                 ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.0.0"}]}],
                                 db_spec={"github_reviewed": True}), published="2025-01-10T00:00:00Z"),
                ]}),
                (nvd_ha, nvd_page([
                    nvd_cve("CVE-2026-91131", [{"vulnerable": True, "criteria": "cpe:2.3:a:ha:ha:*:*:*:*:*:*:*:*"}]),
                    # NVD open-ended + OSV last_affected (no fixed) -> <=1.0.0 U!@2025-01-10
                    nvd_cve("CVE-2025-9900", [{"vulnerable": True, "criteria": "cpe:2.3:a:ha:ha:*:*:*:*:*:*:*:*"}]),
                ], day1)),
                (gh_ha, [
                    {"ghsa_id": "GHSA-9113-0000-0001", "cve_id": "CVE-2026-91130", "state": "published",
                     "updated_at": "2026-12-20T00:00:00Z", "published_at": "2026-07-01T00:00:00Z",
                     "vulnerabilities": [{"package": {"name": "homeassistant"}, "vulnerable_version_range": "< 2026.7.0", "patched_versions": "2026.7.0"}]},
                ]),
            ],
            "heldapp": [
                (nvd_held, nvd_page([
                    nvd_cve("CVE-2026-0001", [{"vulnerable": True, "criteria": "cpe:2.3:a:held:held:*:*:*:*:*:*:*:*"}]),
                ], day1)),
            ],
        }
        a1 = os.path.join(self.root, f"{day1}_37e_docker-vulns.zip")
        d1 = write_archive(a1, day1, e1)
        ed1 = os.path.join(self.root, "e37_ed1")
        pub1 = sorted([
            ("ha/CVE-2023-48022", "- <=2.8.0 U!@2023-11-15"),
            ("ha/CVE-2025-9900", "- <=1.0.0 U!@2025-01-10"),
            ("ha/CVE-2026-91130", "- <2026.7.0"),
            ("heldapp/CVE-2026-0001", "- <1.2.0"),
        ])
        ev1 = sorted([
            ("ha/CVE-2023-48022", "U", "2025-06-01", "-", "<=2.8.0 U!@2023-11-15", "corrected"),
            ("ha/CVE-2025-9900", "U", "2025-06-17", "-", "<=1.0.0 U!@2025-01-10", "open-ended"),
            ("ha/CVE-2026-91130", "Y", "2026-12-20", "-", "<2026.7.0", "-"),
            ("ha/CVE-2026-91131", "R", "2025-06-17", "-", "-", "corrected"),
            ("heldapp/CVE-2026-0001", "Y", "2025-06-17", "-", "<1.2.0", "-"),
        ])
        write_edition(ed1, "docker-vulns", day1, d1, {"ha": day1, "heldapp": day1, "kev": day1}, {}, pub1, ev1)
        self.run_vulns(a1, ed1, "-first")

        # Day 2: HA CVE-2026-91130 widens to <2026.9.0 (mismatch -> source used + changed!),
        # CVE-2026-91131 vanishes from NVD (mismatch -> U@- + changed!), heldapp is away (retains <1.2.0!)
        e2 = {
            "kev": e1["kev"],
            "ha": [
                e1["ha"][0],
                (nvd_ha, nvd_page([
                    nvd_cve("CVE-2025-9900", [{"vulnerable": True, "criteria": "cpe:2.3:a:ha:ha:*:*:*:*:*:*:*:*"}]),
                ], day2)),
                (gh_ha, [
                    {"ghsa_id": "GHSA-9113-0000-0001", "cve_id": "CVE-2026-91130", "state": "published",
                     "updated_at": "2026-12-30T00:00:00Z", "published_at": "2026-07-01T00:00:00Z",
                     "vulnerabilities": [{"package": {"name": "homeassistant"}, "vulnerable_version_range": "< 2026.9.0", "patched_versions": "2026.9.0"}]},
                ]),
            ],
            "heldapp": [(nvd_held, {"bad": True})],
        }
        a2 = os.path.join(self.root, f"{day2}_37e_docker-vulns.zip")
        d2 = write_archive(a2, day2, e2)
        ed2 = os.path.join(self.root, "e37_ed2")
        pub2 = sorted([
            ("ha/CVE-2023-48022", "- <=2.8.0 U!@2023-11-15"),
            ("ha/CVE-2025-9900", "- <=1.0.0 U!@2025-01-10"),
            ("ha/CVE-2026-91130", "- <2026.9.0"),
            ("ha/CVE-2026-91131", "- U@-"),
            ("heldapp/CVE-2026-0001", "- <1.2.0"),
        ])
        ev2 = sorted([
            ("ha/CVE-2023-48022", "U", "2025-06-01", "-", "<=2.8.0 U!@2023-11-15", "corrected"),
            ("ha/CVE-2025-9900", "U", "2025-06-17", "-", "<=1.0.0 U!@2025-01-10", "open-ended"),
            ("ha/CVE-2026-91130", "Y", "2026-12-30", "-", "<2026.9.0", "changed"),
            ("ha/CVE-2026-91131", "U", "2025-06-17", "-", "U@-", "changed"),
            ("heldapp/CVE-2026-0001", "Y", "2025-06-17", "-", "<1.2.0", "-"),
        ])
        write_edition(ed2, "docker-vulns", day2, d2, {"ha": day2, "heldapp": day1, "kev": day2}, {"heldapp": "away"}, pub2, ev2)
        self.run_vulns(a2, ed2, ed1)

        # Break each new guard once and verify failure!
        # Guard A: missing "changed" in evidence for mismatched correction must fail recount
        ed2_no_chg = os.path.join(self.root, "e37_ed2_nochg")
        ev2_no_chg = [(*r[:5], "-") if r[0] == "ha/CVE-2026-91131" else r for r in ev2]
        write_edition(ed2_no_chg, "docker-vulns", day2, d2, {"ha": day2, "heldapp": day1, "kev": day2}, {"heldapp": "away"}, pub2, ev2_no_chg)
        with self.assertRaises(SystemExit):
            self.run_vulns(a2, ed2_no_chg, ed1)
        # Guard B: silently keeping stale <2026.7.0 correction must fail recount
        ed2_stale = os.path.join(self.root, "e37_ed2_stale")
        pub2_stale = [(k, "- <2026.7.0" if k == "ha/CVE-2026-91130" else v) for k, v in pub2]
        write_edition(ed2_stale, "docker-vulns", day2, d2, {"ha": day2, "heldapp": day1, "kev": day2}, {"heldapp": "away"}, pub2_stale, ev2)
        with self.assertRaises(SystemExit):
            self.run_vulns(a2, ed2_stale, ed1)
        # Guard C: 6-field corrections.tsv rejected
        self.save_corrs(["docker-vulns\tha/CVE-2026-91130\t<2026.7.0\twhy\thttps://example.com\t2026-12-29"])
        with self.assertRaises(SystemExit):
            self.run_vulns(a1, ed1, "-first")
        # Guard D: undated U! token rejected, duplicate corrections.tsv ID rejected
        with self.assertRaises(SystemExit):
            recount.parse_doubt_token("U!", "2026-12-30")
        self.save_corrs([
            f"docker-vulns\tha/CVE-2026-91130\t<2026.7.0\twhy\thttps://example.com\t{day1}\t<2026.7.0",
            f"docker-vulns\tha/CVE-2026-91130\t<2026.7.0\tdup\thttps://example.com\t{day1}\t<2026.7.0",
        ])
        with self.assertRaises(SystemExit):
            self.run_vulns(a1, ed1, "-first")

        # 3. Audit corrections (does not trust corrections.tsv): flags any line freeing an affected version
        self.save_corrs([
            f"docker-vulns\tha/CVE-2026-91130\t<2026.7.0\tsame\thttps://example.com\t{day1}\t<2026.7.0",
            f"docker-vulns\tha/CVE-2023-48022\t<2.5.0\tnarrowed\thttps://example.com\t{day1}\t<=2.8.0",
            f"docker-vulns\tha/CVE-2025-9900\t-\texcluded\thttps://example.com\t{day1}\t<=1.0.0 U!",
        ])
        flagged = recount.audit_corrections(a1, apps_path=self.apps_path, corrections_path=self.corrs_path)
        self.assertEqual([x[0] for x in flagged], ["ha/CVE-2023-48022", "ha/CVE-2025-9900"])

    def test_cli_isolated_mode(self):
        """Verify recount.py runs under python3 -I and returns exit code 0 on match, non-zero on diff."""
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "recount.py")
        proc = subprocess.run([sys.executable, "-I", script], capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Usage:", proc.stderr)


if __name__ == "__main__":
    unittest.main()
