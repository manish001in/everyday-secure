package main

import (
	"regexp"
	"time"
)

// kind is one of the lists. All rules that DESIGN.md gives for only one of them
// stand here or ask malware().
type kind struct {
	name      string // of the list, and of its two files
	notice    string // travels inside the files, because the licences ask for it
	archive   *regexp.Regexp
	rowID     *regexp.Regexp
	ecosystem string // how OSV calls the registry, for the malware lists
	rangeType string
	source    source
	web       *web // tests put their own here

	quiet      time.Duration // so old may the latest change of any record be
	known      int           // definite lines a full list has at least
	maxRows    int           // override maxRows when non-zero
	maxUnclear int           // override maxUnclear when non-zero
	years      map[string]int
	records    int               // of OpenSSF that are not withdrawn, at least
	names      int               // of Datadog, at least
	famous     map[string]string // what the list must say. If not, the job no longer understands its source.
	trusted    []string          // packages of which it must never accuse every version
}

func (k *kind) malware() bool     { return k.ecosystem != "" }
func (k *kind) dockerFP() bool    { return k == &dockerFP }
func (k *kind) dockerVulns() bool { return k == &dockerVulns }
func (k *kind) docker() bool      { return k.dockerFP() || k.dockerVulns() }

func (k *kind) rowLimit() int {
	if k.maxRows > 0 {
		return k.maxRows
	}
	return maxRows
}

func (k *kind) unclearLimit() int {
	if k.maxUnclear > 0 {
		return k.maxUnclear
	}
	return maxUnclear
}

func (k *kind) listFile() string     { return k.name + ".tsv.gz" }
func (k *kind) evidenceFile() string { return k.name + "-evidence.tsv" }
func (k *kind) listFormat() string   { return k.name + "-list-1" }
func (k *kind) proofFormat() string  { return k.name + "-evidence-1" }

var kinds = map[string]*kind{
	risk.name:        &risk,
	npm.name:         &npm,
	pypi.name:        &pypi,
	dockerFP.name:    &dockerFP,
	dockerVulns.name: &dockerVulns,
}

// risk: the years are those of 28 November 2026. They count published and
// rejected records, which never leave the CVE List.
var risk = kind{
	name: "risk",
	// MITRE's terms ask for this in every copy.
	notice:  "CVE List: Copyright © The MITRE Corporation. MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.",
	archive: regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})_all_CVEs_at_midnight\.zip\.zip$`),
	rowID:   recordID,
	source: source{
		api:   "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=50",
		files: "https://github.com/CVEProject/cvelistV5/releases/download/",
	},
	quiet: staleAfter,
	known: 225_000,
	years: map[string]int{
		"1999": 1579, "2000": 1243, "2001": 1556, "2002": 2393, "2003": 1555, "2004": 2707, "2005": 4770,
		"2006": 7145, "2007": 6580, "2008": 7179, "2009": 5054, "2010": 5251, "2011": 4900, "2012": 5946,
		"2013": 6836, "2014": 9011, "2015": 8787, "2016": 10658, "2017": 17114, "2018": 17822, "2019": 17689,
		"2020": 21142, "2021": 23501, "2022": 27644, "2023": 31517, "2024": 39384, "2025": 45552, "2026": 98821,
	},
	famous: map[string]string{
		"CVE-2014-0160":  "N", // Heartbleed: automatable, but only partial impact
		"CVE-2017-0144":  "N", // EternalBlue: total impact, but not automatable
		"CVE-2021-44228": "Y", // Log4Shell
	},
}

const (
	malwareNotice = "Known malware by name, from OpenSSF's malicious-packages (through OSV.dev) and Datadog's malicious-software-packages-dataset (Copyright 2023-Present Datadog, Inc.), joined, shortened and changed. Both under the Apache License 2.0, http://www.apache.org/licenses/LICENSE-2.0, without warranties of any kind."
	osv           = "https://storage.googleapis.com/osv-vulnerabilities/"
	manifests     = "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/samples/"
	quietSource   = 5 * 24 * time.Hour
)

var npm = kind{
	name:      "malware-npm",
	notice:    malwareNotice + " npm's own placeholders, 0.0.1-security and 0.0.1-security.NUMBER, are never meant.",
	archive:   regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})_npm\.zip$`),
	rowID:     malwareRow,
	ecosystem: "npm",
	rangeType: "SEMVER",
	source:    source{api: osv + "npm/all.zip", files: manifests + "npm/manifest.json"},
	quiet:     quietSource,
	known:     220_000,
	records:   220_000,
	names:     48_000,
	famous: map[string]string{
		"flatmap-stream": whole,
		"debug":          "4.4.2",
		"axios":          "1.14.1",
		"art-template":   "4.13.5", // only Datadog still says so
	},
	trusted: []string{
		"supports-color", "debug", "chalk", "tslib", "readable-stream", "yargs", "inherits", "postcss", "lru-cache", "glob",
		"react", "lodash", "express", "axios", "typescript", "webpack", "eslint", "@babel/types", "@types/node", "supabase",
	},
}

var pypi = kind{
	name:      "malware-pypi",
	notice:    malwareNotice,
	archive:   regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})_PyPI\.zip$`),
	rowID:     malwareRow,
	ecosystem: "PyPI",
	rangeType: "ECOSYSTEM",
	source:    source{api: osv + "PyPI/all.zip", files: manifests + "pypi/manifest.json"},
	quiet:     quietSource,
	known:     12_000,
	records:   12_000,
	names:     1_700,
	famous: map[string]string{
		"litellm":     "1.82.7",
		"lightning":   "2.6.2",
		"ultralytics": "8.3.41", // only Datadog says so
	},
	trusted: []string{
		"boto3", "packaging", "typing-extensions", "certifi", "idna", "urllib3", "requests", "cryptography", "pyyaml", "numpy",
		"pydantic", "click", "setuptools", "pytest", "pandas", "fastapi", "django", "flask", "pillow", "litellm",
	},
}
