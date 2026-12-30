# Sources and licences

| What | From | Terms |
|---|---|---|
| All records, from one full daily release | [CVE List](https://github.com/CVEProject/cvelistV5) of the CVE Program | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse), below |
| The judgements inside those records | CISA's [Vulnrichment](https://github.com/cisagov/vulnrichment) | [CC0 1.0](https://github.com/cisagov/vulnrichment/blob/develop/LICENSE) |
| Known malware in npm and PyPI | OpenSSF's [malicious-packages](https://github.com/ossf/malicious-packages), read from [OSV.dev](https://google.github.io/osv.dev/data/) | [Apache License 2.0](https://github.com/ossf/malicious-packages/blob/main/LICENSE) |
| The same | Datadog's [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset), only the two manifests | [Apache License 2.0](https://github.com/DataDog/malicious-software-packages-dataset/blob/main/LICENSE) |
| The meaning of the two questions | CERT's [SSVC](https://certcc.github.io/SSVC/) | only linked, not copied |
| Public container tag/manifest digests (37 apps) | Docker Hub, Quay.io, GitHub Container Registry (GHCR), GitHub Releases | public tag/manifest metadata only; no image layers downloaded |
| Security holes of Docker apps, where OSV.dev has their packages | [OSV.dev](https://google.github.io/osv.dev/data/) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) / [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) |
| Security holes of all 37 Docker apps | NIST [NVD API v2](https://nvd.nist.gov/developers/vulnerabilities) | U.S. Government public domain (17 U.S.C. § 105) |
| Docker makers’ own notices | [GitHub repository advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories) and [Mattermost](https://securityupdates.mattermost.com/security_updates.json) | Only identifiers and version facts in public files. [Feed selection](MAKER-AUDIT.md) |
| Actively exploited holes (KEV flag) | CISA [Known Exploited Vulnerabilities](https://github.com/cisagov/kev-data) | [CC0 1.0](https://github.com/cisagov/kev-data/blob/develop/LICENSE) |

These lists are not made, checked or approved by MITRE, the CVE Program, CISA, NIST, OpenSSF, OSV.dev or Datadog. This product uses data from the NVD API but is not endorsed or certified by the NVD.

## What the Apache License asks

Every copy must come with the licence, keep the notices, and say that something was changed. We join the two sources, keep only names and versions, and mark what is not confirmed. Datadog's notice says:

> Malicious Software Packages. Copyright 2023-Present Datadog, Inc. This product includes software developed at Datadog (https://www.datadoghq.com/).

The `notice` line in the files names both sources, the change and the licence, and must stay there. **The full text of the licence must lie in this repository as `LICENSE-APACHE-2.0`.** This repository holds no malware, only names and versions.

## What MITRE's terms ask

You may copy, change and pass on CVE data for free, for any purpose. In return, every copy must carry MITRE's copyright line and this licence. That is why both stand in the `notice` line of the files and must stay there.

> Copyright © The MITRE Corporation.
>
> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

MITRE gives no warranty of any kind. The full text is in the terms linked above.

The records in `testdata/records` are unchanged copies from the release of 28 December 2026, under the same terms.
