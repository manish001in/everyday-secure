# Lists of risky security holes and known malware

These files are for programs that check a computer without telling anybody what is on it: they fetch a whole list and look things up at home.

**Early state:** this repository is being set up. The lists are not updated every day yet. The line `source` at the top of each list says which day it is from.

| List | Answers |
|---|---|
| `risk` | Can attackers automate the attack on this security hole **and** is the technical impact total? As judged by the US agency CISA. |
| `malware-npm`, `malware-pypi` | Is this package from npm or PyPI known to be malware, and in which versions? As reported by OpenSSF and Datadog. |
| `docker-fingerprints` | Which of 37 self-hosted Docker apps, and which version, does an image belong to? |
| `docker-vulns` | Which versions of those 37 apps have known security holes, and which holes are being attacked? |

Each list has two files: `NAME.tsv.gz` for programs, and `NAME-evidence.tsv`, which shows where each entry comes from.

## How to read them

| Mark | Meaning |
|---|---|
| `Y`, `N` in `risk` | `Y`: automatable and total impact. `N`: not both. A hole marked `N` can still be serious. |
| `U` | Not known. |
| `K` in `docker-vulns` | CISA knows of attacks on this hole. |
| `*` in the malware lists | Every version is known malware. |
| `?` in the malware lists | **Not known. This is no accusation:** a source names the package, but nobody confirms it or the record is unclear. |

- **No entry does not mean harmless.** It only means that no source names it.
- **Only the versions named are meant.** Many of these packages are honest ones that somebody took over for a short time.
- **The sources make mistakes** and correct them later. Until the next edition, a mistake stands here too.

This repository holds no malware, only names and versions. Sources, copyright and licences: [SOURCES.md](SOURCES.md).
