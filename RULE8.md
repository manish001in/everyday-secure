# What changed when a warning could keep its versions

29 December 2026 UTC, 37 apps. This supersedes the outcome table in
[the first maker replay](MAKER-AUDIT.md#what-the-lists-said-before-rule-8). Both ZIPs are
from that replay, including its reconstructed GitHub page boundaries.
No requests, image pulls or publication. The [reader contract](DESIGN.md#which-holes-a-day-shows)
follows GitHub's separate [affected and patched fields](https://docs.github.com/en/rest/security-advisories/repository-advisories).

The three attacked warnings survived. Grafana CVE-2021-39226 keeps the
NVD branches and the maker's inclusive 8.1.5 end, even though one repair
is 7.5.11. Adminer CVE-2021-21311 retains the affected versions through
4.7.8. Metabase CVE-2021-41277 retains 0.40.0 through 0.40.4.
For Vaultwarden CVE-2026-47160 the last provable interval is below
1.35.8. The new correction leaves 1.35.8 unclear until 1.36.0.
For n8n CVE-2025-68949 the open maker interval brings doubt below 2.2.0.
The separate proof from 1.36.0 up to 2.2.0 wins inside that interval.

## What the newest fingerprint shows

The first four columns after the app are disjoint evidence counts.
Mixed means versions and doubt together. Lower counts maker package
entries with only a lower bound and no repair. The last columns come
from running the Go comparison on the highest numeric fingerprint of
each app, including any separate tracks. Recent uses the newest source
date in evidence after 29 December 2025. A changed old notice can count
as recent. No date means it could not be dated. The public file carries
no per-hole dates, so that split is an audit result only.

| App | Known only | Mixed | Unclear only | Left out | Lower | Newest | Affected | Unclear | Recent unclear | No date |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| activemq | 75 | 1 | 0 | 0 | 0 | 6.2.0 | 25 | 1 | 1 | 0 |
| adminer | 26 | 3 | 2 | 0 | 0 | 6.3.4 | 0 | 1 | 1 | 0 |
| argocd | 23 | 66 | 0 | 0 | 20 | 3.6.7 | 0 | 23 | 23 | 0 |
| authentik | 54 | 5 | 0 | 0 | 0 | 2026.11.1 | 0 | 0 | 0 | 0 |
| caddy | 37 | 2 | 0 | 0 | 0 | 2.11.9 | 0 | 0 | 0 | 0 |
| directus | 77 | 24 | 0 | 0 | 0 | 12.8.0 | 0 | 0 | 0 | 0 |
| drupal | 270 | 57 | 9 | 455 | 0 | 12.0.1 | 0 | 66 | 66 | 0 |
| flowise | 147 | 7 | 4 | 0 | 0 | 3.1.4 | 12 | 5 | 3 | 0 |
| ghost | 105 | 14 | 3 | 1 | 0 | 6.85.2 | 0 | 1 | 1 | 0 |
| gitea | 273 | 6 | 5 | 4 | 1 | 29.0.0 | 0 | 1 | 1 | 0 |
| gitlab | 1295 | 0 | 1 | 274 | 0 | 19.7.0 | 0 | 1 | 1 | 0 |
| gogs | 97 | 1 | 4 | 0 | 0 | 0.14.4 | 5 | 4 | 4 | 0 |
| gpustack | 19 | 0 | 3 | 0 | 0 | 2.3.2 | 0 | 0 | 0 | 0 |
| grafana | 59 | 39 | 4 | 12 | 2 | 13.4.1 | 0 | 21 | 21 | 0 |
| homeassistant | 17 | 5 | 0 | 10 | 0 | 2026.12.4 | 0 | 1 | 1 | 0 |
| jellyfin | 25 | 4 | 2 | 0 | 0 | 12.4 | 0 | 2 | 2 | 0 |
| jenkins | 294 | 2 | 1 | 9 | 0 | 2.596 | 0 | 3 | 3 | 0 |
| keycloak | 167 | 50 | 4 | 1 | 0 | 26.8.4 | 0 | 29 | 29 | 0 |
| langflow | 290 | 9 | 3 | 1 | 0 | 1.14.1 | 0 | 10 | 10 | 0 |
| litellm | 91 | 9 | 0 | 0 | 0 | 1.115.1 | 0 | 1 | 1 | 0 |
| mattermost | 699 | 38 | 237 | 124 | 0 | 12.2.1 | 0 | 275 | 103 | 0 |
| metabase | 12 | 21 | 12 | 5 | 0 | 0.66.4 | 0 | 33 | 26 | 0 |
| mlflow | 77 | 18 | 1 | 0 | 0 | 3.19.0 | 0 | 18 | 18 | 0 |
| mongodb | 189 | 1 | 5 | 4 | 0 | 9.0.9 | 0 | 6 | 6 | 0 |
| n8n | 273 | 21 | 0 | 0 | 1 | 3.8.2 | 0 | 3 | 3 | 0 |
| nextcloud | 74 | 116 | 19 | 165 | 0 | 35.0.4 | 0 | 1 | 1 | 0 |
| ollama | 16 | 9 | 0 | 2 | 0 | 0.40.26 | 0 | 9 | 9 | 0 |
| open-webui | 223 | 2 | 1 | 0 | 0 | 0.14.3 | 0 | 2 | 2 | 0 |
| plex | 14 | 0 | 2 | 3 | 0 | 1.43.6.11212 | 0 | 2 | 2 | 0 |
| portainer | 68 | 1 | 0 | 1 | 0 | 2.45.6 | 0 | 0 | 0 | 0 |
| ray | 9 | 4 | 0 | 0 | 0 | 2.61.0 | 0 | 4 | 4 | 0 |
| roundcube | 99 | 8 | 7 | 2 | 0 | 1.7.7 | 0 | 15 | 15 | 0 |
| tomcat | 256 | 17 | 5 | 2 | 0 | 11.0.30 | 0 | 22 | 22 | 0 |
| traefik | 129 | 0 | 0 | 0 | 0 | 3.8.3 | 0 | 0 | 0 | 0 |
| uptime-kuma | 13 | 6 | 3 | 1 | 0 | 2.5.13 | 0 | 3 | 1 | 0 |
| vaultwarden | 39 | 4 | 2 | 0 | 0 | 1.38.0 | 0 | 0 | 0 | 0 |
| wordpress | 325 | 67 | 10 | 228 | 0 | 7.2.0 | 0 | 54 | 54 | 0 |
| Total | 5956 | 637 | 349 | 1304 | 24 | — | 42 | 617 | 434 | 0 |

## How much can a repair tell us?

I screened 4,162 GitHub package entries in the archives by package name,
range and patch shape. Of the app entries with repairs, 395 use a comma
or double bar and 42 mention an alpha, beta or release candidate. The
published list has 401 bounded doubts. I checked the suspicious forms
against the archived entries. This cannot establish that every plausible
number matches released code.

* **Mistyped versions.** Metabase GHSA-69v7-pwxv-xxr3 says x64.8
  alongside x.58.42 and x.65.6. The body gives 64.8. One malformed piece
  leaves U. Caddy GHSA-6365-7ppr-5r92 writes v.2.11.5, but its readable
  affected range already ends at v2.11.5. The malformed repair cannot
  create a different end. No lone numeric lower bound with a single
  plain repair had that repair at or below its start.
* **Test releases.** Argo CD GHSA-6p4m-hw2h-6gmw gives 2.5.8 and
  2.6.0-rc5, so the last finished boundary is 2.6.0. Traefik
  GHSA-4vwx-54mw-vqfw already has a readable upper bound at 3.0.0-rc3.
  For LiteLLM GHSA-5jmr-gcrj-2c9q the affected field has an unrecognized
  stable suffix, but the repair >= 1.83.7-stable ends doubt at 1.83.7.
* **Branches.** Nextcloud GHSA-273v-9h7x-p68v lists three upper bounds
  with commas. Its first repair 25.0.2 is the largest even though the
  last is 23.0.12. The answer from this package alone is U<25.0.2.
  A repair on an older line does not settle another package's doubt.
* **Edition numbers.** [Metabase](https://www.metabase.com/docs/latest/developers-guide/versioning)
  prefixes open source with 0 and commercial with 1. The required single
  greatest end for x.58.24 is therefore 1.58.24. This keeps **every**
  0.x release below it, even a later open-source release. Two notices
  give bare release numbers without either prefix (GHSA-2wgg-7r2p-cmqx
  and GHSA-8xf9-9jc8-qp98). Their literal ends 57.1 and 53.8 are also
  above both editions. This explains persistent doubt on 0.66.4.

### The 24 entries without a repair

All other apps have zero in Lower. For Argo CD, all 20 are v2 packages.
Every one names fixes on another package, v3. The maker describes older
lines as out of support in e.g. GHSA-fmxq-cgp8-87wp. A v3 repair cannot
end the unpatched v2 package under rule 8. Gitea GHSA-rqhx-647v-wx32
reports a reverted fix and recommends mitigation. Grafana GHSA-8xmm-x63g-f6xv
says to update, and GHSA-8wjh-59cw-9xh4 names 7.5.13 and 8.3.4 only in
prose. n8n GHSA-365g-vjw2-grx8 (CVE-2025-71380 via OSV) describes intended
behavior, no change, and recommends disabling the node. All keep U.

### Package decisions

Every GitHub name and Mattermost platform outside the old two lists
is below. All remaining apps have no unclassified names in these answers.
The Mattermost heading is not a notice.

| App | Name and decision | Evidence in the archive |
|---|---|---|
| Grafana | TBD, app | GHSA-c3q8-26ph-9g2q names Grafana and its server versions in the title. |
| Uptime Kuma | Rootless Docker Image only, app | GHSA-98hr-q8q8-5j23 uses the app's 2.0.0–2.5.5 releases. The image variant is not distinguishable by version alone. |
| Directus | @directus/storage-driver-s3, other | GHSA-j8xj-7jff-46mx and GHSA-rv78-qqrq-73m5 give the driver 12.0.1 and the app 11.5.0 separately. |
| Keycloak | org.keycloak:keycloak-policy-enforcer, other | GHSA-f5p5-6xmx-p252 gives the adapter 26.0.10 and the server 26.6.4. |
| Ghost | @tryghost/portal, other | GHSA-gv6q-2m97-882h maps Portal 2.51.5 and 2.57.1 to Ghost 5.121.0 and 6.15.0. |
| Ghost | @tryghost/activitypub, unknown server range | GHSA-xpp7-93x6-v29m says Ghost fetches it automatically. No Ghost version follows from client 3.1.0. |
| Langflow | langflow-base, lfx, lfx-docling, unknown server ranges | GHSA-j8f7-x8jm-wmm4 gives 0.10.3, 1.10.3 and 0.1.2 for one server issue. Some numbers coincide, but the packages ship independently. |
| Mattermost | blank, unknown | MMSA-2023-00180 and MMSA-2022-00129 give neither a platform nor a readable server range. |

## Every difference from the original warnings

The chair's original last-word check counts mixed rows ending in U as
losses. Repeating with a check for **no versions** found zero such losses.
I also compared every old version token with the new answer after mapping
aliases and reducing inclusive singleton ranges. Only one warning narrowed.

[Home Assistant CVE-2026-91130](https://github.com/home-assistant/core/security/advisories/GHSA-wx4m-69m9-gx3m)
already had a reviewed correction in the first maker run. Rule 7 replaces
the old unrestricted lower end with 2025.1.4, including that boundary.
The maker writes 2025.1.4< and >2026.06. Of 795 explicit versions plus
the old <2026.7.0 interval, 82 explicit versions remain in the replacement
range. All 713 excluded explicit versions are listed [individually](HOMEASSISTANT-91130.txt).
The old interval also included any unnamed earlier version.

All 17 missing keys are changes of number. Each CVE retains the old proof.

| Former key | Current key |
|---|---|
| directus/GHSA-6q22-g298-grjh | directus/CVE-2026-35441 |
| flowise/GHSA-88pr-878c-24wf | flowise/CVE-2026-12821 |
| flowise/GHSA-j44m-5v8f-gc9c | flowise/CVE-2025-61913 |
| ghost/GHSA-7v28-g2pq-ggg8 | ghost/CVE-2022-24785 |
| gogs/GHSA-q347-cg56-pcq4 | gogs/CVE-2022-0870 |
| keycloak/GHSA-m98g-63qj-fp8j | keycloak/CVE-2021-20323 |
| keycloak/GHSA-mwm4-5qwr-g9pf | keycloak/CVE-2021-3424 |
| traefik/GHSA-3wqc-mwfx-672p | traefik/CVE-2025-22868 |
| traefik/GHSA-46wh-3698-f2cx | traefik/CVE-2026-33186 |
| traefik/GHSA-4hjq-9h5c-252j | traefik/CVE-2026-27141 |
| traefik/GHSA-5423-jcjm-2gpv | traefik/CVE-2025-22871 |
| traefik/GHSA-7f4j-64p6-5h5v | traefik/CVE-2023-45288 |
| traefik/GHSA-7jmw-8259-q9jx | traefik/CVE-2024-24790 |
| traefik/GHSA-f7cq-5v43-8pwp | traefik/CVE-2024-24787 |
| traefik/GHSA-gv8r-9rw9-9697 | traefik/CVE-2025-68121 |
| traefik/GHSA-hxr6-2p24-hf98 | traefik/CVE-2024-53259 |
| traefik/GHSA-rvj4-q8q5-8grf | traefik/CVE-2024-35255 |

## Reader limits

The Go reader allocated 7,003,832 of 8,388,608 bytes in the replay.
The independent span calculation agreed on all 5,993 releases, including
4,206 upgrade jumps. No limit changed.

| List | Rows | Packed bytes | Unpacked bytes |
|---|---:|---:|---:|
| Fingerprints | 27,872 / 64,000 | 582,966 / 2,097,152 | 1,368,855 / 3,670,016 |
| Holes | 6,942 / 16,000 | 98,692 / 1,048,576 | 2,345,787 / 5,242,880 |

Both builds exited 0. The fingerprint check and recount exited 0.
The vulnerability check exited 6 for manual review of Plex CVE-2020-5741
(Windows only). The separate vulnerability recount exited 1 at Langflow
with “first edition cannot have langflow away”. The publisher read all
37 parts. Agreement on the vulnerability file remains unproved.

Each of 15 isolated changes caused its matching test to fail. The changes
dropped proof, ignored an unbounded doubt, chose a lower repair, forgot an
ordinary warning, weakened the memory check, accepted partial repair lists
or nonnumeric repository IDs, ignored license, stable, test or whitespace
forms, excluded mixed coverage, counted a warning twice, included the repair
itself, or let the reader accept a malformed end.
