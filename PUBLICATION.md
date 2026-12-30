# Docker notices, edition 37f

Of the 37 newest releases, 26 qualify for a tick. Three have known holes
and eight more have active doubts. The newest releases have 42 affected
notices, 17 recent or attacked doubts, 18 with no known repair and 232
older doubts. Proof takes priority. A blank repair field alone does not
show that a newer version is affected.

## Changes from 37e

Replaying the same two 29 December 2026 UTC archives gave two new ticks,
Keycloak 26.8.4 and n8n 3.8.2. No newest release lost a tick. The
[correction review](CORRECTIONS.md) links the ten repairs to nine maker
commits. All affected ranges and fingerprints stayed the same.
The edition’s ticks.tsv compares all 37 newest releases.

A repair date never decides a tick. The age cutoff uses first publication.
Unknown dates and dates from 29 December 2025 onward count as recent.
An active doubt also prevents recommending that release, even when the
running version is already known to be affected by the same notice.

## Earlier comparison from 37d to 37e

Edition 37e had 62 corrections. The old table had 77 vulnerability
exceptions and 201 fingerprint exceptions. No exact release was lost.

The published 37d **rule** would have allowed 223 ticks. Of those, 197
remain and none were added. The 37e edition’s ticks.tsv names all 26 losses.

| App | Versions losing the tick | Why |
|---|---|---|
| Keycloak | 26.7.4–26.7.5 and 26.8.0–26.8.4 | No demonstrated upstream repair for CVE-2018-14655 or CVE-2018-14658 |
| n8n | 3.8.1 and 3.8.2 | CVE-2025-71380 |
| Ray | 2.57.0–2.57.2, 2.58.0–2.58.2, 2.59.0–2.59.2, 2.60.0–2.60.1 and 2.61.0 | CVE-2023-48022 |
| Uptime Kuma | 2.5.9–2.5.13 | GHSA-qjxc-h5jf-c7rj |

The old **Go reader** also denied ticks for ordinary old doubts. Applying
that behavior to 37d gives 69 ticks. All 69 remain and 128 more qualify
under 37e. The 37e edition’s reader-ticks.tsv gives every gain. These two
comparisons use the same 5,993 releases and the same clock.

### Old notices and repairs in 37e

The first archive screen matched 39 of the 268 old doubts plus one
separate KEV notice. Checking Go module scope and joining aliases left
35 with an empty repair signal and one KEV. Maker evidence put an upper
bound on 12 of the 35 and on the KEV entry for n8n. The remaining 23
include all 15 reported cases, two Keycloak notices and six more Ollama
notices. Ray adds one older open notice outside the original 268. Its
archived KEV mark is absent. The other four open notices are recent.

## Newest and previous line

The previous line uses the next lower distinct prefix under the
catalogue’s line_parts. A dash means there was only one line.

| App | Newest | Affected | Recent or KEV | No known repair | Older | Tick | Previous line | Affected | Recent or KEV | No known repair | Older |
|---|---|---:|---:|---:|---:|---|---|---:|---:|---:|---:|
| Adminer | 6.3.4 | 0 | 0 | 0 | 1 | yes | 6.2.0 | 3 | 0 | 0 | 1 |
| Apache ActiveMQ | 6.2.0 | 25 | 0 | 0 | 1 | no | 6.1.8 | 25 | 0 | 0 | 1 |
| Apache Tomcat | 11.0.30 | 0 | 0 | 0 | 19 | yes | 10.1.63 | 0 | 0 | 0 | 19 |
| Argo CD | 3.6.7 | 0 | 0 | 0 | 3 | yes | 3.5.13 | 0 | 0 | 0 | 3 |
| authentik | 2026.11.1 | 0 | 0 | 0 | 0 | yes | 2026.8.7 | 0 | 0 | 0 | 0 |
| Caddy | 2.11.9 | 0 | 0 | 0 | 0 | yes | — | — | — | — | — |
| Directus | 12.8.0 | 0 | 0 | 0 | 0 | yes | 12.7.0 | 0 | 0 | 0 | 0 |
| Drupal | 12.0.1 | 0 | 0 | 0 | 66 | yes | 11.5.1 | 0 | 0 | 0 | 66 |
| Flowise | 3.1.4 | 12 | 0 | 1 | 3 | no | 3.0.13 | 109 | 0 | 0 | 3 |
| Ghost | 6.85.2 | 0 | 1 | 0 | 0 | no | 5.130.6 | 69 | 9 | 0 | 0 |
| Gitea | 29.0.0 | 0 | 0 | 1 | 0 | no | 28.5.0 | 1 | 1 | 1 | 0 |
| GitLab | 19.7.0 | 0 | 0 | 0 | 1 | yes | 19.6.4 | 0 | 0 | 0 | 1 |
| Gogs | 0.14.4 | 5 | 4 | 0 | 0 | no | 0.13.4 | 52 | 4 | 0 | 0 |
| GPUStack | 2.3.2 | 0 | 0 | 0 | 0 | yes | 2.2.3 | 16 | 3 | 0 | 0 |
| Grafana | 13.4.1 | 0 | 0 | 0 | 3 | yes | 12.4.18 | 0 | 12 | 0 | 3 |
| Home Assistant | 2026.12.4 | 0 | 0 | 0 | 1 | yes | 2026.11.3 | 0 | 0 | 0 | 1 |
| Jellyfin | 12.4 | 0 | 0 | 0 | 0 | yes | 12.3 | 0 | 0 | 0 | 0 |
| Jenkins | 2.596 | 0 | 0 | 0 | 3 | yes | 2.595 | 0 | 0 | 0 | 3 |
| Keycloak | 26.8.4 | 0 | 0 | 0 | 24 | yes | 26.7.5 | 0 | 0 | 0 | 24 |
| Langflow | 1.14.1 | 0 | 3 | 0 | 0 | no | — | — | — | — | — |
| LiteLLM | 1.115.1 | 0 | 0 | 0 | 0 | yes | 1.114.3 | 0 | 0 | 0 | 0 |
| Mattermost | 12.2.1 | 0 | 7 | 0 | 20 | no | 12.1.2 | 0 | 64 | 0 | 20 |
| Metabase | 0.66.4 | 0 | 0 | 0 | 0 | yes | 0.65.12.3 | 0 | 0 | 0 | 0 |
| MLflow | 3.19.0 | 0 | 2 | 10 | 4 | no | 3.18.2 | 0 | 2 | 10 | 4 |
| MongoDB | 9.0.9 | 0 | 0 | 0 | 5 | yes | 8.3.18 | 0 | 0 | 0 | 5 |
| n8n | 3.8.2 | 0 | 0 | 0 | 0 | yes | 3.7.6 | 6 | 0 | 0 | 0 |
| Nextcloud | 35.0.4 | 0 | 0 | 0 | 1 | yes | 34.0.7 | 0 | 1 | 0 | 1 |
| Ollama | 0.40.26 | 0 | 0 | 4 | 0 | no | 0.35.1 | 0 | 0 | 4 | 0 |
| Open WebUI | 0.14.3 | 0 | 0 | 0 | 2 | yes | 0.13.5 | 6 | 0 | 0 | 2 |
| Plex Media Server | 1.43.6.11212 | 0 | 0 | 0 | 2 | yes | 1.42.2.10156 | 9 | 0 | 0 | 2 |
| Portainer | 2.45.6 | 0 | 0 | 0 | 0 | yes | 2.44.0 | 38 | 0 | 0 | 0 |
| Ray | 2.61.0 | 0 | 0 | 1 | 4 | no | 2.60.1 | 0 | 0 | 1 | 4 |
| Roundcube | 1.7.7 | 0 | 0 | 0 | 15 | yes | 1.6.22 | 0 | 0 | 0 | 15 |
| Traefik | 3.8.3 | 0 | 0 | 0 | 0 | yes | 3.7.23 | 0 | 0 | 0 | 0 |
| Uptime Kuma | 2.5.13 | 0 | 0 | 1 | 0 | no | 1.23.17 | 4 | 3 | 1 | 1 |
| Vaultwarden | 1.38.0 | 0 | 0 | 0 | 0 | yes | — | — | — | — | — |
| WordPress | 7.2.0 | 0 | 0 | 0 | 54 | yes | 7.1.5 | 0 | 0 | 0 | 54 |

## Named doubts

| App | Release | Reason | Notices |
|---|---|---|---|
| flowise | 3.1.4 | No repaired version is known | CVE-2025-71338 |
| ghost | 6.85.2 | Recent or attacked | CVE-2026-53950 |
| ghost | 5.130.6 | Recent or attacked | CVE-2026-22594, CVE-2026-22595, CVE-2026-22596, CVE-2026-22597, CVE-2026-24778, CVE-2026-53946, CVE-2026-53950, GHSA-q98w-jm4q-wch7, GHSA-vf9h-87xm-g767 |
| gitea | 29.0.0 | No repaired version is known | CVE-2026-58418 |
| gitea | 28.5.0 | Recent or attacked | GHSA-6pgr-frw3-h28m |
| gitea | 28.5.0 | No repaired version is known | CVE-2026-58418 |
| gogs | 0.14.4 | Recent or attacked | CVE-2026-52795, CVE-2026-82402, GHSA-6972-pq3q-8w9r, GHSA-f9vc-qvc8-p7cf |
| gogs | 0.13.4 | Recent or attacked | CVE-2026-52795, CVE-2026-82402, GHSA-6972-pq3q-8w9r, GHSA-f9vc-qvc8-p7cf |
| gpustack | 2.2.3 | Recent or attacked | GHSA-33f6-vcmh-2xfm, GHSA-7345-vjfr-2hcx, GHSA-mp49-qvg2-jp9f |
| grafana | 12.4.18 | Recent or attacked | CVE-2026-10601, CVE-2026-28374, CVE-2026-28376, CVE-2026-28379, CVE-2026-28380, CVE-2026-28383, CVE-2026-33376, CVE-2026-33377, CVE-2026-33378, CVE-2026-42127, CVE-2026-42129, CVE-2026-9029 |
| langflow | 1.14.1 | Recent or attacked | CVE-2026-5022, CVE-2026-5025, CVE-2026-5026 |
| mattermost | 12.2.1 | Recent or attacked | MMSA-2026-00826, MMSA-2026-00874, MMSA-2026-00896, MMSA-2026-00918, MMSA-2026-00944, MMSA-2026-00949, MMSA-2026-00958 |
| mattermost | 12.1.2 | Recent or attacked | MMSA-2026-00623, MMSA-2026-00790, MMSA-2026-00791, MMSA-2026-00792, MMSA-2026-00793, MMSA-2026-00796, MMSA-2026-00797, MMSA-2026-00798, MMSA-2026-00799, MMSA-2026-00802, MMSA-2026-00807, MMSA-2026-00809, MMSA-2026-00811, MMSA-2026-00812, MMSA-2026-00813, MMSA-2026-00815, MMSA-2026-00816, MMSA-2026-00817, MMSA-2026-00820, MMSA-2026-00821, MMSA-2026-00822, MMSA-2026-00824, MMSA-2026-00825, MMSA-2026-00826, MMSA-2026-00827, MMSA-2026-00832, MMSA-2026-00836, MMSA-2026-00837, MMSA-2026-00842, MMSA-2026-00844, MMSA-2026-00845, MMSA-2026-00847, MMSA-2026-00848, MMSA-2026-00849, MMSA-2026-00850, MMSA-2026-00853, MMSA-2026-00855, MMSA-2026-00865, MMSA-2026-00869, MMSA-2026-00870, MMSA-2026-00871, MMSA-2026-00872, MMSA-2026-00873, MMSA-2026-00874, MMSA-2026-00875, MMSA-2026-00883, MMSA-2026-00888, MMSA-2026-00889, MMSA-2026-00892, MMSA-2026-00895, MMSA-2026-00896, MMSA-2026-00905, MMSA-2026-00907, MMSA-2026-00909, MMSA-2026-00916, MMSA-2026-00918, MMSA-2026-00920, MMSA-2026-00922, MMSA-2026-00926, MMSA-2026-00927, MMSA-2026-00930, MMSA-2026-00944, MMSA-2026-00949, MMSA-2026-00958 |
| mlflow | 3.19.0 | Recent or attacked | CVE-2026-0596, CVE-2026-13484 |
| mlflow | 3.19.0 | No repaired version is known | CVE-2024-37052, CVE-2024-37053, CVE-2024-37054, CVE-2024-37055, CVE-2024-37056, CVE-2024-37057, CVE-2024-37058, CVE-2024-37059, CVE-2024-37061, CVE-2026-0545 |
| mlflow | 3.18.2 | Recent or attacked | CVE-2026-0596, CVE-2026-13484 |
| mlflow | 3.18.2 | No repaired version is known | CVE-2024-37052, CVE-2024-37053, CVE-2024-37054, CVE-2024-37055, CVE-2024-37056, CVE-2024-37057, CVE-2024-37058, CVE-2024-37059, CVE-2024-37061, CVE-2026-0545 |
| nextcloud | 34.0.7 | Recent or attacked | CVE-2026-155682 |
| ollama | 0.40.26 | No repaired version is known | CVE-2024-12055, CVE-2025-0312, CVE-2025-1975, CVE-2025-63389 |
| ollama | 0.35.1 | No repaired version is known | CVE-2024-12055, CVE-2025-0312, CVE-2025-1975, CVE-2025-63389 |
| ray | 2.61.0 | No repaired version is known | CVE-2023-48022 |
| ray | 2.60.1 | No repaired version is known | CVE-2023-48022 |
| uptime-kuma | 2.5.13 | No repaired version is known | GHSA-qjxc-h5jf-c7rj |
| uptime-kuma | 1.23.17 | Recent or attacked | CVE-2026-149185, CVE-2026-32230, GHSA-9fg7-wgm7-57fh |
| uptime-kuma | 1.23.17 | No repaired version is known | GHSA-qjxc-h5jf-c7rj |

## Replay and limits

| List | Rows / limit | Packed bytes / limit | Unpacked bytes / limit |
|---|---:|---:|---:|
| Fingerprints | 27,671 / 64,000 | 579,130 / 2,097,152 | 1,361,820 / 3,670,016 |
| Vulnerabilities | 6,939 / 16,000 | 101,142 / 1,048,576 | 2,355,501 / 5,242,880 |

The Go reader allocated 7,008,248 of 8,388,608 bytes. The release replay
checked every upgrade against the published intervals and active doubts.
There were 4,073 jumps between lines, up from 3,898.

Both builds and the fingerprint check exited 0. The vulnerability check
exited 6 for Plex CVE-2020-5741, the existing Windows-only exclusion.
Both independent recounts exited 0.

The 37e test of changed sources also checked the following case.
On a copy with both Home Assistant sources widened to September, the
next-day build exited 0 and the check exited 6 naming CVE-2026-91130.
That check used a 30 December UTC clock. The evidence kept the new range.
