# Review of the 37f corrections

The line numbers refer to [corrections.tsv](corrections.tsv). Each link
points to the maker. GitHub repository notices and the Mattermost feed
were read from their archived 29 December answers. The other links are
commits, release pages, issues or security bulletins. Long lists of individual
versions are counted below. The full source answer is in column seven.
A dash there means excluded. Dates and the KEV mark are independent.

| Line | Notice | Without the correction | Maker wording or fields | Verdict |
|---:|---|---|---|---|
| 2 | [authentik/CVE-2026-55106](https://github.com/goauthentik/authentik/security/advisories/GHSA-h8ff-c3h7-2gf8) | `<=2026.2.5 <=2026.5.4` | Patched `2026.2.6, 2026.5.5` | The maker lists fixes on the February and May lines. |
| 3 | [authentik/CVE-2026-57580](https://github.com/goauthentik/authentik/security/advisories/GHSA-35v6-hv2g-6992) | `<=2026.2.5 <=2026.5.4` | Patched `2026.5.5, 2026.2.6` | The maker lists fixes on the February and May lines. |
| 4 | [authentik/CVE-2026-61574](https://github.com/goauthentik/authentik/security/advisories/GHSA-rv9x-92g6-9cpf) | `<=2026.2.5 <=2026.5.4` | Patched `2026.5.5, 2026.2.6` | The maker lists fixes on the February and May lines. |
| 5 | [authentik/CVE-2026-94606](https://github.com/goauthentik/authentik/security/advisories/GHSA-qgqp-xh8r-v73r) | `<=2026.2.6 <=2026.5.6 <=2026.8.1` | Patched `2026.8.2, 2026.5.7, 2026.2.7` | The maker lists fixes on the February, May and August lines. |
| 6 | [authentik/CVE-2026-94613](https://github.com/goauthentik/authentik/security/advisories/GHSA-cxwx-9x59-28qm) | `<=2026.2.6 <=2026.5.6 <=2026.8.1` | Patched `2026.8.2, 2026.5.7, 2026.2.7` | The maker lists fixes on the February, May and August lines. |
| 7 | [grafana/CVE-2022-21673](https://grafana.com/security/security-advisories/cve-2022-21673/) | `>=7.2.0,<7.5.13 >=8.0.0,<8.3.4 U!` | Fixed `>=8.3.4` | End doubt at `8.3.4`. The repository patch field is blank. Grafana lists 8.3.4 as fixed. |
| 8 | [grafana/CVE-2022-23552](https://grafana.com/security/security-advisories/cve-2022-23552/) | `>=8.1.0,<8.5.16 >=9.0.0,<9.2.10 >=9.3.0,<9.3.4 U!` | Fixed `>=9.3.4` | End doubt at `9.3.4`. The repository patch field is blank. Grafana lists 9.3.4 as fixed. |
| 9 | [grafana/CVE-2022-39306](https://grafana.com/security/security-advisories/cve-2022-39306/) | `>=8.0.0,<8.5.15 >=9.0.0,<9.2.4 U!` | Fixed `>=9.2.4` | End doubt at `9.2.4`. The repository patch field is blank. Grafana lists 9.2.4 as fixed. |
| 10 | [grafana/CVE-2022-39324](https://grafana.com/security/security-advisories/cve-2022-39324/) | `<8.5.16 >=9.0.0,<9.2.8 U!` | Fixed `>=9.2.8` | End doubt at `9.2.8`. The repository patch field is blank. Grafana lists 9.2.8 as fixed. |
| 11 | [grafana/CVE-2023-22462](https://grafana.com/security/security-advisories/cve-2023-22462/) | `>=9.2.0,<9.2.10 >=9.3.0,<9.3.4 U!` | Fixed `>=9.3.4` | End doubt at `9.3.4`. The repository patch field is blank. Grafana lists 9.3.4 as fixed. |
| 12 | [grafana/CVE-2026-10601](https://grafana.com/security/security-advisories/cve-2026-10601/) | `11.6.0 <1.9.2 U` | Fixed `>=13.0.2` | End doubt at `13.0.2`. OSV has an open range. Grafana lists 13.0.2 and later as fixed. |
| 13 | [grafana/CVE-2026-27877](https://grafana.com/security/security-advisories/cve-2026-27877/) | `<9.3.0 >=11.6.14,<12.0.0 >=12.1.10,<12.2.0 >=12.2.8,<12.3.0 >=12.3.6,<12.4.0 U` | Fixed `<9.3.0`, `>=11.6.14 <12.0.0` … `>=12.4.2` | Reverse the intervals. [Reviewed GHSA](https://github.com/advisories/GHSA-3q27-7qjq-p9c5) confirms the affected side. |
| 14 | [grafana/CVE-2026-28374](https://grafana.com/security/security-advisories/cve-2026-28374/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.2.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.5.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 15 | [grafana/CVE-2026-28376](https://grafana.com/security/security-advisories/cve-2026-28376/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.0.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.0.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 16 | [grafana/CVE-2026-28379](https://grafana.com/security/security-advisories/cve-2026-28379/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.2.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.5.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 17 | [grafana/CVE-2026-28380](https://grafana.com/security/security-advisories/cve-2026-28380/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.2.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.5.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 18 | [grafana/CVE-2026-28383](https://grafana.com/security/security-advisories/cve-2026-28383/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.2.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.5.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 19 | [grafana/CVE-2026-33376](https://grafana.com/security/security-advisories/cve-2026-33376/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.2.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.5.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 20 | [grafana/CVE-2026-33377](https://grafana.com/security/security-advisories/cve-2026-33377/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.2.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.5.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 21 | [grafana/CVE-2026-33378](https://grafana.com/security/security-advisories/cve-2026-33378/) | `11.6.14 12.2.8 12.3.6 12.4.3 13.0.0 13.0.1 >=12.0.0,<12.2.8 >=12.3.0,<12.3.6 >=12.4.0,<12.4.3 >=8.0.0,<11.6.14 U` | Fixed `>=13.0.1+security-01` | End doubt at `13.0.2`. NVD uses security build suffixes. Grafana fixes 13.0.1+security-01, so the next plain release is past the fix. |
| 22 | [grafana/CVE-2026-42127](https://grafana.com/security/security-advisories/cve-2026-42127/) | `<1.9.2 U` | Fixed `>=13.0.2` | End doubt at `13.0.2`. OSV has an open range. Grafana lists 13.0.2 and later as fixed. |
| 23 | [grafana/CVE-2026-42129](https://grafana.com/security/security-advisories/cve-2026-42129/) | `<1.9.2 U` | Fixed `>=13.0.2` | End doubt at `13.0.2`. OSV has an open range. Grafana lists 13.0.2 and later as fixed. |
| 24 | [grafana/CVE-2026-9029](https://grafana.com/security/security-advisories/cve-2026-9029/) | `12.4.0 <1.9.2 U` | Fixed `>=13.0.2` | End doubt at `13.0.2`. OSV has an open range. Grafana lists 13.0.2 and later as fixed. |
| 25 | [homeassistant/CVE-2026-91130](https://github.com/home-assistant/core/security/advisories/GHSA-wx4m-69m9-gx3m) | `795 individual versions, <2026.7.0 U` | Affected `2025.1.4<`, patched `>2026.06` | The maker names 2025.1.4 as the lower boundary and a repair after June 2026. Include the boundary release conservatively. |
| 26 | [jellyfin/CVE-2026-31852](https://github.com/jellyfin/jellyfin-ios/security/advisories/GHSA-7qhm-2m45-7fmh) | `U` | Workflow in `jellyfin/jellyfin-ios` | Exclude. NVD gives no server version. The affected workflow belongs to the iOS repository. |
| 27 | [keycloak/CVE-2022-0225](https://github.com/keycloak/keycloak/security/advisories/GHSA-755v-r4x4-qf7m) | `135 individual versions, <20.0.0 <=16.1.0 U!` | Affected `< 20.0.0`. Patched `20.0.0` | End doubt at `20.0.0`. Keycloak lists 20.0.0 as patched. Keep wider proved ranges. |
| 28 | [keycloak/CVE-2022-1438](https://github.com/keycloak/keycloak/security/advisories/GHSA-w354-2f3c-qvg9) | `142 individual versions, <20.0.5 <=21.0.0 U!` | Affected `< 20.0.5`. Patched `20.0.5` | End doubt at `20.0.5`. Keycloak lists 20.0.5 as patched. Keep wider proved ranges. |
| 29 | [keycloak/CVE-2026-16071](https://github.com/keycloak/keycloak/security/advisories/GHSA-hmr6-pxx9-552p) | `<26.4.14 <26.6.5 <26.7.1` | Affected `< 26.4.14`. Patched `26.4.14, 26.6.5, 26.7.1` | The maker names three patched lines. Release 26.7.1 confirms the last fix. |
| 30 | [keycloak/CVE-2026-16102](https://github.com/keycloak/keycloak/security/advisories/GHSA-95cx-vmr5-3cmr) | `<26.4.14 <26.6.5 <26.7.1` | Affected `< 26.4.14`. Patched `26.4.14, 26.6.5, 26.7.1` | The maker names three patched lines. Release 26.7.1 confirms the last fix. |
| 31 | [keycloak/CVE-2026-16443](https://github.com/keycloak/keycloak/security/advisories/GHSA-f8m4-v488-rmrm) | `<26.37.1 <26.4.14 <26.6.5 U<26.7.1` | Affected `< 26.4.14`. Patched `26.4.14, 26.6.5, 26.7.1` | The maker names three patched lines. Release 26.7.1 confirms the last fix. |
| 32 | [keycloak/CVE-2026-3047](https://www.keycloak.org/2026/03/keycloak-2655-released) | `U` | Release `26.5.5`, issue `#46909` | End doubt at `26.5.5`. NVD gives no upstream version. The maker lists this fix in 26.5.5. |
| 33 | [langflow/CVE-2026-105697](https://github.com/langflow-ai/langflow/security/advisories/GHSA-w794-rj3p-xv45) | `47 individual versions, >=1.1.2,<1.10.3 U` | Affected `>= 1.1.2, < 1.10.3`. Patched `1.10.3` | End doubt at `1.10.3`. Additional component packages use separate numbering. The maker gives a Langflow fix at 1.10.3. |
| 34 | [langflow/CVE-2026-105698](https://github.com/langflow-ai/langflow/security/advisories/GHSA-gh98-4phw-6fmw) | `69 individual versions, >=1.0.0,<1.10.1 U` | Affected `>= 1.0.0, < 1.10.1`. Patched `1.10.1` | End doubt at `1.10.1`. Additional component packages use separate numbering. The maker gives a Langflow fix at 1.10.1. |
| 35 | [langflow/CVE-2026-154804](https://github.com/langflow-ai/langflow/security/advisories/GHSA-qvqp-mxh4-f27w) | `>=1.0.0,<1.13.0 U` | Affected `>= 1.0.0a0, < 1.13.0`. Patched `1.13.0` | End doubt at `1.13.0`. Additional component packages use separate numbering. The maker gives a Langflow fix at 1.13.0. |
| 36 | [langflow/CVE-2026-34046](https://github.com/langflow-ai/langflow/security/advisories/GHSA-8c4j-f57c-35cf) | `161 individual versions, <1.5.0 <1.5.1 <=1.5.0 U` | Affected `<= 1.5.0`. Patched `1.5.1` | End doubt at `1.5.1`. Additional component packages use separate numbering. The maker gives a Langflow fix at 1.5.1. |
| 37 | [langflow/CVE-2026-7646](https://github.com/langflow-ai/langflow/security/advisories/GHSA-95rw-c7w3-xh7f) | `<1.9.1 >=1.0.0,<1.11.0 U` | Affected `< 1.9.1`. Patched `1.9.1` | End doubt at `1.11.0`. Additional component packages use separate numbering. The maker gives a Langflow fix at 1.9.1. Keep the wider NVD interval through the 1.11.0 boundary. |
| 38 | [langflow/GHSA-33p4-w7j3-33mw](https://github.com/langflow-ai/langflow/security/advisories/GHSA-33p4-w7j3-33mw) | `>=1.0.16,<1.12.0 U` | Affected `>= 1.0.16, < 1.12.0`. Patched `1.12.0` | End doubt at `1.12.0`. Additional component packages use separate numbering. The maker gives a Langflow fix at 1.12.0. |
| 39 | [langflow/GHSA-j8f7-x8jm-wmm4](https://github.com/langflow-ai/langflow/security/advisories/GHSA-j8f7-x8jm-wmm4) | `191 individual versions, <1.10.3 U` | Affected `< 1.10.3`. Patched `1.10.3` | End doubt at `1.10.3`. Additional component packages use separate numbering. The maker gives a Langflow fix at 1.10.3. |
| 40 | [litellm/GHSA-2rwg-2wh4-7c4f](https://github.com/BerriAI/litellm/security/advisories/GHSA-2rwg-2wh4-7c4f) | `<1.106.9 <1.108.6 <1.109.1 U` | Patched `1.106.9, 1.108.6, 1.109.1, 1.110.0-rc.2` | End doubt at `1.110.0`. The release candidate suffix is unreadable. The maker lists 1.110.0-rc.2 as patched before the final release. |
| 41 | [mattermost/CVE-2025-13821](https://securityupdates.mattermost.com/security_updates.json) | `<5.3.2 <8.0.0 >=10.11.0,<10.11.10 >=10.11.0,<=10.11.9 >=11.1.0,<11.1.3 >=11.1.0,<=11.1.2 >=11.2.0,<11.2.2 >=11.2.0,<=11.2.1 U` | Repairs `11.3.0, 11.1.3, 10.11.10, 11.2.2` | End doubt at `11.3.0`. OSV leaves a module range open. The server notice lists 11.3.0 as repaired. |
| 42 | [mattermost/CVE-2025-14350](https://securityupdates.mattermost.com/security_updates.json) | `<5.3.2 <8.0.0 >=10.11.0,<10.11.10 >=10.11.0,<=10.11.9 >=11.1.0,<11.1.3 >=11.1.0,<=11.1.2 >=11.2.0,<11.2.2 >=11.2.0,<=11.2.1 U` | Repairs `11.3.0, 11.1.3, 10.11.10, 11.2.2` | End doubt at `11.3.0`. OSV leaves a module range open. The server notice lists 11.3.0 as repaired. |
| 43 | [mattermost/CVE-2025-14573](https://securityupdates.mattermost.com/security_updates.json) | `<5.3.2 <8.0.0 >=10.11.0,<10.11.10 >=10.11.0,<=10.11.9 U` | Repairs `11.3.0, 10.11.10` | End doubt at `11.3.0`. OSV leaves a module range open. The server notice lists 11.3.0 as repaired. |
| 44 | [mattermost/CVE-2026-0999](https://securityupdates.mattermost.com/security_updates.json) | `<5.3.2 <8.0.0 >=10.11.0,<10.11.10 >=10.11.0,<=10.11.9 >=11.1.0,<11.1.3 >=11.1.0,<=11.1.2 >=11.2.0,<11.2.2 >=11.2.0,<=11.2.1 U` | Repairs `11.3.0, 11.1.3, 10.11.10, 11.2.2` | End doubt at `11.3.0`. OSV leaves a module range open. The server notice lists 11.3.0 as repaired. |
| 45 | [mattermost/CVE-2026-136757](https://securityupdates.mattermost.com/security_updates.json) | `U` | Repairs `2.47 Mobile.0`, `2.46.1 Mobile` | Exclude. The server label conflicts with the Android share target and Mobile fixes. This is a phone issue. |
| 46 | [mattermost/CVE-2026-3495](https://securityupdates.mattermost.com/security_updates.json) | `<5.3.2 >=10.11.0,<10.11.14 >=10.11.0,<=10.11.13 >=11.5.0,<11.5.2 >=11.5.0,<=11.5.1 U` | Repairs `11.6.0, 11.5.2, 10.11.14` | End doubt at `11.6.0`. OSV leaves a module range open. The server notice lists 11.6.0 as repaired. |
| 47 | [metabase/CVE-2026-114938](https://github.com/metabase/metabase/security/advisories/GHSA-69v7-pwxv-xxr3) | `U` | Patched `x.58.42, x64.8, x.65.6` | End doubt at `0.65.6`. The patch field drops a dot in x64.8. The maker explicitly names Docker releases 58.42, 64.8 and 65.6. |
| 48 | [metabase/GHSA-3hg9-2v8h-4vjh](https://github.com/metabase/metabase/security/advisories/GHSA-3hg9-2v8h-4vjh) | `>=1.54.0,<1.54.23 U` | Patched `1.54.23, 1.55.23, 1.56.23, 1.57.17, 1.58.12, 1.59.6, 1.60.1` | End doubt at `0.60.1`. The structured fields name paid builds. The patch notes list open releases through 0.60.1 and above. |
| 49 | [mongodb/CVE-2026-84967](https://github.com/mongodb-js/vscode/releases) | `U` | VS Code changelog, “Addresses CVE-2026-84967” | Exclude. MongoDB lists this fix in the VS Code extension releases. The server does not ship that extension. |
| 50 | [n8n/CVE-2025-68613](https://github.com/n8n-io/n8n/security/advisories/GHSA-v98v-ff95-f3cp) | `1.121.0 >=0.211.0,<1.120.4 >=1.121.0,<1.121.1 U` | “This issue has been fixed in n8n v1.122.0.” | End doubt at `1.122.0`. The maker confirms the repair in 1.122.0 in the text. |
| 51 | [n8n/CVE-2026-25055](https://github.com/n8n-io/n8n/security/advisories/GHSA-m82q-59gv-mcr9) | `<1.123.12 <2.2.3 >=2.0.0,<2.4.0 U` | Patched `2.4.0, 1.123.12` | End doubt at `2.4.0`. NVD ends at the malformed 2.4.0f. The maker confirms fixes in 1.123.12 and 2.4.0. |
| 52 | [nextcloud/CVE-2023-28644](https://github.com/nextcloud/security-advisories/security/advisories/GHSA-9wmj-gp8v-477j) | `U<25.0.3` | Affected `>= 25.0.0`. Patched `25.0.3` | NVD names only the enterprise edition. The maker names every server from 25.0.0 on, mended in 25.0.3. |
| 53 | [ollama/CVE-2025-51471](https://github.com/ollama/ollama/pull/10750) | `0.6.7 <=0.9.6 U!` | “I added a more strict fix in #13738” | End doubt at `0.14.3`. The maintainer closed report 10750 in favour of PR 13738. The reviewed release boundary is 0.14.3. |
| 54 | [plex/CVE-2026-96651](https://forums.plex.tv/t/important-security-update-for-plex-media-server-v1-43-2-and-earlier/942319) | `<1.43.0.10861` | “1.43.3.10861 and later” | Plex says 1.43.2 and earlier. NVD's description gives build 1.43.3.10861 but its CPE ends at 1.43.0.10861. |
| 55 | [portainer/CVE-2026-102644](https://github.com/portainer/portainer/security/advisories/GHSA-xgxf-49p8-rqqp) | `>=2.22.0,<2.39.0 >=2.39.0,<2.39.4 >=2.40.0,<2.44.0 U!` | Affected `>= 2.22.0, < 2.39.0`. Patched `2.39.4, 2.44.0` | The maker lists affected unsupported branches too, from 2.22.0. |
| 56 | [portainer/GHSA-rc2x-h3c8-2732](https://github.com/portainer/portainer/security/advisories/GHSA-rc2x-h3c8-2732) | `>=2.21.4,<2.45.0 >=2.45.0,<2.45.5 >=3.0.0,<3.2.0` | “Business Edition” | Exclude. The maker says only Business Edition has this per-operation role check. The shared Go module also names CE. |
| 57 | [ray/CVE-2023-48022](https://docs.ray.io/en/latest/ray-security/index.html) | `113 individual versions, <=2.49.2` | “Security and isolation must be enforced outside of the Ray Cluster.” | The last observed release is not a repair. Ray still requires a trusted network. |
| 58 | [roundcube/CVE-2016-4552](https://github.com/roundcube/roundcubemail/issues/5240) | `-` | Report `1.1.5`, milestone `1.2.0` | NVD names only a test version of 1.2. The report was made with 1.1.5, and the maker mended it in 1.2.0. |
| 59 | [tomcat/CVE-2007-3382](https://tomcat.apache.org/security-6.html) | `82 individual versions, >=3.3.0,<=3.3.2 >=4.1.0,<=4.1.36 >=5.0.0,<=5.0.30 >=5.5.0,<=5.5.24 >=6.0.0,<=6.0.13 U!` | “Fixed in Apache Tomcat 6.0.14” | End doubt at `6.0.14`. Apache names the repair in 6.0.14. Keep doubt through any incomplete fix. |
| 60 | [tomcat/CVE-2007-3384](https://tomcat.apache.org/security-3.html) | `3.3 3.3.1 3.3.2 >=3.3.0,<=3.3.2 U!` | “Affects: 3.3-3.3.2” | End doubt at `4.0.0`. Apache lists only 3.3 through 3.3.2 in the unsupported 3.x line. |
| 61 | [tomcat/CVE-2007-3385](https://tomcat.apache.org/security-6.html) | `82 individual versions, >=3.3.0,<=3.3.2 >=4.1.0,<=4.1.36 >=5.0.0,<=5.0.30 >=5.5.0,<=5.5.24 >=6.0.0,<=6.0.13 U!` | “The previous fix for CVE-2007-3385 was incomplete.” Fixed in 6.0.16 | End doubt at `6.0.16`. Apache names the repair in 6.0.16. Keep doubt through any incomplete fix. |
| 62 | [uptime-kuma/CVE-2025-26042](https://github.com/louislam/uptime-kuma/security/advisories/GHSA-hx7h-9vf7-5xhg) | `>=1.15.0,<=1.23.16 U!` | Patched `2.0.0-beta.2` on 2.x, blank on 1.x | End doubt at `2.0.0`. The 1.x entry has no patch. The 2.x entry lists beta.2 as fixed. |
| 63 | [uptime-kuma/CVE-2026-149185](https://github.com/louislam/uptime-kuma/security/advisories/GHSA-98hr-q8q8-5j23) | `>=2.0.0,<=2.5.5` | “Rootless Docker Image only”, patched `2.5.6` | End doubt at `2.5.6`. The image variant is unknown. Only rootless builds are affected and the maker confirms 2.5.6 is patched. |
| 64 | [keycloak/CVE-2018-14655](https://github.com/keycloak/keycloak/commit/d66c037cc4d9035ae0e5d1f53cdb18af954c4ffc) | `82 versions and U!` | Keycloak commit d66c037 escapes form_post hidden values in 4.6.0.Final. | End doubt at `4.6.0`. |
| 65 | [keycloak/CVE-2018-14658](https://github.com/keycloak/keycloak/commit/2814fd9f1a9b2d7a7fb86a67adee5563480634ac) | `71 versions and U!` | Keycloak commit 2814fd9 normalizes redirect URLs in RedirectUtils in 4.6.0.Final. | End doubt at `4.6.0`. |
| 66 | [ollama/CVE-2024-8063](https://github.com/ollama/ollama/commit/f66216e3990b73869341c58ac9561b26c468c558) | `0.3.3 <=0.3.3 U!` | Ollama commit f66216e removes division by BlockCount in llm/memory.go in 0.6.3. | End doubt at `0.6.3`. |
| 67 | [ollama/CVE-2025-0315](https://github.com/ollama/ollama/commit/67b6a1c2d45321e0cb3c04a18073f9818de7724b) | `<=0.3.14 U!` | Ollama PR 17062 caps GGUF string, array and tensor allocations in 0.31.2. | End doubt at `0.31.2`. |
| 68 | [ollama/CVE-2025-0317](https://github.com/ollama/ollama/commit/67b6a1c2d45321e0cb3c04a18073f9818de7724b) | `<=0.3.14 U!` | Ollama PR 17062 rejects zero GGUF alignment before padding in 0.31.2. | End doubt at `0.31.2`. |
| 69 | [ollama/CVE-2026-7020](https://github.com/ollama/ollama/commit/cc4069396f3ad2c370c53eed2e4a42ac13adab84) | `<=0.20.2 >=0.20.0,<=0.20.2 U!` | Ollama commit cc40693 validates blob digests before digestToPath in 0.35.0. | End doubt at `0.35.0`. |
| 70 | [n8n/CVE-2025-71380](https://github.com/n8n-io/n8n/commit/a4757cf009839a951e8cd5295cd9d549a21f5714) | `<=1.114.4 U!` | n8n PR 22553 excludes ExecuteCommand by default in 2.0.0. | End doubt at `2.0.0`. |
| 71 | [mlflow/CVE-2024-37060](https://github.com/mlflow/mlflow/commit/5f3334fa4f5c360da80ede40bafa0a01eb746622) | `43 versions and >=1.27.0,<=2.14.1 U!` | MLflow PR 13211 removes mlflow.recipes completely in 3.0.0. | End doubt at `3.0.0`. |
| 72 | [mlflow/CVE-2025-15381](https://github.com/mlflow/mlflow/commit/f9b1eb510478570609ef451984a255775aa4b937) | `145 versions and <=3.8.1 U!` | MLflow PR 23014 adds trace and assessment auth validators in 3.13.0. | End doubt at `3.13.0`. |
| 73 | [flowise/CVE-2025-55346](https://github.com/FlowiseAI/Flowise/commit/4af067a444a579f260d99e8c8eb0ae3d5d9b811a) | `U!` | Flowise PR 5201 replaces Function constructor parsing in CustomMCP with JSON5 in 3.0.6. | End doubt at `3.0.6`. |

## Repairs in 37f

Lines 64–73 keep every affected version and range. Only the open doubt
ends at the first plain release with the change. For n8n this describes
the default installation. An operator can still enable ExecuteCommand.

Five proposed boundaries lack proof. The public reports for Ollama
CVE-2024-12055, CVE-2025-0312 and CVE-2025-1975 do not identify the
exact failing code. For Flowise CVE-2025-71338 and MLflow CVE-2026-0545,
a source includes 3.1.3 and 3.10.1 respectively, beyond the proposed
repairs. All five stay open alongside the 13 notices left open by design.

## What was removed

Of 278 exceptions, 20 for Argo CD now follow the Go module rule. Nine
more match the raw output exactly. Those cover three Jellyfin 10.11.10
repairs, Jellyfin 49220, two Vaultwarden reports, Portainer 72533,
Keycloak 90997 and Uptime Kuma 159003. The 201 Caddy builder hashes
had no qualifying tags. The [builder template](https://github.com/caddyserver/caddy-docker/blob/master/Dockerfile.builder.tmpl)
builds Caddy and the catalogue excludes its tags. Removing those synthetic
unknowns left all 5,993 app releases intact. Edition 37e retained 48 exceptions
and added 14. The ten repairs above bring the total to 72.

## Boundary checks

Across 2,216 notices with NVD bounds and comparable GitHub or Mattermost
data, 19 had at least one start matching another source’s end or vice
versa. Only Grafana 27877 had the complete alternating pattern. The other
18 shared isolated endpoints, overlapping lines or branch transitions.
The scan included GHSA last_known_affected_version_range. It is a review
aid, never an input to the daily parser. The edition includes complement.txt
with every candidate.

For Keycloak 16443 the notice prints 26.37.1 on the affected side and
26.7.1 in the repair field. For Ollama 51471 the maintainer points from
the report to [the merged repair](https://github.com/ollama/ollama/pull/13738).
The 0.14.3 boundary comes from the earlier review. The release page alone
does not identify the first fixed build. The two 2018 Keycloak boundaries above
come from upstream changes in 4.6.0.Final.
