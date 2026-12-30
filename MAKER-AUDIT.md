# Docker coverage on 29 December 2026 UTC

The publisher's input is [the app table](docker_apps.json). Its
`makers` column names the sources. `maker_packages` lists exactly the names
that share server versions. `maker_other` is the much smaller set proved
to be other products. Everything else, including components with independent
versions, costs an unclear entry. The [rules](DESIGN.md#maker-notices-third-source)
also apply to notices without a CVE.

## What the other channels add

I compared unique CVE references in the following public material against
the earlier 37-app OSV and NVD evidence for the **same app**, including its
corrections and rejected rows. The window starts 29 December 2025. The numbers
are leads. A blog can mention a dependency or a different edition, and a
notice can describe several holes without giving any CVE. None of these
counts alone establishes affected versions.

| Source and selection | Numbers | Absent | Decision |
|---|---:|---:|---|
| [Grafana](https://grafana.com/security/security-advisories/) dated 2026, rows mentioning Grafana | 92 | 60 | The [RSS](https://grafana.com/security/security-advisories/index.xml) has descriptions, also for other Grafana Labs products. Use the repository feed for the structured subset. |
| [GitLab patch feed](https://docs.gitlab.com/releases/patch-releases.xml), 38 posts | 341 | 32 | Atom wraps HTML with CE, EE and dependency fixes. It gives no affected range field. |
| [Jenkins index](https://www.jenkins.io/security/advisories/rss.xml), six core bulletins, sections without “plugin” in the heading | 46 | 7 | RSS names the components. Numbers and conditions are in the linked pages, sometimes different for LTS and weekly. |
| [MongoDB alerts](https://www.mongodb.com/alerts/rss), 183 tickets under SERVER | 183 | 62 | Includes library work. The RSS date is the ticket date, descriptions can lack any bounds. |
| [WordPress security posts](https://wordpress.org/news/category/security/feed/), ten visible items | 5 | 2 | Prose includes PHP and backports. Feed depth limits the count. |
| [Drupal core RSS](https://www.drupal.org/security/rss.xml), 20 advisories | 19 | 0 | [Drupal documents](https://classic.drupal.org/docs/administering-a-drupal-site/security-in-drupal/fetch-drupal-security-advisories-programmatically) its OSV export. The PSA JSON only warns of upcoming releases. |
| Tomcat [9](https://tomcat.apache.org/security-9.html), [10](https://tomcat.apache.org/security-10.html) and [11](https://tomcat.apache.org/security-11.html), sections fixed in 2026 | 86 | 47 | HTML per branch. A fix heading alone gives no lower bound. |
| [ActiveMQ Classic](https://activemq.apache.org/components/classic/security), CVE year 2026 | 48 | 23 | Undated index, so year is a proxy. Exclude Artemis and NMS client notices on other pages. |
| [Plex server bulletin](https://forums.plex.tv/t/942319), from the visible announcements index | 4 | 0 | Forum prose also covers players. This is a sample, not an annual archive. |

The separate advisories repositories of [Nextcloud](https://github.com/nextcloud/security-advisories/security/advisories)
and [Metabase](https://github.com/metabase/metabase/security/advisories)
do have public notices. Their counts are in the repository comparison below.
No scraper of prose runs in the publisher. The missing references above
are a coverage gap even on a day when every configured feed answers.

## Tag decisions

I compared every returned name containing two dotted numbers with the
expressions in the previous catalogue. The numbers below count distinct
previously unmatched spellings per app across registries, including moving
and test names. Docker Hub stops after the newest 1,000 per repository.
GHCR lists names separately from the daily budget of manifest lookups.
An accepted name can therefore still have no known fingerprint.

| App | Misses | Decision |
|---|---:|---|
| ActiveMQ | 0 | Keep full server releases. |
| Adminer | 18 | Two-part names move, including FastCGI and standalone. |
| Argo CD | 0 | Keep full v-prefixed releases. |
| authentik | 96 | Add distroless with all three numbers. Skip short, RC and build cache. |
| Caddy | 520 | Skip Windows, builders, tests and moving lines. |
| Directus | 276 | Add v-prefixed Apache and hardened DHI releases. Skip RC and short names. |
| Drupal | 396 | PHP and Alpine numbers do not supply missing Drupal patch numbers. Skip test builds. |
| Flowise | 4 | Skip RC and independently numbered hotfix/patch builds. |
| Ghost | 639 | Add numbered Alpine bases. Skip next builds and moving lines. |
| Gitea | 601 | Add Linux amd64 and arm64, including rootless. Skip short aliases and RC. |
| GitLab | 68 | RC builds only. |
| Gogs | 39 | Add v-prefixed releases. Skip next, RC and moving tags. |
| GPUStack | 84 | RC, development and moving lines. |
| Grafana | 807 | Add distroless and slim distroless. Skip preview, test, timestamp and security rebuilds where a fourth number can name a different patch. |
| Home Assistant | 2602 | Development, beta and monthly aliases. |
| Jellyfin | 10505 | Add Bionic packaging, 12–99 with two or three numbers. Skip nightly, unstable, date names and moving 10.x. |
| Jenkins | 584 | Add slim/alpine before JDK. Skip Windows variants. |
| Keycloak | 17 | Skip moving lines. Also accept older full legacy server tags seen by the reviewer. |
| Langflow | 978 | Add amd64 and arm64. Skip development and base images. |
| LiteLLM | 1606 | Add plain triples. Skip nightly, RC, development, patch and experimental suffixes. |
| Mattermost | 194 | Skip test and moving release branches. |
| Metabase | 321 | Skip wildcards, beta and LTS aliases. |
| MLflow | 41 | Add full. Skip RC. |
| MongoDB | 775 | Skip Windows, Nano Server, RC and moving lines. |
| n8n | 667 | Add amd64 and arm64 including Debian. Leave pc and custom builds unclassified. |
| Nextcloud | 88 | Skip moving lines and RC. |
| Ollama | 681 | Skip RC and CI tags. A CI boundary in an advisory precedes its finished version. |
| Open WebUI | 779 | Add plain versions and numbered CUDA. Skip test and moving tags. |
| Plex | 446 | Add seven-digit source hashes and Bionic packaging. Three numbers omit the build. |
| Portainer | 405 | Add CE Linux architecture prefixes. Skip Windows, RC and undocumented older prefixes. |
| Ray | 673 | Skip commit and nightly names. Official releases are checked separately. |
| Roundcube | 94 | Add nonroot. Skip branch wildcards. |
| Tomcat | 227 | Add Resolute. Skip milestones and short aliases. |
| Traefik | 770 | Skip Windows and RC. |
| Uptime Kuma | 218 | Add 143 Alpine and Debian tags. Skip beta and moving aliases. A digest for latest or 1 without a release tag stays unknown. See the [v2 migration guide](https://github.com/louislam/uptime-kuma/wiki/Migration-From-v1-To-v2). |
| Vaultwarden | 12 | Add arm32v6. |
| WordPress | 718 | Skip beta, RC and moving lines, including tags with a PHP number. |

## Feed comparison

Count published notices since 2025-12-29, excluding withdrawals, before
package filtering. “Missing” means neither number appeared in the old
evidence for this app. Mattermost counts only rows marked Server by the
maker, using fix_release_date. Its 94 unmatched notices include 22 disclosed
issues and 72 embargoes. A dash means no configured maker feed. The public
repository endpoints jenkinsci/jenkins, apache/activemq, ollama/ollama,
roundcube/roundcubemail and mattermost/mattermost returned empty arrays.
Grafana's 28 repository notices all predate the window. WordPress, Nextcloud
and Metabase all have notices despite the initial assumption.

| App | Repositories or feed | Year | Missing | Versions replayed | Ticks |
|---|---|---:|---:|---:|---:|
| activemq | — | 0 | 0 | 21 | 0 |
| adminer | vrana/adminer | 23 | 22 | 43 | 0 |
| argocd | argoproj/argo-cd | 31 | 26 | 449 | 0 |
| authentik | goauthentik/authentik | 35 | 21 | 206 | 0 |
| caddy | caddyserver/caddy | 30 | 13 | 39 | 0 |
| directus | directus/directus | 47 | 29 | 202 | 0 |
| drupal | — | 0 | 0 | 21 | 0 |
| flowise | FlowiseAI/Flowise | 105 | 35 | 82 | 0 |
| ghost | TryGhost/Ghost | 86 | 41 | 121 | 0 |
| gitea | go-gitea/gitea | 219 | 126 | 189 | 0 |
| gitlab | — | 0 | 0 | 929 | 0 |
| gogs | gogs/gogs | 63 | 19 | 36 | 0 |
| gpustack | gpustack/gpustack | 22 | 19 | 7 | 0 |
| grafana | grafana/grafana | 0 | 0 | 492 | 0 |
| homeassistant | home-assistant/core | 13 | 8 | 320 | 0 |
| jellyfin | jellyfin/jellyfin, jellyfin/jellyfin-web | 16 | 8 | 37 | 0 |
| jenkins | — | 0 | 0 | 46 | 0 |
| keycloak | keycloak/keycloak | 18 | 5 | 137 | 0 |
| langflow | langflow-ai/langflow | 36 | 7 | 20 | 0 |
| litellm | BerriAI/litellm | 67 | 52 | 279 | 0 |
| mattermost | mattermost | 254 | 94 | 141 | 0 |
| metabase | metabase/metabase | 20 | 12 | 678 | 0 |
| mlflow | mlflow/mlflow | 11 | 4 | 104 | 0 |
| mongodb | — | 0 | 0 | 87 | 0 |
| n8n | n8n-io/n8n | 247 | 158 | 52 | 0 |
| nextcloud | nextcloud/security-advisories | 46 | 38 | 208 | 0 |
| ollama | — | 0 | 0 | 159 | 0 |
| open-webui | open-webui/open-webui | 195 | 56 | 86 | 0 |
| plex | — | 0 | 0 | 205 | 0 |
| portainer | portainer/portainer | 52 | 41 | 133 | 0 |
| ray | ray-project/ray | 4 | 0 | 105 | 0 |
| roundcube | — | 0 | 0 | 65 | 0 |
| tomcat | — | 0 | 0 | 19 | 0 |
| traefik | traefik/traefik | 78 | 36 | 91 | 2 |
| uptime-kuma | louislam/uptime-kuma | 7 | 3 | 115 | 0 |
| vaultwarden | dani-garcia/vaultwarden | 35 | 22 | 56 | 0 |
| wordpress | WordPress/wordpress-develop | 46 | 43 | 13 | 0 |

**Product boundaries.** Nextcloud's feed mixes Server with desktop, phone,
Enterprise and separately released apps such as Talk, Mail and Deck. The
table lists those names explicitly. Home Assistant excludes the OS, Supervisor,
companions and separate JS and action projects. Portainer excludes EE, including
one notice filed under the shared Go module whose text expressly excludes CE.
Metabase excludes Enterprise alone. Mattermost excludes Desktop, Mobile, Boards,
Packages and Plugins. Gitea's runner, Dockge and Traefik's separately versioned
Go dependencies do not identify a server release. For the remaining products
no extra package name is treated as proof of exclusion.

A blank package can mean the server in the repositories that use that
spelling. A missing package object is still unclear. Caddy modules and
Keycloak server components use the enclosing version. All 37 Flowise component
entries shared the app range in their notice. Independent component numbers
such as langflow-base, lfx, Ghost Portal, the Directus S3 driver and a
rootless-only variant do not establish the server version. Doubt stays visible.

## What the lists said before rule 8

See [the new replay](RULE8.md) for the current results.

Known counts are Y rows before and after. C and H are new definite critical
and high maker notices across all years, ignoring numbers already present
under either name. U applies to every version of the app. K counts attacked
rows, including unclear ones. Tags are distinct covered paths and tags.
“New hits” counts previously zero-known versions with a known hole now.
“Ticks lost to hits” additionally requires no prior U. The last two numeric
columns give the newest fingerprinted release and its known count.
A zero with any U means the check is incomplete. Exclusions count whole
holes after joining all sources.

| App | Old | New | C | H | U | K | Tags | New hits | Ticks lost to hits | Newest | Hits | Exclusions |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|
| activemq | 75 | 75 | 0 | 0 | 1 | 3 | 21 | 0 | 0 | 6.2.0 | 25 | — |
| adminer | 8 | 26 | 2 | 5 | 5 | 1 | 129 | 11 | 0 | 6.3.4 | 0 | — |
| argocd | 63 | 23 | 0 | 2 | 66 | 1 | 449 | 18 | 18 | 3.6.7 | 0 | — |
| authentik | 38 | 54 | 3 | 16 | 5 | 0 | 208 | 10 | 10 | 2026.11.1 | 0 | — |
| caddy | 26 | 37 | 0 | 4 | 2 | 1 | 78 | 3 | 3 | 2.11.9 | 0 | — |
| directus | 73 | 77 | 1 | 11 | 24 | 0 | 216 | 6 | 6 | 12.8.0 | 0 | — |
| drupal | 270 | 270 | 0 | 0 | 66 | 11 | 572 | 0 | 0 | 12.0.1 | 0 | not-the-app=455 |
| flowise | 134 | 147 | 6 | 11 | 11 | 0 | 82 | 0 | 0 | 3.1.4 | 12 | — |
| ghost | 82 | 86 | 1 | 12 | 36 | 0 | 449 | 14 | 14 | 6.85.2 | 0 | not-the-app=1 |
| gitea | 160 | 273 | 0 | 31 | 11 | 1 | 580 | 5 | 5 | 29.0.0 | 0 | not-the-app=4 |
| gitlab | 1295 | 1295 | 0 | 0 | 1 | 6 | 929 | 0 | 0 | 19.7.0 | 0 | other-edition=274 |
| gogs | 84 | 97 | 1 | 7 | 5 | 1 | 36 | 1 | 1 | 0.14.4 | 5 | — |
| gpustack | 3 | 19 | 1 | 9 | 3 | 1 | 7 | 3 | 3 | 2.3.2 | 0 | — |
| grafana | 83 | 59 | 0 | 0 | 43 | 3 | 1053 | 0 | 0 | 13.4.1 | 0 | other-edition=10,no-finished-version=2 |
| homeassistant | 21 | 17 | 0 | 0 | 5 | 0 | 1388 | 5 | 5 | 2026.12.4 | 0 | not-the-app=10 |
| jellyfin | 21 | 25 | 1 | 2 | 6 | 0 | 540 | 4 | 0 | 12.4 | 0 | — |
| jenkins | 294 | 294 | 0 | 0 | 3 | 5 | 552 | 0 | 0 | 2.596 | 0 | not-the-app=9 |
| keycloak | 189 | 166 | 0 | 3 | 55 | 0 | 278 | 0 | 0 | 26.8.4 | 0 | not-the-app=1 |
| langflow | 296 | 290 | 1 | 0 | 12 | 6 | 58 | 0 | 0 | 1.14.1 | 0 | no-finished-version=1 |
| litellm | 50 | 91 | 3 | 16 | 9 | 5 | 320 | 115 | 115 | 1.115.1 | 0 | — |
| mattermost | 566 | 699 | 0 | 6 | 275 | 0 | 141 | 10 | 0 | 12.2.1 | 0 | not-the-app=124 |
| metabase | 21 | 12 | 1 | 1 | 33 | 2 | 678 | 0 | 0 | 0.66.4 | 0 | not-the-app=3,other-edition=2 |
| mlflow | 74 | 77 | 0 | 1 | 19 | 1 | 104 | 0 | 0 | 3.19.0 | 0 | — |
| mongodb | 189 | 189 | 0 | 0 | 6 | 1 | 180 | 0 | 0 | 9.0.9 | 0 | other-edition=2,only-windows=2 |
| n8n | 184 | 267 | 0 | 55 | 27 | 1 | 274 | 40 | 0 | 3.8.2 | 0 | — |
| nextcloud | 190 | 74 | 0 | 0 | 135 | 0 | 832 | 0 | 0 | 35.0.4 | 0 | not-the-app=165 |
| ollama | 15 | 16 | 0 | 0 | 9 | 0 | 317 | 0 | 0 | 0.40.26 | 0 | only-windows=2 |
| open-webui | 168 | 223 | 1 | 6 | 3 | 0 | 320 | 13 | 0 | 0.14.3 | 0 | — |
| plex | 14 | 14 | 0 | 0 | 2 | 4 | 1086 | 0 | 0 | 1.43.6.11212 | 0 | only-windows=3 |
| portainer | 28 | 68 | 4 | 15 | 1 | 0 | 1000 | 12 | 12 | 2.45.6 | 0 | corrected=1 |
| ray | 9 | 9 | 0 | 0 | 4 | 1 | 105 | 0 | 0 | 2.61.0 | 0 | — |
| roundcube | 99 | 99 | 0 | 0 | 15 | 11 | 257 | 0 | 0 | 1.7.7 | 0 | no-finished-version=1,only-windows=1 |
| tomcat | 256 | 256 | 0 | 0 | 22 | 8 | 707 | 0 | 0 | 11.0.30 | 0 | not-the-app=2 |
| traefik | 96 | 129 | 1 | 26 | 0 | 1 | 182 | 10 | 10 | 3.8.3 | 0 | — |
| uptime-kuma | 14 | 13 | 0 | 1 | 9 | 0 | 338 | 1 | 0 | 2.5.13 | 0 | no-finished-version=1 |
| vaultwarden | 22 | 40 | 0 | 3 | 5 | 0 | 202 | 5 | 5 | 1.38.0 | 0 | — |
| wordpress | 301 | 323 | 0 | 8 | 79 | 5 | 263 | 1 | 0 | 7.2.0 | 0 | not-the-app=228 |

Only Traefik 3.7.23 and 3.8.3 have neither known nor unclear holes.
Previously 555 releases of 14 apps met that test. Of the old ticks, 207
now have known holes. The 17 old GHSA numbers absent as keys all have a CVE
in the new evidence. 379 known rows became U. The large drops for Nextcloud
and Argo CD reflect ambiguous branch lists and open lower bounds respectively.
Mattermost also has historical entries with no readable versions. The reader
can suggest the next version without a *known* hole even when doubt remains.

### Release examples

Each cell gives the release and known count. The U count above applies to
all three. The middle column samples older releases from around the previous
year. The last uses the reported regression where available. Of these ten
only Plex has an attacked row, with four attacked holes on 1.42.2.10156.

| App | Newest | Older | Another affected release |
|---|---|---|---|
| Plex | 1.43.6.11212 (0) | 1.42.2.10156 (9) | 1.3.2.3112 (11) |
| Vaultwarden | 1.38.0 (0) | 1.35.1 (29) | 1.35.8 (19), 1.37.0 (9) |
| Portainer | 2.45.6 (0) | 2.33.5 (31) | 2.39.7 (35) |
| Home Assistant | 2026.12.4 (0) | 2025.12.5 (4) | 2026.7.0 (1) |
| Jellyfin | 12.4 (0) | 10.11.5 (14) | 12.0 (1) |
| Ollama | 0.40.26 (0) | 0.13.5 (3) | 0.6.5 (2) |
| authentik | 2026.11.1 (0) | 2025.10.3 (35) | 2026.8.2 (11) |
| Keycloak | 26.8.4 (0) | 26.4.7 (69) | 5.0.0 (147) |
| Uptime Kuma | 2.5.13 (0) | 1.23.17 (2) | 2.5.8 (1) |
| Mattermost | 12.2.1 (0) | 11.2.1 (34) | 11.7.12 (10) |

### How this replay was made

The live fetch hit an NVD 502 for authentik and a GHCR rate limit.
I filled the missing NVD response and the GHCR responses for LiteLLM,
MLflow, Open WebUI, Plex, Uptime Kuma and Vaultwarden from the earlier
same-UTC-day archive. Ray's two GitHub release pages were reused to avoid
duplicate requests. The chair saved GitHub arrays without HTTP headers.
The replay splits them at 100 and uses local continuation labels in place
of lost cursors. GitHub response bodies come from those snapshots and
the separate jellyfin-web request. Mattermost came from the live JSON feed.
The ZIPs therefore support replay but are not a second complete network capture.

| Reader limit | Fingerprints used / limit | Holes used / limit |
|---|---:|---:|
| Rows | 27,872 / 64,000 | 6,942 / 16,000 |
| Packed bytes | 582,966 / 2,097,152 | 92,322 / 1,048,576 |
| Unpacked bytes | 1,368,855 / 3,670,016 | 2,155,978 / 5,242,880 |

Reading both allocated 6,830,632 bytes against 8,388,608. No limit changed.
