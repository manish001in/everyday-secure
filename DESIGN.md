# What an edition is checked for

This holds for five lists: `risk`, `malware-npm`, `malware-pypi`, `docker-fingerprints` and `docker-vulns`. Each has its own files, its own editions and its own freshness. They share the rules for a release and the program. What differs is said in "The malware lists" and "The Docker lists".

**Doubt about one hole makes that hole `U`. Doubt about the release refuses the release.** Neither has an exception. If a refusal lasts, the program must change, and that is reviewed as code.

The job compares an edition with the last one and with fixed smallest numbers. It has no complete register to compare with, so it cannot prove that nothing is missing. The numbers here come from two full releases, 28 November and 28 December 2026.

## One hole

For each judged hole the evidence remembers **the newest judgement ever seen**: its date and its two answers. That memory only moves forward. It comes from the last published edition alone, so what only a refused release showed is forgotten. The hole gets a definite letter only while the release shows exactly that judgement.

| The release shows | Memory | Letter |
|---|---|---|
| a newer judgement | the newer one | from its answers |
| the very same judgement | stays | from its answers |
| the same date with other answers | the date, answers unknown | `U`, until a newer one |
| the same date, and an answer could not be read before | gains the answer | from its answers |
| the same date, and it cannot be read now | stays | `U` |
| an older judgement | stays | `U` |
| no judgement, or the record is gone | stays | `U` |
| the record is rejected | stays, for the case that it comes back | no line, marked `R` in the evidence |

`U` clears by itself with a newer judgement, or when the remembered one is shown again. An error at the source that is repaired the next day can still leave its mark: an answer that changed under the same date, or a judgement that had no usable date for a day, stays `U` until a newer one comes.

The evidence gives one word for each `U`. The first reason stays until it is settled.

| Word | Meaning |
|---|---|
| `form`, `version`, `role`, `question`, `date` | what about the judgement cannot be read. Once the program learns to read it, the answer counts, except after `date`. |
| `disagreement` | different answers of one date |
| `older` | only an older judgement is shown |
| `vanished` | the record is there, its judgement is not |
| `missing` | the record itself is gone. For the letter this is the same as `vanished`. |
| `rejected` | the record was rejected, and came back without the judgement |

Which judgement a release shows:

| Asked | Known | Otherwise |
|---|---|---|
| Who judged | CISA's number **and** its name `CISA-ADP` | only one of the two: answers unknown |
| Kind | type `ssvc`, version `2.0.3`, role `CISA Coordinator`, the record's own number. All 245,461 judgements look like this. | answers unknown |
| Something new in CISA's part | the kinds of data seen there so far are named | counts as a judgement without a date |
| Answers | each question asked once, answered with a known word | that answer is unknown. An empty answer is one too. |
| Date | `2026-12-01T10:20:30Z`, with up to six more digits, or with an offset; before the end of the release's day | see below |
| Several judgements | the newest one, understood or not. Several of one moment count together, as in the table above. If one of them cannot be read: `U`. | |

A judgement without a usable date takes the day of the release, or the newest date in its record if that is later. So nothing older can count afterwards.

## The release

| Rule | Refused when |
|---|---|
| `offer` | the newest day has two different files, no digest, or another address |
| `day` | the day has not begun, is not newer than the last one, or the same file comes under another day. More than 36 hours old is exit 4, nothing new is exit 5. |
| `layout` | files and table of contents differ, or there is a file or place nobody knows |
| `record` | a record cannot be read, or has a name twice on the way to the answers |
| `contents` | no record has a newer change than in the last edition, or none in 36 hours |
| `records` | a year has fewer records than before, published and rejected together. For the first edition: than on 28 November. No record left the CVE List in that month. |
| `coverage` | fewer than 225,000 known answers (227,720 on 28 November) |
| `fewer` | published records, known answers or yes answers fell by more than 10% |
| `doubt` | more than 20 holes are `U` that were not `U` in the last edition, whatever they were before. In the month measured it was 2. An export by CISA that lacks an earlier day gives more: the quietest day with judgements in that month had 22, a working day 400 to 2,100. If CISA starts to write its judgements in a new way, the first working day is enough. |
| `unclear` | more than 100 holes are `U` altogether, also in the first edition and in the public list. The two releases have 0 and 2. So 20 new ones a day are refused on the sixth day, 15 on the seventh. |
| `famous` | one of three old, famous holes has another answer |
| `size` | more than 1,000,000 lines, 256 KiB in one line, 20 MiB, or 4 MiB packed. ES takes no more than that either. At half of it there is a warning. |
| `memory` | the edition does not follow from the memory of the last one |
| `rules` | `check` got an edition that another version of the program made |

New judgements that a release lacks and that were never seen before cannot be noticed.

A refusal names its rules and how often each one struck. `doubt` and `unclear` also count the reasons, the commonest first. The run's summary shows it.

## The malware lists

Two sources, read on 28 December 2026: OpenSSF's `malicious-packages`, as OSV publishes it in one file for each registry, and Datadog's two manifests.

**A wrong entry accuses an honest package. A missing one hides malware.** So an entry says what a source says, and never more.

### One package

| Entry | Meaning |
|---|---|
| `1.2.3` | this version is known malware |
| `>=1.95.6,<1.95.8` | every version from the first to before the second. `<=` includes the last one, and without a second part all later ones count too. |
| `*` | every version, but never npm's placeholder |
| `?` | **not known**: a source says something about the whole package that is not confirmed, or we cannot rely on what it says now. No accusation. |

An entry may have several parts, for example `1.0.1 1.0.2 ?`.

What each source says:

| Source | Says | Read as |
|---|---|---|
| OpenSSF | a list of versions | these versions |
| | a range with an end, or one that starts later than at 0 | this range |
| | a range from 0 without an end | `*`, as OSV defines it, also if versions are listed beside it |
| | the record is withdrawn | nothing. The name leaves the list unless Datadog has it. |
| | several ranges in one | each start belongs to the end after it. Only if they do not overlap or have the same end. |
| | a range with an end | only if both versions are plain numbers, because only their order can be proved. `1.0` and `1.0.0` are equal. Today one npm record is left out for this: `@triniwiz/nativescript-pdf`, `1.0.0-beta.1` to `1.0.0-beta.3`. |
| | a range or form we do not know, a field given twice inside one, or neither range nor version | not known, `?`, with the word `form` |
| | a field we do not know, at the record, the package or a range | the same, `part`. [OpenSSF says](https://github.com/ossf/malicious-packages#false-positives) that single versions reported by mistake go into a list in `database_specific`, and that this is still to be confirmed. None of the 238,791 records has such a list. They have only `iocs`, `malicious-packages-origins`, `source`, `cwes`, `indicators` and `ghsa`, which take nothing back. |
| Datadog | a list of versions | these versions |
| | anything else | not known, `?`, with the word `form` |
| | `null` | the whole package, but only `?` until OpenSSF says so too |
| | the name is gone, or has only npm's placeholder | silence. By Datadog's own words a missing name is inconclusive. |

**When they disagree:** named versions always count, whoever names them. A whole package counts only if OpenSSF says so and Datadog does not name versions instead.

Why, with the numbers of that day:

| Case | npm | PyPI | Entry | Reason |
|---|---|---|---|---|
| Only OpenSSF has it | 179,000 | 10,900 | what it says | |
| Both say the whole package | 41,273 | 515 | `*` | |
| OpenSSF names versions or a range, Datadog the whole package | 3,287 | 864 | the versions and `?` | Datadog is wrong here for honest packages that were taken over once: `@toptal/picasso` has 1,946 versions, `@lottiefiles/lottie-player` 59 |
| Only Datadog has it, as a whole package | 3,724 | 437 | `?` | `@salesforce/cli` is among them, Salesforce's own tool |
| OpenSSF says the whole package, Datadog names versions | 35 | 0 | the versions | Datadog names versions only for honest packages that were taken over, such as `@ensdomains/ens-contracts` |
| Only Datadog has it, with versions | 57 | 1 | the versions | `@rspack/core`, `ultralytics` |
| OpenSSF took it back, Datadog has it | 10 | 0 | what Datadog says | `art-template` really was taken over |

**npm's placeholder.** When npm removes a package it puts version `0.0.1-security` in its place, or `0.0.1-security.` and a number. Of 1,230 packages looked up, 726 had one, with numbers up to 14. These versions are harmless, so they are taken out of every list of versions, and `*` does not mean them. `0.0.1-security-research` is no placeholder but malware.

Version `0.0.0-stage` stays in the lists. npm puts it there while the first version of a new package [waits for approval](https://docs.npmjs.com/staged-publishing/), and it is empty then. But npm does not say that nobody else can publish under that number, so it may hold real code. On 29 December 2026 it stood in 34 entries, always beside other versions.

**Names** are written as the registry compares them: npm's as they are, PyPI's in lower case with one `-` for each run of `-`, `_` and `.` ([PEP 503](https://peps.python.org/pep-0503/)).

### Comparing two editions

Every loss once needed an excuse, and what had none stopped the list. One excuse hid the loss of a version in 21 packages, and ordinary corrections had none: on four days in six months 28 to 31 packages were corrected at once. So there are no excuses any more. **Each row is settled by itself, and losses are only counted.** A row is one record of OpenSSF, or one spelling of a name at Datadog.

1. **A source has the last word on its own row.** What it shows is taken as it stands, more, less or withdrawn, if it is not older than what it said before. Datadog gives no dates, so what it shows is never older. A field that nobody knows is a word too: the row says `?` at once. If Datadog names versions and later `null`, both count.
2. **Silence keeps the old row for seven days.** Silence is: gone, an older copy, only npm's placeholder, or versions in a form that cannot be read. The evidence shows the day it began, and nothing but a word from the source ends it. After seven days the row says what is shown: nothing, or `?` for what cannot be read. The number and the newest date of an OpenSSF record stay for good, also if only the date could be read and the older claim is still believed, so an older copy never speaks again, not even about another package.
3. **The entry is made from the rows**, taken and kept alike. It is `*` if OpenSSF says so and the claim was never narrowed. Otherwise it is all versions and ranges that are named, and `?` for what is not known.
4. **That a claim was narrowed is a fact of its own.** It begins when OpenSSF says `*` and Datadog names versions of the same package. It stays in the evidence when the versions are gone, and then the entry says `?`, never `*`. It ends only when a source newly says "every version": Datadog's `null` where it did not stand before, or an OpenSSF record with a newer date that did not say so before. To repeat it is nothing new.
5. **Losses are counted at the entries, all of them, withdrawals too.** An entry counts once if a part of the last one is missing and it is not `*`. Parts are compared as text, so versions that become a range count too.

| Entries that lost something, and rows newly silent | What happens |
|---|---|
| up to 20 | published |
| more than 20 | published, and then the run fails. Its last line says that the list was published and what to look at. |
| more than 500 entries for each day since the last edition, at most 3,500 | refused |

500 is about three times the largest known batch of corrections (170) and more than all npm records ever withdrawn (331). A larger pile of real corrections passes by itself after some days, with a failed run on each day before. A broken file that loses thousands of names stays refused.

**What this costs.** A hostile source can take away up to 500 entries a day until a person reacts to the first failed run. Datadog could do it by naming harmless versions. The famous ones stay, and the smallest number for each source holds for every edition. False additions are not limited, because real floods of malware are larger than any useful limit. Only the 20 trusted packages can never become `*`.

**A package accused by mistake** is free as soon as OpenSSF corrects or withdraws its record. If Datadog removes a name, which is its only way to take something back, seven more days pass.

**Why not simpler?** Without memory, one silent day of Datadog turns `1.0.0` into `*`. If a kept row simply went after seven days, the same would happen a week later. If only rows were compared, Datadog could name one harmless version of 100,000 packages that OpenSSF calls `*`, and no row would say less. A reviewed list of exceptions would stop the list until a person comes.

**Not known:** how often OSV really drops a record for a day. It was never seen.

**Limits for one record:** at most 8 MiB, 5,000 versions and 500 range events. The largest real ones have 1.1 MiB, 232 and 4.

### The release

| Rule | Different here |
|---|---|
| `offer` | one address each, so nothing to choose. OSV's file must come with its MD5, the only checksum there is, and match it. |
| `day` | the day on which the file was the newest one. OSV writes a new file only if something changed, so on a quiet day it is the same file, and that is fine. One edition a day. |
| `contents` | the newest record may be 5 days old, but never older than in the last edition. The longest quiet time since September was 80 hours, for PyPI. |
| `record` | also if a record names no package or another registry |
| `records`, `doubt` | not needed, because every record is remembered by itself |
| `coverage`, `size` | own numbers, from the edition of 29 December. Each source has its own too: npm 220,000 records that are not withdrawn and 48,000 of Datadog's names, PyPI 12,000 and 1,700. In four months Datadog took back 123 of its npm names, 118 of them in one day. |
| `less` | more entries lost something than "Comparing two editions" allows |
| `famous` | known malware must be there, some of it only Datadog has. And 20 of the most used packages must never be `*`: on 4 June 2026 a record said so of `supabase` for two and a half hours. |

**A source is missing:** no edition, exit 3, and the last one stays until it is too old. A list is never made from one source alone.

**Size on 29 December 2026:** npm 229,925 packages in 1.5 MB packed, PyPI 12,736 in 0.08 MB. Building npm after another edition took 0.51 GB of memory, the second reader 0.58 GB. The archives are read as they are and never unpacked to disk.

**Datadog's file may stay the same for weeks.** That is not old. Both files of a list say since which edition it has been the same.

## Where it is asked

| Step | Asks |
|---|---|
| `fetch` | offer, day |
| `build` | everything but the clock, so that an old day can be repeated |
| `check`, directly before publishing | the finished edition again, with the clock. It ends with 6 if a person must look. |
| `publish.sh` | `check` against what is published by then. It replaces the one commit of the branch `lists` only if it is still the one it compared with. If a push gets no answer, it looks whether the branch holds this edition before it says what happened. If a person must look, it fails after that. |
| `age`, on the public file | the clock, and what the list alone can show: format, size, order, coverage, famous holes |
| `recount.py` | reads the release and the last evidence with its own code, applies the rules for one hole again, and compares both files line by line |

## The Docker lists

37 self-hosted apps, two lists. `docker-fingerprints` says which app and version an image is, `docker-vulns` says which versions have known holes. Nothing here was published before, so both formats carry the number 1.

**The rules.** Where the code differs from them, the code is wrong.

1. **Expected first.** `docker_apps.json` says which sources, packages, product names and repositories an app has. From it follow the questions that a day must ask. The part of an app is good only if every answer is there and whole: it says how many records there are and that many came, or its chain of pages ends by itself, and every record is about what was asked. Otherwise the app is **away** for that day.
2. **Each app has its own date**, the last day on which its part was good. Away means that yesterday's rows and yesterday's date stay. CISA's catalogue of attacked holes is a part of its own. What happens to one app never touches another. The limits for change are for each app. The whole file has limits only for its size and for the smallest number of lines.
3. **Every source counts by itself.** A version is affected if any of them says so. If one of them names no end, or cannot be read, the hole is `U`. Nothing is silenced by another source, with one exception: an unreviewed report from Go is dropped if a reviewed advisory from GitHub speaks of the same hole. NVD is no such advisory.
4. **Left out only by proof.** The reasons are a closed list, below. A word that `docker_apps.json` does not know makes the hole `U`. Every hole that is left out stands in the evidence, by its number, with its reason. A hole of yesterday of which a good part no longer speaks is not proved to be gone: `U`.
5. **No dates in decisions.** Today's whole answer counts. Doubt retains earlier proof (rule 8). Even for fully readable replies, an attacked hole for which fewer versions are named than before keeps the wider ones, and the run asks for a person until the source or `corrections.tsv` settles it. A publisher's date is evidence, or `-` for not known, and never the day of the run.
6. **Fingerprints** come only from tags whose image runs the app itself. The pattern of each repository lists the endings that are allowed. Two versions, or two apps, for one fingerprint: `U` for good, also if one of them was published before. A tag that was not fetched yet is no fault, it only means "cannot check". The file says how many tags are covered, and each day goes on where the last one stopped.
7. **Corrections** (`corrections.tsv`) can set every state, and come last. Only a reviewed commit changes them. They require the same source answer as at review.
8. **Doubt never removes proof.** For a given release, check all published versions first. Any match means affected, even with doubt. Otherwise U! means no repair is known, a bare U means unclear everywhere, U<X means unclear strictly below X. Otherwise this hole gives no warning. Count each number once. A mixed row counts towards both known coverage and doubt.

### What can be known about one part of a day

| State | When | Rows | Date |
|---|---|---|---|
| good | everything expected is there and whole, and the change is within the limits | today's, joined with yesterday's as below | today |
| away | anything else. The evidence has one word: `away` (an answer is missing or not whole), `doubt` or `fewer` (a limit, below) | yesterday's | yesterday's |
| never seen | an app that was never good, for example one that is new in the table | none | `-` |

One function asks all questions of an app and judges the answers. `fetch` lets it ask the network and keeps the answers, `build` lets it ask the archive. So an answer that is missing, cut, doubled or of another day gives the same result in both, and there is no second list of what was expected and no mark "ok" that could be wrong.

**The very first edition** needs every part to be good. Later an app may be away or never seen, and `age` complains once a part is older than two days.

### Which holes a day shows

**The number of a hole:** every CVE number that a record has as its own or as an alias. One record can speak of several holes. Without a CVE it is the smallest GitHub number (`GHSA-`), else the smallest of its own number and its aliases.

**What a source says about a hole** is a set of: versions, "not clear", and reasons to leave it out. All sources of an app are put together:

1. Union all versions, including readable arms beside unreadable or contradictory ones. Write an inclusive singleton as its upper number, from any source.
2. Independently append one doubt token if needed. Any unbounded doubt wins, including OSV, NVD, missing details and unknown packages. Otherwise take the greatest end across all doubtful arms, packages and notices (byte greatest on numeric ties).
3. otherwise it is left out, with the first reason that applies in the order of the table below

| Reason | Proof |
|---|---|
| `no-finished-version` | only test versions are named, or the ranges between two test versions of the same release |
| `other-edition` | NVD names only an edition that `nvd_other_editions` lists |
| `only-windows` | NVD says "together with", and the other side has only `cpe:2.3:o:microsoft:windows…`, not vulnerable themselves |
| `not-the-app` | NVD names the app only as surroundings (`vulnerable: false`), or for another product that `nvd_other_target_sw` lists, or the maker names a product in `maker_other` |
| `rejected` | NVD's status is `Rejected`, OSV’s record has `withdrawn`, or the maker supplies `withdrawn_at` |
| `other-number` | only for a row of yesterday: a record of OSV or the maker has this number as its own or as an alias, and its holes stand under others. So a hole that gets a CVE number later does not stay behind as `U` |
| `corrected` | `corrections.tsv` says `-` |

#### Maker notices (third source)

Read after NVD, in table order. Each entry of an app's `makers` is a repository
`owner/name` or the literal `mattermost`. An absent list means no feed.
Use the same ZIP, one answer per question in `app/NNNN.json`, numbered from 0001
across all sources. JSON fields `day` (archive YYYY-MM-DD), `asked` (exact
question below), `body` (JSON array itself), optional `link` (HTTP Link).
64 MiB per HTTP answer, 100 pages per chain. A missing, wrong, extra or
repeated answer, non-array, unreadable record identity or repeated record
makes that app away. No date cutoff. The feeds give no total.

* [GitHub](https://docs.github.com/en/rest/security-advisories/repository-advisories)
  `GET https://api.github.com/repos/OWNER/REPO/security-advisories?per_page=100&state=published`.
  Follow the URL inside angle brackets with rel="next" exactly (same HTTPS
  address before the question mark, also allowing https://api.github.com/repositories/DIGITS/security-advisories for this chain), until absent. Require 1–100 records/page,
  state published and a distinct ghsa_id per feed. Require GHSA- followed by three groups of four lowercase letters or digits separated by hyphens. Use ghsa_id and optional
  cve_id, date updated_at. Nonempty withdrawn_at means rejected.
  Each vulnerabilities[] entry speaks separately. Trim package.name and compare
  case insensitively with the app's `maker_other` (not-the-app) and
  `maker_packages` (app, including explicitly listed blank names).
  Unknown name or missing/empty vulnerabilities gives U (form).
  A repository notice is never proof of GitHub review.
* [Mattermost](https://securityupdates.mattermost.com/security_updates.json)
  `GET https://securityupdates.mattermost.com/security_updates.json`, one nonempty
  array. Ignore the embedded column heading (issue_id "Issue Identifier",
  platform "Issue Platform"). Distinct records may share issue_id, count all.
  Trim cve_id (blank or n/a absent), use issue_id before the first comma
  as alias or primary number, taking a CVE after the comma too. N/A as
  issue_id becomes NA- plus platform without spaces plus hyphen and fix_release_date.
  The resulting ID is 1–96 ASCII letters, digits, dots, underscores or
  hyphens, with an alphanumeric first character. Require a CVE-shaped
  number when present. Conflicting CVEs make the part away.
  Date fix_release_date. Compare platform like package.name. Server notices with
  details starting "Details on the security update" are U (form), under their own
  number until disclosed. For others take the union of affected_versions[].
  "A.B.x <= A.B.C" means >=A.B.0,<=A.B.C on that same branch.
  Malformed or missing ranges give U. fix_versions is inconsistent (strings,
  arrays and other branches), never a source of affected versions.

For each GitHub vulnerable_version_range or Mattermost affected string trim
spaces around tokens. Split on `||` (union). Each arm is one version (optional
=), one < or <= bound, or one > or >= and one < or <= bound in either order
joined by a comma (intersection), or whitespace alone between a lower and an upper bound. Use the finished-version rules below.
Except for Go module ceilings below, a lone lower bound adds doubt (open-ended), bounded by the repair rule below. One extra form is proved by
[WordPress](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-g2r4-3wmg-48f7)
and [Uptime Kuma](https://github.com/louislam/uptime-kuma/security/advisories/GHSA-2qgm-m29m-cj2h).
GitHub alone, one whole range `A - B` (spaces required) with plain numeric
endpoints and one patch equal to B with only its last decimal component
incremented by one means `>=A,<=B`. Require at least one dot in B and the
same prefix including that final dot in the patch. Any other form, including
prose, unconfirmed dash ranges and empty arms, gives U (form). For a single GitHub arm with an exclusive
upper bound, a single plain patched_versions number different from that bound
adds doubt. So does any arm containing a named numeric patch. Keep the arm.
Two lower or two upper bounds in an arm are unreadable.

For doubt on a known GitHub package, split its patched_versions on commas
and `||`, keeping empty pieces. Trim each, remove an optional leading >=
and trim again, remove a trailing -stable, then use the version rules below.
A test repair of X ends doubt at X for finished releases. Only finished repairs enter the contradiction check. For Metabase alone
(`maker_license_prefix` true), read x. as 0. and bare dotted repairs such as 57.1 as 0.57.1 per the
[maker's numbering](https://www.metabase.com/docs/latest/developers-guide/versioning).
Only the open image counts (tags v0.*). Ignore valid 1.* repairs before
checking contradictions or taking the maximum. With no open repair, use
unbounded doubt wherever doubt applies. Read a bare dotted number in a comparison the same way (57.1 becomes 0.57.1).
If any piece fails or the field is missing use U. Otherwise use U< followed
by the highest normalized repair. A repair never creates an affected range.
For Mattermost Server only, use fix_versions solely to cap this notice's
doubt, including missing affected_versions and embargoes. Require a nonempty
array of strings. Trim each, allow a leading "and " on a subsequent element,
split on " and ", trim each piece and strip one optional v. Every piece must
be plain numeric or the doubt stays unbounded. Use the highest repair.
Never infer an affected range or a contradiction from this field.
Reviewed exceptions go in corrections.tsv.

#### Publication day of a doubt

In both list and evidence append @YYYY-MM-DD to the doubt token alone,
for example `<1.35.8 U<1.36.0@2026-08-02`. Write `@-` if unknown.
Require exactly one suffix on every doubt and none elsewhere. Reject
impossible dates, year zero and days after the UTC edition day. Corrections
still give undated answers and inherit the number's publication day.
Keep the separate last-change column as before.

After joining aliases, take the earliest valid calendar day across all
reports for the number, even those giving proof or skipped as unreviewed.
Use GitHub published_at, OSV published, NVD cve.published and Mattermost
fix_release_date. Take the written date before T or a date alone. Ignore
missing or invalid days and days after the archive day. If yesterday and
today both have doubt, include yesterday's day in the minimum, even for
gone and corrected rows. Reject any loss or advance of a known day.
Only the comparison splits matching doubts by this day. Unknown and
days on or after today UTC minus one calendar year count as recent
(1 March for a leap day, Go AddDate). The caller supplies today.
Only active doubts prevent a tick or advice. Proof still wins. See the 37e rules below.

Before joining, for each GHSA collect every CVE named alongside it by any
record of this app (OSV included). A record with only a GHSA as its chosen
number speaks for all those CVEs instead if any. Preserve aliases for
other-number including MMSA when a CVE is assigned. Otherwise apply the same
union, reason priority, dates, disappearance and corrections as for OSV.

**OSV**, for each entry in `affected` whose package is the one asked for:

- All `versions` count, and all `ranges` of the types `ECOSYSTEM` and `SEMVER`. `GIT` ranges say nothing. An entry with neither is not clear.
- The events of a range must come in pairs: `introduced`, then `fixed` (before it) or `last_affected` (up to it). A start without an end goes up to `before` (not included), if the table gives the package one. Otherwise, and for anything else, it is not clear.
- A named version that is no plain number and no test version stands as it is written, if it begins with a digit. Otherwise it is not clear.
- Go only: `database_specific.review_status` is `UNREVIEWED`. The record is dropped for a hole if a record with a `GHSA-` number, `database_specific.github_reviewed: true` and no `withdrawn` speaks of the same hole of the same app.

**NVD**, for each entry in `cpeMatch` with one of the app's product names. The parts of a CPE are separated by `:`. Counted from 0, part 5 is the version, 6 the update, 9 the edition (`sw_edition`), 10 the product it runs in (`target_sw`). Older entries keep the edition in part 7: if part 9 is `*` and part 7 is not `-`, part 7 counts as part 9 and is itself read as `*`. In this order:

| Asked | Answer |
|---|---|
| `vulnerable` is false | left out, `not-the-app` |
| part 10 is in `nvd_other_target_sw` | left out, `not-the-app` |
| part 9 is in `nvd_other_editions` | left out, `other-edition` |
| the configuration says `AND`, has two nodes, and the other one has only operating systems (`cpe:2.3:o:`), all with `vulnerable: false`, joined by `OR`, not negated | with Linux (`cpe:2.3:o:linux:`) or any system (`cpe:2.3:o:*:`) among them: go on. Only Windows: left out, `only-windows`. Anything else: not clear |
| any other `AND`, or `negate` anywhere | not clear |
| part 9 is not `*` and not in `nvd_editions`, or part 10 is neither `*` nor `-` and not in `nvd_target_sw`, or part 7, 8, 11 or 12 is neither `*` nor `-` | not clear |
| part 6 is neither `*`, `-` nor `stable` | together with the version it must be a test version (`1.2` and `rc1` are `1.2-rc1`), and there may be no range: left out, `no-finished-version`. Otherwise not clear |
| there is an end (`versionEndExcluding` or `versionEndIncluding`) | the range |
| there is a start but no end, or part 5 is `*` or `-` | not clear |
| part 5 is a version | this version |

A record with the status `Rejected` is `rejected`. One without any configuration is not clear.

**Versions.** A leading `v` and an ending `+incompatible` are taken off. A plain version is numbers with dots, and zeros at the end do not count. A test version of X is X with an ending that the app's `scheme` allows (upper or lower case):

| `scheme` | Endings |
|---|---|
| `pep440` | one or more of `a b rc alpha beta dev pre nightly`, each with or without a `-` or `.` before it and digits behind it |
| `semver` | one or more of `alpha beta rc pre dev nightly ea milestone m ci`, each with or without a `-` or `.` before it, and digits behind it with or without a `.`. Or Go's `-` or `-0.`, 14 digits, `-`, 12 hexadecimal digits |
| `numeric` | one of `alpha beta rc pre dev nightly` with a `-` before it, and digits behind it with or without a `.` or `_` |

The list of fingerprints holds finished versions only, and between a test version of X and X there is none. So in a range:

| A test version of X as | means |
|---|---|
| the first one affected, or the one after which it begins | `>=X` |
| the one that is fixed, or the last one affected | `<X` |

A start of exactly `0` that is itself included is no start: `<X`, not `>=0,<X`.

A range that holds nothing after that names no finished version. One that is empty without any test version is not clear.

### Yesterday and today

For every app whose part is whole, each row of yesterday is joined with today's:

| Yesterday | Today | Result |
|---|---|---|
| any | a row | today's row |
| `Y` or `U` | nothing | retain any proved versions and append `U`, with the word `gone` |
| left out | nothing | nothing |
| attacked, with versions | versions that do not hold all of yesterday's | yesterday's and today's together, with the word `kept` |
| attacked, with versions | nothing, or left out | yesterday's row, with the word `kept` |
| with versions | any doubt | keep yesterday’s versions alongside today’s if any are missing. Retain today’s doubt and use `kept` for an attacked loss |

"Attacked" is a hole that is in the catalogue today or was marked yesterday. Whether one text holds another is asked of the versions they mean, not of the letters.

**Limits, for each app.** If one of them is passed, the app is away, with this word:

| Word | More than |
|---|---|
| `doubt` | 20 rows are `U` that were not `U` yesterday, new ones too |
| `fewer` | only `docker-vulns`: 2 and a tenth (rounded down) of the known rows of yesterday have no versions any more |

Matching corrections do not count for either, and a row left out as `other-number` is not lost.

**CISA's catalogue** (`kev`) is laid over all rows at the end, also over those of apps that are away: `K` if the hole's number is in it, otherwise `-`. If it is away, or if more than 2 and a tenth of the attacked holes would lose their mark, the old marks stay and its date stays.

**Fingerprints** have no such table. The evidence keeps for every fingerprint all the tags that were ever seen on it, and today's are added. What is published follows from these tags each time: one app and one version, or `U`. If the tags name several versions of one app, and the app has `alias_prefix`, and each of them is the beginning of the longest one (`0.66.3` of `0.66.3.5`, whole numbers only), that longest one counts. The apps are added in the order of the table, and one that goes over a limit is taken out again, so the trouble stays with the app that made it.

**Corrections** come last. A line replaces the versions of a hole or the answer for a fingerprint, or makes the row if there is none. Whether a hole is attacked stays CISA's word.

| `list` | `id` | `value` |
|---|---|---|
| `docker-vulns` | `nextcloud/CVE-2023-28644` | the full answer as in the list, or `-` for no line |
| `docker-fingerprints` | the fingerprint | app and version as in the list, or `U`, or `-` for no line |

The other columns are `why`, `link` and `day`. A tab stands between them. `#` begins a remark.

### The table of apps

`docker_apps.json` is a list of apps with these fields:

| Field | Meaning |
|---|---|
| `name`, `scheme` | as above |
| `display_name` | maker's spelling on the page, generated into the reader |
| `makers`, `maker_packages`, `maker_other` | feeds, server names and proven other products as in [Maker notices](#maker-notices-third-source). See the [coverage audit](MAKER-AUDIT.md) for omissions and tag decisions. |
| `line_parts` | How many leading numbers identify one upgrade line |
| `separate_tracks` | Keep versions with different numbers of parts on separate tracks (weekly and LTS) |
| `alias_prefix` | one image may carry a short and a long number of the same version |
| `repos` | `registry` (`hub`, `quay` or `ghcr`), `repo`, `tag_re` (the whole tag must match, the first group is the version), and `github_releases` where Docker Hub's list of tags is too long to reach the releases |
| `osv` | `ecosystem` and `name` of each package that carries the app's own version numbers. `before` is not part of the question: every finished version of this package comes before it, and no more will follow. Only Go's old paths of Argo CD, Traefik and Caddy have it. [Go's rules](https://go.dev/ref/mod#major-version-suffixes) want `/v2` in the path from version 2 on, and Go's own list of these paths ends with 1.8.7, 1.7.34 and 1.0.5 |
| `nvd_cpe`, `nvd_extra_cpes` | product names in NVD, as `cpe:2.3:a:vendor:product` |
| `nvd_editions`, `nvd_other_editions` | words in part 9 that are this image, and words that certainly are not |
| `nvd_target_sw`, `nvd_other_target_sw` | the same for part 10 |

**Upgrade lines, 29 December 2026.** Only the reader uses these fields.
It looks for the nearest later release on the same track without a known hole.
Because releases sort numerically, every later release sharing the prefix comes
before any that leaves it. Leaving the line means a backup and the maker’s
upgrade instructions, never a suggested tag. Use two parts for 0.x and when
the maker gives no clear guidance. A line does not guarantee a safe upgrade.

| Maker’s guidance | Parts | Reason |
|---|---:|---|
| [langflow](https://docs.langflow.org/database-migrations) | 1 | Langflow directs operators to the latest image and runs pending database migrations on one instance. |
| [litellm](https://docs.litellm.ai/release_notes/v1.115.0/v1-115-0) | 2 | LiteLLM lists breaking changes even in the move to 1.115.0. |
| [n8n](https://docs.n8n.io/hosting/installation/updating/) | 2 | n8n recommends small frequent updates and checking breaking changes, without promising arbitrary minor jumps. |
| [grafana](https://grafana.com/docs/grafana/latest/upgrade-guide/) | 1 | Grafana describes upgrades as backward compatible. |
| [gitea](https://docs.gitea.com/installation/upgrade-from-gitea) | 2 | Gitea asks operators to check for breaking changes and gives no blanket guarantee across minor versions. |
| [gogs](https://raw.githubusercontent.com/gogs/gogs/main/docker/README.md) | 2 | Gogs publishes a moving patch tag for each 0.x series. |
| [mlflow](https://mlflow.org/docs/latest/self-hosting/migration/) | 2 | MLflow requires special handling of trace data when crossing 3.17.0. |
| [ray](https://docs.ray.io/en/latest/ray-contribute/stability.html) | 2 | Ray has 0.x images and its API stability policy does not promise unrestricted server upgrades. |
| [gpustack](https://docs.gpustack.ai/latest/upgrade/docker/) | 2 | GPUStack allows the latest image from 2.0 onward, but its older 0.x tags include a migration boundary at 0.7. |
| [open-webui](https://docs.openwebui.com/getting-started/updating/) | 2 | Open WebUI advises checking breaking changes before replacing its 0.x image. |
| [drupal](https://www.drupal.org/docs/updating-drupal/updating-drupal-core-via-composer) | 1 | Drupal groups minor and patch updates together and gives major upgrades a separate procedure. |
| [roundcube](https://raw.githubusercontent.com/roundcube/roundcubemail/master/docs/UPGRADING.md) | 2 | Roundcube changes the web root at 1.7.0. |
| [adminer](https://www.adminer.org/) | 2 | Adminer offers a replacement file but I found no explicit upgrade policy for skipping minor releases. |
| [tomcat](https://tomcat.apache.org/migration.html) | 2 | Tomcat gives separate migration instructions even for 10.0 to 10.1. |
| [activemq](https://activemq.apache.org/components/classic/download/) | 2 | ActiveMQ Classic tracks support by x.y series and I found no general upgrade guarantee across those series. |
| [argocd](https://argo-cd.readthedocs.io/en/stable/operator-manual/upgrading/overview/) | 2 | Argo CD asks operators to check every intervening minor guide for workarounds. |
| [jenkins](https://www.jenkins.io/doc/upgrade-guide/) | 2 | Jenkins has a separate guide for each LTS line and recommends reading every skipped guide. |
| [traefik](https://doc.traefik.io/traefik/migrate/v3/) | 2 | Traefik publishes migration steps between minor versions of v3. |
| [caddy](https://caddyserver.com/docs/command-line) | 1 | Caddy’s upgrade command goes straight to the latest release. |
| [flowise](https://raw.githubusercontent.com/FlowiseAI/Flowise/main/docker/README.md) | 2 | Flowise documents Docker deployment but I found no policy allowing arbitrary minor upgrades. |
| [directus](https://directus.com/docs/releases/) | 2 | Directus warns that any release may break compatibility, so even patches need a check. |
| [wordpress](https://wordpress.org/documentation/article/updating-wordpress/) | 2 | WordPress treats 3.7 to 3.7.1 as maintenance and feature releases as separate upgrades. |
| [nextcloud](https://docs.nextcloud.com/server/latest/admin_manual/maintenance/upgrade.html) | 1 | Nextcloud identifies the first part as the major and forbids skipping majors. |
| [metabase](https://www.metabase.com/docs/latest/installation-and-operation/upgrading-metabase) | 2 | Metabase calls x.53 to x.54 a major upgrade. |
| [gitlab](https://docs.gitlab.com/update/upgrade_paths/) | 2 | GitLab requires stops at specific minor versions for migrations. |
| [ghost](https://docs.ghost.org/update) | 1 | Ghost uses the ordinary update command throughout 6.x and provides separate major upgrade steps. |
| [mongodb](https://www.mongodb.com/docs/mongodb-versions/) | 2 | MongoDB guarantees patch compatibility within a major.minor series. |
| [Plex Media Server](https://github.com/plexinc/pms-docker#tags) | 2 | Plex describes replacing the image but makes no promise about skipping minor lines. |
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden/wiki/Updating-the-vaultwarden-image) | 1 | The maker directs existing installations to pull the latest image and reuse the data. |
| [Portainer](https://docs.portainer.io/start/upgrade) | 2 | LTS and short-term releases have separate patch streams and upgrade instructions. |
| [Home Assistant](https://www.home-assistant.io/common-tasks/container/) | 2 | Check the release notes for each monthly release before switching images. |
| [Jellyfin](https://jellyfin.org/docs/general/administration/backup-and-restore/) | 2 | Database migrations may prevent rollback and the guide gives no blanket assurance for minor upgrades. |
| [Ollama](https://docs.ollama.com/faq#how-can-i-upgrade-ollama) | 2 | Ollama still uses 0.x versions. |
| [authentik](https://docs.goauthentik.io/install-config/upgrade/) | 2 | The maker requires each successive year.month release. |
| [Keycloak](https://www.keycloak.org/docs/latest/upgrading/index.html) | 2 | Migration notes include changes between minor releases in the same major. |
| [Uptime Kuma](https://github.com/louislam/uptime-kuma/wiki/Migration-From-v1-To-v2) | 1 | The maker identifies the switch from the v1 to the v2 image as a major database migration. |
| [Mattermost](https://docs.mattermost.com/administration-guide/upgrade/prepare-to-upgrade-mattermost) | 2 | Operators must check required intermediate releases and extended support lines. |

**Every name under which NVD keeps an app itself.** Looked up on 29 December 2026 in NVD's product dictionary, with the app's name as the search word, and in what NVD answers for each name. One name is the main one, the others are here because holes stand under them that the main one does not have:

| App | Also asked | Why it is the app |
|---|---|---|
| activemq | `apache:activemq_broker` | the server's main part, with the server's version numbers |
| adminer | `docker:adminer` | the very image. Its versions such as `4.7.0-fastcgi` are not clear |
| argocd | `linuxfoundation:argo-cd` | the old name, NVD points to `argoproj:argo_cd` |
| directus | `rangerstudio:directus`, `rangerstudio:directus_7` | the maker's former name, and what NVD called version 7. An image of 7.0.18 is there |
| drupal | `drupal:drupal_docker_images` | the very image. Not clear, as above |
| ghost | `docker:ghost_alpine_docker_image` | the very image. Not clear, as above |
| jenkins | `cloudbees:jenkins` | the old name, NVD points to `jenkins:jenkins`. The word `enterprise` there is another product |
| nextcloud | `nextcloud:nextcloud` | the old name of the server, NVD points to `nextcloud:nextcloud_server`. The phone apps stand there too, with `android` and `iphone_os` in part 10 |
| ray | `ray_project:ray` | the project's name before the company's |
| roundcube | `roundcube:roundcube`, `roundcube:roundcube_webmail` | old names, NVD points to `roundcube:webmail` |
| traefik | `containous:traefik` | the maker's former name, NVD points to `traefik:traefik` |

The other 16 of the original 27 apps have one name each.

| Not asked | Why not |
|---|---|
| `apache:activemq_all`, `_web`, `_amqp`, `_legacy_openwire_module` | parts of ActiveMQ. Each of their holes names `apache:activemq` as well |
| `apache:activemq_apollo`, `_artemis`, `_nms…`, `apache:tomcat_connectors`, `_native`, `_jk…` | other programs with their own version numbers |
| `caddy_project:caddy`, `madebytribe:caddy` | add-ons for TYPO3 and WordPress |
| `gitlab:gitlab_runner`, `gitaly`, `gitlab-shell`, plug-ins of Jenkins, MongoDB's drivers and tools, `tdengine:grafana` | other programs |
| `langflow:langflow-base` | a package inside Langflow with version numbers of its own. Langflow's numbers do not follow from them |
| `nextcloud:nextcloud_enterprise_server`, `traefik:traefik_enterprise` | paid editions with other images |
| `rangerstudio:directus_7_api` | the inner part of Directus 7, with version numbers of its own (2.3.0) |
| `wordpress:wordpress_mu` | a separate program until 2010. The image begins with 4 |
| `apache_software_foundation:tomcat`, `argoproj:argo-cd`, `berriai:litellm`, `hudson-ci:hudson`, `jenkins-ci:jenkins`, `jenkins:hudson`, `langflow-ai:langflow`, `logspace:langflow`, `mlflow:mlflow`, `mongodb:mongo`, `mongodb:mongodb_server`, `open-webui:open_webui` | NVD has no hole under them. An app asked under such a name would be away every day |

**Ten more servers, 29 December 2026.** Checked the public registry listings,
[OSV package queries](https://google.github.io/osv.dev/post-v1-query/),
[NVD product dictionary](https://nvd.nist.gov/developers/products) and CVE answers.
The paths and matching expressions in `docker_apps.json` are authoritative.
Each registry is asked separately. Evidence counts distinct path:tag pairs.
A path shared by registries must therefore identify the same app and use the
same expression. An image under another address can still match by digest.

| Server | Release evidence and scope |
|---|---|
| Plex | [Plex](https://github.com/plexinc/pms-docker) and [LinuxServer](https://docs.linuxserver.io/images/docker-plex/) publish the four numbers followed by the source hash. Keep the build number, drop the hash and packaging. The shorter LinuxServer alias can move between builds. Only the shipped version is knowable if the operator enables updates inside the container. The closed server has no OSV package. NVD uses `plex:media_server`, with zero records for `plex:plex_media_server`. |
| Vaultwarden | [Server releases](https://github.com/dani-garcia/vaultwarden/releases) match the Rust package and `dani-garcia:vaultwarden`. Hub and GHCR publish regular and Alpine builds. The old `bitwardenrs/server` stopped at 1.24.0 in January 2022. Its historic pulls do not indicate a current release channel. No records for the old Rust name. |
| Portainer | Include the original Hub server and CE, including Linux Alpine builds. The Go module and `portainer:portainer` include community releases. [Business Edition](https://docs.portainer.io/start/upgrade) has its own image, features and 3.x tags. Some advisories cover both, but the community and enterprise edition filters cannot be shared. Exclude EE, agents and Windows-only builds. |
| Home Assistant | [Core](https://github.com/home-assistant/core/releases) aligns with PyPI homeassistant and `home-assistant:home-assistant`. Include the two official multi-platform repositories and LinuxServer. Individual board and Supervisor builds are outside that set. Exclude Companion, Supervisor, CLI, JS library and independently versioned integrations. Bundled code reported against Core counts. Year.month alone moves. |
| Jellyfin | [Releases](https://github.com/jellyfin/jellyfin/releases) changed from 10.x.y to 12.y. A bare 10.x moves. The date and time on a rebuild and LinuxServer Ubuntu packaging are separate from the release. Include `jellyfin:jellyfin`, NuGet Controller and Common and bundled npm jellyfin-web. Server, Model, Api, Data, Networking, Extensions and MediaEncoding queries returned no advisories. Exclude standalone players. |
| Ollama | [Releases](https://github.com/ollama/ollama/releases) include regular and ROCm server builds. Both Go paths carry server releases, including the former jmorganca path. NVD uses `ollama:ollama`. Exclude the client SDKs. |
| authentik | The [server and worker](https://docs.goauthentik.io/install-config/upgrade/) share the GHCR server image. Include `goauthentik:authentik` and the Go module goauthentik.io because it names calendar releases too. PyPI authentik and the GitHub Go path returned no advisories. Outposts are separate. |
| Keycloak | [Server containers](https://www.keycloak.org/server/containers) on Quay and Hub carry the same releases. A numeric suffix is an image rebuild. NVD uses `redhat:keycloak`, `keycloak:keycloak` and the old `redhat:jboss_keycloak` for upstream releases. Exclude `redhat:build_of_keycloak`, the operator, Gatekeeper and adapters. Maven server, parent, distribution, UI, persistence, federation, SAML and shared components in the table carry the server number. Client policy enforcer and SAML adapter are separate. |
| Uptime Kuma | Hub and GHCR publish [server releases](https://github.com/louislam/uptime-kuma/releases) including slim and rootless variants. Exclude base images. npm uptime-kuma matches the server. NVD names the server as `uptime.kuma:uptime_kuma`, `uptime_kuma_project:uptime_kuma` and `uptime-kuma_project:uptime-kuma`. |
| Mattermost | Use [Team Edition](https://docs.mattermost.com/administration-guide/upgrade/prepare-to-upgrade-mattermost). Enterprise has separate licensed features, so the same release number does not establish the same affected code. The five Go paths include server releases even where the module suffix differs. The public API module has independent 0.x versions. NVD uses `mattermost:mattermost_server` and `mattermost:mattermost`. Exclude phone targets, desktop, plugins and the Droplet packaging issue under `mattermost_packages`. No records under `mattermost:server`. |

LinuxServer's lscr.io addresses use the corresponding GHCR repository names.
Binhex Arch packages use a separate packaging cycle and Plex Pass channel.
Hotio's Hub repositories and jboss/keycloak returned 404, and bitnami/keycloak
had no public tags. Moving aliases such as latest, stable, lts and nightly never
supply a version. A local replacement or an update inside a running container
cannot be inferred from registry metadata.

**Checks against the makers.** The following samples use CVE numbers.
A maker can publish before either database has a usable entry. The corrections
file records each added or replaced answer with its independent link. Recheck
these overrides when the upstream records change.

| Maker | Sample and result |
|---|---|
| [Plex](https://forums.plex.tv/t/important-security-update-for-plex-media-server-v1-43-2-and-earlier/942319) | 2026-96651, 96652, 96654, 96655, 96656. The advisory covers 1.43.2 and earlier. The five CVE descriptions name 1.43.3.10861. Corrected 96651. CISA lists the other four. The older attacked 2020-5741 is Windows-only in NVD. |
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden/security/advisories) | 2026-43914, 43913 and 43912 agree at the 1.35.4 and 1.35.5 fixes. For 47160 the [May fixes](https://github.com/dani-garcia/vaultwarden/releases/tag/1.36.0) leave 1.35.8 unclear. |
| [Portainer](https://github.com/portainer/portainer/security/advisories) | 2026-55761, 44882 and 44885 match both tracks where applicable. Added 72533 and resolved 102644 using the table for unsupported branches. |
| [Home Assistant](https://github.com/home-assistant/core/security/advisories) | 2026-54317, 91130, 33045, 33044 and 91129. Fixed by 2026.6.0, 2026.7.0, 2026.1, 2026.1 and 2026.2.3 respectively. The package data includes earlier versions too. |
| [Jellyfin](https://github.com/jellyfin/jellyfin/security/advisories) | 2026-35033 agrees at 10.11.7. Added 48793, 49247 and 49246 through the 10.11.10 fix. The 49220 affected and patched fields leave a gap, so it stays unclear. |
| [Ollama](https://github.com/ollama/ollama/releases) | Checked the notes at 0.1.29, 0.1.34, 0.1.46, 0.1.47 and 0.17.1 for 2024-28224, 37032, 39720, 45436 and 2026-7482. They confirm the releases but do not explicitly confirm those CVE boundaries. Eight open ranges and two unrecognised forms account for all ten unclear reports. |
| [authentik](https://github.com/goauthentik/authentik/security/advisories) | Added 2026-94613, 94606, 57580, 55106 and 61574 with separate upper bounds for each patched line. |
| [Keycloak](https://github.com/keycloak/keycloak/security/advisories) | 2026-18963 names three lines. Added 90997, 16102, 16071 and 16443. The [26.7.1 notes](https://github.com/keycloak/keycloak/releases/tag/26.7.1) confirm the last three fixes despite a 26.37.1 typo in one affected field. |
| [Uptime Kuma](https://github.com/louislam/uptime-kuma/security/advisories) | 2026-33130 and 32230 and 2024-56331 agree on finished releases. Added 2026-159003. The rootless-only 149185 stays unclear across variants. |
| [Mattermost](https://securityupdates.mattermost.com/security_updates.json) | 2026-18553, 18476, 18399, 18396 and 18079 agree on all named server lines, including the 11.7.12 fix. |

### The archive of a day

`YYYY-MM-DD_docker-vulns.zip` and `YYYY-MM-DD_docker-fingerprints.zip`. Each file inside is one answer, `PART/NNNN.json`: the part is the name of an app or `kev`, the number counts from 1 in the order of asking. It is one JSON object:

| Field | Meaning |
|---|---|
| `day` | the day of the archive |
| `asked` | the method, a blank and the address. For OSV also a blank and the body that was sent |
| `link` | the header `Link`, if there was one |
| `digest` | the header `Docker-Content-Digest`, if there was one |
| `body` | the answer as it came |

An answer that did not come is not there. An archive with another kind of file, a part that is not in the table, or the same file name twice is refused as a whole. A part is away if one of its answers is of another day, the same question is there twice, an expected answer is missing, or one is there that nobody asked for.

**The questions of `docker-vulns`:**

| Part | `asked` | Whole if |
|---|---|---|
| `kev` | `GET https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json` | `count` is the number of `vulnerabilities`, more than 0, each `cveID` is a CVE number and there once |
| app, each `osv` package | `POST https://api.osv.dev/v1/query {"package":{"ecosystem":"PyPI","name":"ray"}}`. While an answer has `next_page_token`, the next question has `,"page_token":"…"` before the last bracket | no token comes twice, no page is without both `vulns` and token, there is at least one record, each has `id` and `modified`, no `id` is there twice, and each names the package that was asked for |
| app, each NVD name | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex=0&virtualMatchString=cpe:2.3:a:anyscale:ray`. The next `startIndex` is the number of records so far | `startIndex` is the one asked for, `totalResults` is more than 0 and the same on every page, as many records came, no page is empty, `timestamp` is not older than the day before, no CVE number is there twice, and each record names the product that was asked for, unless it has no configuration |

**The questions of `docker-fingerprints`**, for each repository:

| Registry | `asked` | Whole if |
|---|---|---|
| `hub` | `GET https://hub.docker.com/v2/repositories/REPO/tags?page_size=100&ordering=last_updated`, then the address in `next`, at most 10 pages. Docker Hub gives no more without signing in | each page has tags. If the chain ended, the last `count` is the number of tags that came |
| `quay` | `GET https://quay.io/api/v1/repository/REPO/tag/?limit=100&page=1&onlyActiveTags=true`, and so on while `has_additional` is true | `page` is the one asked for, each page has tags |
| `ghcr` | `GET https://ghcr.io/v2/REPO/tags/list?n=1000`, then the address in `link` while it says `rel="next"` | each page has tags |
| `github_releases` | `GET https://api.github.com/repos/NAME/releases?per_page=100&page=1`, and so on while `link` says `rel="next"` | each page has releases |

The next address must begin like the first one up to the question mark. A chain of more than 100 pages is not whole.

**Single tags.** GHCR's list has no fingerprints, and Ray's releases lie too deep in Docker Hub. There each release tag is a question of its own: `GET https://ghcr.io/v2/REPO/manifests/TAG`, or `GET https://hub.docker.com/v2/repositories/REPO/tags/TAG`. For Ray, `TAG` is the release's name without `ray-`, and pre-releases are left out. Each day asks for the newest 20 again and for up to 300 more that the evidence does not have yet. One that is not in the archive is simply not covered. If the answer is there but has another `name` (Docker Hub), or neither `manifests` nor `config` (GHCR), the part is away.

**Fingerprints of a tag**, always the first 32 hexadecimal digits of the SHA-256: on Docker Hub `digest`, and `digest` of each entry in `images` for Linux on `amd64` or `arm64`. On Quay `manifest_digest` and the names in `child_manifests_presence`. On GHCR the header `digest`, and `digest` of each entry in `manifests` whose `platform` is Linux on `amd64` or `arm64`. An empty one is no fingerprint. One in another form makes the part away.

### The files

Text in UTF-8, lines end with a line feed, a tab stands between fields. `docker-….tsv.gz` is packed with gzip.

**Both lists** begin with these lines, in this order:

| Line | Meaning |
|---|---|
| `format` | `docker-vulns-list-1` or `docker-fingerprints-list-1` |
| `source` | the day of the archive |
| `digest` | `sha256:` and the SHA-256 of the archive |
| `part`, name, date | one for each app, and for `kev` in `docker-vulns`, sorted by name: the last day on which it was good, or `-` for never. In `docker-fingerprints` a third field says how many tags are covered: the different tags whose fingerprints the evidence knows, also those of earlier days |
| `count` | how many lines follow the next one |
| `notice` | sources and licences. The entries begin after it |

Entries are sorted by the bytes of their first field:

| List | Entry |
|---|---|
| `docker-vulns` | `app/number`, tab, `K` (attacked) or `-`, blank, then versions with blanks between them, sorted by their bytes, none twice, then optional U or U<X (X plain numeric) with mandatory publication suffix as above, also separated by one blank. Require at least one version or doubt token. A version is `1.2.3`, `<B`, `<=B`, `>=A,<B`, `>=A,<=B`, `>A,<B` or `>A,<=B`. Every range has an end. |
| `docker-fingerprints` | 32 hexadecimal digits, tab, then `U` or app, blank, version |

**What a reader must do:** take each app by its own date. Apply rule 8 to holes. A fingerprint with `U` is "cannot check", never "fine", and a fingerprint with `U` must not be looked up by its tag instead. No line for a fingerprint means unknown. A test version of X is older than X.

**The evidence**, `docker-…-evidence.tsv`, begins with the same lines, with `docker-…-evidence-1` as its format. Then:

| Line | Meaning |
|---|---|
| `rules` | the SHA-256 of the program that made it |
| `away`, name, word | one for each part that is away today, sorted by name. These are exactly the parts whose date is not that of `source` |
| `docker-vulns`: number, letter, date, `K` or `-`, versions, word | the letter is `Y`, `U` or `R` (left out). The date is the newest one any publisher gave, or `-`. Use the exact published answer after the mark for Y and U (letter U whenever doubt is present), and - for R. The word is the reason, or `-`. For `U` it is `form`, `open-ended`, `awaiting` or `gone`, and for either Y or U it may be kept. |
| `docker-fingerprints`: fingerprint, letter, `-`, answer, tags, `-` | the letter is `Y` or `U`. The answer is what is published, `unknown` for `U`. The tags are all that were ever seen on it, as `repo:tag`, sorted, with blanks between them, or `-` if only a correction made the row. |

The words for `U` are for people. Another reader needs the same letter, not the same word.

### When a person must look

`check` ends with 6, after the list was published, if an attacked hole is `kept`, or if one is newly left out. The run names them.

The whole edition is refused only for its own damage: `day`, `layout`, `rules`, `size` (more than 250,000 fingerprints or 100,000 holes, 24 MiB, or 4 MiB packed), `coverage` (fewer than 10,000 known fingerprints or 4,200 known holes, or in the first edition a part that is not good) and `memory` (a row of yesterday is gone, or an attacked or doubtful row drops proved versions, without the rules above).

### Accepted

- Whoever owns a maker's own account can give an old build a new version number before we saw it. The same person could ship a harmful image.
- OSV does not say how many records it has. If it leaves one out on the first day, nothing shows it. Later the hole turns into `U`.
- That a published file is really ours cannot be seen from the file itself. That waits for the release key.
- Docker Hub shows only the newest 1,000 tags of a repository. Older ones are covered only if a day saw them.

## Reviewed answers and missing repairs (37e, ready for the separate reader)

Plan and measurement. In the 29 December archives, 39 of the 268 unbounded
old doubts match an empty repository patch field or a reviewed GHSA with
no fixed event for the queried package. One more is in KEV. This is a
screen before checking package scope, other repair evidence and Go bounds.
Compare the full day again after those checks, including every upgrade.

* Use the [Go module suffix](https://go.dev/ref/mod#major-version-suffixes)
  on a configured Go package ending in /vN (decimal N >= 2). For an
  introduced event without an end or a maker lower limit without a patch,
  use exclusive (N+1).0.0 and start no earlier than N.0.0. This is a
  package boundary, not a missing fix for the next major. Explicit ranges
  still count. Keep the existing before field for unsuffixed OSV modules.
* In a live repository advisory an empty or blank patched_versions for
  a selected app package signals no known repair. In a live github_reviewed
  GHSA from OSV use absence of a nonempty paired fixed event across the queried
  package outside GIT ranges (last_affected is not a fix). Exclude modules with a known major
  ceiling. Combine these signals by OR across included records. For an
  unbounded doubt with that signal write U! instead of U, still followed
  by @ and the first publication day. A proved interval still wins. A
  missing patch alone does not turn a closed range into a doubt. Ray
  CVE-2023-48022 needs a reviewed extension beyond the last observed
  release because the [advisory](https://github.com/advisories/GHSA-6wgj-66m2-xxp2)
  stops there without a repair.
* Seven tab fields in corrections.tsv are list, ID, replacement, reason,
  URL, review day and expected answer. Repeated IDs are invalid. The last field is the exact joined
  B before @, history, KEV and corrections (fingerprints use the settled
  app and version or U). Use - for excluded and absent for missing.
  Compare before replacing. On mismatch use the source, record changed
  in evidence and name the ID at check exit 6. A vanished live notice
  gets doubt. A missing report retains any U! from the last edition.
  On drift the usual history rules still retain earlier proof. A held app retains its previous answer. Build a new baseline
  from both archives when changing these rules.
* Only ordinary doubts strictly older than twelve months may allow a
  tick. Unknown dates, K and U! never age out. Keep unrepaired doubts
  separate for “no repaired version is known”. Exclude all active doubts
  and all affected versions from upgrade candidates. Display names come
  from the same generated release catalogue as the tag rules.
