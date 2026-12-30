# Daily lists of risky security holes and known malware

Small files, made once a day:

| List | Answers |
|---|---|
| `risk` | Can attackers automate the attack on this security hole **and** is the technical impact total? As judged by the US agency CISA in the CVE List, the public register of holes. |
| `malware-npm`, `malware-pypi` | Is this package from npm (JavaScript) or PyPI (Python) known to be malware, and in which versions? As reported by OpenSSF and Datadog. |
| `docker-fingerprints` | Which of 37 curated self-hosted Docker apps and exact versions does a public 128-bit manifest SHA-256 prefix belong to (including `latest`)? |
| `docker-vulns` | Which versions of those 37 Docker apps have known security holes, and which holes are actively attacked (CISA KEV)? |

They are meant for programs that check a computer without telling anybody what is on it. Such a program fetches the whole list and looks things up at home.

**Early state:** the daily job is new, and the check from outside that is described below is not set up yet. Look at the line `source` of a list before you rely on it.

Each list is made, checked and published for itself. If one is old, that says nothing about the others.

**Where they are:** in the branch `lists`, at `https://raw.githubusercontent.com/manish001in/everyday-secure/lists/risk.tsv.gz` and so on. That branch holds only the last edition of every list, in one commit that is replaced each day. The program is in the branch `main`.

## The risk list

`risk.tsv.gz` is a text file packed with gzip. It has five lines on top and then one line per hole, sorted by its bytes. A tab stands between the parts of a line.

| Line | Meaning |
|---|---|
| `format` | `risk-list-1` |
| `source` | the day of the CVE List release it was made from |
| `digest` | the SHA-256 of that release file |
| `count` | how many holes follow |
| `notice` | the copyright and licence that every copy must carry |
| `CVE-2021-44228` and a letter | the judgement |

| Letter | Meaning |
|---|---|
| `Y` | CISA answered yes to automation **and** rated the technical impact total. |
| `N` | CISA answered no to automation, or rated the technical impact partial. A hole marked `N` can still be serious. |
| `U` | We found a judgement but have no definite answer: it is unclear, or an older one or none came back in its place. |
| no line | We found no such judgement in this edition. |

**`U` and "no line" do not mean harmless.** They mean that this list cannot tell.

"Total impact" includes the full disclosure of data ([CERT's definition](https://certcc.github.io/SSVC/reference/decision_points/technical_impact/)). The list does not say whether a hole is being attacked, and it names no products and no fixes.

`risk-evidence.tsv` is for people and for the next run. For every hole it holds the newest judgement ever seen: its date, its two answers and, for `U`, one word that says why.

## The malware lists

`malware-npm.tsv.gz` and `malware-pypi.tsv.gz` have six lines on top and then one line per package, sorted by its bytes. Read the top lines by their place: a package may be called `source` too.

| Line | Meaning |
|---|---|
| `format` | `malware-npm-list-1` or `malware-pypi-list-1` |
| `source` | the day on which the sources were read |
| `digest` | the SHA-256 of OpenSSF's records, as OSV.dev packs them |
| `datadog` | the SHA-256 of Datadog's file, and since which edition it has been the same. It can stay the same for weeks. |
| `count` | how many packages follow |
| `notice` | where it comes from, and the licence |
| a package and its versions | see below. A blank stands between several parts. |

| Part | Meaning |
|---|---|
| `1.2.3` | this version is known malware |
| `>=1.0.0,<1.0.2` | all versions from the first to before the second. With `<=` the last one too. Only one of the two may stand there. |
| `*` | every version |
| `?` | **not known**. A source says that the whole package is bad, but nobody confirms it, or its record is unclear now. This is no accusation. |
| no line | no source names the package. **That does not mean harmless.** |

**Four things a reader must do:**

- Write PyPI names in lower case with one `-` for each run of `-`, `_` and `.` before looking them up. Take npm names as they are.
- Never count npm's own `0.0.1-security`, or `0.0.1-security.` with a number, as malware. npm puts it where it removed a package. `*` and spans do not mean it.
- Compare versions as the registry does: npm by [Semantic Versioning](https://semver.org), PyPI by [its own rules](https://packaging.python.org/en/latest/specifications/version-specifiers/).
- Do not call a package bad when only another version of it is named. Many of them are honest packages that somebody took over for a day.

**Looking names up needs little memory:** sort your own names by their bytes and go through the list once, line by line, while unpacking it. Nothing has to be kept.

`malware-npm-evidence.tsv` and `malware-pypi-evidence.tsv` show what each source says of a package, and since which day it says nothing any more. We believe a silent source for seven more days. A line `narrowed` names a package that OpenSSF called bad as a whole and Datadog only in some versions.

## The Docker lists

`docker-fingerprints.tsv.gz` says which app and version an image is, `docker-vulns.tsv.gz` which versions of these apps have known holes. On top stand the format, the day, a digest, one line `part` for each app, the number of entries and the notice. [DESIGN.md](DESIGN.md) says exactly how to read them. The short form:

- **Each app has its own date**, in its line `part`: the last day on which all its sources answered. If one is silent, only this app stays as it was.
- **`U` means "cannot check".** So does a fingerprint that is not in the list. Neither means "fine".
- `K` marks a hole that CISA knows to be attacked.
- The evidence names every hole that was left out, with the reason.

**When the job says that a person must look at an attacked hole** (exit 6), a source now names fewer versions than before. The list keeps the wider ones. If the maker confirms the fewer ones, write them into `corrections.tsv` with the link. If the source was mistaken, there is nothing to do.

**When an app stays away**, `age` fails after three days (exit 4) and names it. The report of the daily run says why: `away` means that a source did not answer or changed its form, `doubt` and `fewer` that too much changed in one day. If a look at the source shows that a large change is right, the program or `corrections.tsv` must change, and that is reviewed as code.

## How they are checked

- **Doubt about one hole makes it `U`**, until the source changes its record or shows the same one again. What we cannot understand about a package makes it `?`. "Not known" never becomes "no" or "yes". What was seen before comes from the last published edition.
- **Doubt about the release refuses the whole edition.** The last one stays. Too many doubtful holes or packages count as such a doubt.
- **A second program in another language counts again** and compares every line.
- **The two files of a list are published in one commit**, or nothing is.
- **Lost warnings are counted.** If more than 20 packages say less than the day before, a person is told. If more than 500 a day do, the edition is refused. A package is never accused of more only because a source fell silent.

The checks find losses compared with the last edition and with fixed smallest numbers. They cannot prove that a release holds everything. [DESIGN.md](DESIGN.md) has all rules and numbers.

## Make it yourself

You need Go, Python 3.11 or newer, about 1 GB of free disk and this repository. An edition is made from one release and the edition before it. This shows it for `risk`; for the others see below.

The runs of the daily job keep their editions as files for 60 days. Take the one you want to check and the one before it, and unpack them into the folders `edition` and `before`. Older editions are not kept.

```
grep source edition/risk-evidence.tsv                            # the day of the release
```

Take the file `YEAR-MONTH-DAY_all_CVEs_at_midnight.zip.zip` of that day from the [CVE List](https://github.com/CVEProject/cvelistV5/releases) and keep its name. `RELEASE` stands for it. Use the program of that day too: a commit of `main` from then.

```
go build -o risklist .
./risklist build -last before -out again RELEASE
python3 -I recount.py RELEASE again before
cmp again/risk-evidence.tsv edition/risk-evidence.tsv
```

**For the very first edition** there is none before it. Give `-first` instead of `-last before` to `build`, and `-first` instead of `before` to `recount.py`.

**For a malware list** give `-list malware-npm` or `-list malware-pypi` to every `risklist` command, and take its two files instead. The sources keep no old days, so an old edition can only be made again from files that somebody kept. For a new one, fetch them:

```
mkdir release && ./risklist fetch -list malware-npm -last before -to release
```

This loads about 230 MB for npm and 40 MB for PyPI. Delete them afterwards.

`./risklist` alone shows all commands and exit codes.

## The first editions

The daily job needs one of every list to start. The first ones must be full: for `risk` as full as the release of 28 November 2026, for the malware lists see [DESIGN.md](DESIGN.md). For each list:

```
mkdir release && ./risklist fetch -list malware-pypi -first -to release
./risklist build -list malware-pypi -first -out malware-pypi release/*.zip
python3 -I recount.py release/*.zip malware-pypi -first
./risklist check -list malware-pypi -first malware-pypi && rm -r release
```

Then make the branch `lists` with the files of all five lists, their sources and the licence:

```
git switch --orphan lists
git checkout main -- SOURCES.md LICENSE-APACHE-2.0
cp risk/* malware-npm/* malware-pypi/* docker-fingerprints/* docker-vulns/* .
git add *.tsv.gz *-evidence.tsv && git commit -m 'The last edition of every list'
```

`-first` is for this one time only.

## The daily job

`.github/workflows/daily.yml` starts every eight hours (03:11, 11:11 and 19:11 UTC, away from the busy full hour), because GitHub can delay or drop a start. Later runs stop after checking whether the newest release has already been published. It goes through the lists one after the other, with the steps in `list.yml`. If one fails, the others still go on, and the run counts as failed. For each list, the first job fetches, builds, counts again and compares, and may not change anything. The second one runs `publish.sh`: it compares again with what is published by then, checks that the day is still current, and replaces the commit of the branch `lists`. If somebody else published in between, it starts over.

### When a run fails although the list was published

The last line of the run says so, for example: `malware-npm was published, but please look at it, because 28 packages say less than in the last edition`. More than 20 packages lost something in one day, or a source no longer shows them. The list can be used. Look at some of the packages it names:

- **The source corrected them:** there is nothing to do.
- **The source is broken or was taken over:** stop the daily job until that is settled, because the next edition takes more away.

### When an edition is refused

Nothing is published and the last edition stays. The summary of the run names each rule that refused it, how often, and the day and digest of the release. No switch lets a refused edition through.

- **The next release often settles it**, for example if one had two different files or lacked a part.
- **If the refusal lasts**, the source changed for good. For `doubt` and `unclear` the summary says what cannot be read, for example a new `version`. For `less` more than 500 packages a day lost something. The limit grows with each day without an edition, up to 3,500, so a large correction passes by itself after some days. If the source is broken, stop the daily job. In all other cases the program must change, and that is reviewed as code. Build a fresh edition afterwards: `check` refuses one that another version of the program made.

## When an edition is missed

`.github/workflows/watch.yml` reads all three public addresses every evening and fails if a list is old, damaged or missing. GitHub tells the account that last changed the schedule, if its settings allow messages.

**That is not enough.** GitHub may stop all schedules of a repository after 60 days without activity, and then this check stops too. Whether the daily change of the branch `lists` counts as activity is not known.

**So a list may only be opened to the public with a check from outside, on another service. Each list needs its own:**

| | |
|---|---|
| What it runs | `./risklist age https://raw.githubusercontent.com/manish001in/everyday-secure/lists/risk.tsv.gz`, or `./risklist age -list malware-npm` with the address of that list |
| When | once a day after 17:00 UTC. Then two starts of the day are over, and a missed edition is more than 36 hours behind. |
| If it finds something | it writes to a private address that somebody reads |
| If it stops itself | after every good run it reports to a service that sounds the alarm when a report does **not** come |

Before opening, try each of these and keep a private note of the time, the allowed delay, who got the message and when:

| Try | Must happen |
|---|---|
| the current file | exit 0, and the report arrives at the alarm service |
| a file older than 36 hours | exit 4, and a private message arrives |
| an address that cannot be reached | exit 3, and a private message arrives |
| a damaged file | exit 1, and a private message arrives |
| the check left out for a day | the alarm for the missing report arrives |
| all well again | exit 0, and the recovery can be seen |

Do this for every list. A good answer for one says nothing about another.

`age` notices an old list and certain kinds of damage. A changed letter that looks valid can only be found by making the list again.

## Before the first push

The program and its files carry no name, email address or machine. Every commit carries an author and a committer: the daily job uses GitHub's bot, and you choose the ones for your own commits. Start with a new history that holds only this folder, commit, and look before you push:

```
git log --all --format='%an %ae %cn %ce' | sort -u
```

It must show only what you chose.

## Limits

- CISA often needs days for a judgement, and pauses on holidays.
- CISA also publishes some holes itself and may put a judgement in that part of the record. Only the one in its additional part counts here.
- The malware lists know only what somebody found and reported. New malware is often removed within hours, and may be listed later than that.
- OpenSSF sometimes reports an honest package by mistake, and takes that back days later. Until then it stands here too.
- Older editions are kept for 60 days only, with the runs that made them.
- The branch `lists` must allow the daily job to replace its commit. Everybody who may change `main` or that branch can change what is published, so both need protection.

Sources, copyright and licences: [SOURCES.md](SOURCES.md).
