# Running BaselineWatch

What an owner needs to know: where the data lives, how a diff is computed, what the scheduler
does, how to recover, and what reaches the outside world.

## Data

Everything is under the data directory (`BW_DATA_DIR`, `/data` in the container):

| Path | What |
| --- | --- |
| `baselinewatch.db` (+ `-wal`, `-shm`) | SQLite, WAL mode: sources, snapshots index, documents, requirements, changes, explanations, vulnerabilities, items, triage, watchlist, alerts, digests. |
| `blobs/<aa>/<sha256>` | Every fetched document, as received, named by its SHA-256. A document fetched twice with the same bytes is stored once. |

Back up the directory. Restoring it on another machine is the whole restore. In BoxPilot the
app's volume is backed up with the app.

Sizes to expect: a day of NVD modifications is 4,000 to 5,000 CVEs; a month is roughly 100 MB
of database. Standards snapshots are a few MB per release (the 800-53 catalog is 10 MB). EPSS is
joined daily without being stored.

## What is kept, what goes, and what to do when it grows

One rule decides it: **a standard's snapshot is the product.** The Register's "before" a year
from now is the exact bytes NIST, DISA or Microsoft served, so a snapshot belonging to a
requirement-set or setting-set source is kept for good, and so is any snapshot a `documents` row
points at, whatever its source. A news or vulnerability feed's bytes are the van, not the cargo:
the items were normalised out of them on arrival.

| What | Kept |
| --- | --- |
| Snapshots of a standard or baseline, and anything a document points at | For good. This is the evidence. |
| Snapshots of a news feed, a vulnerability stream or a listing | Each document's newest fetch, plus 14 days of older ones. |
| Blob files nothing references any more | Swept once they are a day old, so a fetch in flight is never caught. |
| Network scan runs and their canary rows | 180 days. |
| The alert log | 180 days. |
| Visits (`/visitors`) | 90 days. The day's salt is deleted when the next day's is made. |
| Timeline items, CVEs, requirements, changes, explanations, triage, decisions, digests | For good. Nothing deletes the record. |

The pass runs itself **once a week** from the scheduler's ticks, after the fetches, and takes a
moment: it sweeps what is past its window, frees the blobs nothing points at, runs `ANALYZE`,
`PRAGMA optimize` and the FTS `optimize`, and rewrites the file with `VACUUM` when the free list
has reached a tenth of it. What it did is on the Sources page under **What this instance keeps**
(`/sources#storage`), in `/health` under `storage`, and as one line in the digest.

**The budget.** A year of ordinary running is roughly 1 to 2 GB: the CVE table and its history
are most of it, the standards snapshots a few hundred megabytes, article images the rest.

- **At 1 GB**: nothing to do. Check `/sources#storage` once — the oldest snapshot held and the
  blob count should both look like the policy above, and the last pass should be within the week.
- **At 5 GB**: something is not being let go. Look in this order: the number of snapshots against
  the number kept as evidence (a feed source miscatalogued as a requirement-set keeps everything);
  article images, if a source has started attaching large pictures (`BW_NEWS_IMAGES=false` stops
  that); then the CVE history, which is the one table with no window. Shortening a window is one
  edit to `defaultRetention` in `src/housekeeping.ts`; the next pass applies it.
- **The disk is full.** The database is in WAL mode, so a write fails rather than corrupting
  anything. Free space, then run a pass by restarting the app (a pass runs when the marker in
  `app_settings` is a week old — delete `housekeeping.last_run` to force one on the next tick).

## How a diff is computed

1. **Snapshot.** The adapter names the versioned documents of a standard (the 800-53 catalog, the
   four 800-53B profiles, each followed STIG zip, each Microsoft baseline zip). Each is fetched
   and hashed. A listing that gives a file URL and a publication date is compared first, so an
   unchanged release costs one small request. Same bytes as a stored snapshot: nothing happens.
2. **Normalise.** The bytes become one `document` row and one `requirement` row per control,
   enhancement, rule or setting: a stable `ref` (800-53 control id, STIG Group id `V-nnnnnn`,
   GPO-scope plus setting path), the printed label, title, control text with parameters
   resolved, discussion, related controls, status, and format-specific extras (check and fix
   text, CCIs, registry type and data, the 800-53A assessment objective).
3. **Diff.** The new document is compared with the previous document of the same key, by `ref`,
   field by field, with whitespace ignored. Each difference is one `changes` row: added,
   removed, or modified with the field and the before/after text. A requirement whose control
   text, title, parameters or status moved is *substantive*; one whose discussion, related
   controls or assessment text moved is *editorial*. The pages draw a word-level redline from
   the two texts, splitting punctuation from words so "software." and "software" match.
4. **Explain.** The publisher's reason is stored as an `explanation` of kind `publisher`: NIST's
   Planning Note from the publication page, DISA's Revision History split per rule and attached to
   the exact changes it names, Microsoft's Announcement from the zip. When none is found the
   release is marked `none`. If a local model is configured, a summary of kind `generated` is
   added beside it, and every page badges it.
5. **Announce.** A release with changes becomes a `release` item on the Wire and an alert; a
   republication of the same version with no control-level change is kept but not announced.

Vulnerabilities take a shorter path: NVD records are normalised into `vulns` on arrival, the
differences from the last sighting into `vuln_changes`, and only notable CVEs (KEV, the
watchlist, new criticals, EPSS over 50%, active exploitation per SSVC) reach the Wire.

## When it tells you something is wrong

| What | When | Where |
| --- | --- | --- |
| A source has failed for 24 hours | Once per failure episode, not once a tick. It clears silently when the source answers, so the next outage speaks again. | The notifier, kind `source`; the alert log on the Digest page. |
| The CVE pull is 36 hours behind | Every digest while it holds. | The digest's Pipeline line. |
| Any source failing right now | Every digest. | The digest, the Pipeline tile on Today, and the Sources page with the hint for that failure. |
| A network canary changes category, or the resolver changes | Right away (M12.3). | The notifier, kind `network`. |

**Is there a newer version?** The Sources page says what this instance runs, and the owner's
**Check now** asks GitHub for the newest published release. Nothing polls for it: this instance
makes no outbound call except to its declared sources and the configured notifier, and this
product's own releases are neither. The answer is kept until the next check, and a check that
gets no answer forgets the old one rather than showing a stale version.

The **Pipeline tile** on Today is the same facts at a glance: how many sources are failing, how
long the worst one has been failing, how far behind the CVE stream is. It is green when every
source answered, amber while something is failing, and red once a failure passes a day or the CVE
stream passes 36 hours. `/metrics` serves the same numbers in Prometheus's text format, gated like
`/health`: on an instance closed to readers it gives the running version and nothing else.

## The scheduler

In-process, one tick a minute. A source is due when its interval (hourly, daily, weekly) has
passed since its last fetch; a failed source is retried after thirty minutes; the first fetch of
each source happens ten seconds after start. Requests to one host go one after another with a
pause between (Reddit answers 429 to a burst); different hosts run three at a time. The digest
runs on the same ticks at the configured local hour, the network scan once a local day when the
owner has turned it on, and the housekeeping pass once a week — last on the tick, so it takes the
write lock only after the fetches have finished.

Switch the scheduler off with `BW_SCHEDULER=false` and run the same work from cron:

```bash
npm run fetch -- due
```

The owner can fetch any source immediately from the Sources page, and turn one off or on there
(Turn off takes it out of the schedule and keeps what was loaded; Turn on puts it back, and the
scheduler picks the change up on its next pass).

**Adding a feed** needs no release. Under **Add a source** on the Sources page, give the feed's
address (RSS, RSS 1.0 or Atom), where its entries go (the News or Vulnerabilities), whether it is
on the AI beat, how often to check it, and its licence if it states one. **Probe it** fetches the
address once, from public hosts only, and shows the feed's title and newest entries; nothing is
saved until **Add it**, which probes again, writes the row (marked "added here") and fetches it at
once. Every later fetch of an added feed is held to public hosts too.

**When a source fails**, it first tries the other addresses it declared for the same document
(`canary-malware` carries two mirrors), and the first that answers serves the fetch: the row says
"Answered from its fallback", with what its own address said, until that address answers again;
**Make it the address** keeps the fallback for good. A feed that still fails — for any reason but a 403, a 429 or a
server error, which say its address is right — is looked into once a day while it fails — a permanent redirect, the feeds its page and its site's home page announce,
the usual feed addresses on the same site — and every candidate that parses with entries is a
**Proposed repair** under the source, with **Use it**. The day-old failure notification names the
repair when there is one, and Today's pipeline tile says one is proposed. Nothing changes a
source's address without the owner's click, except a declared fallback.

Every add, move and turn on or off is listed under **Changes made here** on the Sources page.
**Kept by hand**, on the same page and public, lists the data this site ships typed into the
repository rather than fetched — the fleet file, the followed STIG names, the platform word lists
— with what checks each one and which part of the plan's M20 replaces it. A source marked restricted (its licence forbids
showing its entries to third parties, such as the OpenPhish canary set) shows its entries to the
signed-in owner only; visitors see versions and counts, and the API and MCP tools return neither
names nor text. A standard's first fetch loads
its published history before the current file, without alerts; `npm run backfill -- <source>`
does the same on demand. Order does not matter: a version that
arrives after a newer one is slotted into its place by publication date and the newer one is
re-diffed against it. A chain linked before 0.10.2 (a backfill run after the scheduler had
already fetched the current release) is repaired by `npm run relink -- <source>` or
`npm run relink -- all`, which re-diffs only what was linked wrong and is safe to run again.

Article images arrive with new items (the feed's own media, else the article's og:image, cached
and served from `/img/<hash>`; `BW_NEWS_IMAGES=0` turns this off). Articles from before 0.25.0
have none; `node src/cli.ts images <count|all>` fetches og:image once for existing imageless news
articles, newest first, politely paced — on BigBox:
`docker exec bp-baselinewatch node --disable-warning=ExperimentalWarning src/cli.ts images all`.
It is safe to run again; a page that yielded nothing is remembered and skipped, so each run only
asks pages no run has asked before. `npm run check:feeds` probes every feed URL (network; not
part of `npm run check`) and fails on any that no longer answers with its format.

## What leaves the box

- Requests to the sources on the Sources page, with the User-Agent
  `BaselineWatch/<version> (+https://cybercard.net; ...)`, including the fallback addresses a
  source declares and the feeds the owner adds there.
- While a feed fails, once a day, requests to that feed's own site looking for its new address
  (not for a 403, a 429 or a server error, which say the address is right):
  the failing address, the site's home page, the feeds they link and six usual feed paths, all
  on the same site and through the public-only path.
- Alerts and the digest to `BW_NOTIFY_URL` (ntfy, Gotify or a webhook), with titles, short
  bodies and links back to this instance.
- Prompts to `BW_LLM_URL` when a local model is configured: the before/after text and the
  publisher's note of a release, nothing else.
- For each package on the watchlist, a query to OSV.dev naming that package and its ecosystem
  (`POST https://api.osv.dev/v1/query`), once a day. Nothing else from the watchlist leaves.
- The standards' files from `raw.githubusercontent.com` (NIST's OSCAL, FedRAMP's rules) and the
  publishers' own sites, as the Sources page lists them. DISA's listing call is made once for the
  STIGs and once for the CCI list; a zip is downloaded only when the listing's date has moved.
- CISA's directive listing (`cisa.gov/news-events/directives/all`, three pages), once a day.
- For each public address that reads the site, once a day, a reverse DNS question (PTR) and the
  forward question that checks its answer, through the host's resolver, so `/visitors` can name
  the network. Not asked for a request that sends Sec-GPC or DNT, and not at all with
  `BW_VISITS=false`.
- For each followed mSCP branch, the GitHub commits API once a day and the branch's zip from
  `codeload.github.com` when the commit moved; DISA's Intune and GPO packages when the listing's
  date moves.

Nothing is sent anywhere else. CIS and Microsoft content stays in the data directory under the
owner's own licence; the pages quote it and the API never serves it whole.

## The STIG pages

`/stigs` lists the STIGs the Register follows by platform (Windows, Linux, macOS, mobile,
browsers, network devices, virtualisation, applications; the platform is read from the product
name). `/stigs/<platform>` shows one STIG at a time: its rules grouped CAT I, II, III, each with
the check and fix text folded away, and the NIST SP 800-53 controls it maps to. That mapping is
DISA's own: each rule cites CCIs, and DISA's CCI list indexes each CCI to a control (Revision 5
when DISA gives one, else Revision 4). Until the CCI list has been fetched the pages show the
CCIs alone and say so. The control pages in the Register show the reverse: the followed rules
whose CCIs index that control. The aside shows what changed in the STIG's latest release, with
DISA's Revision History notes, and "CISA on this platform": KEV entries whose vendor and product
belong to the platform (CISA's words, matched by vendor and product name) and the directives
whose titles name it. Nothing on these pages is generated; a rule without a CCI, or a CCI
without an index, is shown as such.

## The baseline builder

`/baselines/<platform>` (windows, macos, linux) draws the strictest published profile from the
Register's rows: the chosen STIG's CAT I and CAT II rules (CAT III on request); on Windows the
Microsoft Security Compliance Toolkit baseline for the same product, joined to rules by registry
path where the check text names one and listed as "Microsoft's baseline adds" otherwise; on
macOS the mSCP rules in the SP 800-53 High and DISA STIG baselines, joined by STIG id, with the
rest as "mSCP adds"; and every SP 800-53 High baseline control with the kept rules that implement
it through the CCIs. Where DISA ships a settings-catalog policy and a checklist for the STIG,
each rule shows the definition DISA uses (matched by the policy's display name in the fix text)
and DISA's verdict (set by its policy, or outside its scope).

The page is one form drawn a section at a time, so a phone loads a few hundred kilobytes rather
than the whole profile (a Windows 11 build is about a thousand items). The sections are the
STIG's rules by CAT (`cat1`, `cat2`, and `cat3` when included), "Microsoft's baseline adds"
(`sct`), "mSCP adds" (`mscp`) and the SP 800-53 High controls (`controls`); a row of buttons
switches between them and `?section=<id>` opens one directly. Selects pick the versions; a
checkbox per item keeps or drops it; Rebuild redraws the same section; the export buttons send
the same fields to `/baselines/<platform>/export` with a format (html, md, csv, json) and a
flavour (plain, jamf, intune, linux). Nothing is stored: the form carries the state. A hidden
`shown` field names the section whose checkboxes are on the page, and the other sections' dropped
ids ride along as hidden `drop` fields, so a redraw or an export from any section covers the whole
profile; a `drop` for an id the profile no longer holds is forgotten. The "apply with" lines are
folded into each row; "Show check and fix text" (`text=1`) folds the rule text in too, which
roughly doubles a section. The urlencoded limit on `/baselines` stays at 1 MB and 5,000 fields,
and a form that sends every kept id without `shown` still works. A GET with the same query fields
answers too, with `drop=<item id>` for what to leave out, so
`/baselines/windows/export?format=json&flavour=intune&drop=stig:v-253287` is an API and is
unchanged. "Current versus next" compares the chosen STIG, Microsoft baseline or mSCP branch with
the next version loaded and lists what the strict set gains, loses and changes.

Exports carry the publishers' attributions and never include CIS text or anything a model wrote;
Microsoft's values appear as the page quotes them. The printable HTML links to this instance's
stylesheet and reads fine without it.

## Platform watch entries and the Fix panel

A watchlist entry of kind `platform` (windows, apple, linux, android, chrome, firefox, edge,
network) marks every CVE on that platform as the person's stack. The platform comes from the
CVE's CPE criteria (the operating system or browser named), then from NVD's vendor and product,
then, for a CVE NVD has not analysed yet, from the way the description names the platform
("This issue is fixed in macOS Sequoia 15.6"). A matched CVE goes on the Wire, into the digest's
"your stack" lines, and raises an alert worded "New Apple CVE: CVE-…" when it is new (or the
usual "CVE-…: Apple" when it changed). Every CVE is re-checked when the list changes.

The Fix panel on a CVE page gathers what has been published that fixes or mitigates it: NVD's
references tagged Patch, Vendor Advisory or Mitigation; the vendor advisory items the Wire holds
for the CVE (any vulnerabilities-group feed that names it); CISA KEV's required action and due
date (from the KEV item's signals, or its summary for items stored before 0.22.0); the package
advisories' fixed versions; and the STIG rules that mitigate the class of flaw. That last part
is the owner's mapping, `data/mitigations.yaml`: each entry names CVE ids or words to look for
in the description and the KEV name, the phrase the mitigating rules' titles carry, a sentence
on why, and the publisher's statement that connects the two; the panel finds the rules across
the followed STIGs' latest versions and quotes them. When none of this exists the panel says
"nothing published yet" rather than guessing. The Wire's CVE and KEV items carry the same facts
as one line, and the JSON API's CVE record carries them as `fix`.

## Test plans

`/baselines/<platform>/tests` is what to test when a new OS release lands so the baseline still
holds: every check procedure of the strict profile's STIG and mSCP rules, filed by area
(authentication and SSO, browsers, disk encryption, logging and audit, network, updates, MDM
enrolment, everything else) by the words in its title and then its procedure, plus the owner's
templates from `data/test-plans/*.yaml` (SSO through Intune and Jamf with each browser, FileVault,
BitLocker and LUKS key escrow, conditional access, enrolment), each step citing the publisher's
document it follows. The templates are labelled as the owner's on the page and in every export;
`data/test-plans/README.md` gives the file shape, and the folder is read on every request, so a
new file shows at once. The same form as the builder: untick, Rebuild, export as a checklist
(printable HTML with checkboxes, Markdown task list, CSV with a `done` column, JSON) from
`/baselines/<platform>/tests/export`; `templates=0` leaves the owner's steps out.

Like the builder, the page draws one area at a time, so a phone loads one area's procedures
rather than the whole plan (a RHEL 9 plan is over four hundred checks; its largest area,
everything else, is about 150 KB). The areas are `authentication`, `browsers`, `encryption`,
`logging`, `network`, `updates`, `mdm` and `other`; a row of buttons switches between those
with checks and `?section=<area>` opens one directly (the first area with checks when the name
is unknown or empty). Each check's procedure is folded into its row. A hidden `shown` field
names the area whose checkboxes are on the page, and the other areas' dropped ids ride along as
hidden `drop` fields, so a redraw, a Rebuild or an export from any area covers the whole plan; a
`drop` for an id the plan no longer holds is forgotten, and unticking "Owner's templates" drops
their steps along with any carried drops of them. A form that sends every kept id without
`shown` still drops everything it does not keep. The GET export with `drop=<id>`
(`/baselines/linux/tests/export?format=md&drop=test:stig:v-257879`) is unchanged.

## Looks

Pages come in two looks, each in light and dark: **register**, the paper look with a serif
masthead and the default since 2026-11-10 (the mockups under `docs/mockups/2026-11-10` are drawn in
it), and **console**, the dense dashboard with panels, charts and large figures. `BW_LOOK` and
`BW_SCHEME` set the instance's defaults (`register` and `system`, where `system` follows the
device's own light or dark setting). The switch on the Appearance page lets each browser choose for
itself: two cookies, `bw_look` and `bw_scheme`, a year long, holding one of a few fixed words
and nothing else. No script is involved; the stylesheet reads `data-look` and `data-scheme` on
the page, so the content security policy stays as strict as before.

## Visitors

`/visitors` (Desk → This instance, owner only) shows who read the site in the last day, week,
month or quarter, for every host routed to it or for one: visits by day, pages, where readers
came from, countries, networks, browsers and devices; then every program that is not a person's
browser by the name it sends (AI assistants fetching for a person, crawlers, feed readers,
tools), the paths asked for that do not exist, and the latest page views.

It is counted on the server as each answer is sent (`src/visits.ts`), so the CSP stays
`script-src 'none'` and a reader who blocks every tracker is counted all the same. A person's page
view is a row in `visits`; anything else is a count per day in `visit_counts` (migration 0079), so
a crawler walking every filter of the Vulnerabilities list for a day is one row. A person is a
browser that sends Accept-Language and Sec-Fetch-Mode, as every current browser does, and reads
no more than 300 pages a day; past that it is counted as a program. Not counted:
the owner, any address on this side of the router, assets, images, health, sign-in, redirects
and refusals. A visit is one browser on one day: a hash of the address and the User-Agent under
that day's salt. The address is never stored, and the salt is deleted the next day. The country
is Cloudflare's `CF-IPCountry` header, present when the zone's IP Geolocation setting is on (it is
by default); without it the column stays empty. The network is the registered domain the
address's reverse DNS names, marked unconfirmed when that name does not resolve back to the
address. `BW_VISITS=false` stops the counting; what was counted stays until its 90 days are up.
`BW_VISITS_IGNORE` lists addresses or CIDR ranges not counted either, for the owner's own home
connection: through a Cloudflare tunnel it arrives as a public address, not one on this side of the
router, so without it every page the owner reads signed out counts as a visit.

## The Scan page: the one page with a script

Every page is served with `Content-Security-Policy: script-src 'none'`, except `/scan`. The
browser check there (ad hiding, ad requests, filtering DNS) cannot exist without a script in the
tab, so that one route carries its own policy: `script-src 'self'` for the single self-hosted
module `/assets/scan.js`, `img-src` adding `BW_PROBE_ORIGIN` when it is set, and `connect-src`
adding the two resolvers' self-check hosts (`*.adguard-dns.com` and `*.test.nextdns.io`, each asked
at a fresh random name). Nothing is inline, there and anywhere else;
`/scan/why` and the probe images stay under the strict policy. The script runs only when the
visitor presses Run, draws its results into the page, and uploads nothing. What leaves the
browser: the probe images from this instance (and the probe origin), and one request each to
AdGuard's and NextDNS's self-check endpoints, which learn what any site learns, the visitor's
address. No advertising domain is contacted.

The probe images are one transparent GIF at four paths under `/scan/probe/`: a control and three
on paths that EasyList's request rules match (`/ad_images/`, `/adsbanner-`, `/ad_skyscraper.gif`),
served with `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`. The same-site set is
always tested. To test the cross-site case as well, set `BW_PROBE_ORIGIN` to the origin of a
second BaselineWatch instance, or of this one under another hostname (`https://probe.example.net`;
scheme, host and optional port, nothing else, or the app refuses to start). That origin serves
the same four paths, so any instance 0.33 or later will do, including the public one.

The manual guide (`/scan/guide` and one page per platform) and the why page stay under the strict
policy. The two device scripts live in `public/scan/` and are served as plain text at
`/scan/scripts/bw-check.ps1`, `/scan/scripts/bw-check.sh` and `/scan/scripts/SHA256SUMS`; the
SHA-256 shown beside each link is computed from the bytes served when the app starts. After
editing a script, run `node scripts/scan-sums.mjs` to rewrite `SHA256SUMS`: `npm run check`
fails while the recorded sums disagree with the files. The scripts contact only the device's own
resolver, the gateway and, for the bypass rows, 8.8.8.8, 1.1.1.1 and dns.google; nothing is
fetched from an advertising domain, and nothing is uploaded anywhere.

## Access

Reading is open when `BW_PUBLIC_READ` is true (the default; the public site holds no private
data). Every write needs the owner: marking items, triage, the watchlist, fetching sources,
writing a digest, the CSV export. `/triage`, `/digest`, `/branding`, `/scan/network`,
`/scan/history` and `/visitors` are the owner's to read as well. The owner signs in with `BW_ADMIN_PASSWORD`; the session is a
signed HttpOnly SameSite=Strict cookie for thirty days, Secure behind TLS. Five wrong passwords
from one address wait ten minutes. Every POST must come from the site's own pages, except
`/mcp`: the MCP endpoint takes JSON-RPC posts from programs, follows the same read gating as the
pages and the API, and offers no tool that writes. Without a password the instance is in
single-user mode and writes are open: only for a machine nobody else reaches.

Behind a reverse proxy or a Cloudflare Tunnel, the proxy terminates TLS and the app trusts
`X-Forwarded-*` from loopback and private addresses only.

## The image

Every tag builds `ghcr.io/aes256afro/baselinewatch:<version>` in GitHub Actions and signs it
keylessly through Sigstore: the signature names the workflow in this repository as the signer, and
the record is in the public transparency log. The same run attaches an SPDX software bill of
materials and a build-provenance attestation to the image. Before running a version, check the
signature with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github.com/AES256Afro/BaselineWatch/' ghcr.io/aes256afro/baselinewatch:0.10.3
```

The SBOM comes back with `cosign verify-attestation --type spdxjson` and the same two flags, or
with `cosign download attestation`. GitHub's own provenance check is
`gh attestation verify oci://ghcr.io/aes256afro/baselinewatch:0.10.3 --owner AES256Afro`.

## Recovery

- **A source keeps failing.** The Sources page shows the last error. Feed URLs move; a 403 or
  429 from Reddit is a pacing problem; a parse error after a publisher changes a format needs an
  adapter change (the fixture tests in `test/` are where it shows).
- **A bad release loaded.** Delete its `documents` row (requirements and changes cascade) and
  the matching `snapshots` row; the next fetch reloads it.
- **Start over on vulnerabilities.** Delete the `nvd.cursor` row from `app_settings`; the next
  pull backfills `BW_NVD_BACKFILL_DAYS` again.
- **The file has grown and the pass has not run.** `housekeeping.last_run` in `app_settings`
  carries the date of the last one and `housekeeping.last_result` what it did; delete the first
  and the next tick runs a pass.
- **Lost the owner password.** Set a new `BW_ADMIN_PASSWORD`; changing `BW_SESSION_SECRET`
  signs every browser out.
