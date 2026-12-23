import { platformChoiceName } from "../platforms.ts";
import type { PlatformScope } from "./platform-pick.ts";
import type { DatabaseSync } from "node:sqlite";
import { nextActions, platformBreakdown, type Action } from "../agenda.ts";
import { devicesTile } from "../devices.ts";
import { latestDigest } from "../digest.ts";
import { endingSupport, loadFleet } from "../fleet.ts";
import { candidateLimit, fixList, fixListCandidates, fixListHeadline, fixListTotal, type FixList, type Remedy } from "../fixlist.ts";
import { html, newTabIf, type Html, counted, figure } from "../html.ts";
import { kevChip } from "../wire.ts";
import { parseJson } from "../json.ts";
import type { LookState } from "../look.ts";
import { alertStatusWord, recentAlerts, standingAlerts } from "../notify.ts";
import { cveDataStop, pipelineHealth, pipelineSummary } from "../pipeline.ts";
import { listSaved } from "../saved.ts";
import { savedLink } from "./saved.ts";
import { scanTile } from "../scanhistory.ts";
import { relativeTime } from "../time.ts";
import { trendingCves } from "../trending.ts";
import { triageCounts, triageInbox, triageInboxCount } from "../triage.ts";
import { page, registerStrip, staleNotice } from "./layout.ts";
import { overdueKev } from "../vulns.ts";
import { triageButtons } from "./triage.ts";
import { setupPending, type SetupStep } from "../setup.ts";
import { alertHref, groupAlerts } from "./digest.ts";

/**
 * The Today page: the window's work, grouped by the remedy that ends it.
 *
 * It used to open on five counts and close on two charts. A count says how much happened and
 * nothing about what to do with it, and a line of news items a day answers a question nobody has
 * at seven in the morning. So: every figure on this page is printed with the comparison that
 * gives it meaning, in words, and the published fix sits beside the thing it fixes.
 *
 * The spine is src/fixlist.ts — the remedy is the row and the CVEs it clears are its contents,
 * because nobody patches a CVE, they install an update, and one cumulative is one evening's work.
 * Three groups in the order a person can act on them: install, mitigate, and the honest "nothing
 * published yet". Beside them, the things a remedy cannot express — a standard that moved, a date
 * the owner committed to, and whether this instance is itself still working.
 */

const hoursWord = (hours: number): string => (hours === 24 ? "24 hours" : hours === 72 ? "three days" : "seven days");

/** The owner's first-run list; it leaves Today by itself once every required step is done. */
function setupBox(steps: SetupStep[]): Html {
  const done = steps.filter((s) => s.done).length;
  return html`<section class="box setup" aria-labelledby="setup-h">
    <h2 id="setup-h">Finish setting up <span class="count">${done} of ${steps.length}</span></h2>
    <p class="small">Until these are set, an empty Today can mean missing data rather than zero matches. Each line is read from the instance's own state.</p>
    <ol class="setup-steps">${steps.map((s) => html`<li class="${s.done ? "done" : "todo"}"><span class="tick" aria-hidden="true">${s.done ? "✓" : "○"}</span><span>${s.done ? s.label : html`<a href="${s.href}">${s.label}</a>`}${s.optional ? html` <span class="small">(optional)</span>` : ""}</span><span class="small">${s.done ? "done" : "to do"}: ${s.state}</span></li>`)}</ol>
  </section>`;
}

/** The CVEs a bucket holds, counted once each however many remedies name them. */
const cvesIn = (remedies: Remedy[]): Set<string> => new Set(remedies.flatMap((r) => r.cves.map((c) => c.cveId)));

function remedyCard(r: Remedy, owner: boolean, back: string): Html {
  const title = r.verb ? html`<span class="verb">${r.verb}</span> <code>${r.what}</code>` : html`<span class="said">${r.what}</span>`;
  // A row that stands for one CVE carries that CVE's own address. A row that stands for thirty
  // kernel commits does not: one of the thirty is not "where this is published", so the chips lead.
  const linked = r.url !== null && (r.cves.length === 1 || r.kind === "install" || r.kind === "mitigate");
  return html`<li class="remedy ${r.kind}">
    <div class="top">
      <div>
        <div class="what">${linked && r.url ? html`<a href="${r.url}" ${newTabIf(r.url)}>${title}</a>` : title}${r.where ? html` <span class="chip">${r.where}</span>` : ""}</div>
        <div class="small where">${r.detail}${r.dueDate ? html` · <b>due ${r.dueDate}</b>` : ""}</div>
      </div>
      ${owner && r.kind === "install"
        ? html`<form method="post" action="/today/done" class="inline">
            <input type="hidden" name="cves" value="${r.cves.map((c) => c.cveId).join(",")}">
            <input type="hidden" name="back" value="${back}">
            <button type="submit">Mark done</button>
          </form>`
        : ""}
    </div>
    <div class="clears">
      <span class="small">${r.kind === "none" ? "" : `Clears ${r.cves.length}:`}</span>
      ${r.cves.map((c) => html`<a class="cve${c.kev ? " kev" : owner && c.watch ? " watch" : ""}" href="/vulnerabilities/${c.cveId}">${c.cveId}</a>`)}
      ${r.kevCount || (owner && r.watchCount)
        ? html`<span class="small">· ${[r.kevCount ? `${r.kevCount} exploited` : null, owner && r.watchCount ? `${r.watchCount} on your watchlist` : null].filter(Boolean).join(", ")}</span>`
        : ""}
    </div>
  </li>`;
}

/**
 * A busy week can hold more rows than anyone reads in a morning, and a page that scrolls for a
 * minute is the wall this one replaced. Each group draws the most urgent of its rows and says
 * plainly how many it is not drawing.
 */
const groupCap = 15;

function group(id: string, heading: string, blurb: string, remedies: Remedy[], owner: boolean, back: string, empty: string, rest: Html | string = ""): Html {
  const shown = remedies.slice(0, groupCap);
  const hidden = remedies.length - shown.length;
  return html`<section class="box wide fixgroup" id="${id}">
    <h2>${heading} <span class="count">${blurb}</span></h2>
    ${shown.length ? html`<ul class="remedies">${shown.map((r) => remedyCard(r, owner, `${back}#${id}`))}</ul>` : html`<p class="small">${empty}</p>`}
    ${hidden > 0 ? html`<p class="small">${hidden} more not drawn here: the ones with no date anyone owes, covering fewer CVEs. ${rest}</p>` : ""}
  </section>`;
}

/** Today's own address for a window and a scope; the defaults (24 h, every platform) are left out. */
function todayHref(hours: number, scope: PlatformScope): string {
  const p = new URLSearchParams();
  if (hours !== 24) p.set("since", String(hours));
  if (scope.platform) p.set("platform", scope.platform);
  if (scope.danger) p.set("danger", "1");
  const q = p.toString();
  return q ? `/today?${q}` : "/today";
}

export function renderToday(options: { db: DatabaseSync; owner: boolean; open: boolean; now: Date; hours: number; look: LookState; scope?: PlatformScope; setup?: SetupStep[] | undefined }): string {
  const { db, owner, open, now, hours, look } = options;
  const scope = options.scope ?? {};
  const since = new Date(now.getTime() - hours * 60 * 60 * 1000).toISOString();
  const back = todayHref(hours, scope);
  const windowWord = hoursWord(hours);
  const fleet = loadFleet();

  // The work, keyed by the remedy that ends it.
  const candidates = fixListCandidates(db, since, candidateLimit, scope);
  const list: FixList = fixList(db, candidates, since, candidates.length >= candidateLimit ? fixListTotal(db, since, scope) : candidates.length);
  const published = cvesIn(list.published);
  const mitigateOnly = cvesIn(list.mitigate);
  const nothing = cvesIn(list.none);

  // What the window's CVEs are about, as a sentence rather than a row of bars.
  const breakdown = platformBreakdown(db, since, fleet);
  const fleetRows = breakdown.rows.filter((r) => r.inFleet);

  // What a remedy cannot express: a date the owner committed to, and a standard that moved.
  // Asked for wide: the list is cut after sorting, and KEV and "worse" actions rank above releases.
  const decisions: Action[] = nextActions(db, { since, now, fleet, limit: 40 }).filter((a) => a.kind === "overdue" || a.kind === "release");
  const releases = db
    .prepare("SELECT title, url, summary, signals_json FROM items WHERE kind = 'release' AND fetched_at >= ? AND COALESCE(published_at, fetched_at) >= ? ORDER BY published_at DESC LIMIT 12")
    .all(since, since) as { title: string; url: string | null; summary: string | null; signals_json: string | null }[];
  const realReleases = releases.filter((r) => {
    const s = parseJson<{ added?: number; removed?: number; modified?: number }>(r.signals_json, {});
    return (s.added ?? 0) + (s.removed ?? 0) + (s.modified ?? 0) > 0;
  });

  // Good news, which nothing on this page used to carry: what you finished inside the window.
  const cleared = (db.prepare("SELECT COUNT(*) AS n FROM triage WHERE state = 'done' AND updated_at >= ?").get(since) as { n: number }).n;
  // The list reads what the count counts: a CVE or a control marked done, not only a timeline item.
  const clearedRows = (
    db
      .prepare(
        `SELECT t.updated_at AS at, t.subject_kind AS subjectKind, t.subject_id AS subjectId, t.subject_key AS subjectKey,
                i.title AS itemTitle, i.external_id AS externalId, i.kind AS itemKind, v.cve_id AS cveId,
                d.source_id AS docSource, s.name AS docStandard, s.restricted AS docRestricted, r.label AS reqLabel
           FROM triage t
           LEFT JOIN items i ON t.subject_kind = 'item' AND i.id = t.subject_id
           LEFT JOIN vulns v ON t.subject_kind = 'vuln' AND v.id = t.subject_id
           LEFT JOIN documents d ON t.subject_kind = 'control' AND d.id = t.subject_id
           LEFT JOIN sources s ON s.id = d.source_id
           LEFT JOIN requirements r ON t.subject_kind = 'control' AND r.document_id = t.subject_id AND r.ref = t.subject_key
          WHERE t.state = 'done' AND t.updated_at >= ? ORDER BY t.updated_at DESC LIMIT 4`,
      )
      .all(since) as {
      at: string;
      subjectKind: string;
      subjectId: number;
      subjectKey: string;
      itemTitle: string | null;
      externalId: string | null;
      itemKind: string | null;
      cveId: string | null;
      docSource: string | null;
      docStandard: string | null;
      docRestricted: number | null;
      reqLabel: string | null;
    }[]
  ).map((c) =>
    c.subjectKind === "vuln"
      ? { at: c.at, title: c.cveId ?? "A CVE", href: c.cveId ? `/vulnerabilities/${c.cveId}` : "/triage?state=done" }
      : c.subjectKind === "control"
        ? c.docRestricted === 1 && !owner
          ? { at: c.at, title: `A requirement of ${c.docStandard ?? "a restricted standard"}`, href: "/triage?state=done" }
          : { at: c.at, title: `${c.reqLabel ?? c.subjectKey.toUpperCase()} (${c.docStandard ?? c.docSource ?? "standard"})`, href: c.docSource ? `/standards/${c.docSource}/${c.subjectId}/${c.subjectKey}` : "/triage?state=done" }
        : { at: c.at, title: c.itemTitle ?? "(item removed)", href: c.itemKind === "kev" || c.itemKind === "vulnerability" ? `/vulnerabilities/${c.externalId}` : "/triage" },
  );

  const counts = triageCounts(db);
  // A visitor's inbox is the window alone: an older card is there only because the owner watches its CVE.
  const inbox = triageInbox(db, now, 6, { owner });
  const waiting = inbox.length < 6 ? inbox.length : triageInboxCount(db, now, { owner });
  const ending = endingSupport(fleet, now, 90, owner);
  // The owner's KEV entries past CISA's due date: theirs because watched or triaged as affecting them.
  const overdue = owner ? overdueKev(db, now.toISOString().slice(0, 10), 5) : { total: 0, cves: [] };
  const failing = db
    .prepare("SELECT id, name, last_error, (SELECT COUNT(*) FROM source_repairs r WHERE r.source_id = sources.id) AS repairs FROM sources WHERE enabled = 1 AND last_status = 'error' ORDER BY name")
    .all() as { id: string; name: string; last_error: string | null; repairs: number }[];
  // A failure notice from a source that has answered since is history, not a standing alert: /digest keeps it.
  const alerts = standingAlerts(db, recentAlerts(db, 12)).slice(0, 4);
  const talked = trendingCves(db, new Date(now.getTime() - 7 * 86_400_000).toISOString(), 8);
  const scan = scanTile(db);
  const saved = owner ? listSaved(db) : [];
  const devices = owner ? devicesTile(db) : null;
  const digest = latestDigest(db);
  const pipeline = pipelineHealth(db, now);
  // A stopped CVE stream makes every window empty; the heading says where the data stops rather than that nothing mattered.
  const stopped = cveDataStop(db, now);
  // An empty window is one line, not five zeros and four boxes that each say "nothing".
  const quiet = list.fixed === 0 && published.size === 0 && mitigateOnly.size === 0 && nothing.size === 0 && cleared === 0 && list.total === 0;
  const shortWindow = hours === 24 ? "24 h" : hours === 72 ? "3 days" : "7 days";
  const windowLink = (h: number) => html`<a class="${hours === h ? "on" : ""}" href="${todayHref(h, scope)}">${h === 24 ? "24 h" : h === 72 ? "3 days" : "7 days"}</a>`;

  const content = html`
    <div class="wire-top">
      <h1>${stopped && list.considered === 0 ? `CVE data stopped on ${stopped.day}` : fixListHeadline(list)}${scope.platform || scope.danger ? html` <span class="motto">· ${scope.platform ? platformChoiceName(scope.platform) : ""}${scope.platform && scope.danger ? ", " : ""}${scope.danger ? "the most dangerous" : ""} <a class="show-all" href="${todayHref(hours, {})}">show all</a></span>` : ""}<small>Grouped by the fix, because one update is one job. Counted: CVEs being exploited now (on <a href="/guide#kev">CISA's lists</a>), on ${owner ? "your" : "the owner's"} watchlist, newly critical, or <a href="/guide#epss">likely to be attacked soon</a>. ${owner ? "What you marked done has left the list." : "What the owner marked done has left the list."} <a href="/vulnerabilities?moved=${hours === 24 ? 1 : hours}">The table</a> has the rest.</small></h1>
      ${quiet ? "" : html`<div class="filters">${windowLink(24)}${windowLink(72)}${windowLink(168)}</div>`}
    </div>
    ${staleNotice(db, now)}
    ${owner && options.setup && setupPending(options.setup) ? setupBox(options.setup) : ""}

    ${quiet
      ? ""
      : html`<div class="stats today">
      <a class="tile${list.fixed ? " ok" : ""}" href="#install"><small>Fixed by an update</small><b>${list.fixed}</b><span>${counted(list.install.length, "update")} to install</span></a>
      <a class="tile" href="#published"><small>No update named</small><b>${published.size}</b><span>fix published, version not named</span></a>
      <a class="tile${mitigateOnly.size ? " warn" : ""}" href="#mitigate"><small>Mitigation only</small><b>${mitigateOnly.size}</b><span>published action, no patch yet</span></a>
      <a class="tile" href="#nofix"><small>Nothing published</small><b>${nothing.size}</b><span>watching for a fix</span></a>
      ${owner ? html`<a class="tile" href="/triage?state=done"><small>Cleared</small><b>${cleared}</b><span>you finished in the last ${windowWord}</span></a>` : ""}
    </div>`}
    ${quiet ? "" : fleetRows.length
      ? html`<p class="small plat-line">Across your fleet in the last ${windowWord}: ${fleetRows.map((r, i) => html`${i ? ", " : ""}<a href="/vulnerabilities?platform=${r.key}&amp;moved=${hours === 24 ? 1 : hours}">${r.label} ${r.total}</a>${r.kev ? html` (${r.kev} exploited)` : ""}`)}. ${breakdown.total} CVEs changed in all.</p>`
      : html`<p class="small plat-line">No CVE changed in your fleet in the last ${windowWord}. ${breakdown.total} changed elsewhere, in <a href="/vulnerabilities?moved=${hours === 24 ? 1 : hours}">the table</a>.</p>`}

    <div class="cols">
      <section class="main">
        ${quiet ? html`<div class="quiet-window">${stopped
          ? html`<p>Nothing has arrived since ${stopped.day}.</p><p class="small">The CVE data stops there, so every window is empty until it runs again. A wider window:</p>`
          : html`<p>Nothing moved in the last ${shortWindow}.</p><p class="small">No CVE that this page counts was published or changed, and nothing was marked done. A wider window:</p>`}<div class="filters">${windowLink(24)}${windowLink(72)}${windowLink(168)}</div></div>` : html`${group(
          "install",
          "Install now",
          `${counted(list.install.length, "update")} · ${counted(list.fixed, "CVE")}`,
          list.install,
          owner,
          back,
          `Nothing in the last ${windowWord} has a patch, a fixed version or a KB waiting for you.`,
          html`<a href="/vulnerabilities?moved=${hours === 24 ? 1 : hours}">The table</a> has every CVE in the window.`,
        )}
        ${group(
          "published",
          "Published, but no update named",
          `${counted(list.published.length, "place")} to read · ${counted(published.size, "CVE")}`,
          list.published,
          owner,
          back,
          "Every fix in this window names the version it lands in.",
          html`<a href="/vulnerabilities?moved=${hours === 24 ? 1 : hours}">The table</a> has every CVE in the window.`,
        )}
        ${group(
          "mitigate",
          "Mitigation only",
          `${counted(list.mitigate.length, "published action")} · ${counted(mitigateOnly.size, "CVE")}`,
          list.mitigate,
          owner,
          back,
          "No publisher has asked for a workaround in this window.",
        )}
        ${group(
          "nofix",
          "No fix named yet",
          `${counted(nothing.size, "CVE")}`,
          list.none,
          owner,
          back,
          "Everything that touches you in this window has either a fix or a published action.",
        )}
        `}
        ${list.total > list.considered ? html`<p class="small">${list.considered} of ${list.total} CVEs that moved in this window, the most urgent first. <a href="/vulnerabilities?moved=${hours === 24 ? 1 : hours}">The table</a> has all of them.</p>` : ""}
      </section>

      <aside class="side">
        <section class="box">
          <h2><a href="/register">Standards moved</a> <span class="count">${realReleases.length} in the window</span></h2>
          ${realReleases.length
            ? html`<ul class="need">${realReleases.map((r) => html`<li class="std"><div class="need-main"><b>${r.url ? html`<a href="${r.url}" ${newTabIf(r.url)}>${r.title}</a>` : r.title}</b>${r.summary ? html`<span class="small">${r.summary}</span>` : ""}</div></li>`)}</ul>`
            : html`<p class="small">No standard moved${releases.length ? ` (${releases.length === 1 ? "1 first version" : `${releases.length} first versions`} loaded, nothing to compare yet)` : ""}. The <a href="/atlas">Atlas</a> shows what is due next.</p>`}
        </section>

        ${owner
          ? html`<section class="box" id="needs">
          <h2><a href="/triage">Needs you</a> <span class="count">${figure(waiting)} waiting for a decision${waiting > inbox.length ? ` (${inbox.length} shown)` : ""} · ${figure(counts.affects + counts.reviewing)} under review or affecting us</span></h2>
          ${overdue.total
            ? html`<p class="overdue-kev"><b>${counted(overdue.total, "KEV entry", "KEV entries")} past CISA's due date</b> <span class="small">on your watchlist or marked as affecting you: ${overdue.cves.map((c, i) => html`${i ? ", " : ""}<a href="/vulnerabilities/${c.cveId}">${c.cveId}</a> (due ${c.dueDate})`)}${overdue.total > overdue.cves.length ? html` and ${overdue.total - overdue.cves.length} more` : ""}</span></p>`
            : ""}
          ${decisions.length
            ? html`<ul class="talked">${decisions.map((d) => html`<li><a href="${d.href}">${d.title}</a> <span class="small">${d.why}</span></li>`)}</ul>`
            : ""}
          ${inbox.length
            ? html`<ul class="need">${inbox.map((i) => html`<li class="${i.kind === "kev" ? "kev" : i.kind === "release" ? "std" : ""}">
                <div class="need-main"><b>${i.cve_id ? html`<a href="/vulnerabilities/${i.cve_id}">${i.title}</a>` : i.url ? html`<a href="${i.url}" ${newTabIf(i.url)}>${i.title}</a>` : i.title}</b>${((s) => (i.kind === "kev" || s.kev === true ? html` ${kevChip(s.dueDate, now)}` : ""))(parseJson<{ kev?: boolean; dueDate?: string }>(i.signals_json, {}))}
                  ${i.lead ? html`<span class="small">${i.lead}</span>` : ""}
                  <span class="small"><a href="/?source=${i.source_id}">${i.source_name}</a> · ${relativeTime(i.published_at, now)}</span></div>
                ${triageButtons({ kind: "item", id: i.id }, null, `${back}#needs`, { compact: true })}
              </li>`)}</ul>`
            : decisions.length
              ? ""
              : html`<p class="small">Nothing waiting on a decision.</p>`}
          ${ending.length ? html`<p class="small"><b>Support ending:</b> ${counted(ending.length, "release")} within 90 days — ${ending[0]!.release.label}: ${ending[0]!.clause}. <a href="/fleet">Your fleet</a>.</p>` : ""}
        </section>

        <section class="box">
          <h2><a href="/triage?state=done">Cleared</a> <span class="count">in the last ${windowWord}</span></h2>
          ${clearedRows.length
            ? html`<ul class="talked">${clearedRows.map((c) => html`<li><a href="${c.href}">${c.title}</a> <span class="small">done ${relativeTime(c.at, now)}</span></li>`)}</ul>`
            : html`<p class="small">Nothing marked done in this window.</p>`}
        </section>`
          : ending.length
            ? html`<section class="box"><h2><a href="/fleet">Support ending</a></h2><p class="small">${counted(ending.length, "release")} within 90 days — ${ending[0]!.release.label}: ${ending[0]!.clause}.</p></section>`
            : ""}

        ${saved.length ? html`<section class="box"><h2><a href="/saved">Saved searches</a></h2><ul class="talked">${saved.map((s) => html`<li>${savedLink(db, s, now)}</li>`)}</ul></section>` : ""}

        <section class="box">
          <h2><a href="/vulnerabilities">Talked about</a> <span class="count">7 days, by sources</span></h2>
          ${talked.length
            ? html`<ul class="talked">${talked.map((c) => html`<li>${c.known ? html`<a href="/vulnerabilities/${c.cveId}">${c.cveId}</a>` : html`<span title="Not in this instance's table yet">${c.cveId}</span>`} <span class="small">${c.sources} sources · ${c.url ? html`<a href="${c.url}" ${newTabIf(c.url)}>${c.headline}</a>` : c.headline}</span></li>`)}</ul>`
            : html`<p class="small">No CVE named by two sources this week.</p>`}
        </section>

        <section class="box">
          <h2><a href="/sources">The instance</a></h2>
          <ul class="instance">
            <li><span>Sources answering</span><b class="${failing.length ? "bad" : ""}">${failing.length ? `${failing.length} failing` : "all"}</b></li>
            <li><span>Pipeline</span><b class="${pipeline.state === "ok" ? "" : pipeline.state}">${pipelineSummary(pipeline)}</b></li>
            ${owner ? html`<li><span><a href="${scan.href}">Network check</a></span><b class="${scan.state === "warn" ? "warn" : ""}">${scan.figure} · ${scan.text}</b></li>
            ${devices && devices.read ? html`<li><span><a href="/scan/devices">Devices</a></span><b>${devices.exposed} exposed of ${devices.read} read${devices.behind ? `, ${devices.behind} behind` : ""}</b></li>` : ""}
            <li><span><a href="/digest">Last digest</a></span><b>${digest ? relativeTime(digest.generated_at, now) : "none yet"}</b></li>` : ""}
          </ul>
          ${failing.length ? html`<ul class="src-fail">${failing.map((f) => html`<li><a href="/sources#src-${f.id}"><b>${f.name}</b></a> <span class="small">${f.last_error ?? "error"}</span>${owner && f.repairs ? html` · <a href="/sources#src-${f.id}">a repair is proposed</a>` : ""}</li>`)}</ul>` : ""}
          ${owner && alerts.length ? html`<ul class="alerts">${groupAlerts(alerts).map(({ a, times }) => html`<li class="${a.status}"><span class="when">${relativeTime(a.sent_at, now)} · ${a.kind} · ${alertStatusWord(a.status)}${times > 1 ? html` · ${times} times` : ""}</span>${alertHref(a.url) ? html`<a href="${alertHref(a.url)}" ${newTabIf(alertHref(a.url))}>${a.title}</a>` : a.title}</li>`)}</ul>` : ""}
        </section>
      </aside>
    </div>`;

  return page({
    title: "Today",
    active: "today",
    content,
    meta: html`This window: ${counted(list.install.length, "update")} · ${list.fixed} fixed · ${published.size} with no version named · ${nothing.size} with nothing published`,
    owner,
    open,
    strip: registerStrip(db, now),
    look,
    canonical: "/today",
    description: "The window's work, grouped by the update that ends it: what to install, where the fix is published without a version, what to mitigate, and what has nothing published yet.",
  });
}
