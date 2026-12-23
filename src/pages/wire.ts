import { platformChoiceName } from "../platforms.ts";
import type { DatabaseSync } from "node:sqlite";
import { fixContext, fixesFor, fixSummary, kevFor, whoseWord } from "../fix.ts";
import { figure, html, newTab, newTabIf, type Html } from "../html.ts";
import { getVuln } from "../vulns.ts";
import { relativeTime } from "../time.ts";
import { triageCounts, type TriageState } from "../triage.ts";
import { foldStories, kevChip, listWire, ownerOnlySources, sourceCounts, type WireFilters, type WireItem } from "../wire.ts";
import type { LookState } from "../look.ts";
import { page, registerStrip, staleNotice } from "./layout.ts";
import { saveSearchForm } from "./saved.ts";
import { triageButtons } from "./triage.ts";
import { epssPercent } from "../words.ts";

/**
 * The News page: the home timeline with its featured cards and strip, the source and kind filters,
 * search, and the read and star controls for the owner.
 */
interface Signals {
  kev?: boolean;
  cves?: string[];
  dueDate?: string;
  ransomware?: boolean;
  vendor?: string;
  product?: string;
  score?: number;
  comments?: number;
  thread?: string;
  epss?: number | null;
  watch?: string[];
}

function signals(item: Pick<WireItem, "signals_json">): Signals {
  if (!item.signals_json) return {};
  try {
    return JSON.parse(item.signals_json) as Signals;
  } catch {
    return {};
  }
}

function query(filters: WireFilters, overrides: Partial<WireFilters>): string {
  const merged = { ...filters, ...overrides };
  const params = new URLSearchParams();
  if (merged.source) params.set("source", merged.source);
  if (merged.group) params.set("group", merged.group);
  if (merged.kind) params.set("kind", merged.kind);
  if (merged.q) params.set("q", merged.q);
  if (merged.platform) params.set("platform", merged.platform);
  if (merged.danger) params.set("danger", "1");
  if (merged.topic) params.set("topic", merged.topic);
  if (merged.unread) params.set("unread", "1");
  if (merged.starred) params.set("starred", "1");
  if (merged.before) params.set("before", String(merged.before));
  const s = params.toString();
  return s ? `/?${s}` : "/";
}

function chips(item: WireItem, owner: boolean, today: string): Html[] {
  const s = signals(item);
  const out: Html[] = [];
  if (item.kind === "kev" || (item.kind === "vulnerability" && s.kev)) {
    out.push(kevChip(s.dueDate, today));
  }
  if (item.kind === "vulnerability") {
    if (typeof s.epss === "number") out.push(html`<span class="chip epss">EPSS ${epssPercent(s.epss)}</span>`);
    if (owner && s.watch?.length) out.push(html`<span class="chip mine">${s.watch.join(", ")}</span>`);
    if (s.cves?.[0]) out.push(html`<a class="chip" href="/vulnerabilities/${s.cves[0]}">details</a>`);
  }
  if (s.ransomware) out.push(html`<span class="chip kev">ransomware</span>`);
  if (s.cves?.length && item.kind !== "kev") out.push(html`<span class="chip">${s.cves.slice(0, 3).join(", ")}${s.cves.length > 3 ? html` +${s.cves.length - 3}` : ""}</span>`);
  if (typeof s.score === "number" && s.thread) out.push(html`<a class="chip" href="${s.thread}" ${newTab}>${s.score} pts · ${s.comments ?? 0} comments</a>`);
  if (owner && item.starred) out.push(html`<span class="chip star">starred</span>`);
  return out;
}

export interface NewsPageOptions {
  db: DatabaseSync;
  filters: WireFilters;
  owner: boolean;
  open: boolean;
  now: Date;
  look: LookState;
}

/** A headline that sells a seat rather than reports: publishers put their own webinars and events in the feed, marked like this. */
const promotion = /^\W*(?:(?:free |live |upcoming |on-demand )?(?:virtual (?:event|summit)|webinar|webcast)|sponsored(?: content| post)?|advertorial)\b\s*[\]:|–—-]/i;

/** The stories the front page leads with: articles that brought an image and are not a publisher's own promotion. */
export function leadStories<T extends Pick<WireItem, "kind" | "image_blob" | "title">>(items: T[], limit = 4): T[] {
  return items.filter((i) => i.kind === "article" && i.image_blob && !promotion.test(i.title)).slice(0, limit);
}

/** The newest stories as image cards. */
function featuredCards(items: WireItem[]): Html {
  const cards = items.map((item) => {
    const inner = html`<img src="/img/${item.image_blob}" alt=""><span class="fsrc">${item.source_name}</span><h3><span>${item.title}</span></h3>`;
    return item.url ? html`<a class="fcard" href="${item.url}" ${newTabIf(item.url)}>${inner}</a>` : html`<div class="fcard">${inner}</div>`;
  });
  return html`<div class="feat" aria-label="Latest, featured">${cards}</div>`;
}

export function renderNews({ db, filters: asked, owner, open, now, look }: NewsPageOptions): string {
  // What the owner has read and starred is theirs: a visitor's list is not filtered by it, and the counts are totals.
  const filters: WireFilters = owner ? asked : { ...asked, unread: false, starred: false };
  // Copies of one address are fetched here so the other sources can be named; the clustering below folds them.
  const fetched = listWire(db, { ...filters, limit: 50 }, { copies: true, owner });
  // One story from several sources is one card: the first by date, the others named on it.
  const { items, alsoOn } = foldStories(fetched);
  const counts = sourceCounts(db)
    .filter((c) => owner || !ownerOnlySources.includes(c.source_id))
    .filter((c) => c.total > 0 || c.source_id === filters.source)
    .map((c) => (owner ? c : { ...c, unread: c.total }));
  const triageState = new Map<number, TriageState>();
  if (items.length) {
    for (const r of db.prepare(`SELECT subject_id, state FROM triage WHERE subject_kind = 'item' AND subject_id IN (${items.map(() => "?").join(",")})`).all(...items.map((i) => i.id)) as { subject_id: number; state: TriageState }[]) {
      triageState.set(r.subject_id, r.state);
    }
  }
  const totalUnread = counts.reduce((n, c) => n + (c.unread ?? 0), 0);
  const current = query(filters, {});
  const last = fetched[fetched.length - 1];
  // The front page leads with image cards; a filtered or paged view is the plain list.
  const plain = !filters.source && !filters.group && !filters.kind && !filters.q && !filters.unread && !filters.starred && !filters.before && !filters.platform && !filters.danger && !filters.topic;
  const featured = plain ? leadStories(items) : [];
  const listed = items.filter((i) => !featured.includes(i));
  // The fix line on a CVE or KEV item: the same facts as the CVE page's Fix panel, in one sentence.
  const fixes = items.some((i) => i.kind === "vulnerability" || i.kind === "kev") ? fixContext(db) : null;
  const fixLine = (item: WireItem): Html => {
    if (!fixes || (item.kind !== "vulnerability" && item.kind !== "kev")) return html``;
    const cve = item.kind === "kev" ? item.external_id : (signals(item).cves?.[0] ?? item.external_id);
    const row = getVuln(db, cve);
    if (row) {
      const fix = fixesFor(db, fixes, row);
      // NVD's untagged references are not "nothing published": often one of them is the vendor's bulletin.
      if (fix.empty && fix.untagged.count) {
        const lead = fix.untagged.lead;
        const whose = whoseWord(lead);
        return html`<p class="wi-fix"><b>Fix:</b> untagged references (${figure(fix.untagged.count)})${lead ? html` · ${whose}: <a href="${lead.url}" ${newTab}>${lead.host}</a>` : ""}${fix.exploits.length ? html` · Public exploits: ${fix.exploits.length}` : ""} <a href="/vulnerabilities/${row.cve_id}">Fix panel</a></p>`;
      }
      return html`<p class="wi-fix"><b>Fix:</b> ${fixSummary(fix)} <a href="/vulnerabilities/${row.cve_id}">Fix panel</a></p>`;
    }
    const kev = kevFor(db, cve);
    return kev?.requiredAction ? html`<p class="wi-fix"><b>Fix:</b> CISA: ${kev.requiredAction}${kev.dueDate ? html` (due ${kev.dueDate})` : ""}</p>` : html``;
  };

  // The newest item id when the page was drawn: the page is sorted by date, not id, so the highest
  // id on it is not the bound. Anything stored after this was not on screen when the button was.
  const newestId = (db.prepare("SELECT COALESCE(MAX(id), 0) AS n FROM items").get() as { n: number }).n;
  const rows = listed.map((item, index) => {
    // Acting on a card returns to that card, not to the top of a fifty-item page. Under "Unread
    // only" a card marked read leaves the list, so the way back is to the card after it.
    const neighbour = listed[index + 1] ?? listed[index - 1];
    const landing = filters.unread && !item.read && neighbour ? neighbour.id : item.id;
    const back = html`<input type="hidden" name="back" value="${current}#item-${landing}">`;
    return html`<li id="item-${item.id}" class="wi ${owner && item.read ? "read" : "unread"} ${item.kind}${item.image_blob ? " with-img" : ""}">
      ${item.image_blob ? html`<a class="wi-img" href="${item.url ?? `/img/${item.image_blob}`}" ${newTabIf(item.url)} tabindex="-1" aria-hidden="true"><img src="/img/${item.image_blob}" alt="" loading="lazy"></a>` : ""}
      <div class="wi-body">
      <div class="wi-head">
        <span class="wi-src">${item.source_name}</span>
        <time class="wi-time" datetime="${item.published_at ?? item.fetched_at}">${relativeTime(item.published_at ?? item.fetched_at, now)}</time>
      </div>
      <h3 class="wi-title">${item.url ? html`<a href="${item.url}" ${newTabIf(item.url)}>${item.title}</a>` : item.title}</h3>
      ${item.summary ? html`<p class="wi-sum">${item.summary}</p>` : ""}
      ${fixLine(item)}
      <div class="wi-foot">
        <div class="chips">${chips(item, owner, now.toISOString().slice(0, 10))}${(alsoOn.get(item.id) ?? []).map((d) => html`<a class="chip also" href="${d.url ?? "#"}" ${newTabIf(d.url)}>also on ${d.source_name}</a>`)}</div>
        ${owner
          ? html`<div class="acts">
              <form method="post" action="/items/${item.id}/${item.read ? "unread" : "read"}">${back}<button type="submit">${item.read ? "Mark unread" : "Mark read"}</button></form>
              <form method="post" action="/items/${item.id}/${item.starred ? "unstar" : "star"}">${back}<button type="submit">${item.starred ? "Unstar" : "Star"}</button></form>
              ${item.kind !== "article" ? triageButtons({ kind: "item", id: item.id }, triageState.get(item.id) ?? null, `${current}#item-${item.id}`, { compact: true }) : ""}
            </div>`
          : ""}
      </div>
      </div>
    </li>`;
  });

  const sourceList = counts.map(
    (c) => html`<li class="${filters.source === c.source_id ? "on" : ""}"><a href="${query(filters, { source: c.source_id, before: undefined })}">${c.name}</a><b>${owner ? html`<a href="${query(filters, { source: c.source_id, unread: true, before: undefined })}">${c.unread ?? 0}</a>` : c.total}</b></li>`,
  );

  // The desk box: the owner's queue at a glance.
  const tc = owner ? triageCounts(db) : null;
  const deskBox = owner
    ? html`<section class="box desk-box">
        <h2><a href="/triage">Owner's desk</a></h2>
        <ul class="kev-list">
          <li><a href="/triage">Triage</a><a class="when" href="/triage#affects">${(tc?.affects ?? 0) + (tc?.reviewing ?? 0)} open</a></li>
          <li><a href="/watchlist">Watchlist</a></li>
          <li><a href="/digest">Digest</a></li>
          <li><a href="/sources">Sources</a></li>
          <li><a href="/branding">Branding</a></li>
        </ul>
      </section>`
    : "";

  // In the KEV lately: the newest catalog entries, each linking to its CVE page when it has one.
  const kevRows = db
    .prepare("SELECT title, url, external_id, published_at, fetched_at, signals_json FROM items WHERE kind = 'kev' ORDER BY COALESCE(published_at, fetched_at) DESC, id DESC LIMIT 5")
    .all() as Pick<WireItem, "title" | "url" | "external_id" | "published_at" | "fetched_at" | "signals_json">[];
  const kevBox = kevRows.length
    ? html`<section class="box">
        <h2><a href="/?kind=kev">In the KEV lately</a></h2>
        <ul class="kev-list">
          ${kevRows.map((k) => {
            const due = signals(k).dueDate;
            const href = /^CVE-\d{4}-\d{4,}$/.test(k.external_id) ? `/vulnerabilities/${k.external_id}` : (k.url ?? "/vulnerabilities?kev=1");
            return html`<li><a href="${href}">${k.title}</a><span class="when">${relativeTime(k.published_at ?? k.fetched_at, now)}${due ? html` · due ${due}` : ""}</span></li>`;
          })}
        </ul>
        <p class="small"><a href="/vulnerabilities?kev=1">All of them, in the table</a></p>
      </section>`
    : "";

  // AI lately: the beat as its own section on the front page, unless this browser asked to leave it out.
  const aiRows = plain && !filters.hideAi ? listWire(db, { topic: "ai", limit: 6 }, { owner }) : [];
  const aiBox = aiRows.length
    ? html`<section class="box ai-box">
        <h2><a href="/?topic=ai">AI lately</a></h2>
        <ul class="kev-list">${aiRows.map((a) => html`<li><a href="${a.url ?? "/?topic=ai"}" ${newTabIf(a.url)}>${a.title}</a><span class="when">${a.source_name} · ${relativeTime(a.published_at ?? a.fetched_at, now)}</span></li>`)}</ul>
        <p class="small"><a href="/?topic=ai">Every AI story</a> · frontier and local models, the labs, the research, and AI's own security.</p>
      </section>`
    : "";

  const content = html`
    <div class="wire-top">
      <h1>News${filters.source ? html` <small>· ${counts.find((c) => c.source_id === filters.source)?.name ?? filters.source}</small>` : filters.topic === "ai" ? html` <small>· AI <a class="show-all" href="${query(filters, { topic: undefined, before: undefined })}">show all</a></small>` : filters.platform || filters.danger ? html` <small>· ${filters.platform ? platformChoiceName(filters.platform) : ""}${filters.platform && filters.danger ? ", " : ""}${filters.danger ? "the most dangerous" : ""} <a class="show-all" href="${query(filters, { platform: undefined, danger: false, before: undefined })}">show all</a></small>` : plain && look.brand?.text.newsSubtitle ? html` <small class="motto">${look.brand.text.newsSubtitle}</small>` : ""}</h1>
      ${saveSearchForm(db, query(filters, { before: undefined }), owner)}
      <form method="get" action="/" class="search" role="search">
        ${filters.source ? html`<input type="hidden" name="source" value="${filters.source}">` : ""}
        ${filters.group ? html`<input type="hidden" name="group" value="${filters.group}">` : ""}
        ${filters.kind ? html`<input type="hidden" name="kind" value="${filters.kind}">` : ""}
        ${filters.platform ? html`<input type="hidden" name="platform" value="${filters.platform}">` : ""}
        ${filters.danger ? html`<input type="hidden" name="danger" value="1">` : ""}
        <label class="visually-hidden" for="q">Search the news</label>
        <input type="search" id="q" name="q" value="${filters.q ?? ""}" placeholder="Search titles and summaries">
        <button type="submit">Search</button>
      </form>
    </div>
    ${staleNotice(db, now)}
    ${featured.length ? featuredCards(featured) : ""}
    <div class="cols wire">
      <section class="main">
        <div class="filters">
          <a class="${!filters.kind && !filters.group && !filters.topic ? "on" : ""}" href="${query(filters, { kind: undefined, group: undefined, topic: undefined, before: undefined })}">All</a>
          <a class="${filters.group === "news" ? "on" : ""}" href="${query(filters, { group: "news", kind: undefined, topic: undefined, before: undefined })}">News</a>
          <a class="${filters.topic === "ai" ? "on" : ""}" href="${query(filters, { topic: "ai", group: undefined, kind: undefined, before: undefined })}" title="Frontier and local models, the labs, the research, and the security of AI">AI</a>
          <a class="${filters.group === "vulnerabilities" && filters.kind === "article" ? "on" : ""}" href="${query(filters, { group: "vulnerabilities", kind: "article", topic: undefined, before: undefined })}">Vendor advisories</a>
          <a class="${filters.kind === "kev" ? "on" : ""}" href="${query(filters, { kind: "kev", group: undefined, topic: undefined, before: undefined })}">Known exploited</a>
          <a class="${filters.kind === "vulnerability" ? "on" : ""}" href="${query(filters, { kind: "vulnerability", group: undefined, topic: undefined, before: undefined })}">Notable CVEs</a>
          <a class="${filters.kind === "release" ? "on" : ""}" href="${query(filters, { kind: "release", group: undefined, topic: undefined, before: undefined })}">Releases</a>
          ${filters.topic !== "ai"
            ? html`<form method="post" action="/news/ai" class="inline ai-switch" title="${filters.hideAi ? "AI stories are hidden in this browser" : "Leave AI stories out of the News in this browser"}">
                <input type="hidden" name="back" value="${current}">
                <button type="submit" name="ai" value="${filters.hideAi ? "show" : "hide"}">${filters.hideAi ? "Show AI" : "Hide AI"}</button>
              </form>`
            : ""}
          ${owner ? html`<a class="${filters.unread ? "on" : ""}" href="${query(filters, { unread: !filters.unread, before: undefined })}">Unread only</a>` : ""}
          ${owner ? html`<a class="${filters.starred ? "on" : ""}" href="${query(filters, { starred: !filters.starred, before: undefined })}">Starred</a>` : ""}
          ${owner && items.length
            ? html`<form method="post" action="/wire/read-all" class="inline">
                <input type="hidden" name="upto" value="${newestId}"><input type="hidden" name="drawn" value="${now.toISOString()}">
                ${filters.source ? html`<input type="hidden" name="source" value="${filters.source}">` : ""}
                ${filters.group ? html`<input type="hidden" name="group" value="${filters.group}">` : ""}
                ${filters.kind ? html`<input type="hidden" name="kind" value="${filters.kind}">` : ""}
                ${filters.q ? html`<input type="hidden" name="q" value="${filters.q}">` : ""}
                ${filters.platform ? html`<input type="hidden" name="platform" value="${filters.platform}">` : ""}
                ${filters.danger ? html`<input type="hidden" name="danger" value="1">` : ""}
                ${filters.topic ? html`<input type="hidden" name="topic" value="${filters.topic}">` : ""}
                ${filters.hideAi ? html`<input type="hidden" name="ai" value="hide">` : ""}
                ${filters.starred ? html`<input type="hidden" name="starred" value="1">` : ""}
                ${filters.unread ? html`<input type="hidden" name="unread" value="1">` : ""}
                <input type="hidden" name="back" value="${current}">
                <button type="submit">Mark all read</button>
              </form>`
            : ""}
        </div>
        ${items.length === 0
          ? html`<div class="empty"><b>Nothing here yet.</b><p>${filters.before ? "Nothing older than this." : filters.starred && !filters.q && !filters.source && !filters.kind && !filters.group && !filters.topic ? "Nothing starred yet: the Star button on an item keeps it here." : filters.q || filters.source || filters.kind || filters.unread || filters.starred || filters.group || filters.topic ? "No items match these filters." : "The first fetch has not run. Sources are fetched on their schedule; the owner can fetch one now from the Sources page."}</p></div>`
          : html`<ul class="wire-list">${rows}</ul>`}
        ${fetched.length === 50 && last ? html`<p class="more"><a href="${query(filters, { before: last.id })}">Older</a></p>` : ""}
      </section>
      <aside class="side">
        ${kevBox}
        ${aiBox}
        <section class="box">
          <h2><a href="/sources">Sources</a> <span class="count">${owner ? html`<a href="${query(filters, { unread: true, before: undefined })}">${totalUnread} unread</a>` : html`${totalUnread} items`}</span></h2>
          <ul class="src-list">
            <li class="${!filters.source ? "on" : ""}"><a href="${query(filters, { source: undefined, before: undefined })}">All sources</a><b>${owner ? html`<a href="${query(filters, { source: undefined, unread: true, before: undefined })}">${totalUnread}</a>` : totalUnread}</b></li>
            ${sourceList}
          </ul>
        </section>
        ${deskBox}
      </aside>
    </div>`;

  const feedQuery = query(filters, { before: undefined, unread: false, starred: false });
  const feed = { href: feedQuery === "/" ? "/feed.xml" : `/feed.xml${feedQuery.slice(1)}`, title: "News" };
  return page({ title: "News", active: "wire", content, meta: owner ? html`${figure(totalUnread)} unread` : html``, owner, open, strip: registerStrip(db, now), look, feed, canonical: "/", noindex: current !== "/", description: "Security news, vendor advisories and the CVEs that matter, in one timeline, with what to do about each." });
}
