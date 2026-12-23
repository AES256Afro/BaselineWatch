import type { DatabaseSync } from "node:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { leadStories } from "../src/pages/wire.ts";
import { registerStrip } from "../src/pages/layout.ts";
import { vulnStats } from "../src/vulns.ts";
import { countStories, frontPage, listWire, markAllRead } from "../src/wire.ts";
import { cookieFrom, formPost, startTestApp, type TestApp } from "./helpers.ts";

/** What a visitor is shown (2026-12-23): the front page's CVE rule, the lead stories, the ribbon, the menus and the sitemap. */
let clock = new Date("2026-12-23T18:00:00Z");
const at = "2026-12-23T12:00:00.000Z";
let app: TestApp;
let db: DatabaseSync;
let owner: string;

function cve(id: string, extra: { kev?: number; watch?: number; epss?: number; ssvc?: string } = {}): void {
  db.prepare("INSERT INTO vulns (cve_id, last_modified_at, first_seen_at, last_seen_at, published_at, description, cvss_score, kev, watch_hit, epss, ssvc_json) VALUES (?, ?, ?, ?, ?, 'A flaw', 9.8, ?, ?, ?, ?)")
    .run(id, at, at, at, at, extra.kev ?? 0, extra.watch ?? 0, extra.epss ?? null, extra.ssvc ?? null);
  db.prepare("INSERT INTO items (source_id, kind, external_id, title, summary, published_at, fetched_at) VALUES ('nvd-cves', 'vulnerability', ?, ?, 'A flaw', ?, ?)").run(id, `${id} flaw`, at, at);
}

function release(source: string, key: string, label: string, day: string, changes: number): void {
  const snapshot = db.prepare("INSERT INTO snapshots (source_id, document_key, sha256, bytes, blob_path, fetched_at) VALUES (?, ?, ?, 1, 'p', ?)").run(source, key, `${source}${key}${label}`, day);
  const doc = db.prepare("INSERT INTO documents (source_id, document_key, snapshot_id, version_label, title, published_at, parsed_at, requirement_count) VALUES (?, ?, ?, ?, ?, ?, ?, 1)").run(source, key, Number(snapshot.lastInsertRowid), label, label, day, day);
  for (let i = 0; i < changes; i += 1) {
    db.prepare("INSERT INTO changes (source_id, document_key, to_document_id, ref, kind, computed_at) VALUES (?, ?, ?, ?, 'added', ?)").run(source, key, Number(doc.lastInsertRowid), `r-${i}`, day);
  }
}

const read = async (path: string, cookie?: string): Promise<string> => (await fetch(`${app.base}${path}`, cookie ? { headers: { cookie } } : {})).text();

beforeAll(async () => {
  app = await startTestApp({ env: { BW_ADMIN_PASSWORD: "hunter2hunter2", BW_PUBLIC_READ: "true" }, now: () => clock });
  db = app.db;
  owner = cookieFrom(await formPost(app.base, "/login", { password: "hunter2hunter2", next: "/" }));
  cve("CVE-2026-80001");
  cve("CVE-2026-80002", { kev: 1 });
  cve("CVE-2026-80003", { epss: 0.7 });
  cve("CVE-2026-80004", { ssvc: '{"exploitation":"active"}' });
  cve("CVE-2026-80005", { watch: 1 });
  release("nist-sp-800-53", "catalog", "Release 9.9", "2026-12-01T00:00:00Z", 2);
  release("nist-sp-800-171", "catalog", "Quiet 1", "2026-12-20T00:00:00Z", 0);
  release("canary-ads", "list", "Canary 1", "2026-12-23T00:00:00Z", 3);
});
afterAll(async () => {
  await app.close();
});

describe("the front page's CVE rule", () => {
  const ids = (owned: boolean, filters = {}) => listWire(db, frontPage(filters), { owner: owned }).map((i) => i.external_id).sort();

  it("keeps the exploited and the likely, and the watched for the owner alone", () => {
    expect(ids(false)).toEqual(["CVE-2026-80002", "CVE-2026-80003", "CVE-2026-80004"]);
    expect(ids(true)).toEqual(["CVE-2026-80002", "CVE-2026-80003", "CVE-2026-80004", "CVE-2026-80005"]);
  });

  it("steps aside for any filter or search, so nothing is out of reach", () => {
    expect(ids(false, { kind: "vulnerability" })).toHaveLength(5);
    expect(ids(false, { q: "80001" })).toEqual(["CVE-2026-80001"]);
    expect(ids(true, { unread: true })).toHaveLength(5);
    expect(countStories(db, frontPage({}), { owner: true }).total).toBe(4);
  });

  it("does not mark read a CVE the page did not show", () => {
    db.exec("SAVEPOINT t");
    markAllRead(db, frontPage({}));
    const unread = (db.prepare("SELECT external_id FROM items WHERE read = 0").all() as { external_id: string }[]).map((r) => r.external_id);
    db.exec("ROLLBACK TO t; RELEASE t");
    expect(unread).toEqual(["CVE-2026-80001"]);
  });

  it("holds on the page and its feed", async () => {
    for (const path of ["/", "/feed.xml"]) {
      const text = await read(path);
      expect(text, path).toContain("CVE-2026-80002");
      expect(text, path).not.toContain("CVE-2026-80001");
    }
    expect(await read("/?kind=vulnerability")).toContain("CVE-2026-80001");
  });
});

describe("the lead stories", () => {
  const story = (title: string, image_blob: string | null = "x", kind: "article" | "kev" = "article") => ({ title, image_blob, kind });
  it("are articles with an image that report rather than sell", () => {
    const told = [story("Webinar platform breached: 2 million accounts"), story("Sponsored attackers hit telecoms"), story("A flaw in Exchange")];
    const sold = [story("[VIRTUAL EVENT] Know Your Attack Surface"), story("Webinar: Zero trust in practice"), story("[Webinar] Identity"), story("Sponsored: Why XDR")];
    expect(leadStories([...sold, story("No picture", null), story("KEV", "x", "kev"), ...told])).toEqual(told);
  });
});

describe("the ribbon", () => {
  it("names only a standard's release in which something changed", () => {
    const strip = registerStrip(db, clock).value;
    expect(strip).toContain("Release 9.9: 2 changed");
    expect(strip).not.toContain("Canary 1");
    expect(strip).not.toContain("Quiet 1");
  });
});

describe("a visitor's menus and pages", () => {
  const hidden = ["/fleet", "/triage", "/digest", "/branding", "/scan/network", "/scan/history", "/scan/devices", "/watchlist", "/saved", "/visitors"];
  it("leave out what only the owner can use, and the owner has all of it", async () => {
    const mast = (text: string) => text.slice(text.indexOf('<header class="mast">'), text.indexOf("</header>"));
    const theirs = mast(await read("/today"));
    const own = mast(await read("/today", owner));
    for (const path of hidden) {
      expect(theirs, path).not.toContain(`href="${path}"`);
      expect(own, path).toContain(`href="${path}"`);
    }
    for (const path of ["/scan", "/scan/domain", "/scan/traces", "/scan/guide", "/sources", "/appearance"]) expect(theirs, path).toContain(`href="${path}"`);
  });

  it("ask for the owner's sign-in where there is nothing for a stranger, and link to none of them", async () => {
    const gated = ["/triage", "/digest", "/branding", "/scan/network", "/scan/history"];
    for (const path of gated) {
      expect((await fetch(`${app.base}${path}`)).status, path).toBe(403);
      expect((await fetch(`${app.base}${path}`, { headers: { cookie: owner } })).status, path).toBe(200);
    }
    expect((await fetch(`${app.base}/fleet`)).status).toBe(200);
    for (const page of ["/", "/today", "/register", "/atlas", "/guide", "/scan", "/vulnerabilities/CVE-2026-80002"]) {
      const text = await read(page);
      for (const path of gated) expect(text, `${page} links to ${path}`).not.toMatch(new RegExp(`href="${path}["#?]`));
    }
  });

  it("find no blocklist in the sitemap", async () => {
    const sitemap = await read("/sitemap.xml");
    expect(sitemap).toContain("/standards/nist-sp-800-53<");
    expect(sitemap).not.toMatch(/\/standards\/(canary|adfection)-/);
  });
});

describe("what is kept in memory", () => {
  it("answers a visitor's repeat of the News, apart from one who hides AI, and never the owner's", async () => {
    clock = new Date(clock.getTime() + 10 * 60_000);
    await read("/");
    db.prepare("INSERT INTO items (source_id, kind, external_id, title, published_at, fetched_at) VALUES ('cisa-kev', 'kev', 'CVE-2026-80009', 'Fresh entry', ?, ?)").run(at, at);
    expect(await read("/")).not.toContain("Fresh entry");
    expect(await read("/", "bw_ai=hide")).toContain("Fresh entry");
    expect(await read("/", owner)).toContain("Fresh entry");
    clock = new Date(clock.getTime() + 5 * 60_000);
    expect(await read("/")).toContain("Fresh entry");
  });

  it("counts the window again once a change arrives", () => {
    const since = "2026-12-22T18:00:00.000Z";
    const before = vulnStats(db, since).changedSince;
    db.prepare("INSERT INTO vuln_changes (cve_id, observed_at, field) VALUES ('CVE-2026-80001', ?, 'cvss')").run(at);
    expect(vulnStats(db, since).changedSince).toBe(before + 1);
  });
});
