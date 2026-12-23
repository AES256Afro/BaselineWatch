import type { DatabaseSync } from "node:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createPageCache, pageCacheKey } from "../src/pagecache.ts";
import { cookieFrom, formPost, startTestApp, type TestApp } from "./helpers.ts";

const look = { look: "console", scheme: "system" } as const;
const answer = (body: string) => ({ type: "html", body, headers: {} });

describe("the page cache", () => {
  it("keeps an answer for its time and no longer", () => {
    const cache = createPageCache({ ttlMs: 1000 });
    cache.set("a", answer("one"), 0);
    expect(cache.get("a", 999)?.body).toBe("one");
    expect(cache.get("a", 1000)).toBeUndefined();
    expect(cache.size).toBe(0);
    cache.set("b", answer("two"), 5000);
    // A clock that went back is no reason to trust an entry from its future.
    expect(cache.get("b", 4000)).toBeUndefined();
  });

  it("lets the least recently used go first past its size, and refuses one answer too big to share", () => {
    // Each entry is its body and its one-letter key: five bytes, against twenty-two.
    const cache = createPageCache({ ttlMs: 60_000, maxBytes: 22 });
    for (const key of ["a", "b", "c", "d"]) cache.set(key, answer("xxxx"), 0);
    expect(cache.get("a", 1)).toBeDefined();
    cache.set("e", answer("xxxx"), 0);
    expect(cache.get("b", 1)).toBeUndefined();
    expect(cache.get("a", 1)).toBeDefined();
    expect(cache.bytes).toBeLessThanOrEqual(22);
    cache.set("f", answer("xxxxx"), 0);
    expect(cache.get("f", 1)).toBeUndefined();
  });

  it("keys a page by look and query, the CSV by query alone, and nothing it does not hold", () => {
    const get = (url: string, method = "GET") => ({ method, path: url.split("?")[0] ?? url, originalUrl: url });
    expect(pageCacheKey(get("/vulnerabilities?kev=1"), look)).toBe("table console system ?kev=1");
    expect(pageCacheKey(get("/Vulnerabilities"), { look: "register", scheme: "dark" })).toBe("table register dark ");
    expect(pageCacheKey(get("/vulnerabilities.csv?kev=1"), { look: "register", scheme: "dark" })).toBe(pageCacheKey(get("/vulnerabilities.csv?kev=1"), look));
    expect(pageCacheKey(get("/vulnerabilities", "HEAD"), look)).not.toBeNull();
    expect(pageCacheKey(get("/vulnerabilities", "POST"), look)).toBeNull();
    expect(pageCacheKey(get("/vulnerabilities/CVE-2026-1"), look)).toBeNull();
    expect(pageCacheKey(get("/standards"), look)).toBeNull();
    expect(pageCacheKey(get("/search?q=x"), look)).toBe("/search console system ?q=x");
    expect(pageCacheKey(get("/"), look, true)).not.toBe(pageCacheKey(get("/"), look));
  });
});

describe("the vulnerability table behind a cookie", () => {
  let clock = new Date("2026-12-21T06:00:00Z");
  let app: TestApp;
  let owner: string;
  const addVuln = (db: DatabaseSync, cveId: string): void => {
    const at = clock.toISOString();
    db.prepare("INSERT INTO vulns (cve_id, last_modified_at, first_seen_at, last_seen_at, published_at, description) VALUES (?, ?, ?, ?, ?, ?)").run(cveId, at, at, at, at, `${cveId} in a widget`);
  };
  const read = async (path: string, cookie?: string): Promise<string> => (await fetch(`${app.base}${path}`, cookie ? { headers: { cookie } } : {})).text();

  beforeAll(async () => {
    app = await startTestApp({ env: { BW_ADMIN_PASSWORD: "hunter2hunter2", BW_PUBLIC_READ: "true" }, now: () => clock });
    owner = cookieFrom(await formPost(app.base, "/login", { password: "hunter2hunter2", next: "/" }));
    addVuln(app.db, "CVE-2026-91001");
  });
  afterAll(async () => {
    await app.close();
  });

  it("answers a stranger's repeat from memory, whatever bw_ cookie it sends, for five minutes", async () => {
    const fake = "bw_session=forged; bw_look=console";
    expect(await read("/vulnerabilities?q=widget", fake)).toContain("CVE-2026-91001");
    addVuln(app.db, "CVE-2026-91002");
    expect(await read("/vulnerabilities?q=widget", fake)).not.toContain("CVE-2026-91002");
    expect(await read("/vulnerabilities?q=widget", "bw_look=console")).not.toContain("CVE-2026-91002");
    expect(await read("/vulnerabilities.csv?q=widget")).toContain("CVE-2026-91002");
    expect(await read("/vulnerabilities.csv?q=widget", "bw_look=register")).toContain("CVE-2026-91002");
    clock = new Date(clock.getTime() + 5 * 60_000);
    expect(await read("/vulnerabilities?q=widget", fake)).toContain("CVE-2026-91002");
  });

  it("draws another look as its own page rather than handing over the cached one", async () => {
    const paper = await read("/vulnerabilities?q=widget", "bw_look=register");
    const console = await read("/vulnerabilities?q=widget", "bw_look=console");
    expect(paper).toContain('data-look="register"');
    expect(console).toContain('data-look="console"');
  });

  it("never answers the owner from it, nor keeps the owner's page for anyone else", async () => {
    await read("/vulnerabilities?q=gadget");
    addVuln(app.db, "CVE-2026-91003");
    const own = await read("/vulnerabilities?q=widget", owner);
    expect(own).toContain("CVE-2026-91003");
    expect(own).toContain("Sign out");
    expect(await read("/vulnerabilities?q=widget")).not.toContain("Sign out");
    const csv = await fetch(`${app.base}/vulnerabilities.csv?q=widget`, { headers: { cookie: owner } });
    expect(csv.headers.get("content-disposition")).toContain("baselinewatch-cves-2026-12-21.csv");
  });

  it("keeps the CSV's download name and no-store on a cached answer", async () => {
    await read("/vulnerabilities.csv?kev=1");
    const again = await fetch(`${app.base}/vulnerabilities.csv?kev=1`, { headers: { cookie: "bw_look=register" } });
    expect(again.headers.get("content-disposition")).toContain("baselinewatch-cves-");
    expect(again.headers.get("cache-control")).toBe("no-store");
    expect(again.headers.get("content-type")).toContain("text/csv");
  });
});
