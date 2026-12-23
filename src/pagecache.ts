import type { Request } from "express";
import type { LookChoice } from "./look.ts";

/**
 * The pages that cost the most to draw — the vulnerability table and its CSV, the News, Today,
 * Search and Patch Tuesday — as a stranger sees them, kept in memory for a few minutes.
 *
 * Cloudflare keeps the same answers at its edge, but it cannot tell one look from another (a
 * cache key by cookie is not on the Free plan), so the edge rule passes every request carrying a
 * `bw_` cookie to this server. In December 2026 a scraper sent such a cookie with every request
 * and so reached the origin half a million times a day, each one a database query and a render.
 * Kept here by address and look, a repeat costs a map lookup whatever cookie came with it.
 * The owner is never served from here: their pages carry their own notes and controls.
 */

export interface CachedAnswer {
  type: string;
  body: string;
  headers: Record<string, string>;
}

export interface PageCache {
  get(key: string, at: number): CachedAnswer | undefined;
  set(key: string, answer: CachedAnswer, at: number): void;
  clear(): void;
  readonly size: number;
  readonly bytes: number;
}

/** As long as the edge keeps the same page, so neither copy is staler than the other. */
export const pageCacheMs = 5 * 60_000;
/** Enough for a few hundred filtered tables; the oldest go first past it. */
export const pageCacheBytes = 48 * 1024 * 1024;

export function createPageCache({ ttlMs = pageCacheMs, maxBytes = pageCacheBytes }: { ttlMs?: number; maxBytes?: number } = {}): PageCache {
  // A Map keeps insertion order, so re-inserting on a hit makes the first key the least recently used.
  const entries = new Map<string, { at: number; answer: CachedAnswer; bytes: number }>();
  let bytes = 0;
  const drop = (key: string): void => {
    const entry = entries.get(key);
    if (!entry) return;
    entries.delete(key);
    bytes -= entry.bytes;
  };
  return {
    get(key, at) {
      const entry = entries.get(key);
      if (!entry) return undefined;
      if (at - entry.at >= ttlMs || at < entry.at) {
        drop(key);
        return undefined;
      }
      entries.delete(key);
      entries.set(key, entry);
      return entry.answer;
    },
    set(key, answer, at) {
      const size = Buffer.byteLength(answer.body) + key.length;
      // One answer may not push out most of the others.
      if (size > maxBytes / 4) return;
      drop(key);
      entries.set(key, { at, answer, bytes: size });
      bytes += size;
      for (const oldest of entries.keys()) {
        if (bytes <= maxBytes) break;
        drop(oldest);
      }
    },
    clear() {
      entries.clear();
      bytes = 0;
    },
    get size() {
      return entries.size;
    },
    get bytes() {
      return bytes;
    },
  };
}

const tablePath = /^\/vulnerabilities$/i;
const csvPath = /^\/vulnerabilities\.csv$/i;
const newsPath = /^\/$/;
const otherPaths = /^\/(today|search|vulnerabilities\/microsoft)$/i;

/**
 * The key for a cacheable request, or null. Only GET and HEAD of the pages above qualify; the CSV
 * reads no look, so every look shares it, and the News reads the browser's choice about AI stories. The query is kept as sent: two spellings of one filter
 * are two entries, which costs memory and never a wrong answer.
 */
export function pageCacheKey(req: Pick<Request, "method" | "path" | "originalUrl">, look: LookChoice, hideAi = false): string | null {
  if (req.method !== "GET" && req.method !== "HEAD") return null;
  const at = req.originalUrl.indexOf("?");
  const query = at < 0 ? "" : req.originalUrl.slice(at);
  if (csvPath.test(req.path)) return `csv ${query}`;
  if (tablePath.test(req.path)) return `table ${look.look} ${look.scheme} ${query}`;
  if (newsPath.test(req.path)) return `news ${hideAi ? "no-ai" : "ai"} ${look.look} ${look.scheme} ${query}`;
  if (otherPaths.test(req.path)) return `${req.path.toLowerCase()} ${look.look} ${look.scheme} ${query}`;
  return null;
}
