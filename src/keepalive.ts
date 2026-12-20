import type { Server } from "node:http";

/**
 * cloudflared keeps an idle connection to the origin open for 90 s and reuses it. Node's own
 * default closes an idle connection after 5 s, so cloudflared kept sending requests down sockets
 * the app had just closed, and each one came back to the visitor as "Unable to reach the origin
 * service ... EOF": about 17,500 in 30 hours on cybercard.net and baselinewatch.org
 * (2026-12-19/20). The side that times out first must be the proxy, so the app waits longer.
 */
export const proxyIdleMs = 90_000;
export const keepAliveTimeoutMs = proxyIdleMs + 5_000;
// Node checks the header deadline against the same idle socket, so it has to outlast the
// keep-alive window or a reused connection is cut off while it waits for its next request.
export const headersTimeoutMs = keepAliveTimeoutMs + 1_000;

export function outlastProxyKeepAlive(server: Server): Server {
  server.keepAliveTimeout = keepAliveTimeoutMs;
  server.headersTimeout = headersTimeoutMs;
  return server;
}
