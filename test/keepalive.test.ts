import { createServer, request, Agent, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { headersTimeoutMs, keepAliveTimeoutMs, outlastProxyKeepAlive, proxyIdleMs } from "../src/keepalive.ts";

let server: Server | null = null;
afterEach(async () => {
  await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
  server = null;
});

function get(port: number, agent: Agent): Promise<{ status: number; socket: unknown }> {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path: "/", agent }, (res) => {
      res.resume();
      res.on("end", () => resolve({ status: res.statusCode ?? 0, socket: req.socket }));
    });
    req.on("error", reject);
    req.end();
  });
}

describe("keep-alive behind cloudflared", () => {
  it("keeps an idle connection open longer than the proxy does", () => {
    expect(keepAliveTimeoutMs).toBeGreaterThan(proxyIdleMs);
    expect(headersTimeoutMs).toBeGreaterThan(keepAliveTimeoutMs);
    const s = outlastProxyKeepAlive(createServer());
    expect(s.keepAliveTimeout).toBe(keepAliveTimeoutMs);
    expect(s.headersTimeout).toBe(headersTimeoutMs);
  });

  it("answers on the same connection after Node's default idle limit (5 s plus a 1 s buffer)", async () => {
    server = outlastProxyKeepAlive(createServer((_req, res) => res.end("ok")));
    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const agent = new Agent({ keepAlive: true, maxSockets: 1 });
    try {
      const first = await get(port, agent);
      await new Promise((resolve) => setTimeout(resolve, 7_500));
      const second = await get(port, agent);
      expect([first.status, second.status]).toEqual([200, 200]);
      expect(second.socket).toBe(first.socket);
    } finally {
      agent.destroy();
    }
  }, 20_000);
});
