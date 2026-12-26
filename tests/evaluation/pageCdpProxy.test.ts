import { createServer } from "node:http";
import { type AddressInfo, connect } from "node:net";

import { afterEach, expect, it } from "vitest";

import { startPageCdpProxy } from "../../scripts/fixtures/page-cdp-proxy.mjs";

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function fakeDevTools(): Promise<{
  readonly endpoint: string;
  readonly paths: string[];
}> {
  const paths: string[] = [];
  const server = createServer();
  server.on("upgrade", (request, socket) => {
    paths.push(request.url ?? "");
    socket.destroy();
  });
  server.on("request", (request, response) => {
    paths.push(request.url ?? "");
    const port = (server.address() as AddressInfo).port;
    const page = {
      type: "page",
      webSocketDebuggerUrl: `ws://127.0.0.1:${String(port)}/devtools/page/ABC123`,
    };
    const body =
      request.url === "/json/list"
        ? [page]
        : request.url === "/json/version"
          ? {
              Browser: "Fixture",
              webSocketDebuggerUrl: `ws://127.0.0.1:${String(port)}/devtools/browser/XYZ`,
            }
          : undefined;
    if (body === undefined) {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(JSON.stringify(body));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanups.push(
    () =>
      new Promise<void>((resolve, reject) =>
        server.close((error) =>
          error === undefined ? resolve() : reject(error),
        ),
      ),
  );
  const port = (server.address() as AddressInfo).port;
  return { endpoint: `http://127.0.0.1:${String(port)}`, paths };
}

it("forwards only the discovery routes to the verifier's DevTools endpoint", async () => {
  const upstream = await fakeDevTools();
  const proxy = await startPageCdpProxy(upstream.endpoint);
  cleanups.push(() => proxy.close());

  const version = (await (
    await fetch(`${proxy.endpoint}/json/version`)
  ).json()) as { webSocketDebuggerUrl: string };
  expect(version.webSocketDebuggerUrl).toBe(
    `${proxy.endpoint.replace(/^http/u, "ws")}/devtools/page/ABC123`,
  );
  expect(
    await Promise.all(
      ["/json/list?x=1", "/json/protocol", "//example.com/json/list"].map(
        async (path) => (await fetch(`${proxy.endpoint}${path}`)).status,
      ),
    ),
  ).toEqual([404, 404, 404]);
  expect(upstream.paths).toEqual(["/json/version", "/json/list"]);
});

it.each([
  "http://example.com:9222",
  "http://localhost:9222",
  "http://10.0.0.1:9222",
  "https://127.0.0.1:9222",
  "http://127.0.0.1",
  "http://127.0.0.1:9222/json",
  "http://user@127.0.0.1:9222",
  "http://127.0.0.1:9222/?target=x",
  "http://127.1:9222",
  "http://0x7f000001:9222",
  "http://2130706433:9222",
  "http://0177.0.0.1:9222",
  "http://127.0.0.1.:9222",
  "http://%31%32%37.0.0.1:9222",
  "HTTP://127.0.0.1:9222",
  "http:/127.0.0.1:9222",
  "http://127.0.0.1:09222",
  "http://127.0.0.1:92\t22",
  "http://127.0.0.1:9222?",
  "http://127.0.0.1:9222#",
  "http://@127.0.0.1:9222",
  "http://127.0.0.1:9222/..",
  "http://127.0.0.1%00:9222",
  "file://127.0.0.1:9222",
])("refuses an upstream other than loopback DevTools: %s", async (endpoint) => {
  await expect(startPageCdpProxy(endpoint)).rejects.toThrow(
    "Page CDP proxy upstream must be http://127.0.0.1:<port>",
  );
});

const upgrade = (endpoint: string, path: string): Promise<void> =>
  new Promise((resolve) => {
    const socket = connect(Number(new URL(endpoint).port), "127.0.0.1");
    const done = (): void => {
      socket.destroy();
      resolve();
    };
    socket.setTimeout(500, done);
    socket.on("error", done);
    socket.on("close", done);
    socket.write(
      `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    );
  });

it("forwards a page socket only for a plain page id, never a dot segment", async () => {
  const upstream = await fakeDevTools();
  const proxy = await startPageCdpProxy(upstream.endpoint);
  cleanups.push(() => proxy.close());
  for (const path of [
    "/devtools/page/..",
    "/devtools/page/.",
    "/devtools/page/.bash_history",
    "/devtools/page/a.b",
    "/devtools/page/%2e%2e",
    "/devtools/page/ABC123/..",
    "/devtools/browser/XYZ",
    "/devtools/page/ABC123",
  ])
    await upgrade(proxy.endpoint, path);
  await new Promise((resolve) => setTimeout(resolve, 100));
  expect(upstream.paths).toEqual(["/devtools/page/ABC123"]);
});
