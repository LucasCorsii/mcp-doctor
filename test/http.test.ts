import type { IncomingMessage, ServerResponse } from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { describe, expect, test } from "vitest";
import { runScan } from "../src/scan.js";
import { buildServer, startHttpServer, type ServerSpec } from "./helpers.js";

/**
 * Modo --url exercitado de verdade: servidor Streamable HTTP da própria SDK
 * escutando em 127.0.0.1 (porta efêmera). Sem mocks de fetch — o transporte
 * real é observado pela sessão.
 */

const miniSpec: ServerSpec = {
  name: "http-demo",
  tools: [
    {
      name: "echo",
      description: "Repete a mensagem recebida",
      inputSchema: { type: "object", properties: { message: { type: "string" } }, required: ["message"] },
    },
  ],
};

async function drain(req: IncomingMessage): Promise<void> {
  for await (const _chunk of req) {
    // consome o corpo para a resposta não correr atrás de um envio pendente
  }
}

/** Servidor MCP Streamable HTTP stateless (sem sessão) na rota /mcp. */
async function mcpHandler(spec: ServerSpec): Promise<(req: IncomingMessage, res: ServerResponse) => Promise<void>> {
  return async (req, res) => {
    if (req.url !== "/mcp") {
      await drain(req);
      res.writeHead(404).end();
      return;
    }
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    const server = buildServer(spec);
    await server.connect(transport);
    res.on("close", () => {
      void transport.close();
      void server.close();
    });
    await transport.handleRequest(req, res);
  };
}

const byId = (report: Awaited<ReturnType<typeof runScan>>) =>
  Object.fromEntries(report.criteria.map((entry) => [entry.id, entry]));

describe("modo --url sobre HTTP real (127.0.0.1)", () => {
  test("servidor aberto em http local: audita, auth vira warning tolerado", async () => {
    const http = await startHttpServer(await mcpHandler(miniSpec));
    try {
      const report = await runScan({ kind: "url", label: http.url, url: http.url }, { timeoutMs: 5_000 });
      expect(report.target.kind).toBe("url");
      expect(report.server.name).toBe("http-demo");
      expect(report.counts.tools).toBe(1);
      const criteria = byId(report);
      expect(criteria["handshake"]?.status).toBe("ok");
      expect(criteria["auth"]?.findings.some((f) => f.id === "auth.open-local")).toBe(true);
      expect(criteria["auth"]?.status).toBe("attention");
      expect(criteria["auth"]?.points).toBe(8);
      expect(criteria["hygiene"]?.status).toBe("ok");
      expect(criteria["hygiene"]?.points).toBe(15);
      expect(report.score).toBe(93);
      expect(report.verdict).toBe("atenção");
      expect(http.requests.some((r) => r.method === "POST" && r.url === "/mcp")).toBe(true);
    } finally {
      await http.close();
    }
  });

  test("401 + metadata OAuth descoberta por well-known → OAuth 2.1 anunciado", async () => {
    const http = await startHttpServer(async (req, res) => {
      await drain(req);
      if (req.url === "/.well-known/oauth-protected-resource") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ authorization_servers: ["https://auth.example"], scopes_supported: ["mcp:tools"] }));
        return;
      }
      if (req.url?.startsWith("/.well-known/")) {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "Unauthorized" } }));
    });
    try {
      const report = await runScan({ kind: "url", label: http.url, url: http.url }, { timeoutMs: 5_000 });
      const criteria = byId(report);
      expect(criteria["handshake"]?.status).toBe("not-audited");
      expect(report.notes.join(" ")).toContain("401");
      expect(criteria["auth"]?.status).toBe("ok");
      expect(criteria["auth"]?.points).toBe(15);
      expect(criteria["auth"]?.findings.some((f) => f.id === "auth.oauth")).toBe(true);
      expect(criteria["auth"]?.notes.join(" ")).toContain(".well-known/oauth-protected-resource");
      expect(report.score).toBe(15);
      expect(report.verdict).toBe("atenção");
      expect(http.requests.some((r) => r.method === "GET" && r.url === "/.well-known/oauth-protected-resource")).toBe(true);
    } finally {
      await http.close();
    }
  });

  test("401 com resource_metadata no header dispensa descoberta", async () => {
    const http = await startHttpServer(async (req, res) => {
      await drain(req);
      res.writeHead(401, {
        "www-authenticate": 'Bearer error="invalid_token", resource_metadata="https://auth.example/.well-known/oauth-protected-resource"',
      });
      res.end();
    });
    try {
      const report = await runScan({ kind: "url", label: http.url, url: http.url }, { timeoutMs: 5_000 });
      const auth = byId(report)["auth"];
      expect(auth?.status).toBe("ok");
      expect(auth?.notes.join(" ")).toContain("WWW-Authenticate");
      expect(http.requests.every((r) => !r.url.startsWith("/.well-known/"))).toBe(true);
    } finally {
      await http.close();
    }
  });

  test("401 sem qualquer indicação de OAuth → warning de auth opaca", async () => {
    const http = await startHttpServer(async (req, res) => {
      await drain(req);
      if (req.url?.startsWith("/.well-known/")) {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(401).end();
    });
    try {
      const report = await runScan({ kind: "url", label: http.url, url: http.url }, { timeoutMs: 5_000 });
      const auth = byId(report)["auth"];
      expect(auth?.status).toBe("attention");
      expect(auth?.findings.some((f) => f.id === "auth.opaque")).toBe(true);
      expect(auth?.points).toBe(8);
      expect(report.score).toBe(8);
    } finally {
      await http.close();
    }
  });
});
