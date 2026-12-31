import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server as McpServer } from "@modelcontextprotocol/sdk/server/index.js";
import {
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  type ListPromptsResult,
  type ListResourcesResult,
  type ListToolsResult,
  type Prompt,
  type Resource,
  type ServerCapabilities,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { McpSession, type SessionFactory } from "../src/mcp/client.js";
import type { AuditSnapshot, ListResult, ResourceDescriptor, ToolDescriptor } from "../src/types.js";

type ListRequest = { params?: { cursor?: string } };
type Handler<R> = (request: ListRequest) => R | Promise<R>;

/** Servidor MCP sintético de baixo nível — controle total sobre as listagens. */
export interface ServerSpec {
  name: string;
  version?: string;
  tools?: unknown[];
  resources?: unknown[];
  prompts?: unknown[];
  /** Sobrescreve a listagem estática (paginação, timeout, resposta inválida…). */
  listTools?: Handler<ListToolsResult>;
  listResources?: Handler<ListResourcesResult>;
  listPrompts?: Handler<ListPromptsResult>;
}

export function buildServer(spec: ServerSpec): McpServer {
  const capabilities: Record<string, unknown> = {};
  if (spec.tools !== undefined || spec.listTools !== undefined) capabilities["tools"] = {};
  if (spec.resources !== undefined || spec.listResources !== undefined) capabilities["resources"] = {};
  if (spec.prompts !== undefined || spec.listPrompts !== undefined) capabilities["prompts"] = {};
  const server = new McpServer(
    { name: spec.name, version: spec.version ?? "1.0.0" },
    { capabilities: capabilities as unknown as ServerCapabilities }
  );
  if (spec.listTools !== undefined || spec.tools !== undefined) {
    const staticTools = spec.tools as unknown as Tool[];
    server.setRequestHandler(ListToolsRequestSchema, async (request) =>
      spec.listTools !== undefined ? spec.listTools(request) : { tools: staticTools }
    );
  }
  if (spec.listResources !== undefined || spec.resources !== undefined) {
    const staticResources = spec.resources as unknown as Resource[];
    server.setRequestHandler(ListResourcesRequestSchema, async (request) =>
      spec.listResources !== undefined ? spec.listResources(request) : { resources: staticResources }
    );
  }
  if (spec.listPrompts !== undefined || spec.prompts !== undefined) {
    const staticPrompts = spec.prompts as unknown as Prompt[];
    server.setRequestHandler(ListPromptsRequestSchema, async (request) =>
      spec.listPrompts !== undefined ? spec.listPrompts(request) : { prompts: staticPrompts }
    );
  }
  return server;
}

/** Sessão in-memory (InMemoryTransport da SDK) para testes de ponta a ponta. */
export function inMemorySessionFactory(spec: ServerSpec, timeoutMs = 5_000): SessionFactory {
  return async () => {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const server = buildServer(spec);
    await server.connect(serverTransport);
    const client = new Client({ name: "mcp-doctor-test", version: "0.0.0" }, { capabilities: {} });
    return new McpSession({
      kind: "stdio",
      client,
      transport: clientTransport,
      timeoutMs,
      afterClose: () => server.close(),
    });
  };
}

/** Sessão in-memory exposta diretamente, para assertions no nível da sessão. */
export async function inMemorySession(spec: ServerSpec, timeoutMs = 5_000): Promise<McpSession> {
  const session = await inMemorySessionFactory(spec, timeoutMs)(
    { kind: "stdio", label: "in-memory (teste)" },
    { timeoutMs }
  );
  return session as McpSession;
}

export const inMemoryTarget = { kind: "stdio" as const, label: "in-memory (teste)" };

/* ------------------------------ HTTP real ------------------------------ */

export interface HttpTestServer {
  url: string;
  close(): Promise<void>;
  requests: { method: string; url: string }[];
}

/** Servidor HTTP real em 127.0.0.1 (porta efêmera) — sem rede externa. */
export async function startHttpServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>
): Promise<HttpTestServer> {
  const requests: HttpTestServer["requests"] = [];
  const server: Server = createServer((req, res) => {
    requests.push({ method: req.method ?? "?", url: req.url ?? "?" });
    void Promise.resolve(handler(req, res)).catch(() => res.writeHead(500).end());
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/* ------------------------------ snapshots ------------------------------ */

export function okList<T>(items: T[], ms = 5): ListResult<T> {
  return { status: "ok", ms, items, pages: 1 };
}

export function unsupportedList<T>(items: T[] = [], ms = 2): ListResult<T> {
  return { status: "unsupported", ms, items, pages: 0 };
}

export function baseSnapshot(overrides: Partial<AuditSnapshot> = {}): AuditSnapshot {
  return {
    targetKind: "stdio",
    targetLabel: "node server.js",
    handshake: {
      ok: true,
      ms: 10,
      protocolVersion: "2025-06-18",
      serverName: "demo",
      serverVersion: "1.0.0",
      capabilities: { tools: {} },
    },
    tools: okList([]),
    resources: unsupportedList(),
    prompts: unsupportedList(),
    close: { ok: true, ms: 2 },
    auth: { attempted: false },
    timeoutMs: 15_000,
    transportErrors: [],
    ...overrides,
  };
}

export function tool(name: string, extra: Partial<ToolDescriptor> = {}): ToolDescriptor {
  return { name, inputSchema: { type: "object", properties: {} }, ...extra };
}

export function resource(uri: string, extra: Partial<ResourceDescriptor> = {}): ResourceDescriptor {
  return { uri, name: uri, ...extra };
}
