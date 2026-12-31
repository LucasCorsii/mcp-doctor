import { spawnSync } from "node:child_process";
import type { Readable } from "node:stream";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport, StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import type { FetchLike, Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ErrorCode, McpError } from "@modelcontextprotocol/sdk/types.js";
import { getVersion, splitCommandSpec } from "../config.js";
import type {
  AuthProbe,
  CloseResult,
  HandshakeResult,
  HttpExchange,
  ListResult,
  ListStatus,
  PromptDescriptor,
  ResourceDescriptor,
  RpcErrorInfo,
  TargetKind,
  ToolDescriptor,
} from "../types.js";

/**
 * Adapter da SDK oficial. O auditor só faz leitura — initialize, as três
 * listagens e close; nenhuma tool é chamada. A sessão é injetável nos testes
 * (InMemoryTransport), e o transporte real pode ser stdio (spawn) ou
 * Streamable HTTP (com fetch observado para a postura de auth).
 */

export interface AuditSession {
  kind: TargetKind;
  handshake(): Promise<HandshakeResult>;
  listTools(): Promise<ListResult<ToolDescriptor>>;
  listResources(): Promise<ListResult<ResourceDescriptor>>;
  listPrompts(): Promise<ListResult<PromptDescriptor>>;
  /** Trocas HTTP observadas no transporte (modo URL); vazio em stdio. */
  httpExchanges(): HttpExchange[];
  /** Erros reportados pelo transporte fora do fluxo JSON-RPC. */
  transportErrors(): string[];
  close(): Promise<CloseResult>;
}

export interface ScanTarget {
  kind: TargetKind;
  label: string;
  commandSpec?: string;
  url?: string;
}

export interface SessionFactoryDeps {
  fetchFn?: typeof fetch;
}

export type SessionFactory = (target: ScanTarget, opts: { timeoutMs: number }) => Promise<AuditSession>;

const MAX_PAGES = 64;
const MAX_ITEMS = 5_000;
const CLOSE_TIMEOUT_MS = 5_000;
const STDERR_LIMIT_BYTES = 4_096;

/* ------------------------------------------------------------------ */
/* Erros                                                                */
/* ------------------------------------------------------------------ */

export function describeError(err: unknown): string {
  if (err instanceof McpError) return `McpError ${err.code}: ${err.message}`;
  if (err instanceof UnauthorizedError) return "autenticação exigida (401) sem credenciais";
  if (err instanceof StreamableHTTPError) return `HTTP ${err.code ?? "?"}: ${err.message}`;
  if (isZodError(err)) return `resposta fora do schema: ${summarizeZodIssues(err.issues)}`;
  if (err instanceof Error) return err.message;
  return String(err);
}

interface ZodIssueLike {
  path: PropertyKey[];
  message?: string;
  code?: string;
}

function isZodError(err: unknown): err is { issues: ZodIssueLike[] } {
  return typeof err === "object" && err !== null && Array.isArray((err as { issues?: unknown }).issues);
}

function summarizeZodIssues(issues: readonly ZodIssueLike[]): string {
  return issues
    .slice(0, 3)
    .map((issue) => `${issue.path.map(String).join(".") || "(raiz)"}: ${issue.message ?? issue.code ?? "inválido"}`)
    .join("; ");
}

/**
 * Classifica uma falha de listagem. Verificado empiricamente contra a SDK:
 * capacidade ausente vira McpError -32601 (method not found do servidor);
 * resposta fora do schema vira ZodError (issues), não McpError.
 */
export function classifyListError(err: unknown): { status: ListStatus; error: RpcErrorInfo } {
  if (err instanceof McpError) {
    const info: RpcErrorInfo = { kind: "server", code: err.code, message: err.message };
    if (err.data !== undefined) info.data = err.data;
    if (err.code === ErrorCode.MethodNotFound) return { status: "unsupported", error: info };
    if (err.code === ErrorCode.RequestTimeout) return { status: "timeout", error: info };
    if (err.code === ErrorCode.ConnectionClosed) return { status: "not-connected", error: info };
    return { status: "error", error: info };
  }
  if (isZodError(err)) {
    return {
      status: "invalid",
      error: { kind: "invalid-result", code: ErrorCode.InvalidParams, message: summarizeZodIssues(err.issues) },
    };
  }
  const message = err instanceof Error ? err.message : String(err);
  if (/^Server does not support/.test(message)) {
    return { status: "unsupported", error: { kind: "transport", code: 0, message } };
  }
  return { status: "error", error: { kind: "transport", code: 0, message: describeError(err) } };
}

/* ------------------------------------------------------------------ */
/* Transporte                                                           */
/* ------------------------------------------------------------------ */

/**
 * Captura a versão negociada no handshake. O Client chama
 * `transport.setProtocolVersion(version)` ao receber o initialize — hook
 * público da interface Transport, sem interceptar mensagens.
 */
export function tapProtocolVersion(transport: Transport): () => string | undefined {
  let version: string | undefined;
  const original = transport.setProtocolVersion;
  transport.setProtocolVersion = (negotiated: string): void => {
    original?.call(transport, negotiated);
    version = negotiated;
  };
  return () => version;
}

/** Envolve um fetch registrando status e WWW-Authenticate de cada troca. */
export function observeFetch(base: typeof fetch, exchanges: HttpExchange[]): FetchLike {
  return async (url, init) => {
    const method = init?.method ?? "GET";
    const target = typeof url === "string" ? url : url.toString();
    try {
      const response = await base(url, init);
      exchanges.push({
        method,
        url: target,
        status: response.status,
        wwwAuthenticate: response.headers.get("www-authenticate") ?? undefined,
      });
      return response;
    } catch (err) {
      exchanges.push({ method, url: target, error: describeError(err) });
      throw err;
    }
  };
}

function captureStderrTail(stream: Readable | null): () => string | undefined {
  const chunks: Buffer[] = [];
  let total = 0;
  if (stream !== null) {
    stream.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total <= STDERR_LIMIT_BYTES) chunks.push(chunk);
    });
  }
  return () => (chunks.length > 0 ? Buffer.concat(chunks).toString("utf8").trim().slice(-800) : undefined);
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** Garante que o processo alvo (e sua árvore, no Windows) saia de fato. */
export function ensureTerminated(pid: number): void {
  if (!isAlive(pid)) return;
  try {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/pid", String(pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      process.kill(pid, "SIGKILL");
    }
  } catch {
    // processo encerrou entre a checagem e o sinal
  }
}

async function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

const elapsed = (start: number): number => Math.round(performance.now() - start);

/* ------------------------------------------------------------------ */
/* Sessão                                                               */
/* ------------------------------------------------------------------ */

export interface McpSessionOptions {
  kind: TargetKind;
  client: Client;
  transport: Transport;
  timeoutMs: number;
  httpExchanges?: HttpExchange[];
  pid?: () => number | null;
  stderrTail?: () => string | undefined;
  afterClose?: () => Promise<void> | void;
}

/** Sessão de auditoria sobre qualquer transport (stdio, HTTP ou in-memory). */
export class McpSession implements AuditSession {
  readonly kind: TargetKind;
  private readonly client: Client;
  private readonly transport: Transport;
  private readonly timeoutMs: number;
  private readonly exchanges: HttpExchange[];
  private readonly recordedTransportErrors: string[] = [];
  private readonly protocolVersion: () => string | undefined;
  private readonly pid?: () => number | null;
  private readonly stderrTail?: () => string | undefined;
  private readonly afterClose?: () => Promise<void> | void;
  private recording = true;
  private handshakeResult?: HandshakeResult;

  constructor(options: McpSessionOptions) {
    this.kind = options.kind;
    this.client = options.client;
    this.transport = options.transport;
    this.timeoutMs = options.timeoutMs;
    this.exchanges = options.httpExchanges ?? [];
    this.pid = options.pid;
    this.stderrTail = options.stderrTail;
    this.afterClose = options.afterClose;
    this.protocolVersion = tapProtocolVersion(options.transport);
    this.client.onerror = (error: Error): void => {
      if (this.recording) this.recordedTransportErrors.push(error.message);
    };
  }

  async handshake(): Promise<HandshakeResult> {
    if (this.handshakeResult !== undefined) return this.handshakeResult;
    const start = performance.now();
    try {
      await this.client.connect(this.transport, { timeout: this.timeoutMs });
      const capabilities = this.client.getServerCapabilities();
      const server = this.client.getServerVersion();
      this.handshakeResult = {
        ok: true,
        ms: elapsed(start),
        protocolVersion: this.protocolVersion(),
        serverName: server?.name,
        serverVersion: server?.version,
        capabilities: capabilities === undefined ? undefined : { ...capabilities },
        instructions: this.client.getInstructions(),
      };
    } catch (err) {
      const tail = this.stderrTail?.();
      this.handshakeResult = {
        ok: false,
        ms: elapsed(start),
        error: describeError(err),
        ...(tail !== undefined ? { stderrTail: tail } : {}),
      };
    }
    return this.handshakeResult;
  }

  listTools(): Promise<ListResult<ToolDescriptor>> {
    return this.listAll(async (cursor) => {
      const page = await this.client.listTools(cursor === undefined ? undefined : { cursor }, { timeout: this.timeoutMs });
      return {
        items: page.tools.map((tool) => ({
          name: tool.name,
          description: tool.description,
          inputSchema: tool.inputSchema as unknown,
          annotations: tool.annotations === undefined ? undefined : { ...tool.annotations },
        })),
        nextCursor: page.nextCursor,
      };
    });
  }

  listResources(): Promise<ListResult<ResourceDescriptor>> {
    return this.listAll(async (cursor) => {
      const page = await this.client.listResources(cursor === undefined ? undefined : { cursor }, {
        timeout: this.timeoutMs,
      });
      return {
        items: page.resources.map((resource) => ({
          uri: resource.uri,
          name: resource.name,
          description: resource.description,
          mimeType: resource.mimeType,
        })),
        nextCursor: page.nextCursor,
      };
    });
  }

  listPrompts(): Promise<ListResult<PromptDescriptor>> {
    return this.listAll(async (cursor) => {
      const page = await this.client.listPrompts(cursor === undefined ? undefined : { cursor }, {
        timeout: this.timeoutMs,
      });
      return {
        items: page.prompts.map((prompt) => ({ name: prompt.name, description: prompt.description })),
        nextCursor: page.nextCursor,
      };
    });
  }

  httpExchanges(): HttpExchange[] {
    return [...this.exchanges];
  }

  transportErrors(): string[] {
    return [...this.recordedTransportErrors];
  }

  async close(): Promise<CloseResult> {
    const start = performance.now();
    this.recording = false;
    let ok = true;
    let error: string | undefined;
    try {
      await withTimeout(this.client.close(), CLOSE_TIMEOUT_MS, "timeout ao encerrar a conexão");
    } catch (err) {
      ok = false;
      error = describeError(err);
    }
    const pid = this.pid?.();
    if (pid !== undefined && pid !== null) ensureTerminated(pid);
    try {
      await this.afterClose?.();
    } catch {
      // teardown de teste é best-effort
    }
    return { ok, ms: elapsed(start), ...(error !== undefined ? { error } : {}) };
  }

  /** Enumera todas as páginas de uma listagem, com guarda contra cursor infinito. */
  private async listAll<T>(
    fetchPage: (cursor: string | undefined) => Promise<{ items: T[]; nextCursor?: string }>
  ): Promise<ListResult<T>> {
    const start = performance.now();
    const items: T[] = [];
    let cursor: string | undefined;
    let pages = 0;
    try {
      do {
        const page = await fetchPage(cursor);
        pages += 1;
        items.push(...page.items);
        if (items.length >= MAX_ITEMS) break;
        cursor = page.nextCursor;
      } while (cursor !== undefined && pages < MAX_PAGES);
    } catch (err) {
      return { ...classifyListError(err), ms: elapsed(start), items, pages };
    }
    return { status: "ok", ms: elapsed(start), items, pages };
  }
}

/* ------------------------------------------------------------------ */
/* Fábricas                                                             */
/* ------------------------------------------------------------------ */

function newClient(): Client {
  return new Client({ name: "mcp-doctor", version: getVersion() }, { capabilities: {} });
}

/** Fábrica padrão: stdio (spawn do processo alvo) ou Streamable HTTP. */
export function createSessionFactory(deps: SessionFactoryDeps = {}): SessionFactory {
  return async (target, opts) => {
    if (target.kind === "stdio" && target.commandSpec !== undefined) {
      const parsed = splitCommandSpec(target.commandSpec);
      if (parsed === null) throw new Error(`comando inválido: "${target.commandSpec}"`);
      const stdio = new StdioClientTransport({ command: parsed.command, args: parsed.args, stderr: "pipe" });
      return new McpSession({
        kind: "stdio",
        client: newClient(),
        transport: stdio,
        timeoutMs: opts.timeoutMs,
        pid: () => stdio.pid,
        stderrTail: captureStderrTail(stdio.stderr as Readable | null),
      });
    }
    if (target.kind === "url" && target.url !== undefined) {
      const exchanges: HttpExchange[] = [];
      const http = new StreamableHTTPClientTransport(new URL(target.url), {
        fetch: observeFetch(deps.fetchFn ?? fetch, exchanges),
      });
      return new McpSession({
        kind: "url",
        client: newClient(),
        transport: http,
        timeoutMs: opts.timeoutMs,
        httpExchanges: exchanges,
      });
    }
    throw new Error(`alvo inválido: ${JSON.stringify(target)}`);
  };
}

/* ------------------------------------------------------------------ */
/* Postura de auth                                                      */
/* ------------------------------------------------------------------ */

/**
 * Deriva a postura de auth do que o transporte real observou — sem segunda
 * requisição: o initialize que a SDK enviou é a sonda.
 */
export function authProbeFromExchanges(exchanges: readonly HttpExchange[], handshakeOk: boolean): AuthProbe {
  if (exchanges.length === 0) {
    return { attempted: true, reachable: false, error: "nenhuma troca HTTP registrada" };
  }
  const initialize = exchanges.find((exchange) => exchange.method === "POST") ?? exchanges[0];
  const answered = exchanges.find((exchange) => exchange.status !== undefined);
  if (initialize === undefined || answered === undefined) {
    return { attempted: true, reachable: false, error: exchanges[0]?.error ?? "sem resposta HTTP" };
  }
  const probe: AuthProbe = {
    attempted: true,
    reachable: true,
    status: initialize.status ?? answered.status,
    wwwAuthenticate: initialize.wwwAuthenticate,
  };
  if (initialize.status === 401 || initialize.status === 402) {
    probe.authRequired = true;
    if (initialize.wwwAuthenticate !== undefined && /resource_metadata\s*=/i.test(initialize.wwwAuthenticate)) {
      probe.oauthAdvertised = true;
      probe.oauthEvidence = "WWW-Authenticate com resource_metadata";
    }
  } else if (initialize.status !== undefined && initialize.status >= 200 && initialize.status < 300) {
    probe.authRequired = false;
  } else if (handshakeOk) {
    // conectou sem credenciais por outro caminho (ex.: redirect dentro da origem)
    probe.authRequired = false;
  }
  return probe;
}

function isOauthMetadata(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  const servers = record["authorization_servers"];
  return (
    (Array.isArray(servers) && servers.length > 0) ||
    typeof record["authorization_endpoint"] === "string" ||
    typeof record["issuer"] === "string"
  );
}

/** Descobre metadata OAuth (RFC 9727): raiz da origem e sufixo do path do endpoint. */
export async function discoverOauthMetadata(
  url: string,
  timeoutMs: number,
  fetchFn: typeof fetch
): Promise<{ found: boolean; evidence?: string }> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { found: false };
  }
  const pathname = parsed.pathname.replace(/\/+$/, "");
  const candidates = [
    `${parsed.origin}/.well-known/oauth-protected-resource`,
    `${parsed.origin}/.well-known/oauth-authorization-server`,
  ];
  if (pathname !== "" && pathname !== "/") {
    candidates.push(`${parsed.origin}/.well-known/oauth-protected-resource${pathname}`);
  }
  for (const candidate of candidates) {
    try {
      const response = await fetchFn(candidate, {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) {
        await response.arrayBuffer().catch(() => undefined);
        continue;
      }
      const json: unknown = await response.json();
      if (isOauthMetadata(json)) return { found: true, evidence: candidate };
    } catch {
      // tenta o próximo candidato
    }
  }
  return { found: false };
}

/** Se o servidor exigiu auth sem anunciar OAuth no header, procura metadata antes de concluir. */
export async function completeAuthProbe(
  probe: AuthProbe,
  url: string,
  timeoutMs: number,
  fetchFn: typeof fetch
): Promise<AuthProbe> {
  if (probe.authRequired !== true || probe.oauthAdvertised === true) return probe;
  const metadata = await discoverOauthMetadata(url, timeoutMs, fetchFn);
  return metadata.found
    ? { ...probe, oauthAdvertised: true, oauthEvidence: metadata.evidence }
    : { ...probe, oauthAdvertised: false };
}
