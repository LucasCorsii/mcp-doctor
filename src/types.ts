/**
 * Tipos de domínio compartilhados entre pipeline, critérios e renderizadores.
 * Nada aqui depende da SDK: os critérios são funções puras sobre um retrato
 * (snapshot) imutável da conversa entre o auditor e o servidor alvo.
 */

export type TargetKind = "stdio" | "url";

export type CriterionId =
  | "handshake"
  | "schemas"
  | "invisible"
  | "instructions"
  | "surface"
  | "auth"
  | "exposure"
  | "hygiene";

export interface ToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

/** Tool conforme listada pelo servidor — só os campos que o auditor inspeciona. */
export interface ToolDescriptor {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: ToolAnnotations;
}

export interface ResourceDescriptor {
  uri: string;
  name: string;
  description?: string;
  mimeType?: string;
}

export interface PromptDescriptor {
  name: string;
  description?: string;
}

/** Origem de um erro capturado durante a enumeração. */
export type ErrorKind =
  /** Erro JSON-RPC devolvido pelo servidor. */
  | "server"
  /** Resposta que não valida contra o schema do protocolo (violação de formato). */
  | "invalid-result"
  /** Falha no transporte ou asserção do próprio cliente. */
  | "transport";

export interface RpcErrorInfo {
  kind: ErrorKind;
  code: number;
  message: string;
  data?: unknown;
}

export interface HandshakeResult {
  ok: boolean;
  ms: number;
  protocolVersion?: string;
  serverName?: string;
  serverVersion?: string;
  capabilities?: Record<string, unknown>;
  instructions?: string;
  error?: string;
  stderrTail?: string;
}

export type ListStatus =
  | "ok"
  /** Método não implementado pelo servidor (legítimo: nem todo servidor tem prompts). */
  | "unsupported"
  /** Resposta recebida, mas fora do schema do protocolo. */
  | "invalid"
  | "error"
  | "timeout"
  | "not-connected";

export interface ListResult<T> {
  status: ListStatus;
  ms: number;
  items: T[];
  /** Páginas lidas (paginação por cursor). */
  pages: number;
  error?: RpcErrorInfo;
}

export interface CloseResult {
  ok: boolean;
  ms: number;
  error?: string;
}

/** Uma troca HTTP observada no transporte do cliente (modo URL). */
export interface HttpExchange {
  method: string;
  url: string;
  status?: number;
  wwwAuthenticate?: string;
  error?: string;
}

/**
 * Postura de autenticação observada sem credenciais.
 * `authRequired` indefinido = não foi possível determinar.
 */
export interface AuthProbe {
  attempted: boolean;
  reachable?: boolean;
  status?: number;
  wwwAuthenticate?: string;
  authRequired?: boolean;
  oauthAdvertised?: boolean;
  oauthEvidence?: string;
  error?: string;
}

export type Severity = "critical" | "warning" | "info";

export interface Finding {
  id: string;
  severity: Severity;
  message: string;
  evidence?: string;
}

export type CriterionStatus = "ok" | "attention" | "critical" | "not-audited" | "na";

export interface CriterionOutcome {
  status: CriterionStatus;
  /** Fração de checks aprovados (0..1). Zero quando não auditado ou N/A. */
  fraction: number;
  findings: Finding[];
  notes: string[];
}

/** Retrato imutável da auditoria — insumo das funções puras dos critérios. */
export interface AuditSnapshot {
  targetKind: TargetKind;
  targetLabel: string;
  handshake: HandshakeResult;
  tools: ListResult<ToolDescriptor>;
  resources: ListResult<ResourceDescriptor>;
  prompts: ListResult<PromptDescriptor>;
  close: CloseResult;
  auth: AuthProbe;
  timeoutMs: number;
  /** Erros reportados pelo transporte fora do fluxo JSON-RPC (ex.: lixo no stdout). */
  transportErrors: string[];
}

export type Verdict = "baixo risco" | "atenção" | "risco alto";

export interface CriterionReportEntry {
  id: CriterionId;
  title: string;
  /** Peso original da tabela de critérios. */
  weight: number;
  /** Peso após redistribuição de critérios N/A (a soma permanece 100). */
  effectiveWeight: number;
  points: number;
  status: CriterionStatus;
  findings: Finding[];
  notes: string[];
}

export interface ScanReport {
  /** Versão do formato do relatório (para consumidores de CI). */
  reportVersion: 1;
  /** Versão do mcp-doctor. */
  version: string;
  target: { kind: TargetKind; label: string };
  server: { name?: string; version?: string; protocolVersion?: string };
  counts: { tools: number; resources: number; prompts: number };
  score: number;
  verdict: Verdict;
  criteria: CriterionReportEntry[];
  notes: string[];
  fatalError?: string;
}
