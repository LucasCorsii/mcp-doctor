import { CRITERIA, TOTAL_WEIGHT } from "./criteria/index.js";
import { describeListFailure, isReadable } from "./criteria/shared.js";
import { getVersion } from "./config.js";
import {
  authProbeFromExchanges,
  completeAuthProbe,
  createSessionFactory,
  describeError,
  type AuditSession,
  type ScanTarget,
  type SessionFactory,
} from "./mcp/client.js";
import type {
  AuditSnapshot,
  AuthProbe,
  CriterionOutcome,
  CriterionReportEntry,
  HandshakeResult,
  ListResult,
  PromptDescriptor,
  ResourceDescriptor,
  ScanReport,
  ToolDescriptor,
  Verdict,
} from "./types.js";

export type { ScanTarget };

export interface ScanRunOptions {
  timeoutMs: number;
  /** Injetável nos testes (InMemoryTransport). */
  sessionFactory?: SessionFactory;
  fetchFn?: typeof fetch;
  /** Injetável nos testes: substitui a descoberta de metadata OAuth (rede). */
  completeAuth?: (probe: AuthProbe) => Promise<AuthProbe>;
}

function notConnectedList<T>(): ListResult<T> {
  return { status: "not-connected", ms: 0, items: [], pages: 0 };
}

// userinfo vai até o último "@" antes de "/", "?" ou "#" — senhas podem conter "@"
const USERINFO_PATTERN = /\b(https?:\/\/)([^/\s?#]+)@/gi;

/** Redige usuário:senha embutidos em URLs presentes em qualquer texto do relatório. */
export function redactCredentials(text: string): string {
  return text.replace(USERINFO_PATTERN, "$1***@");
}

/**
 * Redistribui os pesos dos critérios N/A entre os aplicáveis pelo método do
 * maior resto: a soma permanece exatamente o total (100).
 */
export function redistributeWeights(weights: readonly number[], notApplicable: readonly boolean[]): number[] {
  const total = weights.reduce((acc, weight) => acc + weight, 0);
  const activeTotal = weights.reduce((acc, weight, i) => (notApplicable[i] ? acc : acc + weight), 0);
  if (total === 0 || activeTotal === 0) return weights.map(() => 0);

  const raw = weights.map((weight, i) => (notApplicable[i] ? 0 : (weight * total) / activeTotal));
  const effective = raw.map((value) => Math.floor(value));
  let missing = total - effective.reduce((acc, weight) => acc + weight, 0);
  const order = raw
    .map((value, i) => ({ index: i, fraction: value - Math.floor(value), weight: weights[i] ?? 0 }))
    .filter((candidate) => !notApplicable[candidate.index])
    .sort((a, b) => b.fraction - a.fraction || b.weight - a.weight || a.index - b.index);
  for (const candidate of order) {
    if (missing <= 0) break;
    effective[candidate.index] = (effective[candidate.index] ?? 0) + 1;
    missing -= 1;
  }
  return effective;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

export interface ScoredCriteria {
  entries: CriterionReportEntry[];
  score: number;
  verdict: Verdict;
  notes: string[];
}

/** Pontuação pura: avalia os critérios, redistribui N/A e deriva score e veredito. */
export function scoreCriteria(snapshot: AuditSnapshot): ScoredCriteria {
  const outcomes: CriterionOutcome[] = CRITERIA.map((definition) => {
    const outcome = definition.evaluate(snapshot);
    // Sem handshake não há dado honesto para nenhum critério de conteúdo —
    // regra central, para nunca depender de cada avaliador re-implementá-la.
    if (!snapshot.handshake.ok && definition.id !== "auth" && definition.id !== "handshake") {
      return { status: "not-audited", fraction: 0, findings: [], notes: ["não auditado: handshake falhou"] } satisfies CriterionOutcome;
    }
    return outcome;
  });
  const notApplicable = outcomes.map((outcome) => outcome.status === "na");
  const effectiveWeights = redistributeWeights(
    CRITERIA.map((definition) => definition.weight),
    notApplicable
  );

  const entries: CriterionReportEntry[] = CRITERIA.map((definition, index) => {
    const outcome = outcomes[index]!;
    const effectiveWeight = effectiveWeights[index] ?? 0;
    const audited = outcome.status !== "not-audited" && outcome.status !== "na";
    return {
      id: definition.id,
      title: definition.title,
      weight: definition.weight,
      effectiveWeight,
      points: audited ? Math.round(outcome.fraction * effectiveWeight) : 0,
      status: outcome.status,
      findings: outcome.findings,
      notes: outcome.notes,
    };
  });

  const score = clamp(entries.reduce((acc, entry) => acc + entry.points, 0), 0, TOTAL_WEIGHT);
  const criticals = entries.reduce((acc, entry) => acc + entry.findings.filter((f) => f.severity === "critical").length, 0);
  const warnings = entries.reduce((acc, entry) => acc + entry.findings.filter((f) => f.severity === "warning").length, 0);
  const notAudited = entries.filter((entry) => entry.status === "not-audited");
  const naEntries = entries.filter((entry) => entry.status === "na");

  const notes: string[] = [];
  if (naEntries.length > 0) {
    const redistributed = naEntries.reduce((acc, entry) => acc + entry.weight, 0);
    notes.push(
      `critério(s) N/A: ${naEntries.map((entry) => entry.title).join(", ")} — peso ${redistributed} redistribuído proporcionalmente entre os aplicáveis (total permanece ${TOTAL_WEIGHT})`
    );
  }
  if (notAudited.length > 0) {
    notes.push(`aviso: ${notAudited.length} critério(s) não auditado(s): ${notAudited.map((entry) => entry.title).join(", ")}`);
  }

  const verdict: Verdict =
    criticals > 0 ? "risco alto" : warnings > 0 || notAudited.length > 0 || score < 80 ? "atenção" : "baixo risco";

  return { entries, score, verdict, notes };
}

/** Pipeline de auditoria: conecta, enumera (só leitura), aplica critérios e pontua. */
export async function runScan(target: ScanTarget, opts: ScanRunOptions): Promise<ScanReport> {
  const notes: string[] = [];
  const factory = opts.sessionFactory ?? createSessionFactory({ fetchFn: opts.fetchFn });

  let session: AuditSession | undefined;
  let fatalError: string | undefined;
  try {
    session = await factory(target, { timeoutMs: opts.timeoutMs });
  } catch (err) {
    fatalError = `não foi possível iniciar o alvo: ${describeError(err)}`;
  }

  const rawHandshake = session !== undefined ? await session.handshake() : { ok: false, ms: 0, error: fatalError };
  const handshake: HandshakeResult = {
    ...rawHandshake,
    ...(rawHandshake.error !== undefined ? { error: redactCredentials(rawHandshake.error) } : {}),
    ...(rawHandshake.stderrTail !== undefined ? { stderrTail: redactCredentials(rawHandshake.stderrTail) } : {}),
  };
  const live = session !== undefined && handshake.ok ? session : undefined;
  const tools: ListResult<ToolDescriptor> = live !== undefined ? await live.listTools() : notConnectedList();
  const resources: ListResult<ResourceDescriptor> = live !== undefined ? await live.listResources() : notConnectedList();
  const prompts: ListResult<PromptDescriptor> = live !== undefined ? await live.listPrompts() : notConnectedList();
  const close = session !== undefined ? await session.close() : { ok: true, ms: 0 };

  let auth: AuthProbe = { attempted: false };
  if (session !== undefined && target.kind === "url" && target.url !== undefined) {
    const complete =
      opts.completeAuth ??
      ((probe: AuthProbe): Promise<AuthProbe> => completeAuthProbe(probe, target.url ?? "", opts.timeoutMs, opts.fetchFn ?? fetch));
    auth = await complete(authProbeFromExchanges(session.httpExchanges(), handshake.ok));
    if (auth.error !== undefined) notes.push(`auth: ${auth.error}`);
  }

  if (fatalError !== undefined) notes.unshift(fatalError);
  else if (!handshake.ok && handshake.error !== undefined) notes.push(`handshake falhou: ${handshake.error}`);
  if (handshake.stderrTail !== undefined) notes.push(`stderr do servidor: ${handshake.stderrTail}`);
  for (const [label, list] of [
    ["tools/list", tools],
    ["resources/list", resources],
    ["prompts/list", prompts],
  ] as const) {
    if (list.error !== undefined && !isReadable(list.status)) {
      notes.push(`${label}: ${describeListFailure(label, list.status)} (${list.error.message.slice(0, 160)})`);
    }
  }

  const snapshot: AuditSnapshot = {
    targetKind: target.kind,
    targetLabel: redactCredentials(target.label),
    handshake,
    tools,
    resources,
    prompts,
    close,
    auth,
    timeoutMs: opts.timeoutMs,
    transportErrors: session !== undefined ? session.transportErrors() : [],
  };
  const scored = scoreCriteria(snapshot);

  return {
    reportVersion: 1,
    version: getVersion(),
    target: { kind: target.kind, label: redactCredentials(target.label) },
    server: {
      ...(handshake.serverName !== undefined ? { name: handshake.serverName } : {}),
      ...(handshake.serverVersion !== undefined ? { version: handshake.serverVersion } : {}),
      ...(handshake.protocolVersion !== undefined ? { protocolVersion: handshake.protocolVersion } : {}),
    },
    counts: { tools: tools.items.length, resources: resources.items.length, prompts: prompts.items.length },
    score: scored.score,
    verdict: scored.verdict,
    criteria: scored.entries,
    notes: [...notes, ...scored.notes].map(redactCredentials),
    ...(fatalError !== undefined ? { fatalError: redactCredentials(fatalError) } : {}),
  };
}
