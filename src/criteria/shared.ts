import type { CriterionOutcome, CriterionStatus, Finding, ListStatus } from "../types.js";

type EvaluatedStatus = Exclude<CriterionStatus, "not-audited" | "na">;

/** Converte achados + fração em status. Achados "info" são só contexto. */
export function statusFromFindings(findings: readonly Finding[], fraction: number): EvaluatedStatus {
  if (findings.some((f) => f.severity === "critical")) return "critical";
  if (findings.some((f) => f.severity === "warning")) return "attention";
  return fraction < 1 ? "attention" : "ok";
}

/** Lista legível: recebida com sucesso ou método legitimamente ausente. */
export function isReadable(status: ListStatus): boolean {
  return status === "ok" || status === "unsupported";
}

/** Descreve por que uma listagem não pôde ser avaliada. */
export function describeListFailure(label: string, status: ListStatus): string {
  switch (status) {
    case "timeout":
      return `${label} excedeu o timeout`;
    case "invalid":
      return `${label} voltou fora do schema do protocolo`;
    case "not-connected":
      return `sem conexão ativa para ${label}`;
    default:
      return `${label} falhou com erro`;
  }
}

/**
 * Se alguma das listagens não pôde ser lida, o critério que depende dela
 * não tem dado honesto: retorna o outcome "não auditado".
 */
export function notAuditedFromLists(
  lists: readonly { label: string; status: ListStatus }[]
): CriterionOutcome | undefined {
  const failed = lists.find((entry) => !isReadable(entry.status));
  return failed === undefined
    ? undefined
    : { status: "not-audited", fraction: 0, findings: [], notes: [`não auditado: ${describeListFailure(failed.label, failed.status)}`] };
}
