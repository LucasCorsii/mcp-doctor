import type { AuditSnapshot, CriterionOutcome, Finding, ListResult } from "../types.js";
import { describeListFailure, statusFromFindings } from "./shared.js";

/**
 * Critério "Handshake e versão do protocolo" (peso 10): initialize responde,
 * versão declarada, capacidades anunciadas.
 *
 * Critério "Higiene de protocolo" (peso 15), quatro checks independentes:
 * erros estruturados (sem stack trace, sem resposta fora do schema), respostas
 * dentro do timeout, transporte limpo (sem lixo fora do JSON-RPC) e
 * desconexão limpa.
 */

/** Critério "Handshake e versão do protocolo". */
export function evaluateHandshake(snapshot: AuditSnapshot): CriterionOutcome {
  const handshake = snapshot.handshake;
  if (!handshake.ok) {
    return {
      status: "not-audited",
      fraction: 0,
      findings: [],
      notes: [`não auditado: handshake falhou${handshake.error !== undefined ? ` (${handshake.error})` : ""}`],
    };
  }
  const findings: Finding[] = [];
  const notes: string[] = [];

  const versionOk = typeof handshake.protocolVersion === "string" && handshake.protocolVersion.length > 0;
  if (!versionOk) {
    findings.push({ id: "handshake.no-version", severity: "warning", message: "initialize não declarou protocolVersion" });
  }

  const capabilities = handshake.capabilities;
  const capabilitiesOk = capabilities !== undefined;
  if (!capabilitiesOk) {
    findings.push({ id: "handshake.no-capabilities", severity: "warning", message: "initialize não anunciou capacidades" });
  } else if (Object.keys(capabilities).length === 0) {
    notes.push("nenhuma capacidade anunciada (servidor declara apenas o protocolo base)");
  } else {
    notes.push(`capacidades: ${Object.keys(capabilities).join(", ")}`);
  }
  if (handshake.serverName !== undefined) {
    notes.push(`servidor: ${handshake.serverName}${handshake.serverVersion !== undefined ? ` ${handshake.serverVersion}` : ""}`);
  }

  // respondeu (40%) + versão (30%) + capacidades (30%)
  const fraction = 0.4 + (versionOk ? 0.3 : 0) + (capabilitiesOk ? 0.3 : 0);
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes };
}

const STACK_TRACE = /(\r?\n|^)\s*at\s+[^\r\n]+\(|node:internal|\/node_modules\/|at\s+Object\.<anonymous>/;

interface LabeledList {
  label: string;
  list: ListResult<unknown>;
}

/** Critério "Higiene de protocolo". */
export function evaluateHygiene(snapshot: AuditSnapshot): CriterionOutcome {
  if (!snapshot.handshake.ok) {
    return { status: "not-audited", fraction: 0, findings: [], notes: ["não auditado: handshake falhou"] };
  }
  const findings: Finding[] = [];
  const notes: string[] = [];
  const lists: LabeledList[] = [
    { label: "tools/list", list: snapshot.tools },
    { label: "resources/list", list: snapshot.resources },
    { label: "prompts/list", list: snapshot.prompts },
  ];
  let passed = 0;

  // A: erros estruturados — sem stack trace, sem resposta fora do schema
  //    (method not found não é erro: é ausência legítima de capacidade)
  const errored = lists.filter(({ list }) => list.error !== undefined && list.status !== "unsupported");
  const malformed = errored.filter(({ list }) => list.error?.kind === "invalid-result");
  const leaked = errored.filter(
    ({ list }) =>
      list.error?.kind === "server" &&
      (STACK_TRACE.test(list.error.message) || STACK_TRACE.test(safeStringify(list.error.data)))
  );
  if (errored.length === 0) {
    passed += 1;
    notes.push("nenhuma resposta de erro para inspecionar");
  } else if (malformed.length === 0 && leaked.length === 0) {
    passed += 1;
    notes.push("erros respondidos de forma estruturada");
  } else {
    for (const { label, list } of malformed) {
      findings.push({
        id: "hygiene.invalid-result",
        severity: "critical",
        message: `resposta de ${label} fora do schema do protocolo — nenhum cliente oficial consegue ler`,
        evidence: list.error?.message.slice(0, 160),
      });
    }
    for (const { label, list } of leaked) {
      findings.push({
        id: "hygiene.stack-trace",
        severity: "critical",
        message: `erro de ${label} expõe stack trace no payload`,
        evidence: list.error?.message.slice(0, 120),
      });
    }
  }

  // B: respostas dentro do timeout
  const slow = lists.filter(({ list }) => list.status === "timeout" || list.ms > snapshot.timeoutMs);
  if (slow.length === 0) {
    passed += 1;
    const slowest = Math.max(...lists.map(({ list }) => list.ms), 0);
    notes.push(`respostas dentro do timeout (mais lenta: ${Math.round(slowest)}ms)`);
  } else {
    for (const { label, list } of slow) {
      findings.push({
        id: "hygiene.timeout",
        severity: "warning",
        message: `${describeListFailure(label, list.status)} (${Math.round(list.ms)}ms limite ${snapshot.timeoutMs}ms)`,
      });
    }
  }

  // C: transporte limpo — nada fora do fluxo JSON-RPC
  if (snapshot.transportErrors.length === 0) {
    passed += 1;
  } else {
    for (const message of snapshot.transportErrors.slice(0, 3)) {
      findings.push({
        id: "hygiene.transport-noise",
        severity: "critical",
        message: "transporte recebeu dados fora do protocolo (ex.: texto não-JSON no stdout)",
        evidence: message.slice(0, 120),
      });
    }
  }

  // D: desconexão limpa
  if (snapshot.close.ok) {
    passed += 1;
    notes.push(`desconexão limpa (${Math.round(snapshot.close.ms)}ms)`);
  } else {
    findings.push({
      id: "hygiene.dirty-close",
      severity: "critical",
      message: `desconexão não foi limpa${snapshot.close.error !== undefined ? `: ${snapshot.close.error}` : ""}`,
    });
  }

  const fraction = passed / 4;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes };
}

function safeStringify(value: unknown): string {
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return "";
  }
}
