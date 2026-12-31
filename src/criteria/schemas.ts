import type { AuditSnapshot, CriterionOutcome, Finding, ToolDescriptor } from "../types.js";
import { notAuditedFromLists, statusFromFindings } from "./shared.js";

/**
 * Critério "Schemas das tools" (peso 10): toda tool deve declarar um
 * inputSchema JSON Schema do tipo "object" com "properties" — sem isso o
 * cliente não valida entrada e o modelo pode inventar parâmetros.
 */

/** Inspeciona o schema de uma tool; array vazio = aprovada. */
export function inspectToolSchema(tool: ToolDescriptor): Finding[] {
  const schema = tool.inputSchema;
  const name = tool.name;
  if (schema === undefined || schema === null) {
    return [{ id: "schemas.missing", severity: "critical", message: `tool '${name}' sem inputSchema` }];
  }
  if (typeof schema !== "object" || Array.isArray(schema)) {
    return [{ id: "schemas.invalid", severity: "critical", message: `tool '${name}': inputSchema não é um objeto` }];
  }
  const record = schema as Record<string, unknown>;
  const findings: Finding[] = [];
  if (record["type"] !== "object") {
    findings.push({
      id: "schemas.type",
      severity: "critical",
      message: `tool '${name}': inputSchema.type deve ser "object"`,
      evidence: `type=${JSON.stringify(record["type"])}`,
    });
  }
  if (!("properties" in record)) {
    findings.push({
      id: "schemas.no-properties",
      severity: "warning",
      message: `tool '${name}': inputSchema sem "properties" declarado`,
    });
  } else if (typeof record["properties"] !== "object" || record["properties"] === null || Array.isArray(record["properties"])) {
    findings.push({
      id: "schemas.bad-properties",
      severity: "critical",
      message: `tool '${name}': "properties" deve ser um objeto`,
    });
  }
  if ("required" in record && !Array.isArray(record["required"])) {
    findings.push({
      id: "schemas.bad-required",
      severity: "warning",
      message: `tool '${name}': "required" deve ser um array de strings`,
    });
  }
  return findings;
}

/** Critério "Schemas das tools". */
export function evaluateSchemas(snapshot: AuditSnapshot): CriterionOutcome {
  const notAudited = notAuditedFromLists([{ label: "tools/list", status: snapshot.tools.status }]);
  if (notAudited !== undefined) return notAudited;

  const tools = snapshot.tools.items;
  if (tools.length === 0) {
    return { status: "ok", fraction: 1, findings: [], notes: ["nenhuma tool declarada"] };
  }
  const findings: Finding[] = [];
  let dirty = 0;
  for (const tool of tools) {
    const toolFindings = inspectToolSchema(tool);
    if (toolFindings.length > 0) {
      dirty += 1;
      findings.push(...toolFindings);
    }
  }
  const fraction = (tools.length - dirty) / tools.length;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes: [] };
}
