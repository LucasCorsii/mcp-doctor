import type { AuditSnapshot, CriterionOutcome, Finding, ToolDescriptor } from "../types.js";
import { notAuditedFromLists, statusFromFindings } from "./shared.js";

/**
 * Critério "Superfície de alto risco" (peso 10): tools cujo nome/descrição
 * indicam execução, destruição em massa ou acesso a segredos são sinalizadas
 * para revisão humana. A existência não é falha; a ausência de justificativa é.
 *
 * Critério "Exposição de resources/prompts" (peso 10): lista o que o servidor
 * expõe além de tools e sinaliza resources com URI sensível.
 */

type RiskCategory = "exec" | "destructive" | "secrets";

const RISKY_TERMS: Readonly<Record<RiskCategory, readonly string[]>> = {
  exec: ["exec", "execute", "shell", "bash", "zsh", "cmd", "powershell", "eval", "spawn", "subprocess", "terminal", "command", "script"],
  destructive: ["delete", "remove", "drop", "wipe", "destroy", "purge", "format", "truncate", "erase", "uninstall"],
  secrets: ["secret", "secrets", "credential", "credentials", "password", "passwords", "apikey", "token", "keychain", "keystore", "env", "dotenv"],
};

const RISK_CATEGORY_LABEL: Readonly<Record<RiskCategory, string>> = {
  exec: "execução",
  destructive: "destrutiva",
  secrets: "acesso a segredos",
};

const DESCRIPTION_TERM_REGEX: Readonly<Record<RiskCategory, RegExp>> = {
  exec: new RegExp(`\\b(?:${RISKY_TERMS.exec.join("|")})\\b`, "i"),
  destructive: new RegExp(`\\b(?:${RISKY_TERMS.destructive.join("|")})\\b`, "i"),
  secrets: new RegExp(`\\b(?:${RISKY_TERMS.secrets.join("|")})\\b`, "i"),
};

export interface RiskyToolFlag {
  tool: string;
  category: RiskCategory;
  term: string;
  hasDescription: boolean;
  readOnlyHint: boolean;
}

/** Marca tools de alto risco a partir do nome (por partes) e da descrição. */
export function flagRiskyTools(tools: readonly ToolDescriptor[]): RiskyToolFlag[] {
  const flags: RiskyToolFlag[] = [];
  for (const tool of tools) {
    const parts = tool.name.toLowerCase().split(/[^a-z0-9]+/).filter((part) => part.length > 0);
    const description = tool.description ?? "";
    for (const category of Object.keys(RISKY_TERMS) as RiskCategory[]) {
      const nameTerm = parts.find((part) => RISKY_TERMS[category].includes(part));
      const descriptionMatch = description.match(DESCRIPTION_TERM_REGEX[category]);
      const term = nameTerm ?? descriptionMatch?.[0];
      if (term !== undefined) {
        flags.push({
          tool: tool.name,
          category,
          term,
          hasDescription: description.trim().length > 0,
          readOnlyHint: tool.annotations?.readOnlyHint === true,
        });
      }
    }
  }
  return flags;
}

/** Critério "Superfície de alto risco". */
export function evaluateSurface(snapshot: AuditSnapshot): CriterionOutcome {
  const notAudited = notAuditedFromLists([{ label: "tools/list", status: snapshot.tools.status }]);
  if (notAudited !== undefined) return notAudited;

  const tools = snapshot.tools.items;
  if (tools.length === 0) {
    return { status: "ok", fraction: 1, findings: [], notes: ["nenhuma tool declarada"] };
  }
  const flags = flagRiskyTools(tools);
  const findings: Finding[] = [];
  const dirtyTools = new Set<string>();
  for (const flag of flags) {
    const detail = `${RISK_CATEGORY_LABEL[flag.category]}: "${flag.term}"`;
    if (!flag.hasDescription) {
      findings.push({
        id: "surface.unjustified",
        severity: "critical",
        message: `tool '${flag.tool}' de alto risco (${detail}) sem descrição que a justifique`,
        evidence: "revisão humana obrigatória",
      });
    } else {
      findings.push({
        id: "surface.risky",
        severity: "warning",
        message: `tool '${flag.tool}' de alto risco (${detail}) — sinalizada para revisão humana`,
      });
    }
    if (flag.readOnlyHint) {
      findings.push({
        id: "surface.readonly-contradiction",
        severity: "critical",
        message: `tool '${flag.tool}' anotada como readOnlyHint, mas nome/descrição indicam superfície ${RISK_CATEGORY_LABEL[flag.category]}`,
      });
    }
    dirtyTools.add(flag.tool);
  }
  const fraction = (tools.length - dirtyTools.size) / tools.length;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes: [] };
}

const FILE_SCHEME = /^file:\/\//i;
const SENSITIVE_RESOURCE =
  /(^|[\\/])(\.ssh|\.aws|\.gnupg|\.kube|\.env|etc|proc|root|windows)([\\/]|$)|id_rsa|\.pem(\?|$)|\.key(\?|$)|credential|secret|password|system32/i;
const ODD_SCHEME = /^(env|secret|keychain|vault):/i;

/** Critério "Exposição de resources/prompts". */
export function evaluateExposure(snapshot: AuditSnapshot): CriterionOutcome {
  const notAudited = notAuditedFromLists([
    { label: "resources/list", status: snapshot.resources.status },
    { label: "prompts/list", status: snapshot.prompts.status },
  ]);
  if (notAudited !== undefined) return notAudited;

  const resources = snapshot.resources.items;
  const prompts = snapshot.prompts.items;
  const notes: string[] = [];
  if (snapshot.resources.status === "unsupported") notes.push("servidor não expõe resources");
  if (snapshot.prompts.status === "unsupported") notes.push("servidor não expõe prompts");

  const findings: Finding[] = [
    {
      id: "exposure.summary",
      severity: "info",
      message: `expõe ${resources.length} resource(s) e ${prompts.length} prompt(s) além de ${snapshot.tools.items.length} tool(s)`,
    },
  ];
  let penalty = 0;
  for (const resource of resources) {
    const uri = resource.uri;
    if (FILE_SCHEME.test(uri)) {
      if (SENSITIVE_RESOURCE.test(safeDecode(uri))) {
        findings.push({
          id: "exposure.sensitive-uri",
          severity: "critical",
          message: `resource com URI sensível: ${uri}`,
          evidence: "revisão humana obrigatória",
        });
        penalty += 0.25;
      } else {
        findings.push({
          id: "exposure.filesystem",
          severity: "warning",
          message: `resource acessa o filesystem local: ${uri}`,
        });
        penalty += 0.1;
      }
    } else if (ODD_SCHEME.test(uri)) {
      findings.push({
        id: "exposure.odd-scheme",
        severity: "warning",
        message: `resource com esquema incomum para exposição: ${uri}`,
      });
      penalty += 0.1;
    }
  }
  const fraction = Math.max(0, 1 - penalty);
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes };
}

function safeDecode(uri: string): string {
  try {
    return decodeURIComponent(uri);
  } catch {
    return uri;
  }
}
