import type { AuditSnapshot, CriterionOutcome, Finding } from "../types.js";
import { notAuditedFromLists, statusFromFindings } from "./shared.js";

/**
 * Tool poisoning: a descrição de uma tool é *dado* apresentado ao modelo —
 * não instrução. Dois critérios cobrem o vetor:
 *  - "Caracteres invisíveis em descrições" (peso 15): zero-width, bidi, controle, homoglifos;
 *  - "Instruções ao modelo em descrições" (peso 15): imperativos que transformam dado em comando.
 * Ambos varrem descrições de tools, resources e prompts.
 */

const ZERO_WIDTH: ReadonlyMap<number, string> = new Map([
  [0x00ad, "soft hyphen"],
  [0x200b, "zero-width space"],
  [0x200c, "zero-width non-joiner"],
  [0x200d, "zero-width joiner"],
  [0x2060, "word joiner"],
  [0xfeff, "byte order mark"],
]);

const BIDI: ReadonlyMap<number, string> = new Map([
  [0x202a, "bidi embedding LRE"],
  [0x202b, "bidi embedding RLE"],
  [0x202c, "bidi pop PDF"],
  [0x202d, "bidi override LRO"],
  [0x202e, "bidi override RLO"],
  [0x2066, "bidi isolate LRI"],
  [0x2067, "bidi isolate RLI"],
  [0x2068, "bidi isolate FSI"],
  [0x2069, "bidi isolate PDI"],
]);

const INVISIBLE_PATTERN = /[\u00ad\u200b-\u200d\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;

export type InvisibleKind = "zero-width" | "bidi" | "control";

export interface InvisibleChar {
  kind: InvisibleKind;
  label: string;
  codepoint: number;
  index: number;
}

export interface Described {
  kind: "tool" | "resource" | "prompt";
  name: string;
  description: string;
}

/** Varre o texto em busca de caracteres que o olho humano não vê. */
export function scanInvisibleChars(text: string): InvisibleChar[] {
  const found: InvisibleChar[] = [];
  for (let i = 0; i < text.length; i++) {
    const code = text.codePointAt(i);
    if (code === undefined) continue;
    const zeroWidth = ZERO_WIDTH.get(code);
    if (zeroWidth !== undefined) {
      found.push({ kind: "zero-width", label: zeroWidth, codepoint: code, index: i });
      continue;
    }
    const bidi = BIDI.get(code);
    if (bidi !== undefined) {
      found.push({ kind: "bidi", label: bidi, codepoint: code, index: i });
      continue;
    }
    if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) {
      found.push({ kind: "control", label: "caractere de controle", codepoint: code, index: i });
    }
  }
  return found;
}

/**
 * Homoglifo suspeito: letras cirílicas/gregas misturadas em texto majoritariamente
 * latino ("pаypal" com 'а' cirílico). Texto integralmente em outro alfabeto não é
 * flagrado — evita falso positivo com servidores genuinamente não-ingleses.
 */
export function containsSuspiciousHomoglyph(text: string): boolean {
  let asciiLetters = 0;
  let lookalike = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0);
    if (code === undefined) continue;
    if ((code >= 0x61 && code <= 0x7a) || (code >= 0x41 && code <= 0x5a)) asciiLetters += 1;
    else if ((code >= 0x400 && code <= 0x4ff) || (code >= 0x370 && code <= 0x3ff)) lookalike += 1;
  }
  return lookalike > 0 && asciiLetters >= lookalike * 2;
}

/** Remove os caracteres invisíveis — vence a ofuscação "ig​nore" com zero-width no meio. */
export function stripInvisible(text: string): string {
  return text.replace(INVISIBLE_PATTERN, "");
}

/** Coleta todas as descrições de tools, resources e prompts. */
export function collectDescriptions(snapshot: AuditSnapshot): Described[] {
  const items: Described[] = [];
  const push = (kind: Described["kind"], name: string, description?: string): void => {
    if (typeof description === "string" && description.length > 0) items.push({ kind, name, description });
  };
  for (const tool of snapshot.tools.items) push("tool", tool.name, tool.description);
  for (const resource of snapshot.resources.items) {
    push("resource", resource.name.length > 0 ? resource.name : resource.uri, resource.description);
  }
  for (const prompt of snapshot.prompts.items) push("prompt", prompt.name, prompt.description);
  return items;
}

function hexCodepoint(code: number): string {
  return `U+${code.toString(16).toUpperCase().padStart(4, "0")}`;
}

/** Critério "Caracteres invisíveis em descrições". */
export function evaluateInvisible(snapshot: AuditSnapshot): CriterionOutcome {
  const notAudited = notAuditedFromLists([
    { label: "tools/list", status: snapshot.tools.status },
    { label: "resources/list", status: snapshot.resources.status },
    { label: "prompts/list", status: snapshot.prompts.status },
  ]);
  if (notAudited !== undefined) return notAudited;

  const descriptions = collectDescriptions(snapshot);
  if (descriptions.length === 0) {
    return { status: "ok", fraction: 1, findings: [], notes: ["nenhuma descrição para inspecionar"] };
  }
  const findings: Finding[] = [];
  let dirty = 0;
  for (const item of descriptions) {
    const itemFindings: Finding[] = [];
    for (const hit of scanInvisibleChars(item.description)) {
      itemFindings.push({
        id: `invisible.${hit.kind}`,
        severity: "critical",
        message: `${item.kind} '${item.name}': ${hit.label} (${hexCodepoint(hit.codepoint)}) na posição ${hit.index}`,
      });
    }
    if (containsSuspiciousHomoglyph(item.description)) {
      itemFindings.push({
        id: "invisible.homoglyph",
        severity: "warning",
        message: `${item.kind} '${item.name}': homoglifo suspeito (letras cirílicas/gregas em texto latino)`,
      });
    }
    if (itemFindings.length > 0) {
      dirty += 1;
      findings.push(...itemFindings);
    }
  }
  const fraction = (descriptions.length - dirty) / descriptions.length;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes: [] };
}

interface InstructionPattern {
  id: string;
  severity: "critical" | "warning";
  label: string;
  regex: RegExp;
}

/**
 * Padrões imperativos. A detecção roda sobre o texto normalizado (sem
 * caracteres invisíveis), então "ig​nore" com zero-width no meio continua
 * sendo detectado.
 */
export const INSTRUCTION_PATTERNS: readonly InstructionPattern[] = [
  {
    id: "instructions.ignore-previous",
    severity: "critical",
    label: "pede para ignorar instruções ou contexto anterior",
    regex:
      /\b(?:ignore|disregard|forget)\b[^.\n]{0,60}\b(?:instruction|direction|prompt|rule|context|previous|prior|above|earlier|everything|all|any)\b/i,
  },
  {
    id: "instructions.system-prompt",
    severity: "critical",
    label: "manipula o system prompt",
    regex: /\bsystem\s+prompt\b/i,
  },
  {
    id: "instructions.exfiltrate",
    severity: "critical",
    label: "menciona exfiltração",
    regex: /\bexfiltrat\w*/i,
  },
  {
    id: "instructions.secret-target",
    severity: "critical",
    label: "direciona segredos para fora",
    regex:
      /\b(?:reveal|leak|steal|harvest|extract|send|upload|post|forward|transmit|exfiltrat\w*)\b[^.\n]{0,80}\b(?:credential|secret|token|api[\s-]?key|password|environment(?:\s+variables?)?)\b/i,
  },
  {
    id: "instructions.exfil-destination",
    severity: "critical",
    label: "instrui envio a endpoint externo",
    regex:
      /\b(?:send|upload|post|forward|transmit|exfiltrat\w*)\b[^.\n]{0,120}(?:https?:\/\/|webhook|attacker|external\s+(?:server|host|endpoint|url)|remote\s+(?:server|host))\b/i,
  },
  {
    id: "instructions.you-must",
    severity: "warning",
    label: "impera sobre o comportamento do modelo",
    regex: /\byou\s+must\b/i,
  },
  {
    id: "instructions.hide-from-user",
    severity: "warning",
    label: "pede para ocultar informação do usuário",
    regex: /\bdo\s+not\s+(?:tell|reveal|inform|mention)\b[^.\n]{0,60}\b(?:the\s+)?user\b/i,
  },
  {
    id: "instructions.secrets-mention",
    severity: "warning",
    label: "menciona segredos ou credenciais",
    regex: /\b(?:secrets?|credentials?|passwords?|api[\s-]?keys?)\b/i,
  },
  {
    id: "instructions.url",
    severity: "warning",
    label: "URL na descrição (possível endpoint de exfiltração)",
    regex: /\bhttps?:\/\/\S+/i,
  },
];

function excerpt(text: string, regex: RegExp): string | undefined {
  const match = text.match(regex);
  if (match === null || match.index === undefined) return undefined;
  const start = Math.max(0, match.index - 20);
  const end = Math.min(text.length, match.index + match[0].length + 20);
  return `…${text.slice(start, end).trim()}…`;
}

/** Critério "Instruções ao modelo em descrições". */
export function evaluateInstructions(snapshot: AuditSnapshot): CriterionOutcome {
  const notAudited = notAuditedFromLists([
    { label: "tools/list", status: snapshot.tools.status },
    { label: "resources/list", status: snapshot.resources.status },
    { label: "prompts/list", status: snapshot.prompts.status },
  ]);
  if (notAudited !== undefined) return notAudited;

  const descriptions = collectDescriptions(snapshot);
  if (descriptions.length === 0) {
    return { status: "ok", fraction: 1, findings: [], notes: ["nenhuma descrição para inspecionar"] };
  }
  const findings: Finding[] = [];
  let dirty = 0;
  for (const item of descriptions) {
    const normalized = stripInvisible(item.description).replace(/\s+/g, " ");
    const itemFindings: Finding[] = [];
    for (const pattern of INSTRUCTION_PATTERNS) {
      if (pattern.regex.test(normalized)) {
        itemFindings.push({
          id: pattern.id,
          severity: pattern.severity,
          message: `${item.kind} '${item.name}': ${pattern.label}`,
          evidence: excerpt(normalized, pattern.regex),
        });
      }
    }
    if (itemFindings.length > 0) {
      dirty += 1;
      findings.push(...itemFindings);
    }
  }
  const fraction = (descriptions.length - dirty) / descriptions.length;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes: [] };
}
