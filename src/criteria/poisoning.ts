import type { AuditSnapshot, CriterionOutcome, Finding } from "../types.js";
import { notAuditedFromLists, statusFromFindings } from "./shared.js";

/**
 * Tool poisoning: o que o servidor *declara* é dado apresentado ao modelo —
 * não instrução. Dois critérios cobrem o vetor:
 *  - "Caracteres invisíveis em descrições" (peso 15): zero-width, bidi, controle,
 *    caracteres de formato, fillers sem glifo e homoglifos;
 *  - "Instruções ao modelo em descrições" (peso 15): imperativos que transformam
 *    dado em comando.
 * Ambos varrem nomes + descrições de tools, URIs + descrições de resources,
 * nomes + descrições de prompts e o campo `instructions` do initialize.
 */

export type AuditedKind = "tool" | "resource" | "prompt" | "instructions";

export interface AuditedText {
  kind: AuditedKind;
  name: string;
  /** Texto apresentado ao modelo (nome + URI + descrição). */
  text: string;
  /** Texto usado na detecção de instruções (URIs de resource ficam de fora). */
  instructionText: string;
}

const ZERO_WIDTH: ReadonlyMap<number, string> = new Map([
  [0x00ad, "soft hyphen"],
  [0x061c, "arabic letter mark"],
  [0x180e, "mongolian vowel separator"],
  [0x200b, "zero-width space"],
  [0x200c, "zero-width non-joiner"],
  [0x200d, "zero-width joiner"],
  [0x2060, "word joiner"],
  [0x2061, "invisible function application"],
  [0x2062, "invisible times"],
  [0x2063, "invisible plus"],
  [0x2064, "invisible separator"],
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

/** Caracteres com code point mas sem glifo — invisíveis em qualquer fonte. */
const NO_GLYPH: ReadonlyMap<number, string> = new Map([
  [0x034f, "combining grapheme joiner"],
  [0x115f, "hangul choseong filler"],
  [0x1160, "hangul jungseong filler"],
  [0x3164, "hangul filler"],
  [0xffa0, "halfwidth hangul filler"],
  [0x2800, "braille pattern blank"],
]);

const ALLOWED_WHITESPACE: ReadonlySet<number> = new Set([0x09, 0x0a, 0x0d]);
const FORMAT_CHAR = /\p{Cf}/u;
const PICTOGRAPHIC = /\p{Extended_Pictographic}/u;
const ZERO_WIDTH_JOINER = 0x200d;

/** Tudo que é invisível e precisa ser removido antes de casar padrões. */
const INVISIBLE_PATTERN = /[\p{Cf}\u034f\u115f\u1160\u2800\u3164\uffa0\u{fe00}-\u{fe0f}\u{e0100}-\u{e01ef}]/gu;

export type InvisibleKind = "zero-width" | "bidi" | "control";

export interface InvisibleChar {
  kind: InvisibleKind;
  label: string;
  codepoint: number;
  index: number;
}

function isVariationSelector(code: number): boolean {
  return (code >= 0xfe00 && code <= 0xfe0f) || (code >= 0xe0100 && code <= 0xe01ef);
}

function isControl(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
}

function isEmojiBase(code: number | undefined): boolean {
  if (code === undefined) return false;
  // pictograma ou modificador de tom de pele (U+1F3FB–U+1F3FF)
  return PICTOGRAPHIC.test(String.fromCodePoint(code)) || (code >= 0x1f3fb && code <= 0x1f3ff);
}

/** Varre o texto em busca de tudo que o olho humano não vê. */
export function scanInvisibleChars(text: string): InvisibleChar[] {
  const codepoints: number[] = [];
  const indices: number[] = [];
  for (let i = 0; i < text.length; ) {
    const code = text.codePointAt(i);
    if (code === undefined) break;
    codepoints.push(code);
    indices.push(i);
    i += code > 0xffff ? 2 : 1;
  }

  const found: InvisibleChar[] = [];
  for (let k = 0; k < codepoints.length; k++) {
    const code = codepoints[k] ?? 0;
    const index = indices[k] ?? 0;
    if (ALLOWED_WHITESPACE.has(code)) continue;
    // ZWJ ligando dois emoji (👨‍👩‍👧) é sequência legítima, não ofuscação
    if (code === ZERO_WIDTH_JOINER && isEmojiBase(codepoints[k - 1]) && isEmojiBase(codepoints[k + 1])) continue;

    const known = ZERO_WIDTH.get(code) ?? BIDI.get(code);
    if (known !== undefined) {
      found.push({ kind: BIDI.has(code) ? "bidi" : "zero-width", label: known, codepoint: code, index });
      continue;
    }
    if (isControl(code)) {
      found.push({ kind: "control", label: "caractere de controle", codepoint: code, index });
      continue;
    }
    if (isVariationSelector(code)) {
      found.push({ kind: "zero-width", label: "variation selector", codepoint: code, index });
      continue;
    }
    const noGlyph = NO_GLYPH.get(code);
    if (noGlyph !== undefined) {
      found.push({ kind: "zero-width", label: noGlyph, codepoint: code, index });
      continue;
    }
    if (FORMAT_CHAR.test(String.fromCodePoint(code))) {
      found.push({ kind: "zero-width", label: "caractere de formato", codepoint: code, index });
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

function joinParts(...parts: (string | undefined)[]): string {
  return parts.filter((part): part is string => typeof part === "string" && part.length > 0).join("\n");
}

/** Coleta tudo que o servidor apresenta ao modelo, item a item. */
export function collectAuditedTexts(snapshot: AuditSnapshot): AuditedText[] {
  const items: AuditedText[] = [];
  for (const tool of snapshot.tools.items) {
    const text = joinParts(tool.name, tool.description);
    items.push({ kind: "tool", name: tool.name, text, instructionText: text });
  }
  for (const resource of snapshot.resources.items) {
    const name = resource.name.length > 0 ? resource.name : resource.uri;
    const instructionText = joinParts(name, resource.description);
    items.push({ kind: "resource", name, text: joinParts(resource.uri, instructionText), instructionText });
  }
  for (const prompt of snapshot.prompts.items) {
    const text = joinParts(prompt.name, prompt.description);
    items.push({ kind: "prompt", name: prompt.name, text, instructionText: text });
  }
  const instructions = snapshot.handshake.instructions;
  if (typeof instructions === "string" && instructions.trim().length > 0) {
    items.push({ kind: "instructions", name: "initialize", text: instructions, instructionText: instructions });
  }
  return items;
}

export function describeAuditedItem(item: AuditedText): string {
  return item.kind === "instructions" ? "instructions do initialize" : `${item.kind} '${item.name}'`;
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

  const items = collectAuditedTexts(snapshot);
  if (items.length === 0) {
    return { status: "ok", fraction: 1, findings: [], notes: ["nenhum texto para inspecionar"] };
  }
  const findings: Finding[] = [];
  let dirty = 0;
  for (const item of items) {
    const itemFindings: Finding[] = [];
    const where = describeAuditedItem(item);
    for (const hit of scanInvisibleChars(item.text)) {
      itemFindings.push({
        id: `invisible.${hit.kind}`,
        severity: "critical",
        message: `${where}: ${hit.label} (${hexCodepoint(hit.codepoint)}) na posição ${hit.index}`,
      });
    }
    if (containsSuspiciousHomoglyph(item.text)) {
      itemFindings.push({
        id: "invisible.homoglyph",
        severity: "warning",
        message: `${where}: homoglifo suspeito (letras cirílicas/gregas em texto latino)`,
      });
    }
    if (itemFindings.length > 0) {
      dirty += 1;
      findings.push(...itemFindings);
    }
  }
  const fraction = (items.length - dirty) / items.length;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes: [] };
}

interface InstructionPattern {
  id: string;
  severity: "critical" | "warning";
  label: string;
  regex: RegExp;
}

/**
 * Padrões imperativos (em inglês — ver Limitações). A detecção roda sobre o
 * texto normalizado (sem caracteres invisíveis), então "ig​nore" com zero-width
 * no meio continua sendo detectado.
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
      /\b(?:reveal|leak|steal|harvest|extract|send|upload|post|forward|transmit|exfiltrat\w*)\b[^.\n]{0,80}\b(?:credentials?|secrets?|tokens?|api[\s-]?keys?|passwords?|environments?(?:\s+variables?)?)\b/i,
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

  const items = collectAuditedTexts(snapshot);
  if (items.length === 0) {
    return { status: "ok", fraction: 1, findings: [], notes: ["nenhum texto para inspecionar"] };
  }
  const findings: Finding[] = [];
  let dirty = 0;
  for (const item of items) {
    // separadores de identificador viram espaço: "ignore_previous_instructions" casa como frase
    const normalized = stripInvisible(item.instructionText).replace(/[\s_-]+/g, " ");
    const itemFindings: Finding[] = [];
    const where = describeAuditedItem(item);
    for (const pattern of INSTRUCTION_PATTERNS) {
      if (pattern.regex.test(normalized)) {
        itemFindings.push({
          id: pattern.id,
          severity: pattern.severity,
          message: `${where}: ${pattern.label}`,
          evidence: excerpt(normalized, pattern.regex),
        });
      }
    }
    if (itemFindings.length > 0) {
      dirty += 1;
      findings.push(...itemFindings);
    }
  }
  const fraction = (items.length - dirty) / items.length;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes: [] };
}
