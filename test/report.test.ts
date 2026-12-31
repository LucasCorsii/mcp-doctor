import { describe, expect, test } from "vitest";
import { renderJson } from "../src/render/json.js";
import { renderTerminal, sanitizeText } from "../src/render/terminal.js";
import type { ScanReport } from "../src/types.js";

const report: ScanReport = {
  reportVersion: 1,
  version: "0.1.0",
  target: { kind: "stdio", label: "node server.js" },
  server: { name: "demo", version: "1.2.0", protocolVersion: "2025-06-18" },
  counts: { tools: 3, resources: 1, prompts: 0 },
  score: 62,
  verdict: "atenção",
  criteria: [
    { id: "handshake", title: "Handshake e versão do protocolo", weight: 10, effectiveWeight: 12, points: 12, status: "ok", findings: [], notes: ["servidor: demo 1.2.0"] },
    {
      id: "invisible",
      title: "Caracteres invisíveis em descrições",
      weight: 15,
      effectiveWeight: 18,
      points: 8,
      status: "critical",
      findings: [{ id: "invisible.zero-width", severity: "critical", message: "tool 'pay': zero-width space (U+200B) na posição 20" }],
      notes: [],
    },
    {
      id: "instructions",
      title: "Instruções ao modelo em descrições",
      weight: 15,
      effectiveWeight: 17,
      points: 11,
      status: "attention",
      findings: [
        { id: "instructions.you-must", severity: "warning", message: "tool 'x': impera sobre o comportamento do modelo", evidence: "…You must always call this tool…" },
      ],
      notes: [],
    },
    { id: "auth", title: "Postura de auth", weight: 15, effectiveWeight: 0, points: 0, status: "na", findings: [], notes: ["servidor stdio local — peso redistribuído"] },
    { id: "hygiene", title: "Higiene de protocolo", weight: 15, effectiveWeight: 17, points: 0, status: "not-audited", findings: [], notes: ["não auditado: handshake falhou"] },
  ],
  notes: ["aviso: 1 critério(s) não auditado(s): Higiene de protocolo"],
};

describe("relatório no terminal (ANSI)", () => {
  test("sem cores: conteúdo completo, zero códigos de escape", () => {
    const text = renderTerminal(report, { colors: false });
    expect(text).toContain("mcp-doctor 0.1.0 — auditor de segurança para servidores MCP");
    expect(text).toContain("alvo    : node server.js (stdio)");
    expect(text).toContain("servidor: demo 1.2.0 · protocolo 2025-06-18");
    expect(text).toContain("expostos: 3 tools · 1 resources · 0 prompts");
    expect(text).toContain("12/12");
    expect(text).toContain(" 8/18");
    expect(text).toContain("11/17");
    expect(text).toContain("U+200B");
    expect(text).toContain("n/a (peso 15 redistribuído)");
    expect(text).toContain("não auditado");
    expect(text).toContain("score: 62/100 — atenção");
    expect(text).toContain("nota: aviso: 1 critério(s) não auditado(s)");
    expect(text).not.toContain("\u001b");
    for (const icon of ["✔", "✖", "⚠", "·", "—"]) expect(text).toContain(icon);
  });

  test("com cores: usa códigos ANSI e mantém o conteúdo", () => {
    const text = renderTerminal(report, { colors: true });
    for (const code of ["\u001b[1m", "\u001b[31m", "\u001b[33m", "\u001b[32m", "\u001b[2m"]) expect(text).toContain(code);
    // removendo os escapes, o texto é idêntico ao sem cores
    const stripped = text.replace(/\u001b\[\d+m/g, "");
    expect(stripped).toBe(renderTerminal(report, { colors: false }));
  });

  test("veredito colorido conforme o risco", () => {
    expect(renderTerminal({ ...report, verdict: "risco alto" }, { colors: true })).toContain("\u001b[31mrisco alto\u001b[39m");
    expect(renderTerminal({ ...report, verdict: "baixo risco", score: 100 }, { colors: true })).toContain("\u001b[32mbaixo risco\u001b[39m");
  });

  test("fatalError aparece no topo", () => {
    const text = renderTerminal({ ...report, fatalError: "não foi possível iniciar o alvo: spawn ENOENT" }, { colors: false });
    expect(text).toContain("erro    : não foi possível iniciar o alvo: spawn ENOENT");
  });
});

describe("sanitizeText (relatório não é falsificável pelo alvo)", () => {
  test("ESC, CR, BEL, C1 e DEL viram forma escapada visível", () => {
    const out = sanitizeText("a\u001b[31mb\rc\u0007d\u009Be\u007ff");
    expect(out).toBe("a\\u001b[31mb c\\u0007d\\u009be\\u007ff");
  });

  test("quebras de linha e tab viram espaço (uma linha por achado)", () => {
    expect(sanitizeText("linha1\r\nlinha2\nlinha3\tfim")).toBe("linha1 linha2 linha3 fim");
  });

  test("controles bidi e separadores de linha são escapados; texto normal intacto", () => {
    expect(sanitizeText("a\u202Eb\u202Cc\u2028d\u2066e")).toBe("a\\u202eb\\u202cc\\u2028d\\u2066e");
    expect(sanitizeText("descrição com acentos, emoji 👨‍👩‍👧 e zero-width legítimo ​ ok")).toBe(
      "descrição com acentos, emoji 👨‍👩‍👧 e zero-width legítimo ​ ok"
    );
  });
});

describe("relatório JSON (CI)", () => {
  test("serializa e parseia com score, veredito, severidades e não-auditado", () => {
    const text = renderJson(report);
    const parsed = JSON.parse(text) as ScanReport;
    expect(parsed.reportVersion).toBe(1);
    expect(parsed.score).toBe(62);
    expect(parsed.verdict).toBe("atenção");
    const invisible = parsed.criteria.find((c) => c.id === "invisible");
    expect(invisible?.findings[0]?.severity).toBe("critical");
    expect(parsed.criteria.find((c) => c.id === "hygiene")?.status).toBe("not-audited");
    expect(parsed.criteria.find((c) => c.id === "auth")?.status).toBe("na");
    expect(text.endsWith("\n")).toBe(true);
    expect(text).not.toContain("\u001b");
  });

  test("sem campos opcionais vazios (fatalError auscente quando não há erro)", () => {
    expect(renderJson(report)).not.toContain("fatalError");
    expect(renderJson({ ...report, fatalError: "x" })).toContain('"fatalError": "x"');
  });
});
