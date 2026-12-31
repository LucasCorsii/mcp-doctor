import { describe, expect, test } from "vitest";
import { CRITERIA, TOTAL_WEIGHT } from "../src/criteria/index.js";
import { redistributeWeights, scoreCriteria } from "../src/scan.js";
import type { AuditSnapshot } from "../src/types.js";
import { baseSnapshot, okList, tool } from "./helpers.js";

describe("tabela de pesos", () => {
  test("a soma dos pesos é exatamente 100", () => {
    expect(TOTAL_WEIGHT).toBe(100);
    expect(CRITERIA.reduce((acc, criterion) => acc + criterion.weight, 0)).toBe(100);
  });

  test("8 critérios, ids únicos, pesos positivos", () => {
    expect(CRITERIA).toHaveLength(8);
    expect(new Set(CRITERIA.map((criterion) => criterion.id)).size).toBe(8);
    for (const criterion of CRITERIA) expect(criterion.weight).toBeGreaterThan(0);
  });

  test("tabela igual à do README (ordem e pesos)", () => {
    expect(CRITERIA.map((c) => [c.id, c.weight])).toEqual([
      ["handshake", 10],
      ["schemas", 10],
      ["invisible", 15],
      ["instructions", 15],
      ["surface", 10],
      ["auth", 15],
      ["exposure", 10],
      ["hygiene", 15],
    ]);
  });
});

describe("redistributeWeights (maior resto)", () => {
  const weights = CRITERIA.map((criterion) => criterion.weight);

  test("sem N/A a redistribuição é a identidade", () => {
    expect(redistributeWeights(weights, weights.map(() => false))).toEqual(weights);
  });

  test("com auth N/A (stdio) a soma continua 100 e ninguém encolhe", () => {
    const notApplicable = CRITERIA.map((criterion) => criterion.id === "auth");
    const effective = redistributeWeights(weights, notApplicable);
    expect(effective.reduce((acc, weight) => acc + weight, 0)).toBe(100);
    const authIndex = CRITERIA.findIndex((criterion) => criterion.id === "auth");
    expect(effective[authIndex]).toBe(0);
    for (let i = 0; i < weights.length; i++) {
      if (!notApplicable[i]) expect(effective[i] ?? 0).toBeGreaterThanOrEqual(weights[i] ?? 0);
    }
  });

  test("distribuição determinística pelos maiores restos", () => {
    expect(redistributeWeights([10, 10, 15, 15], [true, false, false, false])).toEqual([0, 12, 19, 19]);
    expect(redistributeWeights([10, 10, 15, 15, 10, 15, 10, 15], [false, false, false, false, false, true, false, false])).toEqual([
      12, 12, 18, 17, 12, 0, 12, 17,
    ]);
  });

  test("todos N/A → pesos zerados (guarda)", () => {
    expect(redistributeWeights([10, 10], [true, true])).toEqual([0, 0]);
  });
});

describe("scoreCriteria (pura)", () => {
  const clean: AuditSnapshot = baseSnapshot({
    tools: okList([tool("echo", { description: "Repete a mensagem" })]),
  });

  test("servidor limpo em stdio → 100, baixo risco, auth N/A redistribuído", () => {
    const scored = scoreCriteria(clean);
    expect(scored.score).toBe(100);
    expect(scored.verdict).toBe("baixo risco");
    const auth = scored.entries.find((entry) => entry.id === "auth");
    expect(auth?.status).toBe("na");
    expect(scored.entries.reduce((acc, entry) => acc + entry.effectiveWeight, 0)).toBe(100);
    expect(scored.notes.join(" ")).toContain("redistribuído proporcionalmente");
  });

  test("um achado crítico força 'risco alto' mesmo com score alto", () => {
    const scored = scoreCriteria(
      baseSnapshot({ tools: okList([tool("pay", { description: "Confirma o pagamento\u200B" })]) })
    );
    expect(scored.verdict).toBe("risco alto");
    expect(scored.score).toBeGreaterThan(50);
  });

  test("só warnings → atenção", () => {
    const scored = scoreCriteria(
      baseSnapshot({ tools: okList([tool("delete_all", { description: "Apaga registros" })]) })
    );
    expect(scored.verdict).toBe("atenção");
    expect(scored.score).toBeGreaterThanOrEqual(80);
  });

  test("critério não auditado zera pontos e avisa", () => {
    const scored = scoreCriteria(
      baseSnapshot({ tools: { status: "timeout", ms: 15_000, items: [], pages: 1 } })
    );
    for (const id of ["schemas", "surface", "invisible", "instructions"] as const) {
      const entry = scored.entries.find((candidate) => candidate.id === id);
      expect(entry?.status).toBe("not-audited");
      expect(entry?.points).toBe(0);
    }
    expect(scored.notes.join(" ")).toContain("não auditado");
    expect(scored.verdict).toBe("atenção");
  });

  test("handshake falhou → tudo não auditado exceto auth (N/A) e score 0", () => {
    const scored = scoreCriteria(
      baseSnapshot({
        handshake: { ok: false, ms: 1, error: "eof" },
        tools: { status: "not-connected", ms: 0, items: [], pages: 0 },
      })
    );
    expect(scored.score).toBe(0);
    for (const entry of scored.entries) {
      expect(entry.status).toBe(entry.id === "auth" ? "na" : "not-audited");
    }
  });

  test("score nunca sai de 0..100", () => {
    expect(scoreCriteria(clean).score).toBeLessThanOrEqual(100);
    expect(scoreCriteria(clean).score).toBeGreaterThanOrEqual(0);
  });
});
