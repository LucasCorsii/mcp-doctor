import { describe, expect, test } from "vitest";
import { evaluateHandshake, evaluateHygiene } from "../src/criteria/protocol.js";
import type { ListResult, ListStatus } from "../src/types.js";
import { baseSnapshot, okList } from "./helpers.js";

const failedList = (status: ListStatus, error?: { kind: "server" | "invalid-result" | "transport"; message: string }): ListResult<never> => ({
  status,
  ms: 5,
  items: [],
  pages: 1,
  ...(error ? { error: { ...error, code: -32603 } } : {}),
});

describe("critério: handshake e versão do protocolo", () => {
  test("ok com versão e capacidades → fração 1", () => {
    const outcome = evaluateHandshake(baseSnapshot());
    expect(outcome.fraction).toBe(1);
    expect(outcome.notes).toEqual(["capacidades: tools", "servidor: demo 1.0.0"]);
  });

  test("sem protocolVersion → warning, fração 0.7", () => {
    const outcome = evaluateHandshake(baseSnapshot({ handshake: { ok: true, ms: 5, capabilities: { tools: {} } } }));
    expect(outcome.fraction).toBeCloseTo(0.7, 10);
    expect(outcome.findings.some((f) => f.id === "handshake.no-version")).toBe(true);
  });

  test("sem capacidades → warning, fração 0.7", () => {
    const outcome = evaluateHandshake(baseSnapshot({ handshake: { ok: true, ms: 5, protocolVersion: "2025-06-18" } }));
    expect(outcome.fraction).toBeCloseTo(0.7, 10);
    expect(outcome.findings.some((f) => f.id === "handshake.no-capabilities")).toBe(true);
  });

  test("capacidades vazias → ok com nota honesta", () => {
    const outcome = evaluateHandshake(baseSnapshot({ handshake: { ok: true, ms: 5, protocolVersion: "2025-06-18", capabilities: {} } }));
    expect(outcome.fraction).toBe(1);
    expect(outcome.notes.some((n) => n.includes("nenhuma capacidade"))).toBe(true);
  });

  test("handshake falhou → não auditado", () => {
    const outcome = evaluateHandshake(baseSnapshot({ handshake: { ok: false, ms: 5, error: "timeout" } }));
    expect(outcome.status).toBe("not-audited");
    expect(outcome.notes[0]).toContain("timeout");
  });
});

describe("critério: higiene de protocolo (4 checks)", () => {
  test("sem erros, rápido, transporte limpo e close limpo → fração 1", () => {
    const outcome = evaluateHygiene(baseSnapshot());
    expect(outcome.fraction).toBe(1);
    expect(outcome.status).toBe("ok");
    expect(outcome.notes.join(" ")).toContain("desconexão limpa");
  });

  test("erro estruturado → check passa com nota", () => {
    const outcome = evaluateHygiene(
      baseSnapshot({ tools: failedList("error", { kind: "server", message: "falha interna controlada" }) })
    );
    expect(outcome.fraction).toBe(1);
    expect(outcome.notes.some((n) => n.includes("estruturada"))).toBe(true);
  });

  test("erro com stack trace no payload → critical", () => {
    const outcome = evaluateHygiene(
      baseSnapshot({
        tools: failedList("error", { kind: "server", message: "boom\n    at Object.<anonymous> (/app/server.js:12:19)\n    at node:internal/main" }),
      })
    );
    const finding = outcome.findings.find((f) => f.id === "hygiene.stack-trace");
    expect(finding?.severity).toBe("critical");
    expect(outcome.fraction).toBe(0.75);
  });

  test("resposta fora do schema → critical explícito", () => {
    const outcome = evaluateHygiene(
      baseSnapshot({ tools: failedList("invalid", { kind: "invalid-result", message: "tools.0.inputSchema: expected object" }) })
    );
    const finding = outcome.findings.find((f) => f.id === "hygiene.invalid-result");
    expect(finding?.severity).toBe("critical");
    expect(finding?.message).toContain("tools/list");
    expect(outcome.fraction).toBe(0.75);
  });

  test("timeout na listagem → warning", () => {
    const outcome = evaluateHygiene(baseSnapshot({ tools: failedList("timeout", { kind: "server", message: "Request timeout" }) }));
    expect(outcome.findings.find((f) => f.id === "hygiene.timeout")?.severity).toBe("warning");
    expect(outcome.fraction).toBe(0.75);
  });

  test("resposta mais lenta que o timeout → warning", () => {
    const outcome = evaluateHygiene(baseSnapshot({ tools: okList([], 20_000), timeoutMs: 15_000 }));
    expect(outcome.findings.some((f) => f.id === "hygiene.timeout")).toBe(true);
  });

  test("lixo no transporte (stdout não-JSON) → critical", () => {
    const outcome = evaluateHygiene(baseSnapshot({ transportErrors: ["Unexpected token s in JSON"] }));
    const finding = outcome.findings.find((f) => f.id === "hygiene.transport-noise");
    expect(finding?.severity).toBe("critical");
    expect(finding?.evidence).toContain("Unexpected token");
    expect(outcome.fraction).toBe(0.75);
  });

  test("desconexão suja → critical", () => {
    const outcome = evaluateHygiene(baseSnapshot({ close: { ok: false, ms: 1, error: "processo travado" } }));
    expect(outcome.findings.find((f) => f.id === "hygiene.dirty-close")?.severity).toBe("critical");
    expect(outcome.fraction).toBe(0.75);
  });

  test("dois problemas simultâneos → fração 0.5", () => {
    const outcome = evaluateHygiene(
      baseSnapshot({ transportErrors: ["lixo"], close: { ok: false, ms: 1, error: "x" } })
    );
    expect(outcome.fraction).toBe(0.5);
  });

  test("handshake falhou → não auditado", () => {
    const outcome = evaluateHygiene(baseSnapshot({ handshake: { ok: false, ms: 5, error: "eof" } }));
    expect(outcome.status).toBe("not-audited");
  });
});
