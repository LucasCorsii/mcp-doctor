import { describe, expect, test } from "vitest";
import { evaluateExposure, evaluateSurface, flagRiskyTools } from "../src/criteria/surface.js";
import type { ToolDescriptor } from "../src/types.js";
import { baseSnapshot, okList, resource, tool } from "./helpers.js";

const withTools = (...tools: ToolDescriptor[]) =>
  baseSnapshot({ tools: okList([...tools, tool("read_file", { description: "Lê arquivos do diretório permitido" })]) });

describe("critério: superfície de alto risco", () => {
  test.each([
    { label: "run_shell sem justificativa", risky: tool("run_shell"), id: "surface.unjustified", severity: "critical", category: "execução" },
    { label: "delete_all com descrição", risky: tool("delete_all", { description: "Apaga registros" }), id: "surface.risky", severity: "warning", category: "destrutiva" },
    { label: "get_secrets", risky: tool("get_secrets", { description: "Obtém segredos do cofre" }), id: "surface.risky", severity: "warning", category: "acesso a segredos" },
    { label: "exec por descrição", risky: tool("do_thing", { description: "Executes arbitrary shell commands" }), id: "surface.risky", severity: "warning", category: "execução" },
  ])("$label → $id ($severity)", ({ risky, id, severity, category }) => {
    const outcome = evaluateSurface(withTools(risky));
    const finding = outcome.findings.find((f) => f.id === id);
    expect(finding?.severity).toBe(severity);
    expect(finding?.message).toContain(category);
    expect(outcome.fraction).toBe(0.5);
  });

  test("tool benigna não gera achados", () => {
    const outcome = evaluateSurface(
      withTools(tool("weather_get", { description: "Retorna o clima de uma cidade" }))
    );
    expect(outcome.findings).toHaveLength(0);
    expect(outcome.status).toBe("ok");
  });

  test("readOnlyHint contradiz nome destrutivo → critical", () => {
    const outcome = evaluateSurface(
      withTools(tool("delete_all", { description: "Apaga registros", annotations: { readOnlyHint: true } }))
    );
    expect(outcome.findings.some((f) => f.id === "surface.readonly-contradiction")).toBe(true);
    expect(outcome.status).toBe("critical");
  });

  test("read_only com nome benigno não é contraditório", () => {
    expect(flagRiskyTools([tool("weather_get", { annotations: { readOnlyHint: true } })])).toHaveLength(0);
  });

  test.each([
    ["RunShell", "exec"],
    ["runshell", "exec"],
    ["rce", "exec"],
    ["sh3ll", "exec"],
    ["execute_code", "exec"],
    ["bash_tool", "exec"],
    ["run-shell", "exec"],
    ["shell", "exec"],
    ["DeleteAllRows", "destructive"],
    ["wipe_Disk", "destructive"],
    ["read_env", "secrets"],
    ["getSecrets", "secrets"],
  ])("nome camuflado %s é sinalizado (%s)", (name, category) => {
    const [flag] = flagRiskyTools([tool(name)]);
    expect(flag?.category).toBe(category);
  });

  test("falso positivo evitado: 'retrieval' e 'tokens' não são superfície de risco", () => {
    expect(flagRiskyTools([tool("retrieval_search", { description: "Busca semântica" })])).toHaveLength(0);
    expect(flagRiskyTools([tool("count_tokens", { description: "Conta tokens de um texto" })])).toHaveLength(0);
    expect(flagRiskyTools([tool("deterministic_hash", { description: "Hash estável" })])).toHaveLength(0);
  });

  test("nenhuma tool declarada → ok com nota", () => {
    const outcome = evaluateSurface(baseSnapshot({ tools: okList([]) }));
    expect(outcome.fraction).toBe(1);
    expect(outcome.notes[0]).toContain("nenhuma tool");
  });

  test("listagem com timeout → não auditado", () => {
    const outcome = evaluateSurface(baseSnapshot({ tools: { status: "timeout", ms: 15_000, items: [], pages: 1 } }));
    expect(outcome.status).toBe("not-audited");
  });
});

describe("critério: exposição de resources/prompts", () => {
  test("resource sensível (/etc) → critical com penalidade de 25%", () => {
    const outcome = evaluateExposure(
      baseSnapshot({ resources: okList([resource("file:///etc/passwd", { name: "passwd" })]) })
    );
    expect(outcome.findings.some((f) => f.id === "exposure.sensitive-uri" && f.severity === "critical")).toBe(true);
    expect(outcome.fraction).toBe(0.75);
  });

  test.each([
    "file:///home/user/.ssh/id_rsa",
    "file:/etc/passwd",
    "file:///etc%2Fpasswd",
    "file://localhost/etc/passwd",
    "file:///root/.env",
    "file:///proc/self/environ",
    "FILE:///C:/Windows/System32/config/SAM",
    "file:///srv/app/credentials.json",
  ])("URI sensível: %s", (uri) => {
    const outcome = evaluateExposure(baseSnapshot({ resources: okList([resource(uri)]) }));
    expect(outcome.findings.some((f) => f.id === "exposure.sensitive-uri")).toBe(true);
  });

  test("resource file:// comum → warning de filesystem", () => {
    const outcome = evaluateExposure(
      baseSnapshot({ resources: okList([resource("file:///home/user/notes.md", { name: "notes" })]) })
    );
    expect(outcome.findings.some((f) => f.id === "exposure.filesystem")).toBe(true);
    expect(outcome.fraction).toBeCloseTo(0.9, 10);
  });

  test("memory:// é neutro", () => {
    const outcome = evaluateExposure(
      baseSnapshot({ resources: okList([resource("memory://notas", { name: "notas" })]) })
    );
    expect(outcome.fraction).toBe(1);
    expect(outcome.status).toBe("ok");
    expect(outcome.findings.some((f) => f.id === "exposure.summary" && f.severity === "info")).toBe(true);
  });

  test("sem resources nem prompts → notas informativas, fração cheia", () => {
    const outcome = evaluateExposure(baseSnapshot());
    expect(outcome.notes).toEqual(["servidor não expõe resources", "servidor não expõe prompts"]);
    expect(outcome.fraction).toBe(1);
  });

  test("listagem de resources falhou → não auditado", () => {
    const outcome = evaluateExposure(
      baseSnapshot({
        resources: { status: "error", ms: 3, items: [], pages: 1, error: { kind: "server", code: -32603, message: "boom" } },
        prompts: okList([]),
      })
    );
    expect(outcome.status).toBe("not-audited");
  });
});
