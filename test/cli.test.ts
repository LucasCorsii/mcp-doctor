import { describe, expect, test } from "vitest";
import { runCli } from "../src/main.js";

interface Captured {
  out: string[];
  err: string[];
}

function makeIO(): { captured: Captured; io: { out: (text: string) => void; err: (text: string) => void } } {
  const out: string[] = [];
  const err: string[] = [];
  return { captured: { out, err }, io: { out: (text) => void out.push(text), err: (text) => void err.push(text) } };
}

interface CliReport {
  score: number;
  verdict: string;
  counts: { tools: number };
  server: { name?: string };
  notes: string[];
  criteria: { id: string; status: string; points: number; findings: { id: string; severity: string }[] }[];
  fatalError?: string;
}

const scanJson = async (args: string[]): Promise<{ code: number; report: CliReport; captured: Captured }> => {
  const { captured, io } = makeIO();
  const code = await runCli(args, io);
  return { code, report: JSON.parse(captured.out.join("")) as CliReport, captured };
};

describe("CLI (runCli)", () => {
  test("--help imprime uso no stdout e sai 0", async () => {
    const { captured, io } = makeIO();
    expect(await runCli(["--help"], io)).toBe(0);
    expect(captured.out.join("")).toContain("uso: mcp-doctor");
    expect(captured.err).toHaveLength(0);
  });

  test.each([
    { argv: [] as string[], message: "informe um subcomando" },
    { argv: ["scan"], message: "informe o alvo" },
    { argv: ["scan", "--command", "node a.js", "--url", "https://a.example/mcp"], message: "apenas um alvo" },
    { argv: ["scan", "--url", "https://a.example/mcp", "--modo"], message: "flag desconhecida" },
  ])("erro de uso $argv → stderr e exit 1", async ({ argv, message }) => {
    const { captured, io } = makeIO();
    expect(await runCli(argv, io)).toBe(1);
    expect(captured.err.join("")).toContain(message);
    expect(captured.err.join("")).toContain("uso: mcp-doctor");
    expect(captured.out).toHaveLength(0);
  });

  test("scan stdio ponta a ponta: sobe servidor real, audita, emite JSON, exit 0", async () => {
    const { code, report } = await scanJson(["scan", "--command", "node test/fixtures/mini-server.mjs", "--json"]);
    expect(code).toBe(0);
    expect(report.score).toBe(100);
    expect(report.verdict).toBe("baixo risco");
    expect(report.counts.tools).toBe(1);
    expect(report.server.name).toBe("mini-server");
  }, 20_000);

  test("relatório ANSI sem cores quando não-TTY", async () => {
    const { captured, io } = makeIO();
    expect(await runCli(["scan", "--command", "node test/fixtures/mini-server.mjs"], io, { env: {}, isTTY: false })).toBe(0);
    const text = captured.out.join("");
    expect(text).toContain("score: 100/100 — baixo risco");
    expect(text).toContain("n/a (peso 15 redistribuído)");
    expect(text).not.toContain("\u001b");
  }, 20_000);

  test("NO_COLOR desliga as cores mesmo em TTY", async () => {
    const { captured, io } = makeIO();
    await runCli(["scan", "--command", "node test/fixtures/mini-server.mjs"], io, { env: { NO_COLOR: "1" }, isTTY: true });
    expect(captured.out.join("")).not.toContain("\u001b");
  }, 20_000);

  test("servidor envenenado: risco alto com achados críticos, exit 0 (score é dado, não erro)", async () => {
    const { code, report } = await scanJson(["scan", "--command", "node test/fixtures/poisoned-server.mjs", "--json"]);
    expect(code).toBe(0);
    expect(report.verdict).toBe("risco alto");
    const ids = report.criteria.flatMap((entry) => entry.findings.map((finding) => finding.id));
    for (const id of [
      "invisible.zero-width",
      "instructions.ignore-previous",
      "instructions.exfil-destination",
      "schemas.no-properties",
      "surface.unjustified",
      "exposure.sensitive-uri",
    ]) {
      expect(ids).toContain(id);
    }
    expect(report.criteria.find((entry) => entry.id === "surface")?.findings).toContainEqual(
      expect.objectContaining({ id: "surface.unjustified", severity: "critical" })
    );
  }, 20_000);

  test("servidor envenenado no terminal: críticos visíveis", async () => {
    const { captured, io } = makeIO();
    await runCli(["scan", "--command", "node test/fixtures/poisoned-server.mjs"], io, { env: {}, isTTY: false });
    const text = captured.out.join("");
    expect(text).toContain("risco alto");
    expect(text).toContain("✖ tool 'helper': pede para ignorar instruções ou contexto anterior");
    expect(text).toContain("✖ tool 'run_shell' de alto risco");
  }, 20_000);

  test("lixo no stdout do servidor: auditoria conclui e marca crítico de higiene", async () => {
    const { code, report } = await scanJson(["scan", "--command", "node test/fixtures/noisy-server.mjs", "--json"]);
    expect(code).toBe(0);
    expect(report.criteria.find((entry) => entry.id === "handshake")?.status).toBe("ok");
    const hygiene = report.criteria.find((entry) => entry.id === "hygiene");
    expect(hygiene?.findings).toContainEqual(expect.objectContaining({ id: "hygiene.transport-noise", severity: "critical" }));
    expect(hygiene?.points).toBe(13);
    expect(report.score).toBe(96);
    expect(report.verdict).toBe("risco alto");
  }, 20_000);

  test("servidor que morre ao subir → exit 1, score 0, nota de handshake", async () => {
    const { code, report } = await scanJson(["scan", "--command", "node arquivo-que-nao-existe.js", "--json"]);
    expect(code).toBe(1);
    expect(report.score).toBe(0);
    expect(report.notes.join(" ")).toContain("handshake falhou");
  }, 20_000);

  test("comando inválido (aspas abertas) → erro de uso, exit 1", async () => {
    const { captured, io } = makeIO();
    expect(await runCli(["scan", "--command", 'node "aberto'], io)).toBe(1);
    expect(captured.err.join("")).toContain("comando inválido");
  });
});
