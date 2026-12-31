import { describe, expect, test } from "vitest";
import { runCli } from "../src/main.js";
import { renderJson } from "../src/render/json.js";
import { runScan, redactCredentials } from "../src/scan.js";

/**
 * Senhas embutidas em URL nunca podem parar em log, stdout ou CI: a CLI
 * rejeita a URL no parsing; quem usa runScan como biblioteca recebe o
 * relatório com credenciais redigidas.
 */

function makeIO(): { out: string[]; err: string[]; io: { out: (t: string) => void; err: (t: string) => void } } {
  const out: string[] = [];
  const err: string[] = [];
  return { out, err, io: { out: (t) => void out.push(t), err: (t) => void err.push(t) } };
}

describe("credenciais nunca são ecoadas", () => {
  test("URL com usuário:senha é rejeitada no parsing, sem ecoar a senha (exit 1)", async () => {
    const { out, err, io } = makeIO();
    const code = await runCli(["scan", "--url", "http://admin:senha-secreta@127.0.0.1:1/mcp", "--json"], io);
    expect(code).toBe(1);
    expect(out).toHaveLength(0);
    expect(err.join("")).toContain("usuário:senha");
    expect(err.join("")).not.toContain("senha-secreta");
  });

  test("runScan usado como biblioteca redige credenciais em rótulo, erro e notas", async () => {
    const url = "http://admin:senha-secreta@127.0.0.1:1/mcp";
    const report = await runScan(
      { kind: "url", label: url, url },
      {
        timeoutMs: 500,
        sessionFactory: async () => {
          throw new Error(`Request cannot be constructed from a URL that includes credentials: ${url}`);
        },
      }
    );
    expect(renderJson(report)).not.toContain("senha-secreta");
    expect(report.target.label).toBe("http://***@127.0.0.1:1/mcp");
    expect(report.fatalError).toContain("http://***@127.0.0.1:1/mcp");
    expect(report.criteria.find((entry) => entry.id === "auth")?.status).toBe("not-audited");
  });

  test("redactCredentials preserva a URL sem as credenciais", () => {
    expect(redactCredentials("falhou em https://user:p@ss@example.com/a?b=1 e http://x.example/y")).toBe(
      "falhou em https://***@example.com/a?b=1 e http://x.example/y"
    );
    expect(redactCredentials("sem credenciais em https://example.com/")).toBe("sem credenciais em https://example.com/");
  });
});
