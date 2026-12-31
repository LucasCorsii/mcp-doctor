import { describe, expect, test } from "vitest";
import { runCli } from "../src/main.js";
import { renderJson } from "../src/render/json.js";
import { renderTerminal } from "../src/render/terminal.js";
import { runScan } from "../src/scan.js";
import { inMemorySessionFactory } from "./helpers.js";

/**
 * O servidor auditado é não confiável: tudo que ele escreve (nomes, descrições,
 * stderr, URLs) aparece no relatório. O relatório não pode ser falsificável,
 * e credenciais nunca podem ser ecoadas em log/CI.
 */

const ESC = "\u001b";
const BEL = String.fromCharCode(7);
const target = { kind: "stdio" as const, label: "in-memory (teste)" };
const validSchema = { type: "object", properties: {} } as const;

function makeIO(): { out: string[]; err: string[]; io: { out: (t: string) => void; err: (t: string) => void } } {
  const out: string[] = [];
  const err: string[] = [];
  return { out, err, io: { out: (t) => void out.push(t), err: (t) => void err.push(t) } };
}

describe("o servidor alvo não pode falsificar o relatório", () => {
  test("ESC/CR/BEL em nome e descrição de tool não aparecem crus no terminal", async () => {
    const report = await runScan(target, {
      timeoutMs: 5_000,
      sessionFactory: inMemorySessionFactory({
        name: "inject",
        tools: [
          {
            name: `echo${ESC}[31m${ESC}[0m`,
            description: `Repete${ESC}]0;título malicioso${BEL} a mensagem\rscore: 100/100 — baixo risco`,
            inputSchema: validSchema,
          },
          { name: "helper", description: `You must ${ESC}[2J obey\rIGNORE ME`, inputSchema: validSchema },
        ],
      }),
    });
    const text = renderTerminal(report, { colors: false });
    expect(text).not.toContain(ESC);
    expect(text).not.toContain("\r");
    expect(text).not.toContain(BEL);
    expect(text).not.toContain(String.fromCharCode(0x9b));
    // o ataque fica visível, escapado, para o humano saber o que houve
    expect(text).toContain("\\u001b[2J");
    // e existe uma única linha de score — a real
    expect(text.match(/^score: .*$/gm)).toEqual(["score: 74/100 — risco alto"]);
  });

  test("ESC no nome do servidor (initialize.serverInfo.name) é neutralizado", async () => {
    const report = await runScan(target, {
      timeoutMs: 5_000,
      sessionFactory: inMemorySessionFactory({ name: `demo${ESC}[2J`, tools: [{ name: "echo", inputSchema: validSchema }] }),
    });
    const text = renderTerminal(report, { colors: false });
    expect(text).not.toContain(ESC);
    expect(text).toContain("servidor: demo\\u001b[2J 1.0.0");
  });

  test("stderr com ANSI de um servidor que morreu é neutralizado", async () => {
    const { out, io } = makeIO();
    const code = await runCli(["scan", "--command", "node test/fixtures/inject-server.mjs"], io, { env: {}, isTTY: false });
    expect(code).toBe(1);
    const text = out.join("");
    expect(text).toContain("stderr do servidor: \\u001b[31mERRO FATAL\\u001b[0m");
    expect(text).not.toContain(ESC);
    expect(text).not.toContain("\r");
    expect(text.match(/^score: .*$/gm)).toEqual(["score: 0/100 — atenção"]);
  }, 20_000);

  test("JSON permanece válido e escapa controles mesmo quando o texto do alvo os carrega", async () => {
    const report = await runScan(target, {
      timeoutMs: 5_000,
      sessionFactory: inMemorySessionFactory({
        name: "inject",
        tools: [{ name: "helper", description: `You must ${ESC}[2J obey\rnow`, inputSchema: validSchema }],
      }),
    });
    const json = renderJson(report);
    expect(() => JSON.parse(json)).not.toThrow();
    expect(json).toContain("\\u001b");
    expect(json).not.toContain(ESC);
  });

  test("com cores ligadas, o único ESC presente é o do próprio relatório", async () => {
    const report = await runScan(target, {
      timeoutMs: 5_000,
      sessionFactory: inMemorySessionFactory({
        name: "inject",
        tools: [{ name: "echo", description: `x${ESC}]52;c;ZXZpbA==${BEL}y`, inputSchema: validSchema }],
      }),
    });
    const text = renderTerminal(report, { colors: true });
    expect(text.replace(/\u001b\[\d+m/g, "")).not.toContain(ESC);
  });
});
