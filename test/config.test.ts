import { describe, expect, test } from "vitest";
import { colorsEnabled, parseArgs, splitCommandSpec } from "../src/config.js";

const SCAN_BASE = { command: "scan", json: false, timeoutMs: 15_000 } as const;

describe("parseArgs (CLI manual)", () => {
  test("scan + command", () => {
    expect(parseArgs(["scan", "--command", "node server.js"])).toEqual({
      ...SCAN_BASE,
      target: { kind: "stdio", commandSpec: "node server.js" },
    });
  });

  test("scan + command sem aspas junta tokens até a próxima flag", () => {
    expect(parseArgs(["scan", "--command", "node", "server.js", "--json"])).toEqual({
      ...SCAN_BASE,
      json: true,
      target: { kind: "stdio", commandSpec: "node server.js" },
    });
  });

  test("forma --flag=valor não junta tokens seguintes", () => {
    expect(parseArgs(["scan", "--command=node server.js", "--json"])).toEqual({
      ...SCAN_BASE,
      json: true,
      target: { kind: "stdio", commandSpec: "node server.js" },
    });
  });

  test("scan + url + json + timeout", () => {
    expect(parseArgs(["scan", "--url", "https://host.example/mcp", "--json", "--timeout", "5000"])).toEqual({
      command: "scan",
      json: true,
      timeoutMs: 5000,
      target: { kind: "url", url: "https://host.example/mcp" },
    });
  });

  test("--help em qualquer posição", () => {
    expect(parseArgs(["--help"])).toEqual({ command: "help" });
    expect(parseArgs(["-h"])).toEqual({ command: "help" });
    expect(parseArgs(["scan", "--help"])).toEqual({ command: "help" });
  });

  test.each([
    { argv: [] as string[], message: "informe um subcomando" },
    { argv: ["listar"], message: "subcomando desconhecido" },
    { argv: ["scan"], message: "informe o alvo" },
    { argv: ["scan", "--command", "node x.js", "--url", "https://a.example/mcp"], message: "apenas um alvo" },
    { argv: ["scan", "--command"], message: "exige um valor" },
    { argv: ["scan", "--command", "--json"], message: "exige um valor" },
    { argv: ["scan", "--url"], message: "exige um valor" },
    { argv: ["scan", "--url", "ftp://host/mcp"], message: "URL inválida" },
    { argv: ["scan", "--command", "node x.js", "--timeout", "abc"], message: "--timeout inválido" },
    { argv: ["scan", "--command", "node x.js", "--timeout", "0"], message: "--timeout inválido" },
    { argv: ["scan", "--command", "node x.js", "--modo"], message: "flag desconhecida" },
    { argv: ["scan", "--url", "https://a.example", "extra"], message: "argumento inesperado" },
    { argv: ["scan", "--command", ""], message: "comando inválido" },
    { argv: ["scan", "--command", 'node "aberto'], message: "comando inválido" },
    { argv: ["scan", "--command", "a", "--command", "b"], message: "mais de uma vez" },
    { argv: ["scan", "--url", "http://admin:senha-secreta@host.example/mcp"], message: "usuário:senha" },
  ])("$argv → erro: $message", ({ argv, message }) => {
    const parsed = parseArgs(argv);
    expect(parsed.command).toBe("error");
    if (parsed.command === "error") {
      expect(parsed.message).toContain(message);
      // a senha nunca pode ser ecoada na mensagem de erro
      expect(parsed.message).not.toContain("senha-secreta");
    }
  });
});

describe("splitCommandSpec", () => {
  test.each([
    ["node server.js", { command: "node", args: ["server.js"] }],
    [
      "npx -y @modelcontextprotocol/server-filesystem .",
      { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "."] },
    ],
    ['node "meu server.js" --port 3000', { command: "node", args: ["meu server.js", "--port", "3000"] }],
    ["node 'com aspas simples'", { command: "node", args: ["com aspas simples"] }],
  ])("%s", (spec, expected) => {
    expect(splitCommandSpec(spec)).toEqual(expected);
  });

  test.each(["", "   ", 'node "não fechada'])("inválido: %j", (spec) => {
    expect(splitCommandSpec(spec)).toBeNull();
  });
});

describe("colorsEnabled (NO_COLOR e TTY)", () => {
  test("NO_COLOR com valor desliga", () => expect(colorsEnabled({ NO_COLOR: "1" }, true)).toBe(false));
  test("NO_COLOR vazio não desliga", () => expect(colorsEnabled({ NO_COLOR: "" }, true)).toBe(true));
  test("sem TTY desliga", () => expect(colorsEnabled({}, false)).toBe(false));
  test("TTY sem NO_COLOR liga", () => expect(colorsEnabled({}, true)).toBe(true));
});
