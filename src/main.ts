#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { colorsEnabled, parseArgs, USAGE_TEXT } from "./config.js";
import { renderJson } from "./render/json.js";
import { renderTerminal } from "./render/terminal.js";
import { runScan, type ScanTarget } from "./scan.js";

export interface CliIO {
  out: (text: string) => void;
  err: (text: string) => void;
}

export interface CliEnvironment {
  env: Readonly<Record<string, string | undefined>>;
  isTTY: boolean;
}

const defaultEnvironment = (): CliEnvironment => ({
  env: process.env,
  isTTY: process.stdout.isTTY === true,
});

/**
 * Executa a CLI e retorna o exit code: 0 quando a auditoria concluiu
 * (mesmo com score ruim — o score é dado, não erro), 1 para erro de uso ou
 * alvo que não pôde ser iniciado/auditado.
 */
export async function runCli(
  argv: readonly string[],
  io: CliIO,
  cliEnvironment: CliEnvironment = defaultEnvironment()
): Promise<number> {
  const parsed = parseArgs(argv);
  if (parsed.command === "help") {
    io.out(`${USAGE_TEXT}\n`);
    return 0;
  }
  if (parsed.command === "error") {
    io.err(`${parsed.message}\n\n${USAGE_TEXT}\n`);
    return 1;
  }

  const target: ScanTarget =
    parsed.target.kind === "stdio"
      ? { kind: "stdio", label: parsed.target.commandSpec, commandSpec: parsed.target.commandSpec }
      : { kind: "url", label: parsed.target.url, url: parsed.target.url };

  const report = await runScan(target, { timeoutMs: parsed.timeoutMs });
  io.out(
    parsed.json
      ? renderJson(report)
      : renderTerminal(report, { colors: colorsEnabled(cliEnvironment.env, cliEnvironment.isTTY) })
  );

  const handshakeFailed = report.criteria.some((entry) => entry.id === "handshake" && entry.status === "not-audited");
  return report.fatalError !== undefined || handshakeFailed ? 1 : 0;
}

function isDirectRun(): boolean {
  const argv1 = process.argv[1];
  if (argv1 === undefined) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectRun()) {
  runCli(process.argv.slice(2), {
    out: (text) => process.stdout.write(text),
    err: (text) => process.stderr.write(text),
  })
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err: unknown) => {
      process.stderr.write(`erro inesperado: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
