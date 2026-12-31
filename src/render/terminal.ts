import type { CriterionReportEntry, CriterionStatus, ScanReport, Severity } from "../types.js";

/**
 * Relatório ANSI no terminal. Cores escritas à mão (sem dependências) e
 * desligadas quando `colors: false` (NO_COLOR / não-TTY). Os ícones Unicode
 * permanecem sempre — são sinalização, não decoração.
 */

export interface RenderOptions {
  colors: boolean;
}

type ColorName = "bold" | "red" | "yellow" | "green" | "dim";

type Palette = Record<ColorName, (text: string) => string>;

const RAW: Palette = {
  bold: (text) => text,
  red: (text) => text,
  yellow: (text) => text,
  green: (text) => text,
  dim: (text) => text,
};

const ANSI: Palette = {
  bold: (text) => `\u001b[1m${text}\u001b[22m`,
  red: (text) => `\u001b[31m${text}\u001b[39m`,
  yellow: (text) => `\u001b[33m${text}\u001b[39m`,
  green: (text) => `\u001b[32m${text}\u001b[39m`,
  dim: (text) => `\u001b[2m${text}\u001b[22m`,
};

const STATUS_ICON: Record<CriterionStatus, { icon: string; color: ColorName }> = {
  ok: { icon: "✔", color: "green" },
  attention: { icon: "⚠", color: "yellow" },
  critical: { icon: "✖", color: "red" },
  "not-audited": { icon: "—", color: "dim" },
  na: { icon: "·", color: "dim" },
};

const SEVERITY_ICON: Record<Severity, { icon: string; color: ColorName }> = {
  critical: { icon: "✖", color: "red" },
  warning: { icon: "⚠", color: "yellow" },
  info: { icon: "·", color: "dim" },
};

const TITLE_COLUMN = 44;
const INDENT = "      ";

export function renderTerminal(report: ScanReport, options: RenderOptions): string {
  const c = options.colors ? ANSI : RAW;
  const lines: string[] = [];

  lines.push(c.bold(`mcp-doctor ${report.version} — auditor de segurança para servidores MCP`));
  lines.push("");
  lines.push(`alvo    : ${report.target.label} (${report.target.kind})`);
  const serverBits: string[] = [];
  if (report.server.name !== undefined) {
    serverBits.push(report.server.name + (report.server.version !== undefined ? ` ${report.server.version}` : ""));
  }
  if (report.server.protocolVersion !== undefined) serverBits.push(`protocolo ${report.server.protocolVersion}`);
  if (serverBits.length > 0) lines.push(`servidor: ${serverBits.join(" · ")}`);
  lines.push(
    `expostos: ${report.counts.tools} tools · ${report.counts.resources} resources · ${report.counts.prompts} prompts`
  );
  if (report.fatalError !== undefined) lines.push(c.red(`erro    : ${report.fatalError}`));
  lines.push("");
  lines.push(c.bold("critérios:"));
  for (const entry of report.criteria) lines.push(renderEntry(entry, c));
  lines.push("");

  const scoreColor: ColorName = report.verdict === "baixo risco" ? "green" : report.verdict === "atenção" ? "yellow" : "red";
  lines.push(`score: ${c.bold(c[scoreColor](`${report.score}/100`))} — ${c[scoreColor](report.verdict)}`);
  for (const note of report.notes) lines.push(c.dim(`nota: ${note}`));
  return `${lines.join("\n")}\n`;
}

function renderEntry(entry: CriterionReportEntry, c: Palette): string {
  const status = STATUS_ICON[entry.status];
  const dotted = `${entry.title} `.padEnd(TITLE_COLUMN, ".");
  const score =
    entry.status === "na"
      ? `n/a (peso ${entry.weight} redistribuído)`
      : entry.status === "not-audited"
        ? ` 0/${entry.effectiveWeight} · não auditado`
        : `${String(entry.points).padStart(2)}/${entry.effectiveWeight}`;
  const lines = [`${c[status.color](status.icon)} ${dotted} ${score}`];
  for (const finding of entry.findings) {
    const severity = SEVERITY_ICON[finding.severity];
    const evidence = finding.evidence !== undefined ? ` (${finding.evidence})` : "";
    lines.push(`${INDENT}${c[severity.color](severity.icon)} ${finding.message}${evidence}`);
  }
  for (const note of entry.notes) lines.push(c.dim(`${INDENT}nota: ${note}`));
  return lines.join("\n");
}
