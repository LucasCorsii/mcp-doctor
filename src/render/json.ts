import type { ScanReport } from "../types.js";

/** Mesmo relatório em JSON estável para consumo em CI. */
export function renderJson(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
