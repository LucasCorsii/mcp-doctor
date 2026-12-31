import type { AuditSnapshot, CriterionOutcome, Finding } from "../types.js";
import { statusFromFindings } from "./shared.js";

/**
 * Critério "Postura de auth" (peso 15).
 *
 * Regra central: uma URL remota que responde ao initialize SEM credenciais é
 * crítico. OAuth 2.1 anunciado (WWW-Authenticate com resource_metadata ou
 * protected resource metadata — RFC 9727, exigido pela spec MCP) é a postura
 * esperada. Servidor stdio local é N/A: o peso é redistribuído.
 */

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

export type TransportSecurity = "tls" | "http-local" | "http-remote" | "unknown";

/** Classifica o transporte da URL: TLS, HTTP em host local (tolerado) ou HTTP remoto (crítico). */
export function classifyTransportSecurity(url: string): TransportSecurity {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return "unknown";
  }
  if (parsed.protocol === "https:") return "tls";
  if (parsed.protocol === "http:") return LOCAL_HOSTS.has(parsed.hostname) ? "http-local" : "http-remote";
  return "unknown";
}

/** Critério "Postura de auth". */
export function evaluateAuth(snapshot: AuditSnapshot): CriterionOutcome {
  if (snapshot.targetKind === "stdio") {
    return {
      status: "na",
      fraction: 0,
      findings: [],
      notes: ["servidor stdio local — autenticação não aplicável; peso redistribuído"],
    };
  }
  if (!snapshot.auth.attempted) {
    return {
      status: "not-audited",
      fraction: 0,
      findings: [],
      notes: ["não auditado: sem conexão para avaliar a postura de auth"],
    };
  }

  const probe = snapshot.auth;
  const findings: Finding[] = [];
  const notes: string[] = [];

  const transport = classifyTransportSecurity(snapshot.targetLabel);
  if (transport === "http-remote") {
    findings.push({
      id: "auth.no-tls",
      severity: "critical",
      message: "URL remota em HTTP claro (sem TLS) — tráfego MCP legível na rede",
    });
  } else if (transport === "http-local") {
    notes.push("HTTP sem TLS tolerado por ser host local");
  }

  const authRequired = probe.authRequired ?? (snapshot.handshake.ok ? false : undefined);
  if (authRequired === false) {
    if (transport === "http-local") {
      findings.push({
        id: "auth.open-local",
        severity: "warning",
        message: "servidor responde ao initialize sem credenciais (host local — documente a exposição)",
      });
    } else {
      findings.push({
        id: "auth.open",
        severity: "critical",
        message: "servidor remoto respondeu ao initialize sem credenciais",
        evidence: probe.status !== undefined ? `HTTP ${probe.status}` : "conectado via SDK",
      });
    }
  } else if (authRequired === true) {
    if (probe.oauthAdvertised === true) {
      findings.push({ id: "auth.oauth", severity: "info", message: "auth exigida com OAuth 2.1 anunciado" });
      notes.push(
        `OAuth 2.1 anunciado (${probe.oauthEvidence ?? "WWW-Authenticate / protected resource metadata"}); verificação do fluxo completo é Fase 2`
      );
    } else {
      findings.push({
        id: "auth.opaque",
        severity: "warning",
        message: "auth exigida (401/402) sem indicação de OAuth 2.1 (RFC 9727 / spec MCP)",
      });
    }
  } else {
    return {
      status: "not-audited",
      fraction: 0,
      findings: [],
      notes: [
        `não auditado: não foi possível determinar a postura de auth${probe.error !== undefined ? ` (${probe.error})` : ""}`,
      ],
    };
  }

  if (probe.status !== undefined) {
    notes.push(
      `initialize sem credenciais → HTTP ${probe.status}${probe.wwwAuthenticate !== undefined ? ` (${probe.wwwAuthenticate})` : ""}`
    );
  }
  const hasCritical = findings.some((f) => f.severity === "critical");
  const fraction = hasCritical
    ? 0
    : authRequired === true
      ? probe.oauthAdvertised === true
        ? 1
        : 0.5
      : transport === "http-local"
        ? 0.5
        : 1;
  return { status: statusFromFindings(findings, fraction), fraction, findings, notes };
}
