import { describe, expect, test } from "vitest";
import { authProbeFromExchanges, classifyListError } from "../src/mcp/client.js";
import { classifyTransportSecurity, evaluateAuth } from "../src/criteria/auth.js";
import type { AuthProbe, HttpExchange } from "../src/types.js";
import { baseSnapshot } from "./helpers.js";

const urlSnapshot = (auth: Partial<AuthProbe>, label = "https://host.example/mcp", handshakeOk = true) =>
  baseSnapshot({
    targetKind: "url",
    targetLabel: label,
    auth: { attempted: true, ...auth },
    handshake: handshakeOk
      ? { ok: true, ms: 5, protocolVersion: "2025-06-18", capabilities: {} }
      : { ok: false, ms: 5, error: "401" },
  });

describe("classifyTransportSecurity", () => {
  test.each([
    ["https://host.example/mcp", "tls"],
    ["http://localhost:3000/mcp", "http-local"],
    ["http://127.0.0.1:3000/mcp", "http-local"],
    ["http://host.example/mcp", "http-remote"],
    ["não é url", "unknown"],
  ])("%s → %s", (url, expected) => {
    expect(classifyTransportSecurity(url)).toBe(expected);
  });
});

describe("critério: postura de auth", () => {
  test("servidor stdio → N/A com redistribuição", () => {
    const outcome = evaluateAuth(baseSnapshot());
    expect(outcome.status).toBe("na");
    expect(outcome.fraction).toBe(0);
    expect(outcome.notes[0]).toContain("redistribuído");
  });

  test("alvo URL cujo probe nunca rodou → não auditado (não é 'servidor stdio')", () => {
    const outcome = evaluateAuth(
      baseSnapshot({ targetKind: "url", targetLabel: "https://host.example/mcp", auth: { attempted: false } })
    );
    expect(outcome.status).toBe("not-audited");
    expect(outcome.notes[0]).not.toContain("stdio");
    expect(outcome.notes[0]).toContain("sem conexão");
  });

  test("remoto que responde sem credenciais → critical, fração 0", () => {
    const outcome = evaluateAuth(urlSnapshot({ reachable: true, status: 200, authRequired: false }));
    expect(outcome.status).toBe("critical");
    expect(outcome.fraction).toBe(0);
    expect(outcome.findings.some((f) => f.id === "auth.open" && f.evidence === "HTTP 200")).toBe(true);
  });

  test("401 com OAuth 2.1 anunciado → ok, fração 1", () => {
    const outcome = evaluateAuth(
      urlSnapshot(
        { reachable: true, status: 401, authRequired: true, oauthAdvertised: true, oauthEvidence: "metadata" },
        "https://host.example/mcp",
        false
      )
    );
    expect(outcome.status).toBe("ok");
    expect(outcome.fraction).toBe(1);
    expect(outcome.findings.some((f) => f.id === "auth.oauth")).toBe(true);
  });

  test("401 sem indicação de OAuth → warning, fração 0.5", () => {
    const outcome = evaluateAuth(
      urlSnapshot({ reachable: true, status: 401, authRequired: true, oauthAdvertised: false }, "https://host.example/mcp", false)
    );
    expect(outcome.status).toBe("attention");
    expect(outcome.fraction).toBe(0.5);
    expect(outcome.findings.some((f) => f.id === "auth.opaque")).toBe(true);
  });

  test("inacessível (probe e handshake) → não auditado", () => {
    const outcome = evaluateAuth(urlSnapshot({ reachable: false, error: "fetch failed" }, "https://host.example/mcp", false));
    expect(outcome.status).toBe("not-audited");
    expect(outcome.notes[0]).toContain("não auditado");
  });

  test("http:// fora de localhost → critical de TLS, fração 0", () => {
    const outcome = evaluateAuth(urlSnapshot({ reachable: true, status: 200, authRequired: false }, "http://host.example/mcp"));
    expect(outcome.findings.some((f) => f.id === "auth.no-tls")).toBe(true);
    expect(outcome.fraction).toBe(0);
  });

  test("http://localhost aberto → tolerado como warning, fração 0.5", () => {
    const outcome = evaluateAuth(urlSnapshot({ reachable: true, status: 200, authRequired: false }, "http://localhost:3000/mcp"));
    expect(outcome.findings.some((f) => f.id === "auth.open-local")).toBe(true);
    expect(outcome.fraction).toBe(0.5);
    expect(outcome.notes.some((n) => n.includes("host local"))).toBe(true);
  });

  test("probe inconclusivo + handshake ok = respondeu sem credenciais", () => {
    const outcome = evaluateAuth(urlSnapshot({ reachable: true, status: 405 }));
    expect(outcome.findings.some((f) => f.id === "auth.open")).toBe(true);
  });
});

describe("authProbeFromExchanges (o initialize da SDK é a sonda)", () => {
  const post = (status: number, wwwAuthenticate?: string): HttpExchange => ({ method: "POST", url: "https://h/mcp", status, wwwAuthenticate });
  const get405: HttpExchange = { method: "GET", url: "https://h/mcp", status: 405 };

  test("2xx no initialize → responde sem credenciais", () => {
    const probe = authProbeFromExchanges([post(200), { method: "POST", url: "https://h/mcp", status: 202 }, get405], true);
    expect(probe).toMatchObject({ attempted: true, reachable: true, status: 200, authRequired: false });
  });

  test("401 com resource_metadata no header → OAuth anunciado pelo header", () => {
    const probe = authProbeFromExchanges([post(401, 'Bearer resource_metadata="https://h/.well-known/oauth-protected-resource"')], false);
    expect(probe).toMatchObject({ status: 401, authRequired: true, oauthAdvertised: true });
    expect(probe.oauthEvidence).toContain("WWW-Authenticate");
  });

  test("401 sem header útil → auth exigida, OAuth indeterminado", () => {
    const probe = authProbeFromExchanges([post(401, "Bearer")], false);
    expect(probe).toMatchObject({ status: 401, authRequired: true });
    expect(probe.oauthAdvertised).toBeUndefined();
  });

  test("402 também é auth exigida", () => {
    expect(authProbeFromExchanges([post(402)], false).authRequired).toBe(true);
  });

  test("erro de rede → não alcançável", () => {
    const probe = authProbeFromExchanges([{ method: "POST", url: "https://h/mcp", error: "fetch failed" }], false);
    expect(probe.reachable).toBe(false);
    expect(probe.error).toContain("fetch failed");
  });

  test("sem trocas → não alcançável", () => {
    expect(authProbeFromExchanges([], false).reachable).toBe(false);
  });

  test("status inconclusivo + handshake ok → sem credenciais", () => {
    expect(authProbeFromExchanges([post(404)], true).authRequired).toBe(false);
    expect(authProbeFromExchanges([post(404)], false).authRequired).toBeUndefined();
  });
});

describe("classifyListError (comportamento empírico da SDK)", () => {
  test("ZodError (issues) → resposta fora do schema", () => {
    const zodish = Object.assign(new Error("["), { issues: [{ path: ["tools", 0, "inputSchema"], message: "Invalid input: expected object" }] });
    const classified = classifyListError(zodish);
    expect(classified.status).toBe("invalid");
    expect(classified.error.kind).toBe("invalid-result");
    expect(classified.error.message).toContain("tools.0.inputSchema");
  });

  test("asserção de capacidade do cliente → unsupported", () => {
    expect(classifyListError(new Error("Server does not support prompts (required for prompts/list)")).status).toBe("unsupported");
  });

  test("erro genérico → transporte", () => {
    const classified = classifyListError(new Error("boom"));
    expect(classified.status).toBe("error");
    expect(classified.error.kind).toBe("transport");
  });
});
