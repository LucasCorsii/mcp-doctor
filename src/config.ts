import { readFileSync } from "node:fs";

/**
 * Configuração da CLI: parsing manual de process.argv (sem dependências),
 * detecção de cores (NO_COLOR / TTY) e versão do próprio auditor.
 */

export const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_TIMEOUT_MS = 600_000;

let cachedVersion: string | undefined;

/** Versão lida do package.json (fallback "0.0.0"). */
export function getVersion(): string {
  if (cachedVersion === undefined) {
    try {
      const pkg: unknown = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
      cachedVersion = typeof (pkg as { version?: unknown }).version === "string"
        ? (pkg as { version: string }).version
        : "0.0.0";
    } catch {
      cachedVersion = "0.0.0";
    }
  }
  return cachedVersion;
}

export const USAGE_TEXT = `uso: mcp-doctor scan --command "<comando>" [opções]
     mcp-doctor scan --url <url> [opções]

Audita um servidor MCP como cliente real e emite score 0-100 com relatório.
O auditor só lê: initialize, tools/list, resources/list, prompts/list e close.

opções:
  --command <cmd>   comando que sobe o servidor alvo via stdio (ex.: "node server.js")
  --url <url>       URL do servidor MCP remoto (Streamable HTTP)
  --json            emite o relatório em JSON (para CI)
  --timeout <ms>    timeout por requisição (padrão ${DEFAULT_TIMEOUT_MS})
  --help, -h        mostra esta ajuda

códigos de saída: 0 = auditoria concluída; 1 = erro de uso ou alvo não auditado.

exemplos:
  mcp-doctor scan --command "node server.js"
  mcp-doctor scan --command "npx -y @modelcontextprotocol/server-filesystem ." --json
  mcp-doctor scan --url https://exemplo.com/mcp`;

export type ParsedArgs =
  | { command: "help" }
  | { command: "error"; message: string }
  | {
      command: "scan";
      target: { kind: "stdio"; commandSpec: string } | { kind: "url"; url: string };
      json: boolean;
      timeoutMs: number;
    };

function parseHttpUrl(candidate: string): URL | null {
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed : null;
  } catch {
    return null;
  }
}

function hasEmbeddedCredentials(url: URL): boolean {
  return url.username.length > 0 || url.password.length > 0;
}

function parseTimeout(value: string): number | null {
  if (!/^\d+$/.test(value)) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 && parsed <= MAX_TIMEOUT_MS ? parsed : null;
}

/**
 * Lê o valor de uma flag nas formas `--flag valor` e `--flag=valor`.
 * Um token seguinte que começa com "-" é tratado como outra flag, não como valor.
 */
function readFlagValue(
  tokens: readonly string[],
  index: number,
  flag: string
): { value: string; nextIndex: number; inline: boolean } | { error: string } {
  const token = tokens[index] ?? "";
  const inlineForm = `${flag}=`;
  if (token.startsWith(inlineForm)) {
    const value = token.slice(inlineForm.length);
    return value.length === 0 ? { error: `${flag} exige um valor` } : { value, nextIndex: index, inline: true };
  }
  const next = tokens[index + 1];
  if (next === undefined) return { error: `${flag} exige um valor` };
  if (next.startsWith("-")) {
    return { error: `${flag} exige um valor (o próximo token parece outra flag: "${next}")` };
  }
  return { value: next, nextIndex: index + 1, inline: false };
}

/** Parsing manual de process.argv. */
export function parseArgs(argv: readonly string[]): ParsedArgs {
  const [first, ...rest] = argv;
  if (first === undefined) {
    return { command: "error", message: "informe um subcomando: scan (ou --help para ajuda)" };
  }
  if (first === "--help" || first === "-h") return { command: "help" };
  if (first !== "scan") return { command: "error", message: `subcomando desconhecido: "${first}"` };

  let json = false;
  let commandSpec: string | undefined;
  let url: string | undefined;
  let timeoutMs: number = DEFAULT_TIMEOUT_MS;

  for (let i = 0; i < rest.length; i++) {
    const token = rest[i] ?? "";

    if (token === "--json") {
      json = true;
      continue;
    }
    if (token === "--help" || token === "-h") return { command: "help" };

    if (token === "--timeout" || token.startsWith("--timeout=")) {
      const read = readFlagValue(rest, i, "--timeout");
      if ("error" in read) return { command: "error", message: read.error };
      i = read.nextIndex;
      const parsedTimeout = parseTimeout(read.value);
      if (parsedTimeout === null) {
        return {
          command: "error",
          message: `--timeout inválido: "${read.value}" (esperado inteiro entre 1 e ${MAX_TIMEOUT_MS})`,
        };
      }
      timeoutMs = parsedTimeout;
      continue;
    }

    if (token === "--command" || token.startsWith("--command=")) {
      if (commandSpec !== undefined) {
        return { command: "error", message: "--command informado mais de uma vez" };
      }
      const read = readFlagValue(rest, i, "--command");
      if ("error" in read) return { command: "error", message: read.error };
      i = read.nextIndex;
      let value = read.value;
      if (!read.inline) {
        // tolera a forma sem aspas: `--command node server.js --json`
        while (i + 1 < rest.length && !(rest[i + 1] ?? "").startsWith("-")) {
          i += 1;
          value += ` ${rest[i] ?? ""}`;
        }
      }
      commandSpec = value;
      continue;
    }

    if (token === "--url" || token.startsWith("--url=")) {
      if (url !== undefined) return { command: "error", message: "--url informado mais de uma vez" };
      const read = readFlagValue(rest, i, "--url");
      if ("error" in read) return { command: "error", message: read.error };
      i = read.nextIndex;
      url = read.value;
      continue;
    }

    if (token.startsWith("-")) return { command: "error", message: `flag desconhecida: "${token}"` };
    return { command: "error", message: `argumento inesperado: "${token}"` };
  }

  if (commandSpec !== undefined && url !== undefined) {
    return { command: "error", message: "informe apenas um alvo: --command ou --url" };
  }
  if (commandSpec === undefined && url === undefined) {
    return { command: "error", message: 'informe o alvo: --command "<comando>" ou --url <url>' };
  }
  if (commandSpec !== undefined) {
    if (splitCommandSpec(commandSpec) === null) {
      return { command: "error", message: `comando inválido: "${commandSpec}"` };
    }
    return { command: "scan", target: { kind: "stdio", commandSpec }, json, timeoutMs };
  }
  const parsedUrl = parseHttpUrl(url ?? "");
  if (parsedUrl === null) {
    return { command: "error", message: `URL inválida (esperado http:// ou https://): "${url}"` };
  }
  if (hasEmbeddedCredentials(parsedUrl)) {
    // a mensagem não ecoa a URL: a senha não pode vazar em log/CI
    return {
      command: "error",
      message: "a URL não pode conter usuário:senha — credenciais embutidas em URL não são suportadas; use OAuth ou um cabeçalho",
    };
  }
  return { command: "scan", target: { kind: "url", url: parsedUrl.toString() }, json, timeoutMs };
}

/**
 * Quebra um commandSpec em comando + argumentos respeitando aspas simples e duplas.
 * Retorna null para spec vazio ou aspas não fechadas.
 */
export function splitCommandSpec(spec: string): { command: string; args: string[] } | null {
  const tokens: string[] = [];
  let current = "";
  let hasToken = false;
  let quote: '"' | "'" | null = null;
  for (const ch of spec.trim()) {
    if (quote !== null) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken || current.length > 0) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += ch;
    hasToken = true;
  }
  if (quote !== null) return null;
  if (current.length > 0 || hasToken) tokens.push(current);
  const command = tokens[0];
  if (command === undefined || command.length === 0) return null;
  return { command, args: tokens.slice(1) };
}

/** Cores ANSI só quando faz sentido: NO_COLOR não vazio desliga; sem TTY desliga. */
export function colorsEnabled(env: Readonly<Record<string, string | undefined>>, isTTY: boolean): boolean {
  const noColor = env["NO_COLOR"];
  if (typeof noColor === "string" && noColor.length > 0) return false;
  return isTTY;
}
