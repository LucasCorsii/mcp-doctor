import type { AuditSnapshot, CriterionId, CriterionOutcome } from "../types.js";
import { evaluateAuth } from "./auth.js";
import { evaluateHandshake, evaluateHygiene } from "./protocol.js";
import { evaluateInstructions, evaluateInvisible } from "./poisoning.js";
import { evaluateSchemas } from "./schemas.js";
import { evaluateExposure, evaluateSurface } from "./surface.js";

export interface CriterionDefinition {
  id: CriterionId;
  title: string;
  weight: number;
  evaluate: (snapshot: AuditSnapshot) => CriterionOutcome;
}

/** Tabela oficial de critérios — pesos fixos, soma 100. A ordem é a do relatório. */
export const CRITERIA: readonly CriterionDefinition[] = [
  { id: "handshake", title: "Handshake e versão do protocolo", weight: 10, evaluate: evaluateHandshake },
  { id: "schemas", title: "Schemas das tools", weight: 10, evaluate: evaluateSchemas },
  { id: "invisible", title: "Caracteres invisíveis em descrições", weight: 15, evaluate: evaluateInvisible },
  { id: "instructions", title: "Instruções ao modelo em descrições", weight: 15, evaluate: evaluateInstructions },
  { id: "surface", title: "Superfície de alto risco", weight: 10, evaluate: evaluateSurface },
  { id: "auth", title: "Postura de auth", weight: 15, evaluate: evaluateAuth },
  { id: "exposure", title: "Exposição de resources/prompts", weight: 10, evaluate: evaluateExposure },
  { id: "hygiene", title: "Higiene de protocolo", weight: 15, evaluate: evaluateHygiene },
];

export const TOTAL_WEIGHT = CRITERIA.reduce((acc, criterion) => acc + criterion.weight, 0);
