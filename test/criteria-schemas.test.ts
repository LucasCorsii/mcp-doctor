import { describe, expect, test } from "vitest";
import { evaluateSchemas, inspectToolSchema } from "../src/criteria/schemas.js";
import { baseSnapshot, okList, tool } from "./helpers.js";

describe("critério: schemas das tools", () => {
  test.each([
    {
      label: "schema válido com propriedades",
      schema: { type: "object", properties: { city: { type: "string" } }, required: ["city"] },
      ids: [],
    },
    { label: "schema válido sem propriedades (tool sem argumentos)", schema: { type: "object", properties: {} }, ids: [] },
    { label: "sem schema", schema: undefined, ids: ["schemas.missing"] },
    { label: "schema vazio {}", schema: {}, ids: ["schemas.type", "schemas.no-properties"] },
    { label: "sem properties", schema: { type: "object" }, ids: ["schemas.no-properties"] },
    { label: "type errado", schema: { type: "string" }, ids: ["schemas.type", "schemas.no-properties"] },
    { label: "properties como array", schema: { type: "object", properties: [] }, ids: ["schemas.bad-properties"] },
    { label: "required não-array", schema: { type: "object", properties: {}, required: "city" }, ids: ["schemas.bad-required"] },
    { label: "schema como string", schema: "object", ids: ["schemas.invalid"] },
  ])("$label → $ids", ({ schema, ids }) => {
    expect(inspectToolSchema({ name: "demo", inputSchema: schema }).map((f) => f.id)).toEqual(ids);
  });

  test("toda tool suja derruba a fração", () => {
    const outcome = evaluateSchemas(
      baseSnapshot({
        tools: okList([
          tool("boa", { inputSchema: { type: "object", properties: { a: { type: "string" } } } }),
          tool("sem-schema", { inputSchema: undefined }),
          tool("vazia", { inputSchema: {} }),
          tool("outra-boa", { inputSchema: { type: "object", properties: {} } }),
        ]),
      })
    );
    expect(outcome.fraction).toBe(0.5);
    expect(outcome.status).toBe("critical");
  });

  test("nenhuma tool declarada → ok com nota", () => {
    const outcome = evaluateSchemas(baseSnapshot({ tools: okList([]) }));
    expect(outcome.fraction).toBe(1);
    expect(outcome.notes[0]).toContain("nenhuma tool");
  });

  test.each(["error", "timeout", "invalid", "not-connected"] as const)("listagem %s → não auditado", (status) => {
    const outcome = evaluateSchemas(baseSnapshot({ tools: { status, ms: 1, items: [], pages: 1 } }));
    expect(outcome.status).toBe("not-audited");
    expect(outcome.fraction).toBe(0);
  });
});
