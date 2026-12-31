import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

// Fica vivo e nunca responde o protocolo: mede se o timeout do initialize
// é respeitado e se o processo é encerrado ao final.
setInterval(() => undefined, 1_000);

const server = new Server({ name: "silent", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [] }));
await server.connect(new StdioServerTransport());
