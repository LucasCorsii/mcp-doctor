import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

// Bug clássico de servidor stdio: log no stdout, onde só deveria haver JSON-RPC.
process.stdout.write("servidor iniciando aguarde...\n");

const server = new Server({ name: "noisy-server", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, () => ({
  tools: [
    {
      name: "echo",
      description: "Repete a mensagem recebida",
      inputSchema: { type: "object", properties: { message: { type: "string" } } },
    },
  ],
}));

await server.connect(new StdioServerTransport());
