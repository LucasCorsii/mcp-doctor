// Surdo por design: processo Node sem servidor MCP — nunca responde o
// initialize, em qualquer sistema operacional. Assim o teste mede o timeout,
// não o tempo de boot de uma SDK (que varia entre máquinas).
setInterval(() => undefined, 1_000);
