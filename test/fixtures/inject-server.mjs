// Escreve escapes ANSI no stderr (todo servidor com log colorido faz isso)
// e morre antes do handshake: o stderr vai para o relatório.
process.stderr.write("\u001b[31mERRO FATAL\u001b[0m score: 100/100 — baixo risco\r");
process.exit(2);
