/**
 * Executable entrypoint for Revolt Pass CLI (`rpctl`, Milestone v2.6.0 / ADR-021).
 */

import { runCli } from './app.ts';

void runCli(process.argv.slice(2)).then((exitCode) => {
  process.exitCode = exitCode;
});
