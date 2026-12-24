#!/usr/bin/env node
// Print the effects of every rea tool as JSON: {"<tool>": {"<flag>": bool}}.
//
// rea ships its tool contracts compiled, with each tool's effects already
// evaluated, in `dist/contracts/toolContracts.js` of the `rea-agents` package.
// Loading that module reads the values rea itself uses, so no TypeScript is
// parsed. This runs rea's code: point it at a package you already trust to run.
//
// Usage: print-rea-tool-effects.mjs <path/to/rea-agents>
//   The directory of an installed package (its dependencies beside it), or a
//   built rea checkout.
//
// Exit 2 with nothing on stdout when the module does not load or any contract
// is not a uniquely named tool whose effects are all booleans: JSON would drop
// an undefined flag, and the reader could not see that it had been there.

import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const fail = (message) => {
  console.error(`print-rea-tool-effects: ${message}`);
  process.exit(2);
};

if (process.argv.length !== 3) {
  fail("usage: print-rea-tool-effects.mjs <path/to/rea-agents>");
}

const path = resolve(process.argv[2], "dist/contracts/toolContracts.js");
let contracts;
try {
  ({ TOOL_CONTRACTS: contracts } = await import(pathToFileURL(path).href));
} catch (error) {
  fail(`cannot load ${path}: ${error?.message ?? error}`);
}
if (!Array.isArray(contracts)) fail(`${path} exports no TOOL_CONTRACTS array`);

const tools = new Map();
for (const contract of contracts) {
  const name = contract?.name;
  if (typeof name !== "string") fail("a contract has no name");
  if (tools.has(name)) fail(`${name}: listed twice`);
  // Not `sessionEffects`: newer rea leaves out of it what an analysis provider
  // may do (launch a process, reach the network), so it would exempt more tools.
  const effects = contract.effects;
  if (effects === null || typeof effects !== "object") {
    fail(`${name}: no effects object`);
  }
  for (const [flag, value] of Object.entries(effects)) {
    if (typeof value !== "boolean") fail(`${name}: ${flag} is not a boolean`);
  }
  tools.set(name, effects);
}

console.log(JSON.stringify(Object.fromEntries(tools), null, 2));
