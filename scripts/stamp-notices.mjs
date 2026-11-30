#!/usr/bin/env node
/**
 * Stamp a built MoonBit JS bundle with third-party attribution notices and
 * stage LICENSE/NOTICE beside it for GitHub Pages distribution.
 *
 * The Pages bundle is an Object-form distribution that embeds compiled code
 * from the moonbitlang/core standard library (Apache-2.0, (c) IDEA). To
 * satisfy Apache-2.0 sections 4(a) and 4(d) for that distribution, this
 * script:
 *   1. prepends a readable attribution banner to the bundle,
 *   2. copies the repository LICENSE next to the bundle as LICENSE.txt,
 *   3. copies the repository NOTICE next to the bundle as NOTICE.txt.
 *
 * Usage: node scripts/stamp-notices.mjs <built-bundle.js> <staged-output.js>
 */
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
if (args.length < 2) {
  console.error(
    "usage: node scripts/stamp-notices.mjs <built-bundle.js> <staged-output.js>",
  );
  process.exit(2);
}
const [input, output] = args.map((a) => resolve(a));
const root = resolve(join(dirname(fileURLToPath(import.meta.url)), ".."));

const mod = readFileSync(join(root, "moon.mod"), "utf8");
const moduleName =
  (mod.match(/^name\s*=\s*"([^"]+)"/m) ?? [])[1] ?? "MoonBit project";
const repository = (mod.match(/^repository\s*=\s*"([^"]+)"/m) ?? [])[1] ?? "";

const licenseText = readFileSync(join(root, "LICENSE"), "utf8");
const noticeText = readFileSync(join(root, "NOTICE"), "utf8");

const banner = `/*!
 * ${moduleName} - MoonBit web bundle (Apache-2.0)
 * ${repository}
 *
 * Project code: Copyright 2026 CoolrfulDARkness.
 * Licensed under the Apache License, Version 2.0 (see LICENSE.txt).
 *
 * This bundle embeds compiled code from the MoonBit core standard library
 * (moonbitlang/core):
 *   Copyright 2025 International Digital Economy Academy (IDEA)
 *   https://github.com/moonbitlang/core - Apache License, Version 2.0
 *
 * Per Apache-2.0 Section 4(d), the moonbitlang/core NOTICE attribution is
 * preserved as a readable copy in NOTICE.txt distributed alongside this
 * bundle, and at ${repository}/blob/main/NOTICE .
 */
`;

mkdirSync(dirname(output), { recursive: true });
const source = readFileSync(input, "utf8");
const stamped =
  source.startsWith("/*!") && source.includes("moonbitlang/core")
    ? source // already stamped; keep the script idempotent
    : banner + source;
writeFileSync(output, stamped, "utf8");
copyFileSync(join(root, "LICENSE"), join(dirname(output), "LICENSE.txt"));
copyFileSync(join(root, "NOTICE"), join(dirname(output), "NOTICE.txt"));
console.log(`stamp-notices: wrote ${output} (+ LICENSE.txt, + NOTICE.txt)`);
