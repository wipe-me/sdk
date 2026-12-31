// Copies the canonical v1 JSON fixtures into <fixtures-directory>/v1.
// Usage: node scripts/sync-fixtures.mjs <fixtures-directory>
import { copyFile, mkdir, readdir, rm } from "node:fs/promises";
import { resolve } from "node:path";

if (!process.argv[2]) throw new Error("usage: sync-fixtures.mjs <fixtures-directory>");
const source = resolve(import.meta.dirname, "../fixtures/v1");
const target = resolve(process.argv[2], "v1");
if (source === target) throw new Error("refusing to overwrite the canonical fixtures");

const names = (await readdir(source)).filter((name) => name.endsWith(".json") && !name.startsWith("."));
await rm(target, { recursive: true, force: true });
await mkdir(target, { recursive: true });
for (const name of names) await copyFile(resolve(source, name), resolve(target, name));
console.log(`synced ${names.length} fixtures to ${target}`);
