import { cpSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(root, "../..");
const dashDist = resolve(repoRoot, "apps/dashboard/dist");

if (!existsSync(resolve(dashDist, "main.js")) || !existsSync(resolve(dashDist, "client/index.html"))) {
  throw new Error("Dashboard build missing. Build dont-leak-dashboard before dont-leak-mcp.");
}

cpSync(resolve(dashDist, "main.js"), resolve(root, "dist/dashboard.js"));
cpSync(resolve(dashDist, "client"), resolve(root, "dist/client"), { recursive: true });
cpSync(resolve(repoRoot, "README.md"), resolve(root, "README.md"));
cpSync(resolve(repoRoot, "LICENSE"), resolve(root, "LICENSE"));
