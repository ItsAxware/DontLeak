import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["server/main.ts"],
  outDir: "dist",
  format: ["esm"],
  target: "node22",
  noExternal: ["@dont-leak/core", "@dont-leak/storage"],
  clean: false,
});
