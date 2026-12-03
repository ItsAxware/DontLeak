import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/bin.ts"],
  format: ["esm"],
  target: "node22",
  noExternal: ["@dont-leak/core", "@dont-leak/storage"],
  clean: true,
});
