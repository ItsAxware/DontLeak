import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/server.ts"],
  format: ["esm"],
  target: "node22",
  noExternal: ["@dont-leak/core", "@dont-leak/storage", "@dont-leak/cli"],
  clean: true,
});
