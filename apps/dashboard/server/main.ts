#!/usr/bin/env node
import { configPath, hasPassword, setPassword } from "@dont-leak/storage";
import { serve } from "@hono/node-server";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { createApp } from "./app.js";

function readHiddenLine(promptText: string): Promise<string> {
  return new Promise((resolvePrompt, rejectPrompt) => {
    if (!process.stdin.isTTY) {
      let buf = "";
      process.stdin.setEncoding("utf8");
      process.stdin.on("data", (chunk) => (buf += chunk));
      process.stdin.on("end", () => resolvePrompt(buf.trim()));
      process.stdin.on("error", rejectPrompt);
      return;
    }
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    process.stdout.write(promptText);
    const orig = (rl as unknown as { _writeToOutput?: (s: string) => void })._writeToOutput;
    (rl as unknown as { _writeToOutput?: (s: string) => void })._writeToOutput = () => {};
    rl.question("", (answer) => {
      (rl as unknown as { _writeToOutput?: (s: string) => void })._writeToOutput = orig;
      process.stdout.write("\n");
      rl.close();
      resolvePrompt(answer.trim());
    });
  });
}

const cmd = process.argv[2];
if (cmd === "set-password") {
  const fromEnvOrArg = process.env.DONT_LEAK_PASSWORD ?? process.argv[3];
  const pwd = fromEnvOrArg ?? (await readHiddenLine("Masukkan password admin baru (min. 8 karakter): "));
  setPassword(pwd);
  console.log(`Password admin disimpan secara aman (scrypt) untuk ${configPath()}.`);
  process.exit(0);
}

const host = process.env.DASHBOARD_HOST ?? "127.0.0.1";
const port = Number(process.env.DASHBOARD_PORT ?? 3000);
const bootstrapCode = hasPassword() ? undefined : randomBytes(12).toString("hex");
const hosts = [
  `127.0.0.1:${port}`,
  `localhost:${port}`,
  ...(process.env.DASHBOARD_ALLOWED_HOSTS?.split(",").map((s) => s.trim()).filter(Boolean) ?? []),
];
const clientDir = join(dirname(fileURLToPath(import.meta.url)), "client");

serve({ fetch: createApp({ allowedHosts: hosts, bootstrapCode, clientDir }).fetch, hostname: host, port }, () => {
  console.log(`Don't Leak Dashboard aktif di http://localhost:${port}`);
  if (bootstrapCode) {
    console.log(`Password admin belum diatur. Kode inisialisasi awal: ${bootstrapCode}`);
    console.log(`Atau jalankan: dont-leak-dashboard set-password`);
  }
});
