import {
  constants,
  createCipheriv,
  createDecipheriv,
  generateKeyPairSync,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
  scryptSync,
} from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import type { DatabaseSync } from "node:sqlite";

const { DatabaseSync: Db } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");

const MAX_VAULT_TOKENS = 10_000;
const VAULT_TOKEN_RE = /<(?:[A-Z0-9_]+)_V[0-9A-F]{6}>/g;

interface WrappedPrivateKey {
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

interface StoredVaultKeys {
  publicKeyPem: string;
  encryptedPrivateKey: WrappedPrivateKey;
  createdAt: string;
}

export interface VaultStatus {
  initialized: boolean;
  count: number;
  createdAt?: string;
}

let vdb: DatabaseSync | undefined;
let vdbPath = "";

function atomicWriteJson(targetPath: string, payload: unknown): void {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmp = `${targetPath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, JSON.stringify(payload, null, 2), { mode: 0o600 });
  renameSync(tmp, targetPath);
}

function wrapPrivateKey(privateKeyPem: string, password: string): WrappedPrivateKey {
  const salt = randomBytes(16);
  const key = scryptSync(password, salt, 32);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(privateKeyPem, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
    ciphertext: ciphertext.toString("base64"),
  };
}

function unwrapPrivateKey(wrapped: WrappedPrivateKey, password: string): string {
  try {
    const salt = Buffer.from(wrapped.salt, "hex");
    const key = scryptSync(password, salt, 32);
    const iv = Buffer.from(wrapped.iv, "hex");
    const tag = Buffer.from(wrapped.tag, "hex");
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([
      decipher.update(Buffer.from(wrapped.ciphertext, "base64")),
      decipher.final(),
    ]);
    return plain.toString("utf8");
  } catch {
    const err = new Error("Password admin salah untuk membuka brankas token.");
    (err as Error & { status?: number }).status = 401;
    throw err;
  }
}

function readVaultKeys(keysFile: string): StoredVaultKeys | null {
  if (!existsSync(keysFile)) return null;
  try {
    const raw = JSON.parse(readFileSync(keysFile, "utf8")) as Partial<StoredVaultKeys>;
    if (typeof raw.publicKeyPem !== "string" || !raw.encryptedPrivateKey) return null;
    return raw as StoredVaultKeys;
  } catch {
    return null;
  }
}

function openVaultDb(dbFile: string): DatabaseSync {
  if (vdb && vdbPath === dbFile) return vdb;
  if (vdb) {
    try {
      vdb.close();
    } catch {
      /* ignore */
    }
  }
  mkdirSync(dirname(dbFile), { recursive: true });
  vdb = new Db(dbFile);
  vdbPath = dbFile;
  vdb.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS vault_tokens(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL,
      source TEXT NOT NULL,
      wrapped_key TEXT NOT NULL,
      iv TEXT NOT NULL,
      tag TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      created_at TEXT NOT NULL
    )`);
  return vdb;
}

export function createVaultController(deps: {
  getDataDir: () => string;
  verifyAdminPassword: (plain: string) => boolean;
  hasAdminPassword: () => boolean;
}) {
  const keysFile = () => join(deps.getDataDir(), "vault-keys.json");
  const dbFile = () => join(deps.getDataDir(), "vault.db");

  function isVaultInitialized(): boolean {
    return readVaultKeys(keysFile()) !== null;
  }

  function getVaultStatus(): VaultStatus {
    const keys = readVaultKeys(keysFile());
    if (!keys) return { initialized: false, count: 0 };
    const row = openVaultDb(dbFile())
      .prepare("SELECT COUNT(*) c FROM vault_tokens")
      .get() as { c: number };
    return { initialized: true, count: row.c ?? 0, createdAt: keys.createdAt };
  }

  function initVault(adminPassword: string): VaultStatus {
    if (!deps.hasAdminPassword()) {
      throw new Error("Atur password admin terlebih dahulu sebelum mengaktifkan brankas token.");
    }
    if (!deps.verifyAdminPassword(adminPassword)) {
      const err = new Error("Password admin salah.");
      (err as Error & { status?: number }).status = 401;
      throw err;
    }
    const existing = readVaultKeys(keysFile());
    if (existing) {
      unwrapPrivateKey(existing.encryptedPrivateKey, adminPassword);
      return getVaultStatus();
    }
    const { publicKey, privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const payload: StoredVaultKeys = {
      publicKeyPem: publicKey,
      encryptedPrivateKey: wrapPrivateKey(privateKey, adminPassword),
      createdAt: new Date().toISOString(),
    };
    atomicWriteJson(keysFile(), payload);
    openVaultDb(dbFile());
    return getVaultStatus();
  }

  function rewrapVaultKey(oldPassword: string, newPassword: string): void {
    const existing = readVaultKeys(keysFile());
    if (!existing) return;
    const priv = unwrapPrivateKey(existing.encryptedPrivateKey, oldPassword);
    atomicWriteJson(keysFile(), {
      ...existing,
      encryptedPrivateKey: wrapPrivateKey(priv, newPassword),
    });
  }

  /** Headless write-only encryption using RSA-OAEP public key + ephemeral AES-256-GCM. Never needs password. */
  function sealVaultTokens(
    entries: Array<{ token: string; value: string; label: string }>,
    source: string,
  ): void {
    const keys = readVaultKeys(keysFile());
    if (!keys || entries.length === 0) return;
    const d = openVaultDb(dbFile());
    const ins = d.prepare(
      "INSERT OR REPLACE INTO vault_tokens(token,label,source,wrapped_key,iv,tag,ciphertext,created_at) VALUES(?,?,?,?,?,?,?,?)",
    );
    const now = new Date().toISOString();
    for (const e of entries) {
      const aesKey = randomBytes(32);
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
      const ciphertext = Buffer.concat([cipher.update(e.value, "utf8"), cipher.final()]);
      const tag = cipher.getAuthTag();
      const wrappedKey = publicEncrypt(
        {
          key: keys.publicKeyPem,
          padding: constants.RSA_PKCS1_OAEP_PADDING,
          oaepHash: "sha256",
        },
        aesKey,
      );
      ins.run(
        e.token,
        e.label,
        source,
        wrappedKey.toString("base64"),
        iv.toString("hex"),
        tag.toString("hex"),
        ciphertext.toString("base64"),
        now,
      );
    }
    d.prepare(
      "DELETE FROM vault_tokens WHERE id NOT IN (SELECT id FROM vault_tokens ORDER BY id DESC LIMIT ?)",
    ).run(MAX_VAULT_TOKENS);
  }

  /** Human-only detokenization (Masterplan 4.3). Requires valid admin password to unlock private key. */
  function detokenizeText(
    text: string,
    adminPassword: string,
  ): { output: string; restoredCount: number; missingTokens: string[] } {
    if (!deps.verifyAdminPassword(adminPassword)) {
      const err = new Error("Password admin salah.");
      (err as Error & { status?: number }).status = 401;
      throw err;
    }
    const keys = readVaultKeys(keysFile());
    if (!keys) {
      throw new Error("Brankas token belum diinisialisasi.");
    }
    const privateKeyPem = unwrapPrivateKey(keys.encryptedPrivateKey, adminPassword);
    const d = openVaultDb(dbFile());
    const sel = d.prepare(
      "SELECT wrapped_key, iv, tag, ciphertext FROM vault_tokens WHERE token = ?",
    );

    const resolvedMap = new Map<string, string>();
    const missing = new Set<string>();
    let restoredCount = 0;

    const output = text.replace(VAULT_TOKEN_RE, (token) => {
      if (resolvedMap.has(token)) {
        restoredCount += 1;
        return resolvedMap.get(token)!;
      }
      const row = sel.get(token) as
        | { wrapped_key: string; iv: string; tag: string; ciphertext: string }
        | undefined;
      if (!row) {
        missing.add(token);
        return token;
      }
      const aesKey = privateDecrypt(
        {
          key: privateKeyPem,
          padding: constants.RSA_PKCS1_OAEP_PADDING,
          oaepHash: "sha256",
        },
        Buffer.from(row.wrapped_key, "base64"),
      );
      const decipher = createDecipheriv("aes-256-gcm", aesKey, Buffer.from(row.iv, "hex"));
      decipher.setAuthTag(Buffer.from(row.tag, "hex"));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(row.ciphertext, "base64")),
        decipher.final(),
      ]).toString("utf8");
      resolvedMap.set(token, plain);
      restoredCount += 1;
      return plain;
    });

    return { output, restoredCount, missingTokens: [...missing] };
  }

  function purgeVault(adminPassword: string): { deleted: number } {
    if (!deps.verifyAdminPassword(adminPassword)) {
      const err = new Error("Password admin salah.");
      (err as Error & { status?: number }).status = 401;
      throw err;
    }
    if (!isVaultInitialized()) return { deleted: 0 };
    const info = openVaultDb(dbFile()).prepare("DELETE FROM vault_tokens").run();
    return { deleted: Number(info.changes ?? 0) };
  }

  return {
    isVaultInitialized,
    getVaultStatus,
    initVault,
    rewrapVaultKey,
    sealVaultTokens,
    detokenizeText,
    purgeVault,
  };
}
