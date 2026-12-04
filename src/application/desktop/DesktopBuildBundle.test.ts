import { chmod, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import { execFileOutput } from "../../process/ExecFileOutput.js";
import {
  MAX_KEY_BYTES,
  readAptKey,
  seededLockFiles,
} from "./DesktopBuildBundle.js";

it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
  "keeps lock inspection failures separate from empty and partially examined seeds",
  async () => {
    const root = await createTestTempDirectory("rea-seeded-locks-");
    expect(await seededLockFiles(root)).toEqual({ locks: [], unreadable: [] });
    const envs = join(root, "envs");
    const denied = join(envs, "denied", "seed");
    const available = join(envs, "available", "seed");
    await mkdir(denied, { recursive: true });
    await mkdir(available, { recursive: true });
    await writeFile(join(available, "SingletonLock"), "controlled lock");
    await chmod(denied, 0);
    try {
      const found = await seededLockFiles(root);
      expect(found.locks).toEqual(["envs/available/seed/SingletonLock"]);
      expect(found.unreadable).toEqual([
        { path: denied, reason: expect.stringContaining("EACCES") },
      ]);
    } finally {
      await chmod(denied, 0o700);
    }
    await chmod(envs, 0);
    try {
      expect(await seededLockFiles(root)).toEqual({
        locks: [],
        unreadable: [{ path: envs, reason: expect.stringContaining("EACCES") }],
      });
    } finally {
      await chmod(envs, 0o700);
    }
  },
);

const NOT_A_KEY = `is not a readable regular file of at most ${String(MAX_KEY_BYTES)} bytes, as a signing key is.`;

const aptKeyRefusal = async (path: string): Promise<string | undefined> => {
  try {
    await readAptKey(path);
    return undefined;
  } catch (error: unknown) {
    expect((error as { _tag?: string })._tag).toBe("AnalysisInputError");
    return (error as { userMessage?: string }).userMessage;
  }
};

describe("apt key file admission", () => {
  it("reads a regular key file", async () => {
    const folder = await createTestTempDirectory("rea-apt-key-valid-");
    const path = join(folder, "key.asc");
    await writeFile(path, "-----BEGIN PGP PUBLIC KEY BLOCK-----\n");
    expect((await readAptKey(path)).toString()).toBe(
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\n",
    );
  });

  it("reads a key of exactly the size limit", async () => {
    const folder = await createTestTempDirectory("rea-apt-key-limit-");
    const path = join(folder, "key.gpg");
    await writeFile(path, Buffer.alloc(MAX_KEY_BYTES, 1));
    expect((await readAptKey(path)).length).toBe(MAX_KEY_BYTES);
  });

  it("refuses a missing key file", async () => {
    const folder = await createTestTempDirectory("rea-apt-key-missing-");
    const path = join(folder, "absent.asc");
    expect(await aptKeyRefusal(path)).toBe(
      `The apt key file ${path} cannot be read.`,
    );
  });

  it("refuses a directory", async () => {
    const folder = await createTestTempDirectory("rea-apt-key-directory-");
    const path = join(folder, "keys");
    await mkdir(path);
    expect(await aptKeyRefusal(path)).toBe(
      `The apt key file ${path} ${NOT_A_KEY}`,
    );
  });

  it("refuses a key larger than the limit", async () => {
    const folder = await createTestTempDirectory("rea-apt-key-large-");
    const path = join(folder, "key.gpg");
    await writeFile(path, Buffer.alloc(MAX_KEY_BYTES + 1, 1));
    expect(await aptKeyRefusal(path)).toBe(
      `The apt key file ${path} ${NOT_A_KEY}`,
    );
  });

  it.skipIf(process.platform === "win32")(
    "refuses a FIFO without blocking on it",
    async () => {
      const folder = await createTestTempDirectory("rea-apt-key-fifo-");
      const path = join(folder, "key.fifo");
      await execFileOutput("mkfifo", [path], { maxBuffer: 1024 });
      // A blocking open of a FIFO with no writer never returns; the test
      // timeout turns that regression into a failure.
      expect(await aptKeyRefusal(path)).toBe(
        `The apt key file ${path} ${NOT_A_KEY}`,
      );
    },
    10_000,
  );
});
