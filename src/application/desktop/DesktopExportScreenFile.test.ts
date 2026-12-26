import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, it } from "vitest";

import { SCREEN_EXAMPLE_MAX_BYTES } from "../../domain/desktop/appTaskScreen.js";
import { execFileOutput } from "../../process/ExecFileOutput.js";
import { createTestTempDirectory } from "../../../tests/fixtures/temporaryDirectory.js";
import { readScreenFile } from "./DesktopExportReaders.js";

it("reads a screenshot up to the limit and refuses one byte more", async () => {
  const folder = await createTestTempDirectory("rea-screen-size-");
  const path = join(folder, "screen.jpg");
  await writeFile(path, Buffer.alloc(SCREEN_EXAMPLE_MAX_BYTES, 1));
  const read = await readScreenFile(path);
  expect(read).toBeInstanceOf(Buffer);
  expect(read?.length).toBe(SCREEN_EXAMPLE_MAX_BYTES);
  await writeFile(path, Buffer.alloc(SCREEN_EXAMPLE_MAX_BYTES + 1, 1));
  expect(await readScreenFile(path)).toBe("too-large");
});

it("finds no screenshot where there is no file", async () => {
  const folder = await createTestTempDirectory("rea-screen-missing-");
  expect(await readScreenFile(join(folder, "screen.jpg"))).toBeUndefined();
});

it.skipIf(process.platform === "win32")(
  "refuses a directory and a FIFO without waiting for a writer",
  async () => {
    const folder = await createTestTempDirectory("rea-screen-type-");
    await mkdir(join(folder, "directory.jpg"));
    expect(await readScreenFile(join(folder, "directory.jpg"))).toBeUndefined();
    await execFileOutput("mkfifo", [join(folder, "fifo.jpg")]);
    expect(await readScreenFile(join(folder, "fifo.jpg"))).toBeUndefined();
  },
);
