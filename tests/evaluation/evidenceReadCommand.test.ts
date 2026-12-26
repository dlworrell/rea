import { spawnSync } from "node:child_process";
import { mkdir, readdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";

import { evidenceReadCommand } from "../../scripts/verify/clients/evidence-read-command.mjs";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const posix = process.platform !== "win32";

const HOSTILE_NAMES = [
  "plain.json",
  "with space.json",
  "single'quote.json",
  'double"quote.json',
  "dollar$(touch pwned-subshell).json",
  "back`touch pwned-backtick`tick.json",
  "semi;touch pwned-semicolon.json",
  "new\nline.json",
  "brace${IFS}touch${IFS}pwned-ifs.json",
  "unicodé-✓.json",
];

const evidence = (id: string) => ({
  evidence_id: id,
  normalized_result: {
    marker: "REA_CLIENT_FIXTURE",
    graph: { nodes: [{ id: "a" }, { id: "b" }, { id: "c" }] },
  },
});

const runThroughShell = (command: string, cwd: string) =>
  spawnSync("/bin/sh", ["-c", command], { cwd, encoding: "utf8" });

it.skipIf(!posix)(
  "reads exactly the named Evidence file for hostile names and creates nothing",
  async () => {
    const directory = await createTestTempDirectory("rea-evidence-read-");
    for (const [index, name] of HOSTILE_NAMES.entries()) {
      const id = `evidence-${String(index)}`;
      await writeFile(join(directory, name), JSON.stringify(evidence(id)));
      const before = (await readdir(directory)).sort();
      const result = runThroughShell(
        evidenceReadCommand(join(directory, name)),
        directory,
      );
      expect(result.status, `${name}: ${result.stderr}`).toBe(0);
      expect(JSON.parse(result.stdout.trim())).toEqual({
        REA_CLIENT_FIXTURE: true,
        evidence_id: id,
        graph_nodes: 3,
      });
      expect((await readdir(directory)).sort()).toEqual(before);
    }
    expect(
      (await readdir(directory)).filter((entry) => entry.startsWith("pwned")),
    ).toEqual([]);
  },
);

it.skipIf(!posix)("quotes an execPath containing shell syntax", async () => {
  const directory = await createTestTempDirectory("rea-evidence-exec-");
  const binDirectory = join(directory, "it's $(touch pwned-exec) dir");
  await mkdir(binDirectory);
  const node = join(binDirectory, "no'de");
  await symlink(process.execPath, node);
  const file = join(directory, "e.json");
  await writeFile(file, JSON.stringify(evidence("exec")));
  const result = runThroughShell(
    evidenceReadCommand(file, { execPath: node, platform: "linux" }),
    directory,
  );
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout.trim()).evidence_id).toBe("exec");
  expect(
    (await readdir(directory)).filter((entry) => entry.startsWith("pwned")),
  ).toEqual([]);
});

it("uses plain node on Windows and keeps the path out of the command text", () => {
  const path = String.raw`C:\Evidence\a"b'$(c).json`;
  const command = evidenceReadCommand(path, {
    execPath: String.raw`C:\Program Files\node.exe`,
    platform: "win32",
  });
  expect(command.startsWith('node -e "')).toBe(true);
  for (const fragment of ["Evidence", '"b', "$(c)", "Program Files"])
    expect(command).not.toContain(fragment);
});
