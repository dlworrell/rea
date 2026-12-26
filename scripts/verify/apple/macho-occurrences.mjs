import assert from "node:assert/strict";
import { open } from "node:fs/promises";
import { relative, sep } from "node:path";

import { parseArtifactInventoryEvidence } from "../../../dist/domain/artifactInventoryEvidence.js";
import {
  artifactCliEvidence,
  artifactMcpCall,
  withArtifactMcp,
} from "../../lib/artifact-e2e.mjs";

export async function verifyMachOOccurrences(app, executable) {
  const handle = await open(executable, "r");
  try {
    return await verifyThroughHandle(app, executable, handle);
  } finally {
    await handle.close();
  }
}

async function readAll(handle) {
  const { size } = await handle.stat();
  const bytes = Buffer.alloc(size);
  let offset = 0;
  while (offset < size) {
    const { bytesRead } = await handle.read(
      bytes,
      offset,
      size - offset,
      offset,
    );
    if (bytesRead === 0) break;
    offset += bytesRead;
  }
  return bytes.subarray(0, offset);
}

async function verifyThroughHandle(app, executable, handle) {
  const originalMode = (await handle.stat()).mode & 0o7777;
  const originalBytes = await readAll(handle);
  const logicalPath = relative(app, executable).split(sep).join("/");
  const observations = [];
  try {
    for (const mode of [0o755, 0o644]) {
      await handle.chmod(mode);
      const directEvidence = await artifactCliEvidence(
        "inspect-artifact",
        executable,
      );
      const direct = parseArtifactInventoryEvidence(directEvidence).inventory;
      const containedEvidence = await artifactCliEvidence(
        "inspect-artifact",
        app,
      );
      const contained =
        parseArtifactInventoryEvidence(containedEvidence).inventory;
      assert.equal(direct.complete, true);
      assert.equal(contained.complete, true);
      const root = direct.occurrences.find(
        ({ logical_path }) => logical_path === ".",
      );
      const nested = contained.occurrences.find(
        ({ logical_path }) => logical_path === logicalPath,
      );
      assert.ok(root);
      assert.ok(nested);
      assert.ok(["mach-o", "mach-o-universal"].includes(root.artifact_format));
      for (const occurrence of [root, nested]) {
        assert.equal(occurrence.artifact_kind, "executable");
        assert.equal(occurrence.artifact_format, direct.manifest.root_format);
        assert.equal(occurrence.executable, mode === 0o755);
      }
      assert.equal(root.artifact_id, nested.artifact_id);
      assert.equal(root.artifact_id, direct.manifest.root_artifact_id);
      const node = contained.nodes.find(
        ({ artifact_id }) => artifact_id === nested.artifact_id,
      );
      assert.ok(node);
      assert.equal(node.sha256, direct.manifest.root_sha256);
      assert.equal(node.format, root.artifact_format);
      await withArtifactMcp(app, async (client) => {
        const reply = await artifactMcpCall(client, {
          name: "inspect_artifact",
          arguments: { detail: "complete" },
        });
        assert.notEqual(reply.isError, true, JSON.stringify(reply));
        assert.deepEqual(
          parseArtifactInventoryEvidence(reply.structuredContent).inventory,
          contained,
        );
      });
      observations.push({
        mode: mode.toString(8),
        artifact_id: root.artifact_id,
        artifact_kind: root.artifact_kind,
        artifact_format: root.artifact_format,
        executable: root.executable,
        contained_cli_mcp_parity: true,
      });
    }
    assert.equal(observations[0].artifact_id, observations[1].artifact_id);
    assert.deepEqual(await readAll(handle), originalBytes);
    return {
      direct_cli: true,
      contained_cli_mcp: true,
      bytes_unchanged: true,
      observations,
    };
  } finally {
    await handle.chmod(originalMode);
  }
}
