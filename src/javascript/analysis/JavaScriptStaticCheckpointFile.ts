import { constants } from "node:fs";
import { open } from "node:fs/promises";

import { AnalysisOutputError } from "../../domain/analysisErrorCore.js";
import { OwnedFileHandle } from "../../filesystem/OwnedFileHandle.js";
import { withOwnedFileHandle } from "../../filesystem/OwnedRegularFile.js";
import { readStableFileBytes } from "../../filesystem/readStableFileBytes.js";

const OPERATION = "analyze_javascript_application";

/**
 * Read a static checkpoint through one descriptor for its type and size checks
 * and the read, so a checkpoint replaced after it was measured cannot exceed
 * the budget it was admitted under. O_NOFOLLOW makes a symlink fail to open and
 * O_NONBLOCK keeps a FIFO from blocking. `admit` sees the measured size before
 * anything is read and may throw to refuse it. withOwnedFileHandle closes the
 * descriptor on every path and keeps a failed close visible.
 */
export const readStaticCheckpointFile = async (
  path: string,
  maximumBytes: number,
  expectedBytes: number | undefined,
  admit: (bytes: number) => void,
): Promise<{ readonly bytes: number; readonly checkpoint: Buffer }> => {
  const file = await open(
    path,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0),
  );
  return withOwnedFileHandle(
    path,
    new OwnedFileHandle(file),
    {},
    async (handle) => {
      const info = await handle.stat();
      if (!info.isFile())
        throw new AnalysisOutputError(
          OPERATION,
          "JavaScript static checkpoint is not a regular file",
        );
      const bytes = info.size;
      if (
        bytes > maximumBytes ||
        (expectedBytes !== undefined && expectedBytes !== bytes)
      )
        throw new AnalysisOutputError(
          OPERATION,
          "JavaScript static checkpoint byte count exceeds or differs from its declared budget",
        );
      admit(bytes);
      const checkpoint = await readStableFileBytes(handle, path, bytes, {
        symlinks: "reject",
      });
      return { bytes, checkpoint };
    },
  );
};
