import { spawnSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, it } from "vitest";

import { discoverJdk21Toolchain } from "../boundary/providers/ghidra/ghidraBridgeHelpers.fixture.js";
import { createTestTempDirectory } from "../fixtures/temporaryDirectory.js";

const jdk = await discoverJdk21Toolchain();

const harness = (boundedInput: string): string => `
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class BoundedRegexInputProbe {
${boundedInput}

    private static void require(String name, boolean condition) {
        if (!condition) throw new AssertionError(name);
    }

    private static String describe(Matcher matcher) {
        StringBuilder out = new StringBuilder();
        while (matcher.find()) {
            out.append(matcher.start()).append('-').append(matcher.end()).append(':').append(matcher.group());
            for (int group = 1; group <= matcher.groupCount(); group++)
                out.append('|').append(matcher.group(group));
            out.append(';');
        }
        return out.toString();
    }

    public static void main(String[] args) {
        String[][] cases = {
            {"main", "ma(i)n"},
            {"FUN_00401000 and fun_00402000", "(?i)fun_([0-9a-f]+)"},
            {"caf\\u00e9 CAF\\u00c9", "(?iu)caf\\u00e9"},
            {"a\\nb\\r\\nc", "(?m)^\\\\w$"},
            {"aaa", "a*?"},
            {"x\\ud83d\\ude00y", "\\\\p{So}"},
            {"", "^$"},
            {"abcabc", "(abc)\\\\1"},
            {"_start entry", "\\\\b(?<name>[a-z_]+)\\\\b"},
        };
        for (String[] item : cases) {
            Pattern pattern = Pattern.compile(item[1]);
            String plain = describe(pattern.matcher(item[0]));
            String bounded = describe(pattern.matcher(
                new BoundedRegexInput(item[0], 10_000_000_000L)));
            require("same matches for " + item[1] + ": " + plain + " vs " + bounded,
                plain.equals(bounded));
        }

        Pattern catastrophic = Pattern.compile("(.*a){12}x");
        String input = "a".repeat(64);
        long started = System.nanoTime();
        boolean timedOut = false;
        try {
            catastrophic.matcher(new BoundedRegexInput(input, 200_000_000L)).find();
        }
        catch (BoundedRegexInput.TimeLimitExceeded expected) {
            timedOut = true;
        }
        long elapsedMillis = (System.nanoTime() - started) / 1_000_000L;
        require("catastrophic pattern stops at its limit", timedOut);
        require("stopped promptly (" + elapsedMillis + " ms)", elapsedMillis < 5_000);

        boolean outOfRange = false;
        try {
            new BoundedRegexInput("ab", 1_000L).subSequence(1, 3);
        }
        catch (IndexOutOfBoundsException expected) {
            outOfRange = true;
        }
        require("subSequence keeps CharSequence bounds", outOfRange);
        require("subSequence text", new BoundedRegexInput("abcd", 1_000L).subSequence(1, 3).toString().equals("bc"));
        System.out.println("REA_BOUNDED_REGEX_INPUT_OK");
    }
}
`;

it.skipIf(jdk === undefined)(
  "bounds Ghidra regex search time without changing its matches",
  async () => {
    const source = await readFile(
      new URL("../../bridge/ghidra/ReaGhidraBridge.java", import.meta.url),
      "utf8",
    );
    const block =
      /\n( {4}static final class BoundedRegexInput [\s\S]*?\n {4}\})\n/u.exec(
        source,
      )?.[1];
    expect(block).toBeDefined();
    const directory = await createTestTempDirectory("rea-regex-time-limit-");
    await writeFile(
      join(directory, "BoundedRegexInputProbe.java"),
      harness(block!),
    );
    const compiled = spawnSync(
      jdk!.javac,
      ["-d", directory, join(directory, "BoundedRegexInputProbe.java")],
      { encoding: "utf8" },
    );
    expect(compiled.stderr.replace(/^Picked up .*\n/gmu, "")).toBe("");
    expect(compiled.status).toBe(0);
    const run = spawnSync(
      jdk!.java,
      ["-cp", directory, "BoundedRegexInputProbe"],
      { encoding: "utf8", timeout: 60_000 },
    );
    expect(run.stderr.replace(/^Picked up .*\n/gmu, "")).toBe("");
    expect(run.stdout).toBe("REA_BOUNDED_REGEX_INPUT_OK\n");
    expect(run.status).toBe(0);
  },
  120_000,
);
