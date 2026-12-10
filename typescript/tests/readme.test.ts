/**
 * The README is the package's page on npm. It tells a reader what
 * `artzain audit verify` reports, so it names only verdicts the verifier
 * prints.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const readme = readFileSync(join(here, "..", "README.md"), "utf8").replace(/\s+/g, " ");

describe("README", () => {
  it("names the verdict for a bundle under the Evidence Root as the verifier prints it", () => {
    expect(readme).toContain("verifies as ATTESTED");
  });

  it("does not name the label the verifier retired in artzain 0.6.75", () => {
    expect(readme.toLowerCase()).not.toContain("self-attested");
  });
});
