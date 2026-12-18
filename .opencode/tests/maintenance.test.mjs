import test from "node:test";
import assert from "node:assert/strict";

import {
  buildValidationPlan,
  categoriesForPath,
  parseStatusPaths,
  SCOPES,
} from "../lib/maintenance.mjs";

test("classifies overlapping maintenance areas", () => {
  assert.deepEqual(categoriesForPath("files/panhandle.man"), [
    "docs",
    "man",
    "packaging",
  ]);
  assert.deepEqual(categoriesForPath("panhandle/panhandle-ebpf/src/main.rs"), [
    "userspace",
    "ebpf",
  ]);
  assert.deepEqual(categoriesForPath("panhandle/panhandle-common/src/lib.rs"), [
    "userspace",
    "ebpf",
  ]);
  assert.deepEqual(categoriesForPath(".opencode/package.json"), [
    "dependencies",
    "opencode",
  ]);
  assert.deepEqual(categoriesForPath("panhandle/panhandle/Cargo.toml"), [
    "userspace",
    "dependencies",
  ]);
  assert.deepEqual(categoriesForPath("panhandle/panhandle-ebpf/Cargo.toml"), [
    "userspace",
    "ebpf",
    "dependencies",
  ]);
  assert.deepEqual(
    categoriesForPath("panhandle/panhandle/tests/config_integration.rs"),
    ["userspace", "tests"],
  );
  assert.deepEqual(categoriesForPath("scripts/lint"), ["scripts"]);
  assert.deepEqual(categoriesForPath("src/unknown.txt"), ["other"]);
});

test("script changes use the fixed shellcheck plan", () => {
  const plan = buildValidationPlan("scripts");
  assert.ok(plan.checks.some((check) => check.command.includes("shellcheck")));
});

test("parses NUL-delimited Git status including renames", () => {
  const output = [
    " M panhandle/panhandle/src/lib.rs",
    "R  files/new-name.txt",
    "files/old-name.txt",
    "?? .opencode/plugins/panhandle.ts",
    "",
  ].join("\0");

  assert.deepEqual(parseStatusPaths(output), [
    "panhandle/panhandle/src/lib.rs",
    "files/new-name.txt",
    ".opencode/plugins/panhandle.ts",
  ]);
});

test("auto validation covers all categories from the changed files", () => {
  const files = [
    { path: "files/panhandle.man", categories: categoriesForPath("files/panhandle.man") },
    {
      path: "panhandle/panhandle-ebpf/src/main.rs",
      categories: categoriesForPath("panhandle/panhandle-ebpf/src/main.rs"),
    },
    {
      path: ".opencode/plugins/panhandle.ts",
      categories: categoriesForPath(".opencode/plugins/panhandle.ts"),
    },
  ];
  const plan = buildValidationPlan("auto", files);

  for (const scope of ["userspace", "ebpf", "docs", "man", "opencode", "packaging"]) {
    assert.ok(plan.selectedScopes.includes(scope), `missing ${scope}`);
  }
  assert.ok(plan.checks.some((check) => check.command.includes("bpfel-unknown-none")));
  assert.ok(plan.checks.some((check) => check.command.includes("groff")));
  assert.ok(plan.checks.some((check) => check.command.includes("/api/skill")));
  assert.ok(plan.checks.some((check) => check.command.includes("/api/command")));
  assert.ok(plan.checks.some((check) => check.command.includes("/api/plugin")));
  assert.ok(plan.checks.some((check) => check.command.includes("panhandle-build-test")));
});

test("validation commands are deduplicated", () => {
  const plan = buildValidationPlan("all");
  const keys = plan.checks.map((check) => `${check.cwd}\0${check.command}`);
  assert.equal(new Set(keys).size, keys.length);
});

test("test-only changes fall back to the userspace test plan", () => {
  const files = [
    { path: "tests/example.rs", categories: categoriesForPath("tests/example.rs") },
  ];
  const plan = buildValidationPlan("auto", files);
  assert.deepEqual(plan.selectedScopes, ["userspace"]);
  assert.ok(plan.checks.some((check) => check.command === "cargo test --locked"));
});

test("empty auto scope is explicit instead of running an implicit full plan", () => {
  const plan = buildValidationPlan("auto", []);
  assert.deepEqual(plan.checks, []);
  assert.match(plan.notes[0], /No changed files/);
});

test("unknown scopes are rejected", () => {
  assert.throws(() => buildValidationPlan("arbitrary-shell"), /Unknown scope/);
  assert.ok(SCOPES.includes("dependencies"));
});