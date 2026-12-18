import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export const SCOPES = [
  "auto",
  "userspace",
  "ebpf",
  "docs",
  "man",
  "dependencies",
  "opencode",
  "ci",
  "scripts",
  "all",
];

const CATEGORY_ORDER = [
  "userspace",
  "ebpf",
  "tests",
  "docs",
  "man",
  "dependencies",
  "opencode",
  "ci",
  "scripts",
  "packaging",
  "other",
];

/**
 * Classify a repository-relative path into maintenance areas.
 * Categories intentionally overlap: a man-page edit is both docs and man,
 * while an eBPF manifest change also requires dependency checks.
 */
export function categoriesForPath(path) {
  const file = path.replaceAll("\\", "/");
  const categories = new Set();

  if (file === "opencode.json" || file.startsWith(".opencode/")) {
    categories.add("opencode");
  }

  if (
    file.startsWith("panhandle/panhandle-ebpf/") ||
    file.startsWith("panhandle/panhandle-common/")
  ) {
    categories.add("ebpf");
    categories.add("userspace");
  }

  if (
    file.startsWith("panhandle/panhandle/") ||
    file.startsWith("panhandle/panhandle-common/") ||
    file === "panhandle/Cargo.toml" ||
    file === "panhandle/Cargo.lock" ||
    file.startsWith("panhandle/.cargo/") ||
    file === ".runner-config.toml"
  ) {
    categories.add("userspace");
  }

  if (
    file.includes("/tests/") ||
    file.endsWith("_tests.rs") ||
    file.endsWith("unit_tests.rs") ||
    file === "scripts/verify-functionality"
  ) {
    categories.add("tests");
  }

  if (
    file.endsWith(".md") ||
    file === "files/config.yaml" ||
    file === "files/panhandle.man"
  ) {
    categories.add("docs");
  }

  if (file === "files/panhandle.man") {
    categories.add("man");
  }

  if (
    file.endsWith("/Cargo.toml") ||
    file === "Cargo.toml" ||
    file === "panhandle/Cargo.lock" ||
    file.endsWith("/package.json") ||
    file === "package.json" ||
    file.endsWith("/package-lock.json") ||
    file === "package-lock.json" ||
    file === "panhandle-sbom.spdx" ||
    file === ".github/dependabot.yml" ||
    file === "scripts/update"
  ) {
    categories.add("dependencies");
  }

  if (file.startsWith(".github/workflows/") || file === ".github/dependabot.yml") {
    categories.add("ci");
  }

  if (
    file.startsWith("scripts/") ||
    file.startsWith("files/debian/") ||
    file.endsWith(".sh")
  ) {
    categories.add("scripts");
  }

  if (
    file.startsWith("files/") ||
    file.startsWith("packaging/") ||
    file.endsWith(".spec") ||
    file === "nfpm.yaml"
  ) {
    categories.add("packaging");
  }

  if (categories.size === 0) {
    categories.add("other");
  }

  return CATEGORY_ORDER.filter((category) => categories.has(category));
}

/** Parse NUL-delimited `git status --porcelain=v1 -z` output. */
export function parseStatusPaths(output) {
  const entries = output.split("\0");
  const paths = [];

  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    if (!entry) continue;

    const status = entry.slice(0, 2);
    const path = entry.slice(3);
    if (path) paths.push(path);

    // Rename and copy records store the destination first and source second.
    if (status.includes("R") || status.includes("C")) index += 1;
  }

  return paths;
}

/** Return changed repository-relative paths and their maintenance categories. */
export async function detectChangeScope(directory, { signal } = {}) {
  const options = {
    encoding: "utf8",
    maxBuffer: 4 * 1024 * 1024,
    signal,
  };

  const { stdout: rootOutput } = await execFileAsync(
    "git",
    ["-C", directory, "rev-parse", "--show-toplevel"],
    options,
  );
  const root = rootOutput.trim();
  const { stdout } = await execFileAsync(
    "git",
    ["-C", root, "status", "--porcelain=v1", "-z", "--untracked-files=all"],
    options,
  );

  const files = [...new Set(parseStatusPaths(stdout))]
    .sort()
    .map((path) => ({ path, categories: categoriesForPath(path) }));
  const categories = CATEGORY_ORDER.filter((category) =>
    files.some((file) => file.categories.includes(category)),
  );

  return {
    fileCount: files.length,
    categories,
    files,
  };
}

const CHECKS = {
  whitespace: {
    cwd: ".",
    command: "git diff --check",
    reason: "Catch whitespace errors in tracked changes.",
  },
  rustFormat: {
    cwd: "panhandle",
    command: "cargo fmt --all -- --check",
    reason: "Verify Rust formatting without modifying files.",
  },
  userspaceClippy: {
    cwd: "panhandle",
    command: "cargo clippy --locked --all-targets --all-features -- -D warnings",
    reason: "Lint the userspace workspace with warnings denied.",
  },
  ebpfClippy: {
    cwd: "panhandle",
    command:
      "cargo +nightly clippy --locked -p panhandle-ebpf --target bpfel-unknown-none -Z build-std=core --release -- -D warnings",
    reason: "Lint the eBPF crate for its BPF target; stable workspace Clippy does not cover it.",
  },
  tests: {
    cwd: "panhandle",
    command: "cargo test --locked",
    reason: "Run unit and integration tests against the locked dependency graph.",
  },
  releaseBuild: {
    cwd: "panhandle",
    command: "cargo build --locked --config ../.runner-config.toml --release",
    reason: "Verify the release build with the repository runner configuration.",
  },
  markdown: {
    cwd: ".",
    command:
      'npx markdownlint "Agents.md" "README.md" "CHANGELOG.md" "panhandle/README.md" ".opencode/**/*.md"',
    reason: "Lint documentation without applying automatic fixes.",
  },
  manpage: {
    cwd: ".",
    command: "groff -man -Tutf8 -z files/panhandle.man",
    reason: "Check that the man page parses cleanly with the man macro package.",
  },
  configIntegration: {
    cwd: "panhandle",
    command: "cargo test --locked --test config_integration",
    reason: "Exercise CLI/config integration coverage after interface or example changes.",
  },
  cargoAudit: {
    cwd: "panhandle",
    command: "cargo audit --format terminal",
    reason: "Check Rust dependencies against the RustSec advisory database.",
  },
  cargoDeny: {
    cwd: "panhandle",
    command: "cargo deny check",
    reason: "Check dependency licenses, bans, sources, and advisories.",
  },
  npmAudit: {
    cwd: ".",
    command: "npm audit",
    reason: "Audit the root documentation tooling dependency tree.",
  },
  opencodeJson: {
    cwd: ".",
    command: 'npx jsonlint "opencode.json" ".opencode/package.json" -q',
    reason: "Validate the OpenCode JSON configuration and local package manifest.",
  },
  opencodeUnitTests: {
    cwd: ".opencode",
    command: "npm test",
    reason: "Run dependency-free unit tests for the local maintenance tools.",
  },
  opencodeConfig: {
    cwd: ".",
    command: "opencode debug config --standalone",
    reason: "Confirm OpenCode loads the project configuration without invalid V1 fields.",
  },
  opencodeAgents: {
    cwd: ".",
    command: "opencode debug agents --standalone",
    reason: "Confirm all project agents are discovered with their intended modes.",
  },
  opencodeSkills: {
    cwd: ".",
    command:
      'opencode api GET /api/skill --header "x-opencode-directory: $PWD"',
    reason: "Confirm the project skills are discovered through the OpenCode API.",
  },
  opencodeCommands: {
    cwd: ".",
    command:
      'opencode api GET /api/command --header "x-opencode-directory: $PWD"',
    reason: "Confirm the project slash commands are discovered through the OpenCode API.",
  },
  opencodePlugins: {
    cwd: ".",
    command:
      'opencode api GET /api/plugin --header "x-opencode-directory: $PWD"',
    reason: "Confirm the dependency-free local maintenance plugin is active.",
  },
  opencodeSmoke: {
    cwd: ".",
    command:
      'opencode run --standalone --auto --agent panhandle-dev --format json "Load the panhandle-build-test skill and use the Panhandle change-scope tool. Report the loaded skill ID and tool categories."',
    reason:
      "Smoke-test project skill loading and local tool execution in a real OpenCode session.",
  },
  yaml: {
    cwd: ".",
    command: 'yamllint -c .yamllint.yaml ".github" "files/config.yaml"',
    reason: "Lint workflow, Dependabot, and shipped YAML configuration files.",
  },
  shell: {
    cwd: ".",
    command:
      "bash -c 'mapfile -t scripts < <(grep -lE \"^#!(/usr)?/bin/(env )?(ba)?sh\" scripts/* files/debian/* ./*.sh 2>/dev/null); shellcheck \"${scripts[@]}\"'",
    reason: "Lint every tracked-style shell entry point, including extensionless scripts.",
  },
};

const SCOPE_CHECKS = {
  userspace: [
    CHECKS.whitespace,
    CHECKS.rustFormat,
    CHECKS.userspaceClippy,
    CHECKS.tests,
    CHECKS.releaseBuild,
  ],
  ebpf: [
    CHECKS.whitespace,
    CHECKS.rustFormat,
    CHECKS.userspaceClippy,
    CHECKS.ebpfClippy,
    CHECKS.tests,
    CHECKS.releaseBuild,
  ],
  docs: [CHECKS.whitespace, CHECKS.markdown],
  man: [CHECKS.whitespace, CHECKS.manpage, CHECKS.configIntegration],
  dependencies: [
    CHECKS.whitespace,
    CHECKS.rustFormat,
    CHECKS.userspaceClippy,
    CHECKS.tests,
    CHECKS.releaseBuild,
    CHECKS.cargoDeny,
    CHECKS.cargoAudit,
    CHECKS.npmAudit,
  ],
  opencode: [
    CHECKS.whitespace,
    CHECKS.opencodeJson,
    CHECKS.opencodeUnitTests,
    CHECKS.opencodeConfig,
    CHECKS.opencodeAgents,
    CHECKS.opencodeSkills,
    CHECKS.opencodeCommands,
    CHECKS.opencodePlugins,
    CHECKS.opencodeSmoke,
    CHECKS.markdown,
  ],
  ci: [CHECKS.whitespace, CHECKS.yaml],
  scripts: [CHECKS.whitespace, CHECKS.shell],
  packaging: [
    CHECKS.whitespace,
    CHECKS.manpage,
    CHECKS.configIntegration,
    CHECKS.yaml,
  ],
};

function uniqueChecks(checks) {
  const seen = new Set();
  return checks.filter((check) => {
    const key = `${check.cwd}\0${check.command}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Build a validation plan from a fixed allowlist. This function never runs a
 * shell command and does not accept caller-provided command text.
 */
export function buildValidationPlan(scope = "auto", changedFiles = []) {
  if (!SCOPES.includes(scope)) {
    throw new Error(`Unknown scope: ${scope}`);
  }

  let selectedScopes;
  let detectedCategories = [];

  if (scope === "auto") {
    detectedCategories = CATEGORY_ORDER.filter((category) =>
      changedFiles.some((file) => file.categories.includes(category)),
    );
    // Test files exercise the userspace suite unless a more specific scope
    // already covers them; "tests" is a category, not a standalone plan.
    selectedScopes = detectedCategories.filter(
      (category) => category !== "other" && category !== "tests",
    );
    if (selectedScopes.length === 0 && changedFiles.length > 0) {
      selectedScopes = ["userspace"];
    }
  } else if (scope === "all") {
    selectedScopes = [
      "userspace",
      "ebpf",
      "docs",
      "man",
      "dependencies",
      "opencode",
      "ci",
      "scripts",
      "packaging",
    ];
  } else {
    selectedScopes = [scope];
  }

  const checks = uniqueChecks(
    selectedScopes.flatMap((selected) => SCOPE_CHECKS[selected] ?? []),
  );

  const notes = [];
  if (scope === "auto" && changedFiles.length === 0) {
    notes.push("No changed files were detected. Request the all scope for a full validation plan.");
  }
  if (selectedScopes.includes("ebpf") || selectedScopes.includes("userspace")) {
    notes.push(
      "Live eBPF verification is separate: scripts/verify-functionality requires a suitable Linux host and elevated privileges. Do not run it without explicit approval.",
    );
  }
  if (selectedScopes.includes("dependencies")) {
    notes.push(
      "After finalizing dependency changes, regenerate the SBOM from panhandle with: cargo sbom > ../panhandle-sbom.spdx",
    );
    notes.push(
      "Review audit findings individually. Do not use npm audit fix --force or blindly upgrade across incompatible major versions.",
    );
  }

  return {
    requestedScope: scope,
    detectedCategories,
    selectedScopes: [...new Set(selectedScopes)],
    checks,
    notes,
  };
}