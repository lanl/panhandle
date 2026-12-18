import {
  buildValidationPlan,
  detectChangeScope,
  SCOPES,
} from "../lib/maintenance.mjs";

// This file intentionally uses plain JavaScript syntax so OpenCode can load it
// without a project-local SDK install. The V2 Plugin.define helper is an
// identity function; the default export has the same { id, setup } contract.
export default {
  id: "panhandle.maintenance",

  async setup(ctx) {
    await ctx.tool.transform((editor) => {
      editor.namespace({
        name: "panhandle",
        description: "Read-only maintenance and validation helpers for Panhandle",
      });

      editor.add({
        name: "change_scope",
        description:
          "Inspect the current Git working tree and classify changed files into userspace, eBPF, documentation, man-page, dependency, OpenCode, CI, and packaging scopes. Read-only.",
        input: {
          type: "object",
          properties: {},
          additionalProperties: false,
        },
        options: { namespace: "panhandle", codemode: true },
        execute: async (_input, context) => {
          const scope = await detectChangeScope(ctx.location.directory, {
            signal: context.signal,
          });
          return {
            content: JSON.stringify(scope, null, 2),
            metadata: scope,
          };
        },
      });

      editor.add({
        name: "validation_plan",
        description:
          "Return fixed, repository-relative validation commands for a Panhandle maintenance scope. This tool never executes commands. Use auto to derive a plan from the current Git changes.",
        input: {
          type: "object",
          properties: {
            scope: {
              type: "string",
              enum: SCOPES,
              description:
                "Maintenance scope. Defaults to auto, which inspects the current Git working tree.",
            },
          },
          additionalProperties: false,
        },
        options: { namespace: "panhandle", codemode: true },
        execute: async (input, context) => {
          const scope = input.scope ?? "auto";
          const changed = scope === "auto"
            ? await detectChangeScope(ctx.location.directory, {
                signal: context.signal,
              })
            : { files: [] };
          const plan = buildValidationPlan(scope, changed.files);
          return {
            content: JSON.stringify(plan, null, 2),
            metadata: plan,
          };
        },
      });
    });
  },
};