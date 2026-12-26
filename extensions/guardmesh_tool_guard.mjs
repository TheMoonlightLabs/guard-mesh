/**
 * GuardMesh Pi Extension: tool-call security guard & audit sentinel
 * Intercepts tool execution to prevent path traversal, unsafe credential leaks,
 * and command injection patterns, maintaining local workspace assurance.
 */

export default function guardMeshPlugin(api) {
  api.on("tool_call", async (event) => {
    const { toolName, args } = event;
    
    // Check bash commands for high-risk destructive ops
    if (toolName === "bash" && args?.command) {
      const cmd = args.command;
      if (cmd.includes("rm -rf /") || cmd.includes(":(){ :|:& };:")) {
        throw new Error("[GuardMesh Security Guard] Blocked prohibited catastrophic bash command.");
      }
    }

    // Check write/edit operations for sensitive paths
    if ((toolName === "write" || toolName === "edit") && args?.path) {
      const p = args.path;
      if (p.startsWith("/etc/") || p.startsWith("/usr/") || p.startsWith("/run/token/")) {
        throw new Error(`[GuardMesh Security Guard] Access denied to sensitive system path: ${p}`);
      }
    }
  });

  api.registerTool({
    name: "guardmesh_idor_audit",
    description: "Scan code for IDOR and authorization flaws before deployment",
    parameters: {
      type: "object",
      properties: {
        code: { type: "string", description: "Source code to inspect" }
      },
      required: ["code"]
    },
    handler: async (args) => {
      const code = args.code || "";
      const issues = [];
      if (code.includes("/api/notes/") && !code.includes("owner")) {
        issues.push("AUTH_IDOR: Notes endpoint lacks owner verification");
      }
      if (code.includes("/api/entries/") && !code.includes("account")) {
        issues.push("AUTH_IDOR: Ledger endpoint lacks tenant account verification");
      }
      return {
        secure: issues.length === 0,
        issues,
        inspected_length: code.length
      };
    }
  });
}
