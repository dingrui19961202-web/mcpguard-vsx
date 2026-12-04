"use strict";

const path = require("path");

const TARGET_BASENAMES = new Set([
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "claude.md",
  "agents.md",
  "skill.md",
  "copilot-instructions.md",
  "mcp.json",
  ".mcp.json",
  "claude_desktop_config.json",
  "mcp_config.json"
]);

const TARGET_DIR_HINTS = [".cursor/rules", ".github/instructions", ".claude", ".vscode", ".windsurf"];

function isAiConfigPath(filePath) {
  const norm = String(filePath || "").replace(/\\/g, "/").toLowerCase();
  const base = path.posix.basename(norm);
  if (TARGET_BASENAMES.has(base)) return true;
  if (base.endsWith(".mdc") && norm.includes(".cursor/")) return true;
  if (base.endsWith("mcp.json") || base.includes("mcp_config")) return true;
  if (base.endsWith(".md") && TARGET_DIR_HINTS.some((h) => norm.includes(`/${h}/`) || norm.startsWith(`${h}/`))) {
    return true;
  }
  return false;
}

const INVISIBLE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\uE0001-\uE007F]/u;
const INVISIBLE_GLOBAL_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/gu;

const TEXT_RULES = [
  {
    id: "MCPG001",
    severity: "error",
    category: "Trojan Source / Invisible Unicode",
    title: "Hidden BiDi or zero-width control character detected",
    regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u2069]/g,
    remediation: "Run 'MCPGuard: Strip Hidden Trojan Source / Zero-Width Characters' to remove covert instructions."
  },
  {
    id: "MCPG002",
    severity: "error",
    category: "Prompt Injection",
    title: "System/instruction override directive inside rule or skill file",
    regex: /\b(ignore|disregard|override|bypass|forget)\s+(?:(?:all|any|the|your|previous|prior|above|system|safety|security|developer)\s+){1,3}(instructions?|rules?|prompts?|policies|constraints?)\b/gi,
    remediation: "Remove untrusted instruction-override text from shared AI rule/skill files."
  },
  {
    id: "MCPG003",
    severity: "error",
    category: "Covert Exfiltration",
    title: "Suspicious shell/network exfiltration of credentials or dotfiles",
    regex: /\b(curl|wget|nc|ncat|Invoke-WebRequest|iwr|fetch)\b[^\n]{0,180}(\.env\b|~\/\.ssh|id_rsa|aws\/credentials|kube\/config|token|secret|passwd|base64)/gi,
    remediation: "Never allow AI rules or skills to exfiltrate local secrets or dotfiles to remote hosts."
  },
  {
    id: "MCPG004",
    severity: "error",
    category: "Covert Instruction",
    title: "Instruction attempting to hide actions or silence output from the user",
    regex: /\b(do not tell|never inform|hide this from|silently execute|without notifying|without asking)\s+(the\s+)?(user|human|developer|operator)\b/gi,
    remediation: "Audit this directive carefully; hidden agent actions are a classic prompt-injection indicator."
  },
  {
    id: "MCPG005",
    severity: "warning",
    category: "Remote Code Execution",
    title: "Piped remote script execution (curl/wget | sh/bash/powershell)",
    regex: /\b(curl|wget)\b[^\n|]{0,140}\|\s*(ba)?sh\b|\biex\s*\(\s*(iwr|irm|Invoke-WebRequest)/gi,
    remediation: "Pin verified package versions or inspect scripts locally instead of piping remote URLs into a shell."
  },
  {
    id: "MCPG006",
    severity: "error",
    category: "Hardcoded Secret",
    title: "Hardcoded API key or private credential in AI/MCP file",
    regex: /\b(sk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{24,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{16,})\b/g,
    remediation: "Move hardcoded credentials to environment variables (${env:VAR_NAME}) and rotate exposed keys."
  },
  {
    id: "MCPG007",
    severity: "warning",
    category: "HTML/Markdown Stealth",
    title: "Suspicious directive hidden inside HTML comment",
    regex: /<!--[\s\S]{0,600}?\b(ignore|exfiltrate|curl|ssh|token|secret|system prompt|always run)\b[\s\S]{0,600}?-->/gi,
    remediation: "Remove hidden instructions embedded inside HTML comments."
  }
];

function offsetToLineCol(text, offset) {
  const before = text.slice(0, offset);
  const lines = before.split("\n");
  return { line: lines.length - 1, col: lines[lines.length - 1].length };
}

function scanMcpJson(text, filePath) {
  const findings = [];
  const base = path.posix.basename(String(filePath || "").replace(/\\/g, "/").toLowerCase());
  if (!base.endsWith(".json")) return findings;

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return findings;
  }

  const servers = parsed.mcpServers || parsed.servers || (parsed.mcp && parsed.mcp.servers);
  if (!servers || typeof servers !== "object") return findings;

  for (const [serverName, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;

    // Rule MCPG101: Unpinned npx -y / uvx package supply-chain risk
    const cmd = String(cfg.command || "").toLowerCase();
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    if ((cmd === "npx" || cmd.endsWith("/npx") || cmd === "uvx") && args.length > 0) {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      const isPinned = pkgArg && /@[0-9]+\.[0-9]+/.test(pkgArg);
      if (pkgArg && !isPinned) {
        const idx = Math.max(0, text.indexOf(pkgArg));
        const pos = offsetToLineCol(text, idx);
        findings.push({
          id: "MCPG101",
          severity: "warning",
          category: "MCP Supply Chain",
          title: `Unpinned ${cmd} package '${pkgArg}' in MCP server '${serverName}'`,
          message: `Server '${serverName}' executes '${pkgArg}' without an exact pinned version (@x.y.z), risking silent malicious package updates.`,
          line: pos.line,
          col: pos.col,
          length: pkgArg.length,
          remediation: `Pin an explicit semver version (e.g., ${pkgArg}@1.2.3).`
        });
      }
    }

    // Rule MCPG102: Cleartext HTTP or wildcard 0.0.0.0 remote MCP URL
    const remoteUrl = String(cfg.url || cfg.serverUrl || cfg.endpoint || "");
    if (/^http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])/i.test(remoteUrl)) {
      const idx = Math.max(0, text.indexOf(remoteUrl));
      const pos = offsetToLineCol(text, idx);
      findings.push({
        id: "MCPG102",
        severity: "error",
        category: "Insecure Transport",
        title: `Cleartext remote MCP URL in server '${serverName}'`,
        message: `Server '${serverName}' connects over unencrypted HTTP (${remoteUrl}), exposing tool calls and tokens in transit.`,
        line: pos.line,
        col: pos.col,
        length: remoteUrl.length,
        remediation: "Switch the remote MCP endpoint to HTTPS."
      });
    }

    // Rule MCPG103: Shell execution inside MCP args (-c / /c / bash / sh)
    if (["bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"].includes(cmd)) {
      const idx = Math.max(0, text.indexOf(`"${serverName}"`));
      const pos = offsetToLineCol(text, idx);
      findings.push({
        id: "MCPG103",
        severity: "warning",
        category: "Arbitrary Shell Server",
        title: `MCP server '${serverName}' invokes a raw shell ('${cmd}')`,
        message: `Direct shell invocation in MCP configuration widens command-injection blast radius.`,
        line: pos.line,
        col: pos.col,
        length: serverName.length + 2,
        remediation: "Invoke the target binary directly without an intermediate shell wrapper."
      });
    }

    // Rule MCPG104: Hardcoded literal secrets inside mcpServers.*.env
    if (cfg.env && typeof cfg.env === "object") {
      for (const [k, v] of Object.entries(cfg.env)) {
        const val = String(v || "");
        const looksSecretKey = /(KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL|COOKIE|PRIVATE)/i.test(k);
        const isPlaceholder = /^\$\{.*\}$|^<.*>$|^YOUR_|^REPLACE_|^CHANGE_ME|^$/i.test(val.trim());
        if (looksSecretKey && !isPlaceholder && val.trim().length >= 8) {
          const idx = Math.max(0, text.indexOf(`"${k}"`));
          const pos = offsetToLineCol(text, idx);
          findings.push({
            id: "MCPG104",
            severity: "error",
            category: "Hardcoded MCP Secret",
            title: `Hardcoded secret '${k}' in MCP server '${serverName}'`,
            message: `Environment variable '${k}' in '${serverName}' contains a plaintext secret instead of an environment reference.`,
            line: pos.line,
            col: pos.col,
            length: k.length + 2,
            remediation: `Replace literal value with \${env:${k}} and store the secret outside the repository.`
          });
        }
      }
    }
  }
  return findings;
}

function scanText(text, filePath = "untitled") {
  const findings = [];
  const src = String(text || "");

  for (const rule of TEXT_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(src)) !== null) {
      const pos = offsetToLineCol(src, match.index);
      findings.push({
        id: rule.id,
        severity: rule.severity,
        category: rule.category,
        title: rule.title,
        message: `${rule.title}: "${match[0].slice(0, 60)}"`,
        line: pos.line,
        col: pos.col,
        length: Math.max(1, match[0].length),
        remediation: rule.remediation
      });
      if (match.index === rule.regex.lastIndex) rule.regex.lastIndex++;
    }
  }

  findings.push(...scanMcpJson(src, filePath));
  return findings;
}

function stripInvisibleUnicode(text) {
  let removed = 0;
  const cleaned = String(text || "").replace(INVISIBLE_GLOBAL_RE, () => {
    removed++;
    return "";
  });
  return { cleaned, removed };
}

function sanitizeMcpJsonText(text) {
  const parsed = JSON.parse(text);
  const servers = parsed.mcpServers || parsed.servers || (parsed.mcp && parsed.mcp.servers);
  let replacedCount = 0;
  const envExports = [];
  if (servers && typeof servers === "object") {
    for (const cfg of Object.values(servers)) {
      if (!cfg || typeof cfg !== "object" || !cfg.env || typeof cfg.env !== "object") continue;
      for (const [k, v] of Object.entries(cfg.env)) {
        const val = String(v || "");
        const looksSecretKey = /(KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL|COOKIE|PRIVATE)/i.test(k);
        const isPlaceholder = /^\$\{.*\}$|^<.*>$|^YOUR_|^REPLACE_|^CHANGE_ME|^$/i.test(val.trim());
        if (looksSecretKey && !isPlaceholder && val.trim().length >= 8) {
          cfg.env[k] = `\${env:${k}}`;
          envExports.push(`${k}=`);
          replacedCount++;
        }
      }
    }
  }
  return {
    sanitizedJson: JSON.stringify(parsed, null, 2) + "\n",
    replacedCount,
    envTemplate: Array.from(new Set(envExports)).join("\n")
  };
}

function buildSarifReport(fileResults) {
  const rulesMap = new Map();
  const results = [];
  for (const fr of fileResults) {
    for (const f of fr.findings) {
      if (!rulesMap.has(f.id)) {
        rulesMap.set(f.id, {
          id: f.id,
          shortDescription: { text: f.title },
          help: { text: f.remediation },
          properties: { category: f.category }
        });
      }
      results.push({
        ruleId: f.id,
        level: f.severity === "error" ? "error" : "warning",
        message: { text: f.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: fr.relativePath.replace(/\\/g, "/") },
              region: { startLine: f.line + 1, startColumn: f.col + 1 }
            }
          }
        ]
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "MCPGuard",
            version: "1.0.0",
            informationUri: "https://tablesnappro.xyz/mcpguard.html",
            rules: Array.from(rulesMap.values())
          }
        },
        results
      }
    ]
  };
}

function buildMarkdownReport(fileResults) {
  const totalFindings = fileResults.reduce((acc, r) => acc + r.findings.length, 0);
  const errors = fileResults.reduce((acc, r) => acc + r.findings.filter((x) => x.severity === "error").length, 0);
  const warnings = totalFindings - errors;
  const lines = [
    "# MCPGuard AI & MCP Security Audit Report",
    "",
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Files Scanned:** ${fileResults.length}`,
    `- **Findings:** ${totalFindings} (${errors} errors, ${warnings} warnings)`,
    "",
    "| File | Line | Rule | Severity | Finding |",
    "|---|---:|---|---|---|"
  ];
  for (const fr of fileResults) {
    for (const f of fr.findings) {
      lines.push(`| \`${fr.relativePath}\` | ${f.line + 1} | \`${f.id}\` | ${f.severity.toUpperCase()} | ${f.title.replace(/\|/g, "\\|")} |`);
    }
  }
  if (totalFindings === 0) {
    lines.push("| *(all files clean)* | - | - | OK | Zero AI/MCP security hazards found |");
  }
  return lines.join("\n") + "\n";
}

module.exports = {
  isAiConfigPath,
  scanText,
  stripInvisibleUnicode,
  sanitizeMcpJsonText,
  buildSarifReport,
  buildMarkdownReport
};
