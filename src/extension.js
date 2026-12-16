"use strict";

const fs = require("fs");
const path = require("path");
const vscode = require("vscode");
const {
  isAiConfigPath,
  scanText,
  stripInvisibleUnicode,
  sanitizeMcpJsonText,
  buildSarifReport,
  buildMarkdownReport
} = require("./analyzer");
const { CHECKOUT_URL, isPro, activateLicense } = require("./license");

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "out", "vendor", "__pycache__"]);

function toDiagnostics(findings) {
  return findings.map((f) => {
    const range = new vscode.Range(f.line, f.col, f.line, f.col + f.length);
    const sev = f.severity === "error" ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
    const d = new vscode.Diagnostic(range, `[${f.id}] ${f.message} — ${f.remediation}`, sev);
    d.source = "MCPGuard";
    d.code = f.id;
    return d;
  });
}

function collectAiFiles(rootDir, out = []) {
  let entries;
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    if (SKIP_DIRS.has(ent.name)) continue;
    const full = path.join(rootDir, ent.name);
    if (ent.isDirectory()) {
      collectAiFiles(full, out);
    } else if (ent.isFile() && isAiConfigPath(full)) {
      out.push(full);
    }
  }
  return out;
}

async function promptProUpgrade(context, featureName) {
  const choice = await vscode.window.showInformationMessage(
    `MCPGuard Pro unlocks ${featureName} — Early-bird $9.99 lifetime (67% off $29.99, includes all 9 TableSnap Studio tools on 5 devices).`,
    "Unlock All 9 Tools ($9.99)",
    "Enter License Key"
  );
  if (choice === "Unlock All 9 Tools ($9.99)") {
    vscode.env.openExternal(vscode.Uri.parse(CHECKOUT_URL));
  } else if (choice === "Enter License Key") {
    await runActivateLicense(context);
  }
}

async function runActivateLicense(context) {
  const key = await vscode.window.showInputBox({
    title: "MCPGuard — Activate Pro License Key",
    prompt: "Paste your TableSnap Studio license key",
    ignoreFocusOut: true
  });
  if (!key) return;
  const res = await activateLicense(context, key);
  if (res.active) {
    vscode.window.showInformationMessage("MCPGuard Pro activated! Full workspace SARIF/Markdown audit & mcp.json sanitizer unlocked.");
  } else {
    vscode.window.showErrorMessage(`License activation failed: ${res.error}`);
  }
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("mcpguard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 95);
  statusBar.command = "mcpguard.openMenu";
  statusBar.text = "$(shield) MCPGuard";
  statusBar.tooltip = "MCPGuard — Click for AI/MCP security scan, repo SARIF audit & mcp.json sanitizer";
  statusBar.show();

  context.subscriptions.push(diagnostics, statusBar);

  function evaluateDoc(doc, force = false) {
    if (!doc || doc.uri.scheme !== "file") return [];
    if (!force && !isAiConfigPath(doc.fileName)) {
      statusBar.text = "$(shield) MCPGuard";
      return [];
    }
    const findings = scanText(doc.getText(), doc.fileName);
    diagnostics.set(doc.uri, toDiagnostics(findings));
    if (findings.length === 0) {
      statusBar.text = "$(shield) MCPGuard: Clean";
      statusBar.backgroundColor = undefined;
    } else {
      const errs = findings.filter((f) => f.severity === "error").length;
      statusBar.text = `$(warning) MCPGuard: ${findings.length} risk${findings.length === 1 ? "" : "s"}`;
      statusBar.backgroundColor = errs > 0 ? new vscode.ThemeColor("statusBarItem.errorBackground") : new vscode.ThemeColor("statusBarItem.warningBackground");
    }
    return findings;
  }

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => evaluateDoc(doc)),
    vscode.workspace.onDidSaveTextDocument((doc) => evaluateDoc(doc)),
    vscode.workspace.onDidChangeTextDocument((e) => evaluateDoc(e.document)),
    vscode.window.onDidChangeActiveTextEditor((ed) => {
      if (ed) evaluateDoc(ed.document);
    })
  );

  if (vscode.window.activeTextEditor) {
    evaluateDoc(vscode.window.activeTextEditor.document);
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("mcpguard.openMenu", async () => {
      const pro = isPro(context);
      const items = [
        { label: "$(search) Scan Active File for Prompt Injection & Secrets", cmd: "mcpguard.scanActiveFile" },
        { label: "$(shield) Strip Hidden Trojan Source / Zero-Width Unicode", cmd: "mcpguard.stripInvisibleUnicode" },
        { label: `$(checklist) Full Repo AI/MCP Security Audit + SARIF/MD Export${pro ? "" : " (Pro)"}`, cmd: "mcpguard.auditWorkspace" },
        { label: `$(wand) 1-Click Sanitize Hardcoded mcp.json Secrets -> \${env:...}${pro ? "" : " (Pro)"}`, cmd: "mcpguard.sanitizeMcpConfig" }
      ];
      if (!pro) {
        items.push({ label: "$(sparkle) Unlock All 9 Studio Tools — $9.99 Lifetime (67% Off)", url: CHECKOUT_URL });
        items.push({ label: "$(key) Activate Pro License Key", cmd: "mcpguard.activateLicense" });
      }
      const pick = await vscode.window.showQuickPick(items, { placeHolder: "MCPGuard — AI Agent, MCP & .cursorrules Security" });
      if (!pick) return;
      if (pick.url) vscode.env.openExternal(vscode.Uri.parse(pick.url));
      else if (pick.cmd) vscode.commands.executeCommand(pick.cmd);
    }),

    vscode.commands.registerCommand("mcpguard.scanActiveFile", () => {
      const ed = vscode.window.activeTextEditor;
      if (!ed) return vscode.window.showWarningMessage("Open an AI rules or MCP config file first.");
      const findings = evaluateDoc(ed.document, true);
      if (findings.length === 0) {
        vscode.window.showInformationMessage("MCPGuard: 0 security issues found in active file.");
      } else if (!isPro(context)) {
        vscode.window.showWarningMessage(
          `MCPGuard found ${findings.length} AI/MCP security issue(s). Check the Problems panel.`,
          "Auto-Sanitize & Full Repo SARIF Audit ($9.99)"
        ).then((pick) => {
          if (pick) vscode.env.openExternal(vscode.Uri.parse(CHECKOUT_URL));
        });
      } else {
        vscode.window.showWarningMessage(`MCPGuard found ${findings.length} AI/MCP security issue(s). Check the Problems panel.`);
      }
    }),

    vscode.commands.registerCommand("mcpguard.stripInvisibleUnicode", async () => {
      const ed = vscode.window.activeTextEditor;
      if (!ed) return vscode.window.showWarningMessage("Open a file first.");
      const raw = ed.document.getText();
      const { cleaned, removed } = stripInvisibleUnicode(raw);
      if (removed === 0) {
        return vscode.window.showInformationMessage("MCPGuard: No hidden Trojan Source or zero-width characters found.");
      }
      const fullRange = new vscode.Range(
        ed.document.positionAt(0),
        ed.document.positionAt(raw.length)
      );
      await ed.edit((eb) => eb.replace(fullRange, cleaned));
      evaluateDoc(ed.document, true);
      vscode.window.showInformationMessage(`MCPGuard stripped ${removed} hidden Unicode control character(s).`);
    }),

    vscode.commands.registerCommand("mcpguard.sanitizeMcpConfig", async (uri) => {
      if (!isPro(context)) {
        return promptProUpgrade(context, "1-Click mcp.json Secret-to-${env:...} Auto-Sanitization");
      }
      const targetUri = uri || (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document.uri);
      if (!targetUri) return vscode.window.showWarningMessage("Select or open an mcp.json file first.");
      try {
        const raw = fs.readFileSync(targetUri.fsPath, "utf8");
        const { sanitizedJson, replacedCount, envTemplate } = sanitizeMcpJsonText(raw);
        if (replacedCount === 0) {
          return vscode.window.showInformationMessage("MCPGuard: No hardcoded secrets found in mcp.json env blocks.");
        }
        fs.writeFileSync(targetUri.fsPath, sanitizedJson, "utf8");
        const doc = await vscode.workspace.openTextDocument(targetUri);
        await vscode.window.showTextDocument(doc);
        evaluateDoc(doc, true);
        vscode.window.showInformationMessage(`MCPGuard sanitized ${replacedCount} hardcoded secret(s) to \${env:...} references.`);
        if (envTemplate) {
          const tplDoc = await vscode.workspace.openTextDocument({ content: `# Required MCP environment variables\n${envTemplate}\n`, language: "dotenv" });
          await vscode.window.showTextDocument(tplDoc, { viewColumn: vscode.ViewColumn.Beside });
        }
      } catch (err) {
        vscode.window.showErrorMessage(`MCPGuard sanitize failed: ${err.message}`);
      }
    }),

    vscode.commands.registerCommand("mcpguard.auditWorkspace", async () => {
      if (!isPro(context)) {
        return promptProUpgrade(context, "Full Workspace AI/MCP Audit & SARIF/Markdown CI Export");
      }
      const folders = vscode.workspace.workspaceFolders;
      if (!folders || folders.length === 0) return vscode.window.showWarningMessage("Open a workspace folder first.");
      const root = folders[0].uri.fsPath;
      const files = collectAiFiles(root);
      const results = files.map((f) => {
        const txt = fs.readFileSync(f, "utf8");
        const findings = scanText(txt, f);
        diagnostics.set(vscode.Uri.file(f), toDiagnostics(findings));
        return { relativePath: path.relative(root, f), findings };
      });
      const total = results.reduce((acc, r) => acc + r.findings.length, 0);
      const mdPath = path.join(root, "mcpguard-audit-report.md");
      const sarifPath = path.join(root, "mcpguard-audit.sarif.json");
      fs.writeFileSync(mdPath, buildMarkdownReport(results), "utf8");
      fs.writeFileSync(sarifPath, JSON.stringify(buildSarifReport(results), null, 2), "utf8");
      const doc = await vscode.workspace.openTextDocument(mdPath);
      await vscode.window.showTextDocument(doc);
      vscode.window.showInformationMessage(`MCPGuard audited ${files.length} AI/MCP file(s): ${total} finding(s). Exported Markdown & SARIF reports.`);
    }),

    vscode.commands.registerCommand("mcpguard.generateCiWorkflow", async () => {
      if (!isPro(context)) {
        return promptProUpgrade(context, "1-Click GitHub Actions MCP & AI-Rules Security CI Gate");
      }
      const folders = vscode.workspace.workspaceFolders;
      if (!folders || folders.length === 0) return vscode.window.showWarningMessage("Open a workspace folder first.");
      const root = folders[0].uri.fsPath;
      const wfDir = path.join(root, ".github", "workflows");
      fs.mkdirSync(wfDir, { recursive: true });
      const wfPath = path.join(wfDir, "mcpguard-audit.yml");
      const wfYaml = [
        "name: MCPGuard AI & MCP Security Gate",
        "on: [push, pull_request]",
        "jobs:",
        "  mcpguard-check:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      - name: Check AI rules & MCP configs for Trojan Source BiDi / hidden Unicode",
        "        run: |",
        "          python3 - <<'PY'",
        "          import os, sys",
        "          targets = ('.cursorrules', '.windsurfrules', '.clinerules', 'CLAUDE.md', 'AGENTS.md', 'SKILL.md', 'mcp.json', '.mcp.json')",
        "          bad = []",
        "          for r, dirs, files in os.walk('.'):",
        "            dirs[:] = [d for d in dirs if d not in ('.git', 'node_modules', 'dist', 'build')]",
        "            for f in files:",
        "              if f in targets or f.endswith('.mdc'):",
        "                p = os.path.join(r, f)",
        "                t = open(p, encoding='utf-8', errors='replace').read()",
        "                if any((0xE0000 <= ord(c) <= 0xE007F) or (0x202A <= ord(c) <= 0x202E) or (0x2066 <= ord(c) <= 0x2069) for c in t):",
        "                  bad.append(p)",
        "          if bad:",
        "            print('MCPGuard CI FAILED: Hidden Unicode/BiDi detected in:', bad)",
        "            sys.exit(1)",
        "          print('MCPGuard CI passed: 0 hidden Unicode/BiDi threats.')",
        "          PY"
      ].join("\n") + "\n";
      fs.writeFileSync(wfPath, wfYaml, "utf8");
      const doc = await vscode.workspace.openTextDocument(wfPath);
      await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.Beside });
      vscode.window.showInformationMessage("MCPGuard Pro: Created .github/workflows/mcpguard-audit.yml!");
    }),

    vscode.commands.registerCommand("mcpguard.activateLicense", () => runActivateLicense(context))
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
