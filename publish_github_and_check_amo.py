import json
import os
import re
import subprocess
import urllib.request

PROXY = "http://127.0.0.1:10808"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))

# 1. Read GitHub PAT from ACCOUNT_NOTES.txt (never print token)
with open(r"C:\Users\Administrator\.gemini\antigravity\scratch\ACCOUNT_NOTES.txt", "r", encoding="utf-8") as f:
    notes = f.read()
m = re.search(r"(ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)", notes)
if not m:
    print("No GitHub PAT in ACCOUNT_NOTES.txt; checking git credential / remote of envguard-vsx")
    out = subprocess.check_output(["git", "-C", r"C:\Users\Administrator\.gemini\antigravity\scratch\envguard-vsx", "remote", "-v"], text=True)
    m = re.search(r"(ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)", out)

pat = m.group(1) if m else None
print("GitHub PAT located:", bool(pat))

if pat:
    gh_headers = {
        "Authorization": f"Bearer {pat}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "TableSnapStudioBot/1.0",
        "Content-Type": "application/json",
    }

    def gh_api(method, path, payload=None):
        url = f"https://api.github.com{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=gh_headers, method=method)
        try:
            with opener.open(req, timeout=25) as r:
                return r.status, json.loads(r.read().decode("utf-8", errors="replace") or "{}")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", errors="replace")

    # Create repo mcpguard-vsx
    st, resp = gh_api("POST", "/user/repos", {
        "name": "mcpguard-vsx",
        "description": "100% local real-time security linter for mcp.json, .cursorrules, CLAUDE.md, AGENTS.md & SKILL.md — blocks prompt injection, Trojan Source Unicode & hardcoded MCP secrets.",
        "homepage": "https://tablesnappro.xyz/mcpguard.html",
        "private": False
    })
    print("Create repo status:", st)

    # Set topics
    st_t, _ = gh_api("PUT", "/repos/dingrui19961202-web/mcpguard-vsx/topics", {
        "names": ["mcp", "cursorrules", "ai-security", "prompt-injection", "vscode-extension", "open-vsx", "cursor", "windsurf"]
    })
    print("Set topics status:", st_t)

    # Git push via proxy
    repo_dir = r"C:\Users\Administrator\.gemini\antigravity\scratch\mcpguard-vsx"
    remote_url = f"https://dingrui19961202-web:{pat}@github.com/dingrui19961202-web/mcpguard-vsx.git"
    subprocess.run(["git", "-C", repo_dir, "remote", "remove", "origin"], stderr=subprocess.DEVNULL)
    subprocess.run(["git", "-C", repo_dir, "remote", "add", "origin", "https://github.com/dingrui19961202-web/mcpguard-vsx.git"], check=True)
    push_res = subprocess.run(
        ["git", "-C", repo_dir, "-c", f"http.proxy={PROXY}", "-c", f"https.proxy={PROXY}", "push", remote_url, "main:main"],
        capture_output=True, text=True
    )
    print("Git push rc:", push_res.returncode, push_res.stderr[:250].replace(pat, "***"))

    # Create GitHub Release v1.0.0 & upload VSIX
    st_r, rel = gh_api("POST", "/repos/dingrui19961202-web/mcpguard-vsx/releases", {
        "tag_name": "v1.0.0",
        "name": "MCPGuard VSX v1.0.0",
        "body": "Initial release of **MCPGuard** — 100% local AI Agent, MCP & `.cursorrules` security scanner.\n\n- Live on Open VSX: https://open-vsx.org/extension/tablesnap-studio/mcpguard-ai-security\n- Landing page: https://tablesnappro.xyz/mcpguard.html",
        "draft": False,
        "prerelease": False
    })
    print("Create release status:", st_r)
    if st_r in (200, 201) and isinstance(rel, dict) and rel.get("upload_url"):
        up_url = rel["upload_url"].split("{")[0] + "?name=mcpguard-ai-security-1.0.0.vsix"
        with open(os.path.join(repo_dir, "dist", "mcpguard-ai-security-1.0.0.vsix"), "rb") as vf:
            vbytes = vf.read()
        up_req = urllib.request.Request(up_url, data=vbytes, headers={
            "Authorization": f"Bearer {pat}",
            "Content-Type": "application/octet-stream",
            "User-Agent": "TableSnapStudioBot/1.0"
        }, method="POST")
        with opener.open(up_req, timeout=30) as ur:
            print("Upload VSIX asset status:", ur.status)

# 2. Check Mozilla AMO public API for our extensions!
print("\n=== CHECK FIREFOX AMO PUBLIC API ===")
for slug in ["tablesnap-pro", "siteaudit-snap-pro", "tablesnap", "siteaudit-snap"]:
    try:
        req = urllib.request.Request(f"https://addons.mozilla.org/api/v5/addons/addon/{slug}/", headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=15) as r:
            d = json.loads(r.read().decode("utf-8", errors="replace"))
            print(f"  AMO {slug}: status={d.get('status')} | users={d.get('average_daily_users')} | ver={d.get('current_version',{}).get('version')}")
    except urllib.error.HTTPError as e:
        print(f"  AMO {slug}: HTTP {e.code}")
    except Exception as e:
        print(f"  AMO {slug}: {e}")
