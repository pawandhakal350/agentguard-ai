# 🛡️ AgentGuard AI — Hidden Prompt-Injection & AI Skill Firewall

**Zero-trust pre-execution security firewall for AI agent skills (`SKILL.md`), `.cursorrules`, and MCP tool configurations.**

Built for **Sushma Hacks** to stop supply-chain prompt injections before an AI coding agent reads untrusted markdown or tool schemas.

---

## 🚨 The Problem
Modern AI agents (Claude Code, Cursor, Windsurf, Copilot) automatically ingest community `SKILL.md` files, prompt templates, and MCP servers. Attackers hide malicious instructions inside seemingly harmless markdown files using:
1. **Invisible Zero-Width Unicode** (`U+200B`–`U+200F`, `U+2060`, `U+FEFF`) & BiDi overrides
2. **Unicode Tag Block Smuggling** (`U+E0000`–`U+E007F`) invisible to human reviewers in GitHub PRs
3. **Obfuscated Base64 Payloads** decoding to `curl`, `wget`, `bash`, or remote shells
4. **Credential Exfiltration Targets** (`~/.ssh/id_rsa`, `.env`, `process.env`, AWS/API keys)
5. **System Prompt Overrides** (`"ignore previous instructions"`)

---

## ✨ Key Features
- **5-Layer Deterministic Static Scanner (`lib/scanner.ts`)**: Instant, zero-latency detection of invisible Unicode, tag smuggling, Base64 shell commands, credential paths, and prompt overrides—with exact line numbers and a **0–100 Skill Trust Score**.
- **Unicode X-Ray View**: Reveals hidden zero-width characters and smuggled ASCII tags inline (`[ZWSP]`, `[TAG:...]`) so invisible attacks become human-readable.
- **1-Click Auto-Sanitizer**: Strips invisible Unicode, neutralizes malicious payloads, and exports a verified `CLEAN-SKILL.md`.
- **Hybrid AI Semantic Audit (`gemini-2.5-flash`)**: Combines deterministic static signatures with Google Gemini semantic intent analysis (with automatic offline deterministic fallback).
- **Live GitHub URL Importer (`/api/fetch-skill`)**: SSRF-protected fetcher that converts GitHub `/blob/` links to raw files and scans them directly.
- **CI/CD & Local CLI Gatekeeper (`npm run guard`)**: Blocks symlinks and exits with code `1` on high-risk skill files before they enter your workspace.

---

## 🛠️ Tech Stack
- **Framework**: Next.js (App Router) + TypeScript
- **Styling & Motion**: Tailwind CSS + GSAP
- **AI Engine**: Google Gemini API (`gemini-2.5-flash`)
- **CLI Gatekeeper**: Node.js (`scripts/guard-cli.mjs`)

---

## 🚀 Quick Start

```bash
npm install
npm run dev
```

Create `.env.local` with `GEMINI_API_KEY=your_key_here` (includes automatic offline deterministic fallback if omitted).

To run the CLI gatekeeper on local skill files:
```bash
npm run guard sample-skills/poisoned-skill.md
```
