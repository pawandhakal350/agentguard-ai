# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

AI/agent developers and security teams reviewing agent skills and MCP configuration before use.

## Product Purpose

AgentGuard AI statically scans agent artifacts for hidden prompt injections, encoded commands, and credential-exfiltration indicators so reviewers can assess and sanitize them before use.

## Positioning

A deterministic local scanner exposes hidden Unicode and suspicious payloads, with an optional Gemini explanation and a safe offline verdict.

## Capabilities and Constraints

The web studio supports live artifact scanning, demo presets, GitHub raw-file import, file upload, findings, Unicode X-ray output, sanitized downloads, and an opt-in Gemini explanation. A Node CLI gates local files and directories. Remote imports accept public HTTPS destinations only.

## Brand Commitments

The product name is AgentGuard AI. The interface follows the user-requested warm, light, Oslo-inspired visual direction and specified alabaster, white, hairline, amber, emerald, and near-black palette.

## Evidence on Hand

The initial UI uses explicitly labeled demonstration presets. No customer, benchmark, or production security certification evidence was provided.

## Product Principles

- Treat scanned artifacts as untrusted data.
- Make deterministic findings inspectable and reproducible.
- Keep suspicious content visible while providing a safe-to-review copy.
- Keep model assistance optional and degrade to an honest offline verdict.
