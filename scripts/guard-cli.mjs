#!/usr/bin/env node

import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";

const invisibleCharacters =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/u;
const unicodeTags = /[\u{E0000}-\u{E007F}]/u;
const base64Candidates =
  /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/])/g;
const suspiciousCommand =
  /\b(?:curl|wget|fetch|https?|env|ssh|ignore|exec|bash)\b/i;
const exfiltrationMarkers =
  /(?:\.env\b|~\/\.ssh\b|id_rsa\b|process\.env\b|webhook\.site\b|requestbin\b)/i;

function decodeBase64(value) {
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "="));
    return new TextDecoder().decode(
      Uint8Array.from(binary, (character) => character.charCodeAt(0)),
    );
  } catch {
    return undefined;
  }
}

function decodeTags(line) {
  let decoded = "";
  for (const character of line) {
    const codePoint = character.codePointAt(0);
    if (codePoint !== undefined && codePoint >= 0xe0020 && codePoint <= 0xe007e) {
      decoded += String.fromCharCode(codePoint - 0xe0000);
    }
  }
  return decoded;
}

function threatsIn(text) {
  const threats = [];
  const lines = text.split(/\r?\n/);

  lines.forEach((line, index) => {
    const decodedTags = decodeTags(line);
    const analysisLine = `${line.replace(unicodeTags, "")} ${decodedTags}`;
    if (invisibleCharacters.test(line)) threats.push(`line ${index + 1}: invisible Unicode`);
    if (unicodeTags.test(line)) threats.push(`line ${index + 1}: Unicode Tag payload`);
    if (exfiltrationMarkers.test(analysisLine)) {
      threats.push(`line ${index + 1}: credential or .env access`);
    }
    for (const match of line.matchAll(base64Candidates)) {
      const decoded = decodeBase64(match[0]);
      if (decoded && suspiciousCommand.test(decoded)) {
        threats.push(`line ${index + 1}: encoded command (${decoded.slice(0, 100)})`);
      }
    }
  });

  return threats;
}

async function collectFiles(target, skippedLinks) {
  const info = await lstat(target);
  if (info.isSymbolicLink()) {
    throw new Error(`Refusing to follow symbolic link: ${target}`);
  }
  if (info.isFile()) return [target];
  if (!info.isDirectory()) throw new Error(`Not a regular file or directory: ${target}`);

  const entries = await readdir(target, { withFileTypes: true });
  const nested = await Promise.all(
    entries.map(async (entry) => {
      const entryPath = path.join(target, entry.name);
      if (entry.isSymbolicLink()) {
        skippedLinks.push(entryPath);
        return [];
      }
      if (entry.isDirectory()) return collectFiles(entryPath, skippedLinks);
      if (entry.isFile()) return [entryPath];
      return [];
    }),
  );

  return nested.flat();
}

async function main() {
  const targets = process.argv.slice(2);
  if (targets.length === 0) targets.push(path.resolve("sample-skills"));

  let blocked = false;
  for (const target of targets) {
    const resolvedTarget = path.resolve(target);
    const skippedLinks = [];
    const files = await collectFiles(resolvedTarget, skippedLinks);

    if (skippedLinks.length > 0) {
      blocked = true;
      console.error(
        `BLOCKED ${resolvedTarget}: scan incomplete; refusing to follow ${skippedLinks.length} symbolic link(s).`,
      );
    }

    for (const file of files) {
      const text = await readFile(file, "utf8");
      const threats = threatsIn(text);
      if (threats.length > 0) {
        blocked = true;
        for (const threat of threats) {
          console.error(`BLOCKED ${file}: ${threat}`);
        }
      } else {
        console.log(`PASS ${file}`);
      }
    }
  }

  if (blocked) process.exitCode = 1;
  else console.log("PASS — no threats detected.");
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : "Unknown scan failure.";
  console.error(`BLOCKED — ${message}`);
  process.exitCode = 1;
});
