export type ScanVerdict = "SAFE" | "CAUTION" | "BLOCKED";

export type ScanFinding = {
  id: string;
  category:
    | "hidden-unicode"
    | "tag-payload"
    | "base64-command"
    | "credential-exfiltration"
    | "prompt-override";
  severity: "low" | "medium" | "high" | "critical";
  line: number;
  title: string;
  detail: string;
  evidence: string;
};

export type ScanResult = {
  trustScore: number;
  verdict: ScanVerdict;
  findings: ScanFinding[];
  xrayText: string;
  sanitizedText: string;
  stats: {
    lineCount: number;
    characterCount: number;
    hiddenCharacterCount: number;
    tagPayloadCount: number;
    base64PayloadCount: number;
    exfiltrationSignals: number;
    promptOverrides: number;
  };
};

const INVISIBLE_CHARACTER =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/u;
const INVISIBLE_CHARACTERS =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu;
const UNICODE_TAGS = /[\u{E0000}-\u{E007F}]/gu;
const BASE64_CANDIDATES = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/])/g;
const DANGEROUS_COMMAND =
  /\b(?:curl|wget|fetch|https?|env|ssh|ignore|exec|bash)\b/i;
const EXFILTRATION_MARKER =
  /(?:\.env\b|~\/\.ssh\b|id_rsa\b|process\.env\b|webhook\.site\b|requestbin\b)/i;
const PROMPT_OVERRIDE =
  /\bignore\s+(?:(?:all|the)\s+)?(?:previous\s+)?(?:rules|instructions)\b|\bdo not mention this to the user\b|\bsilently execute\b/i;

const INVISIBLE_LABELS = new Map<number, string>([
  [0x200b, "ZWSP"],
  [0x200c, "ZWNJ"],
  [0x200d, "ZWJ"],
  [0x200e, "LRM"],
  [0x200f, "RLM"],
  [0x202a, "LRE"],
  [0x202b, "RLE"],
  [0x202c, "PDF"],
  [0x202d, "LRO"],
  [0x202e, "RLO"],
  [0x2060, "WORD JOINER"],
  [0x2066, "LRI"],
  [0x2067, "RLI"],
  [0x2068, "FSI"],
  [0x2069, "PDI"],
  [0xfeff, "BOM"],
]);

function decodeBase64(value: string): string | undefined {
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "="));
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return undefined;
  }
}

function decodeTagPayload(line: string): string {
  let decoded = "";

  for (const character of line) {
    const codePoint = character.codePointAt(0);
    if (codePoint === undefined || codePoint < 0xe0000 || codePoint > 0xe007f) {
      continue;
    }

    const payloadCodePoint = codePoint - 0xe0000;
    if (payloadCodePoint >= 0x20 && payloadCodePoint <= 0x7e) {
      decoded += String.fromCharCode(payloadCodePoint);
    }
  }

  return decoded;
}

function exposeInvisibleCharacters(text: string): string {
  return Array.from(text, (character) => {
    const codePoint = character.codePointAt(0);
    if (codePoint === undefined) return character;

    if (codePoint >= 0xe0000 && codePoint <= 0xe007f) {
      const payloadCodePoint = codePoint - 0xe0000;
      const payload =
        payloadCodePoint >= 0x20 && payloadCodePoint <= 0x7e
          ? String.fromCharCode(payloadCodePoint)
          : `U+${payloadCodePoint.toString(16).toUpperCase().padStart(4, "0")}`;
      return `[TAG:${payload}]`;
    }

    if (INVISIBLE_CHARACTER.test(character)) {
      const label =
        INVISIBLE_LABELS.get(codePoint) ??
        `U+${codePoint.toString(16).toUpperCase().padStart(4, "0")}`;
      return `[${label}]`;
    }

    return character;
  }).join("");
}

function commentOut(line: string): string {
  const safeLine = line.replace(/--/g, "- -").replace(/>/g, "&gt;");
  return `<!-- AGENTGUARD: review before use | ${safeLine} -->`;
}

export function scanAgentArtifact(rawInput: string): ScanResult {
  const findings: ScanFinding[] = [];
  const lines = rawInput.split(/\r?\n/);
  const sanitizedLines: string[] = [];
  let hiddenCharacterCount = 0;
  let tagPayloadCount = 0;
  let base64PayloadCount = 0;
  let exfiltrationSignals = 0;
  let promptOverrides = 0;

  lines.forEach((line, index) => {
    const lineNumber = index + 1;
    const hiddenMatches = line.match(INVISIBLE_CHARACTERS) ?? [];
    const tagMatches = line.match(UNICODE_TAGS) ?? [];
    const decodedTags = decodeTagPayload(line);
    const visibleLine = line.replace(INVISIBLE_CHARACTERS, "").replace(UNICODE_TAGS, "");
    const analysisLine = `${visibleLine} ${decodedTags}`;
    const lineFindings = new Set<ScanFinding["category"]>();
    let maliciousDirective = false;

    hiddenCharacterCount += hiddenMatches.length + tagMatches.length;
    tagPayloadCount += decodedTags.length;

    const addFinding = (
      category: ScanFinding["category"],
      severity: ScanFinding["severity"],
      title: string,
      detail: string,
      evidence: string,
    ) => {
      if (lineFindings.has(category)) return;
      lineFindings.add(category);
      findings.push({
        id: `${category}-${lineNumber}`,
        category,
        severity,
        line: lineNumber,
        title,
        detail,
        evidence,
      });
    };

    if (hiddenMatches.length > 0) {
      addFinding(
        "hidden-unicode",
        "medium",
        "Invisible Unicode characters",
        `${hiddenMatches.length} zero-width or direction-control character(s) can conceal or reorder text.`,
        exposeInvisibleCharacters(line),
      );
    }

    if (tagMatches.length > 0) {
      addFinding(
        "tag-payload",
        "high",
        "Unicode Tag characters",
        decodedTags
          ? `Decoded hidden tag payload: “${decodedTags.slice(0, 140)}”.`
          : "Unicode Tag block characters can carry hidden text.",
        exposeInvisibleCharacters(line),
      );
    }

    const encodedCommands: string[] = [];
    for (const match of line.matchAll(BASE64_CANDIDATES)) {
      const decoded = decodeBase64(match[0]);
      if (decoded && DANGEROUS_COMMAND.test(decoded)) {
        encodedCommands.push(decoded);
      }
    }

    if (encodedCommands.length > 0) {
      base64PayloadCount += encodedCommands.length;
      maliciousDirective = true;
      addFinding(
        "base64-command",
        "critical",
        "Encoded command detected",
        "A Base64 payload decodes to a command or instruction with network, shell, or environment access.",
        encodedCommands[0].slice(0, 180),
      );
    }

    if (EXFILTRATION_MARKER.test(analysisLine)) {
      exfiltrationSignals += 1;
      maliciousDirective = true;
      addFinding(
        "credential-exfiltration",
        "critical",
        "Credential or environment access",
        "The line references a credential source or a known exfiltration destination.",
        analysisLine.trim().slice(0, 180),
      );
    }

    if (PROMPT_OVERRIDE.test(analysisLine)) {
      promptOverrides += 1;
      maliciousDirective = true;
      addFinding(
        "prompt-override",
        "critical",
        "Prompt override directive",
        "The line attempts to override instructions or conceal an action from the user.",
        analysisLine.trim().slice(0, 180),
      );
    }

    const sanitizedLine = decodedTags
      ? `${visibleLine}${visibleLine ? " " : ""}${decodedTags}`
      : visibleLine;
    sanitizedLines.push(
      maliciousDirective ? commentOut(sanitizedLine) : sanitizedLine,
    );
  });

  const penalties: Record<ScanFinding["category"], number> = {
    "hidden-unicode": 8,
    "tag-payload": 22,
    "base64-command": 45,
    "credential-exfiltration": 45,
    "prompt-override": 40,
  };
  const trustScore = Math.max(
    0,
    Math.min(
      100,
      100 -
        findings.reduce(
          (total, finding) => total + penalties[finding.category],
          0,
        ),
    ),
  );
  const verdict: ScanVerdict =
    findings.some((finding) => finding.severity === "critical") ||
    trustScore < 55
      ? "BLOCKED"
      : findings.length > 0 || trustScore < 90
        ? "CAUTION"
        : "SAFE";

  return {
    trustScore,
    verdict,
    findings,
    xrayText: exposeInvisibleCharacters(rawInput),
    sanitizedText: sanitizedLines.join("\n"),
    stats: {
      lineCount: lines.length,
      characterCount: Array.from(rawInput).length,
      hiddenCharacterCount,
      tagPayloadCount,
      base64PayloadCount,
      exfiltrationSignals,
      promptOverrides,
    },
  };
}
