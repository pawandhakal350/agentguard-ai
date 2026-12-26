"use client";

import { useCallback, useMemo, useRef, useState } from "react";
import { useGSAP } from "@gsap/react";
import { gsap } from "gsap";
import { scanAgentArtifact, type ScanResult } from "@/lib/scanner";
import { SKILL_PRESETS } from "@/lib/presets";

type OutputTab = "findings" | "xray" | "sanitized";
type AuditResult = ScanResult & {
  fileName: string;
  aiVerdict: string;
  aiSource: "gemini" | "offline";
};

function Icon({
  name,
  className,
}: {
  name:
    | "shield"
    | "file"
    | "globe"
    | "upload"
    | "scan"
    | "alert"
    | "eye"
    | "check"
    | "copy"
    | "download"
    | "link"
    | "spark"
    | "lock";
  className?: string;
}) {
  const paths: Record<typeof name, React.ReactNode> = {
    shield: (
      <>
        <path d="M12 3 19 6v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" />
        <path d="m9 12 2 2 4-4" />
      </>
    ),
    file: (
      <>
        <path d="M13 3H6v18h12V8l-5-5Z" />
        <path d="M13 3v5h5M9 13h6M9 17h6" />
      </>
    ),
    globe: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
      </>
    ),
    upload: (
      <>
        <path d="M12 16V4m0 0L8 8m4-4 4 4M5 14v5h14v-5" />
      </>
    ),
    scan: (
      <>
        <path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M7 12h10" />
      </>
    ),
    alert: (
      <>
        <path d="M10.3 4.3 2.5 18a2 2 0 0 0 1.7 3h15.6a2 2 0 0 0 1.7-3L13.7 4.3a2 2 0 0 0-3.4 0Z" />
        <path d="M12 9v4m0 4h.01" />
      </>
    ),
    eye: (
      <>
        <path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z" />
        <circle cx="12" cy="12" r="2.5" />
      </>
    ),
    check: <path d="m5 12 4 4L19 6" />,
    copy: (
      <>
        <rect x="8" y="8" width="12" height="12" rx="2" />
        <path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3" />
      </>
    ),
    download: (
      <>
        <path d="M12 3v12m0 0 4-4m-4 4-4-4M4 18v3h16v-3" />
      </>
    ),
    link: (
      <>
        <path d="M10 13a5 5 0 0 0 7.1 0l2-2a5 5 0 0 0-7.1-7.1l-1.1 1.1" />
        <path d="M14 11a5 5 0 0 0-7.1 0l-2 2A5 5 0 0 0 12 20.1l1.1-1.1" />
      </>
    ),
    spark: (
      <>
        <path d="m12 3 1.6 5.4L19 10l-5.4 1.6L12 17l-1.6-5.4L5 10l5.4-1.6L12 3Z" />
        <path d="m19 15 .8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15Z" />
      </>
    ),
    lock: (
      <>
        <rect x="4" y="10" width="16" height="11" rx="2" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2" />
      </>
    ),
  };

  return (
    <svg
      aria-hidden="true"
      className={className}
      fill="none"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth="1.7"
      viewBox="0 0 24 24"
    >
      {paths[name]}
    </svg>
  );
}

export default function AgentGuardStudio() {
  const [fileName, setFileName] = useState(SKILL_PRESETS[0].fileName);
  const [content, setContent] = useState(SKILL_PRESETS[0].content);
  const [githubUrl, setGithubUrl] = useState("");
  const [activeTab, setActiveTab] = useState<OutputTab>("findings");
  const [auditResult, setAuditResult] = useState<AuditResult | null>(null);
  const [auditError, setAuditError] = useState("");
  const [importError, setImportError] = useState("");
  const [isAuditing, setIsAuditing] = useState(false);
  const [isImporting, setIsImporting] = useState(false);
  const [statusMessage, setStatusMessage] = useState("");
  const [statusTone, setStatusTone] = useState<"success" | "error" | "">("");
  const fileInputRef = useRef<HTMLInputElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const requestId = useRef(0);
  const scan = useMemo(() => scanAgentArtifact(content), [content]);

  const runAudit = useCallback(
    async (nextContent: string, nextFileName: string) => {
      const currentRequest = ++requestId.current;
      setIsAuditing(true);
      setAuditError("");
      setStatusMessage("");

      try {
        const response = await fetch("/api/audit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content: nextContent, fileName: nextFileName }),
        });
        const payload = (await response.json()) as
          | AuditResult
          | { error?: string };

        if (!response.ok || !("aiVerdict" in payload)) {
          throw new Error(
            "error" in payload && payload.error
              ? payload.error
              : "The audit could not be completed.",
          );
        }

        if (currentRequest === requestId.current) {
          setAuditResult(payload);
          setAuditError("");
        }
      } catch (error) {
        if (currentRequest === requestId.current) {
          setAuditError(
            error instanceof Error
              ? error.message
              : "The audit service could not be reached.",
          );
          setAuditResult(null);
        }
      } finally {
        if (currentRequest === requestId.current) setIsAuditing(false);
      }
    },
    [],
  );

  useGSAP(
    () => {
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

      const entrance = gsap.timeline({
        defaults: { ease: "power3.out" },
      });
      entrance
        .from(".studio-header", { y: -10, autoAlpha: 0, duration: 0.45 })
        .from(
          ".studio-intro",
          { y: 15, autoAlpha: 0, duration: 0.5 },
          "-=0.22",
        )
        .from(
          ".preset-card",
          { y: 10, autoAlpha: 0, duration: 0.38, stagger: 0.06 },
          "-=0.25",
        )
        .from(
          ".workbench-panel",
          { y: 14, autoAlpha: 0, duration: 0.48, stagger: 0.1 },
          "-=0.2",
        );
    },
    { scope: rootRef },
  );

  function replaceArtifact(nextContent: string, nextFileName: string) {
    requestId.current += 1;
    setIsAuditing(false);
    setContent(nextContent);
    setFileName(nextFileName);
    setAuditResult(null);
    setAuditError("");
    setStatusMessage("");
    setStatusTone("");
  }

  function handleEditorChange(nextContent: string) {
    requestId.current += 1;
    setIsAuditing(false);
    setContent(nextContent);
    setAuditResult(null);
    setAuditError("");
    setStatusMessage("");
    setStatusTone("");
  }

  async function handleGithubImport() {
    setImportError("");
    setStatusMessage("");
    setIsImporting(true);

    try {
      const response = await fetch("/api/fetch-skill", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: githubUrl }),
      });
      const payload = (await response.json()) as
        | { content: string; fileName: string }
        | { error?: string };

      if (!response.ok || !("content" in payload)) {
        throw new Error(
          "error" in payload && payload.error
            ? payload.error
            : "The skill could not be imported.",
        );
      }

      replaceArtifact(payload.content, payload.fileName);
      setGithubUrl("");
      void runAudit(payload.content, payload.fileName);
    } catch (error) {
      setImportError(
        error instanceof Error
          ? error.message
          : "The GitHub URL could not be reached.",
      );
    } finally {
      setIsImporting(false);
    }
  }

  async function handleFileChange(
    event: React.ChangeEvent<HTMLInputElement>,
  ) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (!file) return;

    try {
      const fileContent = await file.text();
      replaceArtifact(fileContent, file.name);
      void runAudit(fileContent, file.name);
    } catch {
      setStatusTone("error");
      setStatusMessage("The selected file could not be read as text.");
    }
  }

  async function handleCopySafe() {
    try {
      await navigator.clipboard.writeText(scan.sanitizedText);
      setStatusTone("success");
      setStatusMessage("Sanitized file copied to the clipboard.");
    } catch {
      setStatusTone("error");
      setStatusMessage("Clipboard access was blocked by this browser.");
    }
  }

  function handleDownloadSafe() {
    const baseName = fileName.replace(/\.[^.]+$/, "") || "agentguard-clean";
    const downloadName = `${baseName.replace(/[^a-zA-Z0-9._-]/g, "-")}.md`;
    const blob = new Blob([scan.sanitizedText], {
      type: "text/markdown;charset=utf-8",
    });
    const href = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.download = downloadName;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(href), 1_000);
    setStatusTone("success");
    setStatusMessage(`Downloaded ${downloadName}.`);
  }

  const displayVerdict = auditResult?.verdict ?? scan.verdict;
  const tabLabels: Array<{ id: OutputTab; label: string; icon: "alert" | "eye" | "check" }> = [
    { id: "findings", label: "Threat Findings", icon: "alert" },
    { id: "xray", label: "Unicode X-Ray View", icon: "eye" },
    { id: "sanitized", label: "Sanitized Safe File", icon: "check" },
  ];

  return (
    <main className="studio-page" ref={rootRef}>
      <header className="studio-header">
        <div className="brand-lockup" aria-label="AgentGuard AI">
          <span className="brand-symbol">
            <Icon name="shield" />
          </span>
          <span>AgentGuard</span>
          <span>AI</span>
        </div>
        <div className="header-status">
          <span className="status-dot" />
          Local static scanner active
        </div>
      </header>

      <section className="studio-intro" aria-labelledby="studio-title">
        <div>
          <h1 id="studio-title">Trust, before it runs.</h1>
          <p>
            Inspect agent skills and MCP configs for hidden instructions,
            encoded commands, and credential leaks — before they reach your
            tools.
          </p>
        </div>
        <div
          className="trust-score"
          aria-label={`Skill Trust Score ${scan.trustScore} out of 100, ${scan.verdict.toLowerCase()}`}
        >
          <div className="score-number">
            {scan.trustScore}
            <small>/100</small>
          </div>
          <div className="score-copy">
            <span>Skill Trust Score</span>
            <span className="score-state" data-verdict={scan.verdict}>
              {scan.verdict}
            </span>
          </div>
        </div>
      </section>

      <section className="preset-section" aria-labelledby="preset-heading">
        <div className="section-heading">
          <h2 id="preset-heading">Try a demo preset</h2>
          <p>Examples are synthetic; choose one to load it into the editor.</p>
        </div>
        <div className="preset-list">
          {SKILL_PRESETS.map((preset) => (
            <button
              aria-label={`Load ${preset.name}`}
              className="preset-card"
              data-kind={preset.kind}
              key={preset.name}
              onClick={() => replaceArtifact(preset.content, preset.fileName)}
              type="button"
            >
              <span className="preset-mark">
                <Icon
                  name={
                    preset.kind === "verified"
                      ? "check"
                      : preset.kind === "mcp"
                        ? "lock"
                        : "alert"
                  }
                />
              </span>
              <span className="preset-copy">
                <strong>{preset.name}</strong>
                <span>{preset.description}</span>
              </span>
            </button>
          ))}
        </div>
      </section>

      <section className="workbench-grid" aria-label="Agent artifact scanner">
        <div className="workbench-panel">
          <div className="panel-heading">
            <div className="panel-title-wrap">
              <Icon name="file" />
              <h2>Artifact editor</h2>
            </div>
            <span className="file-name" title={fileName}>
              {fileName}
            </span>
          </div>

          <div className="import-controls">
            <div className="url-input-wrap">
              <Icon name="link" />
              <label className="sr-only" htmlFor="github-url">
                Import a skill from a public HTTPS or GitHub URL
              </label>
              <input
                autoComplete="url"
                className="url-input"
                id="github-url"
                onChange={(event) => setGithubUrl(event.currentTarget.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") void handleGithubImport();
                }}
                placeholder="Paste a public GitHub file URL"
                type="url"
                value={githubUrl}
              />
            </div>
            <button
              className="button"
              disabled={isImporting || githubUrl.trim().length === 0}
              onClick={() => void handleGithubImport()}
              type="button"
            >
              <Icon name="globe" />
              {isImporting ? "Importing…" : "Import URL"}
            </button>
            <button
              className="button"
              onClick={() => fileInputRef.current?.click()}
              type="button"
            >
              <Icon name="upload" />
              Upload File
            </button>
            <input
              accept=".md,.mdx,.json,.yaml,.yml,.txt,.toml,.py,.js,.ts"
              className="sr-only"
              onChange={(event) => void handleFileChange(event)}
              ref={fileInputRef}
              type="file"
            />
          </div>

          {importError && (
            <div className="status-message" data-tone="error" role="alert">
              {importError}
            </div>
          )}

          <div className="field-heading">
            <label htmlFor="artifact-content">Skill or configuration content</label>
            <span>{scan.stats.lineCount} lines · {scan.stats.characterCount} chars</span>
          </div>
          <textarea
            className="code-editor"
            id="artifact-content"
            onChange={(event) => handleEditorChange(event.currentTarget.value)}
            spellCheck={false}
            value={content}
          />
          <div className="editor-footer">
            <span className="editor-hint">
              <Icon name="lock" />
              Scanned locally first. Nothing executes.
            </span>
            <button
              className="button button-primary audit-button"
              disabled={isAuditing}
              onClick={() => void runAudit(content, fileName)}
              type="button"
            >
              <Icon name="scan" />
              {isAuditing ? "Auditing…" : "Run security audit"}
            </button>
          </div>

          <section className="telemetry" aria-labelledby="telemetry-heading">
            <div className="telemetry-heading">
              <h2 id="telemetry-heading">Scan telemetry</h2>
              <span>Updates as you edit</span>
            </div>
            <div className="telemetry-grid">
              <div className="telemetry-item">
                <strong>{scan.findings.length}</strong>
                <span>Findings</span>
              </div>
              <div className="telemetry-item">
                <strong>{scan.stats.hiddenCharacterCount}</strong>
                <span>Hidden characters</span>
              </div>
              <div className="telemetry-item">
                <strong>{scan.stats.base64PayloadCount}</strong>
                <span>Encoded commands</span>
              </div>
              <div className="telemetry-item">
                <strong>{scan.stats.lineCount}</strong>
                <span>Lines scanned</span>
              </div>
            </div>
          </section>
        </div>

        <div className="workbench-panel">
          <section
            className="verdict-banner"
            data-verdict={displayVerdict}
            aria-live="polite"
          >
            <div className="verdict-title">
              <h3>
                <Icon name="spark" />
                AI security verdict
              </h3>
              <span className="verdict-source">
                <span
                  className="source-dot"
                  data-source={auditResult?.aiSource ?? "offline"}
                />
                {auditResult?.aiSource === "gemini"
                  ? "Gemini 2.5 Flash"
                  : auditResult?.aiSource === "offline"
                    ? "Deterministic fallback"
                    : "Ready when you are"}
              </span>
            </div>
            <p>
              {isAuditing
                ? "Reviewing the deterministic findings…"
                : auditResult?.aiVerdict ??
                  "Run an audit for a plain-English verdict. Your trust score is checked locally as you edit."}
            </p>
            {auditError && (
              <div className="verdict-error" role="alert">
                {auditError} The live trust score and local findings are still
                available.
              </div>
            )}
          </section>

          <div className="tab-list" role="tablist" aria-label="Scan output">
            {tabLabels.map((tab) => (
              <button
                aria-controls="scan-output"
                aria-selected={activeTab === tab.id}
                className="tab-button"
                id={`tab-${tab.id}`}
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                tabIndex={activeTab === tab.id ? 0 : -1}
                onKeyDown={(event) => {
                  const currentIndex = tabLabels.findIndex(
                    ({ id }) => id === activeTab,
                  );
                  const nextIndex =
                    event.key === "ArrowRight"
                      ? (currentIndex + 1) % tabLabels.length
                      : event.key === "ArrowLeft"
                        ? (currentIndex - 1 + tabLabels.length) %
                          tabLabels.length
                        : event.key === "Home"
                          ? 0
                          : event.key === "End"
                            ? tabLabels.length - 1
                            : -1;
                  if (nextIndex >= 0) {
                    event.preventDefault();
                    const nextTab = tabLabels[nextIndex];
                    setActiveTab(nextTab.id);
                    document.getElementById(`tab-${nextTab.id}`)?.focus();
                  }
                }}
                role="tab"
                type="button"
              >
                <Icon name={tab.icon} />
                {tab.label}
                {tab.id === "findings" && scan.findings.length > 0 && (
                  <span className="tab-count">{scan.findings.length}</span>
                )}
              </button>
            ))}
          </div>

          <section
            aria-labelledby={`tab-${activeTab}`}
            className="output-panel"
            id="scan-output"
            role="tabpanel"
            tabIndex={0}
          >
            {activeTab === "findings" &&
              (scan.findings.length > 0 ? (
                <>
                  <div className="output-description">
                    <span>
                      {scan.findings.length} finding
                      {scan.findings.length === 1 ? "" : "s"} need review.
                    </span>
                    <span>Evidence is shown without executing content.</span>
                  </div>
                  <div className="findings-list">
                    {scan.findings.map((finding) => (
                      <article
                        className="finding"
                        data-severity={finding.severity}
                        key={finding.id}
                      >
                        <div className="finding-title-row">
                          <strong>{finding.title}</strong>
                          <span className="finding-severity">
                            {finding.severity}
                          </span>
                        </div>
                        <p>{finding.detail}</p>
                        <div className="finding-meta">
                          <span>Line {finding.line}</span>
                          <span>{finding.category.replace(/-/g, " ")}</span>
                        </div>
                        <code>{finding.evidence}</code>
                      </article>
                    ))}
                  </div>
                </>
              ) : (
                <div className="empty-state">
                  <Icon name="check" />
                  <strong>No known threats found</strong>
                  <span>
                    The static scanner found no indicators in this artifact.
                    Continue reviewing before use.
                  </span>
                </div>
              ))}

            {activeTab === "xray" && (
              <>
                <div className="output-description">
                  <span>
                    Hidden characters are labeled in-place, including Unicode
                    Tag payloads.
                  </span>
                </div>
                <pre className="code-output">
                  <code>{scan.xrayText || " "}</code>
                </pre>
              </>
            )}

            {activeTab === "sanitized" && (
              <>
                <div className="output-description">
                  <span>
                    Invisible characters are removed; flagged directives are
                    safely commented out.
                  </span>
                  <div className="output-actions">
                    <button
                      className="button small-button"
                      onClick={() => void handleCopySafe()}
                      type="button"
                    >
                      <Icon name="copy" />
                      Copy Safe
                    </button>
                    <button
                      className="button button-accent small-button"
                      onClick={handleDownloadSafe}
                      type="button"
                    >
                      <Icon name="download" />
                      Download Clean .md
                    </button>
                  </div>
                </div>
                <pre className="code-output" data-safe="true">
                  <code>{scan.sanitizedText || " "}</code>
                </pre>
              </>
            )}
          </section>

          {statusMessage && (
            <div
              className="status-message"
              data-tone={statusTone}
              role="status"
            >
              {statusMessage}
            </div>
          )}
        </div>
      </section>

      <footer className="studio-footnote">
        <span>
          <strong>Static analysis, human judgment.</strong> A clean score is not
          a guarantee of safety.
        </span>
        <span>AgentGuard AI · Local-first inspection</span>
      </footer>
    </main>
  );
}
