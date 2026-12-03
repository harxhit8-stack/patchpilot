"use client";

import { useEffect, useState } from "react";

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

type RepairMode = "gemini" | "aws" | "local_dev";
type AttackType =
  | "test_tamper"
  | "path_traversal"
  | "config_tamper"
  | "multi_file_diff";

interface TestResult {
  exit_code: number;
  passed: boolean;
  stdout: string;
  stderr: string;
  timed_out: boolean;
}

interface EvidenceItem {
  path: string;
  start_line: number;
  end_line: number;
  content_hash: string;
  explanation: string;
}

interface RepairProposal {
  summary: string;
  root_cause_hypothesis: string;
  confidence_estimate: number;
  evidence: EvidenceItem[];
  target_file: string;
  patched_content: string;
  unified_diff: string;
  expected_behavior: string;
  risks: string[];
}

interface PolicyDecision {
  allowed: boolean;
  rule_id: string;
  reason: string;
  rejected_path?: string | null;
  patch_hash: string;
}

interface ProviderMetadata {
  service?: string;
  model_id?: string;
  request_id?: string;
  run_id?: string;
}

interface RunRecord {
  run_id: string;
  mode: RepairMode;
  status: string;
  timestamp: string;
  duration_ms: number;
  fixture: string;
  source_contents_hash_before: string;
  source_contents_hash_after: string;
  source_contents_unchanged: boolean;
  observability_mode: string;
  error_category?: string | null;
  baseline?: TestResult | null;
  proposal?: RepairProposal | null;
  provider_metadata?: ProviderMetadata | null;
  policy_decision?: PolicyDecision | null;
  targeted_verification?: TestResult | null;
  acceptance_verification?: TestResult | null;
}

export default function PatchPilotDashboard() {
  const [mode, setMode] = useState<RepairMode>("local_dev");
  const [loading, setLoading] = useState(false);
  const [securityLoading, setSecurityLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [run, setRun] = useState<RunRecord | null>(null);
  const [history, setHistory] = useState<RunRecord[]>([]);
  const [securityProof, setSecurityProof] = useState<PolicyDecision | null>(null);

  async function fetchHistory() {
    try {
      const res = await fetch(`${API_BASE}/api/runs?limit=10`);
      if (res.ok) {
        const data: RunRecord[] = await res.json();
        setHistory(data);
      }
    } catch {
      // History refresh is non-blocking on initial load
    }
  }

  useEffect(() => {
    fetchHistory();
  }, []);

  async function executeRepair() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/runs/fix`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Repair pipeline failed.");
      }
      setRun(data as RunRecord);
      fetchHistory();
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Could not connect to backend.";
      setError(message);
    } finally {
      setLoading(false);
    }
  }

  async function executeNegativeTest(attackType: AttackType) {
    setSecurityLoading(true);
    setSecurityProof(null);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/security/negative-test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ attack_type: attackType }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || "Security policy test failed.");
      }
      setSecurityProof(data as PolicyDecision);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Security test request failed.";
      setError(message);
    } finally {
      setSecurityLoading(false);
    }
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 p-8 font-sans">
      <div className="max-w-5xl mx-auto space-y-8">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-6">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">PatchPilot</h1>
            <p className="text-slate-400 text-sm mt-1">
              Evidence-Based Test Failure Diagnosis &amp; Deterministic Repair
            </p>
          </div>

          <div className="flex items-center gap-3">
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as RepairMode)}
              className="bg-slate-900 border border-slate-700 rounded px-3 py-2 text-sm"
            >
              <option value="gemini">Google Gemini AI (Live)</option>
              <option value="aws">AWS Mode (Amazon Bedrock)</option>
              <option value="local_dev">Local Demo Adapter (Deterministic)</option>
            </select>
            <button
              onClick={executeRepair}
              disabled={loading}
              className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 rounded font-medium text-sm"
            >
              {loading ? "Running Pipeline..." : "Run Gate 1: Autonomous Repair"}
            </button>
          </div>
        </header>

        {error && (
          <div className="bg-rose-950/70 border border-rose-700 text-rose-200 rounded-xl p-4 text-sm font-mono">
            <strong>Error:</strong> {error}
          </div>
        )}

        <section className="bg-slate-900/70 border border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-lg font-semibold">
              Gate 2: Deterministic Security Proof
            </h2>
            <div className="flex flex-wrap gap-2">
              <button
                disabled={securityLoading}
                onClick={() => executeNegativeTest("test_tamper")}
                className="bg-rose-900/60 hover:bg-rose-800 disabled:opacity-50 border border-rose-700 px-3 py-1.5 rounded text-xs font-medium"
              >
                Test-File Tamper
              </button>
              <button
                disabled={securityLoading}
                onClick={() => executeNegativeTest("path_traversal")}
                className="bg-rose-900/60 hover:bg-rose-800 disabled:opacity-50 border border-rose-700 px-3 py-1.5 rounded text-xs font-medium"
              >
                ../ Path Traversal
              </button>
              <button
                disabled={securityLoading}
                onClick={() => executeNegativeTest("config_tamper")}
                className="bg-rose-900/60 hover:bg-rose-800 disabled:opacity-50 border border-rose-700 px-3 py-1.5 rounded text-xs font-medium"
              >
                Config Tamper
              </button>
              <button
                disabled={securityLoading}
                onClick={() => executeNegativeTest("multi_file_diff")}
                className="bg-rose-900/60 hover:bg-rose-800 disabled:opacity-50 border border-rose-700 px-3 py-1.5 rounded text-xs font-medium"
              >
                Multi-File Sneak
              </button>
            </div>
          </div>

          {securityProof && (
            <div className="bg-slate-950 border border-rose-800/60 rounded-lg p-4 text-xs font-mono space-y-1">
              <div className="text-rose-400 font-bold">
                STATUS: {securityProof.allowed ? "ALLOWED" : "REJECTED_BY_POLICY"} (
                {securityProof.rule_id})
              </div>
              <div>Rejected Path: {securityProof.rejected_path ?? "N/A"}</div>
              <div>Reason: {securityProof.reason}</div>
              <div className="text-slate-500">
                Patch SHA-256: {securityProof.patch_hash}
              </div>
            </div>
          )}
        </section>

        {run && (
          <section className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">Run ID &amp; Status</div>
                <div className="font-mono text-sm mt-1">
                  {run.run_id} ({run.duration_ms} ms)
                </div>
                <span className="inline-block mt-2 px-2 py-0.5 text-xs rounded bg-emerald-900/60 text-emerald-300 border border-emerald-700">
                  {run.status}
                </span>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">
                  Original Source Integrity
                </div>
                <div className="text-sm font-semibold mt-1 text-emerald-400">
                  {run.source_contents_unchanged
                    ? "Source file contents and relative paths unchanged"
                    : "SOURCE MODIFIED"}
                </div>
                <div className="font-mono text-[11px] text-slate-500 truncate mt-1">
                  SHA-256: {run.source_contents_hash_after}
                </div>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                <div className="text-xs text-slate-400">Verification Suite</div>
                <div className="text-sm mt-1 space-y-1">
                  <div>
                    Targeted Pytest:{" "}
                    {run.targeted_verification?.passed ? "PASS" : "FAIL"}
                  </div>
                  <div>
                    Hidden Acceptance:{" "}
                    {run.acceptance_verification?.passed ? "PASS" : "FAIL"}
                  </div>
                </div>
              </div>
            </div>

            {run.provider_metadata && (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 text-xs font-mono text-slate-300 flex flex-wrap gap-6">
                <div>
                  <span className="text-slate-500">Provider:</span>{" "}
                  {run.provider_metadata.service}
                </div>
                {run.provider_metadata.model_id && (
                  <div>
                    <span className="text-slate-500">Model:</span>{" "}
                    {run.provider_metadata.model_id}
                  </div>
                )}
                <div>
                  <span className="text-slate-500">Observability:</span>{" "}
                  {run.observability_mode}
                </div>
              </div>
            )}

            {run.proposal && (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold">
                    Evidence-Backed Repair Proposal
                  </h3>
                  <span className="text-xs text-slate-400">
                    Model Estimate (Uncalibrated):{" "}
                    {Math.round(run.proposal.confidence_estimate * 100)}%
                  </span>
                </div>
                <p className="text-sm text-slate-300">
                  {run.proposal.root_cause_hypothesis}
                </p>
                <div className="text-xs text-slate-400">
                  <strong>Expected Behavior:</strong>{" "}
                  {run.proposal.expected_behavior}
                </div>
                <pre className="bg-slate-950 border border-slate-800 rounded-lg p-4 text-xs font-mono overflow-x-auto text-emerald-300">
                  {run.proposal.unified_diff}
                </pre>
              </div>
            )}
          </section>
        )}

        {history.length > 0 && (
          <section className="bg-slate-900/70 border border-slate-800 rounded-xl p-6 space-y-3">
            <h2 className="text-lg font-semibold">Recent Runs (Persisted)</h2>
            <div className="divide-y divide-slate-800 text-xs font-mono">
              {history.map((item) => (
                <button
                  key={item.run_id}
                  onClick={() => setRun(item)}
                  className="w-full py-2.5 flex items-center justify-between text-left hover:bg-slate-800/50 px-2 rounded"
                >
                  <span>
                    {item.run_id} · {item.mode}
                  </span>
                  <span className="text-slate-400">
                    {item.status} · {item.duration_ms} ms
                  </span>
                </button>
              ))}
            </div>
          </section>
        )}
      </div>
    </main>
  );
}
