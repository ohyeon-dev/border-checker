"use client";

import { useEffect, useId, useState } from "react";

import { buildErrorMessage, fetchJson } from "./workspace-runtime";
import { decisionMeta, type DecisionGrade } from "./workspace-types";

type AuditEntry = {
  seq: number;
  time: string;
  action: string;
  outcome: "success" | "failure" | "denied";
  client_ip: string | null;
  details: Record<string, unknown>;
};

const ACTION_LABELS: Record<string, string> = {
  "auth.login": "로그인",
  "evaluate.run": "평가 실행",
  "report.create": "보고서 생성",
  "cloud_connection.start": "AWS 연결 시작",
  "cloud_connection.complete": "AWS 연결 확인",
  "cloud.s3_check": "S3 버킷 검사",
  "cloud.s3_apply": "S3 권장 설정 적용",
  "cloud.discovery_live": "서버 자격증명으로 조회",
};

const OUTCOME_LABELS: Record<AuditEntry["outcome"], { label: string; className: string }> = {
  success: { label: "성공", className: "text-[var(--color-success)]" },
  failure: { label: "실패", className: "text-[var(--color-warning)]" },
  denied: { label: "거부", className: "text-[var(--color-danger)]" },
};

function decisionLabel(value: unknown) {
  return typeof value === "string" && value in decisionMeta
    ? decisionMeta[value as DecisionGrade].label
    : null;
}

function summarize(entry: AuditEntry): string {
  const details = entry.details;
  const parts: string[] = [];
  if (typeof details.pack_id === "string") {
    parts.push(details.pack_id);
  }
  if (Array.isArray(details.pack_ids)) {
    parts.push(details.pack_ids.join(", "));
  }
  const decision = decisionLabel(details.final_decision);
  if (decision) {
    parts.push(decision);
  }
  if (Array.isArray(details.final_decisions)) {
    parts.push(details.final_decisions.map((item) => decisionLabel(item) ?? "-").join(", "));
  }
  if (typeof details.bucket_name === "string") {
    parts.push(details.bucket_name);
  }
  if (Array.isArray(details.applied_changes) && details.applied_changes.length > 0) {
    parts.push(`변경 ${details.applied_changes.length}건`);
  }
  if (details.reason === "locked") {
    parts.push("로그인 잠김");
  } else if (details.reason === "bad_credentials") {
    parts.push("비밀번호 불일치");
  } else if (details.reason === "not_owner") {
    parts.push("다른 사용자의 자원");
  }
  if (typeof details.status_code === "number" && entry.outcome !== "success") {
    parts.push(`HTTP ${details.status_code}`);
  }
  return parts.join(" · ");
}

// The logged-in user's own recent activity from GET /api/v1/audit-logs.
export function ActivityLogButton() {
  const panelId = useId();
  const [open, setOpen] = useState(false);
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    let cancelled = false;
    fetchJson<AuditEntry[]>("/api/v1/audit-logs?limit=20")
      .then((result) => {
        if (!cancelled) {
          setEntries(result);
          setError(null);
        }
      })
      .catch((fetchError) => {
        if (!cancelled) {
          setError(buildErrorMessage(fetchError));
        }
      });

    function closeOnEscape(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
      }
    }
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      cancelled = true;
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [open]);

  return (
    <div className="relative">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((value) => !value)}
        className="font-medium text-[var(--color-accent)] underline-offset-4 hover:underline"
      >
        내 활동 기록
      </button>
      {open ? (
        <div
          id={panelId}
          role="region"
          aria-label="내 활동 기록"
          className="absolute right-0 z-50 mt-2 w-[min(92vw,30rem)] rounded-lg border border-[var(--color-line)] bg-white p-4 shadow-[0_18px_36px_rgba(15,23,42,0.16)]"
        >
          <p className="text-sm font-semibold text-[var(--color-ink)]">내 활동 기록 (최근 20건)</p>
          <p className="mt-1 text-xs text-[var(--color-muted)]">
            서버 감사 로그에서 내 기록만 보여 줍니다. 비밀번호와 키는 기록하지 않습니다.
          </p>
          {error ? (
            <p className="mt-3 text-sm text-[var(--color-danger)]">{error}</p>
          ) : entries === null ? (
            <p className="mt-3 text-sm text-[var(--color-muted)]">불러오는 중...</p>
          ) : entries.length === 0 ? (
            <p className="mt-3 text-sm text-[var(--color-muted)]">아직 기록이 없습니다.</p>
          ) : (
            <ol className="mt-3 max-h-80 space-y-2 overflow-auto">
              {entries.map((entry) => {
                const outcome = OUTCOME_LABELS[entry.outcome];
                return (
                  <li
                    key={entry.seq}
                    className="rounded-md border border-[var(--color-line)] px-3 py-2 text-sm"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <span className="font-semibold text-[var(--color-ink)]">
                        {ACTION_LABELS[entry.action] ?? entry.action}
                      </span>
                      <span className={`text-xs font-semibold ${outcome?.className ?? ""}`}>
                        {outcome?.label ?? entry.outcome}
                      </span>
                    </div>
                    <div className="mt-1 text-xs text-[var(--color-muted)]">
                      {new Date(entry.time).toLocaleString("ko-KR")}
                      {summarize(entry) ? ` · ${summarize(entry)}` : ""}
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
        </div>
      ) : null}
    </div>
  );
}
