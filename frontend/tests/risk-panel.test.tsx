import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import RiskPanel from "../components/RiskPanel";
import type { CheckResult, InvestigationDetail } from "../lib/types";

function riskCheck(): CheckResult {
  return {
    id: 1,
    check_id: "risk.assessment",
    category: "risk",
    status: "completed",
    severity: "info",
    title: "Risk assessment",
    summary: "",
    evidence: { recommended_actions: ["Keep monitoring the domain."] },
    findings: [],
    source: "TrustLens",
    source_timestamp: null,
    limitations: [],
    impact: null,
    remediation: null,
    duration_ms: 1,
  };
}

function detail(overrides: Partial<InvestigationDetail> = {}): InvestigationDetail {
  return {
    id: "inv-1",
    input_type: "url",
    display_value: "https://example.com",
    mode: "automatic",
    status: "completed",
    risk_classification: "Low Risk",
    score: 8,
    confidence: 0.9,
    coverage: 1,
    ruleset_version: "trustlens-rules-v1",
    summary: "No significant findings in the checks that ran.",
    error: null,
    checks_total: 8,
    checks_completed: 8,
    checks_requested: [],
    ai_provider: null,
    ai_model: null,
    ai_used: false,
    created_at: "2026-01-01T00:00:00Z",
    started_at: null,
    completed_at: null,
    expires_at: "2026-01-08T00:00:00Z",
    ai_explanation: null,
    indicator_count: 0,
    report_count: 0,
    checks: [riskCheck()],
    indicators: [],
    reports: [],
    ...overrides,
  };
}

const actions = {
  onExport: () => undefined,
  onRun: () => undefined,
  onDelete: () => undefined,
  onGenerateReport: () => undefined,
  actionBusy: null,
};

describe("RiskPanel", () => {
  it("shows the deterministic classification, coverage and safety caveat", () => {
    const html = renderToStaticMarkup(<RiskPanel detail={detail()} {...actions} />);

    expect(html).toContain("Low Risk");
    expect(html).toContain("Coverage");
    expect(html).toContain("100%");
    expect(html).toContain("A clean result is not proof of safety");
    expect(html).toContain("AI does not set this classification");
  });

  it("offers the run action for drafts and no report action", () => {
    const html = renderToStaticMarkup(
      <RiskPanel
        detail={detail({ status: "draft", risk_classification: "Inconclusive", score: 0 })}
        {...actions}
      />,
    );

    expect(html).toContain("Run enabled checks");
    expect(html).not.toContain("Create integrity report");
    expect(html).toContain("Inconclusive");
  });

  it("renders recommended actions from risk evidence", () => {
    const html = renderToStaticMarkup(<RiskPanel detail={detail()} {...actions} />);

    expect(html).toContain("Recommended next actions");
    expect(html).toContain("Keep monitoring the domain.");
  });
});
