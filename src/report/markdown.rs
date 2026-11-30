//! Deterministic GitHub-flavored Markdown report formatter.

use crate::model::{AuditReport, Status};
use std::fmt::Write as _;

/// Renders an [`AuditReport`] as deterministic GitHub-flavored Markdown.
pub fn render(report: &AuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# manis Hardening Audit Report\n");
    let _ = writeln!(
        out,
        "- **Version:** `{}`\n- **Profile:** `{}`\n- **Root:** `{}`\n",
        report.tool_version, report.profile, report.root
    );

    let s = &report.summary;
    out.push_str("## Summary\n\n");
    out.push_str("| Total | PASS | FAIL | WARN | SKIP | MANUAL | ERROR |\n");
    out.push_str("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} | {} |\n",
        s.total, s.pass, s.fail, s.warn, s.skip, s.manual, s.error
    );

    out.push_str("## Results\n\n");
    out.push_str("| ID | Status | Severity | Refs | Title |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for r in &report.results {
        let _ = writeln!(
            out,
            "| `{}` | **{}** | `{}` | {} | {} |",
            r.id,
            r.status.as_str(),
            r.severity.as_str(),
            escape_md(&r.references.compact_label()),
            escape_md(&r.title)
        );
    }

    let findings: Vec<_> = report
        .results
        .iter()
        .filter(|r| matches!(r.status, Status::Fail | Status::Warn | Status::Error))
        .collect();

    if !findings.is_empty() {
        out.push_str("\n## Findings\n\n");
        for item in findings {
            let _ = writeln!(
                out,
                "<details>\n<summary><strong>[{}] {}</strong> ({}) — {}</summary>\n",
                item.status.as_str(),
                item.id,
                item.severity.as_str(),
                escape_md(&item.title)
            );
            if let Some(ref exp) = item.expected {
                let _ = writeln!(out, "- **Expected:** `{}`", escape_inline_code(exp));
            }
            if let Some(ref act) = item.actual {
                let _ = writeln!(out, "- **Actual:** `{}`", escape_inline_code(act));
            }
            if !item.details.is_empty() {
                out.push_str("- **Details:**\n");
                for detail in &item.details {
                    let _ = writeln!(out, "  - {}", escape_md(detail));
                }
            }
            if item.status == Status::Fail && !item.remediation.is_empty() {
                out.push_str("\n**Remediation:**\n\n```text\n");
                out.push_str(&item.remediation);
                out.push_str("\n```\n");
            }
            out.push_str("\n</details>\n\n");
        }
    }

    out
}

fn escape_md(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn escape_inline_code(raw: &str) -> String {
    raw.replace('`', "'").replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuditSummary, BenchmarkRefs, RuleResult, Severity};

    #[test]
    fn escapes_html_and_newlines_in_untrusted_details() {
        let result = RuleResult {
            id: "FS-009".to_string(),
            title: "World writable".to_string(),
            status: Status::Fail,
            severity: Severity::High,
            references: BenchmarkRefs::default(),
            artifact_uri: Some("tmp".to_string()),
            expected: Some("none".to_string()),
            actual: Some("1 file".to_string()),
            details: vec!["/tmp/</details>\n<img src=x> | bad".to_string()],
            remediation: "chmod o-w".to_string(),
        };
        let report = AuditReport {
            schema_version: "1.0".to_string(),
            tool_version: "1.0.0".to_string(),
            profile: "cis-l1-server".to_string(),
            root: "/".to_string(),
            summary: AuditSummary::from_results(std::slice::from_ref(&result)),
            results: vec![result],
        };

        let md = render(&report);
        assert!(!md.contains("</details>\n<img"));
        assert!(md.contains("&lt;/details&gt; &lt;img src=x&gt; \\| bad"));
    }
}
