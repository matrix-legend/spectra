use spectra_specl::{DiffKind, DiffSeverity, EndpointDiff};

pub fn render_diff_markdown(diffs: &[EndpointDiff]) -> String {
    if diffs.is_empty() {
        return "No behavioral changes detected.".to_string();
    }

    let mut out = String::from("## Spectra Behavioral Diff\n\n");
    for d in diffs {
        let tag = match d.change {
            DiffKind::Added => "[ADDED]",
            DiffKind::Removed => "[REMOVED]",
            DiffKind::Modified => "[MODIFIED]",
            DiffKind::ImportedOnly => "[IMPORTED_ONLY]",
            DiffKind::ObservedConfirmed => "[OBSERVED_CONFIRMED]",
            DiffKind::ObservedConflicted => "[OBSERVED_CONFLICTED]",
        };
        let sev = match d.severity {
            DiffSeverity::Info => "info",
            DiffSeverity::Warning => "warning",
            DiffSeverity::Critical => "critical",
        };
        let breaking = if d.breaking {
            "breaking"
        } else {
            "non-breaking"
        };
        out.push_str(&format!(
            "- {} **{}** [{}|{}]: {}\n",
            tag, d.key, sev, breaking, d.details
        ));
        if !d.changed_fields.is_empty() {
            out.push_str(&format!(
                "  changed_fields: {}\n",
                d.changed_fields.join(", ")
            ));
        }
    }
    out
}
