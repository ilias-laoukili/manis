//! Shell environment checks (`TMOUT` inactivity timeout and default `umask`).

use super::{
    finalize_content_outcome, missing_directive_outcome, missing_files_warn, strip_shell_comment,
    trim_quotes,
};
use crate::checks::{CheckOutcome, expand_virtual_paths};
use crate::rules::schema::FileContentCheck;
use crate::sys::SystemView;
use std::collections::BTreeSet;

pub(super) fn eval_shell_timeout(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    let (paths, mut unreadable) = expand_virtual_paths(view, &spec.paths);
    let mut existing_files = 0usize;
    let mut assignments: Vec<(String, String)> = Vec::new();
    let mut readonly_seen = false;

    for path in &paths {
        match view.read_to_string(path) {
            Ok(content) => {
                existing_files += 1;
                parse_shell_timeout_file(
                    path,
                    &content,
                    &spec.var,
                    &mut assignments,
                    &mut readonly_seen,
                );
            }
            Err(err) if err.is_not_found() => {}
            Err(err) => unreadable.push(format!("{path}: {err}")),
        }
    }

    let expected = if spec.require_readonly {
        format!(
            "{} configured between 1 and {}s and marked readonly",
            spec.var, spec.max_seconds
        )
    } else {
        format!(
            "{} configured between 1 and {}s",
            spec.var, spec.max_seconds
        )
    };

    if existing_files == 0 {
        return missing_files_warn(
            expected,
            "no target shell configuration files readable",
            "none of the configured shell profile files exist",
            unreadable,
        );
    }

    if assignments.is_empty() {
        return missing_directive_outcome(
            expected,
            &format!("{} is not configured", spec.var),
            &format!(
                "{} was not found in any checked shell profile file",
                spec.var
            ),
            unreadable,
        );
    }

    let (valid_values, mut violations) =
        validate_timeout_assignments(&assignments, &spec.var, spec.max_seconds);
    if spec.require_readonly && !readonly_seen {
        violations.push(format!("{} is not marked readonly", spec.var));
    }

    finalize_content_outcome(expected, &valid_values, violations, unreadable)
}

fn validate_timeout_assignments(
    assignments: &[(String, String)],
    var: &str,
    max_seconds: u64,
) -> (Vec<String>, Vec<String>) {
    let mut valid_values = Vec::new();
    let mut violations = Vec::new();

    for (path, raw_val) in assignments {
        match raw_val.parse::<u64>() {
            Ok(val) if val >= 1 && val <= max_seconds => {
                valid_values.push(format!("{path}: {var}={val}"));
            }
            Ok(0) => violations.push(format!("{path}: {var}=0 disables inactivity timeout")),
            Ok(val) => violations.push(format!(
                "{path}: {var}={val} exceeds maximum {max_seconds}s"
            )),
            Err(_) => violations.push(format!(
                "{path}: {var}='{raw_val}' is not a valid positive integer"
            )),
        }
    }

    (valid_values, violations)
}

fn parse_shell_timeout_file(
    path: &str,
    content: &str,
    var: &str,
    assignments: &mut Vec<(String, String)>,
    readonly_seen: &mut bool,
) {
    let assign_prefix = format!("{var}=");
    for raw_line in content.lines() {
        let clean = strip_shell_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }
        for stmt in split_shell_statements(clean) {
            let tokens: Vec<&str> = stmt.split_whitespace().collect();
            let mut idx = 0;
            while idx < tokens.len() && matches!(tokens[idx], "then" | "else" | "do" | "elif") {
                idx += 1;
            }
            if idx >= tokens.len() {
                continue;
            }

            let mut is_readonly_stmt = false;

            match tokens[idx] {
                "readonly" => {
                    is_readonly_stmt = true;
                    idx += 1;
                }
                "export" => {
                    idx += 1;
                }
                "declare" | "typeset" => {
                    idx += 1;
                    while idx < tokens.len() && tokens[idx].starts_with('-') {
                        if tokens[idx].contains('r') {
                            is_readonly_stmt = true;
                        }
                        idx += 1;
                    }
                }
                _ => {}
            }

            for token in &tokens[idx..] {
                if *token == var && is_readonly_stmt {
                    *readonly_seen = true;
                } else if let Some(raw_val) = token.strip_prefix(&assign_prefix) {
                    let val = trim_quotes(raw_val);
                    assignments.push((path.to_string(), val));
                    if is_readonly_stmt {
                        *readonly_seen = true;
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct UmaskAuditState {
    existing_files: usize,
    strict_compliant: Vec<String>,
    found_compliant: Vec<String>,
    violations: Vec<String>,
    unreadable: Vec<String>,
}

pub(super) fn eval_umask(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    let strict_allowed: BTreeSet<String> = spec
        .strict_allowed
        .iter()
        .filter_map(|v| normalize_umask(v))
        .collect();
    let standard_allowed: BTreeSet<String> = spec
        .standard_allowed
        .iter()
        .filter_map(|v| normalize_umask(v))
        .collect();

    let (strict_files, mut unreadable) = expand_virtual_paths(view, &spec.strict_paths);
    let (std_files, more_unreadable) = expand_virtual_paths(view, &spec.paths);
    unreadable.extend(more_unreadable);
    let (pam_files, pam_unreadable) = expand_virtual_paths(view, &spec.pam_paths);
    unreadable.extend(pam_unreadable);

    let mut state = UmaskAuditState::default();
    inspect_umask_files(
        view,
        &strict_files,
        &strict_allowed,
        "umask",
        true,
        |path, content| {
            if path.ends_with("login.defs") {
                extract_login_defs_umask(content)
            } else {
                extract_shell_umask(content)
            }
        },
        &mut state,
    );
    inspect_umask_files(
        view,
        &std_files,
        &standard_allowed,
        "umask",
        false,
        |_, content| extract_shell_umask(content),
        &mut state,
    );
    inspect_umask_files(
        view,
        &pam_files,
        &standard_allowed,
        "pam_umask",
        false,
        |_, content| extract_pam_umask(content),
        &mut state,
    );

    unreadable.extend(state.unreadable);
    unreadable.sort();
    unreadable.dedup();

    let expected = format!(
        "strict files umask in [{}]; shell/PAM files umask in [{}] with no permissive overrides",
        join_set(&strict_allowed),
        join_set(&standard_allowed)
    );

    if !state.violations.is_empty() {
        return finalize_content_outcome(
            expected,
            &state.found_compliant,
            state.violations,
            unreadable,
        );
    }
    if state.existing_files == 0 {
        return missing_files_warn(
            expected,
            "no umask configuration files readable",
            "none of the configured umask files exist",
            unreadable,
        );
    }
    if !spec.strict_paths.is_empty() && state.strict_compliant.is_empty() {
        return missing_directive_outcome(
            expected,
            "no strict umask configured",
            "none of the strict umask files (/etc/login.defs, /etc/profile) configures an allowed umask",
            unreadable,
        );
    }
    if state.found_compliant.is_empty() {
        return missing_directive_outcome(
            expected,
            "no umask directive configured",
            "no restrictive umask was configured in any inspected file",
            unreadable,
        );
    }

    finalize_content_outcome(
        expected,
        &state.found_compliant,
        state.violations,
        unreadable,
    )
}

fn inspect_umask_files<F>(
    view: &dyn SystemView,
    paths: &[String],
    allowed: &BTreeSet<String>,
    label: &str,
    is_strict: bool,
    extractor: F,
    state: &mut UmaskAuditState,
) where
    F: Fn(&str, &str) -> Vec<String>,
{
    for path in paths {
        match view.read_to_string(path) {
            Ok(content) => {
                state.existing_files += 1;
                for raw in extractor(path, &content) {
                    match normalize_umask(&raw) {
                        Some(norm) if allowed.contains(&norm) => {
                            let entry = format!("{path}: {norm}");
                            if is_strict {
                                state.strict_compliant.push(entry.clone());
                            }
                            state.found_compliant.push(entry);
                        }
                        Some(norm) => state.violations.push(format!(
                            "{path}: {label} {norm} (expected one of [{}])",
                            join_set(allowed)
                        )),
                        None => state.violations.push(format!(
                            "{path}: unrecognized {label} '{raw}' (expected one of [{}])",
                            join_set(allowed)
                        )),
                    }
                }
            }
            Err(err) if err.is_not_found() => {}
            Err(err) => state.unreadable.push(format!("{path}: {err}")),
        }
    }
}

fn extract_login_defs_umask(content: &str) -> Vec<String> {
    let mut vals = Vec::new();
    for raw_line in content.lines() {
        let line = strip_shell_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("UMASK") {
            if let Some(val) = parts.next() {
                vals.push(val.to_string());
            }
        }
    }
    vals
}

fn extract_shell_umask(content: &str) -> Vec<String> {
    let mut vals = Vec::new();
    for raw_line in content.lines() {
        let line = strip_shell_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        for stmt in split_shell_statements(line) {
            let mut parts = stmt.split_whitespace().peekable();
            while let Some(&tok) = parts.peek() {
                if matches!(tok, "then" | "else" | "do" | "elif") {
                    parts.next();
                } else {
                    break;
                }
            }
            if parts.next() == Some("umask") {
                if let Some(arg) = parts.next() {
                    if !arg.starts_with('-') {
                        vals.push(trim_quotes(arg));
                    } else if let Some(val) = parts.next() {
                        vals.push(trim_quotes(val));
                    }
                }
            }
        }
    }
    vals
}

fn split_shell_statements(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for semi in line.split(';') {
        for and_part in semi.split("&&") {
            for or_part in and_part.split("||") {
                let trimmed = or_part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed);
                }
            }
        }
    }
    out
}

fn extract_pam_umask(content: &str) -> Vec<String> {
    let mut vals = Vec::new();
    for raw_line in content.lines() {
        let line = strip_shell_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !line.contains("pam_umask.so") {
            continue;
        }
        for token in line.split_whitespace() {
            if let Some(val) = token.strip_prefix("umask=") {
                vals.push(trim_quotes(val));
            }
        }
    }
    vals
}

fn normalize_umask(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    let val = u32::from_str_radix(trimmed, 8).ok()?;
    if val > 0o777 {
        return None;
    }
    Some(format!("{val:03o}"))
}

fn join_set(set: &BTreeSet<String>) -> String {
    let items: Vec<&str> = set.iter().map(String::as_str).collect();
    items.join(", ")
}

#[cfg(test)]
mod tests {
    use super::super::{base_spec, evaluate};
    use crate::model::Status;
    use crate::rules::schema::FileContentMode;
    use crate::sys::{RootFsSystemView, rootfs::FIXTURE_META_FILE};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn shell_timeout_enforces_bounds_readonly_and_unreadable() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/profile.d")).expect("mkdir");
        let mut spec = base_spec(FileContentMode::ShellTimeout);
        spec.paths = vec![
            "/etc/profile".to_string(),
            "/etc/profile.d/*.sh".to_string(),
        ];
        spec.max_seconds = 600;
        spec.require_readonly = true;

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        assert_eq!(evaluate(&spec, &view).status, Status::Warn);

        // Missing readonly fails.
        fs::write(dir.path().join("etc/profile.d/tmout.sh"), "TMOUT=300\n").expect("write");
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);

        // Compliant with readonly passes (including conditional `if ...; then` and `&&`).
        for script in [
            "readonly TMOUT=300; export TMOUT\n",
            "if [ -n \"$PS1\" ]; then readonly TMOUT=600; fi\n",
            "export TMOUT=600 && readonly TMOUT\n",
        ] {
            fs::write(dir.path().join("etc/profile.d/tmout.sh"), script).expect("write");
            assert_eq!(evaluate(&spec, &view).status, Status::Pass, "{script}");
        }

        // Permissive override in /etc/profile fails.
        fs::write(dir.path().join("etc/profile"), "TMOUT=0\n").expect("write");
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);

        // Unreadable /etc/profile warns instead of passing.
        fs::write(
            dir.path().join(FIXTURE_META_FILE),
            "[files.\"/etc/profile\"]\nunreadable = true\n",
        )
        .expect("overlay");
        let view2 = RootFsSystemView::from_root(dir.path())
            .and_then(RootFsSystemView::with_fixture_meta)
            .expect("view");
        assert_eq!(evaluate(&spec, &view2).status, Status::Warn);
    }

    #[test]
    fn umask_requires_strict_files_and_catches_conditional_shell_overrides() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/pam.d")).expect("mkdir");
        fs::create_dir_all(dir.path().join("etc/profile.d")).expect("mkdir");

        let mut spec = base_spec(FileContentMode::Umask);
        spec.strict_paths = vec!["/etc/login.defs".to_string(), "/etc/profile".to_string()];
        spec.strict_allowed = vec!["077".to_string()];
        spec.paths = vec!["/etc/profile.d/*.sh".to_string(), "/etc/bashrc".to_string()];
        spec.standard_allowed = vec!["027".to_string(), "077".to_string()];
        spec.pam_paths = vec!["/etc/pam.d/common-session".to_string()];

        // PAM alone without any strict umask must fail.
        fs::write(
            dir.path().join("etc/pam.d/common-session"),
            "session optional pam_umask.so umask=0027\n",
        )
        .expect("write pam");
        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);

        // Adding strict UMASK 077 passes, and inline PAM comments are ignored.
        fs::write(
            dir.path().join("etc/pam.d/common-session"),
            "session optional pam_umask.so umask=0027 # old umask=022\n",
        )
        .expect("write pam");
        fs::write(dir.path().join("etc/login.defs"), "UMASK 077\n").expect("write");
        assert_eq!(evaluate(&spec, &view).status, Status::Pass);

        // Conditional `if ...; then umask 002; fi` in /etc/bashrc must fail.
        fs::write(
            dir.path().join("etc/bashrc"),
            "if [ $UID -gt 199 ]; then umask 002; fi\n",
        )
        .expect("write bashrc");
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);
    }
}
