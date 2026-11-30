//! `file_content` check primitive for shell timeouts (`TMOUT`), `umask`, `key_value_bound`,
//! account integrity (`/etc/passwd`, `/etc/shadow`), login banners, `AppArmor` profiles, and
//! regex assertions.

mod accounts;
mod shell_env;

use crate::checks::{CheckOutcome, expand_virtual_paths};
use crate::rules::schema::{FileContentCheck, FileContentMode, RegexMatchMode};
use crate::sys::SystemView;
use regex::Regex;

/// Evaluates a `file_content` rule against files read via [`SystemView`].
pub fn evaluate(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    match spec.mode {
        FileContentMode::ShellTimeout => shell_env::eval_shell_timeout(spec, view),
        FileContentMode::Umask => shell_env::eval_umask(spec, view),
        FileContentMode::Regex => eval_regex(spec, view),
        FileContentMode::KeyValueBound => eval_key_value_bound(spec, view),
        FileContentMode::PasswdUidZero => accounts::eval_passwd_uid_zero(spec, view),
        FileContentMode::ShadowEmptyPasswords => accounts::eval_shadow_empty_passwords(spec, view),
        FileContentMode::Banner => eval_banner(spec, view),
        FileContentMode::ApparmorProfiles => eval_apparmor_profiles(spec, view),
        FileContentMode::SystemAccountsNologin => {
            accounts::eval_system_accounts_nologin(spec, view)
        }
    }
}

fn eval_key_value_bound(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    let Some(key) = spec.key.as_deref() else {
        return CheckOutcome::error("file_content key_value_bound mode requires 'key'");
    };
    let expected = if spec.allowed_values.is_empty() {
        format_bound_expected(key, spec.min, spec.max, spec.allow_zero)
    } else {
        format!("{key} in [{}]", spec.allowed_values.join(", "))
    };
    let (paths, mut unreadable) = expand_virtual_paths(view, &spec.paths);
    let mut existing = 0usize;
    let mut last_value: Option<(String, String)> = None;

    for path in &paths {
        match view.read_to_string(path) {
            Ok(content) => {
                existing += 1;
                for raw_line in content.lines() {
                    let line = strip_shell_comment(raw_line).trim();
                    if line.is_empty() {
                        continue;
                    }
                    if let Some((k, v)) = parse_kv_line(line) {
                        if k == key {
                            if v.is_empty() {
                                last_value = None;
                            } else {
                                last_value = Some((path.clone(), v.to_string()));
                            }
                        }
                    }
                }
            }
            Err(err) if err.is_not_found() => {}
            Err(err) => unreadable.push(format!("{path}: {err}")),
        }
    }

    if existing == 0 {
        return missing_files_warn(
            expected,
            "target configuration file unavailable",
            "none of the configured target files exist",
            unreadable,
        );
    }

    let Some((src, raw)) = last_value else {
        return missing_directive_outcome(
            expected,
            &format!("{key} is not configured"),
            &format!("{key} was not found in checked files"),
            unreadable,
        );
    };

    if !spec.allowed_values.is_empty() {
        let compliant = spec
            .allowed_values
            .iter()
            .any(|allowed| raw.eq_ignore_ascii_case(allowed));
        return if compliant {
            finalize_content_outcome(
                expected,
                &[format!("{src}: {key}={raw}")],
                Vec::new(),
                unreadable,
            )
        } else {
            finalize_content_outcome(
                expected,
                &[],
                vec![format!("{src}: {key}={raw}")],
                unreadable,
            )
        };
    }

    match raw.parse::<i64>() {
        Ok(val) => {
            let compliant = (spec.allow_zero && val == 0)
                || (spec.min.is_none_or(|m| val >= m) && spec.max.is_none_or(|m| val <= m));
            if compliant {
                finalize_content_outcome(
                    expected,
                    &[format!("{src}: {key}={val}")],
                    Vec::new(),
                    unreadable,
                )
            } else {
                finalize_content_outcome(
                    expected,
                    &[],
                    vec![format!("{src}: {key}={val}")],
                    unreadable,
                )
            }
        }
        Err(_) => finalize_content_outcome(
            expected,
            &[],
            vec![format!("{src}: {key}='{raw}' is not an integer")],
            unreadable,
        ),
    }
}

fn parse_kv_line(line: &str) -> Option<(&str, &str)> {
    if let Some((k, v)) = line.split_once('=') {
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if !key.is_empty() && !key.contains(char::is_whitespace) {
            return Some((key, val));
        }
    }
    let mut parts = line.split_whitespace();
    let key = parts.next()?;
    let val = parts.next()?;
    Some((key, val))
}

fn format_bound_expected(
    key: &str,
    min: Option<i64>,
    max: Option<i64>,
    allow_zero: bool,
) -> String {
    let base = match (min, max) {
        (Some(lo), Some(hi)) => format!("{key} in [{lo}..={hi}]"),
        (Some(lo), None) => format!("{key} >= {lo}"),
        (None, Some(hi)) => format!("{key} <= {hi}"),
        (None, None) => format!("{key} configured"),
    };
    if allow_zero {
        format!("{key} = 0 or {base}")
    } else {
        base
    }
}

fn eval_apparmor_profiles(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    let path = spec
        .paths
        .first()
        .map_or("/sys/kernel/security/apparmor/profiles", String::as_str);
    let expected = if spec.require_enforce {
        "AppArmor profiles loaded and all in enforce mode".to_string()
    } else {
        "AppArmor profiles loaded and all in enforce or complain mode".to_string()
    };

    let content = match view.read_to_string(path) {
        Ok(c) => c,
        Err(err) => {
            return CheckOutcome::warn(
                expected,
                format!("{path} unavailable"),
                vec![format!("{path}: {err}")],
            );
        }
    };

    let mut total = 0usize;
    let mut enforce_count = 0usize;
    let mut complain_profiles = Vec::new();
    let mut other_profiles = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        total += 1;
        if line.ends_with("(enforce)") {
            enforce_count += 1;
        } else if line.ends_with("(complain)") {
            complain_profiles.push(line.to_string());
        } else {
            other_profiles.push(line.to_string());
        }
    }

    if total == 0 {
        return CheckOutcome::fail(
            expected,
            "0 AppArmor profiles loaded",
            vec![format!("{path} contains no loaded AppArmor profiles")],
        );
    }

    let mut violations = Vec::new();
    for p in &other_profiles {
        violations.push(format!("profile not in enforce/complain mode: {p}"));
    }
    if spec.require_enforce {
        for p in &complain_profiles {
            violations.push(format!("profile in complain mode (enforce required): {p}"));
        }
    }

    if !violations.is_empty() {
        return CheckOutcome::fail(
            expected,
            format!(
                "{total} profile(s) loaded: {enforce_count} enforce, {} complain, {} other",
                complain_profiles.len(),
                other_profiles.len()
            ),
            violations,
        );
    }

    CheckOutcome::pass(
        expected,
        format!(
            "{total} profile(s) loaded ({enforce_count} enforce, {} complain)",
            complain_profiles.len()
        ),
    )
}

fn eval_banner(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    let path = spec.paths.first().map_or("/etc/issue", String::as_str);
    let expected = format!(
        "{path} contains a non-empty legal warning banner without OS leak escapes (\\m, \\r, \\s, \\v)"
    );

    let content = match view.read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.is_not_found() => {
            return CheckOutcome::fail(
                expected,
                format!("{path} is missing"),
                vec![format!("{path}: banner file does not exist")],
            );
        }
        Err(err) => {
            return CheckOutcome::warn(
                expected,
                format!("{path} unreadable"),
                vec![format!("{path}: {err}")],
            );
        }
    };

    let trimmed = content.trim();
    if trimmed.is_empty() {
        return CheckOutcome::fail(
            expected,
            format!("{path} is empty"),
            vec![format!("{path}: no warning banner text configured")],
        );
    }

    let mut leaks = Vec::new();
    for seq in ["\\m", "\\r", "\\s", "\\v"] {
        if content.contains(seq) {
            leaks.push(seq);
        }
    }
    if !leaks.is_empty() {
        return CheckOutcome::fail(
            expected,
            format!("{path} exposes OS escape sequence(s): {}", leaks.join(", ")),
            vec![format!(
                "{path}: remove OS information escapes ({})",
                leaks.join(", ")
            )],
        );
    }

    CheckOutcome::pass(
        expected,
        format!("{path} configured without OS leak escapes"),
    )
}

fn eval_regex(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    let Some(pattern) = spec.pattern.as_deref() else {
        return CheckOutcome::error("file_content regex mode requires 'pattern'");
    };
    let Ok(re) = Regex::new(pattern) else {
        return CheckOutcome::error(format!("invalid regex pattern '{pattern}'"));
    };

    let (paths, mut unreadable) = expand_virtual_paths(view, &spec.paths);
    let mut existing_files = 0usize;
    let mut matches = Vec::new();

    for path in &paths {
        match view.read_to_string(path) {
            Ok(content) => {
                existing_files += 1;
                for (idx, raw_line) in content.lines().enumerate() {
                    let line = strip_shell_comment(raw_line).trim();
                    if line.is_empty() {
                        continue;
                    }
                    if re.is_match(line) {
                        matches.push(format!("{path}:{}: {line}", idx + 1));
                    }
                }
            }
            Err(err) if err.is_not_found() => {}
            Err(err) => unreadable.push(format!("{path}: {err}")),
        }
    }

    if existing_files == 0 {
        return CheckOutcome::warn(
            format!("regex '{pattern}' checked"),
            "no target files readable",
            if unreadable.is_empty() {
                vec!["none of the target files exist".to_string()]
            } else {
                unreadable
            },
        );
    }

    match spec.match_mode {
        RegexMatchMode::AnyLine => {
            if matches.is_empty() {
                missing_directive_outcome(
                    format!("at least one line matching '{pattern}'"),
                    "no matching line found",
                    &format!("pattern '{pattern}' did not match any checked file"),
                    unreadable,
                )
            } else {
                finalize_content_outcome(
                    format!("line matching '{pattern}'"),
                    &matches,
                    Vec::new(),
                    unreadable,
                )
            }
        }
        RegexMatchMode::NoLine => finalize_content_outcome(
            format!("no line matching '{pattern}'"),
            &["no forbidden lines found".to_string()],
            matches,
            unreadable,
        ),
    }
}

pub(super) fn missing_files_warn(
    expected: String,
    actual: &str,
    default_detail: &str,
    unreadable: Vec<String>,
) -> CheckOutcome {
    let details = if unreadable.is_empty() {
        vec![default_detail.to_string()]
    } else {
        unreadable
    };
    CheckOutcome::warn(expected, actual, details)
}

pub(super) fn missing_directive_outcome(
    expected: String,
    actual_fail: &str,
    detail_fail: &str,
    unreadable: Vec<String>,
) -> CheckOutcome {
    if !unreadable.is_empty() {
        return CheckOutcome::warn(
            expected,
            format!(
                "directive not found in readable files ({} unreadable)",
                unreadable.len()
            ),
            unreadable,
        );
    }
    CheckOutcome::fail(expected, actual_fail, vec![detail_fail.to_string()])
}

pub(super) fn finalize_content_outcome(
    expected: String,
    compliant: &[String],
    violations: Vec<String>,
    unreadable: Vec<String>,
) -> CheckOutcome {
    if !violations.is_empty() {
        let actual = violations.join("; ");
        let mut details = violations;
        details.extend(unreadable);
        return CheckOutcome::fail(expected, actual, details);
    }
    if !unreadable.is_empty() {
        return CheckOutcome::warn(
            expected,
            format!(
                "compliant in readable files, but {} file(s) unreadable",
                unreadable.len()
            ),
            unreadable,
        );
    }
    CheckOutcome::pass(expected, compliant.join(", "))
}

pub(super) fn strip_shell_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

pub(super) fn trim_quotes(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_string()
}

#[cfg(test)]
pub(super) fn base_spec(mode: FileContentMode) -> FileContentCheck {
    FileContentCheck {
        mode,
        paths: Vec::new(),
        var: "TMOUT".to_string(),
        max_seconds: 600,
        require_readonly: true,
        strict_paths: Vec::new(),
        strict_allowed: Vec::new(),
        standard_allowed: Vec::new(),
        pam_paths: Vec::new(),
        pattern: None,
        match_mode: RegexMatchMode::AnyLine,
        key: None,
        min: None,
        max: None,
        allow_zero: false,
        allowed_values: Vec::new(),
        require_enforce: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Status;
    use crate::rules::RuleRegistry;
    use crate::sys::RootFsSystemView;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn key_value_bound_supports_equals_and_allow_zero_for_faillock() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/security")).expect("mkdir");
        let view = RootFsSystemView::from_root(dir.path()).expect("view");

        let mut spec = base_spec(FileContentMode::KeyValueBound);
        spec.paths = vec!["/etc/security/faillock.conf".to_string()];
        spec.key = Some("unlock_time".to_string());
        spec.min = Some(900);
        spec.allow_zero = true;

        fs::write(
            dir.path().join("etc/security/faillock.conf"),
            "unlock_time = 0\n",
        )
        .expect("w");
        assert_eq!(evaluate(&spec, &view).status, Status::Pass);

        fs::write(
            dir.path().join("etc/security/faillock.conf"),
            "unlock_time = 900\n",
        )
        .expect("w");
        assert_eq!(evaluate(&spec, &view).status, Status::Pass);

        fs::write(
            dir.path().join("etc/security/faillock.conf"),
            "unlock_time = 300\n",
        )
        .expect("w");
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);
    }

    #[test]
    fn key_value_bound_validates_login_defs_pass_max_days() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc")).expect("mkdir");
        fs::write(dir.path().join("etc/login.defs"), "PASS_MAX_DAYS 365\n").expect("write");

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        let mut spec = base_spec(FileContentMode::KeyValueBound);
        spec.paths = vec!["/etc/login.defs".to_string()];
        spec.key = Some("PASS_MAX_DAYS".to_string());
        spec.min = Some(1);
        spec.max = Some(365);

        assert_eq!(evaluate(&spec, &view).status, Status::Pass);

        fs::write(dir.path().join("etc/login.defs"), "PASS_MAX_DAYS 99999\n").expect("write");
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);
    }

    #[test]
    fn key_value_bound_allowed_values_honors_dropin_overrides() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/systemd/journald.conf.d")).expect("mkdir");
        fs::write(
            dir.path().join("etc/systemd/journald.conf"),
            "[Journal]\nStorage=persistent\n",
        )
        .expect("write base");
        fs::write(
            dir.path()
                .join("etc/systemd/journald.conf.d/99-override.conf"),
            "[Journal]\nStorage=volatile\n",
        )
        .expect("write drop-in");

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        let mut spec = base_spec(FileContentMode::KeyValueBound);
        spec.paths = vec![
            "/etc/systemd/journald.conf".to_string(),
            "/etc/systemd/journald.conf.d/*.conf".to_string(),
        ];
        spec.key = Some("Storage".to_string());
        spec.allowed_values = vec!["persistent".to_string()];

        assert_eq!(evaluate(&spec, &view).status, Status::Fail);

        fs::write(
            dir.path()
                .join("etc/systemd/journald.conf.d/99-override.conf"),
            "[Journal]\nStorage=persistent\n",
        )
        .expect("write drop-in");
        assert_eq!(evaluate(&spec, &view).status, Status::Pass);

        // An empty assignment `Storage=` resets the setting to systemd default -> FAIL.
        fs::write(
            dir.path()
                .join("etc/systemd/journald.conf.d/99-override.conf"),
            "[Journal]\nStorage=\n",
        )
        .expect("write reset drop-in");
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);
    }

    #[test]
    fn regex_strips_inline_comments_for_any_line_and_no_line() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/pam.d")).expect("mkdir");
        fs::write(
            dir.path().join("etc/pam.d/common-password"),
            "password required pam_unix.so obscure # old: sha512\n",
        )
        .expect("write");

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        let mut any_spec = base_spec(FileContentMode::Regex);
        any_spec.paths = vec!["/etc/pam.d/common-password".to_string()];
        any_spec.pattern = Some(r"pam_unix\.so.*\b(yescrypt|sha512)\b".to_string());
        any_spec.match_mode = RegexMatchMode::AnyLine;
        assert_eq!(evaluate(&any_spec, &view).status, Status::Fail);

        fs::write(
            dir.path().join("etc/pam.d/common-auth"),
            "auth required pam_unix.so # removed nullok\n",
        )
        .expect("write");
        let mut no_spec = base_spec(FileContentMode::Regex);
        no_spec.paths = vec!["/etc/pam.d/common-auth".to_string()];
        no_spec.pattern = Some(r"pam_unix\.so.*\bnullok\b".to_string());
        no_spec.match_mode = RegexMatchMode::NoLine;
        assert_eq!(evaluate(&no_spec, &view).status, Status::Pass);
    }

    #[test]
    fn log_006_and_auth_015_embedded_regex_boundaries_are_exact() {
        let reg = RuleRegistry::load_embedded().expect("registry");

        let log006 = &reg.find_by_identifier("LOG-006")[0].check;
        let crate::rules::schema::CheckSpec::FileContent(log006_spec) = log006 else {
            panic!("expected FileContent");
        };
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("proc")).expect("mkdir");
        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        for (val, expected) in [
            ("8000", Status::Fail),
            ("8191", Status::Fail),
            ("8192", Status::Pass),
            ("16384", Status::Pass),
        ] {
            fs::write(
                dir.path().join("proc/cmdline"),
                format!("audit=1 audit_backlog_limit={val}\n"),
            )
            .expect("write");
            assert_eq!(evaluate(log006_spec, &view).status, expected, "{val}");
        }

        let auth015 = &reg.find_by_identifier("AUTH-015")[0].check;
        let crate::rules::schema::CheckSpec::FileContent(auth015_spec) = auth015 else {
            panic!("expected FileContent");
        };
        fs::create_dir_all(dir.path().join("etc/security")).expect("mkdir");
        for (val, expected) in [
            ("23", Status::Fail),
            ("24", Status::Pass),
            ("100", Status::Pass),
        ] {
            fs::write(
                dir.path().join("etc/security/pwhistory.conf"),
                format!("remember = {val}\n"),
            )
            .expect("write");
            assert_eq!(evaluate(auth015_spec, &view).status, expected, "{val}");
        }
    }

    #[test]
    fn apparmor_profiles_distinguishes_l1_complain_and_l2_enforce() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("sys/kernel/security/apparmor")).expect("mkdir");
        fs::write(
            dir.path().join("sys/kernel/security/apparmor/profiles"),
            "/usr/sbin/sshd (enforce)\n/usr/bin/tcpdump (complain)\n",
        )
        .expect("write");
        let view = RootFsSystemView::from_root(dir.path()).expect("view");

        let mut l1 = base_spec(FileContentMode::ApparmorProfiles);
        l1.paths = vec!["/sys/kernel/security/apparmor/profiles".to_string()];
        l1.require_enforce = false;
        assert_eq!(evaluate(&l1, &view).status, Status::Pass);

        let mut l2 = l1.clone();
        l2.require_enforce = true;
        assert_eq!(evaluate(&l2, &view).status, Status::Fail);
    }

    #[test]
    fn banner_rejects_os_escape_sequences() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc")).expect("mkdir");
        fs::write(dir.path().join("etc/issue"), "Ubuntu 24.04 \\n \\l \\r\n").expect("write");

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        let mut spec = base_spec(FileContentMode::Banner);
        spec.paths = vec!["/etc/issue".to_string()];
        assert_eq!(evaluate(&spec, &view).status, Status::Fail);

        fs::write(
            dir.path().join("etc/issue"),
            "Authorized access only. All activity may be monitored.\n",
        )
        .expect("write");
        assert_eq!(evaluate(&spec, &view).status, Status::Pass);
    }
}
