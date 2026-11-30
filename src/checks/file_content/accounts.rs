//! Account integrity checks (`/etc/passwd` UID 0, system account shells, `/etc/shadow`
//! empty passwords).

use crate::checks::CheckOutcome;
use crate::rules::schema::FileContentCheck;
use crate::sys::SystemView;

pub(super) fn eval_system_accounts_nologin(
    spec: &FileContentCheck,
    view: &dyn SystemView,
) -> CheckOutcome {
    const EXEMPT_ACCOUNTS: &[&str] = &["root", "sync", "shutdown", "halt"];
    let path = spec.paths.first().map_or("/etc/passwd", String::as_str);
    let expected = "all system accounts (UID < 1000, excluding root/sync/shutdown/halt) use a non-interactive shell (nologin/false)";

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

    let mut total_entries = 0usize;
    let mut checked = 0usize;
    let mut violations = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let user = fields[0];
        let Ok(uid) = fields[2].parse::<u32>() else {
            continue;
        };
        total_entries += 1;
        let shell = fields[6].trim();

        if uid >= 1000 || EXEMPT_ACCOUNTS.contains(&user) {
            continue;
        }
        checked += 1;
        let is_non_interactive = shell.ends_with("/nologin") || shell.ends_with("/false");
        if !is_non_interactive {
            violations.push(format!(
                "{path}: system account '{user}' (UID {uid}) has interactive shell '{shell}'"
            ));
        }
    }

    if total_entries == 0 {
        return CheckOutcome::warn(
            expected,
            format!("{path} contains no valid account entries"),
            vec![format!(
                "{path}: file is empty or malformed; cannot confirm system account shells"
            )],
        );
    }

    if !violations.is_empty() {
        return CheckOutcome::fail(
            expected,
            format!(
                "{} system account(s) have a valid login shell",
                violations.len()
            ),
            violations,
        );
    }

    CheckOutcome::pass(
        expected,
        format!("{checked} system account(s) checked: all use non-interactive shells"),
    )
}

pub(super) fn eval_passwd_uid_zero(spec: &FileContentCheck, view: &dyn SystemView) -> CheckOutcome {
    let path = spec.paths.first().map_or("/etc/passwd", String::as_str);
    let expected = "only 'root' has UID 0 in /etc/passwd".to_string();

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

    let mut uid_zero_accounts = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 3 && fields[2] == "0" {
            uid_zero_accounts.push(fields[0].to_string());
        }
    }

    let non_root: Vec<String> = uid_zero_accounts
        .iter()
        .filter(|u| u.as_str() != "root")
        .cloned()
        .collect();

    if !non_root.is_empty() {
        return CheckOutcome::fail(
            expected,
            format!("additional UID 0 account(s): {}", non_root.join(", ")),
            non_root
                .into_iter()
                .map(|u| format!("{path}: non-root account '{u}' has UID 0"))
                .collect(),
        );
    }

    if uid_zero_accounts.is_empty() {
        return CheckOutcome::warn(
            expected,
            "no UID 0 account found in /etc/passwd",
            vec![format!("{path}: expected 'root' entry with UID 0")],
        );
    }

    CheckOutcome::pass(expected, "only 'root' has UID 0")
}

pub(super) fn eval_shadow_empty_passwords(
    spec: &FileContentCheck,
    view: &dyn SystemView,
) -> CheckOutcome {
    let path = spec.paths.first().map_or("/etc/shadow", String::as_str);
    let expected = "no accounts with empty password fields in /etc/shadow".to_string();

    let content = match view.read_to_string(path) {
        Ok(c) => c,
        Err(err) => {
            return CheckOutcome::warn(
                expected,
                format!("{path} unavailable or unreadable"),
                vec![format!("{path}: {err}")],
            );
        }
    };

    let mut entries_checked = 0usize;
    let mut empty_accounts = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 2 {
            entries_checked += 1;
            if fields[1].is_empty() {
                empty_accounts.push(fields[0].to_string());
            }
        }
    }

    if entries_checked == 0 {
        return CheckOutcome::warn(
            expected,
            format!("{path} contains no account entries"),
            vec![format!(
                "{path}: file is empty or malformed; cannot confirm password fields"
            )],
        );
    }

    if !empty_accounts.is_empty() {
        return CheckOutcome::fail(
            expected,
            format!(
                "{} account(s) with empty password field",
                empty_accounts.len()
            ),
            empty_accounts
                .into_iter()
                .map(|u| format!("{path}: account '{u}' has an empty password field"))
                .collect(),
        );
    }

    CheckOutcome::pass(expected, "all accounts have non-empty password fields")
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
    fn system_accounts_nologin_flags_interactive_shell_and_warns_on_empty() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc")).expect("mkdir");
        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        let mut spec = base_spec(FileContentMode::SystemAccountsNologin);
        spec.paths = vec!["/etc/passwd".to_string()];

        assert_eq!(evaluate(&spec, &view).status, Status::Warn);

        fs::write(dir.path().join("etc/passwd"), "\n# empty\n").expect("write");
        assert_eq!(evaluate(&spec, &view).status, Status::Warn);

        fs::write(
            dir.path().join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nsync:x:4:65534:sync:/bin:/bin/sync\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www:/var/www:/bin/false\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n",
        )
        .expect("write");
        assert_eq!(evaluate(&spec, &view).status, Status::Pass);

        fs::write(
            dir.path().join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/bash\n",
        )
        .expect("write");
        let fail = evaluate(&spec, &view);
        assert_eq!(fail.status, Status::Fail);
        assert_eq!(fail.details.len(), 1);
    }

    #[test]
    fn passwd_uid_zero_and_shadow_empty_passwords_warn_when_empty_or_unreadable() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc")).expect("mkdir");
        fs::write(dir.path().join("etc/shadow"), "").expect("write empty shadow");

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        let mut sspec = base_spec(FileContentMode::ShadowEmptyPasswords);
        sspec.paths = vec!["/etc/shadow".to_string()];
        assert_eq!(evaluate(&sspec, &view).status, Status::Warn);

        fs::write(
            dir.path().join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nrogue:x:0:0::/tmp:/bin/sh\n",
        )
        .expect("write");
        fs::write(
            dir.path().join("etc/shadow"),
            "root:*:19000:0:99999:7:::\nguest::19000:0:99999:7:::\n",
        )
        .expect("write");

        let mut pspec = base_spec(FileContentMode::PasswdUidZero);
        pspec.paths = vec!["/etc/passwd".to_string()];
        assert_eq!(evaluate(&pspec, &view).status, Status::Fail);
        assert_eq!(evaluate(&sspec, &view).status, Status::Fail);

        // Unreadable /etc/shadow must WARN, never PASS.
        fs::write(
            dir.path().join(FIXTURE_META_FILE),
            "[files.\"/etc/shadow\"]\nunreadable = true\n",
        )
        .expect("write");
        let view2 = RootFsSystemView::from_root(dir.path())
            .and_then(RootFsSystemView::with_fixture_meta)
            .expect("view");
        assert_eq!(evaluate(&sspec, &view2).status, Status::Warn);
    }
}
