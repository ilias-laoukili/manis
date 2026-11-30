//! `firewall_config` check primitive inspecting UFW and nftables configuration files directly
//! through [`SystemView`] (no `ufw` or `nft` subprocesses).

use crate::checks::CheckOutcome;
use crate::model::Status;
use crate::rules::schema::{FirewallConfigCheck, FirewallConfigMode};
use crate::sys::SystemView;

/// UFW main configuration (`ENABLED=yes`).
pub const UFW_CONF: &str = "/etc/ufw/ufw.conf";
/// UFW default policies (`DEFAULT_INPUT_POLICY`).
pub const UFW_DEFAULTS: &str = "/etc/default/ufw";
/// UFW rules applied before user rules (loopback handling).
pub const UFW_BEFORE_RULES: &str = "/etc/ufw/before.rules";
/// nftables ruleset loaded by `nftables.service` on the Debian family.
pub const NFTABLES_CONF: &str = "/etc/nftables.conf";
/// systemd unit path checked for a masked `nftables.service`.
pub const NFTABLES_UNIT: &str = "/etc/systemd/system/nftables.service";
/// systemd `sysinit.target.wants` entry that enables `nftables.service`.
pub const NFTABLES_SYSINIT_WANTS: &str =
    "/etc/systemd/system/sysinit.target.wants/nftables.service";
/// systemd `multi-user.target.wants` entry that enables `nftables.service`.
pub const NFTABLES_MULTI_USER_WANTS: &str =
    "/etc/systemd/system/multi-user.target.wants/nftables.service";

/// Every path this primitive may read.
pub const CONFIG_PATHS: &[&str] = &[
    UFW_CONF,
    UFW_DEFAULTS,
    UFW_BEFORE_RULES,
    NFTABLES_CONF,
    NFTABLES_UNIT,
    NFTABLES_SYSINIT_WANTS,
    NFTABLES_MULTI_USER_WANTS,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveFirewall {
    Ufw,
    Nftables,
}

/// Evaluates host firewall enablement, default deny input policy, and loopback rules.
pub fn evaluate(spec: &FirewallConfigCheck, view: &dyn SystemView) -> CheckOutcome {
    let ufw_conf = view.read_to_string(UFW_CONF);
    let nft_conf = view.read_to_string(NFTABLES_CONF);

    let mut unreadable = Vec::new();
    if let Err(ref err) = ufw_conf {
        if !err.is_not_found() {
            unreadable.push(format!("{UFW_CONF}: {err}"));
        }
    }
    if let Err(ref err) = nft_conf {
        if !err.is_not_found() {
            unreadable.push(format!("{NFTABLES_CONF}: {err}"));
        }
    }

    if ufw_conf.is_err() && nft_conf.is_err() {
        let mut details = Vec::new();
        if let Err(err) = ufw_conf {
            details.push(format!("{UFW_CONF}: {err}"));
        }
        if let Err(err) = nft_conf {
            details.push(format!("{NFTABLES_CONF}: {err}"));
        }
        return CheckOutcome::warn(
            expected_label(spec.mode),
            "no UFW or nftables configuration files found",
            details,
        );
    }

    let ufw_enabled = ufw_conf.as_deref().is_ok_and(is_ufw_enabled);
    let nft_enabled = nft_conf
        .as_deref()
        .is_ok_and(|c| is_nftables_active(c, view));

    match spec.mode {
        FirewallConfigMode::SingleFirewallEnabled => {
            eval_single_enabled(ufw_enabled, nft_enabled, unreadable)
        }
        FirewallConfigMode::DefaultDenyInput => {
            let Some(active) = pick_active(ufw_enabled, nft_enabled) else {
                if !unreadable.is_empty() {
                    return CheckOutcome::warn(
                        expected_label(spec.mode),
                        "firewall configuration partially unreadable",
                        unreadable,
                    );
                }
                return CheckOutcome::fail(
                    expected_label(spec.mode),
                    "no active host firewall enabled",
                    vec![
                        "enable either UFW or nftables with a default deny input policy"
                            .to_string(),
                    ],
                );
            };
            let outcome = match active {
                ActiveFirewall::Ufw => eval_ufw_default_deny(view),
                ActiveFirewall::Nftables => {
                    eval_nft_default_deny(nft_conf.as_deref().unwrap_or(""))
                }
            };
            downgrade_pass_if_unreadable(outcome, unreadable)
        }
        FirewallConfigMode::LoopbackConfigured => {
            let Some(active) = pick_active(ufw_enabled, nft_enabled) else {
                if !unreadable.is_empty() {
                    return CheckOutcome::warn(
                        expected_label(spec.mode),
                        "firewall configuration partially unreadable",
                        unreadable,
                    );
                }
                return CheckOutcome::fail(
                    expected_label(spec.mode),
                    "no active host firewall enabled",
                    vec![
                        "enable either UFW or nftables with loopback rules configured".to_string(),
                    ],
                );
            };
            let outcome = match active {
                ActiveFirewall::Ufw => eval_ufw_loopback(view),
                ActiveFirewall::Nftables => eval_nft_loopback(nft_conf.as_deref().unwrap_or("")),
            };
            downgrade_pass_if_unreadable(outcome, unreadable)
        }
    }
}

fn expected_label(mode: FirewallConfigMode) -> &'static str {
    match mode {
        FirewallConfigMode::SingleFirewallEnabled => {
            "exactly one host firewall enabled (UFW or nftables)"
        }
        FirewallConfigMode::DefaultDenyInput => {
            "active host firewall enforces default input policy DROP or REJECT"
        }
        FirewallConfigMode::LoopbackConfigured => {
            "active host firewall allows loopback (lo) and drops spoofed 127.0.0.0/8 traffic"
        }
    }
}

fn pick_active(ufw_enabled: bool, nft_enabled: bool) -> Option<ActiveFirewall> {
    if ufw_enabled {
        Some(ActiveFirewall::Ufw)
    } else if nft_enabled {
        Some(ActiveFirewall::Nftables)
    } else {
        None
    }
}

fn eval_single_enabled(
    ufw_enabled: bool,
    nft_enabled: bool,
    unreadable: Vec<String>,
) -> CheckOutcome {
    let expected = expected_label(FirewallConfigMode::SingleFirewallEnabled);
    if ufw_enabled && nft_enabled {
        return CheckOutcome::fail(
            expected,
            "both UFW and nftables are enabled simultaneously",
            vec![
                "disable either UFW or nftables to avoid conflicting netfilter rulesets"
                    .to_string(),
            ],
        );
    }
    if !unreadable.is_empty() {
        return CheckOutcome::warn(
            expected,
            "firewall configuration partially unreadable; cannot verify single active firewall",
            unreadable,
        );
    }
    match (ufw_enabled, nft_enabled) {
        (true, false) => CheckOutcome::pass(expected, "UFW enabled (ENABLED=yes)"),
        (false, true) => {
            CheckOutcome::pass(expected, "nftables enabled (/etc/nftables.conf + service)")
        }
        (false, false) => CheckOutcome::fail(
            expected,
            "neither UFW nor nftables is enabled",
            vec![
                "UFW is not enabled (ENABLED=yes missing in /etc/ufw/ufw.conf) and nftables.service is not enabled"
                    .to_string(),
            ],
        ),
        (true, true) => unreachable!(),
    }
}

fn is_ufw_enabled(content: &str) -> bool {
    let mut enabled = false;
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case("ENABLED") {
                enabled = v
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .eq_ignore_ascii_case("yes");
            }
        }
    }
    enabled
}

fn is_nftables_active(content: &str, view: &dyn SystemView) -> bool {
    let has_table = content.lines().any(|raw| {
        let line = raw.split('#').next().unwrap_or("").trim();
        line.starts_with("table ")
    });
    if !has_table {
        return false;
    }
    let masked = view
        .read_link(NFTABLES_UNIT)
        .is_ok_and(|t| t == "/dev/null");
    if masked {
        return false;
    }
    view.exists(NFTABLES_SYSINIT_WANTS) || view.exists(NFTABLES_MULTI_USER_WANTS)
}

fn eval_ufw_default_deny(view: &dyn SystemView) -> CheckOutcome {
    let expected = expected_label(FirewallConfigMode::DefaultDenyInput);
    let content = match view.read_to_string(UFW_DEFAULTS) {
        Ok(c) => c,
        Err(err) => {
            return CheckOutcome::warn(
                expected,
                format!("{UFW_DEFAULTS} unavailable"),
                vec![format!("{UFW_DEFAULTS}: {err}")],
            );
        }
    };

    let mut policy: Option<String> = None;
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "DEFAULT_INPUT_POLICY" {
                policy = Some(v.trim().trim_matches('"').trim_matches('\'').to_string());
            }
        }
    }

    match policy.as_deref() {
        Some(p) if p.eq_ignore_ascii_case("DROP") || p.eq_ignore_ascii_case("REJECT") => {
            CheckOutcome::pass(expected, format!("DEFAULT_INPUT_POLICY={p}"))
        }
        Some(p) => CheckOutcome::fail(
            expected,
            format!("DEFAULT_INPUT_POLICY={p}"),
            vec![format!(
                "/etc/default/ufw sets DEFAULT_INPUT_POLICY=\"{p}\" instead of DROP or REJECT"
            )],
        ),
        None => CheckOutcome::fail(
            expected,
            "DEFAULT_INPUT_POLICY not set in /etc/default/ufw",
            vec!["DEFAULT_INPUT_POLICY directive missing in /etc/default/ufw".to_string()],
        ),
    }
}

fn downgrade_pass_if_unreadable(outcome: CheckOutcome, unreadable: Vec<String>) -> CheckOutcome {
    if outcome.status == Status::Pass && !unreadable.is_empty() {
        return CheckOutcome::warn(
            outcome.expected.unwrap_or_default(),
            "active firewall compliant, but another firewall configuration is unreadable",
            unreadable,
        );
    }
    outcome
}

fn eval_nft_default_deny(content: &str) -> CheckOutcome {
    let expected = expected_label(FirewallConfigMode::DefaultDenyInput);
    let stripped: String = content
        .lines()
        .map(|raw| raw.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    let has_drop_input = stripped.split("chain ").skip(1).any(|rest| {
        let Some((_, after_open)) = rest.split_once('{') else {
            return false;
        };
        let block = after_open.split('}').next().unwrap_or("");
        block.contains("hook input")
            && (block.contains("policy drop") || block.contains("policy reject"))
    });
    if has_drop_input {
        CheckOutcome::pass(expected, "nftables input chain uses drop/reject policy")
    } else {
        CheckOutcome::fail(
            expected,
            "nftables input chain does not enforce policy drop/reject",
            vec!["/etc/nftables.conf is missing 'hook input ... policy drop;'".to_string()],
        )
    }
}

fn eval_ufw_loopback(view: &dyn SystemView) -> CheckOutcome {
    let expected = expected_label(FirewallConfigMode::LoopbackConfigured);
    let content = match view.read_to_string(UFW_BEFORE_RULES) {
        Ok(c) => c,
        Err(err) => {
            return CheckOutcome::warn(
                expected,
                format!("{UFW_BEFORE_RULES} unavailable"),
                vec![format!("{UFW_BEFORE_RULES}: {err}")],
            );
        }
    };

    let allows_lo = content.lines().any(|raw| {
        let line = raw.split('#').next().unwrap_or("").trim();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let has_positive_lo = tokens
            .windows(2)
            .enumerate()
            .any(|(idx, pair)| pair == ["-i", "lo"] && (idx == 0 || tokens[idx - 1] != "!"));
        let has_accept = tokens.windows(2).any(|pair| pair == ["-j", "ACCEPT"]);
        has_positive_lo && has_accept
    });
    let drops_spoof = content.lines().any(|raw| {
        let line = raw.split('#').next().unwrap_or("").trim();
        line.contains("127.0.0.0/8") && (line.contains("-j DROP") || line.contains("-j REJECT"))
    });

    if allows_lo && drops_spoof {
        CheckOutcome::pass(
            expected,
            "UFW before.rules allows lo and drops spoofed 127.0.0.0/8",
        )
    } else {
        let mut details = Vec::new();
        if !allows_lo {
            details.push("/etc/ufw/before.rules is missing '-i lo -j ACCEPT'".to_string());
        }
        if !drops_spoof {
            details.push(
                "/etc/ufw/before.rules is missing spoofed loopback drop for 127.0.0.0/8"
                    .to_string(),
            );
        }
        CheckOutcome::fail(expected, "UFW loopback rules incomplete", details)
    }
}

fn eval_nft_loopback(content: &str) -> CheckOutcome {
    let expected = expected_label(FirewallConfigMode::LoopbackConfigured);
    let mut allows_lo = false;
    let mut drops_spoof = false;

    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").to_ascii_lowercase();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("iif \"lo\" accept") || trimmed.contains("iifname \"lo\" accept") {
            allows_lo = true;
        }
        if trimmed.contains("127.0.0.0/8")
            && (trimmed.contains("drop") || trimmed.contains("reject"))
        {
            drops_spoof = true;
        }
    }

    if allows_lo && drops_spoof {
        CheckOutcome::pass(expected, "nftables allows lo and drops spoofed 127.0.0.0/8")
    } else {
        CheckOutcome::fail(
            expected,
            "nftables loopback rules incomplete",
            vec![
                "/etc/nftables.conf must allow 'iif \"lo\" accept' and drop spoofed '127.0.0.0/8'"
                    .to_string(),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Status;
    use crate::sys::RootFsSystemView;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn evaluates_ufw_enabled_default_deny_and_loopback() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/ufw")).expect("mkdir");
        fs::create_dir_all(dir.path().join("etc/default")).expect("mkdir");
        fs::write(dir.path().join("etc/ufw/ufw.conf"), "ENABLED=yes\n").expect("write");
        fs::write(
            dir.path().join("etc/default/ufw"),
            "DEFAULT_INPUT_POLICY=\"DROP\"\n",
        )
        .expect("write");
        fs::write(
            dir.path().join("etc/ufw/before.rules"),
            "-A ufw-before-input -i lo -j ACCEPT\n-A ufw-before-input -s 127.0.0.0/8 ! -i lo -j DROP\n",
        )
        .expect("write");

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        for mode in [
            FirewallConfigMode::SingleFirewallEnabled,
            FirewallConfigMode::DefaultDenyInput,
            FirewallConfigMode::LoopbackConfigured,
        ] {
            assert_eq!(
                evaluate(&FirewallConfigCheck { mode }, &view).status,
                Status::Pass
            );
        }
    }

    #[test]
    fn evaluates_nftables_and_flags_conflict_when_both_enabled() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/systemd/system/sysinit.target.wants"))
            .expect("mkdir");
        fs::write(
            dir.path()
                .join("etc/systemd/system/sysinit.target.wants/nftables.service"),
            "",
        )
        .expect("write");
        fs::write(
            dir.path().join("etc/nftables.conf"),
            "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iif \"lo\" accept\n    iif != \"lo\" ip saddr 127.0.0.0/8 drop\n  }\n}\n",
        )
        .expect("write");

        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        assert_eq!(
            evaluate(
                &FirewallConfigCheck {
                    mode: FirewallConfigMode::SingleFirewallEnabled
                },
                &view
            )
            .status,
            Status::Pass
        );
        assert_eq!(
            evaluate(
                &FirewallConfigCheck {
                    mode: FirewallConfigMode::DefaultDenyInput
                },
                &view
            )
            .status,
            Status::Pass
        );
        assert_eq!(
            evaluate(
                &FirewallConfigCheck {
                    mode: FirewallConfigMode::LoopbackConfigured
                },
                &view
            )
            .status,
            Status::Pass
        );

        // Enable UFW alongside nftables -> conflict FAIL!
        fs::create_dir_all(dir.path().join("etc/ufw")).expect("mkdir");
        fs::write(dir.path().join("etc/ufw/ufw.conf"), "ENABLED=yes\n").expect("write");
        assert_eq!(
            evaluate(
                &FirewallConfigCheck {
                    mode: FirewallConfigMode::SingleFirewallEnabled
                },
                &view
            )
            .status,
            Status::Fail
        );
    }

    #[test]
    fn warns_when_no_firewall_config_present() {
        let dir = tempdir().expect("tempdir");
        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        assert_eq!(
            evaluate(
                &FirewallConfigCheck {
                    mode: FirewallConfigMode::SingleFirewallEnabled
                },
                &view
            )
            .status,
            Status::Warn
        );
    }

    #[test]
    fn nft_loopback_ignores_comments_and_requires_drop_on_same_line() {
        let commented = "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    # iif \"lo\" accept\n    # iif != \"lo\" ip saddr 127.0.0.0/8 drop\n  }\n}\n";
        assert_eq!(eval_nft_loopback(commented).status, Status::Fail);

        let wrong_action = "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iif \"lo\" accept\n    ip saddr 127.0.0.0/8 accept\n  }\n}\n";
        assert_eq!(eval_nft_loopback(wrong_action).status, Status::Fail);
    }

    #[test]
    fn ufw_enabled_uses_last_assignment_and_unreadable_conf_warns() {
        assert!(!is_ufw_enabled("ENABLED=yes\nENABLED=no\n"));
        assert!(is_ufw_enabled("ENABLED=no\nENABLED=yes\n"));

        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/ufw")).expect("mkdir");
        fs::create_dir_all(dir.path().join("etc/systemd/system/sysinit.target.wants"))
            .expect("mkdir");
        fs::write(dir.path().join("etc/ufw/ufw.conf"), "ENABLED=yes\n").expect("write");
        fs::write(
            dir.path()
                .join("etc/systemd/system/sysinit.target.wants/nftables.service"),
            "",
        )
        .expect("write");
        fs::write(
            dir.path().join("etc/nftables.conf"),
            "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n  }\n}\n",
        )
        .expect("write");
        fs::write(
            dir.path().join(crate::sys::rootfs::FIXTURE_META_FILE),
            "[files.\"/etc/ufw/ufw.conf\"]\nunreadable = true\n",
        )
        .expect("overlay");

        let view = RootFsSystemView::from_root(dir.path())
            .and_then(RootFsSystemView::with_fixture_meta)
            .expect("view");
        for mode in [
            FirewallConfigMode::SingleFirewallEnabled,
            FirewallConfigMode::DefaultDenyInput,
        ] {
            assert_eq!(
                evaluate(&FirewallConfigCheck { mode }, &view).status,
                Status::Warn,
                "{mode:?}"
            );
        }
    }

    #[test]
    fn rejects_negated_ufw_loopback_and_supports_multiline_nft_chain() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("etc/ufw")).expect("mkdir");
        fs::write(
            dir.path().join("etc/ufw/before.rules"),
            "-A ufw-before-input ! -i lo -j ACCEPT\n-A ufw-before-input -s 127.0.0.0/8 ! -i lo -j DROP\n",
        )
        .expect("write");
        let view = RootFsSystemView::from_root(dir.path()).expect("view");
        assert_eq!(eval_ufw_loopback(&view).status, Status::Fail);

        let multiline = "table inet filter {\n  chain input {\n    type filter hook input priority 0;\n    policy drop;\n  }\n}\n";
        assert_eq!(eval_nft_default_deny(multiline).status, Status::Pass);

        let split_chains = "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy accept;\n  }\n  chain forward {\n    type filter hook forward priority 0; policy drop;\n  }\n}\n";
        assert_eq!(eval_nft_default_deny(split_chains).status, Status::Fail);
    }
}
