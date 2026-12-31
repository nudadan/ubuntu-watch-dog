//! Safe nftables ruleset manager for WatchDog.
//!
//! Creates an isolated `table inet watchdog` using `queue num <N> bypass`
//! so traffic is NEVER blackholed if the daemon stops unexpectedly, and exempts
//! WatchDog's own enrichment sockets via `SO_MARK = 0x5744`.

use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{anyhow, Context, Result};
use tracing::{info, warn};

/// Firewall mark (`"WD"` in ASCII hex) applied to WatchDog's own GeoIP/DNS sockets
/// so the daemon never intercepts its own enrichment requests.
pub const WATCHDOG_SO_MARK: u32 = 0x5744;

pub struct NftManager {
    active: bool,
}

impl NftManager {
    pub fn new() -> Self {
        Self { active: false }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Install or reload the `inet watchdog` nftables table.
    pub fn apply(
        &mut self,
        main_queue: u16,
        dns_tap_queue: u16,
        monitor_loopback: bool,
    ) -> Result<()> {
        // Delete existing table first (ignore error if it does not exist)
        let _ = self.delete_table_raw();

        let lo_in = if monitor_loopback {
            "# loopback monitoring enabled"
        } else {
            "iifname \"lo\" accept"
        };
        let lo_out = if monitor_loopback {
            "# loopback monitoring enabled"
        } else {
            "oifname \"lo\" accept"
        };

        let ruleset = format!(
            r#"table inet watchdog {{
    chain input {{
        type filter hook input priority 0; policy accept;
        {lo_in}
        meta mark 0x{mark:x} accept
        udp sport 53 queue num {dns_q} bypass
        ct state established,related accept
        ct state new queue num {main_q} bypass
    }}

    chain output {{
        type filter hook output priority 0; policy accept;
        {lo_out}
        meta mark 0x{mark:x} accept
        ct state established,related accept
        ct state new queue num {main_q} bypass
    }}
}}
"#,
            lo_in = lo_in,
            lo_out = lo_out,
            mark = WATCHDOG_SO_MARK,
            dns_q = dns_tap_queue,
            main_q = main_queue,
        );

        let nft_bin = find_nft_bin();
        let mut child = Command::new(&nft_bin)
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("Failed to spawn {nft_bin}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(ruleset.as_bytes())
                .context("Failed writing nftables ruleset to stdin")?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!("nft failed to load WatchDog ruleset: {stderr}"));
        }

        self.active = true;
        info!(
            "Loaded nftables table 'inet watchdog' (main_queue={}, dns_tap_queue={}, monitor_loopback={})",
            main_queue, dns_tap_queue, monitor_loopback
        );
        Ok(())
    }

    pub fn teardown(&mut self) {
        if self.active {
            if let Err(e) = self.delete_table_raw() {
                warn!("Could not delete nftables table 'inet watchdog': {e}");
            } else {
                info!("Removed nftables table 'inet watchdog'");
            }
            self.active = false;
        }
    }

    fn delete_table_raw(&self) -> Result<()> {
        let nft_bin = find_nft_bin();
        let output = Command::new(&nft_bin)
            .args(["delete", "table", "inet", "watchdog"])
            .output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(anyhow!(
                "{}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }
}

impl Drop for NftManager {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn find_nft_bin() -> String {
    for path in ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"] {
        if std::path::Path::new(path).exists() {
            return path.to_string();
        }
    }
    "nft".to_string()
}
