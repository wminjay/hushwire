use std::process::Command;

use anyhow::Context;
use tracing::{info, warn};

/// Manages NAT and forwarding rules for an exit node.
#[derive(Debug)]
pub struct FirewallManager {
    tun_name: String,
    subnet: String,
    subnet_v6: Option<String>,
    original_ip_forward: Option<String>,
    original_ip6_forward: Option<String>,
    rules: Vec<IptablesRule>,
}

#[derive(Clone, Debug)]
struct IptablesRule {
    binary: &'static str,
    table: Option<String>,
    chain: String,
    spec: Vec<String>,
}

impl FirewallManager {
    pub fn new(tun_name: String, subnet: String, subnet_v6: Option<String>) -> Self {
        Self {
            tun_name,
            subnet,
            subnet_v6,
            original_ip_forward: None,
            original_ip6_forward: None,
            rules: Vec::new(),
        }
    }

    /// Enable forwarding and NAT for the tunnel subnet(s).
    pub fn setup(&mut self) -> anyhow::Result<()> {
        let tun_name = self.tun_name.clone();
        let subnet = self.subnet.clone();
        let subnet_v6 = self.subnet_v6.clone();
        info!(%subnet, ?subnet_v6, tun = %tun_name, "configuring exit-node firewall");

        self.enable_ip_forward()?;

        // NAT/masquerade IPv4 traffic from tunnel subnet to any interface except the tunnel itself.
        self.add_rule(
            "iptables",
            Some("nat"),
            "POSTROUTING",
            &["-s", &subnet, "!", "-o", &tun_name, "-j", "MASQUERADE"],
        )?;

        // Allow IPv4 forwarding into and out of the tunnel.
        self.add_rule(
            "iptables",
            None,
            "FORWARD",
            &["-i", &tun_name, "-j", "ACCEPT"],
        )?;
        self.add_rule(
            "iptables",
            None,
            "FORWARD",
            &["-o", &tun_name, "-j", "ACCEPT"],
        )?;
        // Clamp TCP MSS to PMTU across the 1280-MTU tunnel to prevent PMTU blackholes.
        self.try_add_rule(
            "iptables",
            Some("mangle"),
            "FORWARD",
            &[
                "-i",
                &tun_name,
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
        );
        self.try_add_rule(
            "iptables",
            Some("mangle"),
            "FORWARD",
            &[
                "-o",
                &tun_name,
                "-p",
                "tcp",
                "--tcp-flags",
                "SYN,RST",
                "SYN",
                "-j",
                "TCPMSS",
                "--clamp-mss-to-pmtu",
            ],
        );

        if let Some(subnet_v6) = subnet_v6 {
            self.enable_ip6_forward()?;
            self.add_rule(
                "ip6tables",
                Some("nat"),
                "POSTROUTING",
                &["-s", &subnet_v6, "!", "-o", &tun_name, "-j", "MASQUERADE"],
            )?;
            self.add_rule(
                "ip6tables",
                None,
                "FORWARD",
                &["-i", &tun_name, "-j", "ACCEPT"],
            )?;
            self.add_rule(
                "ip6tables",
                None,
                "FORWARD",
                &["-o", &tun_name, "-j", "ACCEPT"],
            )?;
            self.try_add_rule(
                "ip6tables",
                Some("mangle"),
                "FORWARD",
                &[
                    "-i",
                    &tun_name,
                    "-p",
                    "tcp",
                    "--tcp-flags",
                    "SYN,RST",
                    "SYN",
                    "-j",
                    "TCPMSS",
                    "--clamp-mss-to-pmtu",
                ],
            );
            self.try_add_rule(
                "ip6tables",
                Some("mangle"),
                "FORWARD",
                &[
                    "-o",
                    &tun_name,
                    "-p",
                    "tcp",
                    "--tcp-flags",
                    "SYN,RST",
                    "SYN",
                    "-j",
                    "TCPMSS",
                    "--clamp-mss-to-pmtu",
                ],
            );
        }

        Ok(())
    }

    /// Remove all rules that were added.
    pub fn cleanup(&self) {
        info!(rules = self.rules.len(), "cleaning up firewall rules");
        for rule in &self.rules {
            if let Err(e) = del_iptables_rule(rule) {
                warn!(?rule, error = %e, "failed to delete firewall rule");
            }
        }

        if let Some(ref original) = self.original_ip_forward {
            if let Err(e) = write_ip_forward(original) {
                warn!(error = %e, "failed to restore ip_forward");
            }
        }
        if let Some(ref original) = self.original_ip6_forward {
            if let Err(e) = write_ip6_forward(original) {
                warn!(error = %e, "failed to restore ipv6 forwarding");
            }
        }
    }

    fn enable_ip_forward(&mut self) -> anyhow::Result<()> {
        self.original_ip_forward = read_ip_forward().ok();
        if self.original_ip_forward.as_deref() != Some("1") {
            info!("enabling IPv4 forwarding");
            write_ip_forward("1")?;
        }
        Ok(())
    }

    fn enable_ip6_forward(&mut self) -> anyhow::Result<()> {
        self.original_ip6_forward = read_ip6_forward().ok();
        if self.original_ip6_forward.as_deref() != Some("1") {
            info!("enabling IPv6 forwarding");
            write_ip6_forward("1")?;
        }
        Ok(())
    }

    fn add_rule(
        &mut self,
        binary: &'static str,
        table: Option<&str>,
        chain: &str,
        spec: &[&str],
    ) -> anyhow::Result<()> {
        let status = run_iptables(binary, table, chain, "-A", spec)?;
        if !status.success() {
            anyhow::bail!("{binary} -A failed");
        }
        self.rules.push(IptablesRule {
            binary,
            table: table.map(String::from),
            chain: chain.to_string(),
            spec: spec.iter().map(|s| s.to_string()).collect(),
        });
        Ok(())
    }

    fn try_add_rule(
        &mut self,
        binary: &'static str,
        table: Option<&str>,
        chain: &str,
        spec: &[&str],
    ) {
        if let Err(error) = self.add_rule(binary, table, chain, spec) {
            warn!(binary, ?table, chain, ?spec, %error, "optional firewall rule unavailable");
        }
    }
}

fn run_iptables(
    binary: &'static str,
    table: Option<&str>,
    chain: &str,
    action: &str,
    spec: &[&str],
) -> anyhow::Result<std::process::ExitStatus> {
    let mut args = Vec::new();
    if let Some(t) = table {
        args.push("-t");
        args.push(t);
    }
    args.push(action);
    args.push(chain);
    for s in spec {
        args.push(s);
    }
    Command::new(binary)
        .args(&args)
        .status()
        .with_context(|| format!("running {binary} {action} {chain}"))
}

fn del_iptables_rule(rule: &IptablesRule) -> anyhow::Result<()> {
    let spec: Vec<&str> = rule.spec.iter().map(|s| s.as_str()).collect();
    let status = run_iptables(rule.binary, rule.table.as_deref(), &rule.chain, "-D", &spec)?;
    if !status.success() {
        anyhow::bail!("{} -D failed", rule.binary);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_ip_forward() -> anyhow::Result<String> {
    let value = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .context("reading /proc/sys/net/ipv4/ip_forward")?;
    Ok(value.trim().to_string())
}

#[cfg(target_os = "linux")]
fn write_ip_forward(val: &str) -> anyhow::Result<()> {
    let status = Command::new("sysctl")
        .args(["-w", &format!("net.ipv4.ip_forward={val}")])
        .status()
        .context("running sysctl")?;
    if !status.success() {
        anyhow::bail!("sysctl failed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_ip6_forward() -> anyhow::Result<String> {
    let value = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
        .context("reading /proc/sys/net/ipv6/conf/all/forwarding")?;
    Ok(value.trim().to_string())
}

#[cfg(target_os = "linux")]
fn write_ip6_forward(val: &str) -> anyhow::Result<()> {
    let status = Command::new("sysctl")
        .args(["-w", &format!("net.ipv6.conf.all.forwarding={val}")])
        .status()
        .context("running sysctl")?;
    if !status.success() {
        anyhow::bail!("sysctl failed");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_ip_forward() -> anyhow::Result<String> {
    let output = Command::new("sysctl")
        .args(["-n", "net.inet.ip.forwarding"])
        .output()
        .context("running sysctl")?;
    if !output.status.success() {
        anyhow::bail!("sysctl failed");
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "macos")]
fn write_ip_forward(val: &str) -> anyhow::Result<()> {
    let status = Command::new("sysctl")
        .args(["-w", &format!("net.inet.ip.forwarding={val}")])
        .status()
        .context("running sysctl")?;
    if !status.success() {
        anyhow::bail!("sysctl failed");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_ip6_forward() -> anyhow::Result<String> {
    let output = Command::new("sysctl")
        .args(["-n", "net.inet6.ip6.forwarding"])
        .output()
        .context("running sysctl")?;
    if !output.status.success() {
        anyhow::bail!("sysctl failed");
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "macos")]
fn write_ip6_forward(val: &str) -> anyhow::Result<()> {
    let status = Command::new("sysctl")
        .args(["-w", &format!("net.inet6.ip6.forwarding={val}")])
        .status()
        .context("running sysctl")?;
    if !status.success() {
        anyhow::bail!("sysctl failed");
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_ip_forward() -> anyhow::Result<String> {
    anyhow::bail!("ip_forward inspection not implemented on this OS")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn write_ip_forward(_val: &str) -> anyhow::Result<()> {
    anyhow::bail!("ip_forward modification not implemented on this OS")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_ip6_forward() -> anyhow::Result<String> {
    anyhow::bail!("ip6_forward inspection not implemented on this OS")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn write_ip6_forward(_val: &str) -> anyhow::Result<()> {
    anyhow::bail!("ip6_forward modification not implemented on this OS")
}

/// Compute the subnet CIDR from an IPv4 interface address (e.g. 10.77.0.1/24 -> 10.77.0.0/24).
pub fn subnet_cidr(addr: &ipnet::Ipv4Net) -> String {
    format!("{}/{}", addr.network(), addr.prefix_len())
}

/// Compute the subnet CIDR from an IPv6 interface address (e.g. fd77::1/64 -> fd77::/64).
pub fn subnet_v6_cidr(addr: &ipnet::Ipv6Net) -> String {
    format!("{}/{}", addr.network(), addr.prefix_len())
}
