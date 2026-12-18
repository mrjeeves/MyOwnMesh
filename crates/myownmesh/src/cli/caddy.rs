//! `myownmesh install caddy [<domain>]` and `myownmesh caddy path`.
//!
//! The signaling relay (`myownmesh serve` with `services.signaling`
//! enabled) speaks plain `ws://`. To expose it publicly over `wss://`
//! it needs TLS termination in front, and Caddy is the least-friction
//! option: it provisions and renews a Let's Encrypt certificate on its
//! own. MyOwnMesh loads the TURN certificate from disk, enables
//! TURN-over-TCP, and converges the host firewall. These commands stand
//! that up without disturbing operator-owned Caddy configuration.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use clap::Subcommand;

use super::ctl;
use myownmesh_core::{config::TurnTlsConfig, MeshConfig, ServicesConfig};

/// `myownmesh install …`
#[derive(Subcommand, Debug)]
pub enum InstallCmd {
    /// Install signaling WSS plus TURN TCP/TLS and firewall rules.
    ///
    /// With no DOMAIN it prints the install steps for your OS plus the
    /// reverse-proxy snippet to paste. With a DOMAIN (e.g. `myownmesh
    /// install caddy myownmesh.com`) it does the lot: installs Caddy if
    /// it's missing, writes a Caddy site that terminates TLS on 443 and
    /// proxies WebSocket upgrades to your relay, enables native TLS for
    /// `turns:` on 5349, enables TURN UDP/TCP on 3478, and converges UFW
    /// or firewalld. Safe to re-run: it only touches fenced managed blocks
    /// and backs the Caddyfile up first.
    Caddy {
        /// Domain the relay is served on. Omit to just print the steps.
        domain: Option<String>,
        /// DNS name used for TURN TLS. Defaults to `turn.DOMAIN`.
        #[arg(long)]
        turn_domain: Option<String>,
        /// Routable address advertised in TURN allocations. When omitted,
        /// the installer resolves TURN_DOMAIN.
        #[arg(long)]
        public_ip: Option<String>,
        /// Caddy data directory containing certificates/ (read by the daemon).
        #[arg(long)]
        caddy_storage: Option<PathBuf>,
    },
}

/// `myownmesh caddy …`
#[derive(Subcommand, Debug)]
pub enum CaddyCmd {
    /// Print the path to the Caddyfile you edit for the reverse proxy.
    Path,
}

pub async fn run_install(cmd: InstallCmd) -> Result<()> {
    match cmd {
        InstallCmd::Caddy {
            domain,
            turn_domain,
            public_ip,
            caddy_storage,
        } => match domain {
            Some(d) => {
                install_and_configure(
                    &d,
                    turn_domain.as_deref(),
                    public_ip.as_deref(),
                    caddy_storage,
                )
                .await
            }
            None => {
                print_install_help();
                Ok(())
            }
        },
    }
}

pub async fn run_caddy(cmd: CaddyCmd) -> Result<()> {
    match cmd {
        CaddyCmd::Path => {
            let path = caddyfile_path();
            println!("{}", path.display());
            if !path.exists() {
                println!();
                println!("(doesn't exist yet — `myownmesh install caddy <domain>` creates it,");
                println!(" or make it by hand and add the block from `myownmesh install caddy`.)");
            }
            Ok(())
        }
    }
}

// ---- the "do it all" path ------------------------------------------------

async fn install_and_configure(
    domain: &str,
    turn_domain: Option<&str>,
    public_ip: Option<&str>,
    caddy_storage: Option<PathBuf>,
) -> Result<()> {
    let host = normalize_domain(domain);
    if host.is_empty() {
        anyhow::bail!("couldn't parse a domain out of {domain:?}");
    }
    let turn_host = turn_domain
        .map(normalize_domain)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("turn.{host}"));

    for name in [&host, &turn_host] {
        anyhow::ensure!(
            !name.is_empty()
                && name.split('.').all(|label| !label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')),
            "expected a plain DNS hostname, got {name:?}"
        );
    }
    println!("Setting up Caddy as a wss:// reverse proxy for the signaling relay.");
    println!("  domain : {host}  (TLS on 443)");
    println!("  TURN   : {turn_host} (UDP, TCP and native TLS)");
    println!();

    // 1. Ensure Caddy is present.
    if caddy_installed() {
        println!("✓ Caddy already installed.");
    } else {
        println!("Caddy not found — installing…");
        match try_install_caddy() {
            Ok(()) if caddy_installed() => println!("✓ Caddy installed."),
            Ok(()) => {
                println!();
                println!("Caddy still isn't on PATH. Finish the install, then re-run me:");
                print_manual_install_steps();
                anyhow::bail!("Caddy install incomplete");
            }
            Err(e) => {
                println!();
                println!("Couldn't install Caddy automatically: {e}");
                println!("Install it by hand, then re-run me:");
                print_manual_install_steps();
                anyhow::bail!("Caddy install incomplete");
            }
        }
    }

    // Read before writing anything. Existing proxies keep serving until
    // a native-capable daemon can read the corresponding key itself.
    let path = caddyfile_path();
    let existing = match std::fs::read_to_string(&path) {
        Ok(contents) => Some(contents),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let original = existing.as_deref().unwrap_or_default();
    let stripped = remove_legacy_turn(original, &turn_host)?;
    let migrating = stripped != original;
    let live = ctl::hosted_status().await?;
    anyhow::ensure!(!migrating || live.is_some(),
        "start the updated MyOwnMesh daemon under the same account before migrating the existing TURN proxy");
    let mut cfg = MeshConfig::load().context("read MyOwnMesh config")?;
    let previous = match &live {
        Some(data) => {
            serde_json::from_value(data["config"].clone()).context("read services from daemon")?
        }
        None => cfg.services.clone(),
    };
    let services = public_services(previous.clone(), &turn_host, public_ip, caddy_storage)?;
    let port = services.signaling.port;
    println!("  relay  : 127.0.0.1:{port}  (services.signaling, loopback)");
    let updated = upsert_managed_block(&stripped, &host, &turn_host, port)?;
    let changed = original != updated;
    let tls_port = services
        .turn
        .tls
        .as_ref()
        .expect("installer enables TLS")
        .port;
    anyhow::ensure!(
        !migrating || tls_port == 5349,
        "legacy TURN proxy requires TLS on 5349"
    );
    if changed {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        if existing.is_some() {
            let backup = backup_path(&path);
            std::fs::copy(&path, &backup)
                .with_context(|| format!("back up to {}", backup.display()))?;
            println!("• Backed up existing Caddyfile → {}", backup.display());
        }
    }

    let mut touched_caddy = false;
    let result: Result<()> = async {
        let mut ready = if let Some(snapshot) = &live {
            let data = ctl::apply_services(services.clone()).await?;
            let was_running = snapshot["status"]["turn_tls"]["running"] == true;
            check_handoff(&data["status"], migrating, was_running, &turn_host)?
        } else {
            false
        };
        if changed {
            touched_caddy = true;
            std::fs::write(&path, &updated).with_context(|| format!("write {}", path.display()))?;
        }
        if changed || !caddy_service_running() {
            reload_caddy(&path)?;
        }
        if migrating && !ready {
            wait_for_handoff().await?;
            ready = true;
        }
        if live.is_none() {
            cfg.services = services.clone();
            cfg.save().context("save config")?;
            println!("• Services saved. Start MyOwnMesh to serve TURN TLS.");
        } else if ready {
            println!("✓ MyOwnMesh is serving TURN TLS on TCP {tls_port}.");
        } else {
            println!("• TURN TLS pending. MyOwnMesh retries while Caddy issues the certificate. Check services status and the daemon log.");
        }
        Ok(())
    }.await;

    if let Err(error) = result {
        // Release the native port before restoring Caddy's listener. Always
        // attempt both restorations, even if the daemon became unreachable.
        if live.is_some() {
            if let Err(e) = ctl::apply_services(previous).await {
                eprintln!("Could not restore the previous daemon settings: {e:#}");
            }
        }
        if touched_caddy {
            if let Some(contents) = &existing {
                std::fs::write(&path, contents)
                    .with_context(|| format!("restore {}", path.display()))?;
                if let Err(e) = reload_caddy(&path) {
                    eprintln!("Caddyfile restored but reload failed: {e:#}");
                }
            } else {
                std::fs::remove_file(&path)?;
            }
        }
        return Err(error).context("public relay installation failed");
    }
    if migrating {
        println!("✓ Removed the managed Layer 4 route. Check any operator-owned modules before switching to the stock Caddy package.");
    }
    configure_firewall(
        services.turn.port,
        tls_port,
        services.turn.relay_port_min,
        services.turn.relay_port_max,
    );

    println!();
    println!("Signaling URL: wss://{host}");
    println!();
    println!("Two things still have to be true for TLS to come up:");
    println!("  • DNS — {host} and {turn_host} resolve to this server (TURN currently requires an IPv4 A record).");
    println!(
        "  • Firewall/cloud group: TCP 80,443,{},{tls_port}; UDP {} and {}:{}.",
        services.turn.port,
        services.turn.port,
        services.turn.relay_port_min,
        services.turn.relay_port_max
    );
    println!();
    println!(
        "Verify:  npx wscat -c wss://{host}   (a real WebSocket handshake — expect a connect)"
    );
    println!(
        "         openssl s_client -connect {turn_host}:{tls_port} -servername {turn_host} -verify_hostname {turn_host} -verify_return_error"
    );
    #[cfg(all(unix, not(target_os = "macos")))]
    println!(
        "If it doesn't answer:  sudo systemctl status caddy  ·  sudo journalctl -u caddy -n 50"
    );
    Ok(())
}

/// Fresh sites may still be waiting on ACME. Never dismantle an existing
/// working TLS route for an unreadable certificate or a failed service.
fn check_handoff(
    status: &serde_json::Value,
    migrating: bool,
    was_running: bool,
    host: &str,
) -> Result<bool> {
    anyhow::ensure!(
        status["turn"]["running"] == true && status["signaling"]["running"] == true,
        "TURN or signaling failed to start. Check the MyOwnMesh daemon log"
    );
    let tls = &status["turn_tls"];
    anyhow::ensure!(
        tls["enabled"] == true,
        "daemon did not enable native TURN TLS"
    );
    anyhow::ensure!(!migrating || tls["certificate_ready"] == true,
        "the daemon cannot load the TURN certificate for {host}. Check --caddy-storage, certificate validity and read access");
    let running = tls["running"] == true;
    anyhow::ensure!(
        !was_running || running,
        "previously active TURN TLS failed to restart"
    );
    Ok(running)
}

async fn wait_for_handoff() -> Result<()> {
    // Caddy owned the port during the daemon's first bind. Wait for the
    // daemon's ordinary retry instead of restarting the allocation engine.
    tokio::time::timeout(std::time::Duration::from_secs(12), async {
        loop {
            let data = ctl::hosted_status()
                .await?
                .context("daemon stopped during migration")?;
            if data["status"]["turn_tls"]["running"] == true {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        }
    })
    .await
    .context("MyOwnMesh failed to take over TCP 5349")?
}

fn default_storage() -> PathBuf {
    #[cfg(target_os = "linux")]
    if has_systemd_caddy() {
        return "/var/lib/caddy/.local/share/caddy".into();
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(dir).join("caddy");
    }
    let name = if cfg!(any(windows, target_os = "macos")) {
        "Caddy"
    } else {
        "caddy"
    };
    dirs::data_dir().unwrap_or_default().join(name)
}

fn public_services(
    mut services: ServicesConfig,
    turn_host: &str,
    public_ip: Option<&str>,
    storage: Option<PathBuf>,
) -> Result<ServicesConfig> {
    use std::net::{IpAddr, ToSocketAddrs};

    services.signaling.enabled = true;
    services.signaling.bind = "127.0.0.1".to_string();
    services.turn.enabled = true;
    services.turn.tcp_enabled = true;
    let tls = services.turn.tls.get_or_insert_with(TurnTlsConfig::default);
    tls.domain = turn_host.to_owned();
    if let Some(dir) = storage {
        anyhow::ensure!(
            dir.is_absolute(),
            "--caddy-storage must be an absolute path"
        );
        tls.caddy_storage = Some(dir);
        tls.cert_file = None;
        tls.key_file = None;
    } else if tls.caddy_storage.is_none() && tls.cert_file.is_none() && tls.key_file.is_none() {
        tls.caddy_storage = Some(default_storage());
    }
    anyhow::ensure!(
        tls.port != 0 && tls.port != services.turn.port,
        "TURN TLS requires a separate fixed TCP port"
    );
    if services.turn.relay_port_min == 0 {
        services.turn.relay_port_min = 49152;
        services.turn.relay_port_max = 65535;
    } else {
        services.turn.relay_port_max = services
            .turn
            .relay_port_max
            .max(services.turn.relay_port_min);
    }
    let resolved = public_ip
        .map(str::parse::<IpAddr>)
        .transpose()
        .context("parse --public-ip")?
        .or_else(|| {
            if services.turn.public_ip.trim().is_empty() {
                (turn_host, 0)
                    .to_socket_addrs()
                    .ok()?
                    .map(|address| address.ip())
                    .find(IpAddr::is_ipv4)
            } else {
                services.turn.public_ip.parse().ok()
            }
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "could not resolve {turn_host}; create its A record or pass --public-ip"
            )
        })?;
    services.turn.public_ip = resolved.to_string();
    Ok(services)
}

// ---- pure helpers (unit-tested) ------------------------------------------

/// Normalize a user-supplied domain/URL into a bare Caddy site address:
/// strip any scheme (`wss://`, `https://`, …), drop a path/query, and
/// trim a trailing dot. Leaves `host` or `host:port`.
fn normalize_domain(input: &str) -> String {
    let s = input.trim();
    let s = s
        .strip_prefix("wss://")
        .or_else(|| s.strip_prefix("ws://"))
        .or_else(|| s.strip_prefix("https://"))
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    s.trim().trim_end_matches('.').to_string()
}

fn begin_marker(host: &str) -> String {
    format!("# >>> myownmesh-managed: {host}")
}
fn end_marker(host: &str) -> String {
    format!("# <<< myownmesh-managed: {host}")
}

/// The site block for `host`: proxy only WebSocket upgrades to the local
/// relay, and answer everything else (browsers, scanners, health checks)
/// with a plain 200 instead of letting the WS-only relay reject them with
/// an EOF — which Caddy would otherwise log as a 502 on every stray hit.
fn site_block(host: &str, turn_host: &str, port: u16) -> String {
    format!(
        "{host} {{\n\
         \t@ws {{\n\
         \t\theader Connection *Upgrade*\n\
         \t\theader Upgrade websocket\n\
         \t}}\n\
         \thandle @ws {{\n\
         \t\treverse_proxy 127.0.0.1:{port}\n\
         \t}}\n\
         \thandle {{\n\
         \t\trespond \"MyOwnMesh signaling relay — connect over wss://\" 200\n\
         \t}}\n\
         }}\n\n\
         {turn_host} {{\n\
         \trespond \"MyOwnMesh TURN relay — use turn:/turns:, not HTTPS\" 200\n\
         }}\n"
    )
}

// Only recognize complete marker lines. A partial match could otherwise
// replace a different host (e.g. example.com.au) or discard operator data.
fn fenced(input: &str, begin: &str, end: &str) -> Result<Option<std::ops::Range<usize>>> {
    let mut start = None;
    let mut finish = None;
    let mut offset = 0;
    for line in input.split_inclusive('\n') {
        if line.trim() == begin {
            anyhow::ensure!(start.is_none() && finish.is_none(), "duplicate {begin}");
            start = Some(offset);
        }
        offset += line.len();
        if line.trim() == end {
            anyhow::ensure!(start.is_some() && finish.is_none(), "unexpected {end}");
            finish = Some(offset);
        }
    }
    match (start, finish) {
        (None, None) => Ok(None),
        (Some(a), Some(b)) => Ok(Some(a..b)),
        _ => anyhow::bail!("incomplete {begin} block"),
    }
}

fn remove_legacy_turn(existing: &str, turn_host: &str) -> Result<String> {
    const BEGIN: &str = "# >>> myownmesh-turn-layer4";
    const END: &str = "# <<< myownmesh-turn-layer4";
    let Some(mut range) = fenced(existing, BEGIN, END)? else {
        return Ok(existing.to_owned());
    };
    let expected = format!("{BEGIN} layer4 {{ tcp/:5349 {{ @turn tls sni {turn_host} route @turn {{ tls proxy tcp/127.0.0.1:3478 }} }} }} {END}");
    anyhow::ensure!(
        existing[range.clone()]
            .split_whitespace()
            .eq(expected.split_whitespace()),
        "unexpected legacy TURN proxy. Check --turn-domain and any manual changes before migrating"
    );
    // Drop an otherwise empty wrapper created by the old installer, while
    // leaving every line outside it (including operator comments) alone.
    let before = &existing[..range.start];
    let after = &existing[range.end..];
    if let (Some(open), Some(close)) = (
        before.split_inclusive('\n').next_back(),
        after.split_inclusive('\n').next(),
    ) {
        if open.trim() == "{" && close.trim() == "}" {
            range.start -= open.len();
            range.end += close.len();
        }
    }
    let mut out = existing.to_string();
    out.replace_range(range, "");
    Ok(out)
}

fn upsert_managed_block(existing: &str, host: &str, turn_host: &str, port: u16) -> Result<String> {
    let begin = begin_marker(host);
    let end = end_marker(host);
    let managed = format!("{begin}\n{}{end}\n", site_block(host, turn_host, port));
    let mut out = existing.to_string();
    if let Some(range) = fenced(existing, &begin, &end)? {
        out.replace_range(range, &managed);
    } else {
        if !out.is_empty() && !out.ends_with("\n\n") {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        out.push_str(&managed);
    }
    Ok(out)
}

fn backup_path(path: &Path) -> PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".bak-{ts}"));
    PathBuf::from(name)
}

fn indent(s: &str, pad: &str) -> String {
    let mut out = String::new();
    for line in s.lines() {
        out.push_str(pad);
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Resolved signaling port from config; falls back to the 4848 default
/// when there's no config file yet.
fn signaling_port() -> u16 {
    MeshConfig::load()
        .unwrap_or_default()
        .services
        .signaling
        .port
}

// ---- environment probing / actions (best-effort, all echoed) -------------

fn caddyfile_path() -> PathBuf {
    let candidates = caddyfile_candidates();
    for c in &candidates {
        if c.exists() {
            return c.clone();
        }
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("Caddyfile"))
}

fn caddyfile_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut v = Vec::new();
        if let Some(prefix) = brew_prefix() {
            v.push(PathBuf::from(format!("{prefix}/etc/Caddyfile")));
        }
        v.push(PathBuf::from("/opt/homebrew/etc/Caddyfile"));
        v.push(PathBuf::from("/usr/local/etc/Caddyfile"));
        v
    }
    #[cfg(target_os = "windows")]
    {
        vec![PathBuf::from(r"C:\Caddy\Caddyfile")]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        vec![PathBuf::from("/etc/caddy/Caddyfile")]
    }
}

#[cfg(target_os = "macos")]
fn brew_prefix() -> Option<String> {
    let out = Command::new("brew").arg("--prefix").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn caddy_installed() -> bool {
    Command::new("caddy")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn caddy_service_running() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    if has_systemd_caddy() {
        return Command::new("systemctl")
            .args(["is-active", "--quiet", "caddy"])
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
    }

    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], 2019)),
        std::time::Duration::from_millis(500),
    )
    .is_ok()
}

fn configure_firewall(turn_port: u16, turns_port: u16, relay_min: u16, relay_max: u16) {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let ufw_active = Command::new("ufw")
            .arg("status")
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).contains("Status: active"))
            .unwrap_or(false);
        if ufw_active {
            for rule in [
                "80/tcp".to_string(),
                "443/tcp".to_string(),
                format!("{turn_port}/udp"),
                format!("{turn_port}/tcp"),
                format!("{turns_port}/tcp"),
                format!("{relay_min}:{relay_max}/udp"),
            ] {
                run_sudo("ufw", &["allow", &rule]);
            }
            println!("✓ UFW rules converged.");
            return;
        }

        let firewalld_active = Command::new("systemctl")
            .args(["is-active", "firewalld"])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if firewalld_active {
            for rule in [
                "80/tcp".to_string(),
                "443/tcp".to_string(),
                format!("{turn_port}/udp"),
                format!("{turn_port}/tcp"),
                format!("{turns_port}/tcp"),
                format!("{relay_min}-{relay_max}/udp"),
            ] {
                run_sudo("firewall-cmd", &["--permanent", "--add-port", &rule]);
            }
            run_sudo("firewall-cmd", &["--reload"]);
            println!("✓ firewalld rules converged.");
            return;
        }
    }
    println!(
        "• No active UFW/firewalld detected. Open TCP 80,443,{turn_port},{turns_port} and UDP {turn_port},{relay_min}:{relay_max} in the host firewall and cloud security group."
    );
}

fn reload_caddy(path: &Path) -> Result<()> {
    let cfg = path.to_string_lossy().to_string();

    // Validate first so a typo in the merged file can't take down a
    // running relay. Never apply a configuration that failed validation.
    if !run_echo(
        "caddy",
        &["validate", "--config", &cfg, "--adapter", "caddyfile"],
    ) {
        anyhow::bail!(
            "Caddy rejected {}; the running configuration was not changed",
            path.display()
        );
    }

    // A packaged Caddy (apt / dnf, or Homebrew) runs as a *managed
    // service* that owns the config path we just wrote — and that
    // service is what has to start to bind :443 and provision the
    // certificate. A bare `caddy reload` only talks to an
    // already-running instance, and `caddy start` as a normal user
    // can't bind :443. So drive the service manager first; that's the
    // step that was missing when "TLS isn't working" after install.
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if has_systemd_caddy() {
            // Start now and at boot, then load our config (reload is
            // graceful; restart is the fallback if reload can't).
            run_sudo("systemctl", &["enable", "--now", "caddy"]);
            if run_sudo("timeout", &["15s", "systemctl", "reload", "caddy"]) || {
                // A Layer 4 connection can keep a Caddy reload draining
                // indefinitely. Clear only the reload control process,
                // then bound the restart as well.
                run_sudo("systemctl", &["kill", "--kill-who=control", "caddy"]);
                run_sudo("timeout", &["30s", "systemctl", "restart", "caddy"])
            } {
                println!("✓ Caddy service is running with the new config.");
                return Ok(());
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if which("brew") && run_echo("brew", &["services", "restart", "caddy"]) {
            println!("✓ Caddy service restarted with the new config.");
            return Ok(());
        }
    }

    // No managed service detected — reload a running instance, else
    // launch one in the background.
    if run_echo(
        "caddy",
        &["reload", "--config", &cfg, "--adapter", "caddyfile"],
    ) {
        println!("✓ Reloaded Caddy.");
        return Ok(());
    }
    println!("• Reload didn't take (Caddy may not be running yet) — starting it…");
    if run_echo(
        "caddy",
        &["start", "--config", &cfg, "--adapter", "caddyfile"],
    ) {
        println!("✓ Started Caddy.");
        return Ok(());
    }
    println!();
    println!("Couldn't start Caddy automatically. Start it yourself:");
    #[cfg(all(unix, not(target_os = "macos")))]
    println!("    sudo systemctl enable --now caddy && sudo systemctl reload caddy");
    #[cfg(target_os = "macos")]
    println!("    brew services restart caddy");
    println!(
        "  or in the foreground:  caddy run --config {} --adapter caddyfile",
        path.display()
    );
    anyhow::bail!("Caddy could not be started with the managed configuration")
}

/// Whether this box runs Caddy as a systemd service — the packaged
/// install path on Debian/Ubuntu/Fedora. If so, that service (not a
/// bare `caddy` invocation) is what owns binding :443 and renewing the
/// cert, so the installer drives it through `systemctl`.
#[cfg(all(unix, not(target_os = "macos")))]
fn has_systemd_caddy() -> bool {
    if !which("systemctl") {
        return false;
    }
    Command::new("systemctl")
        .args(["list-unit-files", "caddy.service"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("caddy.service"))
        .unwrap_or(false)
}

fn try_install_caddy() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        if which("brew") {
            if run_echo("brew", &["install", "caddy"]) {
                return Ok(());
            }
            anyhow::bail!("`brew install caddy` failed");
        }
        anyhow::bail!("Homebrew not found — install it from https://brew.sh first");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if which("pacman") && run_sudo("pacman", &["-S", "--noconfirm", "caddy"]) {
            return Ok(());
        }
        if which("dnf") && run_sudo("dnf", &["install", "-y", "caddy"]) {
            return Ok(());
        }
        if which("zypper") && run_sudo("zypper", &["install", "-y", "caddy"]) {
            return Ok(());
        }
        if which("apt-get") && install_caddy_apt() {
            return Ok(());
        }
        anyhow::bail!("no supported package manager produced caddy");
    }
    #[cfg(target_os = "windows")]
    {
        if which("choco") && run_echo("choco", &["install", "caddy", "-y"]) {
            return Ok(());
        }
        if which("scoop") && run_echo("scoop", &["install", "caddy"]) {
            return Ok(());
        }
        anyhow::bail!("install Chocolatey or Scoop, or grab Caddy from caddyserver.com");
    }
    #[cfg(not(any(unix, windows)))]
    {
        anyhow::bail!("unsupported platform — see https://caddyserver.com/docs/install");
    }
}

/// Debian/Ubuntu don't ship a current Caddy without its official APT
/// repo. These are the upstream steps verbatim (caddyserver.com).
#[cfg(all(unix, not(target_os = "macos")))]
fn install_caddy_apt() -> bool {
    run_sudo(
        "apt-get",
        &[
            "install",
            "-y",
            "debian-keyring",
            "debian-archive-keyring",
            "apt-transport-https",
            "curl",
        ],
    ) && run_sh(
        "curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
         | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg",
    ) && run_sh(
        "curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
         | sudo tee /etc/apt/sources.list.d/caddy-stable.list",
    ) && run_sudo("apt-get", &["update"])
        && run_sudo("apt-get", &["install", "-y", "caddy"])
}

/// Run a command, echoing it first; returns whether it succeeded.
fn run_echo(cmd: &str, args: &[&str]) -> bool {
    println!("    $ {cmd} {}", args.join(" "));
    match Command::new(cmd).args(args).status() {
        Ok(s) => s.success(),
        Err(e) => {
            println!("      ({cmd} failed to launch: {e})");
            false
        }
    }
}

/// Like [`run_echo`] but prefixes `sudo` unless we're already root.
#[cfg(all(unix, not(target_os = "macos")))]
fn run_sudo(cmd: &str, args: &[&str]) -> bool {
    if is_root() {
        run_echo(cmd, args)
    } else {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push(cmd);
        full.extend_from_slice(args);
        run_echo("sudo", &full)
    }
}

/// Run a shell pipeline (echoed). Used for the APT key/repo steps that
/// need a pipe; the privileged commands inside carry their own `sudo`.
#[cfg(all(unix, not(target_os = "macos")))]
fn run_sh(script: &str) -> bool {
    println!("    $ {script}");
    Command::new("sh")
        .arg("-c")
        .arg(script)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

fn which(cmd: &str) -> bool {
    #[cfg(unix)]
    {
        Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {cmd}"))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        Command::new("where")
            .arg(cmd)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}

// ---- printed guidance ----------------------------------------------------

fn print_install_help() {
    let port = signaling_port();
    let path = caddyfile_path();
    println!(
        "Stock Caddy serves WSS and manages certificates. MyOwnMesh serves TURN TLS on TCP 5349."
    );
    println!();
    println!("1) Install Caddy:");
    print_manual_install_steps();
    println!();
    println!("2) Merge this into your Caddyfile ({}):", path.display());
    println!();
    print!(
        "{}",
        indent(
            &upsert_managed_block("", "your-domain.example", "turn.your-domain.example", port)
                .expect("built-in Caddy template"),
            "    ",
        )
    );
    println!();
    println!(
        "3) Validate and reload:  caddy validate --config {} --adapter caddyfile && caddy reload --config {} --adapter caddyfile",
        path.display(),
        path.display()
    );
    println!();
    println!("4) Set services.turn.tls.domain and services.turn.tls.caddy_storage, enable services.turn.tcp_enabled and open TCP 80,443,3478,5349 plus UDP 3478 and your relay range in both host and provider firewalls.");
    println!();
    println!("Or let me converge all of it for you:");
    println!("    sudo myownmesh install caddy your-domain.example --turn-domain turn.your-domain.example --public-ip 203.0.113.7");
    println!();
    println!("(`myownmesh caddy path` prints just the Caddyfile location.)");
}

fn print_manual_install_steps() {
    #[cfg(target_os = "macos")]
    {
        println!("    brew install caddy");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        println!("    # Debian/Ubuntu:");
        println!("    sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https curl");
        println!("    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg");
        println!("    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list");
        println!("    sudo apt update && sudo apt install -y caddy");
        println!("    # Fedora:  sudo dnf install -y caddy");
        println!("    # Arch:    sudo pacman -S caddy");
    }
    #[cfg(target_os = "windows")]
    {
        println!("    choco install caddy        (or: scoop install caddy)");
    }
    #[cfg(not(any(unix, windows)))]
    {
        println!("    See https://caddyserver.com/docs/install");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_scheme_and_path() {
        assert_eq!(normalize_domain("wss://myownmesh.com"), "myownmesh.com");
        assert_eq!(
            normalize_domain("https://myownmesh.com/foo"),
            "myownmesh.com"
        );
        assert_eq!(normalize_domain("  myownmesh.com/  "), "myownmesh.com");
        assert_eq!(normalize_domain("ws://host:4848"), "host:4848");
        assert_eq!(normalize_domain("myownmesh.com."), "myownmesh.com");
    }

    #[test]
    fn site_block_targets_local_relay() {
        let b = site_block("myownmesh.com", "turn.myownmesh.com", 4848);
        assert!(b.contains("myownmesh.com {"));
        assert!(b.contains("reverse_proxy 127.0.0.1:4848"));
        // Only WebSocket upgrades are proxied; plain hits get a 200 so a
        // WS-only relay's EOF doesn't surface as a 502 on every stray hit.
        assert!(b.contains("header Connection *Upgrade*"));
        assert!(b.contains("handle @ws {"));
        assert!(b.contains("respond \"MyOwnMesh signaling relay"));
    }

    #[test]
    fn stock_caddy_is_idempotent_and_updates_only_our_host() {
        let user = "# note\n{\n\temail ops@example.com\n}\n\n# >>> myownmesh-managed: example.com.au\nexample.com.au {}\n# <<< myownmesh-managed: example.com.au\n";
        let add =
            |s: &str, p| upsert_managed_block(s, "example.com", "turn.example.com", p).unwrap();
        let out = add(user, 4848);
        assert!(out.starts_with(user));
        assert!(!out.contains("layer4"));
        assert!(out.contains("turn.example.com {"));
        assert_eq!(add(&out, 4848), out);
        let changed = add(&out, 9000);
        assert!(changed.starts_with(user));
        assert_eq!(changed.matches("reverse_proxy 127.0.0.1:9000").count(), 1);
        assert!(!changed.contains("4848"));
    }

    const LEGACY: &str = "\t# >>> myownmesh-turn-layer4\n\tlayer4 {\n\t\ttcp/:5349 {\n\t\t\t@turn tls sni turn.example.com\n\t\t\troute @turn {\n\t\t\t\ttls\n\t\t\t\tproxy tcp/127.0.0.1:3478\n\t\t\t}\n\t\t}\n\t}\n\t# <<< myownmesh-turn-layer4\n";

    #[test]
    fn migration_only_removes_our_route_and_empty_wrapper() {
        let remove = |s: &str| remove_legacy_turn(s, "turn.example.com");
        let bare = format!("# keep\n{{\n{LEGACY}}}\nsite {{}}\n");
        assert_eq!(remove(&bare).unwrap(), "# keep\nsite {}\n");
        let operator = "# keep\n{\n    email ops@example.com\n    layer4 { tcp/:8000 { proxy 127.0.0.1:80 } }\n";
        let mixed = format!("{operator}{LEGACY}}}\nsite {{}}\n").replace('\n', "\r\n");
        let expected = format!("{operator}}}\nsite {{}}\n").replace('\n', "\r\n");
        assert_eq!(remove(&mixed).unwrap(), expected);
        assert_eq!(remove(&expected).unwrap(), expected);
        assert!(remove(&bare.replace("5349", "5348")).is_err());
        assert!(remove_legacy_turn(&bare, "other.example.com").is_err());
        assert!(remove(&bare.repeat(2)).is_err());
        assert!(remove(&bare.replace("<<<", "xxx")).is_err());
    }

    #[test]
    fn only_first_install_can_wait_for_acme() {
        use serde_json::json;
        let mut status = json!({"turn":{"running":true},"signaling":{"running":true}});
        let check = |value: &serde_json::Value, migrating, active| {
            check_handoff(value, migrating, active, "turn.example.com")
        };
        assert!(check(&status, true, false).is_err());
        status["turn_tls"] = json!({"enabled":true,"certificate_ready":false,"running":false});
        assert!(!check(&status, false, false).unwrap());
        assert!(check(&status, true, false).is_err());
        assert!(check(&status, false, true).is_err());
        status["turn_tls"]["certificate_ready"] = json!(true);
        assert!(!check(&status, true, false).unwrap());
        status["turn_tls"]["running"] = json!(true);
        assert!(check(&status, true, false).unwrap());
        status["turn"]["running"] = json!(false);
        assert!(check(&status, true, false).is_err());
    }

    #[test]
    fn preserve_existing_credentials_range_and_paths() {
        let mut prev = ServicesConfig::default();
        prev.turn.credentials[0].username = "operator".to_string();
        prev.turn.relay_port_min = 45000;
        prev.turn.relay_port_max = 45500;
        prev.turn.tls = Some(TurnTlsConfig {
            cert_file: Some("chain".into()),
            key_file: Some("key".into()),
            ..Default::default()
        });
        let new =
            public_services(prev.clone(), "turn.example.com", Some("192.0.2.1"), None).unwrap();
        assert_eq!(new.turn.credentials, prev.turn.credentials);
        assert_eq!(
            (new.turn.relay_port_min, new.turn.relay_port_max),
            (45000, 45500)
        );
        let tls = new.turn.tls.as_ref().unwrap();
        assert_eq!(tls.key_file, Some("key".into()));
        assert_eq!(tls.port, 5349);
        assert!(tls.caddy_storage.is_none());
        assert_eq!(
            public_services(new.clone(), "turn.example.com", None, None).unwrap(),
            new
        );
    }
}
