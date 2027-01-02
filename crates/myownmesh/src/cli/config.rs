//! `myownmesh config …` — config-file helpers.

use std::process::Command;

use anyhow::{Context, Result};
use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Print the config path. Useful for chaining with $EDITOR.
    Path,
    /// Print config as JSON. Protected profiles redact TURN passwords.
    Show,
    /// Open the config file in $EDITOR. Falls back to $VISUAL,
    /// then `vi` / `notepad` on Windows.
    Edit,
}

pub async fn run(cmd: ConfigCmd) -> Result<()> {
    let path = myownmesh_core::dirs::config_path().context("resolve config path")?;
    match cmd {
        ConfigCmd::Path => println!("{}", path.display()),
        ConfigCmd::Show => {
            let mut cfg = myownmesh_core::MeshConfig::load().context("load config")?;
            if protected()? {
                for entry in &mut cfg.services.turn.credentials {
                    entry.password = "[protected]".into();
                }
                for network in &mut cfg.networks {
                    for server in &mut network.turn_servers {
                        if let Some(secret) = &mut server.credential {
                            *secret = "[protected]".into();
                        }
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&cfg)?);
        }
        ConfigCmd::Edit => {
            let reseal = protected()?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            if !path.exists() {
                let cfg = myownmesh_core::MeshConfig::default();
                cfg.save().context("write default config")?;
            }
            let editor = std::env::var("EDITOR")
                .or_else(|_| std::env::var("VISUAL"))
                .unwrap_or_else(|_| {
                    if cfg!(windows) {
                        "notepad".to_string()
                    } else {
                        "vi".to_string()
                    }
                });
            let status = Command::new(&editor)
                .arg(&path)
                .status()
                .with_context(|| format!("spawn editor '{editor}'"))?;
            if !status.success() {
                anyhow::bail!("editor exited with non-zero status");
            }
            if reseal {
                // Keep the edited file intact if it no longer parses.
                let _: myownmesh_core::MeshConfig = serde_json::from_slice(&std::fs::read(&path)?)?;
                myownmesh_core::MeshConfig::load()?.save()?;
            }
        }
    }
    Ok(())
}

fn protected() -> Result<bool> {
    Ok(myownmesh_secrets::Store::load(&myownmesh_core::dirs::secrets_dir()?)?.protected())
}
