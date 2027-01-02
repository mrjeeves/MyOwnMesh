//! `myownmesh identity …` — inspect and edit the local device
//! identity. Lives in the bin (not the lib) so the library doesn't
//! depend on `clap` or any specific CLI shape.

use anyhow::{Context, Result};
use clap::Subcommand;
use myownmesh_core::{dirs, identity, MeshConfig};
use myownmesh_secrets::{service, Store};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(clap::Args, Debug)]
pub struct Protection {
    /// Select the account that must unlock the profile after reboot.
    #[arg(long, default_value="auto", value_parser=["auto","windows-machine","windows-user","keychain","secret-service","systemd","systemd-user"])]
    backend: String,
    /// Passphrase-encrypted recovery key. Keep separate from the profile.
    #[arg(long)]
    recovery_file: PathBuf,
}

#[derive(Subcommand, Debug)]
pub enum IdentityCmd {
    /// Print this device's Device ID (pubkey + display suffix).
    Show,
    /// Set the device label surfaced to peers.
    SetLabel { label: String },
    /// Show active storage without printing any credentials.
    Storage,
    /// Protect an existing profile. Stop the daemon and its clients first.
    Protect(Protection),
    /// Bind a copied protected profile to this machine without changing its ID.
    Recover(Protection),
    /// Complete a previously interrupted migration with the configured provider.
    FinishProtection,
    /// Discard an uncommitted provider check. Active storage stays unchanged.
    CancelProtection,
    #[command(hide = true)]
    VerifyService,
}

fn complete_or_stage(dir: &std::path::Path) -> Result<()> {
    if service::pending(dir)? {
        println!("Pending service verification. Start the installed service, then stop it and run myownmesh identity finish-protection. Active storage is unchanged.");
        return Ok(());
    }
    migrate().context(
        "profile activated. Fix the error and run identity finish-protection before restarting",
    )
}

fn migrate() -> Result<()> {
    let dir = dirs::secrets_dir()?;
    let store = Store::load(&dir)?;
    anyhow::ensure!(store.protected(), "no active profile key");
    let id = identity::load_or_create()?;
    myownmesh_core::custody::protect_existing()?;
    let path = dirs::config_path()?;
    if path.try_exists()? {
        // Do not invoke the daemon's automatic corrupt-config quarantine here.
        let _: MeshConfig = serde_json::from_slice(&std::fs::read(path)?)?;
        MeshConfig::load()?.save()?;
    }
    println!("{} · {}", id.display_id(), store.provider());
    Ok(())
}

pub async fn run(cmd: IdentityCmd) -> Result<()> {
    match cmd {
        IdentityCmd::Storage => {
            let dir = dirs::secrets_dir()?;
            if service::pending(&dir)? {
                match service::verified(&dir){
                    Ok(true)=>println!("Service verified. Stop services and run myownmesh identity finish-protection."),
                    Ok(false)=>{},
                    Err(e)=>println!("Pending service verification: {e}"),
                }
            }
            let store = Store::load(&dir)?;
            println!("Profile storage: {}", store.provider());
        }
        IdentityCmd::Protect(opts) => {
            let dir = dirs::secrets_dir()?;
            anyhow::ensure!(
                dir.join("identity.json").try_exists()?,
                "set up the device identity first"
            );
            anyhow::ensure!(
                !Store::load(&dir)?.protected(),
                "already protected. Use finish-protection to retry migration"
            );
            identity::load_or_create()?;
            println!(
                "Selected provider: {}",
                service::selected_provider(&dir, &opts.backend)?
            );
            let pass = Zeroizing::new(rpassword::prompt_password(
                "Recovery passphrase (16+ bytes): ",
            )?);
            let confirm = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
            anyhow::ensure!(pass == confirm, "passphrases differ");
            Store::provision(&dir, &opts.backend, &opts.recovery_file, pass.as_bytes())?;
            complete_or_stage(&dir)?;
        }
        IdentityCmd::Recover(opts) => {
            let dir = dirs::secrets_dir()?;
            anyhow::ensure!(
                dir.join("identity.json").try_exists()?,
                "copy the original profile first"
            );
            println!(
                "Selected provider: {}",
                service::selected_provider(&dir, &opts.backend)?
            );
            let pass = Zeroizing::new(rpassword::prompt_password("Recovery passphrase: ")?);
            Store::recover(&dir, &opts.backend, &opts.recovery_file, pass.as_bytes())?;
            complete_or_stage(&dir)?;
        }
        IdentityCmd::FinishProtection => {
            service::finish(&dirs::secrets_dir()?)?;
            migrate()?;
        }
        IdentityCmd::CancelProtection => service::cancel(&dirs::secrets_dir()?)?,
        IdentityCmd::VerifyService => {
            let trial = service::Trial::begin(&dirs::secrets_dir()?, service::Service::AllMyStuff)?
                .context("no pending service verification")?;
            println!("{}", trial.confirmation());
        }
        IdentityCmd::Show => {
            let id = myownmesh_core::identity::load_or_create().context("identity load")?;
            println!("device_id:   {}", id.display_id());
            println!("pubkey:      {}", id.public_id());
            println!("label:       {}", id.label());
        }
        IdentityCmd::SetLabel { label } => {
            myownmesh_core::identity::set_label(&label).context("set label")?;
            println!("ok");
        }
    }
    Ok(())
}
