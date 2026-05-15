use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use timevault::{UnlockTarget, decrypt_file, default_drand_url, encrypt_file, inspect_file};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Encrypt files until a future drand randomness beacon is published"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Encrypt a file so it requires both a future drand round and a password.
    Encrypt {
        /// File to encrypt.
        #[arg(short, long)]
        input: PathBuf,

        /// Output vault path.
        #[arg(short, long)]
        output: PathBuf,

        /// Absolute unlock time. Accepts RFC3339, for example 2026-05-15T12:00:00Z.
        #[arg(long, conflicts_with = "after")]
        until: Option<String>,

        /// Relative unlock delay in hours. Decimals are accepted, for example 1.5.
        #[arg(long, conflicts_with = "until")]
        after: Option<f64>,

        /// Drand HTTP chain endpoint.
        #[arg(long, default_value = default_drand_url())]
        drand_url: String,

        /// Password. Prefer TIMEVAULT_PASSWORD or the interactive prompt for normal use.
        #[arg(long)]
        password: Option<String>,
    },

    /// Decrypt a vault after its drand round has been published.
    Decrypt {
        /// Vault file to decrypt.
        #[arg(short, long)]
        input: PathBuf,

        /// Output plaintext path.
        #[arg(short, long)]
        output: PathBuf,

        /// Override the drand endpoint stored in the vault.
        #[arg(long)]
        drand_url: Option<String>,

        /// Password. Prefer TIMEVAULT_PASSWORD or the interactive prompt for normal use.
        #[arg(long)]
        password: Option<String>,
    },

    /// Print vault metadata without decrypting.
    Inspect {
        /// Vault file to inspect.
        #[arg(short, long)]
        input: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Encrypt {
            input,
            output,
            until,
            after,
            drand_url,
            password,
        } => {
            let password = read_password(password)?;
            let target = UnlockTarget::parse(until.as_deref(), after)?;
            let metadata = encrypt_file(&input, &output, &password, target, &drand_url)?;
            println!(
                "vault written: {}\nround: {}\nunlock_time: {}\ndrand: {}",
                output.display(),
                metadata.round,
                metadata.unlock_time,
                metadata.drand_url
            );
        }
        Command::Decrypt {
            input,
            output,
            drand_url,
            password,
        } => {
            let password = read_password(password)?;
            decrypt_file(&input, &output, &password, drand_url.as_deref())?;
            println!("decrypted: {}", output.display());
        }
        Command::Inspect { input } => {
            let metadata = inspect_file(&input)?;
            println!("{}", serde_json::to_string_pretty(&metadata)?);
        }
    }

    Ok(())
}

fn read_password(cli_password: Option<String>) -> Result<String> {
    if let Some(password) = cli_password {
        return non_empty(password);
    }
    if let Ok(password) = std::env::var("TIMEVAULT_PASSWORD") {
        return non_empty(password);
    }
    non_empty(rpassword::prompt_password("Password: ").context("failed to read password")?)
}

fn non_empty(password: String) -> Result<String> {
    if password.is_empty() {
        bail!("password cannot be empty");
    }
    Ok(password)
}
