#![forbid(unsafe_code)]

mod fail;
mod keyfile;
mod pack;
mod upload;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use pixel_legacy_update::signing::{
    TrustedKeys, encode_public_key, parse_public_key, public_key_pem,
};
use zeroize::Zeroizing;

use crate::fail::{Fail, Outcome};

#[derive(Parser)]
#[command(
    name = "pl-publish",
    version,
    about = "Sign and upload Pixel Legacy builds for the launcher"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Keygen {
        #[arg(long)]
        key: PathBuf,
    },
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    Pack {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        channel: String,
        #[arg(long)]
        package: String,
        #[arg(long)]
        version: u64,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long)]
        src: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        launch: Option<String>,
        #[arg(long)]
        exec: Vec<String>,
    },
    Promote {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        package: String,
        #[arg(long, default_value = "staging")]
        from: String,
        #[arg(long, default_value = "production")]
        to: String,
        #[arg(long)]
        out: PathBuf,
    },
    News {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        channel: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Verify {
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        channel: String,
        #[arg(long)]
        out: PathBuf,
    },
    Upload {
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        channel: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

fn prompt(text: &str) -> Outcome<Zeroizing<String>> {
    rpassword::prompt_password(text)
        .map(Zeroizing::new)
        .map_err(|e| Fail::msg(format!("could not read the passphrase: {e}")))
}

fn unlock(path: &Path) -> Outcome<SigningKey> {
    let passphrase = prompt("Signing key passphrase: ")?;
    keyfile::unlock(path, &passphrase)
}

fn trusted(path: &Path) -> Outcome<TrustedKeys> {
    let text = std::fs::read_to_string(path).map_err(|e| Fail::io(path, e))?;
    let keys = TrustedKeys::parse(&text)?;
    if keys.is_empty() {
        return Err(Fail::msg(format!("{} lists no keys", path.display())));
    }
    Ok(keys)
}

fn print_public(encoded: &str) -> Outcome<()> {
    let key = parse_public_key(encoded)?;
    println!("Public key (add this line to launcher/update-keys.txt):");
    println!("{}", encode_public_key(&key));
    println!();
    println!("Server copy (save as /etc/pixel-legacy-updates/keys/<name>.pem on the VPS):");
    print!("{}", public_key_pem(&key));
    Ok(())
}

fn run(cli: Cli) -> Outcome<()> {
    match cli.command {
        Cmd::Keygen { key } => {
            let first = prompt("New passphrase (12+ characters): ")?;
            if first.chars().count() < keyfile::MIN_PASSPHRASE {
                return Err(Fail::msg("passphrase is too short"));
            }
            let second = prompt("Repeat passphrase: ")?;
            if *first != *second {
                return Err(Fail::msg("passphrases do not match"));
            }
            let signing = keyfile::generate(&key, &first)?;
            println!("Saved the encrypted signing key to {}", key.display());
            println!("Keep it off GitHub and off the server, and back it up somewhere safe.");
            println!();
            print_public(&encode_public_key(&signing.verifying_key()))
        }
        Cmd::Pubkey { key } => print_public(&keyfile::public_key(&key)?),
        Cmd::Pack {
            key,
            channel,
            package,
            version,
            label,
            src,
            out,
            launch,
            exec,
        } => {
            let signing = unlock(&key)?;
            let manifest = pack::pack(
                &signing,
                &pack::PackOptions {
                    source: &src,
                    out: &out,
                    channel: &channel,
                    package: &package,
                    version,
                    label: &label,
                    launch: launch.as_deref(),
                    exec: &exec,
                },
            )?;
            println!(
                "Signed {package} build {version} for {channel}: {} files, {:.1} MB",
                manifest.files.len(),
                manifest.total_size() as f64 / 1_048_576.0
            );
            Ok(())
        }
        Cmd::Promote {
            key,
            package,
            from,
            to,
            out,
        } => {
            let signing = unlock(&key)?;
            let manifest = pack::promote(&signing, &out, &package, &from, &to)?;
            println!(
                "Signed {package} build {} for {to} from {from}: {} files, {:.1} MB",
                manifest.version,
                manifest.files.len(),
                manifest.total_size() as f64 / 1_048_576.0
            );
            Ok(())
        }
        Cmd::News {
            key,
            channel,
            file,
            out,
        } => {
            let signing = unlock(&key)?;
            let news = pack::news(&signing, &file, &out, &channel)?;
            println!("Signed {} news items for {channel}", news.items.len());
            Ok(())
        }
        Cmd::Verify { keys, channel, out } => {
            let checked = pack::verify(&trusted(&keys)?, &out, &channel)?;
            println!(
                "{channel}: {} signed documents and {} files verified",
                checked.documents.len(),
                checked.objects.len()
            );
            Ok(())
        }
        Cmd::Upload {
            keys,
            channel,
            out,
            host,
            port,
            identity,
        } => {
            upload::upload(
                &trusted(&keys)?,
                &out,
                &channel,
                &upload::Target {
                    host: &host,
                    port,
                    identity: identity.as_deref(),
                },
            )?;
            println!("{channel} is live");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
