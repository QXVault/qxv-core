//! qxv — QXV wallet CLI (Stage 1): create / address / sign.
//!
//! Password is read from the QXV_PASSWORD env var (secrets never in code/argv).

use clap::{Parser, Subcommand};
use qxv_keystore::{decrypt_seed, encrypt_seed};
use qxv_pqc::{random_seed, vk_hash, HybridKeyPair, TxPayload};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "qxv",
    version,
    about = "QXV wallet CLI: create / address / sign"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new encrypted wallet file
    Create {
        /// Output keystore file
        file: PathBuf,
    },
    /// Show the address (hash of the ML-DSA verifying key)
    Address {
        /// Keystore file
        file: PathBuf,
    },
    /// Sign a transaction with the hybrid Ed25519+ML-DSA key
    Sign {
        /// Keystore file
        file: PathBuf,
        /// Recipient address (64 hex chars)
        #[arg(long)]
        to: String,
        /// Amount
        #[arg(long)]
        amount: u128,
        /// Nonce
        #[arg(long, default_value_t = 0u64)]
        nonce: u64,
        /// Chain id
        #[arg(long, default_value_t = 1u64)]
        chain_id: u64,
        /// Deadline (unix seconds)
        #[arg(long, default_value_t = 1_900_000_000u64)]
        deadline: u64,
        /// Optional message body
        #[arg(long, default_value = "")]
        body: String,
    },
}

fn password() -> Result<String, String> {
    std::env::var("QXV_PASSWORD").map_err(|_| "set the QXV_PASSWORD env var".to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err("recipient must be 64 hex chars".to_string());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "invalid hex".to_string())?;
        out[i] = u8::from_str_radix(pair, 16).map_err(|_| "invalid hex".to_string())?;
    }
    Ok(out)
}

fn load_seed(file: &Path) -> Result<[u8; 32], String> {
    let pw = password()?;
    let blob = std::fs::read(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    decrypt_seed(&blob, &pw).map_err(|e| format!("decrypt: {e:?}"))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Create { file } => {
            let pw = password()?;
            let seed = random_seed();
            let blob = encrypt_seed(&seed, &pw);
            std::fs::write(&file, &blob).map_err(|e| format!("write {}: {e}", file.display()))?;
            let kp = HybridKeyPair::from_seed(&seed);
            println!("created: {}", file.display());
            println!(
                "address: {}",
                hex_encode(&vk_hash(&kp.pq_verifying_key_bytes()))
            );
            Ok(())
        }
        Command::Address { file } => {
            let seed = load_seed(&file)?;
            let kp = HybridKeyPair::from_seed(&seed);
            println!(
                "address: {}",
                hex_encode(&vk_hash(&kp.pq_verifying_key_bytes()))
            );
            Ok(())
        }
        Command::Sign {
            file,
            to,
            amount,
            nonce,
            chain_id,
            deadline,
            body,
        } => {
            let seed = load_seed(&file)?;
            let kp = HybridKeyPair::from_seed(&seed);
            let from = vk_hash(&kp.pq_verifying_key_bytes());
            let to_arr = hex_decode_32(&to)?;
            let payload = TxPayload {
                chain_id,
                from_vk_hash: from,
                to: to_arr,
                amount,
                nonce,
                deadline,
                body: body.as_bytes(),
            };
            let msg = payload.signing_bytes();
            let sig = kp.sign(&msg);
            println!(
                "{{\"chain_id\":{chain_id},\"nonce\":{nonce},\"deadline\":{deadline},\"amount\":\"{amount}\",\"from\":\"{}\",\"to\":\"{to}\",\"body\":\"{}\",\"pq_sig\":\"{}\",\"ed_sig\":\"{}\"}}",
                hex_encode(&from),
                hex_encode(body.as_bytes()),
                hex_encode(&sig.pq),
                hex_encode(&sig.ed),
            );
            Ok(())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
