//! qxv — QXV wallet CLI (Stage 1): create / address / sign / verify / mnemonic.
//!
//! Password is read from the QXV_PASSWORD env var (secrets never in code/argv).

use clap::{Parser, Subcommand};
use qxv_keystore::{decrypt_seed, encrypt_seed};
use qxv_pqc::{hybrid_verify, random_seed, vk_hash, HybridKeyPair, HybridSignature, TxPayload};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "qxv",
    version,
    about = "QXV wallet CLI: create / address / sign / verify / mnemonic"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new encrypted wallet file
    Create { file: PathBuf },
    /// Show the address (hash of the ML-DSA verifying key)
    Address { file: PathBuf },
    /// Sign a transaction; produces a self-verifiable JSON envelope
    Sign {
        file: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u128,
        #[arg(long, default_value_t = 0u64)]
        nonce: u64,
        #[arg(long, default_value_t = 1u64)]
        chain_id: u64,
        #[arg(long, default_value_t = 1_900_000_000u64)]
        deadline: u64,
        #[arg(long, default_value = "")]
        body: String,
        /// Write the envelope to this JSON file (else print to stdout)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a signed transaction envelope (no wallet/password needed)
    Verify { file: PathBuf },
    /// Generate a new 24-word mnemonic
    MnemonicGenerate,
    /// Restore seed from 24-word mnemonic
    MnemonicRestore {
        /// 24 words separated by spaces
        mnemonic: String,
    },
}

fn password() -> Result<String, String> {
    std::env::var("QXV_PASSWORD").map_err(|_| "set the QXV_PASSWORD env var".to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(chunk).map_err(|_| "invalid hex".to_string())?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| "invalid hex".to_string())?);
    }
    Ok(out)
}

fn load_seed(file: &PathBuf) -> Result<[u8; 32], String> {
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
            out,
        } => {
            let seed = load_seed(&file)?;
            let kp = HybridKeyPair::from_seed(&seed);
            let from = vk_hash(&kp.pq_verifying_key_bytes());
            let to_arr: [u8; 32] = hex_decode(&to)?
                .try_into()
                .map_err(|_| "to must be 64 hex chars".to_string())?;
            let payload = TxPayload {
                chain_id,
                from_vk_hash: from,
                to: to_arr,
                amount,
                nonce,
                deadline,
                body: body.as_bytes(),
            };
            let sig = kp.sign(&payload.signing_bytes());
            let envelope = serde_json::json!({
                "chain_id": chain_id, "nonce": nonce, "deadline": deadline,
                "amount": amount.to_string(),
                "from": hex_encode(&from), "to": to, "body": hex_encode(body.as_bytes()),
                "pq_vk": hex_encode(&kp.pq_verifying_key_bytes()),
                "ed_vk": hex_encode(&kp.ed_verifying_key_bytes()),
                "pq_sig": hex_encode(&sig.pq), "ed_sig": hex_encode(&sig.ed),
            });
            let s = serde_json::to_string(&envelope).map_err(|e| format!("json: {e}"))?;
            if let Some(out) = out {
                std::fs::write(&out, &s).map_err(|e| format!("write {}: {e}", out.display()))?;
                println!("signed: {}", out.display());
            } else {
                println!("{s}");
            }
            Ok(())
        }
        Command::Verify { file } => {
            let s = std::fs::read_to_string(&file)
                .map_err(|e| format!("read {}: {e}", file.display()))?;
            let v: serde_json::Value =
                serde_json::from_str(&s).map_err(|e| format!("json: {e}"))?;
            let field = |k: &str| -> Result<String, String> {
                v.get(k)
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
                    .ok_or_else(|| format!("missing string field {k}"))
            };
            let num = |k: &str| -> Result<u64, String> {
                v.get(k)
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| format!("missing number field {k}"))
            };
            let chain_id = num("chain_id")?;
            let nonce = num("nonce")?;
            let deadline = num("deadline")?;
            let amount: u128 = field("amount")?
                .parse()
                .map_err(|_| "bad amount".to_string())?;
            let to: [u8; 32] = hex_decode(&field("to")?)?
                .try_into()
                .map_err(|_| "to must be 32 bytes".to_string())?;
            let from: [u8; 32] = hex_decode(&field("from")?)?
                .try_into()
                .map_err(|_| "from must be 32 bytes".to_string())?;
            let body = hex_decode(&field("body")?)?;
            let pq_vk = hex_decode(&field("pq_vk")?)?;
            let ed_vk = hex_decode(&field("ed_vk")?)?;
            let pq_sig = hex_decode(&field("pq_sig")?)?;
            let ed_sig: [u8; 64] = hex_decode(&field("ed_sig")?)?
                .try_into()
                .map_err(|_| "ed_sig must be 64 bytes".to_string())?;
            if vk_hash(&pq_vk) != from {
                println!("INVALID (from does not match pq_vk)");
                return Ok(());
            }
            let payload = TxPayload {
                chain_id,
                from_vk_hash: from,
                to,
                amount,
                nonce,
                deadline,
                body: &body,
            };
            let sig = HybridSignature {
                pq: pq_sig,
                ed: ed_sig,
            };
            if hybrid_verify(&pq_vk, &ed_vk, &payload.signing_bytes(), &sig) {
                println!("VALID");
            } else {
                println!("INVALID");
            }
            Ok(())
        }
        Command::MnemonicGenerate => {
            let seed = random_seed();
            match qxv_bip39::seed_to_mnemonic_24(&seed) {
                Ok(mnemonic) => {
                    println!("⚠️  Запиши эти 24 слова в правильном порядке:");
                    println!();
                    println!("{}", mnemonic);
                    println!();
                    println!("Ключ (64 hex): {}", hex_encode(&seed));
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        Command::MnemonicRestore { mnemonic } => {
            match qxv_bip39::mnemonic_24_to_seed(&mnemonic) {
                Ok(seed) => {
                    println!("✅ Ключ восстановлен:");
                    println!("{}", hex_encode(&seed));
                    Ok(())
                }
                Err(e) => Err(e),
            }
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
