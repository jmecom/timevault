use std::{
    fs::File,
    io::{Cursor, Read, Write},
    path::Path,
};

use anyhow::{Context, Result, anyhow, bail};
use argon2::Argon2;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use drand_core::HttpClient;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

const MAGIC: &[u8] = b"TIMEVAULT1\n";
const DEFAULT_DRAND_URL: &str =
    "https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMetadata {
    pub version: u8,
    pub drand_url: String,
    pub chain_hash: String,
    pub round: u64,
    pub unlock_time: String,
    pub kdf: KdfMetadata,
    pub aead: AeadMetadata,
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfMetadata {
    pub name: String,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AeadMetadata {
    pub name: String,
    pub nonce: String,
}

#[derive(Debug, Clone)]
pub struct Vault {
    pub metadata: VaultMetadata,
    pub metadata_bytes: Vec<u8>,
    pub tlock_ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum UnlockTarget {
    At(OffsetDateTime),
    After(Duration),
}

impl UnlockTarget {
    pub fn parse(until: Option<&str>, after_hours: Option<f64>) -> Result<Self> {
        match (until, after_hours) {
            (Some(_), Some(_)) => bail!("use either --until or --after, not both"),
            (Some(value), None) => Ok(Self::At(parse_datetime(value)?)),
            (None, Some(value)) => Ok(Self::After(hours_to_duration(value)?)),
            (None, None) => bail!("provide --until <RFC3339 time> or --after <hours>"),
        }
    }

    fn absolute(&self) -> OffsetDateTime {
        match self {
            Self::At(time) => *time,
            Self::After(duration) => OffsetDateTime::now_utc() + *duration,
        }
    }
}

pub fn default_drand_url() -> &'static str {
    DEFAULT_DRAND_URL
}

pub fn encrypt_file(
    input: &Path,
    output: &Path,
    password: &str,
    target: UnlockTarget,
    drand_url: &str,
) -> Result<VaultMetadata> {
    let plaintext = std::fs::read(input)
        .with_context(|| format!("failed to read input file {}", input.display()))?;
    let vault = encrypt_bytes(&plaintext, password, target, drand_url)?;

    let mut file = File::create(output)
        .with_context(|| format!("failed to create output file {}", output.display()))?;
    write_vault(&mut file, &vault)?;

    Ok(vault.metadata)
}

pub fn decrypt_file(
    input: &Path,
    output: &Path,
    password: &str,
    drand_url: Option<&str>,
) -> Result<()> {
    let mut file = File::open(input)
        .with_context(|| format!("failed to open vault file {}", input.display()))?;
    let vault = read_vault(&mut file)?;
    let plaintext = decrypt_vault(&vault, password, drand_url)?;
    std::fs::write(output, plaintext)
        .with_context(|| format!("failed to write output file {}", output.display()))?;
    Ok(())
}

pub fn inspect_file(input: &Path) -> Result<VaultMetadata> {
    let mut file = File::open(input)
        .with_context(|| format!("failed to open vault file {}", input.display()))?;
    Ok(read_vault(&mut file)?.metadata)
}

pub fn encrypt_bytes(
    plaintext: &[u8],
    password: &str,
    target: UnlockTarget,
    drand_url: &str,
) -> Result<Vault> {
    ensure_password(password)?;

    let client: HttpClient = drand_url
        .try_into()
        .with_context(|| format!("failed to create drand client for {drand_url}"))?;
    let info = client
        .chain_info()
        .context("failed to fetch drand chain info")?;
    let unlock_time = target.absolute();
    let round = round_for_time(info.genesis_time(), info.period(), unlock_time)?;

    let latest = client
        .latest()
        .context("failed to fetch latest drand beacon")?;
    if round <= latest.round() {
        bail!(
            "unlock time maps to drand round {round}, which is already available; choose a future time"
        );
    }

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);

    let metadata = VaultMetadata {
        version: 1,
        drand_url: drand_url.to_owned(),
        chain_hash: hex::encode(info.hash()),
        round,
        unlock_time: unlock_time
            .format(&Rfc3339)
            .context("failed to format unlock time")?,
        kdf: KdfMetadata {
            name: "argon2id".to_owned(),
            salt: B64.encode(salt),
        },
        aead: AeadMetadata {
            name: "chacha20poly1305".to_owned(),
            nonce: B64.encode(nonce),
        },
        payload: "tlock-age".to_owned(),
    };
    let metadata_bytes = serde_json::to_vec(&metadata).context("failed to serialize metadata")?;

    let password_ciphertext =
        password_encrypt(plaintext, password, &salt, &nonce, &metadata_bytes)?;

    let mut tlock_ciphertext = Vec::new();
    tlock_age::encrypt(
        &mut tlock_ciphertext,
        Cursor::new(password_ciphertext),
        &info.hash(),
        &info.public_key(),
        round,
    )
    .context("failed to apply drand time-lock encryption")?;

    Ok(Vault {
        metadata,
        metadata_bytes,
        tlock_ciphertext,
    })
}

pub fn decrypt_vault(
    vault: &Vault,
    password: &str,
    drand_url_override: Option<&str>,
) -> Result<Vec<u8>> {
    ensure_password(password)?;
    validate_metadata(&vault.metadata)?;

    let header = tlock_age::decrypt_header(Cursor::new(&vault.tlock_ciphertext))
        .context("failed to read tlock header")?;
    if header.round() != vault.metadata.round {
        bail!(
            "metadata round {} does not match tlock header round {}",
            vault.metadata.round,
            header.round()
        );
    }
    if hex::encode(header.hash()) != vault.metadata.chain_hash {
        bail!("metadata chain hash does not match tlock header chain hash");
    }

    let drand_url = drand_url_override.unwrap_or(&vault.metadata.drand_url);
    let client: HttpClient = drand_url
        .try_into()
        .with_context(|| format!("failed to create drand client for {drand_url}"))?;
    let info = client
        .chain_info()
        .context("failed to fetch drand chain info")?;
    if hex::encode(info.hash()) != vault.metadata.chain_hash {
        bail!("drand endpoint chain hash does not match the vault metadata");
    }

    let beacon = client
        .get(vault.metadata.round)
        .with_context(|| format!("failed to fetch drand round {}", vault.metadata.round))?;

    let mut password_ciphertext = Vec::new();
    tlock_age::decrypt(
        &mut password_ciphertext,
        Cursor::new(&vault.tlock_ciphertext),
        &info.hash(),
        &beacon.signature(),
    )
    .context("failed to unlock drand time-lock layer; the round may not be published yet")?;

    let salt = B64
        .decode(&vault.metadata.kdf.salt)
        .context("invalid KDF salt encoding")?;
    let nonce = B64
        .decode(&vault.metadata.aead.nonce)
        .context("invalid AEAD nonce encoding")?;
    password_decrypt(
        &password_ciphertext,
        password,
        &salt,
        &nonce,
        &vault.metadata_bytes,
    )
}

pub fn write_vault<W: Write>(writer: &mut W, vault: &Vault) -> Result<()> {
    writer.write_all(MAGIC)?;
    let metadata_len: u32 = vault
        .metadata_bytes
        .len()
        .try_into()
        .context("metadata too large")?;
    writer.write_all(&metadata_len.to_be_bytes())?;
    writer.write_all(&vault.metadata_bytes)?;
    writer.write_all(&vault.tlock_ciphertext)?;
    Ok(())
}

pub fn read_vault<R: Read>(reader: &mut R) -> Result<Vault> {
    let mut magic = vec![0u8; MAGIC.len()];
    reader
        .read_exact(&mut magic)
        .context("failed to read vault magic")?;
    if magic != MAGIC {
        bail!("not a timevault file");
    }

    let mut len = [0u8; 4];
    reader
        .read_exact(&mut len)
        .context("failed to read metadata length")?;
    let metadata_len = u32::from_be_bytes(len) as usize;
    if metadata_len == 0 || metadata_len > 64 * 1024 {
        bail!("invalid metadata length");
    }

    let mut metadata_bytes = vec![0u8; metadata_len];
    reader
        .read_exact(&mut metadata_bytes)
        .context("failed to read metadata")?;
    let metadata: VaultMetadata =
        serde_json::from_slice(&metadata_bytes).context("failed to parse metadata")?;
    validate_metadata(&metadata)?;

    let mut tlock_ciphertext = Vec::new();
    reader
        .read_to_end(&mut tlock_ciphertext)
        .context("failed to read ciphertext")?;
    if tlock_ciphertext.is_empty() {
        bail!("vault has no ciphertext");
    }

    Ok(Vault {
        metadata,
        metadata_bytes,
        tlock_ciphertext,
    })
}

pub fn round_for_time(genesis_time: u64, period: u64, unlock_time: OffsetDateTime) -> Result<u64> {
    if period == 0 {
        bail!("drand chain period cannot be zero");
    }
    let target = unlock_time.unix_timestamp();
    if target < 0 {
        bail!("unlock time must be after the Unix epoch");
    }
    let genesis = genesis_time as i64;
    if target < genesis {
        bail!("unlock time predates the drand chain genesis");
    }

    Ok(((target - genesis) as u64 / period) + 1)
}

fn password_encrypt(
    plaintext: &[u8],
    password: &str,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let key = derive_key(password, salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("password encryption failed"))
}

fn password_decrypt(
    ciphertext: &[u8],
    password: &str,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let key = derive_key(password, salt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("password decryption failed; wrong password or corrupted vault"))
}

fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    if salt.len() != 16 {
        bail!("argon2id salt must be 16 bytes");
    }
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|err| anyhow!("argon2id key derivation failed: {err}"))?;
    Ok(key)
}

fn ensure_password(password: &str) -> Result<()> {
    if password.is_empty() {
        bail!("password cannot be empty");
    }
    Ok(())
}

fn validate_metadata(metadata: &VaultMetadata) -> Result<()> {
    if metadata.version != 1 {
        bail!("unsupported vault version {}", metadata.version);
    }
    if metadata.kdf.name != "argon2id" {
        bail!("unsupported KDF {}", metadata.kdf.name);
    }
    if metadata.aead.name != "chacha20poly1305" {
        bail!("unsupported AEAD {}", metadata.aead.name);
    }
    if metadata.payload != "tlock-age" {
        bail!("unsupported payload {}", metadata.payload);
    }
    Ok(())
}

fn parse_datetime(value: &str) -> Result<OffsetDateTime> {
    let normalized = value.replace(' ', "T");
    let mut candidates = vec![normalized.clone()];
    if value.len() == 10 {
        candidates.push(format!("{normalized}T00:00:00Z"));
    } else {
        candidates.push(format!("{normalized}Z"));
    }

    for candidate in candidates {
        if let Ok(time) = OffsetDateTime::parse(&candidate, &Rfc3339) {
            return Ok(time);
        }
    }

    bail!("invalid RFC3339 time: {value}")
}

fn hours_to_duration(hours: f64) -> Result<Duration> {
    if !hours.is_finite() || hours <= 0.0 {
        bail!("--after must be a positive number of hours");
    }

    Duration::checked_seconds_f64(hours * 60.0 * 60.0)
        .ok_or_else(|| anyhow!("--after is too large"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn after_accepts_any_positive_number_of_hours() {
        assert_eq!(hours_to_duration(2.0).unwrap(), Duration::hours(2));
        assert_eq!(hours_to_duration(1.5).unwrap(), Duration::minutes(90));
        assert_eq!(hours_to_duration(0.25).unwrap(), Duration::minutes(15));
        assert!(hours_to_duration(0.0).is_err());
        assert!(hours_to_duration(-1.0).is_err());
        assert!(hours_to_duration(f64::NAN).is_err());
    }

    #[test]
    fn datetime_parser_accepts_timezone_offsets_and_utc_default() {
        assert!(parse_datetime("2026-05-15T12:00:00-08:00").is_ok());
        assert!(parse_datetime("2026-05-15T12:00:00Z").is_ok());
        assert!(parse_datetime("2026-05-15T12:00:00").is_ok());
    }

    #[test]
    fn round_calculation_matches_drand_formula() {
        let genesis = 1_000;
        let period = 30;
        let target = OffsetDateTime::from_unix_timestamp(1_000 + 60).unwrap();
        assert_eq!(round_for_time(genesis, period, target).unwrap(), 3);
    }

    #[test]
    fn password_layer_requires_correct_password_and_metadata() {
        let salt = [7u8; 16];
        let nonce = [9u8; 12];
        let aad = br#"{"version":1}"#;
        let ciphertext = password_encrypt(b"secret", "correct horse", &salt, &nonce, aad).unwrap();

        assert_eq!(
            password_decrypt(&ciphertext, "correct horse", &salt, &nonce, aad).unwrap(),
            b"secret"
        );
        assert!(password_decrypt(&ciphertext, "wrong", &salt, &nonce, aad).is_err());
        assert!(password_decrypt(&ciphertext, "correct horse", &salt, &nonce, b"{}").is_err());
    }
}
