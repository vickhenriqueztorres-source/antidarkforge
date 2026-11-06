//! Cofre de segredos com Envelope Encryption (ChaCha20 + HMAC-SHA256) para seeds e payloads de fingerprint (R-SEC-05).

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub mod backup;

/// Retorna o identificador do crate.
pub fn crate_id() -> &'static str {
    "vault"
}

/// Seed criptográfica de 32 bytes protegida contra vazamento em logs, Debug ou serialização (R-SEC-05).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretSeed([u8; 32]);

impl SecretSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSeed([REDACTED_R_SEC_05])")
    }
}

/// Gerador pseudoaleatório determinístico baseado em ChaCha20 (RFC 8439) semeado por `SecretSeed`.
pub struct ChaCha20Rng {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
    buffer: [u8; 64],
    buf_idx: usize,
}

impl ChaCha20Rng {
    /// Cria um PRNG determinístico ChaCha20 a partir de uma seed de 32 bytes e domínio de derivação.
    pub fn from_seed(seed: &SecretSeed, domain: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"chacha20-domain:");
        hasher.update(domain);
        let digest = hasher.finalize();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&digest[..12]);

        let mut rng = Self {
            key: *seed.as_bytes(),
            nonce,
            counter: 0,
            buffer: [0u8; 64],
            buf_idx: 64,
        };
        rng.refill();
        rng
    }

    fn refill(&mut self) {
        self.buffer = chacha20_block(&self.key, self.counter, &self.nonce);
        self.counter = self.counter.wrapping_add(1);
        self.buf_idx = 0;
    }

    /// Preenche o buffer de destino com bytes pseudoaleatórios determinísticos.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            if self.buf_idx >= 64 {
                self.refill();
            }
            *b = self.buffer[self.buf_idx];
            self.buf_idx += 1;
        }
    }

    /// Retorna um `u32` determinístico.
    pub fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    /// Seleciona um índice determinístico em `0..upper_bound` sem viés de módulo (rejection sampling).
    pub fn gen_index(&mut self, upper_bound: usize) -> usize {
        if upper_bound <= 1 {
            return 0;
        }
        let bound = upper_bound as u32;
        let threshold = u32::MAX - (u32::MAX % bound);
        loop {
            let v = self.next_u32();
            if v < threshold {
                return (v % bound) as usize;
            }
        }
    }
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Bloco ChaCha20 de 20 rodadas conforme RFC 8439 §2.3.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;

    for i in 0..8 {
        let offset = i * 4;
        state[4 + i] = u32::from_le_bytes([
            key[offset],
            key[offset + 1],
            key[offset + 2],
            key[offset + 3],
        ]);
    }

    state[12] = counter;
    for i in 0..3 {
        let offset = i * 4;
        state[13 + i] = u32::from_le_bytes([
            nonce[offset],
            nonce[offset + 1],
            nonce[offset + 2],
            nonce[offset + 3],
        ]);
    }

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);

        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]).to_le_bytes();
        let offset = i * 4;
        out[offset..offset + 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut output = vec![0u8; input.len()];
    for (block_idx, chunk) in input.chunks(64).enumerate() {
        let keystream = chacha20_block(key, (block_idx as u32).wrapping_add(1), nonce);
        let out_slice = &mut output[block_idx * 64..block_idx * 64 + chunk.len()];
        for (o, (&inp, &ks)) in out_slice.iter_mut().zip(chunk.iter().zip(keystream.iter())) {
            *o = inp ^ ks;
        }
    }
    output
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Envelope cifrado contendo a DEK cifrada pela KEK e o payload cifrado pela DEK.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: u8,
    pub kek_nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>,
    pub dek_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub mac_tag: [u8; 32],
}

/// Erros do Vault de Envelope Encryption.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("chave mestra KEK ausente ou inválida")]
    InvalidMasterKey,

    #[error("autenticação MAC do envelope falhou: dados adulterados ou chave incorreta")]
    IntegrityCheckFailed,

    #[error("envelope inválido ou corrompido: {0}")]
    MalformedEnvelope(String),
}

/// Cofre de Envelope Encryption (KEK -> DEK -> Ciphertext) para proteção de seeds e payloads (R-SEC-05).
#[derive(Clone)]
pub struct EnvelopeVault {
    master_kek: [u8; 32],
}

impl EnvelopeVault {
    /// Cria uma instância do Vault a partir de uma chave mestra KEK de 32 bytes.
    pub fn new(master_kek: [u8; 32]) -> Result<Self, VaultError> {
        if master_kek == [0u8; 32] {
            return Err(VaultError::InvalidMasterKey);
        }
        Ok(Self { master_kek })
    }

    /// Deriva uma DEK de 32 bytes e nonces exclusivos para um envelope usando `Uuid::new_v4()`.
    fn generate_dek_and_nonces(&self, context: &[u8]) -> ([u8; 32], [u8; 12], [u8; 12]) {
        let u1 = Uuid::new_v4();
        let u2 = Uuid::new_v4();
        let mut hasher = Sha256::new();
        hasher.update(self.master_kek);
        hasher.update(u1.as_bytes());
        hasher.update(u2.as_bytes());
        hasher.update(context);
        let digest = hasher.finalize();
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&digest);

        let mut kek_nonce = [0u8; 12];
        kek_nonce.copy_from_slice(&u1.as_bytes()[..12]);
        let mut dek_nonce = [0u8; 12];
        dek_nonce.copy_from_slice(&u2.as_bytes()[..12]);

        (dek, kek_nonce, dek_nonce)
    }

    /// Cifra bytes arbitrários em um `SealedEnvelope` serializado em bytes para persistência (`BYTEA`).
    pub fn seal_bytes(&self, plaintext: &[u8], aad_context: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (dek, kek_nonce, dek_nonce) = self.generate_dek_and_nonces(aad_context);
        let wrapped_dek = chacha20_xor(&self.master_kek, &kek_nonce, &dek);
        let ciphertext = chacha20_xor(&dek, &dek_nonce, plaintext);

        let mut mac_input = Vec::new();
        mac_input.push(1u8);
        mac_input.extend_from_slice(&kek_nonce);
        mac_input.extend_from_slice(&wrapped_dek);
        mac_input.extend_from_slice(&dek_nonce);
        mac_input.extend_from_slice(aad_context);
        mac_input.extend_from_slice(&ciphertext);
        let mac_tag = hmac_sha256(&self.master_kek, &mac_input);

        let envelope = SealedEnvelope {
            version: 1,
            kek_nonce,
            wrapped_dek,
            dek_nonce,
            ciphertext,
            mac_tag,
        };

        serde_json::to_vec(&envelope).map_err(|e| VaultError::MalformedEnvelope(e.to_string()))
    }

    /// Abre e verifica um `SealedEnvelope` persistido, retornando o plaintext.
    pub fn unseal_bytes(
        &self,
        envelope_bytes: &[u8],
        aad_context: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let envelope: SealedEnvelope = serde_json::from_slice(envelope_bytes)
            .map_err(|e| VaultError::MalformedEnvelope(e.to_string()))?;

        let mut mac_input = Vec::new();
        mac_input.push(envelope.version);
        mac_input.extend_from_slice(&envelope.kek_nonce);
        mac_input.extend_from_slice(&envelope.wrapped_dek);
        mac_input.extend_from_slice(&envelope.dek_nonce);
        mac_input.extend_from_slice(aad_context);
        mac_input.extend_from_slice(&envelope.ciphertext);
        let expected_mac = hmac_sha256(&self.master_kek, &mac_input);

        if !constant_time_eq(&expected_mac, &envelope.mac_tag) {
            return Err(VaultError::IntegrityCheckFailed);
        }

        let dek_vec = chacha20_xor(&self.master_kek, &envelope.kek_nonce, &envelope.wrapped_dek);
        if dek_vec.len() != 32 {
            return Err(VaultError::MalformedEnvelope(
                "DEK desencapsulada não possui 32 bytes".to_string(),
            ));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&dek_vec);

        Ok(chacha20_xor(&dek, &envelope.dek_nonce, &envelope.ciphertext))
    }

    /// Cifra uma `SecretSeed` vinculada ao `profile_id` para armazenamento em `profiles.seed_enc` (R-SEC-05).
    pub fn seal_seed(
        &self,
        profile_id: Uuid,
        seed: &SecretSeed,
    ) -> Result<Vec<u8>, VaultError> {
        self.seal_bytes(seed.as_bytes(), profile_id.as_bytes())
    }

    /// Recupera uma `SecretSeed` a partir de `profiles.seed_enc` (uso exclusivo interno no gerador).
    pub fn unseal_seed(
        &self,
        profile_id: Uuid,
        seed_enc: &[u8],
    ) -> Result<SecretSeed, VaultError> {
        let bytes = self.unseal_bytes(seed_enc, profile_id.as_bytes())?;
        if bytes.len() != 32 {
            return Err(VaultError::MalformedEnvelope(
                "seed desencapsulada não possui 32 bytes".to_string(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(SecretSeed::from_bytes(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_vault() {
        assert_eq!(crate_id(), "vault");
    }

    #[test]
    fn test_r_sec_05_envelope_encryption_hides_seed_and_verifies_aad() {
        let vault = EnvelopeVault::new([0x5Au8; 32]).expect("KEK válida");
        let profile_id = Uuid::new_v4();
        let raw_seed = *b"TOP_SECRET_PROFILE_SEED_32_BYTES";
        let seed = SecretSeed::from_bytes(raw_seed);

        // Debug nunca expõe os bytes da seed (R-SEC-05)
        let dbg_str = format!("{seed:?}");
        assert!(!dbg_str.contains("TOP_SECRET"));
        assert!(dbg_str.contains("REDACTED_R_SEC_05"));

        // Envelope cifrado não contém a seed em claro nem em hex
        let sealed = vault.seal_seed(profile_id, &seed).expect("deve selar seed");
        let sealed_str = String::from_utf8_lossy(&sealed);
        assert!(!sealed_str.contains("TOP_SECRET"));
        assert!(!sealed_str.contains(&hex::encode(raw_seed)));

        // Desencapsulamento com outro profile_id falha no MAC (AAD vinculada ao perfil)
        let wrong_profile = Uuid::new_v4();
        assert!(matches!(
            vault.unseal_seed(wrong_profile, &sealed),
            Err(VaultError::IntegrityCheckFailed)
        ));

        // Desencapsulamento com o profile_id correto restaura a seed exata
        let unsealed = vault
            .unseal_seed(profile_id, &sealed)
            .expect("deve abrir seed com profile_id correto");
        assert_eq!(unsealed.as_bytes(), &raw_seed);
    }
}
