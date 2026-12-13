use crate::error::{BlindPassError, Result};
use blind_rsa_signatures::reexports::rsa::rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;

/// Verify CSPRNG availability before invoking cryptographic operations.
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| BlindPassError::EntropyUnavailable)
}

/// Fail-closed CSPRNG adapter backed directly by `getrandom::fill` (OS / WebCrypto).
/// Never falls back to deterministic or zeroed output.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCsprng;

impl OsCsprng {
    pub fn verified() -> Result<Self> {
        let mut probe = [0u8; 16];
        fill_random(&mut probe)?;
        Ok(Self)
    }
}

impl TryRng for OsCsprng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), Self::Error> {
        if let Err(err) = getrandom::fill(dest) {
            panic!("CSPRNG entropy failure (fail-closed): {err}");
        }
        Ok(())
    }
}

impl TryCryptoRng for OsCsprng {}
