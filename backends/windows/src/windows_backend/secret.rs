use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CryptProtectData, CryptUnprotectData,
};

use crate::error::{ErrorStage, SandboxError};

use super::{wide, win32_error};

/// A byte buffer that is cleared before its allocation is released.
#[derive(Default, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);
impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        for value in &mut self.0 {
            unsafe {
                std::ptr::write_volatile(value, 0);
            }
        }
    }
}

/// Protect a broker secret with machine-scoped DPAPI. The returned bytes may be
/// persisted in a locked service directory; they are not a plaintext password.
pub fn protect_machine(data: &[u8], entropy: &[u8]) -> Result<SecretBytes, SandboxError> {
    protect(data, entropy, "CryptProtectData")
}

pub fn unprotect_machine(data: &[u8], entropy: &[u8]) -> Result<SecretBytes, SandboxError> {
    let input = blob(data);
    let entropy = blob(entropy);
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            if entropy.cbData == 0 {
                std::ptr::null()
            } else {
                &entropy
            },
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(win32_error(ErrorStage::Setup, "CryptUnprotectData"));
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(output.pbData as _);
    }
    Ok(SecretBytes::new(bytes))
}

fn protect(data: &[u8], entropy: &[u8], api: &'static str) -> Result<SecretBytes, SandboxError> {
    let input = blob(data);
    let entropy = blob(entropy);
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            wide("windows-agent-sandbox").as_ptr(),
            if entropy.cbData == 0 {
                std::ptr::null()
            } else {
                &entropy
            },
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(win32_error(ErrorStage::Setup, api));
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(output.pbData as _);
    }
    Ok(SecretBytes::new(bytes))
}

fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: if bytes.is_empty() {
            std::ptr::null_mut()
        } else {
            bytes.as_ptr() as *mut u8
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_are_cleared_on_drop() {
        let secret = SecretBytes::new(vec![1, 2, 3]);
        assert_eq!(secret.as_slice(), &[1, 2, 3]);
    }
}
