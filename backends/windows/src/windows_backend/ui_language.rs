//! The sandbox account's display language follows its caller's.
//!
//! The account's profile starts from the machine's default profile, so its
//! Windows tools speak the system's display language, while the user may have
//! chosen another. On a Chinese system with English chosen, `cmd`,
//! PowerShell and MSVC answered a sandboxed command in Chinese, in the
//! system's legacy code page, which a UTF-8 reader such as an agent sees as
//! garbage, where the same command outside the sandbox answers in English.
//! When a session is created, the broker copies the caller's
//! `PreferredUILanguages` into the account's hive, which it has loaded and
//! which the account itself cannot write. The value only picks the language
//! of messages and grants nothing; it is checked to be a short list of
//! language tags first.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY_USERS, REG_MULTI_SZ, RRF_RT_REG_MULTI_SZ, RegGetValueW, RegSetKeyValueW,
};

use super::wide;
use crate::error::{ErrorStage, SandboxError};

const DESKTOP_KEY: &str = r"Control Panel\Desktop";
const VALUE_NAME: &str = "PreferredUILanguages";
/// More preferences than anyone sets, and each tag at most this long.
const MAX_LANGUAGES: usize = 8;
const MAX_TAG_LEN: usize = 32;

/// Gives the account `account_sid` the display languages the caller
/// `caller_sid` chose. Returns whether the account's value changed. A caller
/// that chose none, or whose hive is not loaded, leaves the account alone.
pub(crate) fn follow_caller_ui_languages(
    caller_sid: &str,
    account_sid: &str,
) -> Result<bool, SandboxError> {
    let Some(languages) = read_languages(caller_sid)? else {
        return Ok(false);
    };
    if !valid_languages(&languages) {
        return Err(SandboxError::new(
            ErrorStage::Setup,
            "follow_caller_ui_languages",
            "the caller's display languages are not language tags",
        ));
    }
    if read_languages(account_sid)?.as_ref() == Some(&languages) {
        return Ok(false);
    }
    let data = multi_string(&languages);
    let status = unsafe {
        RegSetKeyValueW(
            HKEY_USERS,
            wide(&format!(r"{account_sid}\{DESKTOP_KEY}")).as_ptr(),
            wide(VALUE_NAME).as_ptr(),
            REG_MULTI_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(SandboxError::new(
            ErrorStage::Setup,
            "RegSetKeyValueW",
            "cannot set display languages",
        )
        .with_win32_error(status));
    }
    Ok(true)
}

/// `HKEY_USERS\<sid>\Control Panel\Desktop\PreferredUILanguages`, or `None`
/// when the value or the hive is missing.
fn read_languages(sid: &str) -> Result<Option<Vec<String>>, SandboxError> {
    let subkey = wide(&format!(r"{sid}\{DESKTOP_KEY}"));
    let name = wide(VALUE_NAME);
    let mut size = 0u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_USERS,
            subkey.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_MULTI_SZ,
            null_mut(),
            null_mut(),
            &mut size,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(SandboxError::new(
            ErrorStage::Setup,
            "RegGetValueW",
            "cannot read display languages",
        )
        .with_win32_error(status));
    }
    if size as usize > (MAX_LANGUAGES * (MAX_TAG_LEN + 1) + 1) * 2 {
        return Err(SandboxError::new(
            ErrorStage::Setup,
            "RegGetValueW",
            "display language list is too long",
        ));
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
    let status = unsafe {
        RegGetValueW(
            HKEY_USERS,
            subkey.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_MULTI_SZ,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(SandboxError::new(
            ErrorStage::Setup,
            "RegGetValueW",
            "cannot read display languages",
        )
        .with_win32_error(status));
    }
    buffer.truncate((size as usize) / 2);
    Ok(Some(parse_multi_string(&buffer)))
}

/// The strings of a `REG_MULTI_SZ` value: separated and ended by NULs.
fn parse_multi_string(data: &[u16]) -> Vec<String> {
    data.split(|unit| *unit == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn multi_string(values: &[String]) -> Vec<u16> {
    let mut data = Vec::new();
    for value in values {
        data.extend(value.encode_utf16());
        data.push(0);
    }
    data.push(0);
    data
}

/// Whether `languages` is a short, non-empty list of language tags such as
/// `en-US` or `zh-Hans-CN`.
fn valid_languages(languages: &[String]) -> bool {
    !languages.is_empty()
        && languages.len() <= MAX_LANGUAGES
        && languages.iter().all(|tag| {
            tag.len() <= MAX_TAG_LEN
                && tag.split('-').enumerate().all(|(index, part)| {
                    !part.is_empty()
                        && part.len() <= 8
                        && if index == 0 {
                            part.len() >= 2 && part.bytes().all(|byte| byte.is_ascii_alphabetic())
                        } else {
                            part.bytes().all(|byte| byte.is_ascii_alphanumeric())
                        }
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_lists_round_trip_and_only_tags_pass() {
        let languages = vec!["en-US".to_owned(), "zh-Hans-CN".to_owned()];
        assert_eq!(parse_multi_string(&multi_string(&languages)), languages);
        assert!(valid_languages(&languages));
        for bad in [
            vec![],
            vec!["".to_owned()],
            vec!["e".to_owned()],
            vec!["en_US".to_owned()],
            vec!["en-".to_owned()],
            vec![r"..\x".to_owned()],
            vec!["en-US".to_owned(); MAX_LANGUAGES + 1],
            vec!["a".repeat(MAX_TAG_LEN + 1)],
        ] {
            assert!(!valid_languages(&bad), "{bad:?}");
        }
    }

    #[test]
    fn a_missing_hive_reads_as_no_choice() {
        assert_eq!(read_languages("S-1-5-21-1-2-3-999999").unwrap(), None);
    }
}
