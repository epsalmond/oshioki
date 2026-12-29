//! Dedicated ephemeral local administrator lifecycle for Windows Desktop UAC.
//!
//! Oshioki never uses the built-in `Administrator` (RID 500) or any account in
//! `OSHIOKI_ALLOWED_SIDS`. A dedicated local admin account stays disabled with
//! a freshly scrambled 32-character random password at all times except during
//! the brief (max 10 s) approval lease handed directly to `consent.exe` over
//! the `SYSTEM`-only pipe.

use anyhow::{Result, ensure};
use rand::{RngCore as _, rngs::OsRng};
use zeroize::Zeroizing;

use crate::enrollment::is_account_sid;

/// Default local administrator account name provisioned by `configure-uac`.
pub const DEFAULT_UAC_ADMIN_ACCOUNT: &str = "oshioki-admin";

/// Ownership marker stored in `USER_INFO_1::usri1_comment` for dedicated local
/// accounts created by Oshioki. `configure-uac` refuses to adopt, scramble, or
/// disable any pre-existing local account that lacks this exact marker.
pub const OSHIOKI_UAC_ADMIN_COMMENT: &str = "Managed by Oshioki Windows UAC";

const PASSWORD_LEN: usize = 32;
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGIT: &[u8] = b"23456789";
const SYMBOL: &[u8] = b"!@#$%^&*-_=+?";
const ALL_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?";

const RESERVED_ACCOUNTS: &[&str] = &[
    "administrator",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
    "system",
    "localsystem",
    "localservice",
    "networkservice",
];

/// Validates a dedicated Windows local UAC admin account name.
pub fn validate_uac_admin_account_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 20,
        "UAC admin account name must be 1 to 20 characters"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            && !name.starts_with('.')
            && !name.ends_with('.'),
        "UAC admin account name may only contain ASCII letters, digits, '-', '_', or interior '.'"
    );
    let lower = name.to_ascii_lowercase();
    ensure!(
        !RESERVED_ACCOUNTS.contains(&lower.as_str()),
        "refusing built-in or reserved Windows account '{name}' for Oshioki UAC"
    );
    Ok(())
}

/// Validates the resolved SID of the dedicated UAC admin account.
pub fn validate_uac_admin_sid(sid: &str, allowed_sids: &[String]) -> Result<()> {
    ensure!(
        is_account_sid(sid),
        "UAC admin account must resolve to a local user account SID"
    );
    let rid = sid
        .rsplit('-')
        .next()
        .and_then(|part| part.parse::<u32>().ok());
    ensure!(
        !matches!(rid, Some(500 | 501 | 503 | 504)),
        "refusing built-in Windows RID account for Oshioki UAC"
    );
    ensure!(
        !allowed_sids
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(sid)),
        "UAC admin account must not be one of OSHIOKI_ALLOWED_SIDS"
    );
    Ok(())
}

/// Validates that an existing local account carries `OSHIOKI_UAC_ADMIN_COMMENT`
/// so `configure-uac` never adopts, scrambles, or disables an operator's
/// pre-existing administrator account.
pub fn validate_existing_uac_admin_comment(comment: Option<&str>) -> Result<()> {
    ensure!(
        comment == Some(OSHIOKI_UAC_ADMIN_COMMENT),
        "refusing to adopt existing local account not managed by Oshioki"
    );
    Ok(())
}

/// Validates the target UAC admin SID during provisioning, refusing built-in
/// RIDs, configured `OSHIOKI_ALLOWED_SIDS`, and the invoking caller's own SID.
pub fn validate_uac_admin_sid_for_provision(
    sid: &str,
    allowed_sids: &[String],
    invoking_sid: Option<&str>,
) -> Result<()> {
    validate_uac_admin_sid(sid, allowed_sids)?;
    if let Some(invoker) = invoking_sid {
        ensure!(
            !invoker.eq_ignore_ascii_case(sid),
            "UAC admin account must not be the invoking administrator account"
        );
    }
    Ok(())
}

fn pick_byte(alphabet: &[u8]) -> u8 {
    let mut rng = OsRng;
    let len = u32::try_from(alphabet.len()).expect("alphabet fits in u32");
    let limit = u32::MAX - (u32::MAX % len);
    loop {
        let candidate = rng.next_u32();
        if candidate < limit {
            return alphabet[(candidate % len) as usize];
        }
    }
}

/// Generates a 32-character cryptographically random password containing at
/// least one uppercase, lowercase, digit, and symbol (satisfying Windows
/// complexity policies) wrapped in `Zeroizing<String>`.
pub fn generate_ephemeral_password() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(PASSWORD_LEN));
    bytes.push(pick_byte(UPPER));
    bytes.push(pick_byte(LOWER));
    bytes.push(pick_byte(DIGIT));
    bytes.push(pick_byte(SYMBOL));
    while bytes.len() < PASSWORD_LEN {
        bytes.push(pick_byte(ALL_CHARS));
    }
    // Fisher-Yates shuffle using OsRng.
    let mut rng = OsRng;
    for i in (1..bytes.len()).rev() {
        let bound = u32::try_from(i + 1).unwrap_or(1);
        let limit = u32::MAX - (u32::MAX % bound);
        let j = loop {
            let v = rng.next_u32();
            if v < limit {
                break (v % bound) as usize;
            }
        };
        bytes.swap(i, j);
    }
    let text = String::from_utf8(bytes.to_vec()).unwrap_or_default();
    Zeroizing::new(text)
}

#[cfg(windows)]
pub use imp::{
    current_process_user_sid, enable_with_ephemeral_password, provision_uac_admin,
    scramble_and_disable, verify_uac_admin_account,
};

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::{
        ffi::c_void,
        io,
        os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
        ptr::{null, null_mut},
    };

    use anyhow::{Context as _, Result, bail};
    use windows_sys::Win32::{
        Foundation::{ERROR_MEMBER_IN_ALIAS, ERROR_SUCCESS, HANDLE, LocalFree},
        NetworkManagement::NetManagement::{
            LOCALGROUP_MEMBERS_INFO_0, NERR_Success, NERR_UserExists, NERR_UserNotFound,
            NetApiBufferFree, NetLocalGroupAddMembers, NetUserAdd, NetUserGetInfo, NetUserSetInfo,
            UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD, UF_NORMAL_ACCOUNT, UF_SCRIPT, USER_INFO_1,
            USER_INFO_1003, USER_INFO_1008, USER_PRIV_USER,
        },
        Security::{
            Authentication::Identity::{
                LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights,
                LsaClose, LsaNtStatusToWinError, LsaOpenPolicy, POLICY_CREATE_ACCOUNT,
                POLICY_LOOKUP_NAMES,
            },
            Authorization::ConvertSidToStringSidW,
            CreateWellKnownSid, GetTokenInformation, LookupAccountNameW, LookupAccountSidW, PSID,
            TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
        },
        System::{
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE,
                RegCloseKey, RegCreateKeyExW, RegSetValueExW,
            },
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };
    use zeroize::Zeroizing;

    use super::{
        OSHIOKI_UAC_ADMIN_COMMENT, generate_ephemeral_password,
        validate_existing_uac_admin_comment, validate_uac_admin_account_name,
        validate_uac_admin_sid, validate_uac_admin_sid_for_provision,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn wide_zeroizing(s: &str) -> Zeroizing<Vec<u16>> {
        Zeroizing::new(s.encode_utf16().chain([0]).collect())
    }

    fn lookup_account_sid(account: &str) -> Result<(Vec<u8>, String)> {
        let user_w = wide(account);
        let mut sid_len = 0_u32;
        let mut domain_len = 0_u32;
        let mut sid_use = 0;
        // SAFETY: probing required SID and domain buffer sizes for `account`.
        unsafe {
            LookupAccountNameW(
                null(),
                user_w.as_ptr(),
                null_mut(),
                &raw mut sid_len,
                null_mut(),
                &raw mut domain_len,
                &raw mut sid_use,
            );
        }
        if sid_len == 0 {
            return Err(io::Error::last_os_error()).context("look up UAC admin account SID");
        }
        let mut sid_buf = vec![0_u8; sid_len as usize];
        let mut domain_buf = vec![0_u16; domain_len.max(1) as usize];
        // SAFETY: both buffers are allocated with the sizes returned above.
        let ok = unsafe {
            LookupAccountNameW(
                null(),
                user_w.as_ptr(),
                sid_buf.as_mut_ptr().cast(),
                &raw mut sid_len,
                domain_buf.as_mut_ptr(),
                &raw mut domain_len,
                &raw mut sid_use,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error()).context("resolve UAC admin account SID");
        }
        let mut sid_str_ptr = null_mut();
        // SAFETY: `sid_buf` contains a valid binary SID.
        if unsafe {
            ConvertSidToStringSidW(
                sid_buf.as_mut_ptr().cast::<std::ffi::c_void>(),
                &raw mut sid_str_ptr,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("format UAC admin account SID");
        }
        // SAFETY: Advapi32 returned a NUL-terminated LocalAlloc wide string.
        let formatted = unsafe {
            let mut len = 0;
            while *sid_str_ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
            LocalFree(sid_str_ptr.cast());
            text
        };
        Ok((sid_buf, formatted))
    }

    pub fn verify_uac_admin_account(account: &str, allowed_sids: &[String]) -> Result<()> {
        validate_uac_admin_account_name(account)?;
        let (_raw_sid, sid_string) = lookup_account_sid(account)?;
        validate_uac_admin_sid(&sid_string, allowed_sids)?;
        Ok(())
    }

    fn get_user_flags(account_w: &[u16]) -> Result<u32> {
        let mut buf: *mut u8 = null_mut();
        // SAFETY: `account_w` is NUL-terminated and `buf` receives a NetApi-allocated `USER_INFO_1`.
        let status = unsafe { NetUserGetInfo(null(), account_w.as_ptr(), 1, &raw mut buf) };
        if status != NERR_Success || buf.is_null() {
            bail!("NetUserGetInfo failed with error {status}");
        }
        // SAFETY: level 1 returns a NetApi heap-allocated, properly aligned
        // `USER_INFO_1` pointer freed via `NetApiBufferFree`.
        #[allow(clippy::cast_ptr_alignment)]
        let flags = unsafe {
            let flags = (*buf.cast::<USER_INFO_1>()).usri1_flags;
            NetApiBufferFree(buf.cast());
            flags
        };
        Ok(flags)
    }

    fn set_user_password(account_w: &[u16], password: &str) -> Result<()> {
        let mut pass_w = wide_zeroizing(password);
        let info = USER_INFO_1003 {
            usri1003_password: pass_w.as_mut_ptr(),
        };
        // SAFETY: `account_w` and `pass_w` are NUL-terminated for the duration of the call.
        let status = unsafe {
            NetUserSetInfo(
                null(),
                account_w.as_ptr(),
                1003,
                (&raw const info).cast::<u8>(),
                null_mut(),
            )
        };
        if status != NERR_Success {
            bail!("NetUserSetInfo(password) failed with error {status}");
        }
        Ok(())
    }

    fn set_user_flags(account_w: &[u16], flags: u32) -> Result<()> {
        let info = USER_INFO_1008 {
            usri1008_flags: flags,
        };
        // SAFETY: `account_w` is NUL-terminated and `info` is a complete `USER_INFO_1008`.
        let status = unsafe {
            NetUserSetInfo(
                null(),
                account_w.as_ptr(),
                1008,
                (&raw const info).cast::<u8>(),
                null_mut(),
            )
        };
        if status != NERR_Success {
            bail!("NetUserSetInfo(flags) failed with error {status}");
        }
        Ok(())
    }

    /// Returns the string SID of the user running the current process.
    pub fn current_process_user_sid() -> Result<String> {
        let mut tok: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` is a valid pseudo-handle and `tok` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut tok) } == 0
            || tok.is_null()
        {
            return Err(io::Error::last_os_error()).context("open current process token");
        }
        // SAFETY: owned token handle.
        let tok = unsafe { OwnedHandle::from_raw_handle(tok.cast()) };
        let mut buffer = [0_u64; 32];
        let mut len = 0_u32;
        let buf_len = u32::try_from(size_of_val(&buffer))?;
        // SAFETY: reading `TokenUser` into aligned `buffer`.
        if unsafe {
            GetTokenInformation(
                tok.as_raw_handle().cast(),
                TokenUser,
                buffer.as_mut_ptr().cast::<c_void>(),
                buf_len,
                &raw mut len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("query current process user SID");
        }
        // SAFETY: `buffer` holds a valid `TOKEN_USER`.
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if sid.is_null() {
            bail!("current process token has null user SID");
        }
        let mut sid_str_ptr = null_mut();
        // SAFETY: formatting live SID into LocalAlloc UTF-16 string.
        if unsafe { ConvertSidToStringSidW(sid, &raw mut sid_str_ptr) } == 0 {
            return Err(io::Error::last_os_error()).context("format current process user SID");
        }
        // SAFETY: Advapi32 returned a NUL-terminated LocalAlloc wide string.
        let formatted = unsafe {
            let mut n = 0;
            while *sid_str_ptr.add(n) != 0 {
                n += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, n));
            LocalFree(sid_str_ptr.cast());
            text
        };
        Ok(formatted)
    }

    fn get_existing_user_comment(account_w: &[u16]) -> Result<Option<String>> {
        let mut buf: *mut u8 = null_mut();
        // SAFETY: `account_w` is NUL-terminated and `buf` receives a NetApi-allocated `USER_INFO_1`.
        let status = unsafe { NetUserGetInfo(null(), account_w.as_ptr(), 1, &raw mut buf) };
        if status == NERR_UserNotFound {
            return Ok(None);
        }
        if status != NERR_Success || buf.is_null() {
            bail!("NetUserGetInfo failed with error {status}");
        }
        // SAFETY: level 1 returns a NetApi heap-allocated, properly aligned
        // `USER_INFO_1` pointer freed via `NetApiBufferFree`.
        #[allow(clippy::cast_ptr_alignment)]
        let comment = unsafe {
            let raw_comment = (*buf.cast::<USER_INFO_1>()).usri1_comment;
            let text = if raw_comment.is_null() {
                String::new()
            } else {
                let mut n = 0;
                while *raw_comment.add(n) != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(raw_comment, n))
            };
            NetApiBufferFree(buf.cast());
            text
        };
        Ok(Some(comment))
    }

    /// Disables the dedicated UAC admin account (`UF_ACCOUNTDISABLE`) first and
    /// then scrambles its password with fresh random entropy. Both steps are
    /// attempted independently; returns an error if either step fails.
    pub fn scramble_and_disable(account: &str) -> Result<()> {
        validate_uac_admin_account_name(account)?;
        let account_w = wide(account);

        // Disable FIRST (level 1008). If reading current flags fails, still
        // attempt a conservative disabled flag write so we never skip disabling.
        let disable_result = match get_user_flags(&account_w) {
            Ok(flags) => set_user_flags(
                &account_w,
                flags | UF_ACCOUNTDISABLE | UF_DONT_EXPIRE_PASSWD,
            ),
            Err(read_err) => {
                let fallback_flags =
                    UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD | UF_ACCOUNTDISABLE;
                let _ = set_user_flags(&account_w, fallback_flags);
                Err(read_err)
            }
        };

        // Scramble password independently even if disabling reported an error.
        let password = generate_ephemeral_password();
        let scramble_result = set_user_password(&account_w, &password);

        match (disable_result, scramble_result) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(disable_err), Err(scramble_err)) => bail!(
                "failed to disable UAC admin ({disable_err}) and scramble password ({scramble_err})"
            ),
            (Err(disable_err), Ok(())) => Err(disable_err),
            (Ok(()), Err(scramble_err)) => Err(scramble_err),
        }
    }

    /// Verifies the dedicated UAC admin account, sets a fresh 32-char random
    /// password, and clears `UF_ACCOUNTDISABLE`, returning the ephemeral secret.
    pub fn enable_with_ephemeral_password(
        account: &str,
        allowed_sids: &[String],
    ) -> Result<Zeroizing<String>> {
        verify_uac_admin_account(account, allowed_sids)?;
        let account_w = wide(account);
        let password = generate_ephemeral_password();
        set_user_password(&account_w, &password)?;
        let flags = get_user_flags(&account_w)?;
        let enabled_flags = (flags & !UF_ACCOUNTDISABLE) | UF_DONT_EXPIRE_PASSWD;
        set_user_flags(&account_w, enabled_flags)?;
        Ok(password)
    }

    fn local_administrators_group_name() -> Result<Vec<u16>> {
        let mut sid_buf = [0_u8; 68];
        let mut sid_len = u32::try_from(sid_buf.len())?;
        // SAFETY: `sid_buf` is writable for `sid_len` bytes.
        if unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                sid_buf.as_mut_ptr().cast(),
                &raw mut sid_len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("build Administrators SID");
        }
        let mut name = [0_u16; 256];
        let mut name_len = 256_u32;
        let mut domain = [0_u16; 256];
        let mut domain_len = 256_u32;
        let mut use_kind = 0;
        // SAFETY: `sid_buf` holds a valid well-known SID and buffers have advertised capacities.
        if unsafe {
            LookupAccountSidW(
                null(),
                sid_buf.as_mut_ptr().cast::<std::ffi::c_void>(),
                name.as_mut_ptr(),
                &raw mut name_len,
                domain.as_mut_ptr(),
                &raw mut domain_len,
                &raw mut use_kind,
            )
        } == 0
        {
            return Err(io::Error::last_os_error()).context("look up local Administrators group");
        }
        let mut group = name[..name_len as usize].to_vec();
        group.push(0);
        Ok(group)
    }

    fn hide_from_winlogon_user_list(account: &str) -> Result<()> {
        let subkey =
            wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList");
        let value_name = wide(account);
        let mut key: HKEY = null_mut();
        let mut disposition = 0_u32;
        // SAFETY: `subkey` is NUL-terminated and `key` receives an opened registry handle.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &raw mut key,
                &raw mut disposition,
            )
        };
        if status != ERROR_SUCCESS {
            bail!("RegCreateKeyExW(SpecialAccounts\\UserList) failed with error {status}");
        }
        let zero: u32 = 0;
        // SAFETY: `key` is live and `zero` is a 4-byte `REG_DWORD`.
        let set_status = unsafe {
            RegSetValueExW(
                key,
                value_name.as_ptr(),
                0,
                REG_DWORD,
                (&raw const zero).cast::<u8>(),
                u32::try_from(size_of::<u32>())?,
            )
        };
        // SAFETY: closing the handle opened above.
        unsafe {
            RegCloseKey(key);
        }
        if set_status != ERROR_SUCCESS {
            bail!("RegSetValueExW(SpecialAccounts\\UserList) failed with error {set_status}");
        }
        Ok(())
    }

    fn deny_remote_and_network_logon(sid: PSID) -> Result<()> {
        let mut policy: LSA_HANDLE = 0;
        let attrs = LSA_OBJECT_ATTRIBUTES::default();
        let access = u32::try_from(POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT)?;
        // SAFETY: opening local LSA policy with zeroed `LSA_OBJECT_ATTRIBUTES`.
        let open_status =
            unsafe { LsaOpenPolicy(null(), &raw const attrs, access, &raw mut policy) };
        if open_status != 0 {
            // SAFETY: converting NTSTATUS to Win32 error code.
            let win_err = unsafe { LsaNtStatusToWinError(open_status) };
            bail!("LsaOpenPolicy failed with error {win_err}");
        }

        let mut deny_net: Vec<u16> = "SeDenyNetworkLogonRight".encode_utf16().collect();
        let mut deny_rdp: Vec<u16> = "SeDenyRemoteInteractiveLogonRight".encode_utf16().collect();
        let rights = [
            LSA_UNICODE_STRING {
                Length: u16::try_from(deny_net.len() * 2)?,
                MaximumLength: u16::try_from(deny_net.len() * 2)?,
                Buffer: deny_net.as_mut_ptr(),
            },
            LSA_UNICODE_STRING {
                Length: u16::try_from(deny_rdp.len() * 2)?,
                MaximumLength: u16::try_from(deny_rdp.len() * 2)?,
                Buffer: deny_rdp.as_mut_ptr(),
            },
        ];

        // SAFETY: `policy`, `sid`, and `rights` buffers stay live across the call.
        let add_status = unsafe { LsaAddAccountRights(policy, sid, rights.as_ptr(), 2) };
        // SAFETY: closing policy handle opened above.
        unsafe {
            LsaClose(policy);
        }
        if add_status != 0 {
            // SAFETY: converting NTSTATUS to Win32 error code.
            let win_err = unsafe { LsaNtStatusToWinError(add_status) };
            bail!("LsaAddAccountRights failed with error {win_err}");
        }
        Ok(())
    }

    /// Provisions the dedicated local admin account for Windows Desktop UAC:
    /// refuses pre-existing accounts that do not carry `OSHIOKI_UAC_ADMIN_COMMENT`,
    /// refuses the invoking administrator's SID and any `OSHIOKI_ALLOWED_SIDS`,
    /// creates the account if absent, adds it to local `Administrators`
    /// (by SID `S-1-5-32-544`), hides it from the sign-in screen, denies
    /// network/RDP logon rights, and leaves it disabled with a scrambled
    /// password.
    pub fn provision_uac_admin(
        account: &str,
        allowed_sids: &[String],
        invoking_sid: Option<&str>,
    ) -> Result<()> {
        validate_uac_admin_account_name(account)?;
        let resolved_invoker = match invoking_sid {
            Some(sid) => sid.to_owned(),
            None => current_process_user_sid()?,
        };
        let mut user_w = wide(account);

        if let Some(existing_comment) = get_existing_user_comment(&user_w)? {
            validate_existing_uac_admin_comment(Some(existing_comment.as_str()))?;
            let (_, existing_sid) = lookup_account_sid(account)?;
            validate_uac_admin_sid_for_provision(
                &existing_sid,
                allowed_sids,
                Some(resolved_invoker.as_str()),
            )?;
        } else {
            let initial_password = generate_ephemeral_password();
            let mut pass_w = wide_zeroizing(&initial_password);
            let mut comment_w = wide(OSHIOKI_UAC_ADMIN_COMMENT);
            let info = USER_INFO_1 {
                usri1_name: user_w.as_mut_ptr(),
                usri1_password: pass_w.as_mut_ptr(),
                usri1_password_age: 0,
                usri1_priv: USER_PRIV_USER,
                usri1_home_dir: null_mut(),
                usri1_comment: comment_w.as_mut_ptr(),
                usri1_flags: UF_SCRIPT
                    | UF_NORMAL_ACCOUNT
                    | UF_DONT_EXPIRE_PASSWD
                    | UF_ACCOUNTDISABLE,
                usri1_script_path: null_mut(),
            };
            // SAFETY: `info` points to NUL-terminated UTF-16 buffers valid for the call.
            let add_status =
                unsafe { NetUserAdd(null(), 1, (&raw const info).cast::<u8>(), null_mut()) };
            if add_status == NERR_UserExists {
                let raced_comment = get_existing_user_comment(&user_w)?;
                validate_existing_uac_admin_comment(raced_comment.as_deref())?;
            } else if add_status != NERR_Success {
                bail!("NetUserAdd failed with error {add_status}");
            }
        }

        let (mut sid_buf, sid_string) = lookup_account_sid(account)?;
        validate_uac_admin_sid_for_provision(
            &sid_string,
            allowed_sids,
            Some(resolved_invoker.as_str()),
        )?;

        let admins_group = local_administrators_group_name()?;
        let member = LOCALGROUP_MEMBERS_INFO_0 {
            lgrmi0_sid: sid_buf.as_mut_ptr().cast(),
        };
        // SAFETY: `admins_group` is NUL-terminated and `member.lgrmi0_sid` points into `sid_buf`.
        let group_status = unsafe {
            NetLocalGroupAddMembers(
                null(),
                admins_group.as_ptr(),
                0,
                (&raw const member).cast::<u8>(),
                1,
            )
        };
        if group_status != NERR_Success && group_status != ERROR_MEMBER_IN_ALIAS {
            bail!("NetLocalGroupAddMembers failed with error {group_status}");
        }

        hide_from_winlogon_user_list(account)?;
        deny_remote_and_network_logon(sid_buf.as_mut_ptr().cast())?;
        scramble_and_disable(account)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dedicated_uac_admin_names_and_refuses_builtins() {
        validate_uac_admin_account_name("oshioki-admin").unwrap();
        validate_uac_admin_account_name("uac_admin.01").unwrap();
        for bad in [
            "",
            "Administrator",
            "ADMINISTRATOR",
            "Guest",
            "SYSTEM",
            "LocalSystem",
            ".leadingdot",
            "trailingdot.",
            "has space",
            "has\\slash",
            "way-too-long-sam-account-name",
        ] {
            assert!(
                validate_uac_admin_account_name(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn refuses_builtin_rid_500_and_allowed_sids() {
        let allowed = vec!["S-1-5-21-100-200-300-1001".into()];
        validate_uac_admin_sid("S-1-5-21-100-200-300-1002", &allowed).unwrap();
        assert!(validate_uac_admin_sid("S-1-5-21-100-200-300-500", &allowed).is_err());
        assert!(validate_uac_admin_sid("S-1-5-21-100-200-300-501", &allowed).is_err());
        assert!(validate_uac_admin_sid("S-1-5-21-100-200-300-1001", &allowed).is_err());
        assert!(validate_uac_admin_sid("S-1-5-18", &allowed).is_err());
    }

    #[test]
    fn refuses_existing_non_oshioki_accounts_and_invoking_sid() {
        validate_existing_uac_admin_comment(Some(OSHIOKI_UAC_ADMIN_COMMENT)).unwrap();
        for bad_comment in [
            None,
            Some(""),
            Some("Local operator admin"),
            Some("Oshioki ephemeral UAC elevation account"),
            Some("managed by oshioki windows uac"),
        ] {
            assert!(
                validate_existing_uac_admin_comment(bad_comment).is_err(),
                "should refuse comment {bad_comment:?}"
            );
        }

        let allowed = vec!["S-1-5-21-100-200-300-1001".into()];
        let invoker = "S-1-5-21-100-200-300-1005";
        validate_uac_admin_sid_for_provision("S-1-5-21-100-200-300-1002", &allowed, Some(invoker))
            .unwrap();
        assert!(validate_uac_admin_sid_for_provision(invoker, &allowed, Some(invoker)).is_err());
        assert!(
            validate_uac_admin_sid_for_provision(
                "s-1-5-21-100-200-300-1005",
                &allowed,
                Some(invoker),
            )
            .is_err()
        );
        assert!(
            validate_uac_admin_sid_for_provision(
                "S-1-5-21-100-200-300-1001",
                &allowed,
                Some(invoker),
            )
            .is_err()
        );
    }

    #[test]
    fn generated_ephemeral_passwords_meet_complexity_and_vary() {
        let p1 = generate_ephemeral_password();
        let p2 = generate_ephemeral_password();
        assert_eq!(p1.len(), 32);
        assert_ne!(&*p1, &*p2);
        assert!(p1.bytes().any(|b| b.is_ascii_uppercase()));
        assert!(p1.bytes().any(|b| b.is_ascii_lowercase()));
        assert!(p1.bytes().any(|b| b.is_ascii_digit()));
        assert!(p1.bytes().any(|b| SYMBOL.contains(&b)));
    }
}
