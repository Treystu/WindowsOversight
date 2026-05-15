use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PrivilegeInfo {
    pub is_admin: bool,
    pub uac_level: String,
    pub username: String,
    pub domain: String,
    pub sid: String,
    pub integrity_level: String,
    pub privileges: Vec<String>,
}

pub fn gather_privilege_info() -> PrivilegeInfo {
    let is_admin = check_admin();
    let uac = read_uac_level();
    let (username, domain) = get_username_domain();
    let integrity = get_integrity_level();
    let privileges = enumerate_privileges();

    PrivilegeInfo {
        is_admin,
        uac_level: uac,
        username,
        domain,
        sid: get_current_sid(),
        integrity_level: integrity,
        privileges,
    }
}

fn check_admin() -> bool {
    use std::mem;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: Read-only Win32 token query on current process handle
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut return_length = 0u32;
        let size = mem::size_of::<TOKEN_ELEVATION>() as u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            size,
            &mut return_length,
        );
        result.is_ok() && elevation.TokenIsElevated != 0
    }
}

fn read_uac_level() -> String {
    use windows::Win32::System::Registry::*;

    // SAFETY: RegOpenKeyExW with KEY_READ on well-known system path
    unsafe {
        let mut key = HKEY::default();
        let subkey =
            windows::core::w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
        let result = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &mut key);
        if result.is_err() {
            return "unknown".to_string();
        }

        let value_name = windows::core::w!("ConsentPromptBehaviorAdmin");
        let mut data_type = REG_VALUE_TYPE::default();
        let mut data = [0u8; 4];
        let mut data_size = 4u32;

        let result = RegQueryValueExW(
            key,
            value_name,
            None,
            Some(&mut data_type),
            Some(data.as_mut_ptr()),
            Some(&mut data_size),
        );

        let _ = RegCloseKey(key);

        if result.is_err() {
            return "unknown".to_string();
        }

        let value = u32::from_le_bytes(data);
        match value {
            0 => "disabled (no prompt)".to_string(),
            1 => "prompt for credentials on secure desktop".to_string(),
            2 => "prompt for consent on secure desktop".to_string(),
            3 => "prompt for credentials".to_string(),
            4 => "prompt for consent".to_string(),
            5 => "prompt for consent for non-Windows binaries (default)".to_string(),
            _ => format!("unknown ({})", value),
        }
    }
}

fn get_username_domain() -> (String, String) {
    let username = std::env::var("USERNAME").unwrap_or_else(|_| "unknown".to_string());
    let domain = std::env::var("USERDOMAIN").unwrap_or_else(|_| "unknown".to_string());
    (username, domain)
}

fn get_current_sid() -> String {
    // Use whoami /user output approach via environment
    std::env::var("USERPROFILE")
        .map(|p| {
            // Extract username from profile path as a fallback identifier
            p.rsplit('\\').next().unwrap_or("unknown").to_string()
        })
        .unwrap_or_else(|_| "unknown".to_string())
}

fn get_integrity_level() -> String {
    
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::*;
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: GetTokenInformation for integrity level, buffer pre-sized
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return "unknown".to_string();
        }

        let mut length = 0u32;
        let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut length);

        if length == 0 {
            return "unknown".to_string();
        }

        let mut buffer = vec![0u8; length as usize];
        let result = GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buffer.as_mut_ptr() as *mut _),
            length,
            &mut length,
        );

        if result.is_err() {
            return "unknown".to_string();
        }

        let tml = &*(buffer.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let sid = tml.Label.Sid;
        let sub_count = *windows::Win32::Security::GetSidSubAuthorityCount(sid) as u32;
        if sub_count == 0 {
            return "unknown".to_string();
        }
        let rid = *windows::Win32::Security::GetSidSubAuthority(sid, sub_count - 1);

        match rid {
            0x0000 => "Untrusted".to_string(),
            0x1000 => "Low".to_string(),
            0x2000 => "Medium".to_string(),
            0x2100 => "Medium High".to_string(),
            0x3000 => "High".to_string(),
            0x4000 => "System".to_string(),
            _ => format!("Unknown (RID: 0x{:04X})", rid),
        }
    }
}

fn enumerate_privileges() -> Vec<String> {
    // Read the privileges from the current token
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::*;
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut result = Vec::new();

    // SAFETY: GetTokenInformation for privileges + LookupPrivilegeNameW
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return result;
        }

        let mut length = 0u32;
        let _ = GetTokenInformation(token, TokenPrivileges, None, 0, &mut length);

        if length == 0 {
            return result;
        }

        let mut buffer = vec![0u8; length as usize];
        if GetTokenInformation(
            token,
            TokenPrivileges,
            Some(buffer.as_mut_ptr() as *mut _),
            length,
            &mut length,
        )
        .is_err()
        {
            return result;
        }

        let privileges = &*(buffer.as_ptr() as *const TOKEN_PRIVILEGES);
        let count = privileges.PrivilegeCount as usize;

        for i in 0..count {
            let priv_entry = &*privileges.Privileges.as_ptr().add(i);
            let mut name_len = 256u32;
            let mut name_buf = vec![0u16; name_len as usize];

            if LookupPrivilegeNameW(
                None,
                &priv_entry.Luid,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
            )
            .is_ok()
            {
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let enabled = priv_entry.Attributes.0 & 0x00000002 != 0; // SE_PRIVILEGE_ENABLED
                result.push(format!(
                    "{} [{}]",
                    name,
                    if enabled { "ENABLED" } else { "DISABLED" }
                ));
            }
        }
    }

    result
}
