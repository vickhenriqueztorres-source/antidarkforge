//! Alocação de `data_dir` por perfil com ACL restrita ao SID do serviço (T-004, R-SEC-03).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lock::normalize_data_dir_path;

/// Erros de alocação e isolamento de diretório de perfil.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("unsupported platform")]
    UnsupportedPlatform,

    #[error("Identificador de perfil inválido '{0}': caracteres de travessia de caminho não são permitidos (R-SEC-03)")]
    InvalidProfileId(String),

    #[error("Falha de I/O ao criar diretório de perfil '{path}': {reason}")]
    IoError { path: String, reason: String },

    #[error("Falha ao aplicar ou consultar ACL do Windows em '{path}': {reason}")]
    AclError { path: String, reason: String },

    #[error("Acesso negado ao diretório '{path}' para o SID '{sid}'")]
    AccessDenied { path: String, sid: String },
}

/// Representa um `data_dir` alocado e protegido por ACL para um perfil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllocatedDataDir {
    pub profile_id: String,
    pub path: PathBuf,
    pub normalized_path: String,
    pub owner_sid: String,
}

/// Valida o `profile_id` contra path traversal (R-SEC-03).
pub fn validate_profile_id(profile_id: &str) -> Result<(), ProfileError> {
    let trimmed = profile_id.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        return Err(ProfileError::InvalidProfileId(profile_id.to_string()));
    }
    Ok(())
}

/// Aloca o `data_dir` derivado do `profile_id` dentro de `base_dir` e aplica ACL exclusiva ao SID do processo atual.
pub fn allocate_profile_data_dir(
    base_dir: &Path,
    profile_id: &str,
) -> Result<AllocatedDataDir, ProfileError> {
    validate_profile_id(profile_id)?;
    let target_dir = base_dir.join(profile_id);
    fs::create_dir_all(&target_dir).map_err(|err| ProfileError::IoError {
        path: target_dir.display().to_string(),
        reason: err.to_string(),
    })?;

    let owner_sid = current_process_sid_string()?;
    apply_exclusive_sid_acl(&target_dir, &owner_sid)?;

    Ok(AllocatedDataDir {
        profile_id: profile_id.to_string(),
        normalized_path: normalize_data_dir_path(&target_dir),
        path: target_dir,
        owner_sid,
    })
}

/// Obtém o SID do processo/serviço atual como string (`S-1-5-...`).
#[cfg(windows)]
pub fn current_process_sid_string() -> Result<String, ProfileError> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: Consulta de token do processo atual usando buffer dimensionado pelo próprio Win32.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|err| {
            ProfileError::AclError {
                path: "<process-token>".to_string(),
                reason: err.to_string(),
            }
        })?;

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return Err(ProfileError::AclError {
                path: "<process-token>".to_string(),
                reason: "GetTokenInformation retornou tamanho zero".to_string(),
            });
        }

        let mut buffer = vec![0u8; needed as usize];
        let info_res = GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        info_res.map_err(|err| ProfileError::AclError {
            path: "<process-token>".to_string(),
            reason: err.to_string(),
        })?;

        let token_user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let mut sid_str_ptr = PWSTR::null();
        ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str_ptr).map_err(|err| {
            ProfileError::AclError {
                path: "<process-token>".to_string(),
                reason: err.to_string(),
            }
        })?;

        let sid_string = sid_str_ptr.to_string().map_err(|err| ProfileError::AclError {
            path: "<process-token>".to_string(),
            reason: err.to_string(),
        })?;
        let _ = LocalFree(Some(HLOCAL(sid_str_ptr.0.cast())));
        Ok(sid_string)
    }
}

#[cfg(not(windows))]
pub fn current_process_sid_string() -> Result<String, ProfileError> {
    Err(ProfileError::UnsupportedPlatform)
}

/// Aplica uma DACL protegida no diretório `data_dir` concedendo acesso exclusivamente ao `owner_sid`.
#[cfg(windows)]
pub fn apply_exclusive_sid_acl(data_dir: &Path, owner_sid: &str) -> Result<(), ProfileError> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, GENERIC_ALL, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSidToSidW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
        NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_W,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };

    let sid_wide: Vec<u16> = owner_sid.encode_utf16().chain(std::iter::once(0)).collect();
    let path_wide: Vec<u16> = data_dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: Chamadas FFI Win32 de manipulação de DACL com liberação garantida de PSID e PACL.
    unsafe {
        let mut psid = PSID::default();
        ConvertStringSidToSidW(PCWSTR(sid_wide.as_ptr()), &mut psid).map_err(|err| {
            ProfileError::AclError {
                path: data_dir.display().to_string(),
                reason: format!("ConvertStringSidToSidW falhou: {err}"),
            }
        })?;

        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL.0,
            grfAccessMode: SET_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: windows::core::PWSTR(psid.0.cast()),
            },
        };

        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        let entries_status = SetEntriesInAclW(Some(&[ea]), None, &mut new_dacl);
        if entries_status != ERROR_SUCCESS {
            let _ = LocalFree(Some(HLOCAL(psid.0)));
            return Err(ProfileError::AclError {
                path: data_dir.display().to_string(),
                reason: format!("SetEntriesInAclW erro Win32 {:?}", entries_status),
            });
        }

        let sec_info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        let set_status = SetNamedSecurityInfoW(
            PCWSTR(path_wide.as_ptr()),
            SE_FILE_OBJECT,
            sec_info,
            None,
            None,
            Some(new_dacl),
            None,
        );

        let _ = LocalFree(Some(HLOCAL(new_dacl.cast())));
        let _ = LocalFree(Some(HLOCAL(psid.0)));

        if set_status != ERROR_SUCCESS {
            return Err(ProfileError::AclError {
                path: data_dir.display().to_string(),
                reason: format!("SetNamedSecurityInfoW erro Win32 {:?}", set_status),
            });
        }

        Ok(())
    }
}

#[cfg(not(windows))]
pub fn apply_exclusive_sid_acl(_data_dir: &Path, _owner_sid: &str) -> Result<(), ProfileError> {
    Err(ProfileError::UnsupportedPlatform)
}

/// Verifica na DACL real do diretório no NTFS se `candidate_sid` possui permissão de acesso.
/// Retorna `Err(ProfileError::AccessDenied)` se o SID não estiver autorizado na DACL protegida.
#[cfg(windows)]
pub fn verify_sid_access(data_dir: &Path, candidate_sid: &str) -> Result<(), ProfileError> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        AclSizeInformation, EqualSid, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACE_HEADER,
        ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };

    const ACCESS_ALLOWED_ACE_TYPE_VAL: u8 = 0;

    let sid_wide: Vec<u16> = candidate_sid
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let path_wide: Vec<u16> = data_dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: Leitura da DACL real via GetNamedSecurityInfoW e comparação de ACEs via EqualSid.
    unsafe {
        let mut target_sid = PSID::default();
        ConvertStringSidToSidW(PCWSTR(sid_wide.as_ptr()), &mut target_sid).map_err(|err| {
            ProfileError::AclError {
                path: data_dir.display().to_string(),
                reason: format!("SID inválido '{candidate_sid}': {err}"),
            }
        })?;

        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        let status = GetNamedSecurityInfoW(
            PCWSTR(path_wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        );

        if status != ERROR_SUCCESS || dacl.is_null() {
            let _ = LocalFree(Some(HLOCAL(target_sid.0)));
            return Err(ProfileError::AclError {
                path: data_dir.display().to_string(),
                reason: format!("GetNamedSecurityInfoW erro {:?}", status),
            });
        }

        let mut size_info = ACL_SIZE_INFORMATION::default();
        let info_res = GetAclInformation(
            dacl,
            (&mut size_info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        );
        if let Err(err) = info_res {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            let _ = LocalFree(Some(HLOCAL(target_sid.0)));
            return Err(ProfileError::AclError {
                path: data_dir.display().to_string(),
                reason: format!("GetAclInformation falhou: {err}"),
            });
        }

        let mut allowed = false;
        for idx in 0..size_info.AceCount {
            let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            if GetAce(dacl, idx, &mut ace_ptr).is_ok() && !ace_ptr.is_null() {
                let header = &*(ace_ptr as *const ACE_HEADER);
                if header.AceType == ACCESS_ALLOWED_ACE_TYPE_VAL {
                    let allowed_ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                    let ace_sid = PSID((&allowed_ace.SidStart as *const u32) as *mut _);
                    if EqualSid(ace_sid, target_sid).is_ok() && allowed_ace.Mask != 0 {
                        allowed = true;
                        break;
                    }
                }
            }
        }

        let _ = LocalFree(Some(HLOCAL(sd.0)));
        let _ = LocalFree(Some(HLOCAL(target_sid.0)));

        if allowed {
            Ok(())
        } else {
            Err(ProfileError::AccessDenied {
                path: data_dir.display().to_string(),
                sid: candidate_sid.to_string(),
            })
        }
    }
}

#[cfg(not(windows))]
pub fn verify_sid_access(_data_dir: &Path, _candidate_sid: &str) -> Result<(), ProfileError> {
    Err(ProfileError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use uuid::Uuid;

    #[test]
    fn test_profile_data_dir_acl_denies_other_sid() {
        let base_dir = env::temp_dir().join(format!("antidetect-acl-{}", Uuid::new_v4()));
        let allocated = allocate_profile_data_dir(&base_dir, "prof-0001").unwrap();

        // O SID do próprio serviço tem acesso garantido na DACL do diretório
        assert!(verify_sid_access(&allocated.path, &allocated.owner_sid).is_ok());

        // Outro SID (ex.: Builtin Guests S-1-5-32-546 e Anonymous S-1-5-7) recebe Acesso Negado
        let guest_sid = "S-1-5-32-546";
        let res_guest = verify_sid_access(&allocated.path, guest_sid);
        assert_eq!(
            res_guest,
            Err(ProfileError::AccessDenied {
                path: allocated.path.display().to_string(),
                sid: guest_sid.to_string(),
            })
        );

        let anonymous_sid = "S-1-5-7";
        assert!(matches!(
            verify_sid_access(&allocated.path, anonymous_sid),
            Err(ProfileError::AccessDenied { .. })
        ));

        let _ = fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn test_r_sec_03_rejects_arbitrary_or_traversal_profile_id() {
        let base_dir = env::temp_dir();
        assert!(matches!(
            allocate_profile_data_dir(&base_dir, "../escape"),
            Err(ProfileError::InvalidProfileId(_))
        ));
        assert!(matches!(
            allocate_profile_data_dir(&base_dir, r"C:\Windows"),
            Err(ProfileError::InvalidProfileId(_))
        ));
    }
}
