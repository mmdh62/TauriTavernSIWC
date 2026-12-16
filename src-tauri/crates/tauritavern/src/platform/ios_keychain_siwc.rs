#![cfg(target_os = "ios")]

use std::ffi::c_void;
use std::ptr;

use async_trait::async_trait;
use objc2_foundation::NSBundle;
use tt_domain::errors::DomainError;
use tt_ports::siwc::{SiwcCredentialStore, StoredSiwcState, ZeroizingBytes};

const KEYCHAIN_ACCOUNT: &str = "chatgpt_subscription_v1";
const KEYCHAIN_SERVICE_SUFFIX: &str = "siwc";
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

type OSStatus = i32;
type CFIndex = isize;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFStringRef = *const c_void;
type CFDataRef = *const c_void;
type CFBooleanRef = *const c_void;

const ERR_SEC_SUCCESS: OSStatus = 0;
const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;
const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;

#[repr(C)]
struct CFDictionaryKeyCallBacks {
    _opaque: [u8; 0],
}

#[repr(C)]
struct CFDictionaryValueCallBacks {
    _opaque: [u8; 0],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFBooleanTrue: CFBooleanRef;
    static kCFTypeDictionaryKeyCallBacks: CFDictionaryKeyCallBacks;
    static kCFTypeDictionaryValueCallBacks: CFDictionaryValueCallBacks;

    fn CFDictionaryCreateMutable(
        allocator: CFAllocatorRef,
        capacity: CFIndex,
        key_callbacks: *const CFDictionaryKeyCallBacks,
        value_callbacks: *const CFDictionaryValueCallBacks,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(dict: CFMutableDictionaryRef, key: *const c_void, value: *const c_void);
    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFStringRef;
    fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
    fn CFDataGetLength(data: CFDataRef) -> CFIndex;
    fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassGenericPassword: CFStringRef;
    static kSecAttrService: CFStringRef;
    static kSecAttrAccount: CFStringRef;
    static kSecAttrAccessible: CFStringRef;
    static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
    static kSecValueData: CFStringRef;
    static kSecReturnData: CFStringRef;
    static kSecMatchLimit: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;

    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemUpdate(query: CFDictionaryRef, attributes_to_update: CFDictionaryRef) -> OSStatus;
    fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;
}

struct OwnedCf(CFTypeRef);

impl OwnedCf {
    fn new(ptr: CFTypeRef) -> Result<Self, DomainError> {
        if ptr.is_null() {
            Err(DomainError::InternalError(
                "CoreFoundation allocation returned null".to_string(),
            ))
        } else {
            Ok(Self(ptr))
        }
    }

    fn as_ptr(&self) -> CFTypeRef {
        self.0
    }
}

impl Drop for OwnedCf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

fn cf_string(value: &str) -> Result<OwnedCf, DomainError> {
    let raw = unsafe {
        CFStringCreateWithBytes(
            kCFAllocatorDefault,
            value.as_ptr(),
            value.len() as CFIndex,
            K_CF_STRING_ENCODING_UTF8,
            0,
        )
    };
    OwnedCf::new(raw)
}

fn cf_data(bytes: &[u8]) -> Result<OwnedCf, DomainError> {
    let raw = unsafe { CFDataCreate(kCFAllocatorDefault, bytes.as_ptr(), bytes.len() as CFIndex) };
    OwnedCf::new(raw)
}

fn new_cf_dict(capacity: CFIndex) -> Result<OwnedCf, DomainError> {
    let raw = unsafe {
        CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            capacity,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    OwnedCf::new(raw.cast())
}

fn dict_set(dict: &OwnedCf, key: *const c_void, value: *const c_void) {
    unsafe {
        CFDictionarySetValue(dict.as_ptr() as CFMutableDictionaryRef, key, value);
    }
}

fn base_query(service: &OwnedCf, account: &OwnedCf) -> Result<OwnedCf, DomainError> {
    let query = new_cf_dict(6)?;
    unsafe {
        dict_set(&query, kSecClass, kSecClassGenericPassword);
        dict_set(&query, kSecAttrService, service.as_ptr());
        dict_set(&query, kSecAttrAccount, account.as_ptr());
    }
    Ok(query)
}

/// iOS Keychain-backed SIWC credential store using `kSecClassGenericPassword` with
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (survives restarts and same-Bundle-ID
/// Sideloadly resigns, never leaves this device, never written to `secrets.json` or backups).
pub struct IosKeychainSiwcStore {
    service_name: String,
}

impl IosKeychainSiwcStore {
    pub fn new() -> Result<Self, DomainError> {
        let bundle_id = NSBundle::mainBundle()
            .bundleIdentifier()
            .map(|id| id.to_string())
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                DomainError::InternalError(
                    "iOS main bundle identifier is unavailable for Keychain SIWC storage"
                        .to_string(),
                )
            })?;
        Ok(Self {
            service_name: format!("{bundle_id}.{KEYCHAIN_SERVICE_SUFFIX}"),
        })
    }

    fn load_sync(&self) -> Result<Option<StoredSiwcState>, DomainError> {
        let service = cf_string(&self.service_name)?;
        let account = cf_string(KEYCHAIN_ACCOUNT)?;
        let query = base_query(&service, &account)?;
        unsafe {
            dict_set(&query, kSecReturnData, kCFBooleanTrue);
            dict_set(&query, kSecMatchLimit, kSecMatchLimitOne);
        }

        let mut result: CFTypeRef = ptr::null();
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &raw mut result) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != ERR_SEC_SUCCESS {
            return Err(DomainError::InternalError(format!(
                "iOS Keychain read failed for SIWC credentials (OSStatus {status})"
            )));
        }
        let owned_result = OwnedCf::new(result)?;
        let is_data = unsafe { CFGetTypeID(owned_result.as_ptr()) == CFDataGetTypeID() };
        if !is_data {
            return Err(DomainError::InvalidData(
                "iOS Keychain returned unexpected item type for SIWC credentials".to_string(),
            ));
        }

        let len = unsafe { CFDataGetLength(owned_result.as_ptr()) };
        if len <= 0 {
            return Err(DomainError::InvalidData(
                "iOS Keychain returned empty SIWC credential payload".to_string(),
            ));
        }
        let ptr = unsafe { CFDataGetBytePtr(owned_result.as_ptr()) };
        if ptr.is_null() {
            return Err(DomainError::InternalError(
                "iOS Keychain CFData pointer was null".to_string(),
            ));
        }

        let mut bytes = ZeroizingBytes::with_capacity(len as usize);
        let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        bytes.as_mut_vec().extend_from_slice(slice);
        drop(owned_result);

        StoredSiwcState::from_json_bytes(bytes.as_slice()).map(Some)
    }

    fn save_sync(&self, state: &StoredSiwcState) -> Result<(), DomainError> {
        let payload = state.to_zeroizing_json_bytes()?;
        let service = cf_string(&self.service_name)?;
        let account = cf_string(KEYCHAIN_ACCOUNT)?;
        let data = cf_data(payload.as_slice())?;
        drop(payload);

        let query = base_query(&service, &account)?;
        let update = new_cf_dict(2)?;
        unsafe {
            dict_set(&update, kSecValueData, data.as_ptr());
            dict_set(
                &update,
                kSecAttrAccessible,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            );
        }

        let update_status = unsafe { SecItemUpdate(query.as_ptr(), update.as_ptr()) };
        if update_status == ERR_SEC_SUCCESS {
            return Ok(());
        }
        if update_status != ERR_SEC_ITEM_NOT_FOUND {
            return Err(DomainError::InternalError(format!(
                "iOS Keychain update failed for SIWC credentials (OSStatus {update_status})"
            )));
        }

        let add = base_query(&service, &account)?;
        unsafe {
            dict_set(&add, kSecValueData, data.as_ptr());
            dict_set(
                &add,
                kSecAttrAccessible,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            );
        }
        let add_status = unsafe { SecItemAdd(add.as_ptr(), ptr::null_mut()) };
        if add_status == ERR_SEC_SUCCESS {
            return Ok(());
        }
        if add_status == ERR_SEC_DUPLICATE_ITEM {
            let retry_status = unsafe { SecItemUpdate(query.as_ptr(), update.as_ptr()) };
            if retry_status == ERR_SEC_SUCCESS {
                return Ok(());
            }
            return Err(DomainError::InternalError(format!(
                "iOS Keychain retry update failed for SIWC credentials (OSStatus {retry_status})"
            )));
        }

        Err(DomainError::InternalError(format!(
            "iOS Keychain add failed for SIWC credentials (OSStatus {add_status})"
        )))
    }

    fn clear_sync(&self) -> Result<(), DomainError> {
        let service = cf_string(&self.service_name)?;
        let account = cf_string(KEYCHAIN_ACCOUNT)?;
        let query = base_query(&service, &account)?;
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(());
        }
        Err(DomainError::InternalError(format!(
            "iOS Keychain delete failed for SIWC credentials (OSStatus {status})"
        )))
    }
}

#[async_trait]
impl SiwcCredentialStore for IosKeychainSiwcStore {
    fn backend_name(&self) -> &'static str {
        "ios_keychain"
    }

    async fn load(&self) -> Result<Option<StoredSiwcState>, DomainError> {
        let service_name = self.service_name.clone();
        tokio::task::spawn_blocking(move || Self { service_name }.load_sync())
            .await
            .map_err(|error| {
                DomainError::InternalError(format!("iOS Keychain load task failed: {error}"))
            })?
    }

    async fn save(&self, state: &StoredSiwcState) -> Result<(), DomainError> {
        let service_name = self.service_name.clone();
        let state = state.clone();
        tokio::task::spawn_blocking(move || Self { service_name }.save_sync(&state))
            .await
            .map_err(|error| {
                DomainError::InternalError(format!("iOS Keychain save task failed: {error}"))
            })?
    }

    async fn clear(&self) -> Result<(), DomainError> {
        let service_name = self.service_name.clone();
        tokio::task::spawn_blocking(move || Self { service_name }.clear_sync())
            .await
            .map_err(|error| {
                DomainError::InternalError(format!("iOS Keychain clear task failed: {error}"))
            })?
    }
}
