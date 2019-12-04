//! OSSL_PARAM helpers for building and querying OpenSSL parameters
//!
//! This module provides safe and convenient wrappers around OpenSSL's OSSL_PARAM
//! structures and operations.

use super::constants::*;
use super::types::OSSL_PARAM;
use libc::{c_char, c_int, c_uint, c_void};
use std::ptr;

// ============================================================================
// Parameter Query Helper
// ============================================================================

/// Helper for querying parameters from an OSSL_PARAM array
pub struct ParamQuery<'a> {
    params: *const OSSL_PARAM,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> ParamQuery<'a> {
    /// Create a new ParamQuery from a params pointer
    ///
    /// # Safety
    /// The params pointer must be valid for the lifetime 'a
    pub unsafe fn new(params: *const OSSL_PARAM) -> Option<Self> {
        if params.is_null() {
            None
        } else {
            Some(Self {
                params,
                _marker: std::marker::PhantomData,
            })
        }
    }

    /// Find a parameter by key name
    pub fn find(&self, key: &[u8]) -> Option<&'a OSSL_PARAM> {
        unsafe {
            let mut p = self.params;
            while !(*p).key.is_null() {
                let param_key = std::ffi::CStr::from_ptr((*p).key).to_bytes_with_nul();
                if param_key == key {
                    return Some(&*p);
                }
                p = p.add(1);
            }
            None
        }
    }

    /// Get an integer parameter value by key
    pub fn get_int(&self, key: &[u8]) -> Option<c_int> {
        self.find(key).and_then(|p| unsafe {
            if p.data_type != OSSL_PARAM_INTEGER || p.data.is_null() {
                None
            } else {
                Some(*(p.data as *const c_int))
            }
        })
    }

    /// Get a UTF-8 string parameter value by key
    pub fn get_utf8_string(&self, key: &[u8]) -> Option<&'a str> {
        self.find(key).and_then(|p| unsafe {
            if (p.data_type != OSSL_PARAM_UTF8_STRING && p.data_type != OSSL_PARAM_UTF8_PTR) || p.data.is_null() {
                return None;
            }

            if p.data_type == OSSL_PARAM_UTF8_PTR {
                let ptr_ptr = p.data as *const *const c_char;
                let str_ptr = *ptr_ptr;
                if str_ptr.is_null() {
                    return None;
                }
                std::ffi::CStr::from_ptr(str_ptr).to_str().ok()
            } else {
                let bytes = std::slice::from_raw_parts(p.data as *const u8, p.data_size);
                // Try to parse as null-terminated or full length
                if let Some(nul_pos) = bytes.iter().position(|&b| b == 0) {
                    std::str::from_utf8(&bytes[..nul_pos]).ok()
                } else {
                    std::str::from_utf8(bytes).ok()
                }
            }
        })
    }

    /// Get an octet string parameter value by key
    pub fn get_octet_string(&self, key: &[u8]) -> Option<&'a [u8]> {
        self.find(key).and_then(|p| unsafe {
            if p.data_type != OSSL_PARAM_OCTET_STRING || p.data.is_null() {
                None
            } else {
                Some(std::slice::from_raw_parts(p.data as *const u8, p.data_size))
            }
        })
    }
}

// ============================================================================
// Builder Pattern for OSSL_PARAM Arrays
// ============================================================================

/// Builder for creating OSSL_PARAM arrays
pub struct ParamBuilder {
    params: Vec<OSSL_PARAM>,
}

impl ParamBuilder {
    /// Create a new ParamBuilder
    pub fn new() -> Self {
        Self { params: Vec::new() }
    }

    /// Add an integer parameter
    pub fn add_int(mut self, key: &'static [u8], value: &c_int) -> Self {
        self.params.push(OSSL_PARAM {
            key: key.as_ptr() as *const c_char,
            data_type: OSSL_PARAM_INTEGER,
            data: value as *const c_int as *mut c_void,
            data_size: std::mem::size_of::<c_int>(),
            return_size: std::mem::size_of::<c_int>(),
        });
        self
    }

    /// Add an unsigned integer parameter
    pub fn add_uint(mut self, key: &'static [u8], value_ptr: *const u8, size: usize) -> Self {
        self.params.push(OSSL_PARAM {
            key: key.as_ptr() as *const c_char,
            data_type: OSSL_PARAM_UNSIGNED_INTEGER,
            data: value_ptr as *mut c_void,
            data_size: size,
            return_size: size,
        });
        self
    }

    /// Add a UTF-8 string parameter
    pub fn add_utf8_string(mut self, key: &'static [u8], value: &[u8]) -> Self {
        self.params.push(OSSL_PARAM {
            key: key.as_ptr() as *const c_char,
            data_type: OSSL_PARAM_UTF8_STRING,
            data: value.as_ptr() as *mut c_void,
            data_size: value.len(),
            return_size: value.len().saturating_sub(1),
        });
        self
    }

    /// Add a UTF-8 string pointer parameter (for static strings)
    pub fn add_utf8_ptr(mut self, key: &'static [u8], value: &'static [u8]) -> Self {
        self.params.push(OSSL_PARAM {
            key: key.as_ptr() as *const c_char,
            data_type: OSSL_PARAM_UTF8_PTR,
            data: value.as_ptr() as *mut c_void,
            data_size: value.len(),
            return_size: value.len().saturating_sub(1),
        });
        self
    }

    /// Add an octet string parameter
    pub fn add_octet_string(mut self, key: &'static [u8], value_ptr: *const c_void, size: usize) -> Self {
        self.params.push(OSSL_PARAM {
            key: key.as_ptr() as *const c_char,
            data_type: OSSL_PARAM_OCTET_STRING,
            data: value_ptr as *mut c_void,
            data_size: size,
            return_size: size,
        });
        self
    }

    /// Build the parameter array (must be consumed to get the array)
    pub fn build(mut self) -> Vec<OSSL_PARAM> {
        self.params.push(OSSL_PARAM {
            key: ptr::null(),
            data_type: OSSL_PARAM_END,
            data: ptr::null_mut(),
            data_size: 0,
            return_size: 0,
        });
        self.params
    }
}

impl Default for ParamBuilder {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Static Parameter Array Helpers
// ============================================================================

/// Create an end marker OSSL_PARAM
pub const fn param_end() -> OSSL_PARAM {
    OSSL_PARAM {
        key: ptr::null(),
        data_type: OSSL_PARAM_END,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: 0,
    }
}

/// Create a parameter descriptor with the given type
const fn param_descriptor(key: &'static [u8], data_type: c_uint) -> OSSL_PARAM {
    OSSL_PARAM {
        key: key.as_ptr() as *const c_char,
        data_type,
        data: ptr::null_mut(),
        data_size: 0,
        return_size: 0,
    }
}

/// Create a descriptor for an integer parameter (for gettable/settable)
pub const fn param_descriptor_int(key: &'static [u8]) -> OSSL_PARAM {
    param_descriptor(key, OSSL_PARAM_INTEGER)
}

/// Create a descriptor for an unsigned integer parameter (for gettable/settable)
pub const fn param_descriptor_uint(key: &'static [u8]) -> OSSL_PARAM {
    param_descriptor(key, OSSL_PARAM_UNSIGNED_INTEGER)
}

/// Create a descriptor for a UTF-8 string parameter (for gettable/settable)
pub const fn param_descriptor_utf8_string(key: &'static [u8]) -> OSSL_PARAM {
    param_descriptor(key, OSSL_PARAM_UTF8_STRING)
}

/// Create a descriptor for an octet string parameter (for gettable/settable)
pub const fn param_descriptor_octet_string(key: &'static [u8]) -> OSSL_PARAM {
    param_descriptor(key, OSSL_PARAM_OCTET_STRING)
}

// ============================================================================
// Parameter Setting Helpers (for mutable params)
// ============================================================================

/// Set a UTF-8 string parameter value
///
/// # Safety
/// - `param` must be a valid, mutable OSSL_PARAM with correct data_type
/// - If `param.data` is non-null, it must point to a valid buffer of `param.data_size` bytes
pub unsafe fn set_param_utf8_string(param: &mut OSSL_PARAM, value: &[u8]) -> bool {
    if param.data_type != OSSL_PARAM_UTF8_STRING && param.data_type != OSSL_PARAM_UTF8_PTR {
        return false;
    }

    if param.data_type == OSSL_PARAM_UTF8_PTR {
        if !param.data.is_null() {
            let ptr_ptr = param.data as *mut *const c_char;
            *ptr_ptr = value.as_ptr() as *const c_char;
            param.return_size = value.len().saturating_sub(1);
        }
    } else if !param.data.is_null() && param.data_size > 0 {
        let copy_len = value.len().min(param.data_size);
        let dest = param.data as *mut u8;
        std::ptr::copy_nonoverlapping(value.as_ptr(), dest, copy_len);
        param.return_size = copy_len.saturating_sub(1);
    } else {
        param.return_size = value.len().saturating_sub(1);
    }
    true
}

/// Set an integer parameter value
///
/// # Safety
/// - `param` must be a valid OSSL_PARAM with data_type == OSSL_PARAM_INTEGER
/// - `param.data` must point to a valid c_int-sized buffer
pub unsafe fn set_param_int(param: &mut OSSL_PARAM, value: c_int) -> bool {
    if param.data_type != OSSL_PARAM_INTEGER || param.data.is_null() {
        return false;
    }
    *(param.data as *mut c_int) = value;
    param.return_size = std::mem::size_of::<c_int>();
    true
}

/// Set an unsigned integer parameter value
///
/// # Safety
/// - `param` must be a valid OSSL_PARAM with data_type == OSSL_PARAM_UNSIGNED_INTEGER
/// - If `param.data` is non-null, it must point to a valid buffer of `param.data_size` bytes
pub unsafe fn set_param_uint(param: &mut OSSL_PARAM, value: &[u8]) -> bool {
    if param.data_type != OSSL_PARAM_UNSIGNED_INTEGER {
        return false;
    }

    if !param.data.is_null() && param.data_size > 0 {
        let copy_len = value.len().min(param.data_size);
        let dest = param.data as *mut u8;
        std::ptr::copy_nonoverlapping(value.as_ptr(), dest, copy_len);
        param.return_size = copy_len;
    } else {
        param.return_size = value.len();
    }
    true
}

// ============================================================================
// Legacy Functions (for backwards compatibility during migration)
// ============================================================================

/// Locate a parameter by key in a parameter array
///
/// # Safety
/// - `params` must be a valid, null-terminated OSSL_PARAM array from OpenSSL
pub unsafe fn find_param<'a>(params: *const OSSL_PARAM, key: &[u8]) -> Option<&'a OSSL_PARAM> {
    ParamQuery::new(params)?.find(key)
}

/// Get an integer from a parameter
///
/// # Safety
/// - `param.data` must point to a valid c_int value if non-null
pub unsafe fn get_param_int(param: &OSSL_PARAM) -> Option<c_int> {
    if param.data_type != OSSL_PARAM_INTEGER || param.data.is_null() {
        return None;
    }
    Some(*(param.data as *const c_int))
}

/// Get a UTF-8 string from a parameter
///
/// # Safety
/// - `param.data` must point to valid UTF-8 bytes of length `param.data_size`
pub unsafe fn get_param_utf8_string(param: &OSSL_PARAM) -> Option<&str> {
    if param.data_type != OSSL_PARAM_UTF8_STRING || param.data.is_null() {
        return None;
    }
    let bytes = std::slice::from_raw_parts(param.data as *const u8, param.data_size);
    std::str::from_utf8(bytes).ok()
}

/// Get an octet string from a parameter
///
/// # Safety
/// - `param.data` must point to valid bytes of length `param.data_size`
pub unsafe fn get_param_octet_string(param: &OSSL_PARAM) -> Option<&[u8]> {
    if param.data_type != OSSL_PARAM_OCTET_STRING || param.data.is_null() {
        return None;
    }
    Some(std::slice::from_raw_parts(param.data as *const u8, param.data_size))
}

// ============================================================================
// Convenience Macros
// ============================================================================

/// Create an empty parameter descriptor array with just the end marker
#[macro_export]
macro_rules! param_descriptors_empty {
    () => {
        [$crate::openssl::params::param_end()]
    };
}

/// Create a parameter descriptor array with the given descriptors
#[macro_export]
macro_rules! param_descriptors {
    ($($param:expr),* $(,)?) => {
        [
            $($param),*,
            $crate::openssl::params::param_end()
        ]
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_param_builder() {
        let value: c_int = 42;
        let params = ParamBuilder::new()
            .add_int(b"test_int\0", &value)
            .add_utf8_string(b"test_str\0", b"hello\0")
            .build();

        assert_eq!(params.len(), 3);
        assert!(!params[0].key.is_null());
        assert_eq!(params[0].data_type, OSSL_PARAM_INTEGER);
        assert_eq!(params[2].data_type, OSSL_PARAM_END);
    }

    #[test]
    fn test_param_query() {
        let value: c_int = 42;
        let params = ParamBuilder::new().add_int(b"my_int\0", &value).build();

        unsafe {
            let query = ParamQuery::new(params.as_ptr()).unwrap();
            assert_eq!(query.get_int(b"my_int\0"), Some(42));
            assert_eq!(query.get_int(b"nonexistent\0"), None);
        }
    }

    #[test]
    fn test_param_descriptors() {
        let desc = param_descriptor_int(b"test\0");
        assert!(!desc.key.is_null());
        assert_eq!(desc.data_type, OSSL_PARAM_INTEGER);
        assert!(desc.data.is_null());
    }
}
