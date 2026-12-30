//! Dedicated no-business-logic WebAssembly C-ABI linear-memory boundary (`T07`, `PR06`).
//!
//! Isolates the unavoidable `#[unsafe(no_mangle)]` exports and linear-memory slice
//! handoff required by `wasm32-unknown-unknown` `cdylib` targets into one minimal
//! module with explicit tracked allocation ownership, zero `static mut`, zero
//! `Box::leak`, and zero panics.
//!
//! # Allocation ownership protocol
//!
//! 1. Host calls [`ken_wasm_alloc`] with `byte_len` and receives a non-null linear
//!    memory pointer owned by the host until freed.
//! 2. Host copies UTF-8 `ken.wasm-request/v1` bytes into `[ptr .. ptr + byte_len]`.
//! 3. Host calls [`ken_wasm_execute`] with `(ptr, byte_len)` and receives a non-zero
//!    response handle.
//! 4. Host reads [`ken_wasm_response_ptr`] and [`ken_wasm_response_len`], copies the
//!    canonical RFC 8785 JCS `ken.wasm-response/v1` bytes out of linear memory, and
//!    calls [`ken_wasm_response_free`] on the handle.
//! 5. Host calls [`ken_wasm_dealloc`] on `(ptr, byte_len)` to release the input buffer.
//! 6. Host may verify [`ken_wasm_live_allocations`] `== 0` and [`ken_wasm_live_bytes`] `== 0`.

#![expect(
    unsafe_code,
    reason = "WebAssembly cdylib C-ABI exports and tracked linear-memory buffer handoff require unsafe"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use ken_wasm_core::{DEFAULT_MAX_REQUEST_BYTES, execute_request_bytes};

/// Exported WebAssembly C-ABI protocol version.
pub const WASM_ABI_VERSION: u32 = 1;

/// Status code returned on successful buffer deallocation.
pub const ABI_OK: u32 = 0;

/// Status code returned when attempting to free an unknown or already-freed buffer/handle.
pub const ABI_ERR_UNKNOWN_BUFFER: u32 = 1;

/// Status code returned when `ken_wasm_dealloc` observes a byte length different from
/// the tracked allocation length.
pub const ABI_ERR_LENGTH_MISMATCH: u32 = 2;

/// Maximum byte length permitted for a single host-allocated input buffer (16 MiB).
pub const MAX_ABI_BUFFER_BYTES: usize = DEFAULT_MAX_REQUEST_BYTES;

/// Maximum combined live bytes across all simultaneously allocated input/output buffers (32 MiB).
pub const MAX_ABI_LIVE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of simultaneously live tracked buffers (input + output).
pub const MAX_ABI_LIVE_ALLOCATIONS: usize = 256;

/// Uniquely owned raw input slice whose pointer provenance is retained across host writes.
struct OwnedInputSlice {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: `OwnedInputSlice` uniquely owns a heap allocation created by `Box::into_raw`
// and is accessed exclusively while holding `ALLOC_TABLE`'s `Mutex`.
unsafe impl Send for OwnedInputSlice {}

struct AllocationTable {
    inputs: BTreeMap<usize, OwnedInputSlice>,
    outputs: BTreeMap<u32, Box<[u8]>>,
    next_handle: u32,
    live_bytes: usize,
    peak_live_bytes: usize,
}

impl AllocationTable {
    const fn new() -> Self {
        Self {
            inputs: BTreeMap::new(),
            outputs: BTreeMap::new(),
            next_handle: 1,
            live_bytes: 0,
            peak_live_bytes: 0,
        }
    }

    fn live_count(&self) -> usize {
        self.inputs.len().saturating_add(self.outputs.len())
    }

    fn try_reserve_budget(&self, add_bytes: usize) -> Option<usize> {
        if self.live_count() >= MAX_ABI_LIVE_ALLOCATIONS {
            return None;
        }
        let next = self.live_bytes.checked_add(add_bytes)?;
        if next > MAX_ABI_LIVE_BYTES {
            return None;
        }
        Some(next)
    }

    fn alloc_next_handle(&mut self) -> Option<u32> {
        for _ in 0..=MAX_ABI_LIVE_ALLOCATIONS {
            let candidate = self.next_handle;
            self.next_handle = self.next_handle.wrapping_add(1);
            if self.next_handle == 0 {
                self.next_handle = 1;
            }
            if candidate != 0 && !self.outputs.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

static ALLOC_TABLE: OnceLock<Mutex<AllocationTable>> = OnceLock::new();
static ROUNDTRIP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);

fn lock_table() -> std::sync::MutexGuard<'static, AllocationTable> {
    let mutex = ALLOC_TABLE.get_or_init(|| Mutex::new(AllocationTable::new()));
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn lock_roundtrip() -> std::sync::MutexGuard<'static, ()> {
    let mutex = ROUNDTRIP_LOCK.get_or_init(|| Mutex::new(()));
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

struct CancelResetGuard;

impl Drop for CancelResetGuard {
    fn drop(&mut self) {
        ken_wasm_set_cancelled(0);
    }
}

/// Returns the WebAssembly C-ABI protocol version (`1`).
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_abi_version() -> u32 {
    WASM_ABI_VERSION
}

/// Allocates a tracked linear-memory input buffer of `byte_len` bytes.
///
/// Returns a non-null pointer owned by the host until released via [`ken_wasm_dealloc`],
/// or null if `byte_len == 0`, exceeds [`MAX_ABI_BUFFER_BYTES`], would exceed
/// [`MAX_ABI_LIVE_BYTES`] / [`MAX_ABI_LIVE_ALLOCATIONS`], or OOM occurs.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_alloc(byte_len: usize) -> *mut u8 {
    if byte_len == 0 || byte_len > MAX_ABI_BUFFER_BYTES {
        return core::ptr::null_mut();
    }
    let mut table = lock_table();
    let Some(next_live) = table.try_reserve_budget(byte_len) else {
        return core::ptr::null_mut();
    };

    let mut buf = Vec::<u8>::new();
    if buf.try_reserve_exact(byte_len).is_err() {
        return core::ptr::null_mut();
    }
    buf.resize(byte_len, 0);
    let raw_slice: *mut [u8] = Box::into_raw(buf.into_boxed_slice());
    let ptr = raw_slice.cast::<u8>();
    let addr = ptr as usize;

    table
        .inputs
        .insert(addr, OwnedInputSlice { ptr, len: byte_len });
    table.live_bytes = next_live;
    if next_live > table.peak_live_bytes {
        table.peak_live_bytes = next_live;
    }
    ptr
}

/// Releases a tracked input buffer previously allocated by [`ken_wasm_alloc`].
///
/// Validates both pointer identity and exact `byte_len` against the tracked allocation
/// ledger before freeing so double-frees, arbitrary pointers, and length mismatches fail
/// closed with an error status code rather than causing undefined behavior.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_dealloc(ptr: *mut u8, byte_len: usize) -> u32 {
    if ptr.is_null() {
        return ABI_ERR_UNKNOWN_BUFFER;
    }
    let addr = ptr as usize;
    let mut table = lock_table();
    match table.inputs.get(&addr) {
        None => return ABI_ERR_UNKNOWN_BUFFER,
        Some(entry) if entry.len != byte_len => return ABI_ERR_LENGTH_MISMATCH,
        Some(_) => {}
    }
    let Some(owned) = table.inputs.remove(&addr) else {
        return ABI_ERR_UNKNOWN_BUFFER;
    };
    table.live_bytes = table.live_bytes.saturating_sub(owned.len);
    drop(table);

    let slice_ptr = core::ptr::slice_from_raw_parts_mut(owned.ptr, owned.len);
    // SAFETY: `owned.ptr` and `owned.len` were produced by `Box::into_raw(Box<[u8]>)`
    // in `ken_wasm_alloc`, removed uniquely from `ALLOC_TABLE`, and never previously freed.
    let boxed = unsafe { Box::from_raw(slice_ptr) };
    drop(boxed);
    ABI_OK
}

/// Executes a `ken.wasm-request/v1` payload stored in a tracked input buffer `(req_ptr, req_len)`
/// and returns a non-zero output handle (or `0` only if output allocation budget is exhausted).
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_execute(req_ptr: *const u8, req_len: usize) -> u32 {
    let copied_request = copy_validated_input(req_ptr, req_len);
    let response_bytes = match copied_request {
        Some(bytes) => execute_request_bytes(&bytes, &CANCEL_FLAG),
        None => br#"{"error":{"code":"INVALID_REQUEST","message":"untracked or invalid request buffer pointer"},"status":"error","version":"ken.wasm-response/v1"}"#.to_vec(),
    };
    store_output_buffer(response_bytes)
}

fn copy_validated_input(req_ptr: *const u8, req_len: usize) -> Option<Vec<u8>> {
    if req_ptr.is_null() {
        return None;
    }
    let addr = req_ptr as usize;
    let table = lock_table();
    let entry = table.inputs.get(&addr)?;
    if req_len > entry.len {
        return None;
    }
    // SAFETY: `entry.ptr` uniquely backs a live `entry.len`-byte allocation owned by
    // `ALLOC_TABLE`, `req_len <= entry.len`, and no mutable Rust reference exists while
    // `ALLOC_TABLE` is locked. We copy the bytes into an owned `Vec<u8>` immediately
    // before dropping the lock.
    let slice = unsafe { core::slice::from_raw_parts(entry.ptr.cast_const(), req_len) };
    let mut owned = Vec::new();
    if owned.try_reserve_exact(req_len).is_err() {
        return None;
    }
    owned.extend_from_slice(slice);
    Some(owned)
}

fn store_output_buffer(bytes: Vec<u8>) -> u32 {
    let boxed = bytes.into_boxed_slice();
    let byte_len = boxed.len();
    let mut table = lock_table();
    let Some(next_live) = table.try_reserve_budget(byte_len) else {
        return 0;
    };
    let Some(handle) = table.alloc_next_handle() else {
        return 0;
    };
    table.outputs.insert(handle, boxed);
    table.live_bytes = next_live;
    if next_live > table.peak_live_bytes {
        table.peak_live_bytes = next_live;
    }
    handle
}

/// Returns the linear-memory pointer to the canonical response bytes for `handle`,
/// or null if `handle` is unknown or already freed.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_response_ptr(handle: u32) -> *const u8 {
    let table = lock_table();
    match table.outputs.get(&handle) {
        Some(buf) => buf.as_ptr(),
        None => core::ptr::null(),
    }
}

/// Returns the exact byte length of the canonical response for `handle`,
/// or `0` if `handle` is unknown or already freed.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_response_len(handle: u32) -> usize {
    let table = lock_table();
    match table.outputs.get(&handle) {
        Some(buf) => buf.len(),
        None => 0,
    }
}

/// Releases the output buffer associated with `handle`.
///
/// Returns [`ABI_OK`] on success or [`ABI_ERR_UNKNOWN_BUFFER`] if `handle` is unknown
/// or was already freed.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_response_free(handle: u32) -> u32 {
    let mut table = lock_table();
    let Some(buf) = table.outputs.remove(&handle) else {
        return ABI_ERR_UNKNOWN_BUFFER;
    };
    table.live_bytes = table.live_bytes.saturating_sub(buf.len());
    drop(table);
    drop(buf);
    ABI_OK
}

/// Sets (`flag != 0`) or clears (`flag == 0`) the cooperative cancellation flag.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_set_cancelled(flag: u32) {
    CANCEL_FLAG.store(flag != 0, Ordering::SeqCst);
}

/// Returns `1` when cooperative cancellation is set, `0` otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_is_cancelled() -> u32 {
    u32::from(CANCEL_FLAG.load(Ordering::SeqCst))
}

/// Returns the total count of currently live tracked input and output buffers.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_live_allocations() -> u32 {
    let table = lock_table();
    u32::try_from(table.live_count()).unwrap_or(u32::MAX)
}

/// Returns the total live byte count across all tracked input and output buffers.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_live_bytes() -> usize {
    let table = lock_table();
    table.live_bytes
}

/// Returns the high-water mark of live tracked bytes observed since startup or the last
/// [`ken_wasm_reset_peak_live_bytes`] call.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_peak_live_bytes() -> usize {
    let table = lock_table();
    table.peak_live_bytes
}

/// Resets the high-water mark of live tracked bytes to the current live byte count.
#[unsafe(no_mangle)]
pub extern "C" fn ken_wasm_reset_peak_live_bytes() {
    let mut table = lock_table();
    table.peak_live_bytes = table.live_bytes;
}

/// Safe Rust wrapper exercising the exact C-ABI allocation, execution, readback, and
/// deallocation lifecycle in native tests and verification harnesses.
///
/// Serializes the process-global cancellation flag lifecycle (`set -> execute -> clear`)
/// across concurrent native callers so simultaneous `cancelled=true` and `cancelled=false`
/// roundtrips never interfere.
///
/// # Errors
///
/// Returns an error status code if allocation, execution, or deallocation fails.
pub fn safe_abi_roundtrip(req_bytes: &[u8], cancelled: bool) -> Result<Vec<u8>, u32> {
    let roundtrip_guard = lock_roundtrip();
    let cancel_reset = CancelResetGuard;
    ken_wasm_set_cancelled(u32::from(cancelled));
    let ptr = ken_wasm_alloc(req_bytes.len());
    if ptr.is_null() {
        return Err(ABI_ERR_UNKNOWN_BUFFER);
    }

    // SAFETY: `ptr` was just allocated by `ken_wasm_alloc(req_bytes.len())` and has
    // exact capacity `req_bytes.len()`, with no aliasing Rust reference.
    unsafe {
        core::ptr::copy_nonoverlapping(req_bytes.as_ptr(), ptr, req_bytes.len());
    }

    let handle = ken_wasm_execute(ptr.cast_const(), req_bytes.len());
    let dealloc_rc = ken_wasm_dealloc(ptr, req_bytes.len());
    drop(cancel_reset);
    drop(roundtrip_guard);

    if handle == 0 {
        return Err(ABI_ERR_UNKNOWN_BUFFER);
    }

    let resp_ptr = ken_wasm_response_ptr(handle);
    let resp_len = ken_wasm_response_len(handle);
    if resp_ptr.is_null() {
        let _ = ken_wasm_response_free(handle);
        return Err(ABI_ERR_UNKNOWN_BUFFER);
    }

    // SAFETY: `resp_ptr` and `resp_len` point to the immutable boxed output slice owned
    // by `ALLOC_TABLE` for `handle`, which stays live until `ken_wasm_response_free`.
    let out = unsafe { core::slice::from_raw_parts(resp_ptr, resp_len) }.to_vec();
    let free_rc = ken_wasm_response_free(handle);

    if dealloc_rc != ABI_OK {
        return Err(dealloc_rc);
    }
    if free_rc != ABI_OK {
        return Err(free_rc);
    }
    Ok(out)
}
