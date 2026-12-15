//! wintun.dll, an adapter, and a ring session (Windows only).
//!
//! The DLL is loaded from the executable's folder or System32, never from
//! `PATH` or the current directory, so a planted copy elsewhere is not used.
//! Its exports are resolved once by name; their signatures are wintun.h 0.14.
//!
//! The adapter is created with [`crate::ADAPTER_GUID`]; if it exists already
//! (a previous kernel was killed before Windows removed it) it is opened
//! instead. Closing the last adapter handle removes the adapter, and with it
//! every route through it, which is how a dead kernel stops capturing
//! traffic.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF,
    ERROR_NO_MORE_ITEMS, FALSE, HANDLE, HMODULE, TRUE, WAIT_FAILED,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE,
};

use crate::ring::{check_capacity, check_packet_len};
use crate::{PacketRing, SendError};

type AdapterHandle = *mut core::ffi::c_void;
type SessionHandle = *mut core::ffi::c_void;

type CreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> AdapterHandle;
type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> AdapterHandle;
type CloseAdapterFn = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuidFn = unsafe extern "system" fn(AdapterHandle, *mut NET_LUID_LH);
type GetRunningDriverVersionFn = unsafe extern "system" fn() -> u32;
type StartSessionFn = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type EndSessionFn = unsafe extern "system" fn(SessionHandle);
type GetReadWaitEventFn = unsafe extern "system" fn(SessionHandle) -> HANDLE;
type ReceivePacketFn = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
type ReleaseReceivePacketFn = unsafe extern "system" fn(SessionHandle, *const u8);
type AllocateSendPacketFn = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
type SendPacketFn = unsafe extern "system" fn(SessionHandle, *const u8);

/// The loaded DLL and its exports.
pub struct Wintun {
    module: HMODULE,
    create_adapter: CreateAdapterFn,
    open_adapter: OpenAdapterFn,
    close_adapter: CloseAdapterFn,
    get_adapter_luid: GetAdapterLuidFn,
    get_running_driver_version: GetRunningDriverVersionFn,
    start_session: StartSessionFn,
    end_session: EndSessionFn,
    get_read_wait_event: GetReadWaitEventFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
}

// SAFETY: the module handle and function pointers are process-wide and
// immutable after load; wintun.dll's exports are thread-safe.
unsafe impl Send for Wintun {}
unsafe impl Sync for Wintun {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(what: &str) -> io::Error {
    // SAFETY: reads this thread's last error.
    let code = unsafe { GetLastError() };
    let err = io::Error::from_raw_os_error(code as i32);
    io::Error::new(err.kind(), format!("{what}: {err}"))
}

impl Wintun {
    /// Loads wintun.dll from the executable's folder (or System32).
    pub fn load() -> io::Result<Arc<Self>> {
        let name = wide("wintun.dll");
        // SAFETY: `name` is NUL-terminated and outlives the call.
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(last_error("load wintun.dll"));
        }
        macro_rules! export {
            ($name:literal, $ty:ty) => {{
                // SAFETY: `module` is loaded and the name is NUL-terminated.
                let f = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                match f {
                    // SAFETY: the export has the wintun.h signature of the
                    // field it is stored in.
                    Some(f) => unsafe {
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f)
                    },
                    None => {
                        let err = last_error(concat!("wintun.dll export ", $name));
                        // SAFETY: nothing from the module is in use yet.
                        unsafe { FreeLibrary(module) };
                        return Err(err);
                    }
                }
            }};
        }
        Ok(Arc::new(Self {
            module,
            create_adapter: export!("WintunCreateAdapter", CreateAdapterFn),
            open_adapter: export!("WintunOpenAdapter", OpenAdapterFn),
            close_adapter: export!("WintunCloseAdapter", CloseAdapterFn),
            get_adapter_luid: export!("WintunGetAdapterLUID", GetAdapterLuidFn),
            get_running_driver_version: export!(
                "WintunGetRunningDriverVersion",
                GetRunningDriverVersionFn
            ),
            start_session: export!("WintunStartSession", StartSessionFn),
            end_session: export!("WintunEndSession", EndSessionFn),
            get_read_wait_event: export!("WintunGetReadWaitEvent", GetReadWaitEventFn),
            receive_packet: export!("WintunReceivePacket", ReceivePacketFn),
            release_receive_packet: export!("WintunReleaseReceivePacket", ReleaseReceivePacketFn),
            allocate_send_packet: export!("WintunAllocateSendPacket", AllocateSendPacketFn),
            send_packet: export!("WintunSendPacket", SendPacketFn),
        }))
    }

    /// Version of the loaded driver, `0` when none is running yet. Packed as
    /// wintun.h does: major in the high 16 bits.
    pub fn driver_version(&self) -> u32 {
        // SAFETY: no arguments; returns 0 and sets last error when unloaded.
        unsafe { (self.get_running_driver_version)() }
    }
}

impl Drop for Wintun {
    fn drop(&mut self) {
        // SAFETY: every adapter and session holds an Arc to this, so none is
        // alive when the last reference drops.
        unsafe { FreeLibrary(self.module) };
    }
}

/// A WinTun adapter. Dropping it closes the handle, which removes the adapter.
pub struct Adapter {
    dll: Arc<Wintun>,
    handle: AdapterHandle,
}

// SAFETY: wintun adapter handles may be used from any thread.
unsafe impl Send for Adapter {}
unsafe impl Sync for Adapter {}

impl Adapter {
    /// Creates `name` with the fixed GUID, or opens it if it already exists.
    pub fn create_or_open(
        dll: &Arc<Wintun>,
        name: &str,
        tunnel_type: &str,
        guid: u128,
    ) -> io::Result<Arc<Self>> {
        let name_w = wide(name);
        let type_w = wide(tunnel_type);
        let guid = GUID::from_u128(guid);
        // SAFETY: both strings are NUL-terminated and `guid` is live for the call.
        let handle = unsafe { (dll.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), &guid) };
        let handle = if handle.is_null() {
            let create = last_error("WintunCreateAdapter");
            // SAFETY: `name_w` is NUL-terminated.
            let opened = unsafe { (dll.open_adapter)(name_w.as_ptr()) };
            if opened.is_null() {
                let open = last_error("WintunOpenAdapter");
                return Err(io::Error::new(open.kind(), format!("{create}; {open}")));
            }
            opened
        } else {
            handle
        };
        Ok(Arc::new(Self {
            dll: Arc::clone(dll),
            handle,
        }))
    }

    /// The adapter's LUID, for IP Helper calls and the WFP tunnel permit.
    pub fn luid(&self) -> u64 {
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: `handle` is open and `luid` is writable.
        unsafe { (self.dll.get_adapter_luid)(self.handle, &mut luid) };
        // SAFETY: every bit pattern of the union is a valid u64.
        unsafe { luid.Value }
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: the handle is open; sessions hold an Arc, so none is alive.
        unsafe { (self.dll.close_adapter)(self.handle) };
    }
}

/// A running ring session on an adapter.
pub struct Session {
    adapter: Arc<Adapter>,
    handle: SessionHandle,
    /// Owned by the session; never closed here.
    read_event: HANDLE,
    /// Manual-reset event [`PacketRing::interrupt`] sets.
    quit_event: HANDLE,
}

// SAFETY: wintun permits one receiving thread and any number of sending
// threads per session; `PacketRing` keeps receive single-consumer.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

impl Session {
    pub fn start(adapter: &Arc<Adapter>, capacity: u32) -> io::Result<Arc<Self>> {
        let capacity =
            check_capacity(capacity).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let dll = &adapter.dll;
        // SAFETY: CreateEventW with no attributes and no name.
        let quit_event = unsafe { CreateEventW(std::ptr::null(), TRUE, FALSE, std::ptr::null()) };
        if quit_event.is_null() {
            return Err(last_error("CreateEventW"));
        }
        // SAFETY: the adapter handle is open and the capacity is in range.
        let handle = unsafe { (dll.start_session)(adapter.handle, capacity) };
        if handle.is_null() {
            let err = last_error("WintunStartSession");
            // SAFETY: created above, not shared.
            unsafe { CloseHandle(quit_event) };
            return Err(err);
        }
        // SAFETY: `handle` is a live session.
        let read_event = unsafe { (dll.get_read_wait_event)(handle) };
        Ok(Arc::new(Self {
            adapter: Arc::clone(adapter),
            handle,
            read_event,
            quit_event,
        }))
    }

    pub fn adapter(&self) -> &Arc<Adapter> {
        &self.adapter
    }
}

impl PacketRing for Session {
    fn receive(&self, out: &mut Vec<Bytes>, max: usize) -> io::Result<usize> {
        let dll = &self.adapter.dll;
        let mut n = 0;
        while n < max {
            let mut size = 0u32;
            // SAFETY: the session is live and `size` is writable.
            let ptr = unsafe { (dll.receive_packet)(self.handle, &mut size) };
            if ptr.is_null() {
                // SAFETY: reads this thread's last error.
                let code = unsafe { GetLastError() };
                return match code {
                    ERROR_NO_MORE_ITEMS => Ok(n),
                    ERROR_HANDLE_EOF if n > 0 => Ok(n),
                    ERROR_HANDLE_EOF => Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "wintun session ended",
                    )),
                    _ if n > 0 => Ok(n),
                    _ => Err(io::Error::from_raw_os_error(code as i32)),
                };
            }
            // SAFETY: the driver guarantees `size` readable bytes at `ptr`
            // until the release below; the copy ends before it.
            let packet =
                Bytes::copy_from_slice(unsafe { std::slice::from_raw_parts(ptr, size as usize) });
            // SAFETY: `ptr` came from WintunReceivePacket on this session.
            unsafe { (dll.release_receive_packet)(self.handle, ptr) };
            out.push(packet);
            n += 1;
        }
        Ok(n)
    }

    fn wait(&self) -> io::Result<()> {
        let events = [self.read_event, self.quit_event];
        // SAFETY: both handles stay open for the session's lifetime.
        let rc = unsafe { WaitForMultipleObjects(2, events.as_ptr(), FALSE, INFINITE) };
        if rc == WAIT_FAILED {
            return Err(last_error("WaitForMultipleObjects"));
        }
        Ok(())
    }

    fn interrupt(&self) {
        // SAFETY: the event is open; setting it twice is harmless.
        unsafe { SetEvent(self.quit_event) };
    }

    fn send(&self, packet: &[u8]) -> Result<(), SendError> {
        let Ok(len) = check_packet_len(packet.len()) else {
            return Err(SendError::Invalid);
        };
        let dll = &self.adapter.dll;
        // SAFETY: the session is live and `len` is within a slot.
        let ptr = unsafe { (dll.allocate_send_packet)(self.handle, len) };
        if ptr.is_null() {
            // SAFETY: reads this thread's last error.
            let code = unsafe { GetLastError() };
            return Err(match code {
                ERROR_BUFFER_OVERFLOW => SendError::Full,
                ERROR_HANDLE_EOF => SendError::Closed,
                other => SendError::Other(io::Error::from_raw_os_error(other as i32)),
            });
        }
        // SAFETY: the driver allocated exactly `len` writable bytes at `ptr`.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
            (dll.send_packet)(self.handle, ptr);
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: the pump that used this session has stopped (it held an
        // Arc). Ending the session invalidates `read_event`.
        unsafe {
            (self.adapter.dll.end_session)(self.handle);
            CloseHandle(self.quit_event);
        }
    }
}
