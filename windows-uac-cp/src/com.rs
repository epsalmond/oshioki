//! COM implementation of `IClassFactory`, `ICredentialProvider`, and
//! `ICredentialProviderCredential` for `oshioki_uac_cp.dll`, plus DLL exports.
#![allow(unsafe_code)]

use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
};

use windows_sys::{
    Win32::{
        Foundation::{
            CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, CloseHandle, E_FAIL, E_INVALIDARG,
            E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, E_UNEXPECTED, FreeLibrary, HANDLE,
            HMODULE, NTSTATUS, S_FALSE, S_OK,
        },
        Security::Credentials::CREDUIWIN_ENUMERATE_ADMINS,
        System::{
            LibraryLoader::{
                DisableThreadLibraryCalls, FreeLibraryAndExitThread,
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GetModuleHandleExW,
            },
            SystemServices::DLL_PROCESS_ATTACH,
            Threading::CreateThread,
        },
        UI::Shell::{
            CPFIS_NONE, CPFS_DISPLAY_IN_BOTH, CPFS_DISPLAY_IN_SELECTED_TILE, CPFT_LARGE_TEXT,
            CPFT_SMALL_TEXT, CPGSR_NO_CREDENTIAL_NOT_FINISHED, CPGSR_RETURN_CREDENTIAL_FINISHED,
            CPSI_ERROR, CPSI_NONE, CPSI_WARNING, CPUS_CREDUI,
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR,
            CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE, CREDENTIAL_PROVIDER_FIELD_STATE,
            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, CREDENTIAL_PROVIDER_NO_DEFAULT,
            CREDENTIAL_PROVIDER_STATUS_ICON, CREDENTIAL_PROVIDER_USAGE_SCENARIO,
        },
    },
    core::{BOOL, GUID, HRESULT},
};
use zeroize::Zeroizing;

use crate::{
    pipe::{UacPipeClient, cancel_handle},
    protocol::{
        CLSID_BYTES, UAC_PIPE_PROTOCOL_VERSION, UacPipeRequest, UacPipeResponse, read_frame_sync,
        write_frame_sync,
    },
    security::{
        co_task_mem_box, co_task_mem_wide, current_session_id, current_thread_on_secure_desktop,
        is_local_system_consent_exe, lookup_negotiate_package_id, pack_negotiate_credentials,
    },
};

const FIELD_TITLE: u32 = 0;
const FIELD_STATUS: u32 = 1;
const FIELD_COUNT: u32 = 2;

const CLSID_OSHIOKI_UAC_CP: GUID = GUID {
    data1: CLSID_BYTES.0,
    data2: CLSID_BYTES.1,
    data3: CLSID_BYTES.2,
    data4: CLSID_BYTES.3,
};

const IID_IUNKNOWN: GUID = GUID {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

const IID_ICLASS_FACTORY: GUID = GUID {
    data1: 0x0000_0001,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

const IID_ICREDENTIAL_PROVIDER: GUID = GUID {
    data1: 0xd27c_3481,
    data2: 0x5a1c,
    data3: 0x45b2,
    data4: [0x8a, 0xaa, 0xc2, 0x0e, 0xbb, 0xe8, 0x22, 0x9e],
};

const IID_ICREDENTIAL_PROVIDER_CREDENTIAL: GUID = GUID {
    data1: 0x6391_3a93,
    data2: 0x40c1,
    data3: 0x481a,
    data4: [0x81, 0x8d, 0x40, 0x72, 0xff, 0x8c, 0x70, 0xcc],
};

const GUID_ZERO: GUID = GUID {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};

/// Active COM objects + `LockServer` locks + live background worker threads.
/// `DllCanUnloadNow` returns `S_OK` as soon as this reaches zero.
static DLL_REF_COUNT: AtomicUsize = AtomicUsize::new(0);

struct DllRefGuard;

impl DllRefGuard {
    fn acquire() -> Self {
        DLL_REF_COUNT.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for DllRefGuard {
    fn drop(&mut self) {
        DLL_REF_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn catch_hr(f: impl FnOnce() -> HRESULT) -> HRESULT {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(E_FAIL)
}

fn catch_u32(f: impl FnOnce() -> u32) -> u32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(0)
}

// ============================================================================
// External COM callback interfaces (implemented by consent.exe)
// ============================================================================

#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct ICredentialProviderEventsVtbl {
    base: IUnknownVtbl,
    credentials_changed: unsafe extern "system" fn(*mut c_void, usize) -> HRESULT,
}

#[repr(C)]
struct ICredentialProviderEvents {
    vtbl: *const ICredentialProviderEventsVtbl,
}

#[repr(C)]
struct ICredentialProviderCredentialEventsVtbl {
    base: IUnknownVtbl,
    set_field_state: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        CREDENTIAL_PROVIDER_FIELD_STATE,
    ) -> HRESULT,
    set_field_interactive_state: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> HRESULT,
    set_field_string:
        unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *const u16) -> HRESULT,
}

#[repr(C)]
struct ICredentialProviderCredentialEvents {
    vtbl: *const ICredentialProviderCredentialEventsVtbl,
}

/// Owned COM interface pointer wrapper with `AddRef`/`Release` semantics.
struct ComCallback<T>(*mut T);

// SAFETY: Credential Provider event interfaces (`ICredentialProviderEvents` and
// `ICredentialProviderCredentialEvents`) are explicitly invoked from background
// threads per Microsoft's Credential Provider SDK contract.
unsafe impl<T> Send for ComCallback<T> {}
unsafe impl<T> Sync for ComCallback<T> {}

impl<T> ComCallback<T> {
    /// Wraps a non-null COM pointer and takes a new reference via `AddRef`.
    ///
    /// # Safety
    /// `ptr` must be a valid COM object whose first field is a pointer to a
    /// vtable beginning with `IUnknownVtbl`.
    unsafe fn from_borrowed(ptr: *mut T) -> Option<Self> {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: caller guarantees `ptr` is a valid COM pointer starting with a vtable pointer.
        unsafe {
            let vtbl = *ptr.cast::<*const IUnknownVtbl>();
            if vtbl.is_null() {
                return None;
            }
            ((*vtbl).add_ref)(ptr.cast::<c_void>());
        }
        Some(Self(ptr))
    }

    fn clone_ref(&self) -> Self {
        // SAFETY: `self.0` is a live COM pointer held by `self`.
        unsafe {
            let vtbl = *self.0.cast::<*const IUnknownVtbl>();
            if !vtbl.is_null() {
                ((*vtbl).add_ref)(self.0.cast::<c_void>());
            }
        }
        Self(self.0)
    }

    fn as_ptr(&self) -> *mut T {
        self.0
    }
}

impl<T> Drop for ComCallback<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` holds one COM reference owned by `Self`.
            unsafe {
                let vtbl = *self.0.cast::<*const IUnknownVtbl>();
                if !vtbl.is_null() {
                    ((*vtbl).release)(self.0.cast::<c_void>());
                }
            }
            self.0 = null_mut();
        }
    }
}

// ============================================================================
// Per-Advise worker session and DLL module pinning
// ============================================================================

/// Owned Win32 pipe handle wrapper stored per `WorkerSession` so `UnAdvise`
/// can cancel only the currently active worker's pending I/O.
struct LiveHandle(HANDLE);

// SAFETY: Win32 named-pipe handles may be cancelled via `CancelIoEx` from
// another thread while synchronized by `WorkerSession::pipe_handle`.
unsafe impl Send for LiveHandle {}

/// Isolated lifetime state for one `Provider::Advise` worker thread.
/// Giving each `Advise` call its own `Arc<WorkerSession>` eliminates re-`Advise`
/// races where an exiting worker could cancel or clear a newer worker's pipe.
struct WorkerSession {
    stop: AtomicBool,
    pipe_handle: Mutex<Option<LiveHandle>>,
}

impl WorkerSession {
    fn new() -> Self {
        Self {
            stop: AtomicBool::new(false),
            pipe_handle: Mutex::new(None),
        }
    }

    fn cancel(&self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(guard) = self.pipe_handle.lock()
            && let Some(ref handle) = *guard
        {
            cancel_handle(handle.0 as isize);
        }
    }

    fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

/// Holds one Win32 loader reference count on this DLL acquired via
/// `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, ...)`.
/// If not transferred to `FreeLibraryAndExitThread`, dropping releases the
/// reference via `FreeLibrary`.
struct ModulePin(HMODULE);

// SAFETY: Win32 `HMODULE` handles are process-wide and safe to send to the
// worker thread that will release them via `FreeLibraryAndExitThread`.
unsafe impl Send for ModulePin {}

impl ModulePin {
    fn acquire() -> Option<Self> {
        let mut hmod: HMODULE = null_mut();
        // SAFETY: `worker_thread_proc` is a code address inside this DLL.
        // Without `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`, Windows
        // increments the module refcount so the DLL cannot unmap before the
        // worker calls `FreeLibraryAndExitThread`.
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                (worker_thread_proc as *const ()).cast::<u16>(),
                &raw mut hmod,
            )
        };
        (ok != 0 && !hmod.is_null()).then_some(Self(hmod))
    }

    fn into_raw(mut self) -> HMODULE {
        let raw = self.0;
        self.0 = null_mut();
        raw
    }
}

impl Drop for ModulePin {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: releasing the loader reference acquired by `ModulePin::acquire`.
            unsafe {
                FreeLibrary(self.0);
            }
            self.0 = null_mut();
        }
    }
}

// ============================================================================
// Shared state between Provider, Credential, and background worker thread
// ============================================================================

struct InnerState {
    status_text: String,
    status_icon: CREDENTIAL_PROVIDER_STATUS_ICON,
    credentials: Option<(Zeroizing<String>, Zeroizing<String>)>,
    ready: bool,
    provider_events: Option<(ComCallback<ICredentialProviderEvents>, usize)>,
    cred_events: Option<(ComCallback<ICredentialProviderCredentialEvents>, usize)>,
}

struct SharedState {
    inner: Mutex<InnerState>,
}

impl SharedState {
    fn new() -> Self {
        Self {
            inner: Mutex::new(InnerState {
                status_text: "Oshioki: waiting for approval...".into(),
                status_icon: CPSI_NONE,
                credentials: None,
                ready: false,
                provider_events: None,
                cred_events: None,
            }),
        }
    }

    fn clear_provider_events(&self) {
        let dropped_events = if let Ok(mut guard) = self.inner.lock() {
            guard.credentials = None;
            guard.ready = false;
            guard.provider_events.take()
        } else {
            None
        };
        drop(dropped_events);
    }

    fn update_status(
        &self,
        session: &WorkerSession,
        text: &str,
        icon: CREDENTIAL_PROVIDER_STATUS_ICON,
    ) {
        let notify = if let Ok(mut guard) = self.inner.lock() {
            if session.is_stopped() {
                return;
            }
            text.clone_into(&mut guard.status_text);
            guard.status_icon = icon;
            guard.cred_events.as_ref().and_then(|(events, cred_raw)| {
                let cred = *cred_raw as *mut Credential;
                // SAFETY: `cred` is non-null and kept cleared in `Credential::Drop`
                // while holding this same mutex; `try_add_ref` prevents resurrection.
                if unsafe { Credential::try_add_ref(cred) } {
                    Some((events.clone_ref(), cred))
                } else {
                    None
                }
            })
        } else {
            None
        };
        if let Some((events, cred)) = notify {
            let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
            // SAFETY: `events` and `cred` each hold a live COM reference for this call.
            unsafe {
                let vtbl = (*events.as_ptr()).vtbl;
                if !vtbl.is_null() {
                    ((*vtbl).set_field_string)(
                        events.as_ptr().cast::<c_void>(),
                        cred.cast::<c_void>(),
                        FIELD_STATUS,
                        wide.as_ptr(),
                    );
                }
                credential_release(cred.cast::<c_void>());
            }
        }
    }

    fn deliver_approval(&self, session: &WorkerSession, username: String, password: String) {
        let notify_provider = if let Ok(mut guard) = self.inner.lock() {
            if session.is_stopped() {
                return;
            }
            guard.credentials = Some((Zeroizing::new(username), Zeroizing::new(password)));
            guard.ready = true;
            guard.status_text = "Approved by Oshioki".into();
            guard.status_icon = CPSI_NONE;
            guard
                .provider_events
                .as_ref()
                .map(|(events, ctx)| (events.clone_ref(), *ctx))
        } else {
            None
        };
        if let Some((events, ctx)) = notify_provider {
            // SAFETY: `events` holds a live COM reference and mutex is not held.
            unsafe {
                let vtbl = (*events.as_ptr()).vtbl;
                if !vtbl.is_null() {
                    ((*vtbl).credentials_changed)(events.as_ptr().cast::<c_void>(), ctx);
                }
            }
        }
    }
}

struct WorkerArgs {
    hmod: ModulePin,
    shared: Arc<SharedState>,
    session: Arc<WorkerSession>,
    session_id: u32,
    secure_desktop: bool,
    dll_guard: DllRefGuard,
}

unsafe extern "system" fn worker_thread_proc(param: *mut c_void) -> u32 {
    if param.is_null() {
        return 0;
    }
    let hmod: HMODULE = {
        // SAFETY: `param` was created by `Box::into_raw` in `spawn_pipe_worker`.
        let WorkerArgs {
            hmod,
            shared,
            session,
            session_id,
            secure_desktop,
            dll_guard,
        } = unsafe { *Box::from_raw(param.cast::<WorkerArgs>()) };
        let hmod = hmod.into_raw();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            run_pipe_worker(&shared, &session, session_id, secure_desktop);
        }));
        // All Rust locals (`shared`, `session`, `dll_guard`) drop cleanly at
        // the end of this scope BEFORE calling `FreeLibraryAndExitThread`.
        drop((shared, session, dll_guard));
        hmod
    };
    // SAFETY: all Rust locals have been dropped and `hmod` holds the loader
    // reference acquired in `spawn_pipe_worker`. `FreeLibraryAndExitThread`
    // releases the DLL reference and exits the thread inside `kernel32.dll` so
    // this DLL can never be unmapped while returning from the thread entry point.
    unsafe {
        FreeLibraryAndExitThread(hmod, 0);
    }
}

fn spawn_pipe_worker(
    shared: &Arc<SharedState>,
    session: &Arc<WorkerSession>,
    session_id: u32,
    secure_desktop: bool,
) {
    let Some(hmod) = ModulePin::acquire() else {
        shared.update_status(
            session,
            "Oshioki unavailable — use local password",
            CPSI_WARNING,
        );
        return;
    };
    let args = Box::new(WorkerArgs {
        hmod,
        shared: Arc::clone(shared),
        session: Arc::clone(session),
        session_id,
        secure_desktop,
        dll_guard: DllRefGuard::acquire(),
    });
    let raw_args = Box::into_raw(args);
    // SAFETY: `worker_thread_proc` takes ownership of `raw_args` on success.
    let thread = unsafe {
        CreateThread(
            null(),
            0,
            Some(worker_thread_proc),
            raw_args.cast::<c_void>(),
            0,
            null_mut(),
        )
    };
    if thread.is_null() {
        // SAFETY: thread creation failed so reclaim `raw_args` (dropping
        // `dll_guard` and releasing `ModulePin` via `FreeLibrary`).
        unsafe {
            drop(Box::from_raw(raw_args));
        }
        shared.update_status(
            session,
            "Oshioki unavailable — use local password",
            CPSI_WARNING,
        );
        return;
    }
    // SAFETY: closing the detached thread handle does not terminate the thread.
    unsafe {
        CloseHandle(thread);
    }
}

fn run_pipe_worker(
    shared: &SharedState,
    session: &WorkerSession,
    session_id: u32,
    secure_desktop: bool,
) {
    let Ok(mut client) = UacPipeClient::connect(&session.stop) else {
        if !session.is_stopped() {
            shared.update_status(
                session,
                "Oshioki service unavailable — use local password",
                CPSI_WARNING,
            );
        }
        return;
    };

    // Register handle on this session's own mutex so `UnAdvise` cancels ONLY
    // this worker's pending I/O without ever colliding with a newer `Advise`.
    if let Ok(mut guard) = session.pipe_handle.lock() {
        if session.is_stopped() {
            return;
        }
        *guard = Some(LiveHandle(client.raw_handle() as HANDLE));
    } else {
        return;
    }

    let request = UacPipeRequest {
        version: UAC_PIPE_PROTOCOL_VERSION,
        session_id,
        secure_desktop,
    };
    let send_ok = write_frame_sync(&mut client, &request).is_ok();
    if send_ok {
        loop {
            if session.is_stopped() {
                break;
            }
            if let Ok(ref response) = read_frame_sync::<UacPipeResponse>(&mut client) {
                match response {
                    UacPipeResponse::Status { message } => {
                        shared.update_status(session, message, CPSI_NONE);
                    }
                    UacPipeResponse::Approved { username, password } => {
                        shared.deliver_approval(session, username.clone(), password.clone());
                        break;
                    }
                    UacPipeResponse::Denied { message } => {
                        shared.update_status(session, message, CPSI_ERROR);
                        break;
                    }
                    UacPipeResponse::Unavailable { message } => {
                        shared.update_status(session, message, CPSI_WARNING);
                        break;
                    }
                }
            } else {
                if !session.is_stopped() {
                    shared.update_status(
                        session,
                        "Oshioki unavailable — use local password",
                        CPSI_WARNING,
                    );
                }
                break;
            }
        }
    } else if !session.is_stopped() {
        shared.update_status(
            session,
            "Oshioki unavailable — use local password",
            CPSI_WARNING,
        );
    }

    // Clear handle under this session's mutex BEFORE closing `client` on drop
    // so `CancelIoEx` can never observe a stale handle value.
    if let Ok(mut guard) = session.pipe_handle.lock() {
        *guard = None;
    }
    drop(client);
}

// ============================================================================
// IClassFactory
// ============================================================================

#[repr(C)]
struct IClassFactoryVtbl {
    base: IUnknownVtbl,
    create_instance: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT,
    lock_server: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT,
}

#[repr(C)]
struct ClassFactory {
    vtbl: *const IClassFactoryVtbl,
    refs: AtomicU32,
    _dll_guard: DllRefGuard,
}

static CLASS_FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    base: IUnknownVtbl {
        query_interface: cf_query_interface,
        add_ref: cf_add_ref,
        release: cf_release,
    },
    create_instance: cf_create_instance,
    lock_server: cf_lock_server,
};

impl ClassFactory {
    fn new_raw() -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &raw const CLASS_FACTORY_VTBL,
            refs: AtomicU32::new(1),
            _dll_guard: DllRefGuard::acquire(),
        }))
    }
}

unsafe extern "system" fn cf_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    catch_hr(|| {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` was checked non-null.
        unsafe { *ppv = null_mut() };
        if this.is_null() || riid.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `riid` was checked non-null.
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_ICLASS_FACTORY) {
            // SAFETY: `this` is a valid `ClassFactory` pointer.
            unsafe {
                cf_add_ref(this);
                *ppv = this;
            }
            S_OK
        } else {
            E_NOINTERFACE
        }
    })
}

unsafe extern "system" fn cf_add_ref(this: *mut c_void) -> u32 {
    catch_u32(|| {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live `ClassFactory`.
        let obj = unsafe { &*this.cast::<ClassFactory>() };
        obj.refs.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    })
}

unsafe extern "system" fn cf_release(this: *mut c_void) -> u32 {
    catch_u32(|| {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live `ClassFactory`.
        let obj = unsafe { &*this.cast::<ClassFactory>() };
        let prev = obj.refs.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            // SAFETY: reference count reached zero; reclaim the `Box`.
            unsafe {
                drop(Box::from_raw(this.cast::<ClassFactory>()));
            }
        }
        prev.saturating_sub(1)
    })
}

unsafe extern "system" fn cf_create_instance(
    _this: *mut c_void,
    punk_outer: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    catch_hr(|| {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` was checked non-null.
        unsafe { *ppv = null_mut() };
        if !punk_outer.is_null() {
            return CLASS_E_NOAGGREGATION;
        }
        if riid.is_null() {
            return E_INVALIDARG;
        }
        let provider = Provider::new_raw().cast::<c_void>();
        // SAFETY: `provider` is a newly allocated `Provider` with refcount 1.
        let hr = unsafe { provider_query_interface(provider, riid, ppv) };
        // SAFETY: release our initial creation reference.
        unsafe { provider_release(provider) };
        hr
    })
}

unsafe extern "system" fn cf_lock_server(_this: *mut c_void, lock: BOOL) -> HRESULT {
    catch_hr(|| {
        if lock != 0 {
            DLL_REF_COUNT.fetch_add(1, Ordering::AcqRel);
        } else {
            let _ = DLL_REF_COUNT
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| c.checked_sub(1));
        }
        S_OK
    })
}

// ============================================================================
// ICredentialProvider
// ============================================================================

#[repr(C)]
struct ICredentialProviderVtbl {
    base: IUnknownVtbl,
    set_usage_scenario:
        unsafe extern "system" fn(*mut c_void, CREDENTIAL_PROVIDER_USAGE_SCENARIO, u32) -> HRESULT,
    set_serialization: unsafe extern "system" fn(
        *mut c_void,
        *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> HRESULT,
    advise:
        unsafe extern "system" fn(*mut c_void, *mut ICredentialProviderEvents, usize) -> HRESULT,
    unadvise: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    get_field_descriptor_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    get_field_descriptor_at: unsafe extern "system" fn(
        *mut c_void,
        u32,
        *mut *mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR,
    ) -> HRESULT,
    get_credential_count:
        unsafe extern "system" fn(*mut c_void, *mut u32, *mut u32, *mut BOOL) -> HRESULT,
    get_credential_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct Provider {
    vtbl: *const ICredentialProviderVtbl,
    refs: AtomicU32,
    activated: AtomicBool,
    shared: Arc<SharedState>,
    active_worker: Mutex<Option<Arc<WorkerSession>>>,
    credential: Mutex<Option<*mut Credential>>,
    _dll_guard: DllRefGuard,
}

// SAFETY: `Provider` synchronizes all mutable fields via atomics and `Mutex`.
unsafe impl Send for Provider {}
unsafe impl Sync for Provider {}

static PROVIDER_VTBL: ICredentialProviderVtbl = ICredentialProviderVtbl {
    base: IUnknownVtbl {
        query_interface: provider_query_interface,
        add_ref: provider_add_ref,
        release: provider_release,
    },
    set_usage_scenario: provider_set_usage_scenario,
    set_serialization: provider_set_serialization,
    advise: provider_advise,
    unadvise: provider_unadvise,
    get_field_descriptor_count: provider_get_field_descriptor_count,
    get_field_descriptor_at: provider_get_field_descriptor_at,
    get_credential_count: provider_get_credential_count,
    get_credential_at: provider_get_credential_at,
};

impl Provider {
    fn new_raw() -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &raw const PROVIDER_VTBL,
            refs: AtomicU32::new(1),
            activated: AtomicBool::new(false),
            shared: Arc::new(SharedState::new()),
            active_worker: Mutex::new(None),
            credential: Mutex::new(None),
            _dll_guard: DllRefGuard::acquire(),
        }))
    }

    fn cancel_active_worker(&self) {
        let old = self
            .active_worker
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(worker) = old {
            worker.cancel();
        }
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.cancel_active_worker();
        self.shared.clear_provider_events();
        if let Ok(mut guard) = self.credential.lock()
            && let Some(cred) = guard.take()
        {
            // SAFETY: `Provider` owned one COM reference to `cred`.
            unsafe {
                credential_release(cred.cast::<c_void>());
            }
        }
    }
}

unsafe extern "system" fn provider_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    catch_hr(|| {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` was checked non-null.
        unsafe { *ppv = null_mut() };
        if this.is_null() || riid.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `riid` was checked non-null.
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_ICREDENTIAL_PROVIDER) {
            // SAFETY: `this` is a live `Provider`.
            unsafe {
                provider_add_ref(this);
                *ppv = this;
            }
            S_OK
        } else {
            E_NOINTERFACE
        }
    })
}

unsafe extern "system" fn provider_add_ref(this: *mut c_void) -> u32 {
    catch_u32(|| {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live `Provider`.
        let obj = unsafe { &*this.cast::<Provider>() };
        obj.refs.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    })
}

unsafe extern "system" fn provider_release(this: *mut c_void) -> u32 {
    catch_u32(|| {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live `Provider`.
        let obj = unsafe { &*this.cast::<Provider>() };
        let prev = obj.refs.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            // SAFETY: reference count reached zero; reclaim the `Box`.
            unsafe {
                drop(Box::from_raw(this.cast::<Provider>()));
            }
        }
        prev.saturating_sub(1)
    })
}

unsafe extern "system" fn provider_set_usage_scenario(
    this: *mut c_void,
    cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
    dw_flags: u32,
) -> HRESULT {
    catch_hr(|| {
        if this.is_null() {
            return E_INVALIDARG;
        }
        // Accept ONLY UAC elevation prompts (`CPUS_CREDUI` with
        // `CREDUIWIN_ENUMERATE_ADMINS`) hosted inside `SYSTEM`'s canonical
        // `%SystemRoot%\System32\consent.exe`.
        if cpus != CPUS_CREDUI || (dw_flags & CREDUIWIN_ENUMERATE_ADMINS) == 0 {
            return E_NOTIMPL;
        }
        if !is_local_system_consent_exe() {
            return E_NOTIMPL;
        }
        // SAFETY: `this` is a live `Provider`.
        let obj = unsafe { &*this.cast::<Provider>() };
        obj.activated.store(true, Ordering::Release);
        S_OK
    })
}

unsafe extern "system" fn provider_set_serialization(
    _this: *mut c_void,
    _pcpcs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn provider_advise(
    this: *mut c_void,
    pcpe: *mut ICredentialProviderEvents,
    up_advise_context: usize,
) -> HRESULT {
    catch_hr(|| {
        if this.is_null() || pcpe.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Provider`.
        let obj = unsafe { &*this.cast::<Provider>() };
        if !obj.activated.load(Ordering::Acquire) {
            return E_UNEXPECTED;
        }
        // SAFETY: `pcpe` is a valid `ICredentialProviderEvents` COM pointer.
        let Some(callback) = (unsafe { ComCallback::from_borrowed(pcpe) }) else {
            return E_INVALIDARG;
        };
        // Cancel any previously active worker before creating a fresh session
        // so an exiting worker can never interfere with the new worker's pipe.
        obj.cancel_active_worker();
        let session = Arc::new(WorkerSession::new());
        let old_events = if let Ok(mut guard) = obj.shared.inner.lock() {
            guard.credentials = None;
            guard.ready = false;
            guard.status_text = "Oshioki: waiting for approval...".into();
            guard.status_icon = CPSI_NONE;
            guard.provider_events.replace((callback, up_advise_context))
        } else {
            return E_FAIL;
        };
        drop(old_events);
        if let Ok(mut slot) = obj.active_worker.lock() {
            *slot = Some(Arc::clone(&session));
        } else {
            return E_FAIL;
        }
        let session_id = current_session_id();
        let secure_desktop = current_thread_on_secure_desktop();
        spawn_pipe_worker(&obj.shared, &session, session_id, secure_desktop);
        S_OK
    })
}

unsafe extern "system" fn provider_unadvise(this: *mut c_void) -> HRESULT {
    catch_hr(|| {
        if this.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Provider`.
        let obj = unsafe { &*this.cast::<Provider>() };
        obj.cancel_active_worker();
        obj.shared.clear_provider_events();
        S_OK
    })
}

unsafe extern "system" fn provider_get_field_descriptor_count(
    this: *mut c_void,
    pdw_count: *mut u32,
) -> HRESULT {
    catch_hr(|| {
        if pdw_count.is_null() {
            return E_POINTER;
        }
        if this.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `pdw_count` was checked non-null.
        unsafe { *pdw_count = FIELD_COUNT };
        S_OK
    })
}

unsafe extern "system" fn provider_get_field_descriptor_at(
    this: *mut c_void,
    dw_index: u32,
    ppcpfd: *mut *mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR,
) -> HRESULT {
    catch_hr(|| {
        if ppcpfd.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppcpfd` was checked non-null.
        unsafe { *ppcpfd = null_mut() };
        if this.is_null() {
            return E_INVALIDARG;
        }
        let (cpft, label) = match dw_index {
            FIELD_TITLE => (CPFT_LARGE_TEXT, "Oshioki"),
            FIELD_STATUS => (CPFT_SMALL_TEXT, "Status"),
            _ => return E_INVALIDARG,
        };
        let label_ptr = co_task_mem_wide(label);
        if label_ptr.is_null() {
            return E_OUTOFMEMORY;
        }
        let desc = CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
            dwFieldID: dw_index,
            cpft,
            pszLabel: label_ptr,
            guidFieldType: GUID_ZERO,
        };
        let out = co_task_mem_box(desc);
        if out.is_null() {
            // SAFETY: freeing `label_ptr` allocated above on OOM.
            unsafe {
                windows_sys::Win32::System::Com::CoTaskMemFree(label_ptr.cast::<c_void>());
            }
            return E_OUTOFMEMORY;
        }
        // SAFETY: `ppcpfd` was checked non-null.
        unsafe { *ppcpfd = out };
        S_OK
    })
}

unsafe extern "system" fn provider_get_credential_count(
    this: *mut c_void,
    pdw_count: *mut u32,
    pdw_default: *mut u32,
    pb_auto_logon_with_default: *mut BOOL,
) -> HRESULT {
    catch_hr(|| {
        if pdw_count.is_null() || pdw_default.is_null() || pb_auto_logon_with_default.is_null() {
            return E_POINTER;
        }
        if this.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Provider`.
        let obj = unsafe { &*this.cast::<Provider>() };
        if !obj.activated.load(Ordering::Acquire) {
            return E_UNEXPECTED;
        }
        let ready = obj
            .shared
            .inner
            .lock()
            .is_ok_and(|guard| guard.ready && guard.credentials.is_some());
        // SAFETY: all three out pointers were checked non-null.
        unsafe {
            *pdw_count = 1;
            *pdw_default = if ready {
                0
            } else {
                CREDENTIAL_PROVIDER_NO_DEFAULT
            };
            *pb_auto_logon_with_default = i32::from(ready);
        }
        S_OK
    })
}

unsafe extern "system" fn provider_get_credential_at(
    this: *mut c_void,
    dw_index: u32,
    ppcpc: *mut *mut c_void,
) -> HRESULT {
    catch_hr(|| {
        if ppcpc.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppcpc` was checked non-null.
        unsafe { *ppcpc = null_mut() };
        if this.is_null() || dw_index != 0 {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Provider`.
        let obj = unsafe { &*this.cast::<Provider>() };
        if !obj.activated.load(Ordering::Acquire) {
            return E_UNEXPECTED;
        }
        let Ok(mut slot) = obj.credential.lock() else {
            return E_FAIL;
        };
        let cred = *slot.get_or_insert_with(|| Credential::new_raw(Arc::clone(&obj.shared)));
        // SAFETY: `cred` is a live `Credential` owned by `Provider`; add caller reference.
        unsafe {
            credential_add_ref(cred.cast::<c_void>());
            *ppcpc = cred.cast::<c_void>();
        }
        S_OK
    })
}

// ============================================================================
// ICredentialProviderCredential
// ============================================================================

#[repr(C)]
struct ICredentialProviderCredentialVtbl {
    base: IUnknownVtbl,
    advise:
        unsafe extern "system" fn(*mut c_void, *mut ICredentialProviderCredentialEvents) -> HRESULT,
    unadvise: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    set_selected: unsafe extern "system" fn(*mut c_void, *mut BOOL) -> HRESULT,
    set_deselected: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    get_field_state: unsafe extern "system" fn(
        *mut c_void,
        u32,
        *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> HRESULT,
    get_string_value: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> HRESULT,
    get_bitmap_value: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
    get_checkbox_value:
        unsafe extern "system" fn(*mut c_void, u32, *mut BOOL, *mut *mut u16) -> HRESULT,
    get_submit_button_value: unsafe extern "system" fn(*mut c_void, u32, *mut u32) -> HRESULT,
    get_combobox_value_count:
        unsafe extern "system" fn(*mut c_void, u32, *mut u32, *mut u32) -> HRESULT,
    get_combobox_value_at:
        unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut u16) -> HRESULT,
    set_string_value: unsafe extern "system" fn(*mut c_void, u32, *const u16) -> HRESULT,
    set_checkbox_value: unsafe extern "system" fn(*mut c_void, u32, BOOL) -> HRESULT,
    set_combobox_selected_value: unsafe extern "system" fn(*mut c_void, u32, u32) -> HRESULT,
    command_link_clicked: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    get_serialization: unsafe extern "system" fn(
        *mut c_void,
        *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        *mut *mut u16,
        *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> HRESULT,
    report_result: unsafe extern "system" fn(
        *mut c_void,
        NTSTATUS,
        NTSTATUS,
        *mut *mut u16,
        *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> HRESULT,
}

#[repr(C)]
struct Credential {
    vtbl: *const ICredentialProviderCredentialVtbl,
    refs: AtomicU32,
    shared: Arc<SharedState>,
    _dll_guard: DllRefGuard,
}

static CREDENTIAL_VTBL: ICredentialProviderCredentialVtbl = ICredentialProviderCredentialVtbl {
    base: IUnknownVtbl {
        query_interface: credential_query_interface,
        add_ref: credential_add_ref,
        release: credential_release,
    },
    advise: credential_advise,
    unadvise: credential_unadvise,
    set_selected: credential_set_selected,
    set_deselected: credential_set_deselected,
    get_field_state: credential_get_field_state,
    get_string_value: credential_get_string_value,
    get_bitmap_value: credential_get_bitmap_value,
    get_checkbox_value: credential_get_checkbox_value,
    get_submit_button_value: credential_get_submit_button_value,
    get_combobox_value_count: credential_get_combobox_value_count,
    get_combobox_value_at: credential_get_combobox_value_at,
    set_string_value: credential_set_string_value,
    set_checkbox_value: credential_set_checkbox_value,
    set_combobox_selected_value: credential_set_combobox_selected_value,
    command_link_clicked: credential_command_link_clicked,
    get_serialization: credential_get_serialization,
    report_result: credential_report_result,
};

impl Credential {
    fn new_raw(shared: Arc<SharedState>) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &raw const CREDENTIAL_VTBL,
            refs: AtomicU32::new(1),
            shared,
            _dll_guard: DllRefGuard::acquire(),
        }))
    }

    /// Atomically increments the refcount only if it is currently > 0.
    ///
    /// # Safety
    /// Caller must hold `SharedState::inner` mutex which ensures `this` cannot
    /// be freed concurrently (since `Credential::Drop` clears the pointer under
    /// that same mutex before deallocation).
    unsafe fn try_add_ref(this: *mut Self) -> bool {
        if this.is_null() {
            return false;
        }
        // SAFETY: pointer is live while mutex is held.
        let obj = unsafe { &*this };
        obj.refs
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c > 0).then_some(c + 1)
            })
            .is_ok()
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        let dropped = if let Ok(mut guard) = self.shared.inner.lock() {
            guard.cred_events.take()
        } else {
            None
        };
        drop(dropped);
    }
}

unsafe extern "system" fn credential_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    catch_hr(|| {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` was checked non-null.
        unsafe { *ppv = null_mut() };
        if this.is_null() || riid.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `riid` was checked non-null.
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, &IID_ICREDENTIAL_PROVIDER_CREDENTIAL) {
            // SAFETY: `this` is a live `Credential`.
            unsafe {
                credential_add_ref(this);
                *ppv = this;
            }
            S_OK
        } else {
            E_NOINTERFACE
        }
    })
}

unsafe extern "system" fn credential_add_ref(this: *mut c_void) -> u32 {
    catch_u32(|| {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live `Credential`.
        let obj = unsafe { &*this.cast::<Credential>() };
        obj.refs.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    })
}

unsafe extern "system" fn credential_release(this: *mut c_void) -> u32 {
    catch_u32(|| {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live `Credential`.
        let obj = unsafe { &*this.cast::<Credential>() };
        let prev = obj.refs.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            // SAFETY: reference count reached zero; reclaim the `Box`.
            unsafe {
                drop(Box::from_raw(this.cast::<Credential>()));
            }
        }
        prev.saturating_sub(1)
    })
}

unsafe extern "system" fn credential_advise(
    this: *mut c_void,
    pcpce: *mut ICredentialProviderCredentialEvents,
) -> HRESULT {
    catch_hr(|| {
        if this.is_null() || pcpce.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Credential` and `pcpce` is a valid COM pointer.
        let obj = unsafe { &*this.cast::<Credential>() };
        let Some(callback) = (unsafe { ComCallback::from_borrowed(pcpce) }) else {
            return E_INVALIDARG;
        };
        let old = if let Ok(mut guard) = obj.shared.inner.lock() {
            guard.cred_events.replace((callback, this as usize))
        } else {
            return E_FAIL;
        };
        drop(old);
        S_OK
    })
}

unsafe extern "system" fn credential_unadvise(this: *mut c_void) -> HRESULT {
    catch_hr(|| {
        if this.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Credential`.
        let obj = unsafe { &*this.cast::<Credential>() };
        let old = if let Ok(mut guard) = obj.shared.inner.lock() {
            guard.cred_events.take()
        } else {
            None
        };
        drop(old);
        S_OK
    })
}

unsafe extern "system" fn credential_set_selected(
    this: *mut c_void,
    pb_auto_logon: *mut BOOL,
) -> HRESULT {
    catch_hr(|| {
        if pb_auto_logon.is_null() {
            return E_POINTER;
        }
        if this.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Credential`.
        let obj = unsafe { &*this.cast::<Credential>() };
        let ready = obj
            .shared
            .inner
            .lock()
            .is_ok_and(|guard| guard.ready && guard.credentials.is_some());
        // SAFETY: `pb_auto_logon` was checked non-null.
        unsafe { *pb_auto_logon = i32::from(ready) };
        S_OK
    })
}

unsafe extern "system" fn credential_set_deselected(_this: *mut c_void) -> HRESULT {
    S_OK
}

unsafe extern "system" fn credential_get_field_state(
    this: *mut c_void,
    dw_field_id: u32,
    field_state: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
    interactive_state: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
) -> HRESULT {
    catch_hr(|| {
        if field_state.is_null() || interactive_state.is_null() {
            return E_POINTER;
        }
        if this.is_null() {
            return E_INVALIDARG;
        }
        let state = match dw_field_id {
            FIELD_TITLE => CPFS_DISPLAY_IN_BOTH,
            FIELD_STATUS => CPFS_DISPLAY_IN_SELECTED_TILE,
            _ => return E_INVALIDARG,
        };
        // SAFETY: both out pointers were checked non-null.
        unsafe {
            *field_state = state;
            *interactive_state = CPFIS_NONE;
        }
        S_OK
    })
}

unsafe extern "system" fn credential_get_string_value(
    this: *mut c_void,
    dw_field_id: u32,
    ppsz: *mut *mut u16,
) -> HRESULT {
    catch_hr(|| {
        if ppsz.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppsz` was checked non-null.
        unsafe { *ppsz = null_mut() };
        if this.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Credential`.
        let obj = unsafe { &*this.cast::<Credential>() };
        let value = match dw_field_id {
            FIELD_TITLE => "Oshioki".to_owned(),
            FIELD_STATUS => obj
                .shared
                .inner
                .lock()
                .map_or_else(|_| "Oshioki".to_owned(), |guard| guard.status_text.clone()),
            _ => return E_INVALIDARG,
        };
        let wide = co_task_mem_wide(&value);
        if wide.is_null() {
            return E_OUTOFMEMORY;
        }
        // SAFETY: `ppsz` was checked non-null.
        unsafe { *ppsz = wide };
        S_OK
    })
}

unsafe extern "system" fn credential_get_bitmap_value(
    _this: *mut c_void,
    _dw_field_id: u32,
    phbmp: *mut *mut c_void,
) -> HRESULT {
    if !phbmp.is_null() {
        // SAFETY: `phbmp` was checked non-null.
        unsafe { *phbmp = null_mut() };
    }
    E_NOTIMPL
}

unsafe extern "system" fn credential_get_checkbox_value(
    _this: *mut c_void,
    _dw_field_id: u32,
    pb_checked: *mut BOOL,
    ppsz_label: *mut *mut u16,
) -> HRESULT {
    if !pb_checked.is_null() {
        // SAFETY: `pb_checked` was checked non-null.
        unsafe { *pb_checked = 0 };
    }
    if !ppsz_label.is_null() {
        // SAFETY: `ppsz_label` was checked non-null.
        unsafe { *ppsz_label = null_mut() };
    }
    E_NOTIMPL
}

unsafe extern "system" fn credential_get_submit_button_value(
    _this: *mut c_void,
    _dw_field_id: u32,
    pdw_adjacent_to: *mut u32,
) -> HRESULT {
    if !pdw_adjacent_to.is_null() {
        // SAFETY: `pdw_adjacent_to` was checked non-null.
        unsafe { *pdw_adjacent_to = 0 };
    }
    E_NOTIMPL
}

unsafe extern "system" fn credential_get_combobox_value_count(
    _this: *mut c_void,
    _dw_field_id: u32,
    pc_items: *mut u32,
    pdw_selected_item: *mut u32,
) -> HRESULT {
    if !pc_items.is_null() {
        // SAFETY: `pc_items` was checked non-null.
        unsafe { *pc_items = 0 };
    }
    if !pdw_selected_item.is_null() {
        // SAFETY: `pdw_selected_item` was checked non-null.
        unsafe { *pdw_selected_item = 0 };
    }
    E_NOTIMPL
}

unsafe extern "system" fn credential_get_combobox_value_at(
    _this: *mut c_void,
    _dw_field_id: u32,
    _dw_item: u32,
    ppsz_item: *mut *mut u16,
) -> HRESULT {
    if !ppsz_item.is_null() {
        // SAFETY: `ppsz_item` was checked non-null.
        unsafe { *ppsz_item = null_mut() };
    }
    E_NOTIMPL
}

unsafe extern "system" fn credential_set_string_value(
    _this: *mut c_void,
    _dw_field_id: u32,
    _psz: *const u16,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn credential_set_checkbox_value(
    _this: *mut c_void,
    _dw_field_id: u32,
    _b_checked: BOOL,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn credential_set_combobox_selected_value(
    _this: *mut c_void,
    _dw_field_id: u32,
    _dw_selected_item: u32,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn credential_command_link_clicked(
    _this: *mut c_void,
    _dw_field_id: u32,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn credential_get_serialization(
    this: *mut c_void,
    pcpgsr: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
    pcpcs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ppsz_optional_status_text: *mut *mut u16,
    pcpsi_optional_status_icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
) -> HRESULT {
    catch_hr(|| {
        if pcpgsr.is_null()
            || pcpcs.is_null()
            || ppsz_optional_status_text.is_null()
            || pcpsi_optional_status_icon.is_null()
        {
            return E_POINTER;
        }
        // SAFETY: all four out pointers were checked non-null.
        unsafe {
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            *pcpcs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
            *ppsz_optional_status_text = null_mut();
            *pcpsi_optional_status_icon = CPSI_NONE;
        }
        if this.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` is a live `Credential`.
        let obj = unsafe { &*this.cast::<Credential>() };
        let (taken_creds, status_text, status_icon) = if let Ok(mut guard) = obj.shared.inner.lock()
        {
            guard.ready = false;
            (
                guard.credentials.take(),
                guard.status_text.clone(),
                guard.status_icon,
            )
        } else {
            return E_FAIL;
        };

        let Some((username, password)) = taken_creds else {
            // SAFETY: out pointers were checked non-null.
            unsafe {
                *ppsz_optional_status_text = co_task_mem_wide(&status_text);
                *pcpsi_optional_status_icon = status_icon;
            }
            return S_OK;
        };

        let Some(auth_pkg) = lookup_negotiate_package_id() else {
            // SAFETY: out pointers were checked non-null.
            unsafe {
                *ppsz_optional_status_text =
                    co_task_mem_wide("Negotiate authentication unavailable");
                *pcpsi_optional_status_icon = CPSI_ERROR;
            }
            return S_OK;
        };

        let Some((packed_ptr, packed_len)) = pack_negotiate_credentials(&username, &password)
        else {
            // SAFETY: out pointers were checked non-null.
            unsafe {
                *ppsz_optional_status_text = co_task_mem_wide("Failed to pack Oshioki credential");
                *pcpsi_optional_status_icon = CPSI_ERROR;
            }
            return S_OK;
        };
        // Drop and zeroize the ephemeral username/password immediately after packing.
        drop(password);
        drop(username);

        // SAFETY: out pointers were checked non-null; `packed_ptr` is owned by COM caller.
        unsafe {
            (*pcpcs).ulAuthenticationPackage = auth_pkg;
            (*pcpcs).clsidCredentialProvider = CLSID_OSHIOKI_UAC_CP;
            (*pcpcs).cbSerialization = packed_len;
            (*pcpcs).rgbSerialization = packed_ptr;
            *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        }
        S_OK
    })
}

unsafe extern "system" fn credential_report_result(
    _this: *mut c_void,
    _nts_status: NTSTATUS,
    _nts_substatus: NTSTATUS,
    ppsz_optional_status_text: *mut *mut u16,
    pcpsi_optional_status_icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
) -> HRESULT {
    catch_hr(|| {
        if !ppsz_optional_status_text.is_null() {
            // SAFETY: checked non-null.
            unsafe { *ppsz_optional_status_text = null_mut() };
        }
        if !pcpsi_optional_status_icon.is_null() {
            // SAFETY: checked non-null.
            unsafe { *pcpsi_optional_status_icon = CPSI_NONE };
        }
        S_OK
    })
}

// ============================================================================
// DLL exports
// ============================================================================

/// Windows DLL entry point invoked by the loader.
///
/// # Safety
/// Must only be invoked by the Windows dynamic loader per the `DllMain` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(hinst: HMODULE, reason: u32, _reserved: *mut c_void) -> BOOL {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if reason == DLL_PROCESS_ATTACH && !hinst.is_null() {
            // SAFETY: standard DllMain optimization to avoid thread attach/detach notifications.
            unsafe {
                DisableThreadLibraryCalls(hinst);
            }
        }
        1
    }));
    result.unwrap_or(0)
}

/// Reports whether COM may safely unload `oshioki_uac_cp.dll`.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    catch_hr(|| {
        if DLL_REF_COUNT.load(Ordering::Acquire) == 0 {
            S_OK
        } else {
            S_FALSE
        }
    })
}

/// COM class-factory entry point for `CLSID_OSHIOKI_UAC_CP`.
///
/// # Safety
/// `rclsid`, `riid`, and `ppv` must either be null or valid pointers matching
/// the Win32 COM `DllGetClassObject` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    catch_hr(|| {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` was checked non-null and points to caller-owned storage.
        unsafe { *ppv = null_mut() };
        if rclsid.is_null() || riid.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `rclsid` was checked non-null.
        let clsid = unsafe { &*rclsid };
        if !guid_eq(clsid, &CLSID_OSHIOKI_UAC_CP) {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        let factory = ClassFactory::new_raw().cast::<c_void>();
        // SAFETY: `factory` is a live `ClassFactory` with refcount 1.
        let hr = unsafe { cf_query_interface(factory, riid, ppv) };
        // SAFETY: release our initial creation reference.
        unsafe { cf_release(factory) };
        hr
    })
}
