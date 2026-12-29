//! Real-time ETW consumer for `Microsoft-Antimalware-UacScan`
//! (`{D37E7910-79C8-57C4-DA77-52BB646364CD}`, Event 1201).
//!
//! Stores recent `consent.exe` scan events in a bounded in-memory ring (max 64
//! entries, 120 s TTL) so `uac_service` can correlate the connecting
//! `consent.exe` PID with its AMSI UAC scan metadata.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use tokio::sync::Notify;

/// Maximum cached `UacScan` events retained at any time.
pub const MAX_ETW_ENTRIES: usize = 64;
/// Retention TTL for cached `UacScan` events.
pub const ETW_ENTRY_TTL: Duration = Duration::from_secs(120);

/// Parsed payload of one `Microsoft-Antimalware-UacScan` Event 1201 record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UacScanEvent {
    pub consent_pid: u32,
    pub event_timestamp_100ns: i64,
    pub requestor_pid: u32,
    pub request_type: u8,
    pub trust_state: u8,
    pub auto_elevate: bool,
    pub exe_application_name: Option<String>,
    pub exe_command_line: Option<String>,
    pub exe_dll_param: Option<String>,
    pub com_server_binary: Option<String>,
    pub com_requestor: Option<String>,
    pub com_clsid: Option<String>,
    pub msi_action: Option<String>,
    pub msi_package_name: Option<String>,
    pub msi_product_name: Option<String>,
    pub msi_publisher: Option<String>,
    pub msi_version: Option<String>,
    pub msi_path: Option<String>,
    pub activex_local_install_source: Option<String>,
    pub packaged_app_name: Option<String>,
    pub packaged_app_command_line: Option<String>,
    pub packaged_app_family_name: Option<String>,
    pub packaged_app_id: Option<String>,
}

/// Thread-safe bounded cache of recent ETW `UacScan` events keyed by
/// `consent.exe` process ID, with async wakeup notifications.
pub struct UacEtwStore {
    entries: Mutex<VecDeque<(Instant, UacScanEvent)>>,
    notify: Notify,
}

impl Default for UacEtwStore {
    fn default() -> Self {
        Self::new()
    }
}

impl UacEtwStore {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(MAX_ETW_ENTRIES)),
            notify: Notify::new(),
        }
    }

    /// Inserts one ETW event, pruning expired records and bounding table size.
    pub fn record(&self, event: UacScanEvent) {
        self.record_at(event, Instant::now());
    }

    fn record_at(&self, event: UacScanEvent, now: Instant) {
        let mut inserted = false;
        if let Ok(mut guard) = self.entries.lock() {
            prune_expired(&mut guard, now);
            if guard.iter().any(|(_, existing)| {
                existing.consent_pid == event.consent_pid
                    && event.event_timestamp_100ns < existing.event_timestamp_100ns
            }) {
                return;
            }
            guard.retain(|(_, existing)| existing.consent_pid != event.consent_pid);
            while guard.len() >= MAX_ETW_ENTRIES {
                guard.pop_front();
            }
            guard.push_back((now, event));
            inserted = true;
        }
        if inserted {
            self.notify.notify_waiters();
        }
    }

    /// Removes and returns the live event for `consent_pid` with
    /// `event_timestamp_100ns >= min_timestamp_100ns` if already present.
    pub fn take_for_pid(&self, consent_pid: u32, min_timestamp_100ns: i64) -> Option<UacScanEvent> {
        self.take_for_pid_at(consent_pid, min_timestamp_100ns, Instant::now())
    }

    fn take_for_pid_at(
        &self,
        consent_pid: u32,
        min_timestamp_100ns: i64,
        now: Instant,
    ) -> Option<UacScanEvent> {
        let mut guard = self.entries.lock().ok()?;
        prune_expired(&mut guard, now);
        let pos = guard.iter().rposition(|(_, event)| {
            event.consent_pid == consent_pid && event.event_timestamp_100ns >= min_timestamp_100ns
        })?;
        guard.remove(pos).map(|(_, event)| event)
    }

    /// Waits up to `max_wait` for an Event 1201 matching `consent_pid` with
    /// `event_timestamp_100ns >= min_timestamp_100ns`.
    pub async fn wait_for_pid(
        &self,
        consent_pid: u32,
        min_timestamp_100ns: i64,
        max_wait: Duration,
    ) -> Option<UacScanEvent> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            // Register waiter BEFORE checking the store to avoid missed wakeups.
            let notified = self.notify.notified();
            if let Some(event) = self.take_for_pid(consent_pid, min_timestamp_100ns) {
                return Some(event);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return self.take_for_pid(consent_pid, min_timestamp_100ns);
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return self.take_for_pid(consent_pid, min_timestamp_100ns);
            }
        }
    }
}

fn prune_expired(entries: &mut VecDeque<(Instant, UacScanEvent)>, now: Instant) {
    while entries
        .front()
        .is_some_and(|(recorded_at, _)| now.saturating_duration_since(*recorded_at) > ETW_ENTRY_TTL)
    {
        entries.pop_front();
    }
}

/// Formats a 16-byte Windows binary GUID in canonical `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`
/// uppercase form.
pub fn format_guid_bytes(bytes: &[u8; 16]) -> Option<String> {
    if bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Some(format!(
        "{{{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

/// Applies one named ETW property value to `event`.
#[allow(dead_code)]
fn apply_property(event: &mut UacScanEvent, name: &str, value: PropertyValue) {
    let non_empty = |s: String| {
        let trimmed = s.trim_end_matches('\0').to_owned();
        (!trimmed.is_empty()).then_some(trimmed)
    };
    match (name, value) {
        ("requestorProcessId", PropertyValue::U32(v)) => event.requestor_pid = v,
        ("uacRequestType", PropertyValue::U8(v)) => event.request_type = v,
        ("uacRequestType", PropertyValue::U32(v)) => {
            event.request_type = u8::try_from(v).unwrap_or(u8::MAX);
        }
        ("uacTrustState", PropertyValue::U8(v)) => event.trust_state = v,
        ("uacTrustState", PropertyValue::U32(v)) => {
            event.trust_state = u8::try_from(v).unwrap_or(u8::MAX);
        }
        ("autoElevateRequest", PropertyValue::Bool(v)) => event.auto_elevate = v,
        ("exeApplicationName", PropertyValue::Str(s)) => event.exe_application_name = non_empty(s),
        ("exeCommandLine", PropertyValue::Str(s)) => event.exe_command_line = non_empty(s),
        ("exeDllParam", PropertyValue::Str(s)) => event.exe_dll_param = non_empty(s),
        ("comServerBinary", PropertyValue::Str(s)) => event.com_server_binary = non_empty(s),
        ("comRequestor", PropertyValue::Str(s)) => event.com_requestor = non_empty(s),
        ("comClsid", PropertyValue::Guid(g)) => event.com_clsid = format_guid_bytes(&g),
        ("comClsid", PropertyValue::Str(s)) => event.com_clsid = non_empty(s),
        ("msiAction", PropertyValue::Str(s)) => event.msi_action = non_empty(s),
        ("msiAction", PropertyValue::U32(v)) => {
            event.msi_action = Some(match v {
                0 => "install".into(),
                1 => "uninstall".into(),
                2 => "update".into(),
                3 => "maintenance".into(),
                4 => "admin".into(),
                other => format!("action_{other}"),
            });
        }
        ("msiPackageName", PropertyValue::Str(s)) => event.msi_package_name = non_empty(s),
        ("msiProductName", PropertyValue::Str(s)) => event.msi_product_name = non_empty(s),
        ("msiPublisher", PropertyValue::Str(s)) => event.msi_publisher = non_empty(s),
        ("msiVersion", PropertyValue::Str(s)) => event.msi_version = non_empty(s),
        ("msiPath", PropertyValue::Str(s)) => event.msi_path = non_empty(s),
        ("activeXLocalInstallSource", PropertyValue::Str(s)) => {
            event.activex_local_install_source = non_empty(s);
        }
        ("packagedAppApplicationName", PropertyValue::Str(s)) => {
            event.packaged_app_name = non_empty(s);
        }
        ("packagedAppCommandLine", PropertyValue::Str(s)) => {
            event.packaged_app_command_line = non_empty(s);
        }
        ("packagedAppPackageFamilyName", PropertyValue::Str(s)) => {
            event.packaged_app_family_name = non_empty(s);
        }
        ("packagedAppApplicationId", PropertyValue::Str(s)) => {
            event.packaged_app_id = non_empty(s);
        }
        _ => {}
    }
}

#[allow(dead_code)]
enum PropertyValue {
    U8(u8),
    U32(u32),
    Bool(bool),
    Str(String),
    Guid([u8; 16]),
}

/// Running real-time ETW trace session handle. Dropping stops the trace cleanly.
pub struct UacEtwConsumer {
    #[cfg(windows)]
    inner: imp::WindowsEtwConsumer,
}

impl UacEtwConsumer {
    #[allow(clippy::needless_pass_by_value)]
    pub fn start(store: Arc<UacEtwStore>) -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                inner: imp::WindowsEtwConsumer::start(store)?,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = store;
            Ok(Self {})
        }
    }

    /// Flushes buffered real-time ETW events from the kernel session so a
    /// freshly emitted `UacScan` Event 1201 reaches `ProcessTrace` immediately.
    pub fn flush(&self) {
        #[cfg(windows)]
        self.inner.flush();
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::{
        ffi::c_void,
        panic::{AssertUnwindSafe, catch_unwind},
        ptr::{null, null_mut},
        sync::Arc,
        thread::JoinHandle,
    };

    use anyhow::{Result, bail};
    use windows_sys::{
        Win32::{
            Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS},
            System::Diagnostics::Etw::{
                CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_STOP,
                EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1,
                EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
                PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
                PROPERTY_DATA_DESCRIPTOR, ProcessTrace, PropertyStruct, StartTraceW,
                TDH_INTYPE_BOOLEAN, TDH_INTYPE_GUID, TDH_INTYPE_INT8, TDH_INTYPE_INT32,
                TDH_INTYPE_UINT8, TDH_INTYPE_UINT32, TDH_INTYPE_UNICODESTRING, TRACE_EVENT_INFO,
                TRACE_LEVEL_VERBOSE, TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize,
                WNODE_FLAG_TRACED_GUID,
            },
        },
        core::GUID,
    };

    use super::{PropertyValue, UacEtwStore, UacScanEvent, apply_property};

    #[cfg(debug_assertions)]
    const SESSION_NAME: &str = "OshiokiUacScanDev";
    #[cfg(not(debug_assertions))]
    const SESSION_NAME: &str = "OshiokiUacScan";

    /// `Microsoft-Antimalware-UacScan` `{D37E7910-79C8-57C4-DA77-52BB646364CD}`.
    static UAC_SCAN_PROVIDER: GUID = GUID {
        data1: 0xD37E_7910,
        data2: 0x79C8,
        data3: 0x57C4,
        data4: [0xDA, 0x77, 0x52, 0xBB, 0x64, 0x63, 0x64, 0xCD],
    };

    const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;
    const UAC_SCAN_EVENT_ID: u16 = 1201;

    pub struct WindowsEtwConsumer {
        session_name: Vec<u16>,
        control_handle: CONTROLTRACE_HANDLE,
        trace_handle: PROCESSTRACE_HANDLE,
        thread: Option<JoinHandle<()>>,
        /// Raw `Arc<UacEtwStore>` pointer passed to `ProcessTrace` callback;
        /// reclaimed only AFTER `thread.join()` completes.
        context_ptr: *const UacEtwStore,
    }

    // SAFETY: `WindowsEtwConsumer` owns the trace session and thread handle and
    // reclaims `context_ptr` strictly after joining the consumer thread.
    unsafe impl Send for WindowsEtwConsumer {}
    // SAFETY: `flush()` only calls thread-safe Win32 `ControlTraceW` on a
    // session handle owned for the lifetime of `WindowsEtwConsumer`.
    unsafe impl Sync for WindowsEtwConsumer {}

    fn alloc_trace_properties(session_name_wide: &[u16]) -> Vec<u64> {
        let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
        let name_bytes = session_name_wide.len().saturating_mul(size_of::<u16>());
        let total_bytes = props_size + name_bytes + 64;
        let words = total_bytes.div_ceil(size_of::<u64>());
        let mut buf = vec![0_u64; words];
        let actual_bytes = words.saturating_mul(size_of::<u64>());
        // SAFETY: `buf` is 8-byte aligned, zero-initialized, and larger than `EVENT_TRACE_PROPERTIES`.
        let props = unsafe { &mut *buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
        props.Wnode.BufferSize = u32::try_from(actual_bytes).unwrap_or(u32::MAX);
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 2; // System time (100ns FILETIME, matches GetProcessTimes)
        props.BufferSize = 64; // 64 KiB real-time buffers (avoids truncation on large command lines)
        props.FlushTimer = 1; // 1 s periodic flush fallback
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = u32::try_from(props_size).unwrap_or(0);
        buf
    }

    fn stop_existing_session(session_name_wide: &[u16]) {
        let mut props_buf = alloc_trace_properties(session_name_wide);
        // SAFETY: `session_name_wide` is NUL-terminated and `props_buf` is valid.
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                session_name_wide.as_ptr(),
                props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }

    impl WindowsEtwConsumer {
        pub fn start(store: Arc<UacEtwStore>) -> Result<Self> {
            let mut session_name: Vec<u16> = SESSION_NAME.encode_utf16().chain([0]).collect();
            stop_existing_session(&session_name);

            let mut props_buf = alloc_trace_properties(&session_name);
            let mut control_handle = CONTROLTRACE_HANDLE { Value: 0 };
            // SAFETY: `session_name` is NUL-terminated and `props_buf` is properly sized.
            let start_err = unsafe {
                StartTraceW(
                    &raw mut control_handle,
                    session_name.as_ptr(),
                    props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                )
            };
            if start_err != ERROR_SUCCESS {
                bail!("StartTraceW failed with Win32 error {start_err}");
            }

            // SAFETY: `control_handle` is a live trace session handle and `UAC_SCAN_PROVIDER` is valid.
            let enable_err = unsafe {
                EnableTraceEx2(
                    control_handle,
                    &raw const UAC_SCAN_PROVIDER,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    u8::try_from(TRACE_LEVEL_VERBOSE).unwrap_or(5),
                    u64::MAX,
                    0,
                    0,
                    null(),
                )
            };
            if enable_err != ERROR_SUCCESS {
                stop_existing_session(&session_name);
                bail!("EnableTraceEx2 failed with Win32 error {enable_err}");
            }

            let context_ptr = Arc::into_raw(store);
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: session_name.as_mut_ptr(),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                        | PROCESS_TRACE_MODE_EVENT_RECORD,
                },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                    EventRecordCallback: Some(event_record_callback),
                },
                Context: context_ptr.cast_mut().cast::<c_void>(),
                ..Default::default()
            };

            // SAFETY: `logfile` is initialized with valid pointers; `context_ptr`
            // stays alive until after `ProcessTrace` exits and thread joins.
            let trace_handle = unsafe { OpenTraceW(&raw mut logfile) };
            if trace_handle.Value == INVALID_PROCESSTRACE_HANDLE {
                stop_existing_session(&session_name);
                // SAFETY: `OpenTraceW` failed so no callback can run; reclaim `Arc`.
                unsafe {
                    drop(Arc::from_raw(context_ptr));
                }
                bail!("OpenTraceW failed for UAC ETW session");
            }

            let handle_for_thread = trace_handle;
            let thread = std::thread::Builder::new()
                .name("oshioki-uac-etw".into())
                .spawn(move || {
                    let handles = [handle_for_thread];
                    // SAFETY: `handle_for_thread` is an open ETW consumer handle.
                    unsafe {
                        ProcessTrace(handles.as_ptr(), 1, null(), null());
                    }
                })?;

            Ok(Self {
                session_name,
                control_handle,
                trace_handle,
                thread: Some(thread),
                context_ptr,
            })
        }

        pub fn flush(&self) {
            let mut props_buf = alloc_trace_properties(&self.session_name);
            // SAFETY: `control_handle` is our live ETW session and `props_buf` is valid.
            unsafe {
                ControlTraceW(
                    self.control_handle,
                    null(),
                    props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    EVENT_TRACE_CONTROL_FLUSH,
                );
            }
        }
    }

    impl Drop for WindowsEtwConsumer {
        fn drop(&mut self) {
            stop_existing_session(&self.session_name);
            if self.trace_handle.Value != INVALID_PROCESSTRACE_HANDLE {
                // SAFETY: closing our open trace consumer handle wakes `ProcessTrace`.
                unsafe {
                    CloseTrace(self.trace_handle);
                }
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            if !self.context_ptr.is_null() {
                // SAFETY: consumer thread has exited so no further callbacks can fire.
                unsafe {
                    drop(Arc::from_raw(self.context_ptr));
                }
                self.context_ptr = null();
            }
        }
    }

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if record.is_null() {
                return;
            }
            // SAFETY: ETW passes a valid `EVENT_RECORD` pointer for the duration of this callback.
            let rec = unsafe { &*record };
            if !guid_eq(&rec.EventHeader.ProviderId, &UAC_SCAN_PROVIDER)
                || rec.EventHeader.EventDescriptor.Id != UAC_SCAN_EVENT_ID
                || rec.UserContext.is_null()
            {
                return;
            }
            // Drop any event from a non-`consent.exe` or non-`SYSTEM` emitter
            // immediately so unprivileged processes cannot poison or evict the
            // bounded ring buffer.
            if !crate::uac_context::is_system_consent_process(rec.EventHeader.ProcessId) {
                return;
            }
            // SAFETY: `UserContext` is our `Arc::into_raw` pointer kept alive until thread join.
            let store = unsafe { &*rec.UserContext.cast::<UacEtwStore>() };
            if let Some(event) = parse_event_record(rec) {
                store.record(event);
            }
        }));
    }

    fn parse_event_record(record: &EVENT_RECORD) -> Option<UacScanEvent> {
        let mut info_size = 0_u32;
        // SAFETY: querying required buffer size for `TdhGetEventInformation`.
        let probe =
            unsafe { TdhGetEventInformation(record, 0, null(), null_mut(), &raw mut info_size) };
        if probe != ERROR_INSUFFICIENT_BUFFER || info_size == 0 || info_size > 1024 * 1024 {
            return None;
        }
        let mut info_words = vec![0_u64; (info_size as usize).div_ceil(size_of::<u64>())];
        // SAFETY: `info_words` is 8-byte aligned and has at least `info_size` writable bytes.
        let status = unsafe {
            TdhGetEventInformation(
                record,
                0,
                null(),
                info_words.as_mut_ptr().cast::<TRACE_EVENT_INFO>(),
                &raw mut info_size,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }

        // SAFETY: `TdhGetEventInformation` initialized `TRACE_EVENT_INFO` in 8-byte-aligned `info_words`.
        let info = unsafe { &*info_words.as_ptr().cast::<TRACE_EVENT_INFO>() };
        let info_byte_len = info_words.len().saturating_mul(size_of::<u64>());
        // SAFETY: reading initialized bytes of `info_words` for string/offset bounds checks.
        let info_buf =
            unsafe { std::slice::from_raw_parts(info_words.as_ptr().cast::<u8>(), info_byte_len) };
        let prop_count = info.TopLevelPropertyCount as usize;
        let props_base = info.EventPropertyInfoArray.as_ptr();

        let mut event = UacScanEvent {
            consent_pid: record.EventHeader.ProcessId,
            event_timestamp_100ns: record.EventHeader.TimeStamp,
            ..Default::default()
        };

        for idx in 0..prop_count {
            let prop_offset = (props_base as usize)
                .checked_sub(info_buf.as_ptr() as usize)?
                .checked_add(idx.checked_mul(size_of_val(&info.EventPropertyInfoArray[0]))?)?;
            if prop_offset + size_of_val(&info.EventPropertyInfoArray[0]) > info_buf.len() {
                break;
            }
            // SAFETY: bounds checked above against `info_buf.len()`.
            let prop = unsafe { &*props_base.add(idx) };
            if prop.Flags & PropertyStruct != 0 {
                continue;
            }
            let name_offset = prop.NameOffset as usize;
            if name_offset >= info_buf.len() {
                continue;
            }
            let Some(name) = read_wide_cstring(&info_buf[name_offset..]) else {
                continue;
            };
            // SAFETY: non-struct property uses `nonStructType`.
            let in_type = unsafe { prop.Anonymous1.nonStructType.InType };
            let name_ptr = info_buf.as_ptr().wrapping_add(name_offset);
            let descriptor = PROPERTY_DATA_DESCRIPTOR {
                PropertyName: name_ptr as u64,
                ArrayIndex: u32::MAX,
                Reserved: 0,
            };
            let mut prop_size = 0_u32;
            // SAFETY: `descriptor.PropertyName` points to a NUL-terminated UTF-16 name in `info_buf`.
            if unsafe {
                TdhGetPropertySize(
                    record,
                    0,
                    null(),
                    1,
                    &raw const descriptor,
                    &raw mut prop_size,
                )
            } != ERROR_SUCCESS
                || prop_size == 0
                || prop_size > 128 * 1024
            {
                continue;
            }
            let mut prop_buf = vec![0_u8; prop_size as usize];
            // SAFETY: `prop_buf` is writable for `prop_size` bytes.
            if unsafe {
                TdhGetProperty(
                    record,
                    0,
                    null(),
                    1,
                    &raw const descriptor,
                    prop_size,
                    prop_buf.as_mut_ptr(),
                )
            } != ERROR_SUCCESS
            {
                continue;
            }
            if let Some(value) = decode_property(i32::from(in_type), &prop_buf) {
                apply_property(&mut event, &name, value);
            }
        }
        Some(event)
    }

    fn read_wide_cstring(bytes: &[u8]) -> Option<String> {
        let mut units = Vec::new();
        for &chunk in bytes.as_chunks::<2>().0 {
            let unit = u16::from_le_bytes(chunk);
            if unit == 0 {
                return Some(String::from_utf16_lossy(&units));
            }
            units.push(unit);
        }
        None
    }

    fn decode_property(in_type: i32, buf: &[u8]) -> Option<PropertyValue> {
        if in_type == TDH_INTYPE_UNICODESTRING {
            let units: Vec<u16> = buf
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&u| u != 0)
                .collect();
            return Some(PropertyValue::Str(String::from_utf16_lossy(&units)));
        }
        if in_type == TDH_INTYPE_UINT8 || in_type == TDH_INTYPE_INT8 {
            return buf.first().copied().map(PropertyValue::U8);
        }
        if in_type == TDH_INTYPE_UINT32 || in_type == TDH_INTYPE_INT32 {
            let bytes: [u8; 4] = buf.get(..4)?.try_into().ok()?;
            return Some(PropertyValue::U32(u32::from_le_bytes(bytes)));
        }
        if in_type == TDH_INTYPE_BOOLEAN {
            let val = match buf.len() {
                1 => buf[0] != 0,
                4.. => {
                    let bytes: [u8; 4] = buf[..4].try_into().ok()?;
                    u32::from_le_bytes(bytes) != 0
                }
                _ => return None,
            };
            return Some(PropertyValue::Bool(val));
        }
        if in_type == TDH_INTYPE_GUID {
            let bytes: [u8; 16] = buf.get(..16)?.try_into().ok()?;
            return Some(PropertyValue::Guid(bytes));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_bounds_entries_replaces_pid_and_expires_old_events() {
        let store = UacEtwStore::new();
        let t0 = Instant::now();
        for pid in 1..=80_u32 {
            store.record_at(
                UacScanEvent {
                    consent_pid: pid,
                    event_timestamp_100ns: 1_000 + i64::from(pid),
                    requestor_pid: pid + 1000,
                    ..Default::default()
                },
                t0,
            );
        }
        // Oldest 16 evicted; newest 64 remain.
        assert!(store.take_for_pid_at(1, 0, t0).is_none());
        // Stale PID-reuse timestamp (> event timestamp) is ignored and not consumed.
        assert!(store.take_for_pid_at(80, 1_081, t0).is_none());
        let found = store.take_for_pid_at(80, 1_080, t0).unwrap();
        assert_eq!(found.requestor_pid, 1080);
        // Consuming removes it.
        assert!(store.take_for_pid_at(80, 0, t0).is_none());
        // Expired entries vanish after TTL.
        assert!(
            store
                .take_for_pid_at(79, 0, t0 + ETW_ENTRY_TTL + Duration::from_secs(1))
                .is_none()
        );
    }

    #[test]
    fn record_at_ignores_older_out_of_order_event_for_same_pid() {
        let store = UacEtwStore::new();
        let t0 = Instant::now();
        store.record_at(
            UacScanEvent {
                consent_pid: 4242,
                event_timestamp_100ns: 2_000,
                requestor_pid: 200,
                ..Default::default()
            },
            t0,
        );
        // Older timestamp for same PID must NOT overwrite newer record.
        store.record_at(
            UacScanEvent {
                consent_pid: 4242,
                event_timestamp_100ns: 1_500,
                requestor_pid: 100,
                ..Default::default()
            },
            t0,
        );
        // Equal timestamp replaces.
        store.record_at(
            UacScanEvent {
                consent_pid: 4242,
                event_timestamp_100ns: 2_000,
                requestor_pid: 201,
                ..Default::default()
            },
            t0,
        );
        // Another older event after equal replacement is still ignored.
        store.record_at(
            UacScanEvent {
                consent_pid: 4242,
                event_timestamp_100ns: 1_999,
                requestor_pid: 199,
                ..Default::default()
            },
            t0,
        );
        let kept = store.take_for_pid_at(4242, 0, t0).unwrap();
        assert_eq!(kept.event_timestamp_100ns, 2_000);
        assert_eq!(kept.requestor_pid, 201);
    }

    #[tokio::test]
    async fn wait_for_pid_wakes_on_arrival_and_ignores_stale_timestamps() {
        let store = Arc::new(UacEtwStore::new());
        // Pre-seed a stale event from an earlier incarnation of PID 4242.
        store.record(UacScanEvent {
            consent_pid: 4242,
            event_timestamp_100ns: 500,
            requestor_pid: 111,
            ..Default::default()
        });
        let writer = Arc::clone(&store);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            writer.record(UacScanEvent {
                consent_pid: 4242,
                event_timestamp_100ns: 1_000,
                requestor_pid: 999,
                exe_application_name: Some(r"C:\Windows\System32\cmd.exe".into()),
                ..Default::default()
            });
        });
        let event = store
            .wait_for_pid(4242, 900, Duration::from_millis(500))
            .await
            .expect("fresh event arrived");
        assert_eq!(event.requestor_pid, 999);
        assert_eq!(event.event_timestamp_100ns, 1_000);
        assert_eq!(
            event.exe_application_name.as_deref(),
            Some(r"C:\Windows\System32\cmd.exe")
        );
    }

    #[test]
    fn guid_formatting_and_property_application_work() {
        // {D37E7910-79C8-57C4-DA77-52BB646364CD} in little-endian Windows GUID layout.
        let bytes = [
            0x10, 0x79, 0x7E, 0xD3, 0xC8, 0x79, 0xC4, 0x57, 0xDA, 0x77, 0x52, 0xBB, 0x64, 0x63,
            0x64, 0xCD,
        ];
        assert_eq!(
            format_guid_bytes(&bytes).as_deref(),
            Some("{D37E7910-79C8-57C4-DA77-52BB646364CD}")
        );
        assert_eq!(format_guid_bytes(&[0; 16]), None);

        let mut ev = UacScanEvent::default();
        apply_property(&mut ev, "requestorProcessId", PropertyValue::U32(512));
        apply_property(&mut ev, "uacRequestType", PropertyValue::U8(1));
        apply_property(&mut ev, "uacTrustState", PropertyValue::U8(0));
        apply_property(&mut ev, "comClsid", PropertyValue::Guid(bytes));
        assert_eq!(ev.requestor_pid, 512);
        assert_eq!(ev.request_type, 1);
        assert_eq!(ev.trust_state, 0);
        assert_eq!(
            ev.com_clsid.as_deref(),
            Some("{D37E7910-79C8-57C4-DA77-52BB646364CD}")
        );
    }
}
