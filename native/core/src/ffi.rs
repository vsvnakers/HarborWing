//! Packet ABI. See include/HarborWingCore.h for buffer and lifetime contracts.
use crate::{Core, PacketPort};
use std::{io, ptr, slice, time::Duration};

struct HWCore {
    port: PacketPort,
    engine: Core,
}

#[no_mangle]
unsafe extern "C" fn hw_start(data: *const u8, len: usize) -> *mut HWCore {
    if data.is_null() || len == 0 || len > 4 * 1024 * 1024 {
        return ptr::null_mut();
    }
    let Ok(config) = serde_json::from_slice(unsafe { slice::from_raw_parts(data, len) }) else {
        return ptr::null_mut();
    };
    match Core::with_packets(&config) {
        Ok((engine, port)) => Box::into_raw(Box::new(HWCore { port, engine })),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
unsafe extern "C" fn hw_stop(core: *mut HWCore) {
    if !core.is_null() {
        drop(unsafe { Box::from_raw(core) });
    }
}

#[no_mangle]
unsafe extern "C" fn hw_network_changed(core: *const HWCore) {
    if let Some(core) = unsafe { core.as_ref() } {
        core.engine.network_changed();
    }
}

#[no_mangle]
unsafe extern "C" fn hw_send(core: *const HWCore, data: *const u8, len: usize) -> i32 {
    let Some(core) = (unsafe { core.as_ref() }) else {
        return -1;
    };
    if data.is_null() || !(20..=9000).contains(&len) {
        return -1;
    }
    match core.port.send(unsafe { slice::from_raw_parts(data, len) }) {
        Ok(()) => 1,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
        Err(_) => -1,
    }
}

unsafe fn copy(out: *mut u8, capacity: usize, data: &[u8]) -> i32 {
    if out.is_null() || data.len() > capacity {
        return -1;
    }
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    data.len() as i32
}

#[no_mangle]
unsafe extern "C" fn hw_receive(
    core: *const HWCore,
    out: *mut u8,
    capacity: usize,
    wait_ms: u32,
) -> i32 {
    let Some(core) = (unsafe { core.as_ref() }) else {
        return -1;
    };
    if out.is_null() || capacity == 0 {
        return -1;
    }
    match core
        .port
        .receive(Duration::from_millis(wait_ms.min(1000).into()))
    {
        Ok(Some(packet)) => unsafe { copy(out, capacity, &packet) },
        Ok(None) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
unsafe extern "C" fn hw_metrics(core: *const HWCore, out: *mut u8, capacity: usize) -> i32 {
    let Some(core) = (unsafe { core.as_ref() }) else {
        return -1;
    };
    let mut metrics = core.engine.metrics();
    metrics["packetInputDrops"] = core.port.dropped().into();
    unsafe { copy(out, capacity, metrics.to_string().as_bytes()) }
}
