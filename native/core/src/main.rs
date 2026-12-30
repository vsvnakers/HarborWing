//! Desktop process adapter. Host process policy stays outside the library.
use harborwing_core::Core;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn reply(id: u64, value: Value) {
    let mut output = io::stdout().lock();
    let _ = writeln!(output, "{}", json!({"id":id,"result":value}));
    let _ = output.flush();
}

#[cfg(unix)]
fn raise_nofile_limit() {
    #[repr(C)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }
    extern "C" {
        fn getrlimit(resource: i32, rlp: *mut RLimit) -> i32;
        fn setrlimit(resource: i32, rlp: *const RLimit) -> i32;
    }
    #[cfg(target_os = "macos")]
    const RLIMIT_NOFILE: i32 = 8;
    #[cfg(not(target_os = "macos"))]
    const RLIMIT_NOFILE: i32 = 7;

    let mut rl = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { getrlimit(RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    let cap = if rl.rlim_max == u64::MAX {
        65536
    } else {
        rl.rlim_max
    };
    for &want in &[65536u64, 10240u64, 4096u64] {
        let target = want.min(cap);
        if target <= rl.rlim_cur {
            break;
        }
        let next = RLimit {
            rlim_cur: target,
            rlim_max: rl.rlim_max,
        };
        if unsafe { setrlimit(RLIMIT_NOFILE, &next) } == 0 {
            break;
        }
    }
}

fn run() -> io::Result<()> {
    #[cfg(unix)]
    raise_nofile_limit();
    let mut lines = io::stdin().lock().lines();
    let data: Value = serde_json::from_str(&lines.next().ok_or_else(bad)??)?;
    // The desktop passes a dedicated utun socket to this single-use child process.
    let mut core = match unsafe { Core::desktop(&data, || std::process::exit(1)) } {
        Err(err) if err.to_string() == "process_table_unavailable" => {
            reply(
                0,
                json!({"ready":false,"error":"process_table_unavailable"}),
            );
            return Ok(());
        }
        result => result?,
    };
    // Config owns the compiled tables. Release the startup JSON before serving.
    drop(data);
    reply(0, core.ready());
    for line in lines {
        let msg: Value = serde_json::from_str(&line?)?;
        let id = msg["id"].as_u64().ok_or_else(bad)?;
        core.request(msg, move |value| reply(id, value));
    }
    Ok(())
}

fn main() {
    if run().is_err() {
        reply(0, json!({"ready":false}));
        std::process::exit(1)
    }
}
