fn main() {
    println!("cargo:rerun-if-changed=src/process_macos.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/process_macos.c")
            .compile("hw_process");
    }
}
