fn main() {
    println!("cargo:rerun-if-changed=src/approval_window.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/approval_window.m")
            .flag("-fobjc-arc")
            .flag("-mmacosx-version-min=11.0")
            .warnings_into_errors(true)
            .compile("oshioki_approval_window");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    }
}
