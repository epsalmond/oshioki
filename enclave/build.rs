use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/approval_window.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/approval_window.m")
            .flag("-fobjc-arc")
            .flag("-mmacosx-version-min=11.0")
            .warnings_into_errors(true)
            .compile("oshioki_approval_window");
        clang_runtime();
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    }
}

/// `@available` in Objective-C calls a function in clang's runtime library.
/// Rust links without that library, and a release build drops its own copy of
/// the function, so name the library here.
fn clang_runtime() {
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rerun-if-env-changed=SDKROOT");
    // The path names clang's version, so an Xcode update moves it.
    let directory = xcrun(&["--sdk", "macosx", "clang", "--print-runtime-dir"]);
    println!("cargo:rerun-if-changed={directory}/libclang_rt.osx.a");
    println!("cargo:rustc-link-search=native={directory}");
    println!("cargo:rustc-link-lib=static:-bundle=clang_rt.osx");
}

fn xcrun(args: &[&str]) -> String {
    let output = Command::new("xcrun")
        .args(args)
        .output()
        .expect("xcrun runs; install Xcode or its command line tools");
    assert!(
        output.status.success(),
        "xcrun {args:?} failed; install Xcode or its command line tools"
    );
    String::from_utf8(output.stdout)
        .expect("xcrun prints a UTF-8 path")
        .trim()
        .to_owned()
}
