use std::path::{Path, PathBuf};
use std::process::Command;

/// The oldest macOS the agent runs on. Swift checks every `AppKit` call in the
/// Ledger against it at compile time.
const MINIMUM_MACOS: &str = "11.0";

fn main() {
    println!("cargo:rerun-if-changed=src/approval_window.m");
    println!("cargo:rerun-if-changed=src/embedded_touch.h");
    println!("cargo:rerun-if-changed=src/history_prompt.m");
    println!("cargo:rerun-if-changed=src/simulated_touch.h");
    println!("cargo:rerun-if-changed=src/simulated_touch.m");
    println!("cargo:rerun-if-changed=src/ledger_terminal.m");
    println!("cargo:rerun-if-changed=src/notifications.m");
    println!("cargo:rerun-if-changed=src/preferences.m");
    println!("cargo:rerun-if-changed=src/ledger");
    println!("cargo:rerun-if-changed=prototype");
    let macos = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos");
    let simulated = std::env::var_os("CARGO_FEATURE_SIMULATED_TOUCH").is_some();
    if simulated {
        assert!(macos, "simulated-touch requires macOS");
        assert_eq!(
            std::env::var("PROFILE").as_deref(),
            Ok("debug"),
            "simulated-touch is only allowed in a debug VM test build"
        );
    }
    if macos {
        let mut native = cc::Build::new();
        if simulated {
            native
                .define("OSHIOKI_SIMULATED_TOUCH", None)
                .file("src/simulated_touch.m");
        }
        native
            .file("src/approval_window.m")
            .file("src/history_prompt.m")
            .file("src/ledger_terminal.m")
            .file("src/notifications.m")
            .file("src/preferences.m")
            .file("src/ledger/safety.m")
            .flag("-fobjc-arc")
            .flag("-mmacosx-version-min=11.0")
            .warnings_into_errors(true)
            .compile("oshioki_approval_window");
        clang_runtime();
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=CoreGraphics");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=UserNotifications");
        swift_search_paths();
        compile_swift("OshiokiLedger", Path::new("src/ledger"), simulated);
        // The prototype controls are a second library, so no build without
        // this feature contains them.
        if std::env::var_os("CARGO_FEATURE_PROTOTYPE").is_some() {
            compile_swift("OshiokiPrototype", Path::new("prototype"), false);
        }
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

/// Compiles every Swift file in `dir` into one static library. The only names
/// Rust calls are the `@_cdecl` functions declared in the header beside them.
fn compile_swift(module: &str, dir: &Path, simulated: bool) {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let mut sources: Vec<_> = std::fs::read_dir(dir)
        .expect("the Swift source directory is readable")
        .map(|entry| entry.expect("a readable directory entry").path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "swift"))
        .collect();
    sources.sort();
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64".to_owned(),
        Ok(arch) => arch.to_owned(),
        Err(error) => panic!("cargo names the target architecture: {error}"),
    };
    let object = out.join(format!("{module}.o"));
    let optimize = if std::env::var("OPT_LEVEL").as_deref() == Ok("0") {
        "-Onone"
    } else {
        "-O"
    };
    let mut compiler = Command::new("xcrun");
    if simulated {
        compiler.args(["--sdk", "macosx", "swiftc", "-D", "OSHIOKI_SIMULATED_TOUCH"]);
    } else {
        compiler.args(["--sdk", "macosx", "swiftc"]);
    }
    if module == "OshiokiLedger" && std::env::var_os("CARGO_FEATURE_PROTOTYPE").is_some() {
        compiler.args(["-D", "OSHIOKI_PROTOTYPE"]);
    }
    let status = compiler
        .arg("-emit-object")
        .args(["-parse-as-library", "-whole-module-optimization", optimize])
        .args(["-swift-version", "5", "-module-name", module])
        .args(["-target", &format!("{arch}-apple-macosx{MINIMUM_MACOS}")])
        .arg("-import-objc-header")
        .arg(dir.join("boundary.h"))
        .arg("-module-cache-path")
        .arg(out.join("swift-modules"))
        .arg("-o")
        .arg(&object)
        .args(&sources)
        .status();
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => panic!("swiftc could not compile {module}: {status}"),
        Err(error) => panic!("cannot run swiftc; install Xcode or its command line tools: {error}"),
    }
    cc::Build::new().object(object).compile(module);
}

/// The Swift runtime itself ships in macOS. The toolchain adds small static
/// libraries that fix older copies of it, and the linker needs both paths.
fn swift_search_paths() {
    let compiler = PathBuf::from(xcrun(&["--sdk", "macosx", "--find", "swiftc"]));
    let toolchain = compiler
        .ancestors()
        .nth(2)
        .expect("swiftc is in a toolchain's bin directory");
    println!(
        "cargo:rustc-link-search=native={}",
        toolchain.join("lib/swift/macosx").display()
    );
    println!(
        "cargo:rustc-link-search=native={}/usr/lib/swift",
        xcrun(&["--sdk", "macosx", "--show-sdk-path"])
    );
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
