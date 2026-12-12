//! Offline fixture shared by the backend, portable SDK and Vanora tests.
//! Cargo's test binary location varies by target, profile and Cargo version.

use std::{fs, path::Path, sync::Once};

pub fn stage() {
    static STAGE: Once = Once::new();
    STAGE.call_once(|| {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sdk = match env!("CARGO_PKG_NAME") {
            "windows-agent-sandbox" => manifest.join("../.."),
            "agent-sandbox" => manifest.to_owned(),
            "vanora" => manifest.join("../vanora-sandbox"),
            _ => unreachable!("unexpected MXC test package"),
        };
        let exe = std::env::current_exe().expect("locate test executable");
        let dir = exe.parent().unwrap().join("mxc");
        let helper = dir.join("wxc-exec.exe");
        if helper.is_file() {
            // The production loader checks the pin before executing the file.
            return;
        }
        let source = sdk.join("target/mxc/wxc-exec.exe");
        assert!(source.is_file(),
            "Install the native signed helper once from the SDK root with ./backends/windows/scripts/stage-mxc.ps1 -Target {}-pc-windows-msvc -Destination target",
            std::env::consts::ARCH);
        fs::create_dir_all(&dir).unwrap();
        // Distinct Cargo harnesses may share a directory. Publish the copy
        // atomically so another process can never open a partial executable.
        let copy = dir.join(format!("wxc-exec-{}.tmp", std::process::id()));
        fs::copy(&source, &copy).unwrap();
        if let Err(error) = fs::rename(&copy, &helper) {
            fs::remove_file(&copy).unwrap();
            assert!(helper.is_file(), "cannot install MXC for tests: {error}");
        }
    });
}
