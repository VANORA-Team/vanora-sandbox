fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    // Build scripts run before any threads are spawned; setting PROTOC here is
    // the intended scoped use of the process environment mutation.
    unsafe {
        std::env::set_var("PROTOC", protoc);
    }
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&["proto/agent_sandbox.proto"], &["proto"])
        .expect("compile agent sandbox protocol");
    println!("cargo:rerun-if-changed=proto/agent_sandbox.proto");
}
