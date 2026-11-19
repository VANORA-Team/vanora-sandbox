#![cfg(windows)]
#![allow(clippy::result_large_err)]

use agent_sandbox_core::{
    AgentSandbox, BackendKind, CreateSessionRequest, PolicySource, SandboxEvent,
    SessionConstraints, SpawnRequest,
};
use windows_agent_sandbox::{
    ControlMessage, ControlReply, WindowsControlPipeTransport, WindowsControlTransport,
    WindowsFrontendBackend,
};

#[test]
#[ignore = "requires an administrator provisioned Windows service and authenticated control pipe"]
fn frontend_adapter_round_trips_a_real_service_session() {
    let pipe =
        std::env::var("SANDBOX_FRONTEND_CONTROL_PIPE").expect("SANDBOX_FRONTEND_CONTROL_PIPE");
    let workspace =
        std::env::var("SANDBOX_FRONTEND_WORKSPACE").expect("SANDBOX_FRONTEND_WORKSPACE");
    let mut transport = WindowsControlPipeTransport::connect(&pipe).expect("connect control pipe");
    let descriptor = match transport
        .request(ControlMessage::ListPolicies)
        .expect("list policies")
    {
        ControlReply::Policies(values) => values
            .into_iter()
            .find(|value| value.id == "workspace")
            .expect("workspace policy"),
        other => panic!("unexpected policy reply: {other:?}"),
    };
    let mut frontend = AgentSandbox::new(WindowsFrontendBackend::new(transport));
    let session = frontend
        .create_session(CreateSessionRequest {
            agent_id: "rust-frontend-adapter-e2e".into(),
            policy: PolicySource::Registered {
                id: descriptor.id,
                hash: descriptor.hash,
            },
            constraints: SessionConstraints::default(),
        })
        .expect("create registered session");
    assert_eq!(session.backend, BackendKind::Windows);
    let workload = frontend
        .spawn(SpawnRequest {
            session_id: session.session_id,
            argv: vec![
                format!(r"{}\System32\cmd.exe", std::env::var("SystemRoot").unwrap()),
                "/d".into(),
                "/s".into(),
                "/c".into(),
                "echo frontend-adapter-ok".into(),
            ],
            cwd: workspace,
            environment: std::collections::BTreeMap::new(),
            tty: false,
        })
        .expect("spawn through frontend adapter");
    let mut saw_start = false;
    let mut saw_output = false;
    let mut saw_exit = false;
    for _ in 0..240 {
        match frontend
            .poll_event(session.session_id)
            .expect("poll frontend event")
        {
            SandboxEvent::NoEvent => std::thread::sleep(std::time::Duration::from_millis(25)),
            SandboxEvent::Started { workload_id, .. } => {
                assert_eq!(workload_id, workload.workload_id);
                saw_start = true;
            }
            SandboxEvent::Stdout { workload_id, bytes } => {
                assert_eq!(workload_id, workload.workload_id);
                saw_output |= String::from_utf8_lossy(&bytes).contains("frontend-adapter-ok");
            }
            SandboxEvent::Exited { workload_id, code } => {
                assert_eq!(workload_id, workload.workload_id);
                assert_eq!(code, Some(0));
                saw_exit = true;
                break;
            }
            SandboxEvent::Stderr { .. } => {}
            SandboxEvent::Failed { error, .. } => panic!("frontend workload failed: {error}"),
        }
    }
    assert!(saw_start, "frontend adapter did not observe Start");
    assert!(
        saw_output,
        "frontend adapter did not observe expected stdout"
    );
    assert!(saw_exit, "frontend adapter did not observe Exit");
    frontend
        .release_session(session.session_id)
        .expect("release frontend session");
}
