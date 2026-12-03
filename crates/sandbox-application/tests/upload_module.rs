mod support;

use std::sync::Arc;

use sandbox_application::UploadError;
use sandbox_application::ports::ModuleRejected;
use sandbox_domain::SandboxPolicy;
use support::{
    MemoryPolicies, RecordingJournal, ScriptedEngine, WASM, World, limit_policy, ok_outcome, principal,
};

fn world() -> World {
    World::new(
        MemoryPolicies::default().with("acme", SandboxPolicy::deny_all(limit_policy())),
        ScriptedEngine::returning(Ok(ok_outcome(""))),
        RecordingJournal::default(),
    )
}

#[tokio::test]
async fn valid_module_is_stored_under_its_tenant_and_audited() {
    let world = world();
    let digest = world
        .uploader(1024)
        .upload(&principal("acme"), None, Arc::from(WASM))
        .await
        .unwrap();

    assert_eq!(world.modules.stored.lock().unwrap().len(), 1);
    assert!(
        world
            .modules
            .stored
            .lock()
            .unwrap()
            .keys()
            .any(|(t, d)| t.as_str() == "acme" && *d == digest)
    );
    assert_eq!(world.journal_kinds(), ["stored"]);
}

#[tokio::test]
async fn oversized_module_is_rejected_before_validation() {
    let error = world()
        .uploader(4)
        .upload(&principal("acme"), None, Arc::from(WASM))
        .await
        .unwrap_err();
    assert_eq!(
        error,
        UploadError::TooLarge {
            bytes: WASM.len(),
            max: 4
        }
    );
}

#[tokio::test]
async fn invalid_binaries_are_never_stored() {
    let world = world();
    let error = world
        .uploader(1024)
        .upload(&principal("acme"), None, Arc::from(&b"#!/bin/sh"[..]))
        .await
        .unwrap_err();

    assert_eq!(
        error,
        UploadError::Rejected(ModuleRejected("no es WebAssembly".into()))
    );
    assert!(world.modules.stored.lock().unwrap().is_empty());
    assert_eq!(world.journal_kinds(), [] as [&str; 0]);
}

#[tokio::test]
async fn unknown_tenant_cannot_upload() {
    let error = world()
        .uploader(1024)
        .upload(&principal("intruso"), None, Arc::from(WASM))
        .await
        .unwrap_err();
    assert_eq!(error, UploadError::NoPolicy);
}
