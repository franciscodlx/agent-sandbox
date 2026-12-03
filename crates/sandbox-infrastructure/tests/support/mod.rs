//! Soporte común de los tests del motor: política permisiva para tests y armado de trabajos.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use sandbox_application::control::RunControl;
use sandbox_application::ports::Job;
use sandbox_application::tools::ToolSession;
use sandbox_domain::{
    Access, CapabilityRequest, EnvName, ExecutionId, ExecutionRequest, FileSet, LimitPolicy, LimitRequest,
    Principal, Program, ResourceLimits, SandboxPolicy, Subject, TenantId, ToolName, VolumeName,
};

pub const MIB: u64 = 1024 * 1024;

/// Política de tests: abre las capacidades que los tests ejercitan.
pub fn policy() -> SandboxPolicy {
    let defaults = ResourceLimits {
        memory_bytes: 16 * MIB,
        fuel: 10_000_000,
        wall_time: Duration::from_secs(5),
        output_bytes: 64 * 1024,
        disk_bytes: 8 * MIB,
        tool_calls: 8,
    };
    let ceiling = ResourceLimits {
        fuel: u64::MAX / 2,
        wall_time: Duration::from_secs(30),
        ..defaults
    };
    SandboxPolicy::deny_all(LimitPolicy::new(defaults, ceiling).unwrap())
        .allow_env(EnvName::parse("LANG").unwrap())
        .allow_env(EnvName::parse("TZ").unwrap())
        .allow_wall_clock()
        .allow_random()
        .allow_workspace()
        .allow_volume(VolumeName::parse("datasets").unwrap(), Access::ReadOnly)
        .allow_volume(VolumeName::parse("notes").unwrap(), Access::ReadWrite)
        .allow_tool(ToolName::parse("github.search").unwrap())
}

pub fn wasm(wat: &str) -> Arc<[u8]> {
    Arc::from(wat::parse_str(wat).unwrap())
}

/// Trabajo autorizado por [`policy`] para `tenant`, con la petición ajustada por `configure`.
pub fn job_for(tenant: &str, module: Arc<[u8]>, configure: impl FnOnce(&mut ExecutionRequest)) -> Job {
    let mut request = ExecutionRequest {
        principal: Principal {
            tenant: TenantId::parse(tenant).unwrap(),
            subject: Subject::parse("tests").unwrap(),
        },
        correlation: None,
        program: Program::Module(sandbox_infrastructure::digest_of(&module)),
        args: vec!["guest".into()],
        stdin: Vec::new(),
        files: FileSet::new(),
        capabilities: CapabilityRequest::default(),
        limits: LimitRequest::default(),
    };
    configure(&mut request);
    let execution_id = ExecutionId::parse("test").unwrap();
    let authorization = policy().authorize(&request).unwrap();
    Job {
        control: RunControl::new(authorization.limits().output_bytes),
        tools: ToolSession::offline(request.principal.clone(), execution_id.clone()),
        execution_id,
        tenant: request.principal.tenant.clone(),
        digest: sandbox_infrastructure::digest_of(&module),
        module,
        args: request.args.clone(),
        stdin: request.stdin.clone(),
        files: request.files.clone(),
        authorization,
        script: None,
    }
}
