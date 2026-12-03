mod support;

use std::sync::Arc;

use sandbox_application::{DescribeError, DescribePolicy};
use sandbox_domain::{EnvName, RuntimeName, SandboxPolicy};
use support::{FakeRuntimes, MemoryPolicies, limit_policy, principal};

#[tokio::test]
async fn returns_the_policy_of_the_callers_tenant_only() {
    let lang = EnvName::parse("LANG").unwrap();
    let policies = MemoryPolicies::default().with(
        "acme",
        SandboxPolicy::deny_all(limit_policy()).allow_env(lang.clone()),
    );
    let describe = DescribePolicy::new(Arc::new(policies), Arc::new(FakeRuntimes));

    let view = describe.describe(&principal("acme")).await.unwrap();
    assert!(view.policy.env_allowed().contains(&lang));
    assert!(
        view.runtimes.is_empty(),
        "python está instalado pero no permitido"
    );
    assert_eq!(
        describe.describe(&principal("globex")).await.unwrap_err(),
        DescribeError::NoPolicy
    );
}

#[tokio::test]
async fn lists_only_runtimes_that_are_both_allowed_and_installed() {
    let policy = SandboxPolicy::deny_all(limit_policy())
        .allow_runtime(RuntimeName::parse("python").unwrap())
        .allow_runtime(RuntimeName::parse("ruby").unwrap());
    let describe = DescribePolicy::new(
        Arc::new(MemoryPolicies::default().with("acme", policy)),
        Arc::new(FakeRuntimes),
    );

    let view = describe.describe(&principal("acme")).await.unwrap();
    let names: Vec<_> = view
        .runtimes
        .iter()
        .map(|r| (r.name.as_str(), r.version.as_str()))
        .collect();
    assert_eq!(names, [("python", "3.15.2")], "ruby no está instalado");
}
