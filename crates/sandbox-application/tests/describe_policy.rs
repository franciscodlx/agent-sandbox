mod support;

use std::sync::Arc;

use sandbox_application::{DescribeError, DescribePolicy};
use sandbox_domain::{EnvName, SandboxPolicy};
use support::{MemoryPolicies, limit_policy, principal};

#[tokio::test]
async fn returns_the_policy_of_the_callers_tenant_only() {
    let lang = EnvName::parse("LANG").unwrap();
    let policies = MemoryPolicies::default().with(
        "acme",
        SandboxPolicy::deny_all(limit_policy()).allow_env(lang.clone()),
    );
    let describe = DescribePolicy::new(Arc::new(policies));

    let policy = describe.describe(&principal("acme")).await.unwrap();
    assert!(policy.env_allowed().contains(&lang));
    assert_eq!(
        describe.describe(&principal("globex")).await.unwrap_err(),
        DescribeError::NoPolicy
    );
}
