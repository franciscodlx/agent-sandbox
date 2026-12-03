//! Política y petición arbitrarias: toda decisión cumple las invariantes y es determinista.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sandbox_domain::invariants::{Scenario, check_decision};

fuzz_target!(|data: &[u8]| {
    let scenario = Scenario::from_bytes(data);
    let decision = scenario.decide();
    if let Err(broken) = check_decision(&scenario.policy, &scenario.request, &decision) {
        panic!("{broken}\n{scenario:#?}\n→ {decision:#?}");
    }
    assert_eq!(decision, scenario.decide(), "decisión no determinista");
});
