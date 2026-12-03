//! Pruebas de propiedades de la frontera MCP (ADR 0012): JSON arbitrario en `run`.
//!
//! Cualquier argumento que llegue del agente se deserializa o se rechaza, se traduce a una
//! petición de dominio o se rechaza con todos los motivos, y la política decide cumpliendo
//! sus invariantes. Nunca hay pánico y nada del agente se cuela sin pasar por los tipos
//! validados.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use proptest::prelude::*;
use sandbox_domain::invariants::check_decision;
use sandbox_domain::{
    Access, EnvName, LimitPolicy, Principal, Program, ResourceLimits, RuntimeName, SandboxPolicy, Subject,
    TenantId, ToolName, VolumeName,
};
use sandbox_server::mcp::dto::RunInput;
use sandbox_server::mcp::identity::Caller;
use serde_json::{Map, Value, json};

fn one_of(values: &[&'static str]) -> impl Strategy<Value = Value> + use<> {
    prop::sample::select(values.to_vec()).prop_map(Value::from)
}

fn tricky_text() -> impl Strategy<Value = Value> {
    prop_oneof![
        one_of(&[
            "/data",
            "/work",
            "/runtime",
            "/runtime/lib",
            "/a/../b",
            "a.txt",
            "dir/b",
            "../x",
            "",
            "/"
        ]),
        any::<String>().prop_map(Value::from),
        Just(Value::from("x\0y")),
    ]
}

/// Un valor de un tipo equivocado de vez en cuando: el deserializador debe rechazarlo.
fn or_wrong_type(strategy: impl Strategy<Value = Value>) -> impl Strategy<Value = Value> {
    prop_oneof![8 => strategy, 1 => Just(json!(42)), 1 => Just(json!(null)), 1 => Just(json!(["x"]))]
}

fn limits() -> impl Strategy<Value = Value> {
    let number = prop_oneof![
        Just(json!(0)),
        Just(json!(1)),
        Just(json!(64)),
        Just(json!(u64::MAX)),
        Just(json!(-1)),
        Just(json!(1.5))
    ];
    prop::collection::btree_map(
        one_of(&[
            "memory_mib",
            "fuel",
            "wall_ms",
            "output_kib",
            "disk_mib",
            "tool_calls",
            "cpu",
        ])
        .prop_map(|v| v.as_str().unwrap().to_owned()),
        number,
        0..4,
    )
    .prop_map(|map| Value::Object(map.into_iter().collect()))
}

fn capabilities() -> impl Strategy<Value = Value> {
    let mount = (
        one_of(&["data", "logs", "Data", ""]),
        tricky_text(),
        one_of(&["ro", "rw", "rwx"]),
    )
        .prop_map(|(volume, path, access)| json!({"volume": volume, "path": path, "access": access}));
    (
        prop::option::of(tricky_text()),
        prop::collection::vec(mount, 0..3),
        prop::collection::btree_map(
            one_of(&["LANG", "TZ", "1BAD", "PATH"]).prop_map(|v| v.as_str().unwrap().to_owned()),
            tricky_text(),
            0..3,
        ),
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(
            one_of(&["finance.get_invoice", "crm.search", "bad tool", ""]),
            0..3,
        ),
    )
        .prop_map(|(workspace, mounts, env, wall_clock, random, tools)| {
            let mut caps = Map::new();
            if let Some(workspace) = workspace {
                caps.insert("workspace".into(), workspace);
            }
            caps.insert("mounts".into(), Value::Array(mounts));
            caps.insert("env".into(), Value::Object(env.into_iter().collect()));
            caps.insert("wall_clock".into(), Value::Bool(wall_clock));
            caps.insert("random".into(), Value::Bool(random));
            caps.insert("tools".into(), Value::Array(tools));
            Value::Object(caps)
        })
}

fn run_input() -> impl Strategy<Value = Value> {
    let module = one_of(&[
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sha256:xyz",
    ]);
    let script = (one_of(&["python", "javascript", "Python", ""]), tricky_text())
        .prop_map(|(runtime, source)| json!({"runtime": runtime, "source": source}));
    let file = (tricky_text(), tricky_text(), one_of(&["utf8", "base64"])).prop_map(
        |(path, content, encoding)| json!({"path": path, "content": content, "encoding": encoding}),
    );
    (
        prop::option::of(module),
        prop::option::of(script),
        prop::option::of(or_wrong_type(
            prop::collection::vec(tricky_text(), 0..4).prop_map(Value::Array),
        )),
        prop::option::of(or_wrong_type(tricky_text())),
        prop::option::of(one_of(&["utf8", "base64", "hex"])),
        prop::collection::vec(file, 0..3),
        prop::option::of(or_wrong_type(capabilities())),
        prop::option::of(limits()),
        any::<bool>(),
    )
        .prop_map(
            |(module, script, args, stdin, encoding, files, capabilities, limits, unknown)| {
                let mut input = Map::new();
                let fields = [
                    ("module", module),
                    ("script", script),
                    ("args", args),
                    ("stdin", stdin),
                    ("stdin_encoding", encoding),
                    ("files", Some(Value::Array(files))),
                    ("capabilities", capabilities),
                    ("limits", limits),
                    ("shell", unknown.then(|| json!("bash"))),
                ];
                for (name, value) in fields {
                    if let Some(value) = value {
                        input.insert(name.into(), value);
                    }
                }
                Value::Object(input)
            },
        )
}

/// Permite parte de lo que el generador pide, para que haya concesiones y rechazos.
fn policy() -> SandboxPolicy {
    let defaults = ResourceLimits {
        memory_bytes: 16 << 20,
        fuel: 1_000_000,
        wall_time: Duration::from_secs(1),
        output_bytes: 64 << 10,
        disk_bytes: 1 << 20,
        tool_calls: 4,
    };
    let ceiling = ResourceLimits {
        memory_bytes: 64 << 20,
        ..defaults
    };
    SandboxPolicy::deny_all(LimitPolicy::new(defaults, ceiling).unwrap())
        .allow_volume(VolumeName::parse("data").unwrap(), Access::ReadOnly)
        .allow_workspace()
        .allow_env(EnvName::parse("LANG").unwrap())
        .allow_random()
        .allow_tool(ToolName::parse("finance.get_invoice").unwrap())
        .allow_runtime(RuntimeName::parse("python").unwrap())
}

fn caller() -> Caller {
    Caller {
        principal: Principal {
            tenant: TenantId::parse("acme").unwrap(),
            subject: Subject::parse("agent").unwrap(),
        },
        correlation: None,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn any_run_arguments_are_rejected_or_decided_safely(raw in run_input()) {
        let Ok(input) = serde_json::from_value::<RunInput>(raw.clone()) else {
            return Ok(());
        };
        prop_assert!(raw.get("shell").is_none(), "campo desconocido aceptado");
        let user_args = input.args.clone();
        match input.into_request(caller()) {
            Err(errors) => prop_assert!(!errors.is_empty(), "rechazo sin motivos"),
            Ok(request) => {
                // argv[0] lo fija el sandbox para módulos; el agente solo aporta el resto.
                match &request.program {
                    Program::Module(_) => {
                        prop_assert_eq!(request.args.first().map(String::as_str), Some("module.wasm"));
                        prop_assert_eq!(&request.args[1..], user_args.as_slice());
                    }
                    Program::Script(_) => prop_assert_eq!(&request.args, &user_args),
                }
                let policy = policy();
                let decision = policy.authorize(&request);
                prop_assert_eq!(check_decision(&policy, &request, &decision), Ok(()));
            }
        }
    }
}

#[test]
fn the_generator_reaches_the_policy() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::deterministic();
    let strategy = run_input();
    let (mut granted, mut denied) = (0, 0);
    for _ in 0..4_000 {
        let raw = strategy.new_tree(&mut runner).unwrap().current();
        let Ok(input) = serde_json::from_value::<RunInput>(raw) else {
            continue;
        };
        if let Ok(request) = input.into_request(caller()) {
            if policy().authorize(&request).is_ok() {
                granted += 1;
            } else {
                denied += 1;
            }
        }
    }
    assert!(
        granted > 0 && denied > 0,
        "concedidas {granted}, denegadas {denied}"
    );
}
