#![no_main]
use libfuzzer_sys::fuzz_target;
use rsigma_runtime::{command_argv_render, command_argv_roles, parse_enrichers_config};

/// Values an event could put where a reference renders.
const HOSTILE: &[&str] = &[
    "-c",
    "-e",
    "-pe",
    "--eval=x",
    "--command=x",
    "--",
    "-",
    "+o",
    "sh",
    "eval",
    "run",
    "x=1",
    "LD_PRELOAD=x",
    "/c",
    "-Command",
    "$(id)",
];

fn allows_reference(role: &str) -> bool {
    matches!(role, "data" | "option-value")
}

// The input is a `command` enricher argv, one element per line. A config
// whose argv loads must keep every `${detection.*}` or `${correlation.*}`
// reference where the program that receives it takes data, and an event
// value the leading-dash check lets through must not change how any
// argument is read.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let argv: Vec<String> = text.split('\n').take(24).map(str::to_string).collect();
    if argv.iter().any(|arg| arg.len() > 256) {
        return;
    }
    let config = serde_json::json!({
        "enrichers": [{
            "id": "e",
            "kind": "detection",
            "type": "command",
            "inject_field": "out",
            "command": argv,
        }]
    });
    let loads = parse_enrichers_config(&config.to_string()).is_ok();
    let (roles, start) = command_argv_roles(&argv);
    assert_eq!(roles.len(), argv.len());
    assert!(start <= argv.len());
    if !loads {
        return;
    }
    let refs: Vec<bool> = argv
        .iter()
        .map(|arg| command_argv_render(std::slice::from_ref(arg), "\u{0}").0[0] != *arg)
        .collect();
    for (i, has_ref) in refs.iter().enumerate() {
        if *has_ref {
            assert!(
                allows_reference(roles[i]),
                "command[{i}] holds a reference as {} in {argv:?}",
                roles[i]
            );
        }
    }
    if !refs.iter().any(|r| *r) {
        return;
    }
    for value in HOSTILE {
        let (rendered, refused) = command_argv_render(&argv, value);
        if refused {
            continue;
        }
        let (after, after_start) = command_argv_roles(&rendered);
        for (i, has_ref) in refs.iter().enumerate() {
            if *has_ref {
                assert!(
                    allows_reference(after[i]),
                    "rendering {value:?} turns command[{i}] into {} in {argv:?}",
                    after[i]
                );
            } else {
                assert_eq!(
                    after[i], roles[i],
                    "rendering {value:?} changes command[{i}] in {argv:?}"
                );
            }
        }
        assert_eq!(after_start, start, "rendering {value:?} in {argv:?}");
    }
});
