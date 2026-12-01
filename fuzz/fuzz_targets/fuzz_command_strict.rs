#![no_main]
use libfuzzer_sys::fuzz_target;
use rsigma_runtime::parse_enrichers_config;

/// Pieces an argv entry is built from. `<ref>` stands for the event
/// reference of the entry's kind.
const ARGV_PIECES: &[&str] = &[
    "cmd",
    "CMD.EXE",
    "C:\\Windows\\System32\\cmd.exe",
    "/usr/bin/cmd.com",
    "${ENV_X}cmd",
    "sh",
    "pwsh",
    "tool",
    "/c",
    "/V:ON",
    "-c",
    " ",
    ":",
    "%",
    "%%",
    "%HOST%",
    "%host:~0,5%",
    "%Host:a=b%",
    "%HOST",
    "HOST%",
    "%HOST:",
    "%${ENV_X}HOST%",
    "%PATH%",
    "%LD_PRELOAD%",
    "%A%",
    "!HOST!",
    "$env:HOST",
    "${ENV_X}",
    "<ref>",
];

const ENV_KEYS: &[&str] = &[
    "HOST",
    "host",
    "Host",
    "A",
    "PATH",
    "path",
    "LD_PRELOAD",
    "NODE_OPTIONS",
    "${ENV_X}",
    "K<ref>",
];

/// The keys above that make a program load code.
const LOADER_KEYS: &[&str] = &["PATH", "LD_PRELOAD", "NODE_OPTIONS"];

const ENV_PIECES: &[&str] = &["v", "-", "%HOST%", "${ENV_X}", "<ref>"];

struct Draw<'a>(std::slice::Iter<'a, u8>);

impl Draw<'_> {
    fn byte(&mut self) -> usize {
        self.0.next().copied().unwrap_or(0) as usize
    }

    fn text(&mut self, pool: &[&str], max_pieces: usize, reference: &str) -> String {
        let pieces = 1 + self.byte() % max_pieces;
        (0..pieces)
            .map(|_| pool[self.byte() % pool.len()].replace("<ref>", reference))
            .collect()
    }
}

fn has_result(text: &str) -> bool {
    text.contains("${detection.") || text.contains("${correlation.")
}

fn expand_env(text: &str) -> String {
    text.replace("${ENV_X}", &std::env::var("ENV_X").unwrap_or_default())
}

fn is_cmd(program: &str) -> bool {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    matches!(base.as_str(), "cmd" | "cmd.exe" | "cmd.com")
}

/// Whether `arg` has `%key%` or `%key:...%`, without regard to case.
fn expands(arg: &str, key: &str) -> bool {
    let arg = arg.to_ascii_lowercase();
    let needle = format!("%{}", key.to_ascii_lowercase());
    arg.match_indices(&needle).any(|(at, _)| {
        let rest = &arg[at + needle.len()..];
        rest.starts_with('%') || rest.strip_prefix(':').is_some_and(|r| r.contains('%'))
    })
}

// A `command` enricher loads exactly when no argv entry has an event
// reference, every env key is literal, no loader variable takes an event
// value, and a `cmd` argv does not expand a variable holding one as `%NAME%`.
fuzz_target!(|data: &[u8]| {
    let mut draw = Draw(data.iter());
    let correlation = draw.byte() % 2 == 1;
    let reference = if correlation {
        "${correlation.group_key}"
    } else {
        "${detection.fields.x}"
    };
    let sizes = draw.byte();
    let argv: Vec<String> = (0..1 + sizes % 6)
        .map(|_| draw.text(ARGV_PIECES, 3, reference))
        .collect();
    let mut env = serde_json::Map::new();
    for _ in 0..(sizes / 6) % 4 {
        let key = ENV_KEYS[draw.byte() % ENV_KEYS.len()].replace("<ref>", reference);
        let value = draw.text(ENV_PIECES, 2, reference);
        env.insert(key, serde_json::Value::String(value));
    }

    let argv_ok = !argv.iter().any(|arg| has_result(arg));
    let keys_ok = !env.keys().any(|key| key.contains("${"));
    let from_event: Vec<&String> = env
        .iter()
        .filter(|(_, value)| value.as_str().is_some_and(has_result))
        .map(|(key, _)| key)
        .collect();
    let loaders_ok = !from_event
        .iter()
        .any(|key| LOADER_KEYS.contains(&key.to_ascii_uppercase().as_str()));
    let cmd_ok = !is_cmd(&expand_env(&argv[0]))
        || !from_event
            .iter()
            .any(|key| argv.iter().any(|arg| expands(&expand_env(arg), key)));
    let expected = argv_ok && keys_ok && loaders_ok && cmd_ok;

    let config = serde_json::json!({
        "enrichers": [{
            "id": "e",
            "kind": if correlation { "correlation" } else { "detection" },
            "type": "command",
            "inject_field": "out",
            "command": argv,
            "env": env,
        }]
    })
    .to_string();
    let loads = parse_enrichers_config(&config);
    assert_eq!(loads.is_ok(), expected, "{config}: {:?}", loads.err());
});
