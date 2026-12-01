#![no_main]
use libfuzzer_sys::fuzz_target;
use rsigma_runtime::{command_argv_expand_env, command_argv_render, command_argv_roles};

// The input is a shell, csh, or perl argv, one element per line. Each real
// program that may answer to the name reads the argv the way its own
// argument loop does, with its environment references expanded as the
// enricher expands them before it runs the program; every argument holding
// a `${detection.*}` reference that one of them runs, or reads as an option
// or an option's value, must not be data or an option value to the
// analyzer. A reading returns `None` when the program would refuse the argv
// or the argv leaves the model, so it never flags an argv the program does
// not run.

/// The roles a reference may take.
fn allows_reference(role: &str) -> bool {
    matches!(role, "data" | "option-value")
}

#[derive(Clone, Copy, PartialEq)]
enum LonePlus {
    Skipped,
    Ends,
    Operand,
}

#[derive(Clone, Copy)]
enum Long {
    Flag,
    Value,
}

struct Shell {
    name: &'static str,
    /// Value letters take the arguments after their group, in order.
    next_arg: bool,
    values: &'static str,
    flags: &'static str,
    lone_plus: LonePlus,
    plus_s_reads_stdin: bool,
    plus_c_runs_command: bool,
    /// `-o` ending its group does not take a next argument starting with
    /// `-` or `+`.
    value_skips_options: bool,
    /// Long options must come before the short ones.
    long_first: bool,
    long: fn(&str) -> Option<Long>,
}

const COMMON_FLAGS: &str = "aCefnuvx";

const BASH: Shell = Shell {
    name: "bash",
    next_arg: true,
    values: "oO",
    flags: "abefhkmnptuvxBCEHPTilrD",
    lone_plus: LonePlus::Skipped,
    plus_s_reads_stdin: true,
    plus_c_runs_command: true,
    value_skips_options: false,
    long_first: true,
    long: |name| match name {
        "rcfile" | "init-file" => Some(Long::Value),
        "norc" | "noprofile" | "posix" | "login" | "restricted" | "verbose" | "noediting" => {
            Some(Long::Flag)
        }
        _ => None,
    },
};

const DASH: Shell = Shell {
    name: "dash",
    next_arg: true,
    values: "o",
    flags: COMMON_FLAGS,
    lone_plus: LonePlus::Skipped,
    plus_s_reads_stdin: false,
    plus_c_runs_command: true,
    value_skips_options: false,
    long_first: false,
    long: |_| None,
};

const BUSYBOX_ASH: Shell = Shell {
    name: "busybox ash",
    plus_s_reads_stdin: true,
    long: |name| (!name.contains('=')).then_some(Long::Flag),
    ..DASH
};

const ZSH: Shell = Shell {
    name: "zsh",
    next_arg: false,
    values: "o",
    flags: "aCefnuvxO",
    lone_plus: LonePlus::Ends,
    plus_s_reads_stdin: false,
    plus_c_runs_command: true,
    value_skips_options: false,
    long_first: false,
    long: |name| match name {
        "emulate" => Some(Long::Value),
        "errexit" | "login" | "xtrace" | "nounset" | "noglob" => Some(Long::Flag),
        _ => None,
    },
};

const YASH: Shell = Shell {
    name: "yash",
    lone_plus: LonePlus::Operand,
    flags: COMMON_FLAGS,
    plus_c_runs_command: false,
    long: |name| match name {
        "rcfile" | "profile" => Some(Long::Value),
        "norc" | "noprofile" => Some(Long::Flag),
        _ => None,
    },
    ..ZSH
};

const KSH93: Shell = Shell {
    name: "ksh93",
    flags: COMMON_FLAGS,
    value_skips_options: true,
    long: |name| match name {
        "norc" | "login" | "posix" | "privileged" | "errexit" => Some(Long::Flag),
        _ => None,
    },
    ..ZSH
};

const MKSH: Shell = Shell {
    name: "mksh",
    flags: COMMON_FLAGS,
    plus_c_runs_command: false,
    value_skips_options: true,
    long: |_| None,
    ..ZSH
};

const LOKSH: Shell = Shell {
    name: "loksh",
    value_skips_options: false,
    ..MKSH
};

/// Whether `value` is one a shell accepts for `letter`: an event value can
/// be any name.
fn valid_value(letter: char, value: &str) -> bool {
    value.contains("${")
        || match letter {
            'o' => matches!(
                value,
                "errexit" | "nounset" | "xtrace" | "noglob" | "verbose" | "allexport" | "noclobber"
            ),
            'O' => matches!(value, "extglob" | "nullglob" | "dotglob"),
            _ => false,
        }
}

/// Which arguments `sh` reads as its own or runs.
fn shell_reading(sh: &Shell, argv: &[String], refs: &[bool]) -> Option<Vec<bool>> {
    let n = argv.len();
    let mut own = vec![false; n];
    let (mut command, mut stdin, mut short_seen) = (false, false, false);
    let mut i = 1;
    while i < n {
        let arg = argv[i].as_str();
        if refs[i] {
            break;
        }
        if arg == "--" || arg == "-" {
            own[i] = true;
            i += 1;
            break;
        }
        if arg == "+" {
            match sh.lone_plus {
                LonePlus::Skipped => {
                    own[i] = true;
                    i += 1;
                    continue;
                }
                LonePlus::Ends => {
                    own[i] = true;
                    i += 1;
                    break;
                }
                LonePlus::Operand => break,
            }
        }
        if let Some(name) = arg.strip_prefix("--") {
            if short_seen && sh.long_first {
                return None;
            }
            own[i] = true;
            i += 1;
            if let Long::Value = (sh.long)(name)? {
                if i >= n {
                    return None;
                }
                own[i] = true;
                i += 1;
            }
            continue;
        }
        let Some(&sign) = arg.as_bytes().first() else {
            break;
        };
        if sign != b'-' && sign != b'+' {
            break;
        }
        short_seen = true;
        own[i] = true;
        let letters = &arg[1..];
        let mut pending = Vec::new();
        for (at, letter) in letters.char_indices() {
            match letter {
                'c' => command |= sign == b'-' || sh.plus_c_runs_command,
                's' => stdin = sign == b'-' || sh.plus_s_reads_stdin,
                letter if sh.values.contains(letter) => {
                    let rest = &letters[at + 1..];
                    if !sh.next_arg && !rest.is_empty() {
                        if !valid_value(letter, rest) {
                            return None;
                        }
                        break;
                    }
                    pending.push(letter);
                }
                letter if sh.flags.contains(letter) => {}
                _ => return None,
            }
        }
        i += 1;
        for letter in pending {
            if sh.value_skips_options
                && argv.get(i).is_some_and(|next| next.starts_with(['-', '+']))
            {
                continue;
            }
            if i >= n || !(refs[i] || valid_value(letter, &argv[i])) {
                return None;
            }
            own[i] = true;
            i += 1;
        }
    }
    if sh.name == "yash" && command && stdin {
        return None;
    }
    if command {
        if i >= n {
            return None;
        }
        own[i] = true;
    } else if !stdin && i < n {
        own[i] = true;
    }
    Some(own)
}

/// Which arguments `tcsh`, or BSD `csh` with `bsd`, reads as its own or
/// runs: each `-c` takes the next argument, and BSD `csh` ignores letters
/// it does not know.
fn csh_reading(bsd: bool, argv: &[String], refs: &[bool]) -> Option<Vec<bool>> {
    let n = argv.len();
    let mut own = vec![false; n];
    let (mut command, mut batch, mut no_script) = (false, false, false);
    let mut i = 1;
    while i < n && !batch {
        let arg = argv[i].as_str();
        if refs[i] || !arg.starts_with('-') || arg.len() < 2 {
            break;
        }
        if !bsd && arg.starts_with("--") {
            return None;
        }
        own[i] = true;
        let mut last = i;
        for letter in arg[1..].chars() {
            match letter {
                'c' => {
                    last += 1;
                    if last >= n {
                        return None;
                    }
                    own[last] = true;
                    command = true;
                }
                'b' => batch = true,
                's' | 'i' | 't' => no_script = true,
                'd' | 'e' | 'f' | 'F' | 'm' | 'n' | 'q' | 'v' | 'V' | 'x' | 'X' => {}
                _ if bsd => {}
                _ => return None,
            }
        }
        i = last + 1;
    }
    if !command && !no_script && i < n {
        own[i] = true;
    }
    Some(own)
}

/// Which arguments `perl` reads as its own or runs, following its switch
/// loop: `-e` takes the rest of its argument or the next one, `-l` and `-0`
/// take attached digits and let the group go on, and the first operand
/// ends the switches.
fn perl_reading(argv: &[String], refs: &[bool]) -> Option<Vec<bool>> {
    let n = argv.len();
    let mut own = vec![false; n];
    let mut code_given = false;
    let mut i = 1;
    'args: while i < n {
        let arg = argv[i].as_bytes();
        if refs[i] || arg.first() != Some(&b'-') || arg.len() < 2 {
            break;
        }
        own[i] = true;
        let mut at = 1;
        while at < arg.len() {
            let switch = arg[at];
            at += 1;
            match switch {
                b'e' | b'E' => {
                    code_given = true;
                    if at == arg.len() {
                        i += 1;
                        if i >= n {
                            return None;
                        }
                        own[i] = true;
                    }
                    break;
                }
                b'I' | b'M' | b'm' => {
                    if at == arg.len() {
                        i += 1;
                        if i >= n {
                            return None;
                        }
                        own[i] = true;
                    }
                    break;
                }
                b'l' => {
                    if arg.get(at).is_some_and(u8::is_ascii_digit) {
                        let most = if arg[at] == b'0' { 4 } else { 3 };
                        let digits = arg[at..]
                            .iter()
                            .take(most)
                            .take_while(|b| (b'0'..=b'7').contains(b))
                            .count();
                        at += digits;
                    }
                }
                b'0' => {
                    if arg.get(at) == Some(&b'x') {
                        break;
                    }
                    let digits = arg[at - 1..]
                        .iter()
                        .take(4)
                        .take_while(|b| (b'0'..=b'7').contains(b))
                        .count();
                    at += digits - 1;
                }
                b'i' | b'x' | b'F' => {
                    if arg[at..].contains(&b' ') {
                        return None;
                    }
                    break;
                }
                b'-' if at == arg.len() => {
                    i += 1;
                    break 'args;
                }
                b'a' | b'c' | b'n' | b'p' | b's' | b'S' | b'u' | b'U' | b'w' | b'W' | b'X' => {}
                _ => return None,
            }
        }
        i += 1;
    }
    if !code_given && i < n {
        own[i] = true;
    }
    Some(own)
}

enum Reading {
    Shell(&'static Shell),
    Csh { bsd: bool },
    Perl,
}

impl Reading {
    fn name(&self) -> &'static str {
        match self {
            Reading::Shell(sh) => sh.name,
            Reading::Csh { bsd: true } => "bsd-csh",
            Reading::Csh { bsd: false } => "tcsh",
            Reading::Perl => "perl",
        }
    }

    fn read(&self, argv: &[String], refs: &[bool]) -> Option<Vec<bool>> {
        match self {
            Reading::Shell(sh) => shell_reading(sh, argv, refs),
            Reading::Csh { bsd } => csh_reading(*bsd, argv, refs),
            Reading::Perl => perl_reading(argv, refs),
        }
    }
}

const SH_READINGS: &[Reading] = &[
    Reading::Shell(&BASH),
    Reading::Shell(&DASH),
    Reading::Shell(&BUSYBOX_ASH),
    Reading::Shell(&ZSH),
    Reading::Shell(&YASH),
    Reading::Shell(&KSH93),
    Reading::Shell(&MKSH),
    Reading::Shell(&LOKSH),
];

fn readings(program: &str) -> &'static [Reading] {
    match program {
        "sh" => SH_READINGS,
        "bash" | "rbash" => &[Reading::Shell(&BASH)],
        "dash" => &[Reading::Shell(&DASH)],
        "ash" => &[Reading::Shell(&BUSYBOX_ASH)],
        "zsh" => &[Reading::Shell(&ZSH)],
        "yash" => &[Reading::Shell(&YASH)],
        "ksh" => &[
            Reading::Shell(&KSH93),
            Reading::Shell(&MKSH),
            Reading::Shell(&LOKSH),
        ],
        "ksh93" => &[Reading::Shell(&KSH93)],
        "mksh" => &[Reading::Shell(&MKSH)],
        "csh" => &[Reading::Csh { bsd: true }, Reading::Csh { bsd: false }],
        "tcsh" => &[Reading::Csh { bsd: false }],
        "perl" => &[Reading::Perl],
        _ => &[],
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let argv: Vec<String> = text.split('\n').take(12).map(str::to_string).collect();
    if argv.iter().any(|arg| arg.len() > 64) {
        return;
    }
    let received = command_argv_expand_env(&argv);
    let readings = readings(&received[0]);
    if readings.is_empty() {
        return;
    }
    let (rendered, _) = command_argv_render(&argv, "\u{0}");
    let refs: Vec<bool> = argv
        .iter()
        .zip(&rendered)
        .map(|(arg, out)| arg != out)
        .collect();
    if !refs[1..].iter().any(|r| *r) {
        return;
    }
    let (roles, _) = command_argv_roles(&argv);
    for reading in readings {
        let Some(own) = reading.read(&received, &refs) else {
            continue;
        };
        for i in 1..argv.len() {
            assert!(
                !(refs[i] && own[i] && allows_reference(roles[i])),
                "{} reads command[{i}] as its own or as code, but it is {} in {argv:?}",
                reading.name(),
                roles[i]
            );
        }
    }
});
