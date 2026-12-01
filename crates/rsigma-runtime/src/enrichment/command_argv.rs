//! Static checks on a `command` enricher's argv.
//!
//! The enricher runs its argv directly, with no shell, so every rendered
//! element is one argument. That keeps an event value from splitting into
//! several arguments, but not from becoming code when the program treats an
//! argument as a program of its own: the script after `sh -c`, the command
//! line after `cmd /c`, the code after `python -c`, an `awk` or `jq`
//! program, or the command a wrapper such as `env` or `timeout` runs.
//!
//! [`analyze`] reads argv the way each shell, interpreter, and wrapper listed
//! here reads its own arguments, follows wrappers into the command they run,
//! and gives every argument a [`Role`]. A `${detection.*}` or
//! `${correlation.*}` reference may only appear where the program that
//! receives it takes data. For a program listed here, an argument the parser
//! cannot classify (an option it does not know, a sub-command it does not
//! model) is a place a reference cannot go, so the check fails closed.
//! Programs not listed here take every argument as data.

use std::collections::HashMap;

use super::template::{TemplateRef, template_refs};

/// How the program that reads an argument uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// The program to run.
    Program,
    /// An option, option value, or operand the program uses itself: a
    /// wrapper's user or timeout, an interpreter's settings.
    Own,
    /// Code, a script, or a module the program runs or loads.
    Code,
    /// An environment assignment that can make a program load code, or
    /// whose variable name comes from a reference.
    LoaderVariable,
    /// A value the program passes on as data.
    Data,
    /// The value of an option, which the program takes verbatim even when
    /// it starts with `-`.
    OptionValue,
    /// The parser cannot tell how the program reads it.
    Unknown,
}

impl Role {
    fn allows_reference(self) -> bool {
        matches!(self, Role::Data | Role::OptionValue)
    }
}

/// The [`Role`] of every argument of one argv.
#[derive(Debug, Clone)]
pub(crate) struct ArgvAnalysis {
    roles: Vec<Role>,
    /// The index of the program that reads each argument.
    owners: Vec<usize>,
    /// Whether the program at each index reads a `+` argument as an option.
    plus_options: Vec<bool>,
    /// Whether each argument is the separate value of the option before it.
    option_values: Vec<bool>,
    /// Where the `NAME=VALUE` text starts in each argument, past an option
    /// it is attached to (`--env=NAME=VALUE`).
    assignment_starts: Vec<usize>,
    args_start: usize,
}

impl ArgvAnalysis {
    /// The role of `argv[index]`.
    pub(crate) fn role(&self, index: usize) -> Role {
        self.roles.get(index).copied().unwrap_or(Role::Unknown)
    }

    /// Where the argument list of the program that receives the data
    /// starts: after the wrappers, after an interpreter's options and code.
    /// A `--` counts as the end of that program's options only at or after
    /// this index.
    pub(crate) fn args_start(&self) -> usize {
        self.args_start
    }

    /// Whether `argv[index]` is an option's value, so a `--` there does not
    /// end the options.
    fn is_option_value(&self, index: usize) -> bool {
        self.option_values.get(index).copied().unwrap_or(false)
    }

    fn mark_option_value(&mut self, index: usize) {
        if let Some(slot) = self.option_values.get_mut(index) {
            *slot = true;
        }
    }

    /// Whether the program that reads `argv[index]` takes `+` options.
    fn reads_plus_options(&self, index: usize) -> bool {
        self.owners
            .get(index)
            .and_then(|owner| self.plus_options.get(*owner))
            .copied()
            .unwrap_or(false)
    }

    fn set(&mut self, index: usize, role: Role, owner: usize) {
        if let Some(slot) = self.roles.get_mut(index) {
            *slot = role;
            self.owners[index] = owner;
        }
    }

    fn rest(&mut self, from: usize, role: Role, owner: usize) {
        for index in from..self.roles.len() {
            self.set(index, role, owner);
        }
    }

    /// The `NAME=VALUE` text of `argv[index]`.
    fn assignment<'s>(&self, index: usize, arg: &'s str) -> &'s str {
        let start = self.assignment_starts.get(index).copied().unwrap_or(0);
        arg.get(start..).unwrap_or(arg)
    }

    /// Keep, for every argument from `from` on, the stricter role of this
    /// reading and `other`: one a reference cannot use over one it can, and
    /// data over an option value, which the leading-dash check skips.
    fn merge(&mut self, other: &ArgvAnalysis, from: usize) {
        for index in from..self.roles.len() {
            let theirs = other.roles[index];
            if self.roles[index].allows_reference()
                && (!theirs.allows_reference() || theirs == Role::Data)
            {
                self.roles[index] = theirs;
                self.owners[index] = other.owners[index];
            }
        }
        for (mine, theirs) in self.option_values.iter_mut().zip(&other.option_values) {
            *mine |= theirs;
        }
        for (mine, theirs) in self.plus_options.iter_mut().zip(&other.plus_options) {
            *mine |= theirs;
        }
    }
}

/// Why `argv` would let a rendered event value become a program or code,
/// or `None` when it does not.
pub(crate) fn command_argv_problem(
    argv: &[String],
    env: &HashMap<String, String>,
) -> Option<String> {
    argv_problem(argv, env, &analyze(argv))
}

/// Like [`command_argv_problem`], for an argv already analyzed.
pub(crate) fn argv_problem(
    argv: &[String],
    env: &HashMap<String, String>,
    analysis: &ArgvAnalysis,
) -> Option<String> {
    const REF: &str = "${detection.*} or ${correlation.*}";
    let program_at = |index: usize| program_name(&resolve_env(&argv[analysis.owners[index]]));
    for (index, arg) in argv.iter().enumerate() {
        if !has_result_ref(arg) {
            continue;
        }
        let role = analysis.role(index);
        if role.allows_reference() {
            continue;
        }
        let program = program_at(index);
        return Some(match role {
            Role::Program => {
                format!("command[{index}] is the program to run and cannot use a {REF} reference")
            }
            Role::Code => format!(
                "command[{index}] is code that {program} runs, so it cannot use a {REF} reference; pass the value as a separate argument or an environment variable the code reads"
            ),
            Role::Own => format!(
                "command[{index}] is an option or operand that {program} reads itself, so it cannot use a {REF} reference; pass the value to the program {program} runs instead"
            ),
            Role::LoaderVariable => match analysis.assignment(index, arg).split_once('=') {
                Some(("", _)) => format!(
                    "command[{index}] sets an environment variable with an empty name, so its value cannot use a {REF} reference"
                ),
                Some((name, _)) if !has_result_ref(name) => format!(
                    "command[{index}] sets {name}, which can make a program load code, so its value cannot use a {REF} reference; pass the value in another variable"
                ),
                _ => format!(
                    "command[{index}] takes the name of an environment variable from a {REF} reference"
                ),
            },
            _ => format!(
                "rsigma cannot tell how {program} reads command[{index}], so it cannot use a {REF} reference; make the value a plain argument of the program that uses it, for example through a script that takes it as an argument"
            ),
        });
    }

    let mut names: Vec<(&String, &String)> = env.iter().collect();
    names.sort();
    if let Some((name, _)) = names
        .iter()
        .find(|(name, value)| has_result_ref(value) && loads_code(name))
    {
        return Some(format!(
            "env {name} uses a {REF} reference, and {name} can make a program load code; pass the value in another variable"
        ));
    }

    for (index, role) in analysis.roles.iter().enumerate() {
        if *role != Role::Program || program_at(index) != "cmd" {
            continue;
        }
        let line: String = argv
            .iter()
            .enumerate()
            .filter(|(i, _)| analysis.owners[*i] == index && analysis.roles[*i] == Role::Code)
            .map(|(_, arg)| arg.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        if let Some((name, _)) = names.iter().find(|(name, value)| {
            has_result_ref(value) && line.contains(&format!("%{}%", name.to_ascii_lowercase()))
        }) {
            return Some(format!(
                "cmd expands %{name}% before it parses the command line, and {name} uses a {REF} reference; use delayed expansion (!{name}! with /V:ON) or pass the value as an argument"
            ));
        }
    }
    None
}

/// Classify every argument of `argv`.
pub(crate) fn analyze(argv: &[String]) -> ArgvAnalysis {
    let args: Vec<String> = argv.iter().map(|a| resolve_env(a)).collect();
    let n = args.len();
    let mut analysis = ArgvAnalysis {
        roles: vec![Role::Unknown; n],
        owners: vec![0; n],
        plus_options: vec![false; n],
        option_values: vec![false; n],
        assignment_starts: vec![0; n],
        args_start: n,
    };
    let mut at = 0;
    while at < n {
        analysis.set(at, Role::Program, at);
        match parse_program(&args, at, &mut analysis) {
            // A command starting with `-` means the wrapper's options were
            // not read the way the wrapper reads them.
            Next::Wrap(next) if args.get(next).is_some_and(|arg| arg.starts_with('-')) => {
                analysis.rest(next, Role::Unknown, at);
                break;
            }
            Next::Wrap(next) => at = next,
            Next::Done(start) => {
                // An option that takes a value can end the argv, pointing
                // past it.
                analysis.args_start = start.min(n);
                break;
            }
        }
    }
    analysis
}

/// What follows a program's own arguments.
enum Next {
    /// The program receives the data; its argument list starts here.
    Done(usize),
    /// The program is a wrapper that runs the command starting here.
    Wrap(usize),
}

fn parse_program(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let program = program_name(&args[at]);
    let p = program.as_str();
    match p {
        "bash" | "rbash" | "dash" => parse_shell(args, at, a, &[&SH]),
        "ash" => parse_shell(args, at, a, &[&SH, &BUSYBOX_SH]),
        "zsh" | "yash" => parse_shell(args, at, a, &[&ZSH]),
        "ksh" | "ksh93" | "mksh" | "pdksh" | "lksh" => {
            parse_shell(args, at, a, &[&KSH, &KSH_ATTACHED])
        }
        "sh" => parse_shell(args, at, a, &[&SH, &BUSYBOX_SH, &ZSH, &KSH, &KSH_ATTACHED]),
        "fish" => parse_interpreter(args, at, a, &FISH),
        "csh" | "tcsh" => parse_csh(args, at, a),
        "cmd" => parse_cmd(args, at, a),
        "powershell" | "powershell_ise" => parse_powershell(args, at, a, false),
        "pwsh" => parse_powershell(args, at, a, true),
        "py" | "pythonw" => parse_interpreter(args, at, a, &PYTHON),
        p if versioned(p, "python") || versioned(p, "pypy") => {
            parse_interpreter(args, at, a, &PYTHON)
        }
        p if versioned(p, "perl") => parse_interpreter(args, at, a, &PERL),
        p if versioned(p, "ruby") => parse_interpreter(args, at, a, &RUBY),
        "luajit" => parse_interpreter(args, at, a, &LUA),
        p if versioned(p, "lua") => parse_interpreter(args, at, a, &LUA),
        p if versioned(p, "php") => parse_interpreter(args, at, a, &PHP),
        "osascript" => parse_interpreter(args, at, a, &OSASCRIPT),
        "rscript" => parse_interpreter(args, at, a, &RSCRIPT),
        "node" | "nodejs" => parse_interpreter(args, at, a, &NODE),
        "bun" => parse_bun(args, at, a),
        "deno" => parse_deno(args, at, a),
        p if versioned(p, "tclsh") => parse_tcl(args, at, a, TCLSH_OPTIONS),
        p if versioned(p, "wish") => parse_tcl(args, at, a, WISH_OPTIONS),
        "expect" => parse_interpreter(args, at, a, &EXPECT),
        "awk" | "gawk" | "mawk" | "nawk" | "original-awk" | "bwk" => parse_awk(args, at, a),
        "sed" | "gsed" => parse_sed(args, at, a),
        "jq" | "jaq" | "gojq" => parse_jq(args, at, a),
        "yq" => parse_yq(args, at, a),
        "env" => parse_wrapper(args, at, a, &ENV),
        "nice" => parse_wrapper(args, at, a, &NICE),
        "nohup" => parse_wrapper(args, at, a, &NOHUP),
        "setsid" => parse_wrapper(args, at, a, &SETSID),
        "unbuffer" => parse_wrapper(args, at, a, &UNBUFFER),
        "caffeinate" => parse_wrapper(args, at, a, &CAFFEINATE),
        "timeout" | "gtimeout" => parse_wrapper(args, at, a, &TIMEOUT),
        "stdbuf" => parse_wrapper(args, at, a, &STDBUF),
        "time" => parse_wrapper(args, at, a, &TIME),
        "ionice" => parse_wrapper(args, at, a, &IONICE),
        "chrt" => parse_wrapper(args, at, a, &CHRT),
        "taskset" => parse_wrapper(args, at, a, &TASKSET),
        "chroot" => parse_wrapper(args, at, a, &CHROOT),
        "sudo" => parse_wrapper(args, at, a, &SUDO),
        "doas" => parse_wrapper(args, at, a, &DOAS),
        "xargs" => parse_wrapper(args, at, a, &XARGS),
        "pkexec" => parse_wrapper(args, at, a, &PKEXEC),
        "watch" => parse_wrapper(args, at, a, &WATCH),
        "flock" => parse_flock(args, at, a),
        "su" | "runuser" => parse_su(args, at, a),
        "wsl" => parse_wsl(args, at, a),
        "docker" | "podman" | "nerdctl" => parse_container_cli(args, at, a),
        "kubectl" | "oc" => parse_kubectl(args, at, a),
        "busybox" => match args.get(at + 1) {
            Some(applet) if !applet.starts_with('-') => Next::Wrap(at + 1),
            _ => {
                a.rest(at + 1, Role::Unknown, at);
                Next::Done(args.len())
            }
        },
        // These run a command from their arguments with a grammar of their
        // own (a remote shell, a command string, a sandbox or namespace
        // setup), so none of their arguments is known to be data.
        "ssh" | "script" | "mshta" | "cscript" | "wscript" | "runas" | "parallel"
        | "systemd-run" | "nsenter" | "unshare" | "firejail" | "bwrap" => {
            a.rest(at + 1, Role::Unknown, at);
            Next::Done(args.len())
        }
        _ => {
            a.rest(at + 1, Role::Data, at);
            Next::Done(at + 1)
        }
    }
}

/// Whether `name` is `base` with an optional version suffix (`python3.12`).
fn versioned(name: &str, base: &str) -> bool {
    name.strip_prefix(base)
        .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

// ---------------------------------------------------------------------------
// Option parsing
// ---------------------------------------------------------------------------

/// What an option takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arity {
    Flag,
    /// A value: attached, or the next argument.
    Value(Role),
    /// A value only when attached (`-i.bak`, `--lint=fatal`).
    Optional(Role),
    /// Two values as the next two arguments (`jq --arg NAME VALUE`).
    Two(Role),
    /// A number attached to the letter, after which the group goes on
    /// (`perl -l0e`, `perl -0777n`): octal digits, or with `hex`, an `x`
    /// and the rest of the group.
    AttachedDigits {
        hex: bool,
    },
}

/// How one program spells its options.
struct Grammar {
    short: fn(char) -> Option<Arity>,
    long: fn(&str) -> Option<Arity>,
    /// Short options may be grouped (`-xvf`), and a value may be attached
    /// to a short option (`-ofile`). Without it, a single-dash argument
    /// longer than one letter is looked up whole in `whole`.
    cluster: bool,
    /// Whole single-dash arguments with a meaning of their own (`node -pe`).
    whole: fn(&str) -> Option<Arity>,
    /// Options may also start with `+` (`set +o`).
    plus: bool,
    /// Options may follow operands (GNU argument permutation).
    permute: bool,
    /// An unknown `--name=value` is one of the program's own settings.
    attached_long_is_own: bool,
    /// A value-taking short option inside a group reads its value from the
    /// next argument, not from the rest of the group (POSIX sh `set`
    /// style): `-euo pipefail`, `-oc errexit SCRIPT`. Several such letters
    /// take the following arguments in order.
    value_from_next_arg: bool,
    /// A value-taking short option that ends its group does not take a next
    /// argument that starts with `-` or `+`.
    value_skips_options: bool,
    /// A lone `-` ends the options like `--`.
    dash_ends_options: bool,
    /// With `plus`, a lone `+` ends the options like `--`; otherwise it is
    /// an empty group of options.
    plus_ends_options: bool,
}

const NO_WHOLE: fn(&str) -> Option<Arity> = |_| None;
const NO_LONG: fn(&str) -> Option<Arity> = |_| None;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name<'a> {
    Short(char),
    Long(&'a str),
}

impl Name<'_> {
    fn is(&self, short: &str, long: &[&str]) -> bool {
        match self {
            Name::Short(c) => short.contains(*c),
            Name::Long(name) => long.contains(name),
        }
    }
}

enum Event<'a> {
    /// An option, with the index of its value when it has one.
    Option {
        name: Name<'a>,
        value: Option<usize>,
    },
    Operand(usize),
    /// `--` at this index.
    End(usize),
    /// An option the grammar does not know; every argument from here on is
    /// [`Role::Unknown`].
    Unknown,
}

/// Walks a program's arguments, giving options and their values a role.
/// Operands are left to the caller.
struct Getopt<'a> {
    args: &'a [String],
    owner: usize,
    grammar: &'a Grammar,
    next: usize,
    /// Byte offset of the next letter within `args[next]`, inside a group
    /// of short options.
    letter: Option<usize>,
    done: bool,
    /// Roles of the values the letters of the current group take from the
    /// arguments after it, in order, with `value_from_next_arg`.
    pending: Vec<Role>,
    /// The value attached to the option just read (`-eNAME=VALUE`,
    /// `--env=NAME=VALUE`).
    attached: Option<&'a str>,
    /// Whether the current group of short options starts with `+`.
    plus_group: bool,
}

impl<'a> Getopt<'a> {
    fn new(args: &'a [String], owner: usize, start: usize, grammar: &'a Grammar) -> Self {
        Self {
            args,
            owner,
            grammar,
            next: start,
            letter: None,
            done: false,
            pending: Vec::new(),
            attached: None,
            plus_group: false,
        }
    }

    /// The value attached to the option just read, without the option.
    fn attached(&self) -> Option<&'a str> {
        self.attached
    }

    /// Whether the short option just read was in a group starting with `+`.
    fn in_plus_group(&self) -> bool {
        self.plus_group
    }

    /// Treat every remaining argument as an operand.
    fn end_options(&mut self) {
        self.done = true;
    }

    /// The next whole argument as the value of the option just read, unless
    /// that option sits inside a group of short options.
    fn take_value(&mut self, a: &mut ArgvAnalysis, role: Role) -> Option<usize> {
        if self.letter.is_some() || self.next >= self.args.len() {
            return None;
        }
        let index = self.next;
        a.set(index, value_role(role), self.owner);
        a.mark_option_value(index);
        self.next += 1;
        Some(index)
    }

    fn peek(&self) -> Option<&'a str> {
        if self.letter.is_some() {
            return None;
        }
        self.args.get(self.next).map(String::as_str)
    }

    fn unknown(&mut self, a: &mut ArgvAnalysis, from: usize) -> Event<'a> {
        a.rest(from, Role::Unknown, self.owner);
        self.next = self.args.len();
        self.letter = None;
        self.done = true;
        self.pending.clear();
        Event::Unknown
    }

    /// Move past the group of short options just read, then give the
    /// letters that wait for a value the arguments after the group.
    fn end_group(&mut self, a: &mut ArgvAnalysis) {
        self.letter = None;
        self.next += 1;
        for role in std::mem::take(&mut self.pending) {
            self.take_value(a, role);
        }
    }

    /// Go on to the letter at byte offset `at` of the current group, or
    /// past the group when it ends there.
    fn continue_group(&mut self, a: &mut ArgvAnalysis, at: usize) {
        if at >= self.args[self.next].len() || !self.grammar.cluster {
            self.end_group(a);
        } else {
            self.letter = Some(at);
        }
    }

    fn next(&mut self, a: &mut ArgvAnalysis) -> Option<Event<'a>> {
        self.attached = None;
        if self.grammar.plus
            && let Some(slot) = a.plus_options.get_mut(self.owner)
        {
            *slot = true;
        }
        if let Some(offset) = self.letter {
            return Some(self.short(a, offset));
        }
        if !self.done && self.grammar.plus && !self.grammar.plus_ends_options {
            while self.args.get(self.next).is_some_and(|arg| arg == "+") {
                a.set(self.next, Role::Own, self.owner);
                self.next += 1;
            }
        }
        let index = self.next;
        let arg = self.args.get(index)?.as_str();
        if self.done {
            self.next += 1;
            return Some(Event::Operand(index));
        }
        let lone_plus = self.grammar.plus && arg == "+";
        if arg == "--" || lone_plus || (self.grammar.dash_ends_options && arg == "-") {
            a.set(index, Role::Own, self.owner);
            self.next += 1;
            self.done = true;
            return Some(Event::End(index));
        }
        if let Some(body) = arg.strip_prefix("--") {
            return Some(self.long(a, index, body));
        }
        let dash = arg.starts_with('-') || (self.grammar.plus && arg.starts_with('+'));
        if dash && arg.len() > 1 {
            a.set(index, Role::Own, self.owner);
            self.plus_group = arg.starts_with('+');
            if !self.grammar.cluster && arg.len() > 2 {
                return Some(self.whole(a, index, arg));
            }
            return Some(self.short(a, 1));
        }
        self.next += 1;
        if !self.grammar.permute {
            self.done = true;
        }
        Some(Event::Operand(index))
    }

    fn short(&mut self, a: &mut ArgvAnalysis, offset: usize) -> Event<'a> {
        let index = self.next;
        let arg = self.args[index].as_str();
        let Some(letter) = arg[offset..].chars().next() else {
            self.end_group(a);
            return match self.next(a) {
                Some(event) => event,
                None => Event::Operand(self.args.len()),
            };
        };
        let after = offset + letter.len_utf8();
        let rest = &arg[after..];
        let name = Name::Short(letter);
        match (self.grammar.short)(letter) {
            None => self.unknown(a, index),
            Some(Arity::Flag) => {
                self.continue_group(a, after);
                Event::Option { name, value: None }
            }
            Some(Arity::Value(role)) if self.grammar.value_from_next_arg => {
                self.pending.push(role);
                self.continue_group(a, after);
                Event::Option { name, value: None }
            }
            Some(Arity::AttachedDigits { hex }) => {
                let digits = if hex && rest.starts_with('x') {
                    rest.len()
                } else {
                    rest.bytes()
                        .take_while(|b| (b'0'..=b'7').contains(b))
                        .count()
                };
                self.continue_group(a, after + digits);
                Event::Option { name, value: None }
            }
            Some(Arity::Value(role) | Arity::Optional(role)) if !rest.is_empty() => {
                a.set(index, value_role(role), self.owner);
                self.end_group(a);
                self.attached = Some(rest);
                Event::Option {
                    name,
                    value: Some(index),
                }
            }
            Some(Arity::Value(role)) => {
                self.end_group(a);
                let skip = self.grammar.value_skips_options
                    && self
                        .args
                        .get(self.next)
                        .is_some_and(|next| next.starts_with(['-', '+']));
                let value = if skip { None } else { self.take_value(a, role) };
                Event::Option { name, value }
            }
            Some(Arity::Optional(_)) => {
                self.end_group(a);
                Event::Option { name, value: None }
            }
            Some(Arity::Two(_)) if !rest.is_empty() => self.unknown(a, index),
            Some(Arity::Two(role)) => {
                self.end_group(a);
                let value = self.take_value(a, role);
                self.take_value(a, role);
                Event::Option { name, value }
            }
        }
    }

    fn whole(&mut self, a: &mut ArgvAnalysis, index: usize, arg: &'a str) -> Event<'a> {
        let name = Name::Long(arg);
        self.next += 1;
        match (self.grammar.whole)(arg) {
            Some(Arity::Flag) => Event::Option { name, value: None },
            Some(Arity::Value(role)) => {
                let value = self.take_value(a, role);
                Event::Option { name, value }
            }
            Some(Arity::Two(role)) => {
                let value = self.take_value(a, role);
                self.take_value(a, role);
                Event::Option { name, value }
            }
            Some(Arity::Optional(_) | Arity::AttachedDigits { .. }) | None => {
                self.unknown(a, index)
            }
        }
    }

    fn long(&mut self, a: &mut ArgvAnalysis, index: usize, body: &'a str) -> Event<'a> {
        let (name, attached) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (body, None),
        };
        if name.is_empty() || name.contains("${") {
            return self.unknown(a, index);
        }
        a.set(index, Role::Own, self.owner);
        let event_name = Name::Long(name);
        match ((self.grammar.long)(name), attached) {
            (None, Some(_)) if self.grammar.attached_long_is_own => {
                self.next += 1;
                Event::Option {
                    name: event_name,
                    value: Some(index),
                }
            }
            (None, _)
            | (Some(Arity::Flag | Arity::Two(_)), Some(_))
            | (Some(Arity::AttachedDigits { .. }), _) => self.unknown(a, index),
            (Some(Arity::Flag), None) | (Some(Arity::Optional(_)), None) => {
                self.next += 1;
                Event::Option {
                    name: event_name,
                    value: None,
                }
            }
            (Some(Arity::Value(role) | Arity::Optional(role)), Some(value)) => {
                a.set(index, value_role(role), self.owner);
                self.next += 1;
                self.attached = Some(value);
                Event::Option {
                    name: event_name,
                    value: Some(index),
                }
            }
            (Some(Arity::Value(role)), None) => {
                self.next += 1;
                let value = self.take_value(a, role);
                Event::Option {
                    name: event_name,
                    value,
                }
            }
            (Some(Arity::Two(role)), None) => {
                self.next += 1;
                let value = self.take_value(a, role);
                self.take_value(a, role);
                Event::Option {
                    name: event_name,
                    value,
                }
            }
        }
    }
}

fn value_role(role: Role) -> Role {
    match role {
        Role::Data => Role::OptionValue,
        other => other,
    }
}

fn flags(set: &str, c: char) -> Option<Arity> {
    set.contains(c).then_some(Arity::Flag)
}

fn long_flags(set: &[&str], name: &str) -> Option<Arity> {
    set.contains(&name).then_some(Arity::Flag)
}

// ---------------------------------------------------------------------------
// Shells
// ---------------------------------------------------------------------------

/// bash, dash, and busybox ash: each `-o` or `-O` in a group takes the
/// next argument after the group, so `-euoc pipefail SCRIPT` runs SCRIPT.
const SH: Grammar = Grammar {
    short: |c| match c {
        'o' | 'O' => Some(Arity::Value(Role::Own)),
        c if c.is_ascii_alphanumeric() => Some(Arity::Flag),
        _ => None,
    },
    long: sh_long,
    cluster: true,
    whole: NO_WHOLE,
    plus: true,
    permute: false,
    attached_long_is_own: false,
    value_from_next_arg: true,
    value_skips_options: false,
    dash_ends_options: true,
    plus_ends_options: false,
};

/// busybox ash ignores the long options it does not know, so none of them
/// takes a value.
const BUSYBOX_SH: Grammar = Grammar {
    long: |_| Some(Arity::Flag),
    ..SH
};

/// zsh and yash: `-o` takes the rest of its group (`-oerrexit`), or the
/// next argument when it ends the group, and a lone `+` ends the options.
const ZSH: Grammar = Grammar {
    short: |c| match c {
        'o' => Some(Arity::Value(Role::Own)),
        c if c.is_ascii_alphanumeric() => Some(Arity::Flag),
        _ => None,
    },
    value_from_next_arg: false,
    plus_ends_options: true,
    ..SH
};

/// The ksh family, which adds the `-R` and `-T` values and ends the
/// options at a lone `+`.
const KSH: Grammar = Grammar {
    short: |c| match c {
        'o' | 'O' | 'R' | 'T' => Some(Arity::Value(Role::Own)),
        c if c.is_ascii_alphanumeric() => Some(Arity::Flag),
        _ => None,
    },
    plus_ends_options: true,
    ..SH
};

/// ksh93 and mksh read option values like zsh, but `-o` at the end of a
/// group does not take a next argument starting with `-` or `+`
/// (`ksh -o -c CMD` runs CMD).
const KSH_ATTACHED: Grammar = Grammar {
    value_from_next_arg: false,
    value_skips_options: true,
    ..KSH
};

fn sh_long(name: &str) -> Option<Arity> {
    match name {
        "rcfile" | "init-file" | "profile" | "emulate" => Some(Arity::Value(Role::Own)),
        "login" | "noprofile" | "norc" | "posix" | "restricted" | "verbose" | "version"
        | "help" | "debugger" | "dump-strings" | "dump-po-strings" | "noediting"
        | "pretty-print" | "interactive" | "no-rcs" | "no-globalrcs" | "privileged" => {
            Some(Arity::Flag)
        }
        _ => None,
    }
}

/// A POSIX-style shell: with `-c` the first operand is the script and the
/// second its `$0`; with `-s` the operands are positional parameters;
/// otherwise the first operand is the path of the script to run.
///
/// Shells that share a name read option groups differently (`sh` may be
/// bash, dash, ash, mksh, or ksh), so the argv is read with each grammar
/// in `readings`, and every argument keeps the strictest role any of them
/// gives it.
fn parse_shell(args: &[String], at: usize, a: &mut ArgvAnalysis, readings: &[&Grammar]) -> Next {
    let base = a.clone();
    let mut start = 0;
    for (k, grammar) in readings.iter().enumerate() {
        let mut reading = base.clone();
        start = start.max(read_shell(args, at, &mut reading, grammar));
        if k == 0 {
            *a = reading;
        } else {
            a.merge(&reading, at + 1);
        }
    }
    Next::Done(start)
}

/// One reading of a shell's argv; returns where the arguments of the
/// script start.
fn read_shell(args: &[String], at: usize, a: &mut ArgvAnalysis, grammar: &Grammar) -> usize {
    let mut g = Getopt::new(args, at, at + 1, grammar);
    let (mut command, mut stdin) = (false, false);
    let mut operands = Vec::new();
    while let Some(event) = g.next(a) {
        match event {
            Event::Option {
                name: Name::Short('c'),
                ..
            } => command = true,
            // `+s` turns reading the script from stdin off again in dash,
            // zsh, and ksh.
            Event::Option {
                name: Name::Short('s'),
                ..
            } => stdin = !g.in_plus_group(),
            Event::Option { .. } | Event::End(_) => {}
            Event::Operand(i) if i < args.len() => operands.push(i),
            Event::Operand(_) => {}
            Event::Unknown => return args.len(),
        }
    }
    for &i in &operands {
        a.set(i, Role::Data, at);
    }
    let after = |k: usize| operands.get(k).map_or(args.len(), |&i| i + 1);
    if command {
        if let Some(&script) = operands.first() {
            a.set(script, Role::Code, at);
        }
        after(1)
    } else if stdin {
        operands.first().copied().unwrap_or(args.len())
    } else {
        if let Some(&script) = operands.first() {
            a.set(script, Role::Code, at);
        }
        after(0)
    }
}

/// `cmd.exe`: everything after `/c`, `/k`, or `/r` is one command line it
/// parses itself.
fn parse_cmd(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    for i in at + 1..args.len() {
        let arg = args[i].to_ascii_lowercase();
        let Some(switch) = arg.strip_prefix('/') else {
            a.rest(i, Role::Unknown, at);
            return Next::Done(args.len());
        };
        if matches!(switch, "c" | "k" | "r") {
            a.set(i, Role::Own, at);
            a.rest(i + 1, Role::Code, at);
            return Next::Done(args.len());
        }
        if switch.starts_with(['c', 'k', 'r']) {
            a.rest(i, Role::Code, at);
            return Next::Done(args.len());
        }
        let known = matches!(switch, "s" | "q" | "d" | "a" | "u" | "x" | "y")
            || ["e:", "f:", "v:", "t:"]
                .iter()
                .any(|prefix| switch.starts_with(prefix) && !has_result_ref(switch));
        if !known {
            a.rest(i, Role::Unknown, at);
            return Next::Done(args.len());
        }
        a.set(i, Role::Own, at);
    }
    Next::Done(args.len())
}

/// The kinds of PowerShell parameters, ordered from least to most of what
/// follows them they turn into code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PsParam {
    Flag,
    Value,
    File,
    CommandWithArgs,
    Command,
}

const PS_PARAMS: &[(&str, &[&str], PsParam)] = &[
    ("command", &["c"], PsParam::Command),
    ("encodedcommand", &["e", "ec", "enc"], PsParam::Command),
    ("commandwithargs", &["cwa"], PsParam::CommandWithArgs),
    ("file", &["f"], PsParam::File),
    ("executionpolicy", &["ep", "ex"], PsParam::Value),
    ("windowstyle", &["w"], PsParam::Value),
    ("inputformat", &["inp", "if"], PsParam::Value),
    ("outputformat", &["o", "of"], PsParam::Value),
    ("version", &["v"], PsParam::Value),
    ("configurationname", &["config"], PsParam::Value),
    ("configurationfile", &[], PsParam::Value),
    ("workingdirectory", &["wd"], PsParam::Value),
    ("settingsfile", &["settings"], PsParam::Value),
    ("custompipename", &[], PsParam::Value),
    ("psconsolefile", &[], PsParam::Value),
    ("encodedarguments", &["ea", "encodeda"], PsParam::Value),
    ("noprofile", &["nop"], PsParam::Flag),
    ("noninteractive", &["noni"], PsParam::Flag),
    ("nologo", &["nol"], PsParam::Flag),
    ("noexit", &["noe"], PsParam::Flag),
    ("login", &["l"], PsParam::Flag),
    ("interactive", &["i"], PsParam::Flag),
    ("mta", &[], PsParam::Flag),
    ("sta", &[], PsParam::Flag),
    ("noprofileloadtime", &[], PsParam::Flag),
    ("sshservermode", &["sshs"], PsParam::Flag),
    ("namedpipeservermode", &["nps"], PsParam::Flag),
    ("servermode", &["s"], PsParam::Flag),
    ("help", &["h", "?"], PsParam::Flag),
];

/// The parameter `arg` names, with a `:value` attached to it, `Some(None)`
/// for a parameter PowerShell does not have, or `None` for an operand.
/// PowerShell trims the argument, reads any dash (doubled or not) or `/` as
/// the start of a name, and accepts any unambiguous prefix of a name; an
/// ambiguous one counts as the candidate that turns the most into code.
fn ps_param(arg: &str) -> Option<Option<(PsParam, bool)>> {
    let mut chars = arg.trim().chars();
    let (body, slash) = match chars.next()? {
        '/' => (chars.as_str(), true),
        dash if is_dash(dash) => {
            let body = chars.as_str();
            (body.strip_prefix(dash).unwrap_or(body), false)
        }
        _ => return None,
    };
    if body.is_empty() {
        return None;
    }
    let (name, attached) = match body.split_once(':') {
        Some((name, _)) => (name, true),
        None => (body, false),
    };
    if name.contains("${") {
        return (!slash).then_some(None);
    }
    let name = name.to_ascii_lowercase();
    let param = PS_PARAMS
        .iter()
        .filter(|(full, aliases, _)| {
            *full == name || aliases.contains(&name.as_str()) || full.starts_with(&name)
        })
        .map(|(_, _, kind)| *kind)
        .max()
        .map(|kind| (kind, attached));
    // On Unix a leading `/` starts a path rather than a parameter.
    if slash && param.is_none() {
        return None;
    }
    Some(param)
}

/// Windows PowerShell joins its operands into a command; `pwsh` runs the
/// first operand as a script file and binds the rest as its parameters.
/// A script of `-` reads commands from stdin, and the parameters after it
/// are still PowerShell's own.
fn parse_powershell(args: &[String], at: usize, a: &mut ArgvAnalysis, pwsh: bool) -> Next {
    let n = args.len();
    let mut i = at + 1;
    while i < n {
        match ps_param(&args[i]) {
            None => {
                if pwsh && args[i] == "-" {
                    a.set(i, Role::Own, at);
                    i += 1;
                    continue;
                }
                if pwsh {
                    a.set(i, Role::Code, at);
                    a.rest(i + 1, Role::Data, at);
                    return Next::Done(i + 1);
                }
                a.rest(i, Role::Code, at);
                return Next::Done(n);
            }
            Some(None) => {
                a.rest(i, Role::Unknown, at);
                return Next::Done(n);
            }
            Some(Some((kind, attached))) => {
                a.set(i, Role::Own, at);
                let value = if attached { i } else { i + 1 };
                match kind {
                    PsParam::Flag => i += 1,
                    PsParam::Value => {
                        a.set(value, Role::Own, at);
                        if !attached {
                            a.mark_option_value(value);
                        }
                        i = value + 1;
                    }
                    PsParam::File if !attached && args.get(value).is_some_and(|v| v == "-") => {
                        a.set(value, Role::Own, at);
                        i = value + 1;
                    }
                    PsParam::File | PsParam::CommandWithArgs => {
                        a.set(value, Role::Code, at);
                        a.rest(value + 1, Role::Data, at);
                        return Next::Done(value + 1);
                    }
                    PsParam::Command => {
                        a.rest(value, Role::Code, at);
                        return Next::Done(n);
                    }
                }
            }
        }
    }
    Next::Done(n)
}

// ---------------------------------------------------------------------------
// Interpreters
// ---------------------------------------------------------------------------

struct Interpreter {
    grammar: Grammar,
    /// Options whose value is the program to run, so no operand is a script
    /// (`python -c`, `perl -e`). Options that load code besides the script
    /// (`lua -e`, `node -r`) take [`Role::Code`] values in the grammar but
    /// are not listed here.
    code: fn(&Name) -> bool,
    /// After the code, every argument is the code's own (`python -c`).
    code_ends_options: bool,
}

const PYTHON: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'c' | 'm' | 'W' => Some(Arity::Value(Role::Code)),
            'X' | 'Q' => Some(Arity::Value(Role::Own)),
            c => flags("bBdEhiIOqsSuvVxPR", c),
        },
        long: |name| match name {
            "check-hash-based-pycs" => Some(Arity::Value(Role::Own)),
            name => long_flags(
                &["help", "version", "help-env", "help-xoptions", "help-all"],
                name,
            ),
        },
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: false,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("cm", &[]),
    code_ends_options: true,
};

const PERL: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'e' | 'E' | 'I' | 'm' | 'M' => Some(Arity::Value(Role::Code)),
            'd' | 'F' => Some(Arity::Optional(Role::Code)),
            '0' => Some(Arity::AttachedDigits { hex: true }),
            'l' => Some(Arity::AttachedDigits { hex: false }),
            'C' | 'D' | 'i' | 'x' | 'V' => Some(Arity::Optional(Role::Own)),
            c => flags("acfhnpsStTuUvwWX", c),
        },
        long: NO_LONG,
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: false,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("eE", &[]),
    code_ends_options: false,
};

const RUBY: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'e' | 'r' | 'I' => Some(Arity::Value(Role::Code)),
            'C' | 'E' | 'F' | 'X' => Some(Arity::Value(Role::Own)),
            '0' | 'i' | 'W' | 'x' | 'K' | 'T' => Some(Arity::Optional(Role::Own)),
            c => flags("acdlnpsSvwyhU", c),
        },
        long: |name| match name {
            "enable" | "disable" | "encoding" | "external-encoding" | "internal-encoding"
            | "dump" | "backtrace-limit" | "crash-report" | "parser" => {
                Some(Arity::Value(Role::Own))
            }
            name => long_flags(
                &[
                    "version",
                    "verbose",
                    "help",
                    "copyright",
                    "yydebug",
                    "jit",
                    "yjit",
                    "mjit",
                ],
                name,
            ),
        },
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: true,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("e", &[]),
    code_ends_options: false,
};

const LUA: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'e' | 'l' | 'j' => Some(Arity::Value(Role::Code)),
            'O' => Some(Arity::Optional(Role::Own)),
            c => flags("ivEW", c),
        },
        long: NO_LONG,
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: false,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |_| false,
    code_ends_options: false,
};

const PHP: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'r' | 'f' | 'B' | 'R' | 'F' | 'E' | 'z' | 'd' | 'c' => Some(Arity::Value(Role::Code)),
            'b' | 'S' | 't' => Some(Arity::Value(Role::Own)),
            c => flags("aCnehHilmsvw", c),
        },
        long: |name| match name {
            "php-ini" | "define" | "run" | "process-begin" | "process-code" | "process-file"
            | "process-end" | "file" | "zend-extension" => Some(Arity::Value(Role::Code)),
            "server" | "docroot" | "rfunction" | "rf" | "rclass" | "rc" | "rextension" | "re"
            | "rzendextension" | "rz" | "rextinfo" | "ri" => Some(Arity::Value(Role::Own)),
            name => long_flags(
                &[
                    "interactive",
                    "no-php-ini",
                    "profile-info",
                    "info",
                    "syntax-check",
                    "modules",
                    "hide-args",
                    "strip",
                    "version",
                    "help",
                    "ini",
                ],
                name,
            ),
        },
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: false,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| {
        name.is(
            "rfBRFE",
            &[
                "run",
                "process-begin",
                "process-code",
                "process-file",
                "process-end",
                "file",
            ],
        )
    },
    code_ends_options: false,
};

const OSASCRIPT: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'e' => Some(Arity::Value(Role::Code)),
            'l' | 's' => Some(Arity::Value(Role::Own)),
            c => flags("i", c),
        },
        long: NO_LONG,
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: false,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("e", &[]),
    code_ends_options: false,
};

const RSCRIPT: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'e' => Some(Arity::Value(Role::Code)),
            _ => None,
        },
        long: |name| match name {
            "file" | "default-packages" => Some(Arity::Optional(Role::Code)),
            name => long_flags(
                &[
                    "verbose",
                    "vanilla",
                    "no-environ",
                    "no-site-file",
                    "no-init-file",
                    "no-restore",
                    "no-restore-data",
                    "no-restore-history",
                    "no-save",
                    "save",
                    "no-echo",
                    "quiet",
                    "silent",
                    "slave",
                    "restore",
                    "version",
                    "help",
                    "interactive",
                    "no-readline",
                ],
                name,
            ),
        },
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: true,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("e", &["file"]),
    code_ends_options: false,
};

const NODE: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'e' | 'p' | 'r' => Some(Arity::Value(Role::Code)),
            'C' => Some(Arity::Value(Role::Own)),
            c => flags("civh", c),
        },
        long: |name| match name {
            "eval" | "print" | "require" | "import" | "loader" | "experimental-loader" => {
                Some(Arity::Value(Role::Code))
            }
            "env-file"
            | "env-file-if-exists"
            | "conditions"
            | "input-type"
            | "title"
            | "inspect-port"
            | "icu-data-dir"
            | "openssl-config"
            | "redirect-warnings"
            | "secure-heap"
            | "secure-heap-min"
            | "test-reporter"
            | "test-reporter-destination"
            | "test-name-pattern"
            | "test-concurrency"
            | "watch-path"
            | "disable-warning"
            | "diagnostic-dir"
            | "dns-result-order"
            | "heapsnapshot-signal"
            | "report-signal"
            | "report-dir"
            | "report-directory"
            | "report-filename"
            | "tls-cipher-list"
            | "tls-keylog"
            | "unhandled-rejections"
            | "max-http-header-size"
            | "localstorage-file"
            | "experimental-default-type"
            | "stack-trace-limit" => Some(Arity::Value(Role::Own)),
            "inspect" | "inspect-brk" | "inspect-wait" | "debug-port" => {
                Some(Arity::Optional(Role::Own))
            }
            name => long_flags(
                &[
                    "no-warnings",
                    "no-deprecation",
                    "trace-warnings",
                    "trace-deprecation",
                    "trace-uncaught",
                    "enable-source-maps",
                    "preserve-symlinks",
                    "preserve-symlinks-main",
                    "pending-deprecation",
                    "throw-deprecation",
                    "abort-on-uncaught-exception",
                    "expose-gc",
                    "frozen-intrinsics",
                    "no-addons",
                    "no-global-search-paths",
                    "experimental-vm-modules",
                    "experimental-modules",
                    "experimental-strip-types",
                    "experimental-detect-module",
                    "experimental-require-module",
                    "experimental-wasm-modules",
                    "experimental-json-modules",
                    "experimental-import-meta-resolve",
                    "experimental-permission",
                    "permission",
                    "allow-child-process",
                    "allow-worker",
                    "allow-addons",
                    "allow-wasi",
                    "check",
                    "interactive",
                    "test",
                    "watch",
                    "watch-preserve-output",
                    "zero-fill-buffers",
                    "jitless",
                    "insecure-http-parser",
                    "use-openssl-ca",
                    "use-bundled-ca",
                    "force-fips",
                    "enable-fips",
                    "v8-options",
                    "version",
                    "help",
                    "completion-bash",
                ],
                name,
            ),
        },
        cluster: false,
        whole: |arg| match arg {
            "-pe" | "-ep" => Some(Arity::Value(Role::Code)),
            _ => None,
        },
        plus: false,
        permute: false,
        attached_long_is_own: true,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("ep", &["eval", "print", "-pe", "-ep"]),
    code_ends_options: false,
};

const EXPECT: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'c' | 'f' | 'b' => Some(Arity::Value(Role::Code)),
            'D' => Some(Arity::Value(Role::Own)),
            c => flags("dinNv", c),
        },
        long: NO_LONG,
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: false,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("fb", &[]),
    code_ends_options: false,
};

const FISH: Interpreter = Interpreter {
    grammar: Grammar {
        short: |c| match c {
            'c' | 'C' => Some(Arity::Value(Role::Code)),
            'd' | 'o' | 'f' | 'p' => Some(Arity::Value(Role::Own)),
            c => flags("ilnNPvh", c),
        },
        long: |name| match name {
            "command" | "init-command" => Some(Arity::Value(Role::Code)),
            "debug" | "debug-output" | "features" | "profile" | "profile-startup" => {
                Some(Arity::Value(Role::Own))
            }
            name => long_flags(
                &[
                    "interactive",
                    "login",
                    "no-execute",
                    "no-config",
                    "private",
                    "print-rusage-self",
                    "print-debug-categories",
                    "version",
                    "help",
                ],
                name,
            ),
        },
        cluster: true,
        whole: NO_WHOLE,
        plus: false,
        permute: false,
        attached_long_is_own: false,
        value_from_next_arg: false,
        value_skips_options: false,
        dash_ends_options: false,
        plus_ends_options: false,
    },
    code: |name| name.is("c", &["command"]),
    code_ends_options: false,
};

/// `csh` and `tcsh`: every `-c` in a group takes the next argument after
/// the group as the command, whatever it starts with (`-cf CMD`, `-fcb
/// CMD`, `-c -f`).
const CSH: Grammar = Grammar {
    short: |c| match c {
        'c' => Some(Arity::Value(Role::Code)),
        c => flags("bdefFilmnqstvVxX", c),
    },
    long: |name| long_flags(&["help", "version"], name),
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: false,
    attached_long_is_own: false,
    value_from_next_arg: true,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// `csh` and `tcsh`: after the options, the operands are the `argv` of the
/// `-c` command (the last `-c` wins), or the script and its `argv`. `-b`
/// ends the options after its group, and `--` does not end them: BSD `csh`
/// reads it as an empty group.
fn parse_csh(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &CSH);
    let mut command = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } => {
                command |= name == Name::Short('c');
                if name == Name::Short('b') {
                    g.end_options();
                }
            }
            Event::End(i) => g = Getopt::new(args, at, i + 1, &CSH),
            Event::Operand(i) if i < n => {
                if command {
                    a.rest(i, Role::Data, at);
                    return Next::Done(i);
                }
                a.set(i, Role::Code, at);
                a.rest(i + 1, Role::Data, at);
                return Next::Done(i + 1);
            }
            Event::Operand(_) => break,
            Event::Unknown => return Next::Done(n),
        }
    }
    Next::Done(n)
}

/// An interpreter: after its options comes the code (from an option or as
/// the path of a script operand), then the arguments the code receives.
fn parse_interpreter(
    args: &[String],
    at: usize,
    a: &mut ArgvAnalysis,
    interp: &Interpreter,
) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &interp.grammar);
    let mut code_seen = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, value } => {
                if (interp.code)(&name) {
                    code_seen = true;
                    if interp.code_ends_options {
                        let next = value.map_or(n, |v| v + 1);
                        a.rest(next, Role::Data, at);
                        return Next::Done(next);
                    }
                }
            }
            Event::Operand(i) if i < n => {
                if code_seen {
                    a.rest(i, Role::Data, at);
                    return Next::Done(i);
                }
                a.set(
                    i,
                    if args[i] == "-" {
                        Role::Data
                    } else {
                        Role::Code
                    },
                    at,
                );
                a.rest(i + 1, Role::Data, at);
                return Next::Done(i + 1);
            }
            Event::Operand(_) => break,
            Event::End(i) => {
                if code_seen {
                    a.rest(i + 1, Role::Data, at);
                    return Next::Done(i);
                }
                if i + 1 < n {
                    a.set(i + 1, Role::Code, at);
                    a.rest(i + 2, Role::Data, at);
                    return Next::Done(i + 2);
                }
                return Next::Done(n);
            }
            Event::Unknown => return Next::Done(n),
        }
    }
    Next::Done(n)
}

const TCLSH_OPTIONS: &[(&str, bool)] = &[("-encoding", true)];
const WISH_OPTIONS: &[(&str, bool)] = &[
    ("-encoding", true),
    ("-colormap", true),
    ("-display", true),
    ("-geometry", true),
    ("-name", true),
    ("-use", true),
    ("-visual", true),
    ("-sync", false),
];

/// `tclsh` and `wish`: single-dash options, then the script and its
/// arguments.
fn parse_tcl(args: &[String], at: usize, a: &mut ArgvAnalysis, options: &[(&str, bool)]) -> Next {
    let n = args.len();
    let mut i = at + 1;
    while i < n {
        let arg = args[i].as_str();
        if arg == "--" {
            a.set(i, Role::Own, at);
            i += 1;
            break;
        }
        if let Some((_, takes_value)) = options.iter().find(|(name, _)| *name == arg) {
            a.set(i, Role::Own, at);
            if *takes_value {
                a.set(i + 1, Role::Own, at);
                i += 1;
            }
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            a.rest(i, Role::Unknown, at);
            return Next::Done(n);
        }
        break;
    }
    if i < n {
        a.set(i, Role::Code, at);
        a.rest(i + 1, Role::Data, at);
        return Next::Done(i + 1);
    }
    Next::Done(n)
}

const BUN: Grammar = Grammar {
    short: |c| match c {
        'e' | 'p' | 'r' => Some(Arity::Value(Role::Code)),
        'c' | 'd' | 'l' => Some(Arity::Value(Role::Own)),
        c => flags("bvh", c),
    },
    long: |name| match name {
        "eval" | "print" | "preload" => Some(Arity::Value(Role::Code)),
        "cwd" | "env-file" | "config" | "tsconfig-override" | "define" | "loader" | "port"
        | "origin" | "conditions" | "main-fields" | "extension-order" | "install" => {
            Some(Arity::Value(Role::Own))
        }
        "inspect" | "inspect-brk" | "inspect-wait" => Some(Arity::Optional(Role::Own)),
        name => long_flags(
            &[
                "watch",
                "hot",
                "smol",
                "bun",
                "silent",
                "no-clear-screen",
                "if-present",
                "no-install",
                "prefer-offline",
                "prefer-latest",
                "revision",
                "version",
                "help",
                "no-macros",
                "no-deprecation",
                "throw-deprecation",
            ],
            name,
        ),
    },
    cluster: false,
    whole: NO_WHOLE,
    plus: false,
    permute: false,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

const BUN_SUBCOMMANDS: &[&str] = &[
    "test",
    "install",
    "i",
    "add",
    "a",
    "remove",
    "rm",
    "update",
    "link",
    "unlink",
    "pm",
    "build",
    "init",
    "create",
    "c",
    "upgrade",
    "outdated",
    "publish",
    "patch",
    "patch-commit",
    "audit",
    "info",
    "repl",
    "why",
    "completions",
    "discord",
    "help",
    "exec",
];

/// `bun`: a script, `bun run <script>`, or `bun x <package>`.
fn parse_bun(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &BUN);
    let mut subcommand: Option<&str> = None;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } if name.is("ep", &["eval", "print"]) => {
                let next = g.next.min(n);
                a.rest(next, Role::Data, at);
                return Next::Done(next);
            }
            Event::Option { .. } => {}
            Event::Operand(i) if i < n => {
                let arg = args[i].as_str();
                if subcommand.is_none() && matches!(arg, "run" | "x") {
                    a.set(i, Role::Own, at);
                    subcommand = Some(if arg == "run" { "run" } else { "x" });
                    // Options may follow the sub-command.
                    g = Getopt::new(args, at, i + 1, &BUN);
                    continue;
                }
                if subcommand.is_none() && BUN_SUBCOMMANDS.contains(&arg) {
                    a.rest(i, Role::Unknown, at);
                    return Next::Done(n);
                }
                a.set(i, Role::Code, at);
                a.rest(i + 1, Role::Data, at);
                return Next::Done(i + 1);
            }
            Event::Operand(_) => break,
            Event::End(i) => {
                if i + 1 < n {
                    a.set(i + 1, Role::Code, at);
                    a.rest(i + 2, Role::Data, at);
                    return Next::Done(i + 2);
                }
                return Next::Done(n);
            }
            Event::Unknown => return Next::Done(n),
        }
    }
    Next::Done(n)
}

const DENO: Grammar = Grammar {
    short: |c| match c {
        'c' | 'L' => Some(Arity::Value(Role::Own)),
        'r' | 'R' | 'W' | 'N' | 'E' | 'S' | 'P' => Some(Arity::Optional(Role::Own)),
        c => flags("Aqh", c),
    },
    long: |name| match name {
        "preload" | "require" => Some(Arity::Value(Role::Code)),
        "config" | "import-map" | "cert" | "seed" | "location" | "ext" | "log-level"
        | "conditions" => Some(Arity::Value(Role::Own)),
        "reload"
        | "no-check"
        | "check"
        | "watch"
        | "watch-hmr"
        | "watch-exclude"
        | "frozen"
        | "node-modules-dir"
        | "inspect"
        | "inspect-brk"
        | "inspect-wait"
        | "env"
        | "env-file"
        | "lock"
        | "v8-flags"
        | "unsafely-ignore-certificate-errors"
        | "strace-ops" => Some(Arity::Optional(Role::Own)),
        name if name.starts_with("allow-") || name.starts_with("deny-") => {
            Some(Arity::Optional(Role::Own))
        }
        name if name == "unstable" || name.starts_with("unstable-") => Some(Arity::Flag),
        name => long_flags(
            &[
                "quiet",
                "no-prompt",
                "no-remote",
                "no-npm",
                "no-config",
                "no-lock",
                "no-clear-screen",
                "cached-only",
                "help",
                "version",
            ],
            name,
        ),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: false,
    attached_long_is_own: true,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

const DENO_SUBCOMMANDS: &[&str] = &[
    "bench",
    "bundle",
    "cache",
    "check",
    "clean",
    "compile",
    "completions",
    "coverage",
    "doc",
    "fmt",
    "info",
    "init",
    "install",
    "jupyter",
    "lint",
    "lsp",
    "outdated",
    "publish",
    "repl",
    "serve",
    "task",
    "test",
    "types",
    "uninstall",
    "upgrade",
    "vendor",
    "add",
    "remove",
    "x",
    "approve-scripts",
    "audit",
    "deploy",
    "sandbox",
    "help",
];

/// `deno eval <code>`, `deno run [options] <script>`, or the script alone.
fn parse_deno(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &DENO);
    let mut run = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { .. } => {}
            Event::Operand(i) if i < n => {
                let arg = args[i].as_str();
                if !run && arg == "eval" {
                    a.set(i, Role::Own, at);
                    a.rest(i + 1, Role::Code, at);
                    return Next::Done(n);
                }
                if !run && arg == "run" {
                    a.set(i, Role::Own, at);
                    run = true;
                    g = Getopt::new(args, at, i + 1, &DENO);
                    continue;
                }
                if !run && DENO_SUBCOMMANDS.contains(&arg) {
                    a.rest(i, Role::Unknown, at);
                    return Next::Done(n);
                }
                a.set(i, Role::Code, at);
                a.rest(i + 1, Role::Data, at);
                return Next::Done(i + 1);
            }
            Event::Operand(_) => break,
            Event::End(i) => {
                if i + 1 < n {
                    a.set(i + 1, Role::Code, at);
                    a.rest(i + 2, Role::Data, at);
                    return Next::Done(i + 2);
                }
                return Next::Done(n);
            }
            Event::Unknown => return Next::Done(n),
        }
    }
    Next::Done(n)
}

// ---------------------------------------------------------------------------
// Tools that take a program as an operand
// ---------------------------------------------------------------------------

const AWK: Grammar = Grammar {
    short: |c| match c {
        'F' | 'v' => Some(Arity::Value(Role::Data)),
        'f' | 'e' | 'i' | 'l' | 'E' | 'W' => Some(Arity::Value(Role::Code)),
        'd' | 'D' | 'L' | 'o' | 'p' => Some(Arity::Optional(Role::Own)),
        c => flags("bcCghIkMnNOPrsStVY", c),
    },
    long: |name| match name {
        "assign" | "field-separator" => Some(Arity::Value(Role::Data)),
        "file" | "source" | "include" | "load" | "exec" => Some(Arity::Value(Role::Code)),
        "debug" | "dump-variables" | "lint" | "pretty-print" | "profile" | "persist" => {
            Some(Arity::Optional(Role::Own))
        }
        name => long_flags(
            &[
                "characters-as-bytes",
                "traditional",
                "copyright",
                "gen-pot",
                "help",
                "bignum",
                "use-lc-numeric",
                "non-decimal-data",
                "optimize",
                "no-optimize",
                "posix",
                "re-interval",
                "sandbox",
                "version",
                "csv",
                "lint-old",
                "compat",
            ],
            name,
        ),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: false,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// `awk`: the first operand is the program unless `-f`, `-e`, or `-E`
/// gives it. `-i` and `-l` load libraries besides the program.
fn parse_awk(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let mut g = Getopt::new(args, at, at + 1, &AWK);
    let mut program_given = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } => {
                if name.is("feE", &["file", "source", "exec"]) {
                    program_given = true;
                }
                if name.is("E", &["exec"]) {
                    g.end_options();
                }
            }
            Event::Operand(i) if i < args.len() => {
                a.set(
                    i,
                    if program_given {
                        Role::Data
                    } else {
                        Role::Code
                    },
                    at,
                );
                program_given = true;
            }
            Event::Operand(_) | Event::End(_) => {}
            Event::Unknown => return Next::Done(args.len()),
        }
    }
    Next::Done(at + 1)
}

const SED: Grammar = Grammar {
    short: |c| match c {
        'e' | 'f' => Some(Arity::Value(Role::Code)),
        'l' | 'I' => Some(Arity::Value(Role::Own)),
        'i' => Some(Arity::Optional(Role::Own)),
        c => flags("nrEsuzba", c),
    },
    long: |name| match name {
        "expression" | "file" => Some(Arity::Value(Role::Code)),
        "line-length" => Some(Arity::Value(Role::Own)),
        "in-place" => Some(Arity::Optional(Role::Own)),
        name => long_flags(
            &[
                "quiet",
                "silent",
                "debug",
                "posix",
                "regexp-extended",
                "separate",
                "sandbox",
                "unbuffered",
                "null-data",
                "zero-terminated",
                "binary",
                "follow-symlinks",
                "help",
                "version",
            ],
            name,
        ),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: true,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// `sed`: the first operand is the script unless `-e` or `-f` gives it.
/// BSD `sed -i` takes the backup suffix as the next argument.
fn parse_sed(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let mut g = Getopt::new(args, at, at + 1, &SED);
    let mut program_given = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, value } => {
                if name.is("ef", &["expression", "file"]) {
                    program_given = true;
                }
                if name == Name::Short('i')
                    && value.is_none()
                    && g.peek().is_some_and(|next| !next.starts_with('-'))
                {
                    g.take_value(a, Role::Own);
                }
            }
            Event::Operand(i) if i < args.len() => {
                a.set(
                    i,
                    if program_given {
                        Role::Data
                    } else {
                        Role::Code
                    },
                    at,
                );
                program_given = true;
            }
            Event::Operand(_) | Event::End(_) => {}
            Event::Unknown => return Next::Done(args.len()),
        }
    }
    Next::Done(at + 1)
}

const JQ_FLAGS: &[&str] = &[
    "seq",
    "stream",
    "stream-errors",
    "slurp",
    "raw-input",
    "null-input",
    "compact-output",
    "tab",
    "color-output",
    "monochrome-output",
    "ascii-output",
    "unbuffered",
    "sort-keys",
    "raw-output",
    "raw-output0",
    "join-output",
    "exit-status",
    "args",
    "jsonargs",
    "help",
    "version",
    "build-configuration",
    "debug-dump-disasm",
    "debug-trace",
    "binary",
    "yaml-input",
    "yaml-output",
    "from-file",
];

const JQ: Grammar = Grammar {
    short: |c| match c {
        'L' => Some(Arity::Value(Role::Code)),
        c => flags("nrjasCMSeVhRbc0f", c),
    },
    long: |name| match name {
        "indent" => Some(Arity::Value(Role::Own)),
        "library-path" => Some(Arity::Value(Role::Code)),
        "arg" | "argjson" | "slurpfile" | "rawfile" | "argfile" => Some(Arity::Two(Role::Data)),
        name => long_flags(JQ_FLAGS, name),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: true,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// `jq`: the first positional argument is the filter, wherever it appears.
/// With `-f`, the filter comes from a file named by the next argument (or,
/// in jq 1.7, by the first positional argument).
fn parse_jq(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let mut g = Getopt::new(args, at, at + 1, &JQ);
    let mut filter_given = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } => {
                if name.is("f", &["from-file"])
                    && g.peek().is_some_and(|next| !next.starts_with('-'))
                {
                    g.take_value(a, Role::Code);
                    filter_given = true;
                }
            }
            Event::Operand(i) if i < args.len() => {
                a.set(i, if filter_given { Role::Data } else { Role::Code }, at);
                filter_given = true;
            }
            Event::Operand(_) | Event::End(_) => {}
            Event::Unknown => return Next::Done(args.len()),
        }
    }
    Next::Done(at + 1)
}

const YQ: Grammar = Grammar {
    short: |c| match c {
        's' | 'f' | 'L' => Some(Arity::Value(Role::Code)),
        'I' | 'p' | 'o' => Some(Arity::Value(Role::Own)),
        c => flags("CMeiPnN0vVhrcjaSRyYx", c),
    },
    long: |name| match name {
        "expression" | "from-file" | "split-exp" | "split-exp-file" | "library-path" => {
            Some(Arity::Value(Role::Code))
        }
        "front-matter"
        | "indent"
        | "input-format"
        | "output-format"
        | "width"
        | "shell-key-separator" => Some(Arity::Value(Role::Own)),
        "arg" | "argjson" | "slurpfile" | "rawfile" | "argfile" => Some(Arity::Two(Role::Data)),
        "unwrapScalar" | "header-preprocess" => Some(Arity::Optional(Role::Own)),
        name if name.starts_with("xml-")
            || name.starts_with("csv-")
            || name.starts_with("tsv-")
            || name.starts_with("lua-")
            || name.starts_with("properties-")
            || name.starts_with("security-") =>
        {
            Some(Arity::Value(Role::Own))
        }
        name => long_flags(JQ_FLAGS, name).or_else(|| {
            long_flags(
                &[
                    "colors",
                    "no-colors",
                    "inplace",
                    "in-place",
                    "prettyPrint",
                    "verbose",
                    "no-doc",
                    "nul-output",
                    "yaml-output",
                    "yaml-roundtrip",
                    "xml-output",
                    "toml-output",
                    "indentless-lists",
                    "explicit-start",
                    "explicit-end",
                    "string-interpolation",
                ],
                name,
            )
        }),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: true,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// `yq`: like `jq`, with the `eval` and `eval-all` sub-commands before the
/// expression.
fn parse_yq(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let mut g = Getopt::new(args, at, at + 1, &YQ);
    let mut positional = 0usize;
    let mut expression_given = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } => {
                if name.is("", &["expression", "from-file"]) {
                    expression_given = true;
                }
            }
            Event::Operand(i) if i < args.len() => {
                let arg = args[i].as_str();
                positional += 1;
                if positional == 1 && matches!(arg, "eval" | "e" | "eval-all" | "ea") {
                    a.set(i, Role::Own, at);
                    continue;
                }
                if positional == 1
                    && matches!(
                        arg,
                        "completion" | "help" | "shell-completion" | "__complete"
                    )
                {
                    a.rest(i, Role::Unknown, at);
                    return Next::Done(args.len());
                }
                a.set(
                    i,
                    if expression_given {
                        Role::Data
                    } else {
                        Role::Code
                    },
                    at,
                );
                expression_given = true;
            }
            Event::Operand(_) | Event::End(_) => {}
            Event::Unknown => return Next::Done(args.len()),
        }
    }
    Next::Done(at + 1)
}

// ---------------------------------------------------------------------------
// Wrappers
// ---------------------------------------------------------------------------

/// How a wrapper runs the command that follows its own arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// Directly, as its own argv.
    Exec,
    /// Joined into a line a shell parses (`sudo -s`, `watch`).
    Shell,
    /// The wrapper takes no command here; whatever follows is unknown.
    Nothing,
}

struct Wrapper {
    grammar: Grammar,
    /// Operands the wrapper reads itself before the command (a `timeout`
    /// duration, a `chroot` directory).
    operands: usize,
    /// `NAME=VALUE` assignments may precede the command (`env`, `sudo`).
    assignments: bool,
    /// A lone `-` is an option (`env -`).
    dash_option: bool,
    runs: Runs,
    /// An option that changes how the command runs.
    mode: fn(&Name) -> Option<Runs>,
}

const NO_MODE: fn(&Name) -> Option<Runs> = |_| None;

const WRAPPER_GRAMMAR: Grammar = Grammar {
    short: |_| None,
    long: |name| long_flags(&["help", "version"], name),
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: false,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

const WRAPPER: Wrapper = Wrapper {
    grammar: WRAPPER_GRAMMAR,
    operands: 0,
    assignments: false,
    dash_option: false,
    runs: Runs::Exec,
    mode: NO_MODE,
};

const ENV: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'u' | 'C' => Some(Arity::Value(Role::Own)),
            'S' | 'P' => Some(Arity::Value(Role::Code)),
            c => flags("i0v", c),
        },
        long: |name| match name {
            "unset" | "chdir" => Some(Arity::Value(Role::Own)),
            "split-string" => Some(Arity::Value(Role::Code)),
            "block-signal" | "default-signal" | "ignore-signal" => Some(Arity::Optional(Role::Own)),
            name => long_flags(
                &[
                    "ignore-environment",
                    "null",
                    "debug",
                    "list-signal-handling",
                    "help",
                    "version",
                ],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    assignments: true,
    dash_option: true,
    mode: |name| name.is("S", &["split-string"]).then_some(Runs::Nothing),
    ..WRAPPER
};

const NICE: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'n' => Some(Arity::Value(Role::Own)),
            c if c.is_ascii_digit() => Some(Arity::Flag),
            _ => None,
        },
        long: |name| match name {
            "adjustment" => Some(Arity::Value(Role::Own)),
            name => long_flags(&["help", "version"], name),
        },
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const NOHUP: Wrapper = WRAPPER;

const SETSID: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| flags("cfw", c),
        long: |name| long_flags(&["ctty", "fork", "wait", "help", "version"], name),
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const UNBUFFER: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| flags("p", c),
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const CAFFEINATE: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            't' | 'w' => Some(Arity::Value(Role::Own)),
            c => flags("dimsu", c),
        },
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const TIMEOUT: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'k' | 's' => Some(Arity::Value(Role::Own)),
            c => flags("vfp", c),
        },
        long: |name| match name {
            "kill-after" | "signal" => Some(Arity::Value(Role::Own)),
            name => long_flags(
                &[
                    "foreground",
                    "preserve-status",
                    "verbose",
                    "help",
                    "version",
                ],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    operands: 1,
    ..WRAPPER
};

const STDBUF: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'i' | 'o' | 'e' => Some(Arity::Value(Role::Own)),
            _ => None,
        },
        long: |name| match name {
            "input" | "output" | "error" => Some(Arity::Value(Role::Own)),
            name => long_flags(&["help", "version"], name),
        },
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const TIME: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'f' | 'o' => Some(Arity::Value(Role::Own)),
            c => flags("apvqlhV", c),
        },
        long: |name| match name {
            "format" | "output" => Some(Arity::Value(Role::Own)),
            name => long_flags(
                &[
                    "append",
                    "portability",
                    "verbose",
                    "quiet",
                    "help",
                    "version",
                ],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const IONICE: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'c' | 'n' => Some(Arity::Value(Role::Own)),
            c => flags("thV", c),
        },
        long: |name| match name {
            "class" | "classdata" => Some(Arity::Value(Role::Own)),
            name => long_flags(&["ignore", "help", "version"], name),
        },
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const CHRT: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'T' | 'P' | 'D' => Some(Arity::Value(Role::Own)),
            c => flags("abdfiorRmvhV", c),
        },
        long: |name| match name {
            "sched-runtime" | "sched-period" | "sched-deadline" => Some(Arity::Value(Role::Own)),
            name => long_flags(
                &[
                    "all-tasks",
                    "batch",
                    "deadline",
                    "fifo",
                    "idle",
                    "other",
                    "rr",
                    "reset-on-fork",
                    "max",
                    "verbose",
                    "help",
                    "version",
                ],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    operands: 1,
    ..WRAPPER
};

const TASKSET: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| flags("achV", c),
        long: |name| long_flags(&["all-tasks", "cpu-list", "help", "version"], name),
        ..WRAPPER_GRAMMAR
    },
    operands: 1,
    ..WRAPPER
};

const CHROOT: Wrapper = Wrapper {
    grammar: Grammar {
        short: |_| None,
        long: |name| match name {
            "groups" | "userspec" => Some(Arity::Value(Role::Own)),
            name => long_flags(&["skip-chdir", "help", "version"], name),
        },
        ..WRAPPER_GRAMMAR
    },
    operands: 1,
    ..WRAPPER
};

const SUDO: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'C' | 'D' | 'g' | 'p' | 'R' | 'r' | 'T' | 't' | 'U' | 'u' | 'a' | 'c' => {
                Some(Arity::Value(Role::Own))
            }
            c => flags("AbEHKknPSVvBNis", c),
        },
        long: |name| match name {
            "close-from" | "chdir" | "group" | "host" | "prompt" | "chroot" | "role" | "type"
            | "command-timeout" | "other-user" | "user" => Some(Arity::Value(Role::Own)),
            "preserve-env" => Some(Arity::Optional(Role::Own)),
            name => long_flags(
                &[
                    "askpass",
                    "background",
                    "bell",
                    "preserve-groups",
                    "non-interactive",
                    "stdin",
                    "set-home",
                    "version",
                    "validate",
                    "remove-timestamp",
                    "reset-timestamp",
                    "help",
                    "login",
                    "shell",
                ],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    assignments: true,
    mode: |name| name.is("is", &["login", "shell"]).then_some(Runs::Shell),
    ..WRAPPER
};

const DOAS: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'u' | 'C' | 'a' => Some(Arity::Value(Role::Own)),
            c => flags("nsL", c),
        },
        ..WRAPPER_GRAMMAR
    },
    mode: |name| name.is("s", &[]).then_some(Runs::Nothing),
    ..WRAPPER
};

const XARGS: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'a' | 'd' | 'E' | 'I' | 'L' | 'n' | 'P' | 's' | 'J' | 'R' | 'S' => {
                Some(Arity::Value(Role::Own))
            }
            'e' | 'i' | 'l' => Some(Arity::Optional(Role::Own)),
            c => flags("0oprtx", c),
        },
        long: |name| match name {
            "arg-file" | "delimiter" | "max-args" | "max-procs" | "max-chars"
            | "process-slot-var" => Some(Arity::Value(Role::Own)),
            "eof" | "replace" | "max-lines" => Some(Arity::Optional(Role::Own)),
            name => long_flags(
                &[
                    "null",
                    "open-tty",
                    "interactive",
                    "no-run-if-empty",
                    "verbose",
                    "exit",
                    "show-limits",
                    "help",
                    "version",
                ],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const PKEXEC: Wrapper = Wrapper {
    grammar: Grammar {
        short: |_| None,
        long: |name| match name {
            "user" => Some(Arity::Value(Role::Own)),
            name => long_flags(
                &["keep-cwd", "disable-internal-agent", "help", "version"],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    ..WRAPPER
};

const WATCH: Wrapper = Wrapper {
    grammar: Grammar {
        short: |c| match c {
            'n' | 'q' => Some(Arity::Value(Role::Own)),
            'd' => Some(Arity::Optional(Role::Own)),
            c => flags("bcCegprtwhvx", c),
        },
        long: |name| match name {
            "interval" | "equexit" => Some(Arity::Value(Role::Own)),
            "differences" => Some(Arity::Optional(Role::Own)),
            name => long_flags(
                &[
                    "beep", "color", "no-color", "errexit", "chgexit", "precise", "no-rerun",
                    "no-title", "no-wrap", "exec", "help", "version",
                ],
                name,
            ),
        },
        ..WRAPPER_GRAMMAR
    },
    runs: Runs::Shell,
    mode: |name| name.is("x", &["exec"]).then_some(Runs::Exec),
    ..WRAPPER
};

/// A wrapper: its options, its own operands and `NAME=VALUE` assignments,
/// then the command it runs.
fn parse_wrapper(args: &[String], at: usize, a: &mut ArgvAnalysis, wrapper: &Wrapper) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &wrapper.grammar);
    let mut operands_left = wrapper.operands;
    let mut runs = wrapper.runs;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } => {
                if let Some(mode) = (wrapper.mode)(&name) {
                    runs = mode;
                }
            }
            Event::Operand(i) if i < n => {
                let arg = args[i].as_str();
                if wrapper.dash_option && arg == "-" && operands_left == wrapper.operands {
                    a.set(i, Role::Own, at);
                    continue;
                }
                if operands_left > 0 {
                    a.set(i, Role::Own, at);
                    operands_left -= 1;
                    continue;
                }
                if wrapper.assignments && literal_equals(arg).is_some() {
                    a.set(i, assignment_role(arg), at);
                    continue;
                }
                return match runs {
                    Runs::Exec => Next::Wrap(i),
                    Runs::Shell => {
                        a.rest(i, Role::Code, at);
                        Next::Done(n)
                    }
                    Runs::Nothing => {
                        a.rest(i, Role::Unknown, at);
                        Next::Done(n)
                    }
                };
            }
            Event::Operand(_) | Event::End(_) => {}
            Event::Unknown => return Next::Done(n),
        }
    }
    Next::Done(n)
}

const FLOCK: Grammar = Grammar {
    short: |c| match c {
        'w' | 'E' => Some(Arity::Value(Role::Own)),
        'c' => Some(Arity::Value(Role::Code)),
        c => flags("sxeunoFhV", c),
    },
    long: |name| match name {
        "timeout" | "conflict-exit-code" => Some(Arity::Value(Role::Own)),
        "command" => Some(Arity::Value(Role::Code)),
        name => long_flags(
            &[
                "shared",
                "exclusive",
                "unlock",
                "nonblock",
                "nb",
                "close",
                "no-fork",
                "verbose",
                "help",
                "version",
            ],
            name,
        ),
    },
    ..WRAPPER_GRAMMAR
};

/// `flock [options] FILE COMMAND...` or `flock [options] FILE -c LINE`,
/// where a shell runs `LINE`.
fn parse_flock(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &FLOCK);
    let mut line_given = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } => line_given |= name.is("c", &["command"]),
            Event::Operand(i) if i < n => {
                a.set(i, Role::Own, at);
                let next = i + 1;
                if line_given {
                    a.rest(next, Role::Unknown, at);
                    return Next::Done(n);
                }
                return match args.get(next).map(String::as_str) {
                    Some("-c" | "--command") => {
                        a.set(next, Role::Own, at);
                        a.rest(next + 1, Role::Code, at);
                        Next::Done(n)
                    }
                    Some(_) => Next::Wrap(next),
                    None => Next::Done(n),
                };
            }
            Event::Operand(_) | Event::End(_) => {}
            Event::Unknown => return Next::Done(n),
        }
    }
    Next::Done(n)
}

const SU: Grammar = Grammar {
    short: |c| match c {
        'c' | 'C' | 's' => Some(Arity::Value(Role::Code)),
        'g' | 'G' | 'w' | 'u' => Some(Arity::Value(Role::Own)),
        c => flags("lmpfPhV", c),
    },
    long: |name| match name {
        "command" | "session-command" | "shell" => Some(Arity::Value(Role::Code)),
        "group" | "supp-group" | "whitelist-environment" | "user" => Some(Arity::Value(Role::Own)),
        name => long_flags(
            &[
                "login",
                "preserve-environment",
                "fast",
                "pty",
                "help",
                "version",
            ],
            name,
        ),
    },
    permute: true,
    ..WRAPPER_GRAMMAR
};

/// `su [options] [-] [USER [ARGUMENT...]]`: the arguments after the user go
/// to the user's login shell, after the `-c` command line when there is one.
fn parse_su(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &SU);
    let mut command = false;
    let mut operands = Vec::new();
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { name, .. } => command |= name.is("cC", &["command", "session-command"]),
            Event::Operand(i) if i < n => {
                if args[i] == "-" && operands.is_empty() {
                    a.set(i, Role::Own, at);
                } else {
                    operands.push(i);
                }
            }
            Event::Operand(_) | Event::End(_) => {}
            Event::Unknown => return Next::Done(n),
        }
    }
    let mut rest = operands.iter();
    if let Some(&user) = rest.next() {
        a.set(user, Role::Own, at);
    }
    let shell_args: Vec<usize> = rest.copied().collect();
    let role = if command { Role::Data } else { Role::Code };
    for &i in &shell_args {
        a.set(i, role, at);
    }
    match (command, shell_args.get(1)) {
        (true, Some(&first)) => Next::Done(first),
        _ => Next::Done(n),
    }
}

/// `wsl [options] [--exec COMMAND...]`; without `--exec`, the default
/// shell parses the command.
fn parse_wsl(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut i = at + 1;
    while i < n {
        match args[i].as_str() {
            "-d" | "--distribution" | "-u" | "--user" | "--cd" | "--shell-type" => {
                a.set(i, Role::Own, at);
                a.set(i + 1, Role::Own, at);
                i += 2;
            }
            "-e" | "--exec" => {
                a.set(i, Role::Own, at);
                return if i + 1 < n {
                    Next::Wrap(i + 1)
                } else {
                    Next::Done(n)
                };
            }
            "--" => {
                a.set(i, Role::Own, at);
                a.rest(i + 1, Role::Code, at);
                return Next::Done(n);
            }
            arg if arg.starts_with('-') => {
                a.rest(i, Role::Unknown, at);
                return Next::Done(n);
            }
            _ => {
                a.rest(i, Role::Code, at);
                return Next::Done(n);
            }
        }
    }
    Next::Done(n)
}

// ---------------------------------------------------------------------------
// Container and cluster CLIs
// ---------------------------------------------------------------------------

const CONTAINER_GLOBAL: Grammar = Grammar {
    short: |c| match c {
        'c' | 'H' | 'l' => Some(Arity::Value(Role::Own)),
        c => flags("Dvhr", c),
    },
    long: |name| match name {
        "config" | "context" | "host" | "log-level" | "tlscacert" | "tlscert" | "tlskey"
        | "connection" | "url" | "identity" | "root" | "runroot" | "storage-driver"
        | "storage-opt" | "cgroup-manager" | "events-backend" | "module" | "ssh" | "tmpdir"
        | "volumepath" | "imagestore" | "network-cmd-path" | "network-config-dir" | "out"
        | "hooks-dir" | "conmon" | "runtime" | "runtime-flag" | "cdi-spec-dir" | "db-backend"
        | "registries-conf" | "namespace" | "address" | "snapshotter" => {
            Some(Arity::Value(Role::Own))
        }
        name => long_flags(
            &[
                "debug",
                "tls",
                "tlsverify",
                "version",
                "help",
                "remote",
                "syslog",
                "transient-store",
            ],
            name,
        ),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: false,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

const CONTAINER_EXEC: Grammar = Grammar {
    short: |c| match c {
        'e' => Some(Arity::Value(Role::Data)),
        'u' | 'w' => Some(Arity::Value(Role::Own)),
        c => flags("ditl", c),
    },
    long: |name| match name {
        "env" => Some(Arity::Value(Role::Data)),
        "env-file" | "user" | "workdir" | "detach-keys" | "preserve-fds" => {
            Some(Arity::Value(Role::Own))
        }
        name => long_flags(
            &[
                "detach",
                "interactive",
                "tty",
                "privileged",
                "latest",
                "help",
            ],
            name,
        ),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: false,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// Read-only sub-commands whose operands are names and filters.
const CONTAINER_DATA_COMMANDS: &[&str] = &[
    "inspect", "logs", "ps", "images", "ls", "top", "port", "stats", "history", "info", "version",
    "search", "diff",
];

const CONTAINER_DATA: Grammar = Grammar {
    short: |c| match c {
        'f' | 'n' => Some(Arity::Value(Role::Own)),
        c => flags("asqltHh", c),
    },
    long: |name| match name {
        "format" | "filter" | "type" | "since" | "until" | "tail" | "last" | "limit" => {
            Some(Arity::Value(Role::Own))
        }
        name => long_flags(
            &[
                "all",
                "size",
                "quiet",
                "latest",
                "details",
                "follow",
                "timestamps",
                "digests",
                "no-trunc",
                "no-stream",
                "human",
                "help",
            ],
            name,
        ),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: true,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// `docker`, `podman`, and `nerdctl`: `exec` runs its command directly in a
/// container, so the command is followed like a wrapper's; read-only
/// sub-commands take names as data; any other sub-command (`run`, `build`,
/// `compose`, `cp`, …) is not modelled.
fn parse_container_cli(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &CONTAINER_GLOBAL);
    let mut subcommand = None;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { .. } | Event::End(_) => {}
            Event::Operand(i) if i < n => {
                if matches!(args[i].as_str(), "container" | "image") && subcommand.is_none() {
                    a.set(i, Role::Own, at);
                    g = Getopt::new(args, at, i + 1, &CONTAINER_GLOBAL);
                    subcommand = Some(i);
                    continue;
                }
                subcommand = Some(i);
                break;
            }
            Event::Operand(_) => break,
            Event::Unknown => return Next::Done(n),
        }
    }
    let Some(i) =
        subcommand.filter(|&i| i < n && !matches!(args[i].as_str(), "container" | "image"))
    else {
        return Next::Done(n);
    };
    a.set(i, Role::Own, at);
    match args[i].as_str() {
        "exec" => {
            let mut g = Getopt::new(args, at, i + 1, &CONTAINER_EXEC);
            let (mut container_seen, mut latest) = (false, false);
            while let Some(event) = g.next(a) {
                match event {
                    Event::Option { name, value } => {
                        latest |= name.is("l", &["latest"]);
                        if name.is("e", &["env"])
                            && let Some(value) = value
                        {
                            let assignment = g.attached().unwrap_or(&args[value]);
                            a.set(value, assignment_role(assignment), at);
                            a.assignment_starts[value] = args[value].len() - assignment.len();
                        }
                    }
                    // With `--latest` there is no container operand.
                    Event::Operand(j) if j < n => {
                        if container_seen || latest {
                            return Next::Wrap(j);
                        }
                        a.set(j, Role::Own, at);
                        container_seen = true;
                    }
                    Event::Operand(_) | Event::End(_) => {}
                    Event::Unknown => return Next::Done(n),
                }
            }
            Next::Done(n)
        }
        command if CONTAINER_DATA_COMMANDS.contains(&command) => {
            let mut g = Getopt::new(args, at, i + 1, &CONTAINER_DATA);
            while let Some(event) = g.next(a) {
                match event {
                    Event::Operand(j) if j < n => a.set(j, Role::Data, at),
                    Event::Unknown => return Next::Done(n),
                    _ => {}
                }
            }
            Next::Done(i + 1)
        }
        _ => {
            a.rest(i, Role::Unknown, at);
            Next::Done(n)
        }
    }
}

const KUBECTL: Grammar = Grammar {
    short: |c| match c {
        'n' | 's' | 'v' | 'l' | 'o' | 'c' | 'f' | 'k' | 'L' => Some(Arity::Value(Role::Own)),
        c => flags("AwpitqRh", c),
    },
    long: |name| match name {
        "namespace"
        | "context"
        | "cluster"
        | "user"
        | "kubeconfig"
        | "server"
        | "token"
        | "as"
        | "as-group"
        | "as-uid"
        | "certificate-authority"
        | "client-certificate"
        | "client-key"
        | "request-timeout"
        | "tls-server-name"
        | "cache-dir"
        | "v"
        | "vmodule"
        | "log-file"
        | "username"
        | "password"
        | "selector"
        | "output"
        | "field-selector"
        | "sort-by"
        | "template"
        | "since"
        | "since-time"
        | "tail"
        | "limit-bytes"
        | "container"
        | "chunk-size"
        | "label-columns"
        | "filename"
        | "kustomize"
        | "subresource"
        | "max-log-requests"
        | "raw"
        | "pod-running-timeout"
        | "profile"
        | "profile-output" => Some(Arity::Value(Role::Own)),
        name => long_flags(
            &[
                "all-namespaces",
                "watch",
                "watch-only",
                "show-labels",
                "no-headers",
                "previous",
                "timestamps",
                "stdin",
                "tty",
                "quiet",
                "insecure-skip-tls-verify",
                "ignore-not-found",
                "all-containers",
                "show-kind",
                "show-managed-fields",
                "recursive",
                "prefix",
                "ignore-errors",
                "warnings-as-errors",
                "match-server-version",
                "disable-compression",
                "follow",
                "help",
            ],
            name,
        ),
    },
    cluster: true,
    whole: NO_WHOLE,
    plus: false,
    permute: true,
    attached_long_is_own: false,
    value_from_next_arg: false,
    value_skips_options: false,
    dash_ends_options: false,
    plus_ends_options: false,
};

/// Read-only `kubectl` sub-commands whose operands are names.
const KUBECTL_DATA_COMMANDS: &[&str] = &[
    "get",
    "describe",
    "logs",
    "top",
    "explain",
    "api-resources",
    "api-versions",
    "version",
    "cluster-info",
    "events",
    "auth",
];

/// `kubectl` and `oc`: `exec POD -- COMMAND` runs its command directly in a
/// container, so the command is followed like a wrapper's; read-only
/// sub-commands take names as data; any other sub-command or plugin is not
/// modelled. Flags may appear anywhere.
fn parse_kubectl(args: &[String], at: usize, a: &mut ArgvAnalysis) -> Next {
    let n = args.len();
    let mut g = Getopt::new(args, at, at + 1, &KUBECTL);
    let mut subcommand: Option<usize> = None;
    let mut pod_seen = false;
    let mut after_end = false;
    while let Some(event) = g.next(a) {
        match event {
            Event::Option { .. } => {}
            Event::End(_) => after_end = true,
            Event::Operand(i) if i < n => {
                let Some(command) = subcommand.map(|c| args[c].as_str()) else {
                    a.set(i, Role::Own, at);
                    subcommand = Some(i);
                    if args[i] != "exec" && !KUBECTL_DATA_COMMANDS.contains(&args[i].as_str()) {
                        a.rest(i, Role::Unknown, at);
                        return Next::Done(n);
                    }
                    continue;
                };
                if command != "exec" {
                    a.set(i, Role::Data, at);
                    continue;
                }
                if after_end || pod_seen {
                    return Next::Wrap(i);
                }
                a.set(i, Role::Own, at);
                pod_seen = true;
            }
            Event::Operand(_) => break,
            Event::Unknown => return Next::Done(n),
        }
    }
    Next::Done(subcommand.map_or(n, |c| c + 1))
}

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------

/// Variables that make shells, interpreters, linkers, or tools load or run
/// code, compared without regard to case.
const LOADER_VARIABLES: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "IFS",
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SHELL",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "BROWSER",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "CLASSPATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "TCLLIBPATH",
    "ZDOTDIR",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "PSMODULEPATH",
];

/// Prefixes of variable families that load code (`LD_PRELOAD`,
/// `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5OPT`, …).
const LOADER_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "PYTHON",
    "NODE_",
    "PERL",
    "RUBY",
    "LUA_",
    "PHP",
    "GIT_",
    "R_",
    "DENO_",
    "BUN_",
    "LESS",
];

fn loads_code(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    LOADER_VARIABLES.contains(&name.as_str())
        || LOADER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// The role of a `NAME=VALUE` assignment a wrapper puts in the
/// environment of the command it runs. Without an `=`, a reference gives
/// the whole assignment.
fn assignment_role(arg: &str) -> Role {
    match literal_equals(arg).map(|at| (&arg[..at], &arg[at + 1..])) {
        Some((name, _)) if has_result_ref(name) || name.is_empty() => Role::LoaderVariable,
        Some((name, value)) if loads_code(name) && has_result_ref(value) => Role::LoaderVariable,
        Some(_) => Role::Data,
        None if has_result_ref(arg) => Role::LoaderVariable,
        None => Role::Data,
    }
}

/// The byte offset of the first `=` outside every `${...}` reference. An `=`
/// inside a reference is gone once it renders, so it cannot make the
/// argument an assignment.
fn literal_equals(arg: &str) -> Option<usize> {
    let mut pos = 0;
    for (range, _) in template_refs(arg) {
        if let Some(at) = arg[pos..range.start].find('=') {
            return Some(pos + at);
        }
        pos = range.end;
    }
    arg[pos..].find('=').map(|at| pos + at)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The program's file name, lowercased, without a directory or a Windows
/// executable extension.
fn program_name(path: &str) -> String {
    let base = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    for ext in [".exe", ".com"] {
        if let Some(stem) = base.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    base
}

/// `text` with its `${ENV_VAR}` references expanded and every other
/// reference kept as written.
fn resolve_env(text: &str) -> String {
    let mut out = String::new();
    let mut pos = 0;
    for (range, reference) in template_refs(text) {
        out.push_str(&text[pos..range.start]);
        match reference {
            TemplateRef::Env(name) => out.push_str(&std::env::var(name).unwrap_or_default()),
            TemplateRef::Result(_) => out.push_str(&text[range.clone()]),
        }
        pos = range.end;
    }
    out.push_str(&text[pos..]);
    out
}

pub(crate) fn has_result_ref(text: &str) -> bool {
    template_refs(text).any(|(_, r)| matches!(r, TemplateRef::Result(_)))
}

/// Whether the first character `template` renders to comes from a result
/// reference: environment references before it that render empty leave
/// the event value first.
fn first_char_from_result(template: &str) -> bool {
    let mut pos = 0;
    for (range, reference) in template_refs(template) {
        if range.start != pos {
            return false;
        }
        match reference {
            TemplateRef::Result(_) => return true,
            TemplateRef::Env(name) if std::env::var(name).unwrap_or_default().is_empty() => {
                pos = range.end;
            }
            TemplateRef::Env(_) => return false,
        }
    }
    false
}

/// Whether `c` is a dash a program may read as the start of an option: `-`,
/// or the en dash, em dash, or horizontal bar PowerShell also accepts.
fn is_dash(c: char) -> bool {
    matches!(c, '-' | '\u{2013}' | '\u{2014}' | '\u{2015}')
}

fn starts_with_dash(value: &str) -> bool {
    value.starts_with(is_dash)
}

/// Why a rendered argv would hand an option to the program that receives
/// it: an argument whose first character comes from a result reference
/// renders to a value starting with a dash (or `+`, for a shell that reads
/// `+` options), and no literal `--` of that program comes before it.
pub(crate) fn leading_dash_problem(
    argv: &[String],
    rendered: &[String],
    analysis: &ArgvAnalysis,
) -> Option<String> {
    for (i, (template, value)) in argv.iter().zip(rendered).enumerate().skip(1) {
        let option =
            starts_with_dash(value) || (value.starts_with('+') && analysis.reads_plus_options(i));
        if !option || !first_char_from_result(template) || analysis.role(i) == Role::OptionValue {
            continue;
        }
        let start = analysis.args_start().min(i);
        if (start..i).any(|j| argv[j] == "--" && !analysis.is_option_value(j)) {
            continue;
        }
        let lead = value.chars().next().unwrap_or_default();
        return Some(format!(
            "command[{i}] starts with '{lead}' from an event value, so the program could read it as an option; put \"--\" before it if the program accepts one"
        ));
    }
    None
}

/// Render `argv` with every result reference replaced by `value`, and
/// report whether the leading-dash check refuses the result rendered with its
/// environment references expanded, as the enricher renders it, for the argv
/// fuzz target.
#[doc(hidden)]
pub fn command_argv_render(argv: &[String], value: &str) -> (Vec<String>, bool) {
    let render = |expand_env: bool| -> Vec<String> {
        argv.iter()
            .map(|arg| {
                let mut out = String::new();
                let mut pos = 0;
                for (range, reference) in template_refs(arg) {
                    out.push_str(&arg[pos..range.start]);
                    match reference {
                        TemplateRef::Result(_) => out.push_str(value),
                        TemplateRef::Env(name) if expand_env => {
                            out.push_str(&std::env::var(name).unwrap_or_default())
                        }
                        TemplateRef::Env(_) => out.push_str(&arg[range.clone()]),
                    }
                    pos = range.end;
                }
                out.push_str(&arg[pos..]);
                out
            })
            .collect()
    };
    let refused = leading_dash_problem(argv, &render(true), &analyze(argv)).is_some();
    (render(false), refused)
}

/// `argv` with its environment references expanded and its result
/// references kept, as the analyzer reads it, for the argv fuzz target.
#[doc(hidden)]
pub fn command_argv_expand_env(argv: &[String]) -> Vec<String> {
    argv.iter().map(|arg| resolve_env(arg)).collect()
}

/// The role names of every argument, for the argv fuzz target.
#[doc(hidden)]
pub fn command_argv_roles(argv: &[String]) -> (Vec<&'static str>, usize) {
    let analysis = analyze(argv);
    let names = analysis
        .roles
        .iter()
        .map(|role| match role {
            Role::Program => "program",
            Role::Own => "own",
            Role::Code => "code",
            Role::LoaderVariable => "loader-variable",
            Role::Data => "data",
            Role::OptionValue => "option-value",
            Role::Unknown => "unknown",
        })
        .collect();
    (names, analysis.args_start)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(argv: &[&str]) -> Vec<String> {
        argv.iter().map(|s| s.to_string()).collect()
    }

    fn problem(argv: &[&str]) -> Option<String> {
        command_argv_problem(&owned(argv), &HashMap::new())
    }

    fn rejected(argv: &[&str]) {
        assert!(problem(argv).is_some(), "{argv:?} should be rejected");
    }

    fn accepted(argv: &[&str]) {
        assert_eq!(problem(argv), None, "{argv:?} should load");
    }

    /// The leading-dash guard's verdict for `argv` with every reference
    /// rendered as `value`.
    fn guard(argv: &[&str], value: &str) -> Option<String> {
        let argv = owned(argv);
        let rendered: Vec<String> = argv
            .iter()
            .map(|arg| {
                let mut out = arg.clone();
                for (range, reference) in template_refs(arg).collect::<Vec<_>>().into_iter().rev() {
                    if matches!(reference, TemplateRef::Result(_)) {
                        out.replace_range(range, value);
                    }
                }
                out
            })
            .collect();
        leading_dash_problem(&argv, &rendered, &analyze(&argv))
    }

    const V: &str = "${detection.fields.Host}";

    #[test]
    fn arguments_to_ordinary_programs_are_data() {
        accepted(&["/usr/local/bin/check-ip-rep", V]);
        accepted(&["whois", "--", V]);
        accepted(&["/bin/echo", &format!("host={V}")]);
        accepted(&["kubectl", "get", "pod", V, "-o", "json"]);
    }

    #[test]
    fn the_program_cannot_come_from_a_result() {
        assert!(problem(&[V]).unwrap().contains("command[0]"));
        rejected(&["/opt/${detection.fields.Tool}/run"]);
        assert!(problem(&["env", "A=1", V]).unwrap().contains("command[2]"));
        assert!(
            problem(&["timeout", "5", V, "x"])
                .unwrap()
                .contains("command[2]")
        );
        assert!(
            problem(&["busybox", V, "x"])
                .unwrap()
                .contains("command[1]")
        );
        // SAFETY: the variable name is unique to this test.
        unsafe { std::env::set_var("RSIGMA_TEST_ARGV_TOOL", "/usr/bin/lookup") };
        accepted(&["${RSIGMA_TEST_ARGV_TOOL}", V]);
    }

    #[test]
    fn shell_scripts_cannot_use_results() {
        for argv in [
            vec!["sh", "-c", "lookup ${detection.fields.Host}"],
            vec!["/bin/bash", "-ec", "lookup '${detection.fields.Host}'"],
            vec!["bash", "-o", "pipefail", "-c", "x ${detection.fields.Host}"],
            vec!["bash", "--norc", "-c", "x ${detection.fields.Host}"],
            vec!["zsh", "${detection.fields.Host}"],
            vec!["ksh", "-R", "db", "${detection.fields.Host}"],
            vec!["fish", "--command=echo ${detection.fields.Host}"],
            vec!["tcsh", "-fc", "echo ${detection.fields.Host}"],
            vec!["env", "FOO=1", "sh", "-c", "echo ${detection.fields.Host}"],
            vec![
                "timeout",
                "-s",
                "KILL",
                "5",
                "sh",
                "-c",
                "echo ${detection.fields.Host}",
            ],
            vec![
                "sudo",
                "-u",
                "nobody",
                "bash",
                "-c",
                "echo ${detection.fields.Host}",
            ],
            vec!["busybox", "sh", "-c", "echo ${detection.fields.Host}"],
            vec!["cmd.exe", "/C", "echo", "${detection.fields.Host}"],
            vec![
                "C:\\Windows\\System32\\cmd.exe",
                "/s",
                "/c",
                "tool ${detection.fields.Host}",
            ],
            vec!["cmd", "/ctool", "${detection.fields.Host}"],
            vec![
                "pwsh",
                "-NoProfile",
                "-Command",
                "Write-Output ${detection.fields.Host}",
            ],
            vec![
                "pwsh",
                "-nop",
                "-c",
                "Write-Output ${detection.fields.Host}",
            ],
            vec!["pwsh", "-Comm", "Write-Output ${detection.fields.Host}"],
            vec!["powershell", "${detection.fields.Host}"],
            vec!["powershell.exe", "-EncodedCommand", V],
            vec!["env", "-S", "sh -c ${detection.fields.Host}"],
            vec!["su", "nobody", "-c", "id ${detection.fields.Host}"],
            vec!["su", "nobody", V],
            vec!["watch", "-n", "5", "lookup", V],
            vec!["wsl", "lookup", V],
            vec!["ssh", "bastion", "lookup", V],
        ] {
            rejected(&argv);
        }
    }

    #[test]
    fn shell_positional_parameters_are_data() {
        accepted(&["sh", "-c", "lookup \"$1\"", "sh", V]);
        accepted(&["bash", "-ec", "lookup \"$1\"", "--", V]);
        accepted(&["bash", "-s", V]);
        accepted(&["pwsh", "-File", "/opt/lookup.ps1", "-Host", V]);
        accepted(&["pwsh", "/opt/lookup.ps1", V]);
        accepted(&["su", "nobody", "-c", "lookup \"$1\"", "sh", V]);
        accepted(&["fish", "-c", "lookup $argv[1]", V]);
        accepted(&["watch", "-x", "lookup", V]);
        accepted(&["wsl", "--exec", "lookup", V]);
    }

    #[test]
    fn interpreter_code_cannot_use_results() {
        for argv in [
            vec!["python3", "-c", "print('${detection.fields.Host}')"],
            vec!["python3", "-cprint('${detection.fields.Host}')"],
            vec!["python3", "-Bc", "print('${detection.fields.Host}')"],
            vec!["python3", "-m", "${detection.fields.Host}"],
            vec!["python3", "${detection.fields.Host}"],
            vec!["python3", "-W", V, "/opt/x.py"],
            vec!["py", "-c", V],
            vec!["perl", "-w", "-e", "print qq(${detection.fields.Host})"],
            vec!["perl", "-lne", "print qq(${detection.fields.Host})"],
            vec!["perl", "-M${detection.fields.Host}", "/opt/x.pl"],
            vec!["ruby", "-e", "puts '${detection.fields.Host}'"],
            vec!["ruby", "-r", V, "/opt/x.rb"],
            vec!["node", "--eval", "console.log('${detection.fields.Host}')"],
            vec!["node", "--eval=console.log('${detection.fields.Host}')"],
            vec!["node", "--require", V, "/opt/x.js"],
            vec!["node", "--max-old-space-size=64", V],
            vec!["php", "-r", "echo '${detection.fields.Host}';"],
            vec!["php", "-d", V, "/opt/x.php"],
            vec![
                "osascript",
                "-e",
                "display dialog \"${detection.fields.Host}\"",
            ],
            vec!["Rscript", "-e", V],
            vec!["tclsh", V],
            vec!["expect", "-c", V, "/opt/x.exp"],
            vec!["deno", "eval", V],
            vec!["deno", "run", "-A", V],
            vec!["deno", "task", "lookup", V],
            vec!["bun", "run", V],
            vec!["bun", "-e", V],
            vec!["awk", "-F", ",", "/${detection.fields.Host}/"],
            vec!["sed", "-n", "-e", "s/${detection.fields.Host}//p"],
            vec!["sed", "s/${detection.fields.Host}//"],
            vec!["jq", "--arg", "h", "x", ".[\"${detection.fields.Host}\"]"],
        ] {
            rejected(&argv);
        }
    }

    #[test]
    fn interpreter_arguments_are_data() {
        accepted(&["python3", "/opt/lookup.py", V]);
        accepted(&["python3", "-B", "-X", "utf8", "/opt/lookup.py", V]);
        accepted(&["python3", "-c", "import sys; print(sys.argv[1])", V]);
        accepted(&["python3", "-", V]);
        accepted(&["perl", "-e", "print $ARGV[0]", V]);
        accepted(&["perl", "-e", "print $ARGV[0]", "--", V]);
        accepted(&["ruby", "-e", "puts ARGV[0]", V]);
        accepted(&["node", "/opt/lookup.js", V]);
        accepted(&["node", "--no-warnings", "/opt/lookup.js", V]);
        accepted(&["node", "-e", "console.log(process.argv[1])", V]);
        accepted(&["php", "/opt/lookup.php", V]);
        accepted(&["lua", "/opt/lookup.lua", V]);
        accepted(&["deno", "run", "--allow-net", "/opt/lookup.ts", V]);
        accepted(&["bun", "run", "/opt/lookup.ts", V]);
        accepted(&["awk", "-v", &format!("h={V}"), "$1 == h", "/var/db"]);
        accepted(&["jq", "-n", "--arg", "h", V, "$h"]);
        accepted(&["jq", "-n", "$ARGS.positional[0]", "--args", V]);
        accepted(&["jq", "-r", ".[$h]", "--arg", "h", V, "/var/db.json"]);
        accepted(&["yq", "eval", ".a", V]);
        accepted(&["sed", "-e", "s/a/b/", V]);
    }

    /// Each argv shape the option grammar used to read wrongly, letting a
    /// reference reach code.
    #[test]
    fn short_option_groups_are_read_letter_by_letter() {
        rejected(&["node", "-pe", V]);
        rejected(&["python3", "-Ic", V]);
        rejected(&["ruby", "-we", V]);
    }

    #[test]
    fn an_option_value_before_the_code_flag_is_skipped() {
        rejected(&["osascript", "-l", "JavaScript", "-e", V]);
        rejected(&["ruby", "-C", "/tmp", "-e", V]);
        rejected(&["lua", "-l", "socket", "-e", V]);
        rejected(&["lua", "-l", "socket", V]);
    }

    /// A `--` taken as an option's value does not end the options.
    #[test]
    fn a_double_dash_option_value_does_not_end_the_options() {
        let refused = |argv: &[&str], value: &str| command_argv_render(&owned(argv), value).1;
        assert!(refused(&["docker", "inspect", "-n", "--", "web", V], "-cl"));
        assert!(refused(&["docker", "logs", "--tail", "--", V], "-f"));
        assert!(!refused(&["docker", "inspect", "-n", "x", "--", V], "-cl"));
        assert!(!refused(&["docker", "inspect", "--", V], "-cl"));
    }

    #[test]
    fn a_plus_value_for_a_shell_is_checked_like_a_dash() {
        let refused = |argv: &[&str], value: &str| command_argv_render(&owned(argv), value).1;
        assert!(refused(&["env", "-", "sh", "-s", V], "+o"));
        assert!(refused(&["sh", "-s", V], "+x"));
        for argv in [&["sh", "-s", "--", V][..], &["lookup", "--", V]] {
            assert_eq!(refused(argv, "+o"), refused(argv, "-o"), "{argv:?}");
        }
        assert!(!refused(&["lookup", V], "+1555"));
        let argv = owned(&["sh", "-s", V]);
        let problem = leading_dash_problem(&argv, &owned(&["sh", "-s", "+o"]), &analyze(&argv));
        assert!(problem.unwrap().contains("starts with '+'"));
    }

    /// An environment reference that expands to nothing leaves the event
    /// value at the start of the argument.
    #[test]
    fn an_empty_environment_reference_before_the_value_is_checked_for_a_dash() {
        let argv = owned(&[
            "kubectl",
            "get",
            "${RSIGMA_TEST_UNSET_PREFIX}${detection.fields.Host}",
        ]);
        let rendered = owned(&["kubectl", "get", "-c"]);
        assert!(leading_dash_problem(&argv, &rendered, &analyze(&argv)).is_some());
        assert!(command_argv_render(&argv, "-c").1);
        assert!(!command_argv_render(&argv, "pods").1);
    }

    #[test]
    fn a_value_option_at_the_end_keeps_the_argument_start_in_range() {
        for argv in [
            &["pwsh", "-NoProfile", "-F"][..],
            &["pwsh", "-File"],
            &["powershell", "-CommandWithArgs"],
        ] {
            let (roles, start) = command_argv_roles(&owned(argv));
            assert_eq!(roles.len(), argv.len());
            assert!(start <= argv.len(), "{argv:?}: {start}");
        }
    }

    /// An `=` inside a reference disappears when it renders, so the argument
    /// is the command the wrapper runs, not an assignment.
    #[test]
    fn an_equals_sign_inside_a_reference_does_not_make_an_assignment() {
        rejected(&["sudo", "VAR=1", "sh${detection.{d=x}"]);
        rejected(&["env", "${detection.fields.a=b}"]);
        rejected(&["env", "${detection.fields.a=b}x", "y"]);
        accepted(&["env", "A=${detection.fields.a=b}", "lookup"]);
        assert_eq!(literal_equals("a${x=y}b=c"), Some(8));
        assert_eq!(literal_equals("${x=y}"), None);
        assert_eq!(literal_equals("k=${x}"), Some(1));
    }

    #[test]
    fn wrapper_long_options_and_assignments_are_followed() {
        rejected(&["sudo", "--user", "svc", "sh", "-c", V]);
        rejected(&["sudo", "--user=svc", "sh", "-c", V]);
        rejected(&["sudo", "VAR=1", "sh", "-c", V]);
        rejected(&["sudo", "-i", "lookup", V]);
        rejected(&["flock", "-w", "5", "/tmp/lock", "sh", "-c", V]);
        rejected(&["flock", "/tmp/lock", "-c", V]);
        rejected(&["chroot", "--userspec", "svc", "/", "sh", "-c", V]);
        rejected(&["env", "-", "sh", "-c", V]);
        rejected(&["env", "--chdir", "/tmp", "sh", "-c", V]);
        rejected(&["nice", "-n", "10", "sh", "-c", V]);
        rejected(&["xargs", "-I", "{}", "sh", "-c", V]);
    }

    #[test]
    fn attached_option_values_are_code() {
        rejected(&["env", &format!("-Ssh -c {V}")]);
        rejected(&["env", &format!("--split-string=sh -c {V}")]);
        rejected(&["awk", &format!("--source={{print \"{V}\"}}")]);
        rejected(&["gawk", &format!("-e{{print \"{V}\"}}")]);
        rejected(&["sed", &format!("--expression=s/{V}//")]);
        rejected(&["sed", &format!("-es/{V}//")]);
    }

    #[test]
    fn options_and_sub_commands_before_the_program_are_skipped() {
        rejected(&["jq", "--args", V]);
        rejected(&["jq", "-n", "--argfile", "a", "/tmp/a.json", V]);
        rejected(&["jq", "--slurpfile", "a", "/tmp/a.json", V]);
        rejected(&["jq", "-f", V]);
        rejected(&["jq", "-n", "-L", V, ".x"]);
        rejected(&["yq", "eval", V]);
        rejected(&["yq", "eval-all", "-i", V, "/tmp/x.yaml"]);
        rejected(&[
            "gawk",
            "-i",
            "inplace",
            &format!("{{print \"{V}\"}}"),
            "/tmp/x",
        ]);
        rejected(&["gawk", "-l", "ordchr", V]);
        rejected(&["mawk", "-W", "exec", V]);
    }

    #[test]
    fn wrapper_operands_are_the_wrappers_own() {
        rejected(&["sudo", "-u", V, "lookup"]);
        rejected(&["timeout", V, "lookup"]);
        rejected(&["chroot", V, "lookup"]);
        rejected(&["nice", "-n", V, "lookup"]);
        rejected(&["taskset", V, "lookup"]);
    }

    #[test]
    fn unknown_options_of_known_programs_fail_closed() {
        let message = problem(&["python3", "--frobnicate", "/opt/x.py", V]).unwrap();
        assert!(message.contains("cannot tell how python3"), "{message}");
        rejected(&["env", "--frobnicate", "lookup", V]);
        rejected(&["sudo", "-e", "/etc/hosts", V]);
        rejected(&["ionice", "-p", "1", V]);
        rejected(&["perl", &format!("-{V}"), "/opt/x.pl"]);
        rejected(&["jq", &format!("--{V}"), "."]);
    }

    #[test]
    fn wrapped_commands_are_followed() {
        accepted(&["timeout", "5", "lookup", V]);
        accepted(&["timeout", "--signal=KILL", "5", "lookup", V]);
        accepted(&["sudo", "-u", "svc", "--", "lookup", V]);
        accepted(&["sudo", "-n", "-u", "svc", "VAR=1", "lookup", V]);
        accepted(&["env", "-i", "PATH=/usr/bin", "lookup", V]);
        accepted(&["env", "-", "lookup", V]);
        accepted(&["env", &format!("HOST={V}"), "lookup"]);
        accepted(&["nice", "-10", "lookup", V]);
        accepted(&["flock", "-w", "5", "/tmp/lock", "lookup", V]);
        accepted(&["chroot", "--userspec=svc", "/srv", "lookup", V]);
        accepted(&["xargs", "-0", "lookup", V]);
        accepted(&["stdbuf", "-o", "L", "lookup", V]);
        accepted(&["busybox", "nslookup", V]);
        accepted(&["nohup", "lookup", V]);
    }

    #[test]
    fn container_and_cluster_clis_are_modelled() {
        accepted(&["docker", "inspect", "--format", "{{.State.Status}}", V]);
        accepted(&["docker", "logs", "--tail", "50", V]);
        accepted(&["podman", "container", "inspect", V]);
        accepted(&["docker", "exec", "-u", "svc", "web", "lookup", V]);
        accepted(&[
            "docker",
            "exec",
            "-e",
            &format!("HOST={V}"),
            "web",
            "lookup",
        ]);
        accepted(&["kubectl", "get", "pod", V, "-n", "prod", "-o", "json"]);
        accepted(&["kubectl", "-n", "prod", "describe", "node", V]);
        accepted(&["kubectl", "exec", "web-0", "-c", "app", "--", "lookup", V]);
        accepted(&["oc", "logs", V, "--tail", "20"]);

        rejected(&["docker", "exec", "web", "sh", "-c", V]);
        rejected(&["docker", "exec", V, "lookup"]);
        rejected(&[
            "docker",
            "exec",
            "-e",
            &format!("LD_PRELOAD={V}"),
            "web",
            "lookup",
        ]);
        rejected(&["docker", "-H", V, "ps"]);
        rejected(&["docker", "run", "--rm", "alpine", "echo", V]);
        rejected(&["docker", "compose", "run", "app", V]);
        rejected(&["docker", "inspect", "--format", V, "web"]);
        rejected(&["kubectl", "exec", "web-0", "--", "sh", "-c", V]);
        rejected(&["kubectl", "exec", V, "--", "lookup"]);
        rejected(&["kubectl", "get", "pod", "--server", V]);
        rejected(&["kubectl", "run", "x", "--image", "alpine", "--", V]);
        rejected(&["kubectl", "debug", "node/x", "--", V]);
        rejected(&["kubectl", "frobnicate", V]);
    }

    #[test]
    fn loader_variables_cannot_use_results() {
        let message = problem(&["env", &format!("LD_PRELOAD={V}"), "lookup"]).unwrap();
        assert!(message.contains("sets LD_PRELOAD"), "{message}");
        rejected(&["sudo", &format!("BASH_ENV={V}"), "bash", "/opt/x.sh"]);
        rejected(&["env", &format!("{V}=1"), "lookup"]);
        accepted(&["env", "LD_PRELOAD=/opt/hook.so", "lookup", V]);

        let argv = owned(&["lookup"]);
        for name in [
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "path",
            "Perl5Opt",
            "GIT_SSH_COMMAND",
        ] {
            let env = HashMap::from([(name.to_string(), V.to_string())]);
            let message = command_argv_problem(&argv, &env).unwrap();
            assert!(message.contains(name), "{message}");
        }
        let env = HashMap::from([("HOST".to_string(), V.to_string())]);
        assert_eq!(command_argv_problem(&argv, &env), None);
    }

    #[test]
    fn cmd_cannot_expand_a_result_from_the_environment() {
        let argv = owned(&["cmd", "/c", "echo %HOST%"]);
        let env = HashMap::from([("HOST".to_string(), V.to_string())]);
        assert!(
            command_argv_problem(&argv, &env)
                .unwrap()
                .contains("%HOST%")
        );
        let argv = owned(&["cmd", "/V:ON", "/c", "echo !HOST!"]);
        assert!(command_argv_problem(&argv, &env).is_none());
    }

    #[test]
    fn a_leading_result_reference_is_detected() {
        assert!(first_char_from_result("${detection.fields.Host}"));
        assert!(first_char_from_result("${detection.fields.Host}.example"));
        assert!(!first_char_from_result("--host=${detection.fields.Host}"));
        assert!(!first_char_from_result("${HOME}/x"));
    }

    #[test]
    fn only_a_double_dash_of_the_receiving_program_ends_its_options() {
        assert!(guard(&["sudo", "--", "lookup", V], "-x").is_some());
        assert!(guard(&["sudo", "-u", "svc", "--", "lookup", V], "-x").is_some());
        assert!(guard(&["env", "--", "lookup", V], "-x").is_some());
        assert!(guard(&["timeout", "5", "--", "lookup", V], "-x").is_some());
        assert!(guard(&["sh", "-c", "lookup \"$1\"", "--", V], "-x").is_some());

        assert!(guard(&["sudo", "--", "lookup", "--", V], "-x").is_none());
        assert!(guard(&["lookup", "--", V], "-x").is_none());
        assert!(guard(&["sh", "-c", "lookup -- \"$1\"", "sh", "--", V], "-x").is_none());
        assert!(guard(&["perl", "-e", "print $ARGV[0]", "--", V], "-x").is_none());
        assert!(guard(&["python3", "/opt/x.py", "--", V], "-x").is_none());
        assert!(guard(&["lookup", V], "x").is_none());
    }

    #[test]
    fn values_of_options_are_taken_verbatim() {
        assert!(guard(&["jq", "-n", "--arg", "h", V, "$h"], "-x").is_none());
        assert!(guard(&["lookup", V], "-x").is_some());
    }

    #[test]
    fn roles_are_reported_for_every_argument() {
        let (roles, start) = command_argv_roles(&owned(&["timeout", "5", "lookup", "-v", V]));
        assert_eq!(roles, ["program", "own", "program", "data", "data"]);
        assert_eq!(start, 3);
    }

    const X: &str = "${detection.fields.x}";

    #[test]
    fn rejects_bash_euoc_cluster() {
        rejected(&["bash", "-euoc", "pipefail", "echo ${detection.fields.x}"]);
    }

    #[test]
    fn rejects_bash_shopt_c_cluster() {
        rejected(&["bash", "-Oc", "extglob", "echo ${detection.fields.x}"]);
    }

    #[test]
    fn rejects_sh_oc_cluster() {
        rejected(&["sh", "-oc", "errexit", X]);
    }

    #[test]
    fn rejects_dash_and_ash_clusters() {
        rejected(&["dash", "-oc", "errexit", X]);
        rejected(&["ash", "-xoc", "errexit", X]);
        rejected(&["busybox", "ash", "-oc", "errexit", X]);
        rejected(&["rbash", "-ooc", "errexit", "nounset", X]);
    }

    #[test]
    fn rejects_tcsh_cf() {
        rejected(&["tcsh", "-cf", "echo ${detection.fields.x}"]);
    }

    #[test]
    fn rejects_tcsh_fc() {
        rejected(&["tcsh", "-fc", "echo ${detection.fields.x}"]);
    }

    #[test]
    fn rejects_csh_c_mid_group() {
        rejected(&["csh", "-fcb", "echo ${detection.fields.x}"]);
    }

    /// Each `-c` takes the next argument, and the last one is the command.
    #[test]
    fn rejects_csh_repeated_c() {
        rejected(&["tcsh", "-cc", "echo", X]);
        rejected(&["csh", "-c", "echo", "-c", X]);
    }

    /// BSD `csh` reads `--` as an empty option group, not as the end of
    /// the options.
    #[test]
    fn rejects_csh_double_dash_then_c() {
        rejected(&["csh", "--", "-c", X]);
        rejected(&["tcsh", "--", "-fc", X]);
    }

    /// An option word is read as the program receives it, with its
    /// environment references expanded. One that expands to a lone `-` ends
    /// the options of `csh` and `tcsh`, so it is the script and what follows
    /// is the script's `argv`, while `sh` reads the argument after a lone
    /// `-` as the script.
    #[test]
    fn reads_option_words_with_environment_references_expanded() {
        for shell in ["csh", "tcsh"] {
            accepted(&[shell, "-${\0h\0${d}", X]);
            accepted(&[shell, "-${RSIGMA_TEST_UNSET_CSH}", X]);
            accepted(&[shell, "-f${RSIGMA_TEST_UNSET_CSH}", "script.csh", X]);
            rejected(&[shell, "-f${RSIGMA_TEST_UNSET_CSH}", X]);
        }
        for shell in ["sh", "bash", "dash", "zsh", "ksh"] {
            rejected(&[shell, "-${RSIGMA_TEST_UNSET_CSH}", X]);
        }
        // SAFETY: the variable name is unique to this test.
        unsafe { std::env::set_var("RSIGMA_TEST_CSH_FLAGS", "fc") };
        for shell in ["csh", "tcsh"] {
            rejected(&[shell, "-${RSIGMA_TEST_CSH_FLAGS}", X]);
            accepted(&[shell, "-${RSIGMA_TEST_CSH_FLAGS}", "lookup $1", X]);
        }
    }

    /// An option word holding a result reference, a NUL, or a letter the
    /// parser does not know is not read as options, so a reference in it or
    /// after it is refused: BSD `csh` ignores letters it does not know, so
    /// the argument after `-fz` is its script.
    #[test]
    fn refuses_option_words_it_cannot_read() {
        for shell in ["csh", "tcsh", "sh", "bash", "dash", "zsh", "ksh", "perl"] {
            rejected(&[shell, "-${detection.fields.x}", "script"]);
            rejected(&[shell, "-f${detection.fields.x}", "script"]);
            rejected(&[shell, "-\0", X]);
            rejected(&[shell, "-f\0", X]);
        }
        for shell in ["csh", "tcsh"] {
            rejected(&[shell, "-fz", X]);
            rejected(&[shell, "-D", X]);
            rejected(&[shell, "-f\u{e9}", X]);
        }
    }

    #[test]
    fn accepts_csh_argv_after_command() {
        accepted(&["tcsh", "-fc", "lookup $argv[1]", X]);
        accepted(&["csh", "-cf", "lookup $1", X]);
    }

    #[test]
    fn rejects_perl_le_then_e() {
        rejected(&["perl", "-le", "print 1", "-e", X]);
    }

    #[test]
    fn rejects_perl_lne_then_e() {
        rejected(&["perl", "-lne", "1", "-e", X]);
    }

    #[test]
    fn rejects_perl_0777e() {
        rejected(&["perl", "-0777e", X]);
    }

    #[test]
    fn rejects_perl_digit_switches_before_e() {
        rejected(&["perl", "-l0e", X]);
        rejected(&["perl", "-l012ne", "1", "-e", X]);
        rejected(&["perl", "-00e", X]);
        rejected(&["perl", "-0777e", "1", "-e", X]);
        rejected(&["perl", "-0x41", "-e", X]);
    }

    #[test]
    fn rejects_zsh_emulate_c() {
        rejected(&["zsh", "--emulate", "sh", "-c", X]);
    }

    #[test]
    fn rejects_bash_unknown_long_option() {
        rejected(&["bash", "--frobnicate", "-c", X]);
    }

    #[test]
    fn accepts_bash_c_with_data_arg() {
        accepted(&["bash", "-c", "echo \"$1\"", "sh", X]);
    }

    #[test]
    fn accepts_perl_e_with_argv_data() {
        accepted(&["perl", "-e", "print @ARGV", "--", X]);
    }

    #[test]
    fn accepts_perl_digit_switches_with_argv_data() {
        accepted(&["perl", "-le", "print $ARGV[0]", X]);
        accepted(&["perl", "-0777ne", "print", X]);
    }

    /// A lone `-` or `+` ends a shell's options like `--`, so the argument
    /// after it is the script.
    #[test]
    fn rejects_shell_lone_sign_before_the_script() {
        for shell in ["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "yash"] {
            rejected(&[shell, "-c", "-", X]);
            rejected(&[shell, "-c", "+", X]);
            rejected(&[shell, "-", X]);
        }
        accepted(&["bash", "-c", "lookup \"$1\"", "-", X]);
        accepted(&["bash", "-s", "-", X]);
    }

    /// zsh, ksh, mksh, and yash take an `-o` value attached to the group
    /// (`-oerrexit`), so the argument after the group is not the value.
    #[test]
    fn rejects_attached_shell_option_values_before_the_script() {
        for shell in ["sh", "zsh", "ksh", "ksh93", "mksh", "yash"] {
            rejected(&[shell, "-oerrexit", "-o", "noglob", X]);
        }
        accepted(&["zsh", "-oerrexit", "/opt/lookup.zsh", X]);
        accepted(&["bash", "-o", "errexit", "/opt/lookup.sh", X]);
    }

    /// `+s` turns reading the script from stdin off again in dash, zsh,
    /// and ksh.
    #[test]
    fn rejects_shell_plus_s_after_s() {
        rejected(&["sh", "-s", "+s", X]);
        rejected(&["dash", "-sv", "+mas", X]);
        rejected(&["ksh", "-s", "+skB", X]);
        accepted(&["bash", "-s", X]);
    }

    /// ksh93 and mksh do not take an argument starting with `-` or `+` as
    /// the value of `-o`.
    #[test]
    fn rejects_ksh_option_before_c() {
        rejected(&["ksh", "-o", "-c", X]);
        rejected(&["mksh", "-xo", "-c", X]);
        rejected(&["ksh93", "-o", "+c", X]);
        rejected(&["sh", "-o", "-c", X]);
    }

    /// zsh's `-O` takes no value.
    #[test]
    fn rejects_zsh_capital_o_before_c() {
        rejected(&["zsh", "-BsO", "-c", X]);
    }

    /// bash, dash, and ash skip a lone `+` and go on reading options.
    #[test]
    fn rejects_shell_lone_plus_before_options() {
        rejected(&["ash", "+", "+", "-c", X]);
        rejected(&["bash", "+", "-c", X]);
        rejected(&["dash", "+", "-a", X]);
        let mut argv = vec!["sh"];
        argv.extend(std::iter::repeat_n("+", 200_000));
        argv.extend(["-c", X]);
        rejected(&argv);
    }

    /// busybox `ash` ignores long options it does not know, so
    /// `--rcfile` takes no value there.
    #[test]
    fn rejects_ash_long_option_without_a_value() {
        rejected(&["ash", "--rcfile", "-o", "errexit", X]);
        rejected(&["sh", "--rcfile", "-o", "errexit", X]);
    }

    #[test]
    fn rejects_podman_exec_l_sh_c() {
        rejected(&["podman", "exec", "-l", "sh", "-c", X]);
    }

    #[test]
    fn rejects_podman_exec_latest_sh_c() {
        rejected(&["podman", "exec", "--latest", "sh", "-c", X]);
    }

    #[test]
    fn rejects_podman_exec_latest_wrapper() {
        rejected(&["podman", "exec", "-l", "timeout", "5", "sh", "-c", X]);
        rejected(&["podman", "exec", "-it", "--latest", "env", "sh", "-c", X]);
    }

    #[test]
    fn rejects_docker_exec_dash_program() {
        rejected(&["docker", "exec", "ctr", "-x", X]);
    }

    #[test]
    fn accepts_podman_exec_ctr_data() {
        accepted(&["podman", "exec", "ctr", "printf", "%s", X]);
        accepted(&["podman", "exec", "--latest", "printf", "%s", X]);
    }

    #[test]
    fn rejects_env_attached_ld_preload() {
        rejected(&[
            "docker",
            "exec",
            "--env=LD_PRELOAD=${detection.fields.x}",
            "c",
            "true",
        ]);
    }

    #[test]
    fn rejects_e_attached_bash_env() {
        rejected(&[
            "docker",
            "exec",
            "-eBASH_ENV=${detection.fields.x}",
            "c",
            "true",
        ]);
    }

    #[test]
    fn rejects_e_attached_in_a_group() {
        rejected(&[
            "docker",
            "exec",
            "-ieLD_PRELOAD=${detection.fields.x}",
            "c",
            "true",
        ]);
    }

    #[test]
    fn rejects_e_whole_ref() {
        rejected(&["docker", "exec", "-e", X, "c", "true"]);
    }

    #[test]
    fn rejects_env_eq_whole_ref() {
        rejected(&["docker", "exec", "--env=${detection.fields.x}", "c", "true"]);
    }

    #[test]
    fn accepts_e_host() {
        accepted(&[
            "docker",
            "exec",
            "-e",
            "HOST=${detection.fields.x}",
            "c",
            "true",
        ]);
    }

    #[test]
    fn accepts_env_eq_host() {
        accepted(&[
            "docker",
            "exec",
            "--env=HOST=${detection.fields.x}",
            "c",
            "true",
        ]);
        accepted(&[
            "docker",
            "exec",
            "-eHOST=${detection.fields.x}",
            "c",
            "true",
        ]);
    }

    #[test]
    fn attached_loader_variables_are_named() {
        let message = problem(&[
            "docker",
            "exec",
            "--env=LD_PRELOAD=${detection.fields.x}",
            "c",
            "true",
        ])
        .unwrap();
        assert!(message.contains("sets LD_PRELOAD,"), "{message}");
    }

    #[test]
    fn refuses_unset_env_prefix() {
        let argv = owned(&["tool", "${RSIGMA_TEST_UNSET_X}${detection.fields.x}"]);
        assert!(command_argv_render(&argv, "-rf").1);
        assert!(!command_argv_render(&argv, "rf").1);
        assert!(first_char_from_result(&argv[1]));
    }

    #[test]
    fn accepts_nonempty_env_prefix() {
        // SAFETY: the variable name is unique to this test.
        unsafe { std::env::set_var("RSIGMA_TEST_SET_X", "a") };
        let argv = owned(&["tool", "${RSIGMA_TEST_SET_X}${detection.fields.x}"]);
        assert!(!command_argv_render(&argv, "-rf").1);
        assert!(!first_char_from_result(&argv[1]));
        assert!(!first_char_from_result("a${detection.fields.x}"));
        assert!(first_char_from_result(
            "${RSIGMA_TEST_UNSET_Y}${RSIGMA_TEST_UNSET_X}${detection.fields.x}"
        ));
    }

    #[test]
    fn refuses_pwsh_en_dash() {
        let problem = guard(&["pwsh", "-File", "s.ps1", X], "\u{2013}c").unwrap();
        assert!(problem.contains("starts with '\u{2013}'"), "{problem}");
    }

    #[test]
    fn refuses_pwsh_em_dash() {
        assert!(guard(&["pwsh", "-File", "s.ps1", X], "\u{2014}c").is_some());
    }

    #[test]
    fn refuses_pwsh_horizontal_bar() {
        assert!(guard(&["pwsh", "-File", "s.ps1", X], "\u{2015}c").is_some());
    }

    #[test]
    fn powershell_reads_unicode_dash_parameters() {
        rejected(&["pwsh", "\u{2013}Command", V]);
        rejected(&["pwsh", "\u{2014}\u{2014}Command", V]);
        rejected(&["pwsh", "\u{2015}c", V]);
        rejected(&["pwsh", "\u{2013}EncodedCommand", V]);
        rejected(&["pwsh", "\u{2013}-c", V]);
        accepted(&["pwsh", "\u{2013}File", "/opt/lookup.ps1", V]);
        accepted(&["pwsh", "\u{2014}NoProfile", "/opt/lookup.ps1", V]);
    }

    #[test]
    fn powershell_trims_parameters() {
        rejected(&["pwsh", " -Command", V]);
        rejected(&["pwsh", "\u{a0}-c", V]);
        rejected(&["pwsh", "-NoProfile\t", "-c", V]);
        accepted(&["pwsh", " -File ", "/opt/lookup.ps1", V]);
    }

    #[test]
    fn powershell_reads_parameters_after_a_stdin_script() {
        rejected(&["pwsh", "-File", "-", "-c", V]);
        rejected(&["pwsh", "-", "-c", V]);
        rejected(&["pwsh", "-", V]);
        rejected(&["powershell", "-File", "-", "-c", V]);
        accepted(&["pwsh", "-File", "-", "-File", "/opt/lookup.ps1", V]);
        accepted(&["pwsh", " -", V]);
    }
}
