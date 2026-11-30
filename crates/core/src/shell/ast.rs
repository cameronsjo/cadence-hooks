//! Command reading backed by `brush-parser`, the first step of moving
//! [`crate::shell`] off its hand-rolled parser (cameronsjo/cadence-hooks#1698).
//!
//! [`read`] parses a Bash command into the simple commands it runs, in order,
//! each with its words, its redirections and the operator that follows it.
//! Commands inside `{ … }`, `( … )`, `if`, loops, `case` and function bodies
//! are listed too, flattened in source order. The bodies of `$(…)`, backticks
//! and `<(…)`/`>(…)` are returned as text, for a caller to read again.
//!
//! A command the parser rejects, that runs past [`PARSE_BUDGET`], or that is
//! too large or too deeply nested to parse safely reads as `None`. Callers
//! judge such a command with the hand parser instead, so moving a guard onto
//! this module never makes it refuse a command it could read before
//! (cadence-ecosystem ADR-0046 rule 3).

use brush_parser::ast::{
    AndOr, AndOrList, Command, CommandPrefixOrSuffixItem, CompoundCommand, CompoundList,
    ExtendedTestExpr, IoFileRedirectKind, IoFileRedirectTarget, IoRedirect, Pipeline,
    ProcessSubstitutionKind, SeparatorOperator, SimpleCommand,
};
use brush_parser::word::WordPiece;
use brush_parser::{Parser, ParserOptions, SourceInfo};

/// One simple command, as the shell will run it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// `NAME=value` words before the command name, as written.
    pub assignments: Vec<String>,
    /// The command name and its arguments, in order.
    pub words: Vec<Word>,
    /// Redirections, in order.
    pub redirects: Vec<Redirect>,
    /// The operator after this command: `|`, `&&`, `||`, `;` or `&`.
    /// `None` for the last command of the input.
    pub op_after: Option<&'static str>,
}

/// One word of a [`Segment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// The word as written, quotes included.
    pub raw: String,
    /// The word after quote removal, when it holds no expansion. `None` when
    /// any part of it is only known at run time (`$VAR`, `$(…)`, `~`, `$((…))`):
    /// a guard must not guess at that part (ADR-0046 rule 2).
    pub literal: Option<String>,
}

/// One redirection of a [`Segment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// The operator: `<`, `>`, `>>`, `<>`, `>|`, `<&`, `>&`, `&>`, `&>>`,
    /// `<<`, `<<-` or `<<<`.
    pub op: &'static str,
    /// The target as written: a file name, a file descriptor, a heredoc
    /// delimiter, or the here-string word.
    pub target: String,
}

/// What [`read`] found in a command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    /// Every simple command, in source order.
    pub segments: Vec<Segment>,
    /// The bodies of command and process substitutions anywhere in the
    /// command, heredoc bodies included, in source order. Nested bodies are
    /// not opened: read a body again to see inside it.
    pub substitutions: Vec<String>,
}

/// Largest command [`read`] parses, in bytes. Real commands are far smaller;
/// the parser's time grows faster than linearly on some shapes.
pub const MAX_PARSE_BYTES: usize = 12 * 1024;

/// How long [`read`] waits for the parser. Wall clock, because the hook
/// timeout it protects is wall clock.
pub const PARSE_BUDGET: std::time::Duration = std::time::Duration::from_millis(1000);

// A budget at or past the hook timeout lets a runaway parse outlive the hook.
const _: () = assert!(PARSE_BUDGET.as_millis() < crate::deadline::HOOK_TIMEOUT.as_millis());

/// Stack for the parse thread. The parser recurses once per nesting level,
/// and [`crate::nesting::MAX_PARSE_NESTING`] bounds the levels. Only touched
/// pages are committed.
const PARSE_STACK: usize = 128 * 1024 * 1024;

/// Name of the thread [`read`] parses on. The binary's panic hook lets a
/// panic on it unwind, so [`read`] reports it as a parse failure.
pub const PARSE_THREAD_NAME: &str = "parse-command";

/// Hashes of commands whose parse ran past the budget or panicked in this
/// process, so the next guard to read the same command does not wait again.
static PARSE_ABANDONED: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());

/// The simple commands `command` runs, or `None` when it cannot be parsed
/// safely and in time. See the module docs.
pub fn read(command: &str) -> Option<Reading> {
    if command.len() > MAX_PARSE_BYTES
        || crate::nesting::group_nesting_depth(command) > crate::nesting::MAX_PARSE_NESTING
    {
        return None;
    }
    within_budget(command, |text| {
        let options = ParserOptions::default();
        let mut parser = Parser::new(
            std::io::Cursor::new(text.as_str()),
            &options,
            &SourceInfo::default(),
        );
        let program = parser.parse_program().ok()?;
        let mut walk = Walk::default();
        let last = program.complete_commands.len().saturating_sub(1);
        for (i, list) in program.complete_commands.iter().enumerate() {
            walk_list(list, &options, &mut walk);
            // Heredoc bodies follow the line that opens them.
            let bodies = std::mem::take(&mut walk.heredocs);
            walk.reading.substitutions.extend(bodies);
            // A newline between complete commands sequences them like `;`,
            // but `a &` before it stays in the background.
            if i < last && walk.reading.segments.last().and_then(|s| s.op_after) != Some("&") {
                set_last_op(&mut walk, ";");
            }
        }
        let mut reading = walk.reading;
        // brush-parser splits a `$(…)` that follows a heredoc operator on the
        // same line into a bare word and an empty `$()` (`cat <<EOF | grep
        // $(a)` reads as `grep a $()`). An empty body marks that misread, and
        // nobody writes `$()` on purpose, so such a command is left to the
        // hand parser.
        if reading
            .substitutions
            .iter()
            .any(|body| body.trim().is_empty())
        {
            return None;
        }
        if let Some(segment) = reading.segments.last_mut()
            && segment.op_after == Some(";")
        {
            segment.op_after = None;
        }
        Some(reading)
    })
}

fn command_hash(command: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    command.hash(&mut hasher);
    hasher.finish()
}

/// `work(command)` on its own thread, or `None` once it runs past
/// [`PARSE_BUDGET`], panics, or did either for this command before. The
/// parser has no step limit, so a runaway thread is abandoned, not stopped;
/// a hook process exits moments later.
fn within_budget<T: Send + 'static>(command: &str, work: fn(String) -> Option<T>) -> Option<T> {
    let key = command_hash(command);
    let abandoned = || PARSE_ABANDONED.lock().unwrap_or_else(|e| e.into_inner());
    if abandoned().contains(&key) {
        return None;
    }
    let owned = command.to_string();
    let (send, receive) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name(PARSE_THREAD_NAME.into())
        .stack_size(PARSE_STACK)
        // The receiver is gone once the budget ran out; nothing to do.
        .spawn(move || drop(send.send(work(owned))));
    if spawned.is_err() {
        return None;
    }
    match receive.recv_timeout(PARSE_BUDGET) {
        Ok(result) => result,
        Err(_) => {
            abandoned().push(key);
            None
        }
    }
}

/// A [`Reading`] being built, plus the substitutions of heredoc bodies that
/// wait for the end of their line.
#[derive(Default)]
struct Walk {
    reading: Reading,
    heredocs: Vec<String>,
}

fn set_last_op(walk: &mut Walk, op: &'static str) {
    if let Some(segment) = walk.reading.segments.last_mut() {
        segment.op_after = Some(op);
    }
}

fn walk_list(list: &CompoundList, options: &ParserOptions, out: &mut Walk) {
    for item in &list.0 {
        walk_and_or(&item.0, options, out);
        set_last_op(
            out,
            match item.1 {
                SeparatorOperator::Async => "&",
                SeparatorOperator::Sequence => ";",
            },
        );
    }
}

fn walk_and_or(list: &AndOrList, options: &ParserOptions, out: &mut Walk) {
    walk_pipeline(&list.first, options, out);
    for next in &list.additional {
        let (op, pipeline) = match next {
            AndOr::And(p) => ("&&", p),
            AndOr::Or(p) => ("||", p),
        };
        set_last_op(out, op);
        walk_pipeline(pipeline, options, out);
    }
}

fn walk_pipeline(pipeline: &Pipeline, options: &ParserOptions, out: &mut Walk) {
    for (i, command) in pipeline.seq.iter().enumerate() {
        if i > 0 {
            set_last_op(out, "|");
        }
        walk_command(command, options, out);
    }
}

fn walk_command(command: &Command, options: &ParserOptions, out: &mut Walk) {
    match command {
        Command::Simple(simple) => walk_simple(simple, options, out),
        Command::Compound(compound, redirects) => {
            walk_compound(compound, options, out);
            for redirect in redirects.iter().flat_map(|r| &r.0) {
                // The group's redirects apply to every command inside it;
                // only their substitutions are read here.
                redirect_of(redirect, options, out);
            }
        }
        Command::Function(function) => {
            walk_compound(&function.body.0, options, out);
            for redirect in function.body.1.iter().flat_map(|r| &r.0) {
                redirect_of(redirect, options, out);
            }
        }
        // `[[ … ]]` runs no command of its own; its words can substitute.
        Command::ExtendedTest(test) => test_words(&test.expr, options, out),
    }
}

fn walk_compound(compound: &CompoundCommand, options: &ParserOptions, out: &mut Walk) {
    match compound {
        CompoundCommand::BraceGroup(group) => walk_list(&group.list, options, out),
        CompoundCommand::Subshell(subshell) => walk_list(&subshell.list, options, out),
        CompoundCommand::ForClause(clause) => {
            for value in clause.values.iter().flatten() {
                word_of(&value.value, options, &mut out.reading.substitutions);
            }
            walk_list(&clause.body.list, options, out);
        }
        CompoundCommand::ArithmeticForClause(clause) => {
            let header = [&clause.initializer, &clause.condition, &clause.updater];
            for expr in header.into_iter().flatten() {
                word_of(&expr.value, options, &mut out.reading.substitutions);
            }
            walk_list(&clause.body.list, options, out);
        }
        CompoundCommand::CaseClause(clause) => {
            word_of(&clause.value.value, options, &mut out.reading.substitutions);
            for case in &clause.cases {
                for pattern in &case.patterns {
                    word_of(&pattern.value, options, &mut out.reading.substitutions);
                }
                if let Some(list) = &case.cmd {
                    walk_list(list, options, out);
                }
            }
        }
        CompoundCommand::IfClause(clause) => {
            walk_list(&clause.condition, options, out);
            walk_list(&clause.then, options, out);
            for branch in clause.elses.iter().flatten() {
                if let Some(condition) = &branch.condition {
                    walk_list(condition, options, out);
                }
                walk_list(&branch.body, options, out);
            }
        }
        CompoundCommand::WhileClause(clause) | CompoundCommand::UntilClause(clause) => {
            walk_list(&clause.0, options, out);
            walk_list(&clause.1.list, options, out);
        }
        CompoundCommand::Arithmetic(arithmetic) => {
            word_of(
                &arithmetic.expr.value,
                options,
                &mut out.reading.substitutions,
            );
        }
    }
}

fn walk_simple(simple: &SimpleCommand, options: &ParserOptions, out: &mut Walk) {
    let mut segment = Segment {
        assignments: Vec::new(),
        words: Vec::new(),
        redirects: Vec::new(),
        op_after: None,
    };
    let prefix = simple.prefix.iter().flat_map(|p| &p.0);
    let name = simple
        .word_or_name
        .iter()
        .map(|w| CommandPrefixOrSuffixItem::Word(w.clone()));
    let suffix = simple.suffix.iter().flat_map(|s| s.0.iter().cloned());
    let items: Vec<CommandPrefixOrSuffixItem> = prefix.cloned().chain(name).chain(suffix).collect();
    for item in &items {
        match item {
            CommandPrefixOrSuffixItem::Word(word) => {
                let literal = word_of(&word.value, options, &mut out.reading.substitutions);
                segment.words.push(Word {
                    raw: word.value.clone(),
                    literal,
                });
            }
            CommandPrefixOrSuffixItem::AssignmentWord(_, word) => {
                word_of(&word.value, options, &mut out.reading.substitutions);
                if segment.words.is_empty() {
                    segment.assignments.push(word.value.clone());
                } else {
                    // `export A=b`, `local A=b`: an argument like any other.
                    let literal = word_of(&word.value, options, &mut Vec::new());
                    segment.words.push(Word {
                        raw: word.value.clone(),
                        literal,
                    });
                }
            }
            CommandPrefixOrSuffixItem::IoRedirect(redirect) => {
                if let Some(r) = redirect_of(redirect, options, out) {
                    segment.redirects.push(r);
                }
            }
            CommandPrefixOrSuffixItem::ProcessSubstitution(kind, subshell) => {
                out.reading.substitutions.push(subshell.list.to_string());
                segment.words.push(Word {
                    raw: format!("{}({})", process_open(kind), subshell.list),
                    literal: None,
                });
            }
        }
    }
    out.reading.segments.push(segment);
}

fn redirect_of(redirect: &IoRedirect, options: &ParserOptions, out: &mut Walk) -> Option<Redirect> {
    match redirect {
        IoRedirect::File(_, kind, target) => {
            let target = match target {
                IoFileRedirectTarget::Filename(word) | IoFileRedirectTarget::Duplicate(word) => {
                    word_of(&word.value, options, &mut out.reading.substitutions);
                    word.value.clone()
                }
                IoFileRedirectTarget::Fd(fd) => fd.to_string(),
                IoFileRedirectTarget::ProcessSubstitution(kind, subshell) => {
                    out.reading.substitutions.push(subshell.list.to_string());
                    format!("{}({})", process_open(kind), subshell.list)
                }
            };
            let op = match kind {
                IoFileRedirectKind::Read => "<",
                IoFileRedirectKind::Write => ">",
                IoFileRedirectKind::Append => ">>",
                IoFileRedirectKind::ReadAndWrite => "<>",
                IoFileRedirectKind::Clobber => ">|",
                IoFileRedirectKind::DuplicateInput => "<&",
                IoFileRedirectKind::DuplicateOutput => ">&",
            };
            Some(Redirect { op, target })
        }
        IoRedirect::HereDocument(_, doc) => {
            // An unquoted delimiter expands the body like a double-quoted
            // string, so `$(…)` inside it runs.
            // Quotes are plain text in a heredoc body, so it is not read as
            // a word; its substitutions wait for the end of the line.
            if doc.requires_expansion {
                heredoc_substitutions(&doc.doc.value, options, &mut out.heredocs);
            }
            Some(Redirect {
                op: if doc.remove_tabs { "<<-" } else { "<<" },
                target: doc.here_end.value.clone(),
            })
        }
        IoRedirect::HereString(_, word) => {
            word_of(&word.value, options, &mut out.reading.substitutions);
            Some(Redirect {
                op: "<<<",
                target: word.value.clone(),
            })
        }
        IoRedirect::OutputAndError(word, append) => {
            word_of(&word.value, options, &mut out.reading.substitutions);
            Some(Redirect {
                op: if *append { "&>>" } else { "&>" },
                target: word.value.clone(),
            })
        }
    }
}

/// The literal value of `word`, collecting its substitution bodies into
/// `out`. `None` when part of the word is only known at run time, or when
/// the word parser rejects it.
fn word_of(word: &str, options: &ParserOptions, subs: &mut Vec<String>) -> Option<String> {
    let pieces = brush_parser::word::parse(word, options).ok()?;
    let mut literal = Some(String::new());
    pieces_of(word, &pieces, options, &mut literal, subs);
    literal
}

fn process_open(kind: &ProcessSubstitutionKind) -> char {
    match kind {
        ProcessSubstitutionKind::Read => '<',
        ProcessSubstitutionKind::Write => '>',
    }
}

/// Substitutions in the words of a `[[ … ]]` test.
fn test_words(expr: &ExtendedTestExpr, options: &ParserOptions, out: &mut Walk) {
    match expr {
        ExtendedTestExpr::And(a, b) | ExtendedTestExpr::Or(a, b) => {
            test_words(a, options, out);
            test_words(b, options, out);
        }
        ExtendedTestExpr::Not(e) | ExtendedTestExpr::Parenthesized(e) => {
            test_words(e, options, out);
        }
        ExtendedTestExpr::UnaryTest(_, word) => {
            word_of(&word.value, options, &mut out.reading.substitutions);
        }
        ExtendedTestExpr::BinaryTest(_, left, right) => {
            word_of(&left.value, options, &mut out.reading.substitutions);
            word_of(&right.value, options, &mut out.reading.substitutions);
        }
    }
}

/// Substitutions in an unquoted heredoc body. Only `\`, `$` and backticks are
/// special there, so quotes outside a substitution are escaped before the body
/// is read as a word; a substitution's own text is kept as written.
fn heredoc_substitutions(body: &str, options: &ParserOptions, subs: &mut Vec<String>) {
    let chars: Vec<char> = body.chars().collect();
    let mut text = String::with_capacity(body.len() + 8);
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                text.extend(chars.get(i..i + 2).unwrap_or(&chars[i..]));
                i += 2;
            }
            '\'' | '"' => {
                text.push('\\');
                text.push(chars[i]);
                i += 1;
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                let end = substitution_end(&chars, i + 1);
                text.extend(&chars[i..end]);
                i = end;
            }
            '`' => {
                let mut end = i + 1;
                while end < chars.len() && chars[end] != '`' {
                    end += if chars[end] == '\\' { 2 } else { 1 };
                }
                let end = (end + 1).min(chars.len());
                text.extend(&chars[i..end]);
                i = end;
            }
            c => {
                text.push(c);
                i += 1;
            }
        }
    }
    word_of(&text, options, subs);
}

/// Index just past the `)` that closes the `(` at `open`, skipping quoted text
/// and nested parentheses; the end of input when it never closes.
fn substitution_end(chars: &[char], open: usize) -> usize {
    let mut depth = 0usize;
    let mut i = open;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 1,
            '\'' => {
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
            }
            '"' => {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    chars.len()
}

fn pieces_of(
    source: &str,
    pieces: &[brush_parser::word::WordPieceWithSource],
    options: &ParserOptions,
    literal: &mut Option<String>,
    subs: &mut Vec<String>,
) {
    for piece in pieces {
        match &piece.piece {
            WordPiece::Text(text)
            | WordPiece::SingleQuotedText(text)
            | WordPiece::AnsiCQuotedText(text) => {
                if let Some(l) = literal.as_mut() {
                    l.push_str(text);
                }
            }
            WordPiece::EscapeSequence(text) => {
                if let Some(l) = literal.as_mut() {
                    // `\x` is `x`; a lone trailing `\` stays.
                    l.push_str(
                        text.strip_prefix('\\')
                            .filter(|s| !s.is_empty())
                            .unwrap_or(text),
                    );
                }
            }
            WordPiece::DoubleQuotedSequence(inner)
            | WordPiece::GettextDoubleQuotedSequence(inner) => {
                pieces_of(source, inner, options, literal, subs);
            }
            WordPiece::CommandSubstitution(body)
            | WordPiece::BackquotedCommandSubstitution(body) => {
                subs.push(body.clone());
                *literal = None;
            }
            WordPiece::ParameterExpansion(_) => {
                // `${x:-$(cmd)}`: the operand is a word of its own.
                if let Some(inner) = source
                    .get(piece.start_index..piece.end_index)
                    .and_then(|s| s.strip_prefix("${"))
                    .and_then(|s| s.strip_suffix('}'))
                {
                    word_of(inner, options, subs);
                }
                *literal = None;
            }
            // `$(( $(cmd) ))`: a substitution inside the arithmetic runs too.
            WordPiece::ArithmeticExpression(expr) => {
                word_of(&expr.value, options, subs);
                *literal = None;
            }
            WordPiece::TildePrefix(_) => *literal = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(segment: &Segment) -> Vec<Option<&str>> {
        segment.words.iter().map(|w| w.literal.as_deref()).collect()
    }

    #[test]
    fn splits_on_every_operator_and_keeps_it() {
        let r = read("a 1 && b 2 || c | d; e & f").unwrap();
        let ops: Vec<_> = r.segments.iter().map(|s| s.op_after).collect();
        assert_eq!(
            ops,
            [
                Some("&&"),
                Some("||"),
                Some("|"),
                Some(";"),
                Some("&"),
                None
            ]
        );
        assert_eq!(argv(&r.segments[0]), [Some("a"), Some("1")]);
    }

    #[test]
    fn newline_sequences_like_a_semicolon() {
        let r = read("git status\ngit diff").unwrap();
        assert_eq!(r.segments.len(), 2);
        assert_eq!(r.segments[0].op_after, Some(";"));
        assert_eq!(r.segments[1].op_after, None);
    }

    #[test]
    fn quotes_are_removed_from_literals() {
        let r = read(r#"git commit -m "fix: a && b" 'x y' \$z"#).unwrap();
        assert_eq!(r.segments.len(), 1);
        assert_eq!(
            argv(&r.segments[0]),
            [
                Some("git"),
                Some("commit"),
                Some("-m"),
                Some("fix: a && b"),
                Some("x y"),
                Some("$z")
            ]
        );
    }

    #[test]
    fn an_expansion_leaves_the_word_unread() {
        let r = read(r#"rm -rf "$DIR" ~/x $(pwd)/y"#).unwrap();
        assert_eq!(
            argv(&r.segments[0]),
            [Some("rm"), Some("-rf"), None, None, None]
        );
        assert_eq!(r.substitutions, ["pwd"]);
    }

    #[test]
    fn groups_and_compound_bodies_are_flattened() {
        let r =
            read("{ a; } && ( b ) && if c; then d; else e; fi; for x in 1; do f; done").unwrap();
        let names: Vec<_> = r
            .segments
            .iter()
            .map(|s| s.words[0].literal.as_deref().unwrap())
            .collect();
        assert_eq!(names, ["a", "b", "c", "d", "e", "f"]);
    }

    #[test]
    fn assignments_and_redirects_are_split_out() {
        let r = read("A=1 B=2 cmd x >out 2>&1 <in").unwrap();
        let s = &r.segments[0];
        assert_eq!(s.assignments, ["A=1", "B=2"]);
        assert_eq!(argv(s), [Some("cmd"), Some("x")]);
        let redirects: Vec<_> = s
            .redirects
            .iter()
            .map(|r| (r.op, r.target.as_str()))
            .collect();
        assert_eq!(redirects, [(">", "out"), (">&", "1"), ("<", "in")]);
    }

    #[test]
    fn substitution_bodies_are_collected_from_every_place() {
        let r =
            read("echo \"$(op read a)\" `b` <(c) >(d) <<<\"$(e)\"\ncat <<EOF\n$(f)\nEOF").unwrap();
        assert_eq!(r.substitutions, ["op read a", "b", "c", "d", "e", "f"]);
    }

    #[test]
    fn a_process_substitution_word_keeps_its_direction() {
        let r = read("tee >(gzip) <(cat a)").unwrap();
        let raw: Vec<_> = r.segments[0].words.iter().map(|w| w.raw.as_str()).collect();
        assert!(raw[1].starts_with(">("), "{raw:?}");
        assert!(raw[2].starts_with("<("), "{raw:?}");
        assert_eq!(r.segments[0].words[1].literal, None);
    }

    #[test]
    fn substitutions_are_found_in_tests_arithmetic_case_and_operands() {
        let cases: [(&str, &[&str]); 8] = [
            ("[[ $(a) ]]", &["a"]),
            ("[[ -n x && $(a2) == y ]]", &["a2"]),
            ("f() { :; } > $(b)", &["b"]),
            ("(( $(c) ))", &["c"]),
            ("case x in $(e)) :;; esac", &["e"]),
            ("echo ${x:-$(f)}", &["f"]),
            ("echo \"${x:+$(f2)}\"", &["f2"]),
            ("echo $(( $(g) + 1 ))", &["g"]),
        ];
        for (command, want) in cases {
            let r = read(command).unwrap_or_else(|| panic!("{command}: unread"));
            assert_eq!(r.substitutions, want, "{command}");
        }
        // The parser rejects a substitution in a `for ((…))` header outright,
        // so the caller falls back to the hand parser.
        assert_eq!(read("for ((i=$(d);;)); do :; done"), None);
    }

    #[test]
    fn a_background_command_stays_backgrounded_across_a_newline() {
        let r = read("a &\nb").unwrap();
        let ops: Vec<_> = r.segments.iter().map(|s| s.op_after).collect();
        assert_eq!(ops, [Some("&"), None]);
    }

    #[test]
    fn a_process_substitution_redirect_keeps_its_direction() {
        let r = read("cat < <(i) > >(j)").unwrap();
        let targets: Vec<_> = r.segments[0]
            .redirects
            .iter()
            .map(|r| r.target.as_str())
            .collect();
        assert_eq!(targets, ["<(i)", ">(j)"]);
        assert_eq!(r.substitutions, ["i", "j"]);
    }

    #[test]
    fn an_unquoted_heredoc_body_treats_quotes_as_text() {
        let r = read("cat <<EOF\n'$(h)' \"$(k 'a)b')\" `m`\nEOF").unwrap();
        assert_eq!(r.substitutions, ["h", "k 'a)b'", "m"]);
    }

    #[test]
    fn heredoc_substitutions_follow_their_line() {
        let r = read("cat <<EOF; echo `a`\n$(b)\nEOF\necho $(c)").unwrap();
        assert_eq!(r.substitutions, ["a", "b", "c"]);
    }

    #[test]
    fn a_substitution_misread_after_a_heredoc_reads_as_none() {
        assert_eq!(read("cat <<EOF | grep $(a)\nb\nEOF"), None);
        assert_eq!(read("echo $()"), None);
    }

    #[test]
    fn a_quoted_heredoc_body_runs_nothing() {
        let r = read("cat <<'EOF'\n$(rm -rf x)\nEOF").unwrap();
        assert!(r.substitutions.is_empty(), "{:?}", r.substitutions);
        assert_eq!(r.segments[0].redirects[0].op, "<<");
    }

    #[test]
    fn an_unparsable_command_reads_as_none() {
        assert_eq!(read("echo 'unterminated"), None);
        assert_eq!(read("a && && b"), None);
    }

    #[test]
    fn a_parser_panic_reads_as_none_and_is_remembered() {
        fn boom(_: String) -> Option<()> {
            panic!("synthetic parser panic");
        }
        let command = "a_parser_panic_reads_as_none probe";
        assert_eq!(within_budget(command, boom), None);
        // Recorded, so the next guard reading this command does not panic again.
        let abandoned = PARSE_ABANDONED.lock().unwrap_or_else(|e| e.into_inner());
        assert!(abandoned.contains(&command_hash(command)));
    }

    #[test]
    fn oversized_or_deeply_nested_input_is_not_parsed() {
        assert_eq!(read(&"x".repeat(MAX_PARSE_BYTES + 1)), None);
        let deep = "(".repeat(crate::nesting::MAX_PARSE_NESTING + 1);
        assert_eq!(read(&deep), None);
    }
}

#[cfg(test)]
mod corpus {
    //! The everyday corpus ADR-0046 rule 4 scores guards on, read by both
    //! parsers. Moving a guard onto [`super::read`] starts from here.

    use super::*;

    fn corpus_rows() -> Vec<String> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/testdata");
        let mut rows = Vec::new();
        for (file, classed) in [
            ("confirm-tier-commands.txt", false),
            ("secret-value-commands.txt", true),
        ] {
            let text = std::fs::read_to_string(root.join(file)).expect("corpus file");
            for line in text.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                // Classed rows start with a class letter and a space; `⏎`
                // stands for a newline.
                let line = if classed {
                    line.split_once(' ').map_or(line, |(_, rest)| rest)
                } else {
                    line
                };
                rows.push(line.replace('⏎', "\n"));
            }
        }
        rows
    }

    fn brush_names(reading: &Reading) -> Vec<String> {
        reading
            .segments
            .iter()
            .filter_map(|s| s.words.first())
            .map(|w| w.literal.clone().unwrap_or_else(|| w.raw.clone()))
            .collect()
    }

    fn hand_names(command: &str) -> Vec<String> {
        crate::shell::split_segments(command)
            .iter()
            .filter_map(|s| crate::shell::executable_tokens(s).into_iter().next())
            .map(|w| crate::shell::unescape_word(&w).into_owned())
            .collect()
    }

    #[test]
    fn every_corpus_row_parses() {
        let failed: Vec<_> = corpus_rows()
            .into_iter()
            .filter(|r| read(r).is_none())
            .collect();
        assert!(failed.is_empty(), "brush-parser rejected: {failed:#?}");
    }

    #[test]
    #[ignore = "prints the rows where the two parsers name different commands"]
    fn print_command_name_differences() {
        let rows = corpus_rows();
        let mut differ = 0;
        for row in &rows {
            let (hand, brush) = (hand_names(row), brush_names(&read(row).unwrap()));
            if hand != brush {
                differ += 1;
                println!("{row:?}\n  hand  {hand:?}\n  brush {brush:?}");
            }
        }
        println!("{differ} of {} rows differ", rows.len());
    }
}
