//! Platform-independent approval window copy. All host-supplied strings are escaped.

use std::fmt::Write as _;

use oshioki_protocol::{AuthInvocationV1, AuthRequestV1, RequestV1, escape_for_terminal};

/// Names the account that invoked sudo. The numeric UID is always shown: the
/// name is a host-side lookup that can fail, and the number is what PAM
/// actually captured.
pub fn invoking_user_label(request: &AuthRequestV1) -> String {
    match &request.trusted.invoking_user {
        Some(name) => format!("{name}, uid {}", request.trusted.invoking_uid),
        None => format!("uid {}", request.trusted.invoking_uid),
    }
}

/// Renders the submitted invocation with its status intact. "unavailable" and
/// "truncated:" are part of the text an operator reads, because a partial
/// command line presented as a whole one would be a claim this lane cannot
/// make.
pub fn invocation_label(invocation: &AuthInvocationV1) -> String {
    match invocation {
        AuthInvocationV1::Available { command, argv, .. } => {
            let rendered = quote_argv(argv);
            if rendered.is_empty() {
                command.clone()
            } else {
                rendered
            }
        }
        AuthInvocationV1::Truncated {
            command,
            argv,
            omitted_args,
            ..
        } => {
            let rendered = quote_argv(argv);
            let shown = if rendered.is_empty() {
                command.clone().unwrap_or_else(|| "(none)".to_owned())
            } else {
                rendered
            };
            match omitted_args {
                Some(count) => format!("truncated: {shown} (+{count} more arguments)"),
                None => format!("truncated: {shown}"),
            }
        }
        AuthInvocationV1::Unavailable => "unavailable".to_owned(),
    }
}

/// Renders argv so the boundaries between arguments are visible.
///
/// Joined with plain spaces, `["/tmp/a b"]` and `["/tmp/a", "b"]` render
/// identically, and the operator approves the wrong one of the two. Every
/// argument that is not plainly printable, including the empty one, is
/// wrapped in shell single quotes instead.
pub fn quote_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|argument| quote_argument(argument))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Single-quotes one argument unless every byte of it is unambiguous.
///
/// The escape is the shell's own: a single quote ends the quoted run, adds a
/// backslash-escaped quote, and opens the next run.
fn quote_argument(argument: &str) -> String {
    let plain = !argument.is_empty()
        && argument
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "@%+=:,./-_".contains(character));
    if plain {
        argument.to_owned()
    } else {
        format!("'{}'", argument.replace('\'', r"'\''"))
    }
}

/// Names the account the command would run as.
///
/// The target is what the approval actually grants, so the prompt always
/// shows it, including sudo's default of root. The name is derived from the
/// number rather than resolved on this device: the account lives on the
/// requesting host, whose passwd file this device cannot read, and only uid 0
/// means the same thing everywhere.
pub fn runas_label(runas_uid: u32) -> String {
    if runas_uid == 0 {
        "root (uid 0)".to_owned()
    } else {
        format!("uid {runas_uid}")
    }
}

/// Escape terminal controls and format characters, plus default-ignorable
/// characters outside the terminal's format ranges. Preserve the backslashes
/// in paths and shell quoting. Disambiguate literal escape prefixes.
fn display_text(value: &str) -> String {
    let mut rendered = String::with_capacity(value.len());
    let mut rest = value.char_indices();
    while let Some((index, character)) = rest.next() {
        if character == '\\' {
            rendered.push(character);
            if value[index..].starts_with(r"\u{") {
                rendered.push_str(r"u\u{007b}");
                rest.next();
                rest.next();
            }
        } else if matches!(character,
            '\u{034f}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' |
            '\u{180b}'..='\u{180f}' | '\u{2028}'..='\u{2029}' | '\u{2065}' |
            '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' |
            '\u{e0000}'..='\u{e0fff}')
        {
            let _ = write!(rendered, "\\u{{{:04x}}}", character as u32);
        } else if character.is_ascii() && !character.is_control() {
            rendered.push(character);
        } else {
            rendered.push_str(&escape_for_terminal(character.encode_utf8(&mut [0; 4])));
        }
    }
    rendered
}

/// Complete visible copy for one approval. The environment is displayed only
/// after disclosure. Do not add Debug or use these strings in diagnostics.
pub struct ApprovalView {
    pub title: String,
    pub command_label: String,
    pub command: String,
    pub details: String,
    pub environment_label: String,
    pub environment: String,
}

impl ApprovalView {
    pub fn command(request: &RequestV1) -> Self {
        let target = runas_label(request.runas_uid);
        let title = format!(
            "{} on {} wants to run a command as {target}",
            display_text(&request.user),
            display_text(&request.host),
        );
        let argv = quote_argv(&request.argv);
        let command = if argv.is_empty() {
            &request.command
        } else {
            &argv
        };
        let command = if request
            .argv
            .first()
            .is_some_and(|first| first != &request.command)
        {
            format!(
                "Executable  {}\nArguments  {}",
                display_text(&request.command),
                display_text(command)
            )
        } else {
            display_text(command)
        };
        let callers = request
            .pid_chain
            .iter()
            .map(|caller| display_text(caller))
            .collect::<Vec<_>>();
        let caller_chain = if callers.is_empty() {
            "Unavailable".into()
        } else {
            callers.join("  →  ")
        };
        let details = format!(
            "Working folder  {}\nCaller chain  {caller_chain}\nLabel from caller  {}",
            display_text(&request.cwd),
            display_text(request.session.as_deref().unwrap_or("—")),
        );
        let environment = request
            .env
            .iter()
            .map(|entry| {
                format!(
                    "{}={}",
                    display_text(&entry.name),
                    display_text(&entry.value)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        Self {
            title,
            command_label: "Command".into(),
            command,
            details,
            environment_label: format!("Environment ({})", request.env.len()),
            environment: if environment.is_empty() {
                "No entries".into()
            } else {
                environment
            },
        }
    }

    pub fn authentication(request: &AuthRequestV1) -> Self {
        let trusted = &request.trusted;
        let cwd = match &request.submitted.invocation {
            AuthInvocationV1::Available { cwd, .. } => Some(cwd.as_str()),
            AuthInvocationV1::Truncated { cwd, .. } => cwd.as_deref(),
            AuthInvocationV1::Unavailable => None,
        };
        let details = format!(
            "Working folder from host  {}\nCaller  {} · {} · tty {}\nLabel from caller  {}\nEnvironment  Unavailable",
            display_text(cwd.unwrap_or("Unavailable")),
            display_text(&invoking_user_label(request)),
            display_text(&trusted.service),
            display_text(trusted.tty.as_deref().unwrap_or("unknown")),
            display_text(
                request
                    .submitted
                    .session
                    .as_deref()
                    .or(request.submitted.agent_label.as_deref())
                    .unwrap_or("—")
            ),
        );
        Self {
            title: format!(
                "Authenticate a sudo session on {} for {}",
                display_text(&trusted.host),
                display_text(&trusted.pam_user)
            ),
            command_label: "Command from host (context only)".into(),
            command: display_text(&invocation_label(&request.submitted.invocation)),
            details,
            environment_label: String::new(),
            environment: String::new(),
        }
    }
}

#[cfg(target_os = "macos")]
impl From<ApprovalView> for oshioki_enclave::ReviewText {
    fn from(view: ApprovalView) -> Self {
        Self {
            title: view.title,
            command_label: view.command_label,
            command: view.command,
            details: view.details,
            environment_label: view.environment_label,
            environment: view.environment,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{display_text, quote_argv};

    #[test]
    fn display_preserves_windows_paths_and_argument_boundaries() {
        let args = [
            r"C:\Windows\System32\whoami.exe".into(),
            "a b".into(),
            String::new(),
        ];
        assert_eq!(
            display_text(&quote_argv(&args)),
            r"'C:\Windows\System32\whoami.exe' 'a b' ''"
        );
    }

    #[test]
    fn display_escapes_controls_bidi_and_invisible_characters() {
        assert_eq!(
            display_text("a\u{202e}b\x1bc\u{200b}d\u{034f}"),
            r"a\u{202e}b\u{001b}c\u{200b}d\u{034f}"
        );
        assert_ne!(display_text(r"\u{200b}"), display_text("\u{200b}"));
    }
}
