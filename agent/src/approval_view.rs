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

/// Formats the target account for the terminal sudo summary.
pub fn runas_label(runas_uid: u32) -> String {
    if runas_uid == 0 {
        "root (uid 0)".into()
    } else {
        format!("uid {runas_uid}")
    }
}

/// The window's command pane scrolls and must be read to the end. Keep
/// arbitrary-length group lists there instead of adding fixed detail rows.
pub fn execution_details(request: &RequestV1) -> Vec<String> {
    let Some(context) = &request.execution else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if context.cwd_optional {
        lines.push("If this folder is unavailable, runs in the caller's folder".to_owned());
    }
    for (label, value) in [
        ("Effective UID", context.runas_euid),
        ("GID", context.runas_gid),
        ("Effective GID", context.runas_egid),
    ] {
        if let Some(number) = value {
            lines.push(format!("{label} {number}"));
        }
    }
    if context.preserve_groups {
        lines.push("Keep caller’s supplementary groups".to_owned());
    } else if let Some(groups) = &context.runas_groups {
        lines.push(format!("Supplementary groups {groups:?}"));
    }
    for (label, value) in [
        ("Caller folder", &context.caller_cwd),
        ("Root folder", &context.chroot),
        ("SELinux role", &context.selinux_role),
        ("SELinux type", &context.selinux_type),
        ("AppArmor profile", &context.apparmor_profile),
    ] {
        if let Some(value) = value {
            lines.push(format!("{label} {}", quote_argument(value)));
        }
    }
    lines
}

#[derive(Default)]
struct DisplayCopy {
    escaped_hidden: bool,
}

impl DisplayCopy {
    /// Escape terminal controls and format characters, plus default-ignorable
    /// characters outside the terminal's format ranges. Preserve backslashes
    /// in paths and shell quoting while disambiguating literal escape prefixes.
    fn text(&mut self, value: &str) -> String {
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
                self.escaped_hidden = true;
                let _ = write!(rendered, "\\u{{{:04x}}}", character as u32);
            } else if character.is_ascii() && !character.is_control() {
                rendered.push(character);
            } else {
                let mut buffer = [0; 4];
                let original: &str = character.encode_utf8(&mut buffer);
                let escaped = escape_for_terminal(original);
                self.escaped_hidden |= escaped != original;
                rendered.push_str(&escaped);
            }
        }
        rendered
    }

    fn title_and_host(&mut self, action: &str, host: &str) -> (String, (&'static str, String)) {
        // Long, complex or untrusted display names belong in a selectable
        // detail row. Keep the action and target legible in the heading.
        if host.len() <= 16
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        {
            (format!("{action} on {host}"), HIDDEN_DETAIL)
        } else {
            (action.to_owned(), ("Host", self.text(host)))
        }
    }

    fn warning(&self, invocation_status: &str) -> String {
        if self.escaped_hidden && !invocation_status.is_empty() {
            return format!("{invocation_status} Hidden characters are shown as escapes.");
        }
        if self.escaped_hidden {
            return "Hidden characters are shown as escapes.".into();
        }
        invocation_status.into()
    }
}

const HIDDEN_DETAIL: (&str, String) = ("", String::new());

/// Complete visible copy for one approval. Details carry independent labels
/// and values. Do not add Debug or use these strings in diagnostics.
pub struct ApprovalView {
    pub title: String,
    pub command_label: String,
    pub command: String,
    pub warning: String,
    pub details: [(&'static str, String); 7],
    pub environment_label: String,
    pub environment: String,
    pub signature_scope: &'static str,
}

impl ApprovalView {
    pub fn command(request: &RequestV1) -> Self {
        let mut display = DisplayCopy::default();
        // v1 sends a number but no platform. Zero indicates elevation for
        // the Unix and Windows producers, with a Unix-specific account name.
        let uid = request.runas_uid;
        let (action, target) =
            if let Some(euid) = request.execution.as_ref().and_then(|c| c.runas_euid) {
                (
                    format!("Run as UID {euid}"),
                    (
                        "Target account",
                        format!("Real UID {uid} · effective UID {euid}"),
                    ),
                )
            } else if uid == 0 {
                (
                    "Run as administrator".into(),
                    (
                        "Target account",
                        "UID 0 · root on Unix · SYSTEM on Windows".into(),
                    ),
                )
            } else {
                (format!("Run as UID {uid}"), HIDDEN_DETAIL)
            };
        let (title, host) = display.title_and_host(&action, &request.host);
        let argv = quote_argv(&request.argv);
        let mut command = if argv.is_empty() {
            display.text(&quote_argument(&request.command))
        } else if request.argv[0] != request.command {
            format!(
                "Executable  {}\nArguments  {}",
                display.text(&quote_argument(&request.command)),
                display.text(&argv)
            )
        } else {
            display.text(&argv)
        };
        for line in execution_details(request) {
            command.push('\n');
            command.push_str(&display.text(&line));
        }
        let callers = request
            .pid_chain
            .iter()
            .map(|caller| display.text(caller))
            .collect::<Vec<_>>();
        let caller_chain = if callers.is_empty() {
            "Unavailable".into()
        } else {
            callers.join("  →  ")
        };
        let details = [
            host,
            (
                "Requested by",
                format!("{} (UID {})", display.text(&request.user), request.uid),
            ),
            target,
            ("Working folder", display.text(&request.cwd)),
            ("Caller chain", caller_chain),
            (
                "Requester’s label",
                display.text(request.session.as_deref().unwrap_or("—")),
            ),
            HIDDEN_DETAIL,
        ];
        let environment = request
            .env
            .iter()
            .map(|entry| {
                // Quote names containing '=' so the boundary is visible.
                let name = if entry.name.contains('=') {
                    format!("'{}'", entry.name.replace('\'', r"'\''"))
                } else {
                    quote_argument(&entry.name)
                };
                format!("{}={}", display.text(&name), display.text(&entry.value))
            })
            .collect::<Vec<_>>()
            .join("\n");
        Self {
            title,
            command_label: String::new(),
            command,
            warning: display.warning(""),
            details,
            environment_label: format!("Environment ({})", request.env.len()),
            environment: if environment.is_empty() {
                "No entries".into()
            } else {
                environment
            },
            signature_scope: "Signs only this command.",
        }
    }

    pub fn authentication(request: &AuthRequestV1) -> Self {
        let trusted = &request.trusted;
        let mut display = DisplayCopy::default();
        let (title, host) = display.title_and_host("Authenticate sudo", &trusted.host);
        let invocation = &request.submitted.invocation;
        let (cwd, invocation_status) = match invocation {
            AuthInvocationV1::Available { cwd, .. } => (Some(cwd.as_str()), ""),
            AuthInvocationV1::Truncated { cwd, .. } => {
                (cwd.as_deref(), "Host supplied a partial command.")
            }
            AuthInvocationV1::Unavailable => (None, "Host command is unavailable."),
        };
        let command = display.text(&invocation_label(invocation));
        let invoking_uid = trusted.invoking_uid;
        let requester = match &trusted.invoking_user {
            Some(name) => format!("{} (UID {invoking_uid})", display.text(name)),
            None => format!("UID {invoking_uid}"),
        };
        let details = [
            host,
            ("Requested by", requester),
            (
                "Sudo account",
                format!(
                    "{} (UID {})",
                    display.text(&trusted.pam_user),
                    trusted.pam_uid
                ),
            ),
            ("Working folder", display.text(cwd.unwrap_or("Unavailable"))),
            (
                "Terminal",
                display.text(trusted.tty.as_deref().unwrap_or("Unavailable")),
            ),
            (
                "Requester’s label",
                display.text(
                    request
                        .submitted
                        .session
                        .as_deref()
                        .or(request.submitted.agent_label.as_deref())
                        .unwrap_or("—"),
                ),
            ),
            ("PAM service", display.text(&trusted.service)),
        ];
        Self {
            title,
            command_label: "Command from host (context only)".into(),
            command,
            warning: display.warning(invocation_status),
            details,
            environment_label: String::new(),
            environment: String::new(),
            signature_scope: "Authenticates only this sudo session.",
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
            warning: view.warning,
            details: view.details,
            environment_label: view.environment_label,
            environment: view.environment,
            signature_scope: view.signature_scope,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DisplayCopy, quote_argv};

    fn display_text(value: &str) -> String {
        DisplayCopy::default().text(value)
    }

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
