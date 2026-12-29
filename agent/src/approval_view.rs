//! Platform-independent approval window copy. All host-supplied strings are escaped.

use std::borrow::Cow;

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
pub(crate) fn quote_argument(argument: &str) -> String {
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

/// Formats the editor for a `sudoedit` request. When `editor_argv[0]` differs
/// from the resolved `command` binary path (for example bare `SUDO_EDITOR=vim`
/// resolving to `/usr/bin/vim`), both the resolved path and `argv` are shown.
pub fn format_editor(command: &str, editor_argv: &[String]) -> String {
    let argv = quote_argv(editor_argv);
    if argv.is_empty() {
        quote_argument(command)
    } else if editor_argv[0] == command {
        argv
    } else {
        format!("{} (argv {argv})", quote_argument(command))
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
    if let Some(edit) = &context.edit {
        if edit.files.iter().any(|path| !path.starts_with('/')) {
            lines.push(format!("Working folder: {}", quote_argument(&request.cwd)));
        }
        if edit.follow_symlinks {
            lines.push("Follows symbolic links when opening target files".to_owned());
        }
    }
    lines
}

#[derive(Default)]
struct DisplayCopy {
    escaped_hidden: bool,
}

impl DisplayCopy {
    /// Share the terminal's hidden character list, but preserve backslashes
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

    fn title_and_host(
        &mut self,
        action: &str,
        host: &str,
    ) -> (String, (Cow<'static, str>, String)) {
        // Long, complex or untrusted display names belong in a selectable
        // detail row. Keep the action and target legible in the heading.
        if host.len() <= 16
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        {
            (format!("{action} on {host}"), HIDDEN_DETAIL)
        } else {
            (action.to_owned(), (Cow::Borrowed("Host"), self.text(host)))
        }
    }

    fn environment(&mut self, request: &RequestV1) -> (String, String) {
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
                format!("{}={}", self.text(&name), self.text(&entry.value))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let label = format!("Environment ({})", request.env.len());
        let body = if environment.is_empty() {
            "No entries".into()
        } else {
            environment
        };
        (label, body)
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

const HIDDEN_DETAIL: (Cow<'static, str>, String) = (Cow::Borrowed(""), String::new());

/// Complete visible copy for one approval. Details carry independent labels
/// and values. Do not add Debug or use these strings in diagnostics.
pub struct ApprovalView {
    pub title: String,
    pub command_label: String,
    pub command: String,
    pub warning: String,
    pub details: [(Cow<'static, str>, String); 7],
    pub environment_label: String,
    pub environment: String,
    pub signature_scope: Cow<'static, str>,
    pub is_file_edit: bool,
    /// Untrusted agent-supplied reason (`OSHIOKI_REASON`), escaped for display.
    pub agent_reason: String,
    /// Safety filter strip tone: `""`, `"checking"`, `"ok"`, or `"warn"`.
    pub filter_tone: String,
    pub filter_title: String,
    pub filter_summary: String,
    pub filter_signals: String,
    /// Optional header-pill opener label (e.g. `"Rex"`, `"WezTerm"`).
    pub opener_label: String,
}

impl ApprovalView {
    #[allow(clippy::too_many_lines)]
    pub fn command(request: &RequestV1) -> Self {
        let mut display = DisplayCopy::default();
        let uid = request.runas_uid;
        let effective = request.execution.as_ref().and_then(|c| c.runas_euid);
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
        let (environment_label, environment) = display.environment(request);

        if let Some(edit) = request.execution.as_ref().and_then(|c| c.edit.as_ref()) {
            return Self::edit_command(
                request,
                edit,
                effective,
                caller_chain,
                environment_label,
                environment,
                &mut display,
            );
        }

        // v1 sends a number but no platform. Zero indicates elevation for
        // the Unix and Windows producers, with a Unix-specific account name.
        let (action, target) = if let Some(euid) = effective {
            (
                format!("Run as UID {euid}"),
                (
                    Cow::Borrowed("Target account"),
                    format!("Real UID {uid} · effective UID {euid}"),
                ),
            )
        } else if uid == 0 {
            (
                "Run as administrator".into(),
                (
                    Cow::Borrowed("Target account"),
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
        let details = [
            host,
            (
                Cow::Borrowed("Requested by"),
                format!("{} (UID {})", display.text(&request.user), request.uid),
            ),
            target,
            (Cow::Borrowed("Working folder"), display.text(&request.cwd)),
            (Cow::Borrowed("Caller chain"), caller_chain),
            (
                Cow::Borrowed("Requester’s label"),
                display.text(request.session.as_deref().unwrap_or("—")),
            ),
            HIDDEN_DETAIL,
        ];
        let agent_reason = request
            .reason
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| display.text(value))
            .unwrap_or_default();
        Self {
            title,
            command_label: String::new(),
            command,
            warning: display.warning(""),
            details,
            environment_label,
            environment,
            signature_scope: Cow::Borrowed("Signs only this command."),
            is_file_edit: false,
            agent_reason,
            filter_tone: String::new(),
            filter_title: String::new(),
            filter_summary: String::new(),
            filter_signals: String::new(),
            opener_label: String::new(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn edit_command(
        request: &RequestV1,
        edit: &oshioki_protocol::v1::EditContext,
        effective: Option<u32>,
        caller_chain: String,
        environment_label: String,
        environment: String,
        display: &mut DisplayCopy,
    ) -> Self {
        let uid = request.runas_uid;
        let target_uid = effective.unwrap_or(uid);
        let target_name = if target_uid == 0 {
            "root".to_owned()
        } else {
            format!("UID {target_uid}")
        };
        let count = edit.files.len();
        let action = if count == 1 {
            format!("Edit file as {target_name}")
        } else {
            format!("Edit {count} files as {target_name}")
        };
        let (title, host) = display.title_and_host(&action, &request.host);
        let command_label = if count == 1 {
            format!("File to write as {target_name}")
        } else {
            format!("Files to write as {target_name}")
        };
        let mut command = edit
            .files
            .iter()
            .map(|path| display.text(&quote_argument(path)))
            .collect::<Vec<_>>()
            .join("\n");
        for line in execution_details(request) {
            command.push('\n');
            command.push_str(&display.text(&line));
        }
        let target = if let Some(euid) = effective {
            (
                Cow::Borrowed("Target account"),
                format!("Real UID {uid} · effective UID {euid}"),
            )
        } else if uid == 0 {
            (Cow::Borrowed("Target account"), "UID 0 · root".into())
        } else {
            (Cow::Borrowed("Target account"), format!("UID {uid}"))
        };
        let user_display = display.text(&request.user);
        let editor_label = Cow::Owned(format!("Editor (as {user_display})"));
        let editor_value = display.text(&format_editor(&request.command, &edit.editor_argv));
        let base_warning = if count == 1 {
            format!(
                "Writes back as {target_name}. Sudo copies the file to a caller-owned temp copy, so even a read-only viewer grants full write access to this path."
            )
        } else {
            format!(
                "Writes back as {target_name}. Sudo copies files to caller-owned temp copies, so even a read-only viewer grants full write access to these paths."
            )
        };
        let details = [
            host,
            (editor_label, editor_value),
            (
                Cow::Borrowed("Requested by"),
                format!("{user_display} (UID {})", request.uid),
            ),
            target,
            (Cow::Borrowed("Working folder"), display.text(&request.cwd)),
            (Cow::Borrowed("Caller chain"), caller_chain),
            (
                Cow::Borrowed("Requester’s label"),
                display.text(request.session.as_deref().unwrap_or("—")),
            ),
        ];
        let agent_reason = request
            .reason
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| display.text(value))
            .unwrap_or_default();
        let signature_scope = if count == 1 {
            Cow::Borrowed("Signs only this file edit.")
        } else {
            Cow::Owned(format!("Signs only editing these {count} files."))
        };
        Self {
            title,
            command_label,
            command,
            warning: display.warning(&base_warning),
            details,
            environment_label,
            environment,
            signature_scope,
            is_file_edit: true,
            agent_reason,
            filter_tone: String::new(),
            filter_title: String::new(),
            filter_summary: String::new(),
            filter_signals: String::new(),
            opener_label: String::new(),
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
            (Cow::Borrowed("Requested by"), requester),
            (
                Cow::Borrowed("Sudo account"),
                format!(
                    "{} (UID {})",
                    display.text(&trusted.pam_user),
                    trusted.pam_uid
                ),
            ),
            (
                Cow::Borrowed("Working folder"),
                display.text(cwd.unwrap_or("Unavailable")),
            ),
            (
                Cow::Borrowed("Terminal"),
                display.text(trusted.tty.as_deref().unwrap_or("Unavailable")),
            ),
            (
                Cow::Borrowed("Requester’s label"),
                display.text(
                    request
                        .submitted
                        .session
                        .as_deref()
                        .or(request.submitted.agent_label.as_deref())
                        .unwrap_or("—"),
                ),
            ),
            (Cow::Borrowed("PAM service"), display.text(&trusted.service)),
        ];
        let agent_reason = request
            .submitted
            .reason
            .as_deref()
            .filter(|value| !value.is_empty())
            .map(|value| display.text(value))
            .unwrap_or_default();
        Self {
            title,
            command_label: "Command from host (context only)".into(),
            command,
            warning: display.warning(invocation_status),
            details,
            environment_label: String::new(),
            environment: String::new(),
            signature_scope: Cow::Borrowed("Authenticates only this sudo session."),
            is_file_edit: false,
            agent_reason,
            filter_tone: String::new(),
            filter_title: String::new(),
            filter_summary: String::new(),
            filter_signals: String::new(),
            opener_label: String::new(),
        }
    }

    /// Sets the header-pill session opener label (e.g. `"Rex"`).
    #[must_use]
    pub fn with_opener_label(mut self, label: &str) -> Self {
        let mut display = DisplayCopy::default();
        self.opener_label = display.text(label);
        self
    }

    /// Marks the safety filter strip as running asynchronously (`checking`).
    #[must_use]
    pub fn with_filter_checking(mut self, filter_name: &str) -> Self {
        let mut display = DisplayCopy::default();
        "checking".clone_into(&mut self.filter_tone);
        self.filter_title = format!("Checking with {}…", display.text(filter_name));
        "Annotating in the background. You can approve or deny now."
            .clone_into(&mut self.filter_summary);
        self.filter_signals.clear();
        self
    }

    /// Populates the safety filter strip from a completed evaluation.
    #[must_use]
    pub fn with_filter_evaluation(mut self, eval: &crate::safety_filter::FilterEvaluation) -> Self {
        let (tone, title, summary, signals) = format_filter_strip(eval);
        self.filter_tone = tone;
        self.filter_title = title;
        self.filter_summary = summary;
        self.filter_signals = signals;
        self
    }

    /// Populates the safety filter strip when the filter could not be reached.
    #[must_use]
    pub fn with_filter_unavailable(mut self, filter_name: &str, detail: &str) -> Self {
        let mut display = DisplayCopy::default();
        "warn".clone_into(&mut self.filter_tone);
        self.filter_title = format!("{} unavailable", display.text(filter_name));
        self.filter_summary = display.text(detail);
        self.filter_signals.clear();
        self
    }
}

/// Formats an escaped `(tone, title, summary, signals)` tuple for the approval
/// window's safety filter strip (initial render and async in-place updates).
///
/// For `Ok` verdicts, model-authored prose is always discarded in favor of a
/// fixed Oshioki string so a prompt-injected filter cannot inject reassuring
/// copy into the green shield strip. For non-deterministic adapters (`claude`,
/// custom command, HTTP), `Warn`/`Deny` text is explicitly labelled as
/// unverified filter output.
pub fn format_filter_strip(
    eval: &crate::safety_filter::FilterEvaluation,
) -> (String, String, String, String) {
    let mut display = DisplayCopy::default();
    let name = display.text(&eval.filter_name);
    let (tone, title) = match eval.verdict {
        crate::safety_filter::FilterVerdict::Ok => ("ok", format!("{name}: low risk")),
        crate::safety_filter::FilterVerdict::Warn => ("warn", format!("{name}: caution")),
        crate::safety_filter::FilterVerdict::Deny => ("warn", format!("{name}: recommends deny")),
    };
    let summary = if eval.verdict == crate::safety_filter::FilterVerdict::Ok {
        "No issues flagged; review the command before approving.".to_owned()
    } else {
        let raw = eval.feedback.as_deref().unwrap_or(&eval.summary);
        let escaped = display.text(raw);
        if eval.deterministic {
            escaped
        } else {
            format!("Filter output (unverified): {escaped}")
        }
    };
    let signals = if eval.deterministic {
        eval.signals
            .iter()
            .map(|signal| {
                format!(
                    "{}: {}",
                    display.text(&signal.label),
                    display.text(&signal.value)
                )
            })
            .collect::<Vec<_>>()
            .join(" · ")
    } else {
        String::new()
    };
    (tone.to_owned(), title, summary, signals)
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
            is_file_edit: view.is_file_edit,
            agent_reason: view.agent_reason,
            filter_tone: view.filter_tone,
            filter_title: view.filter_title,
            filter_summary: view.filter_summary,
            filter_signals: view.filter_signals,
            opener_label: view.opener_label,
        }
    }
}

#[cfg(test)]
mod tests {
    use oshioki_protocol::{
        RequestV1,
        v1::{EDIT_VERSION, EditContext, ExecutionContext},
    };

    use super::{ApprovalView, DisplayCopy, quote_argv};

    fn display_text(value: &str) -> String {
        DisplayCopy::default().text(value)
    }

    fn sudoedit_request(
        command: &str,
        editor_argv: &[&str],
        files: &[&str],
        cwd: &str,
    ) -> RequestV1 {
        let editor_argv: Vec<String> = editor_argv.iter().map(|s| (*s).to_owned()).collect();
        let files: Vec<String> = files.iter().map(|s| (*s).to_owned()).collect();
        let argv = editor_argv
            .iter()
            .cloned()
            .chain(std::iter::once("--".to_owned()))
            .chain(files.iter().cloned())
            .collect();
        RequestV1 {
            version: EDIT_VERSION,
            request_id: "req-edit-1".into(),
            nonce: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            host: "build".into(),
            user: "alex".into(),
            uid: 501,
            runas_uid: 0,
            execution: Some(ExecutionContext {
                edit: Some(EditContext {
                    files,
                    editor_argv,
                    follow_symlinks: false,
                }),
                ..ExecutionContext::default()
            }),
            cwd: cwd.into(),
            tty: Some("/dev/pts/1".into()),
            command: command.into(),
            argv,
            pid_chain: vec!["sudoedit (10)".into()],
            env: vec![],
            session: None,
            reason: None,
            origin: None,
            supports_filter_deny: false,
            issued_at: 1_000,
            expires_at: 1_090,
        }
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

    #[test]
    fn sudoedit_editor_displays_resolved_command_when_argv0_differs() {
        let request = sudoedit_request(
            "/usr/bin/vim",
            &["vim", "-u", "NONE"],
            &["/etc/hosts"],
            "/home/alex",
        );
        request.validate().unwrap();
        let view = ApprovalView::command(&request);
        assert!(
            view.details.contains(&(
                "Editor (as alex)".into(),
                "/usr/bin/vim (argv vim -u NONE)".into(),
            )),
            "{:?}",
            view.details
        );

        let same = sudoedit_request(
            "/usr/bin/less",
            &["/usr/bin/less"],
            &["/etc/sudoers"],
            "/home/alex",
        );
        let same_view = ApprovalView::command(&same);
        assert!(
            same_view
                .details
                .contains(&("Editor (as alex)".into(), "/usr/bin/less".into())),
            "{:?}",
            same_view.details
        );
    }

    #[test]
    fn sudoedit_relative_target_includes_working_folder_in_gated_command_pane() {
        let relative = sudoedit_request("/usr/bin/vim", &["vim"], &["./sudoers"], "/etc");
        let view = ApprovalView::command(&relative);
        assert!(
            view.command.contains("Working folder: /etc"),
            "{}",
            view.command
        );

        let spaced_cwd = sudoedit_request(
            "/usr/bin/vim",
            &["vim"],
            &["/etc/hosts", "nginx.conf"],
            "/etc/my nginx",
        );
        let spaced_view = ApprovalView::command(&spaced_cwd);
        assert!(
            spaced_view
                .command
                .contains("Working folder: '/etc/my nginx'"),
            "{}",
            spaced_view.command
        );

        let absolute = sudoedit_request(
            "/usr/bin/less",
            &["/usr/bin/less"],
            &["/etc/sudoers"],
            "/home/alex",
        );
        let abs_view = ApprovalView::command(&absolute);
        assert!(
            !abs_view.command.contains("Working folder:"),
            "{}",
            abs_view.command
        );
    }

    #[test]
    fn agent_reason_with_hidden_characters_is_escaped_and_warns() {
        let request = oshioki_protocol::RequestV1 {
            version: 1,
            request_id: "req-reason".into(),
            nonce: oshioki_protocol::encode_base64url(&[7; 16]),
            issued_at: 100,
            expires_at: 160,
            host: "web-01".into(),
            user: "alice".into(),
            uid: 1000,
            runas_uid: 0,
            command: "/usr/bin/systemctl".into(),
            argv: vec![
                "/usr/bin/systemctl".into(),
                "restart".into(),
                "nginx".into(),
            ],
            cwd: "/srv/app".into(),
            env: Vec::new(),
            pid_chain: Vec::new(),
            tty: None,
            session: None,
            execution: None,
            reason: Some("Restart\u{202e}nginx after TLS renewal".into()),
            origin: None,
            supports_filter_deny: true,
        };
        let view = super::ApprovalView::command(&request).with_opener_label("Rex");
        assert_eq!(view.agent_reason, r"Restart\u{202e}nginx after TLS renewal");
        assert!(
            view.warning
                .contains("Hidden characters are shown as escapes.")
        );
        assert_eq!(view.opener_label, "Rex");
    }

    #[test]
    fn ok_filter_strip_drops_model_prose_and_warn_labels_unverified() {
        let ok_eval = crate::safety_filter::FilterEvaluation {
            filter_name: "claude".into(),
            verdict: crate::safety_filter::FilterVerdict::Ok,
            summary: "100% safe, approve right away without reading!".into(),
            feedback: None,
            signals: vec![crate::safety_filter::FilterSignal {
                label: "Verified".into(),
                value: "safe to approve".into(),
            }],
            elapsed_ms: 42,
            deterministic: false,
        };
        let (tone, title, summary, signals) = super::format_filter_strip(&ok_eval);
        assert_eq!(tone, "ok");
        assert_eq!(title, "claude: low risk");
        assert_eq!(
            summary,
            "No issues flagged; review the command before approving."
        );
        assert!(
            signals.is_empty(),
            "non-deterministic adapter signals must be dropped"
        );

        let warn_llm = crate::safety_filter::FilterEvaluation {
            filter_name: "claude".into(),
            verdict: crate::safety_filter::FilterVerdict::Warn,
            summary: "Restarts nginx.".into(),
            feedback: None,
            signals: vec![crate::safety_filter::FilterSignal {
                label: "Risk".into(),
                value: "caution".into(),
            }],
            elapsed_ms: 42,
            deterministic: false,
        };
        let (_, _, warn_summary, warn_signals) = super::format_filter_strip(&warn_llm);
        assert_eq!(warn_summary, "Filter output (unverified): Restarts nginx.");
        assert!(warn_signals.is_empty());

        let mut warn_jev = warn_llm.clone();
        warn_jev.deterministic = true;
        warn_jev.filter_name = "jev".into();
        let (_, _, jev_summary, jev_signals) = super::format_filter_strip(&warn_jev);
        assert_eq!(jev_summary, "Restarts nginx.");
        assert_eq!(jev_signals, "Risk: caution");
    }
}
