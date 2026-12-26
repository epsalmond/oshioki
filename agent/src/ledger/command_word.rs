//! Finds the command word in a sudo command line, and nothing else.
//!
//! An authentication request carries the command line as it was typed, which
//! can hold secrets anywhere after the command word and in assignments before
//! it. The Ledger may store the command word only, so this parser answers
//! `None` whenever sudo itself, or another sudo implementation, could read the
//! line differently. A missing name is a small loss; a stored secret is not.

/// Short options that stand alone.
const SHORT_FLAGS: &str = "ABbEHkNnPS";
/// Short options whose value is the rest of the cluster or the next word.
const SHORT_WITH_VALUE: &str = "CDgpRrTtu";

/// Long options that stand alone.
const LONG_FLAGS: &[&str] = &[
    "askpass",
    "background",
    "bell",
    "no-update",
    "non-interactive",
    "preserve-env",
    "preserve-groups",
    "reset-timestamp",
    "set-home",
    "stdin",
];
/// Long options whose value follows `=` or is the next word.
const LONG_WITH_VALUE: &[&str] = &[
    "chdir",
    "chroot",
    "close-from",
    "command-timeout",
    "group",
    "host",
    "prompt",
    "role",
    "type",
    "user",
];

/// Longer than any path a supported host accepts.
const MAX_WORD_BYTES: usize = 4096;

/// The command word of a sudo command line, or `None` when there is none or
/// it is not certain.
///
/// Options that run no command (`-l`, `-v`), start a shell (`-s`, `-i`), edit
/// files (`-e`, `sudoedit`) or are not in the tables above all give `None`.
/// So do abbreviated long options and `-h`, whose meaning depends on the word
/// after it.
pub fn typed_command(argv: &[String]) -> Option<&str> {
    let mut words = argv.iter().map(String::as_str);
    let program = words.next()?;
    if program.rsplit('/').next() != Some("sudo") {
        return None;
    }
    loop {
        let word = words.next()?;
        if word == "--" {
            return command_word(words.next()?);
        }
        if let Some(long) = word.strip_prefix("--") {
            skip_long(long, &mut words)?;
        } else if let Some(cluster) = word.strip_prefix('-') {
            skip_cluster(cluster, &mut words)?;
        } else if !is_assignment(word) {
            return command_word(word);
        }
    }
}

/// Steps over one long option and its value. `None` means it is not known.
fn skip_long<'a>(option: &str, words: &mut impl Iterator<Item = &'a str>) -> Option<()> {
    let (name, value) = match option.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (option, None),
    };
    if LONG_WITH_VALUE.contains(&name) {
        if value.is_none() {
            words.next()?;
        }
        return Some(());
    }
    // `--preserve-env=LIST` is the one flag that also takes a value, and only
    // after an equals sign.
    let takes_this_form = value.is_none() || name == "preserve-env";
    (LONG_FLAGS.contains(&name) && takes_this_form).then_some(())
}

/// Steps over one cluster of short options, such as `-nu root`.
fn skip_cluster<'a>(cluster: &str, words: &mut impl Iterator<Item = &'a str>) -> Option<()> {
    if cluster.is_empty() {
        return None;
    }
    let mut options = cluster.chars();
    while let Some(option) = options.next() {
        if SHORT_WITH_VALUE.contains(option) {
            if options.as_str().is_empty() {
                words.next()?;
            }
            return Some(());
        }
        if !SHORT_FLAGS.contains(option) {
            return None;
        }
    }
    Some(())
}

/// Whether sudo certainly reads this word as `VAR=value`.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|first: char| first.is_ascii_digit())
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    })
}

/// Accepts a word only if it can be nothing but a command name. A word with
/// an equals sign may be an assignment, one with a space may be a whole
/// command line in quotes, and one with a leading dash may be an option.
fn command_word(word: &str) -> Option<&str> {
    let certain = !word.is_empty()
        && word.len() <= MAX_WORD_BYTES
        && !word.starts_with('-')
        && !word.contains(|character: char| {
            character == '=' || character.is_whitespace() || character.is_control()
        });
    certain.then_some(word)
}

#[cfg(test)]
mod tests {
    use super::typed_command;

    fn parse(line: &[&str]) -> Option<String> {
        let argv: Vec<String> = line.iter().map(|word| (*word).to_owned()).collect();
        typed_command(&argv).map(str::to_owned)
    }

    #[test]
    fn the_command_word_is_found_past_known_options() {
        for (line, command) in [
            (&["sudo", "apt", "install", "x"][..], "apt"),
            (&["/usr/bin/sudo", "apt"], "apt"),
            (&["sudo", "-u", "root", "apt", "install", "x"], "apt"),
            (&["sudo", "-uroot", "apt"], "apt"),
            (&["sudo", "-nu", "root", "apt"], "apt"),
            (&["sudo", "-nEuroot", "apt"], "apt"),
            (
                &["sudo", "-nE", "-g", "wheel", "/usr/bin/apt"],
                "/usr/bin/apt",
            ),
            (&["sudo", "--user=root", "apt"], "apt"),
            (&["sudo", "--user", "root", "apt"], "apt"),
            (&["sudo", "--preserve-env=TOKEN", "apt"], "apt"),
            (&["sudo", "--preserve-env", "apt"], "apt"),
            (&["sudo", "--non-interactive", "--", "apt", "-y"], "apt"),
            // A value that looks like an option is still the value.
            (&["sudo", "-u", "-s", "apt"], "apt"),
        ] {
            assert_eq!(parse(line).as_deref(), Some(command), "{line:?}");
        }
    }

    #[test]
    fn assignments_and_arguments_are_never_the_command() {
        assert_eq!(parse(&["sudo", "TOKEN=abc", "cmd"]).as_deref(), Some("cmd"));
        assert_eq!(
            parse(&["sudo", "TOKEN=abc", "-u", "root", "B=c", "cmd", "secret"]).as_deref(),
            Some("cmd")
        );
        assert_eq!(
            parse(&["sudo", "sh", "-c", "secret"]).as_deref(),
            Some("sh")
        );
        for line in [
            &["sudo", "TOKEN=abc"][..],
            &["sudo", "--", "TOKEN=abc", "cmd"],
            &["sudo", "/x=secret", "cmd"],
            &["sudo", "a-b=secret", "cmd"],
            &["sudo", "=secret", "cmd"],
            &["sudo", "mysql -psecret"],
            &["sudo", "cmd\nsecret"],
        ] {
            assert_eq!(parse(line), None, "{line:?}");
        }
    }

    #[test]
    fn shell_edit_and_commandless_modes_are_not_known() {
        for line in [
            &["sudo", "-s"][..],
            &["sudo", "-s", "secret"],
            &["sudo", "-i"],
            &["sudo", "-iu", "alice"],
            &["sudo", "-ns", "secret"],
            &["sudo", "--shell", "secret"],
            &["sudo", "--login", "secret"],
            &["sudoedit", "f"],
            &["sudo", "-e", "f"],
            &["sudo", "--edit", "f"],
            &["sudo", "-l", "cmd"],
            &["sudo", "-v"],
            &["sudo", "-K"],
        ] {
            assert_eq!(parse(line), None, "{line:?}");
        }
    }

    #[test]
    fn unknown_or_incomplete_lines_are_not_known() {
        for line in [
            &[][..],
            &["sudo"],
            &["apt", "upgrade"],
            &["sudo", "-u"],
            &["sudo", "--user"],
            &["sudo", "-u", "root"],
            &["sudo", "--"],
            &["sudo", "-", "cmd"],
            &["sudo", ""],
            &["sudo", "-Z", "cmd"],
            &["sudo", "-nZ", "cmd"],
            &["sudo", "-h", "secret", "cmd"],
            &["sudo", "--us=root", "cmd"],
            &["sudo", "--stdin=x", "cmd"],
            &["sudo", "--unknown", "secret", "cmd"],
            &["sudo", "--", "-x"],
        ] {
            assert_eq!(parse(line), None, "{line:?}");
        }
    }
}
