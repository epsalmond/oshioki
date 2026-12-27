//! Turns what the caller typed into the exact program that will run.
//!
//! The service resolves the program before asking, so the approver sees the
//! full path and the same path is what executes. Windows' own search rules
//! would look in the caller's current directory.

use anyhow::{Result, bail};

const EXTENSIONS: [&str; 4] = [".exe", ".com", ".cmd", ".bat"];

/// `C:\...` only. Drive-relative, rooted, UNC, and device paths all depend on
/// state the approver cannot see, or name something off this machine.
pub fn is_local_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && !path.contains('\0')
}

/// Keeps the search path entries that only an administrator can change.
///
/// Installers add per-user folders to the machine path. A caller could plant a
/// program there, or a DLL that the approved command then loads.
pub fn protected_path(search_path: &str, roots: &[String]) -> String {
    let normal = |path: &str| {
        path.replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let inside = |entry: &str| {
        let entry = normal(entry);
        is_local_absolute(&format!("{entry}\\"))
            && !entry.split('\\').any(|part| part == "..")
            && roots
                .iter()
                .filter(|root| is_local_absolute(root))
                .any(|root| {
                    entry
                        .strip_prefix(&normal(root))
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
                })
    };
    search_path
        .split(';')
        .map(|entry| entry.trim_matches('"'))
        .filter(|entry| inside(entry))
        .collect::<Vec<_>>()
        .join(";")
}

/// Refuses PowerShell's base64 command form, which nobody can read on the
/// approval prompt.
///
/// This keeps honest callers readable. It is not a filter for hostile ones:
/// there are endless other ways to write an unreadable command.
pub fn refuse_encoded(argv: &[String]) -> Result<()> {
    let mut powershell = false;
    for word in argv
        .iter()
        .flat_map(|argument| argument.split(|c: char| c.is_whitespace() || "\"'&|;()".contains(c)))
    {
        let word = word.to_ascii_lowercase();
        let name = word.rsplit(['\\', '/']).next().unwrap_or_default();
        if matches!(
            name.strip_suffix(".exe").unwrap_or(name),
            "powershell" | "pwsh"
        ) {
            powershell = true;
            continue;
        }
        // PowerShell takes any prefix of the name, `/`, and typographic dashes.
        let Some(flag) = word.strip_prefix(['-', '/', '\u{2013}', '\u{2014}', '\u{2015}']) else {
            continue;
        };
        let flag = flag.split(':').next().unwrap_or_default();
        if powershell
            && !flag.is_empty()
            && (flag == "ec"
                || "encodedcommand".starts_with(flag)
                || (flag.len() > 7 && "encodedarguments".starts_with(flag)))
        {
            bail!(
                "encoded PowerShell cannot be read on the approval prompt; use -Command with plain text, or -File"
            );
        }
    }
    Ok(())
}

/// Resolves `program` against the service's own `search_path`.
pub fn resolve_program(
    program: &str,
    search_path: &str,
    is_file: impl Fn(&str) -> bool,
) -> Result<String> {
    if program.is_empty() || program.contains('\0') {
        bail!("no program given");
    }
    let lower = program.to_ascii_lowercase();
    let has_extension = EXTENSIONS
        .iter()
        .any(|extension| lower.ends_with(extension));
    let try_base = |base: &str| -> Option<String> {
        if has_extension {
            return is_file(base).then(|| base.to_owned());
        }
        EXTENSIONS
            .iter()
            .map(|extension| format!("{base}{extension}"))
            .find(|candidate| is_file(candidate))
    };
    if program.contains(['\\', '/', ':']) {
        if !is_local_absolute(program) {
            bail!("give a bare program name or a full path such as C:\\tools\\x.exe");
        }
        if let Some(found) = try_base(program) {
            return Ok(found);
        }
    } else {
        for directory in search_path.split(';').map(|entry| entry.trim_matches('"')) {
            if !is_local_absolute(directory) {
                continue;
            }
            if let Some(found) =
                try_base(&format!("{}\\{program}", directory.trim_end_matches('\\')))
            {
                return Ok(found);
            }
        }
    }
    bail!(
        "program not found on the system PATH (shell built-ins need `cmd /c` or `powershell -Command`)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = r"relative;C:\Windows\system32\;C:\Windows";

    fn exists(path: &str) -> bool {
        [
            r"C:\Windows\system32\sc.exe",
            r"C:\tools\run.cmd",
            r"relative\evil.exe",
        ]
        .contains(&path)
    }

    #[test]
    fn bare_names_resolve_on_the_system_path_only() {
        assert_eq!(
            resolve_program("sc", PATH, exists).unwrap(),
            r"C:\Windows\system32\sc.exe"
        );
        assert_eq!(
            resolve_program("sc.exe", PATH, exists).unwrap(),
            r"C:\Windows\system32\sc.exe"
        );
        assert!(resolve_program("evil", PATH, exists).is_err());
    }

    #[test]
    fn only_protected_folders_stay_on_the_path() {
        let roots = [r"C:\WINDOWS".to_owned(), r"C:\Program Files".to_owned()];
        assert_eq!(
            protected_path(
                r#"C:\Program Files\Git\cmd;C:\Users\a\PowerShell\7\;c:\windows\System32\;"C:\Windows";C:\WindowsEvil;C:\Windows\..\Users\a;D:\x;relative;\\h\s;"#,
                &roots
            ),
            r"C:\Program Files\Git\cmd;c:\windows\System32\;C:\Windows"
        );
        assert_eq!(protected_path(r"C:\Windows", &[String::new()]), "");
    }

    #[test]
    fn encoded_powershell_is_refused_and_plain_is_not() {
        let argv = |line: &str| line.split('~').map(str::to_owned).collect::<Vec<_>>();
        for line in [
            r"C:\W\powershell.exe~-NoProfile~-EncodedCommand~SQBFAFgA",
            "pwsh~-e~SQBFAFgA",
            "powershell~/enc~SQBFAFgA",
            "powershell~\u{2013}EC~SQBFAFgA",
            "powershell~-EncodedArguments~SQBFAFgA",
            "cmd.exe~/c~powershell -nop -enc SQBFAFgA",
            "cmd.exe~/c~\"C:\\W\\PowerShell.EXE\" -en SQBFAFgA",
        ] {
            assert!(refuse_encoded(&argv(line)).is_err(), "{line}");
        }
        for line in [
            "powershell~-NoProfile~-Command~Get-Service x -ea Stop",
            r"powershell~-ExecutionPolicy~Bypass~-File~C:\t\a.ps1",
            "tool.exe~-e~value",
        ] {
            assert!(refuse_encoded(&argv(line)).is_ok(), "{line}");
        }
    }

    #[test]
    fn paths_must_be_full_and_local() {
        assert_eq!(
            resolve_program(r"C:\tools\run", PATH, exists).unwrap(),
            r"C:\tools\run.cmd"
        );
        for path in [
            r".\sc.exe",
            r"\\host\share\x.exe",
            r"C:sc.exe",
            r"\\?\C:\x.exe",
            "",
        ] {
            assert!(resolve_program(path, PATH, |_| true).is_err(), "{path}");
        }
    }
}
