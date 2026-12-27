//! Turns what the caller typed into the exact program that will run.
//!
//! The service resolves the program before asking, so the approver sees the
//! full path and the same path is what executes. Windows' own search rules
//! would look in the caller's current directory.

use anyhow::{Result, bail};

/// No inherited machine PATH, per-user entries, or caller-selected working
/// directory. Even a child of the Windows directory (e.g. Temp) can be
/// writable by an ordinary user.
pub fn system_path(system_root: &str, program_files: &str) -> String {
    format!(
        r"{system_root}\System32;{system_root}\System32\WindowsPowerShell\v1.0;{program_files}\PowerShell\7"
    )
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
                "encoded PowerShell cannot be read on the approval prompt; use -Command with plain text, and review every argument"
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
    let normalized = program.replace('/', "\\");
    let (parent, leaf) = normalized
        .rsplit_once('\\')
        .map_or((None, normalized.as_str()), |(directory, name)| {
            (Some(directory), name)
        });
    if leaf.is_empty()
        || leaf.contains([':', '"', ';'])
        || leaf.ends_with([' ', '.'])
        || leaf.chars().any(char::is_control)
        || (leaf.contains('.') && !leaf.to_ascii_lowercase().ends_with(".exe"))
    {
        bail!("give an executable name, without a script or shell extension");
    }
    let suffix = if leaf.contains('.') { "" } else { ".exe" };
    for dir in search_path.split(';') {
        let dir = dir.trim_end_matches('\\');
        if !matches!(dir.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', b'\\', ..])
            || parent.is_some_and(|path| !dir.eq_ignore_ascii_case(path))
        {
            continue;
        }
        let candidate = format!(r"{dir}\{leaf}{suffix}");
        if is_file(&candidate) {
            return Ok(candidate);
        }
    }
    bail!("use an executable in System32, Windows PowerShell or PowerShell 7")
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
    fn search_does_not_use_the_machine_path_or_caller_directory() {
        assert_eq!(
            system_path(r"C:\Windows", r"C:\Program Files"),
            r"C:\Windows\System32;C:\Windows\System32\WindowsPowerShell\v1.0;C:\Program Files\PowerShell\7"
        );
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
    fn only_executables_directly_in_a_trusted_directory_are_eligible() {
        for name in [
            r"C:\Users\agent\tool.exe",
            r"C:\Windows\Temp\tool.exe",
            r"C:\Windows\system32\..\Temp\tool.exe",
            r"C:\Windows\system32\tool.exe:other",
            r"C:\Windows\system32\run.cmd",
            r"C:\Windows\system32\run.bat",
            r"C:\Windows\system32\script.ps1",
            r"C:\Windows\system32\tool.exe.",
            r"C:\Windows\system32\tool.exe ",
            r"C:\Windows\system32\tool.exe\other.exe",
            r"run.bat",
            r"run.cmd",
            r"tool.com",
            r".\sc.exe",
            r"\\host\share\x.exe",
            r"C:sc.exe",
            r"\\?\C:\x.exe",
            "",
        ] {
            assert!(resolve_program(name, PATH, |_| true).is_err(), "{name}");
        }
        assert_eq!(
            resolve_program(r"c:/Windows/SYSTEM32/sc", PATH, exists).unwrap(),
            r"C:\Windows\system32\sc.exe"
        );
    }
}
