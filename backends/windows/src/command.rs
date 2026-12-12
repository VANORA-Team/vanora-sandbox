//! Windows command-line encoding for MXC and the contained program.

pub(crate) fn command_line(application: &str, argv: &[String]) -> String {
    let mut values = Vec::with_capacity(argv.len() + 1);
    values.push(application.to_owned());
    values.extend(argv.iter().skip(1).cloned());
    // cmd.exe does not parse C runtime escapes. With `/s /c` it removes the
    // first and last quote of the rest of its command line and runs what is
    // between verbatim, so `\"` would reach the command as a backslash and a
    // quote: `node -e "process.exit(7)"` evaluated a string literal, and
    // `start "" /b ...` lost its title. The command goes between one pair of
    // quotes unescaped, as Node and Python pass it to cmd.
    let is_cmd = std::path::Path::new(application)
        .file_name()
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd")
        });
    let switches = values
        .iter()
        .position(|value| value.eq_ignore_ascii_case("/c") || value.eq_ignore_ascii_case("/k"));
    if let Some(index) = switches.filter(|index| {
        is_cmd
            && values[1..*index]
                .iter()
                .any(|value| value.eq_ignore_ascii_case("/s"))
    }) {
        let mut line = values[..=index]
            .iter()
            .map(|value| quote_windows_arg(value))
            .collect::<Vec<_>>()
            .join(" ");
        line.push_str(" \"");
        line.push_str(&values[index + 1..].join(" "));
        line.push('"');
        return line;
    }
    values
        .iter()
        .map(|value| quote_windows_arg(value))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn quote_windows_arg(value: &str) -> String {
    if !value.is_empty() && !value.chars().any(|ch| ch.is_whitespace() || ch == '"') {
        return value.to_owned();
    }
    let mut result = String::from("\"");
    let mut slashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            slashes += 1;
        } else if ch == '"' {
            result.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
            result.push(ch);
            slashes = 0;
        } else {
            result.extend(std::iter::repeat_n('\\', slashes));
            result.push(ch);
            slashes = 0;
        }
    }
    result.extend(std::iter::repeat_n('\\', slashes * 2));
    result.push('"');
    result
}
