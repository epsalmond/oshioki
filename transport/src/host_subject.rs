//! Subjects for the native approver in the broker's separate host account.

const PREFIX: &str = "oshioki.host.v1";
pub const REQUESTS: &str = "oshioki.host.v1.*.request";

pub fn valid_name(name: &str) -> bool {
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    !name.is_empty()
        && name.len() <= 63
        && name.bytes().next().is_some_and(alphanumeric)
        && name.bytes().last().is_some_and(alphanumeric)
        && name.bytes().all(|byte| alphanumeric(byte) || byte == b'-')
}

pub fn request(name: &str) -> String {
    format!("{PREFIX}.{name}.request")
}

pub fn request_host(subject: &str) -> Option<&str> {
    let name = subject
        .strip_prefix("oshioki.host.v1.")?
        .strip_suffix(".request")?;
    valid_name(name).then_some(name)
}

pub fn reply(host: Option<&str>, kind: &str, request_id: &str) -> String {
    match host {
        Some(host) => format!("{PREFIX}.{host}.{kind}.{request_id}"),
        None => format!("oshioki.{kind}.{request_id}"),
    }
}
