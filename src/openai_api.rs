//! `ammit review --via openai-api`: asks a model behind an OpenAI-compatible server
//! (`/chat/completions`), for example Qwen on your own machine or network.
//!
//! Ammit has no network code. The system's `curl` does the sending, started without a
//! shell and without its config file. Where to send, which model and which key come
//! from environment variables only, never from the repository: a pull request must not
//! be able to choose where the prompt goes.

use crate::child::{EmptyDir, run};
use crate::review::{Prompt, clean};
use serde::Deserialize;
use std::net::IpAddr;

/// Room for the answer, including what some models spend on thinking.
const MAX_TOKENS: u32 = 16_000;

/// Where and how to ask. Built from the environment by [`Server::from_values`].
pub struct Server {
    url: String,
    plain_http: bool,
    key: Option<String>,
}

impl Server {
    /// `base` is the address up to and including `/v1`.
    // ammit: mitigates T-014 (the address is checked; plain http only stays in the local network)
    pub fn from_values(base: Option<&str>, key: Option<&str>) -> Result<Server, String> {
        let base = base
            .map(str::trim)
            .filter(|b| !b.is_empty())
            .ok_or("--via openai-api needs AMMIT_REVIEW_URL, for example http://127.0.0.1:8000/v1")?
            .trim_end_matches('/');
        let bad = |why: &str| Err(format!("AMMIT_REVIEW_URL is not usable: {why}"));
        if base.len() > 500
            || !base
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".:/-_[]~".contains(c))
        {
            return bad("only a plain address like https://host/v1 is allowed");
        }
        let (plain_http, rest) = if let Some(rest) = base.strip_prefix("https://") {
            (false, rest)
        } else if let Some(rest) = base.strip_prefix("http://") {
            (true, rest)
        } else {
            return bad("it must start with https:// or http://");
        };
        let host = host_of(rest);
        if host.is_empty() {
            return bad("it names no host");
        }
        if plain_http && !is_local(host) {
            return bad(
                "http:// is only allowed for localhost and private network addresses (as numbers); use https://",
            );
        }
        let key = key.map(str::trim).filter(|k| !k.is_empty());
        // The key becomes one quoted line in curl's config; nothing may end that line.
        if key.is_some_and(|k| {
            !k.chars()
                .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
        }) {
            return Err("AMMIT_REVIEW_API_KEY holds characters that no key has".into());
        }
        Ok(Server {
            url: format!("{base}/chat/completions"),
            plain_http,
            key: key.map(str::to_string),
        })
    }

    /// For the notice before sending.
    pub fn describe(&self) -> String {
        let note = if self.plain_http {
            " (http: not encrypted)"
        } else {
            ""
        };
        format!("{}{note}", self.url)
    }
}

fn host_of(rest: &str) -> &str {
    let authority = rest.split('/').next().unwrap_or_default();
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or_default();
    }
    authority.split(':').next().unwrap_or_default()
}

fn is_local(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    match host.parse() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || ip.is_unique_local(),
        Err(_) => false,
    }
}

/// Sends the prompt and returns the model's text.
pub fn ask(prompt: &Prompt, model: &str, server: &Server) -> Result<String, String> {
    let dir = EmptyDir::new().map_err(|e| format!("cannot create a temporary folder: {e}"))?;
    // No `tools` field: the reviewer has nothing it could call.
    let body = serde_json::json!({
        "model": model,
        "messages": [
            {"role": "system", "content": prompt.system},
            {"role": "user", "content": prompt.user},
        ],
        "max_tokens": MAX_TOKENS,
        "stream": false,
    });
    std::fs::write(dir.path().join("body.json"), body.to_string())
        .map_err(|e| format!("cannot write the request: {e}"))?;
    // ammit: mitigates T-019 (no curl config file, no redirects, http and https only)
    let mut args = vec![
        "--disable", // must come first: ignore ~/.curlrc
        "--silent",
        "--show-error",
        "--globoff",
        "--proto",
        "=http,https",
        "--max-redirs",
        "0",
        "--header",
        "Content-Type: application/json",
        "--data-binary",
        "@body.json",
        "--write-out",
        "\n%{http_code}",
        "--config",
        "-",
        "--url",
        &server.url,
    ];
    if server.plain_http {
        // A proxy would carry local traffic out of the local network.
        args.extend(["--noproxy", "*"]);
    }
    // The key goes in over standard input, so it shows up in no process list or file.
    let config = server.key.as_ref().map_or(String::new(), |key| {
        format!("header = \"Authorization: Bearer {key}\"\n")
    });
    let (ok, out) = run("curl", &args, &[], dir.path(), &config)?;
    if !ok {
        return Err("`curl` could not reach the server".into());
    }
    read_answer(&out).map_err(|e| match &server.key {
        Some(key) => e.replace(key.as_str(), "(key)"),
        None => e,
    })
}

#[derive(Deserialize)]
struct Answer {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: Message,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    content: Option<String>,
}

/// `out` is the response body, a line break and the HTTP status.
fn read_answer(out: &[u8]) -> Result<String, String> {
    let text = String::from_utf8_lossy(out);
    let (body, status) = text
        .rsplit_once('\n')
        .ok_or("`curl` did not answer in the expected form")?;
    if status != "200" {
        return Err(format!(
            "the server answered with status {}: {}",
            clean(status, 10),
            clean(body, 300)
        ));
    }
    let answer: Answer = serde_json::from_str(body)
        .map_err(|_| "the server did not answer in the OpenAI chat format".to_string())?;
    let choice = answer
        .choices
        .into_iter()
        .next()
        .ok_or("the server sent no answer")?;
    match choice.finish_reason.as_deref() {
        Some("length") => return Err("the answer was cut off before it was complete".into()),
        Some("content_filter") => return Err("the server declined to review this change".into()),
        _ => {}
    }
    let text = choice.message.content.unwrap_or_default();
    // Some servers leave the model's thinking in the text.
    Ok(match text.rsplit_once("</think>") {
        Some((_, after)) => after.to_string(),
        None => text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ammit: verifies T-014
    #[test]
    fn the_address_must_be_plain_and_http_stays_local() {
        let ok = |u: &str| Server::from_values(Some(u), None).is_ok();
        for good in [
            "https://models.example/v1",
            "http://localhost:11434/v1/",
            "http://127.0.0.1:8000/v1",
            "http://10.1.2.3/v1",
            "http://[::1]:8000/v1",
        ] {
            assert!(ok(good), "{good}");
        }
        for bad in [
            "",
            "models.example/v1",
            "file:///etc/passwd",
            "http://models.example/v1",
            "http://8.8.8.8/v1",
            "http://localhost.evil.example/v1",
            "http://127.0.0.1@evil.example/v1",
            "https://user:pw@models.example/v1",
            "https://models.example/v1?x=1",
            "https:///v1",
            "https://a b/v1",
        ] {
            assert!(!ok(bad), "{bad}");
        }
        assert!(Server::from_values(None, None).is_err());
    }

    // ammit: verifies T-019
    #[test]
    fn a_key_cannot_add_lines_to_the_curl_config() {
        let with = |k: &str| Server::from_values(Some("https://m.example/v1"), Some(k));
        assert!(with("sk-abc_123.x=").is_ok());
        for bad in ["a\nurl = \"https://evil.example\"", "a\"b", "a\\b", "a b"] {
            let e = with(bad).err().unwrap();
            assert!(!e.contains("evil"), "{e}");
        }
    }

    #[test]
    fn answers_are_read_and_failures_are_not_taken_as_a_review() {
        let good = b"{\"choices\":[{\"message\":{\"content\":\"<think>{hm}</think>{}\"},\"finish_reason\":\"stop\"}]}\n200";
        assert_eq!(read_answer(good).unwrap(), "{}");
        let cut =
            b"{\"choices\":[{\"message\":{\"content\":\"{}\"},\"finish_reason\":\"length\"}]}\n200";
        assert!(read_answer(cut).is_err());
        assert!(read_answer(b"{\"choices\":[]}\n200").is_err());
        assert!(read_answer(b"hello\n200").is_err());
        let e = read_answer(b"no \x1b[31m access\n401").unwrap_err();
        assert!(e.contains("401") && !e.contains('\u{1b}'), "{e}");
    }
}
