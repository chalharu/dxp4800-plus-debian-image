//! `gmail-auth`: Gmail OAuth consent helper.
//!
//! Rust port of `site-services/notify/gmail-auth.py`. Same CLI
//! (`auth-url` / `exchange`), same stdout contract (URL on stdout;
//! refresh token on stdout ONLY), same exit codes (0 ok, 1 exchange
//! failure, 2 usage/state errors).

use std::path::PathBuf;

use dxp4800_notify::gmail::{cmd_auth_url, cmd_exchange, default_state_file};

fn usage() -> ! {
    eprintln!("usage: gmail-auth auth-url --client-id ID [--redirect-uri URI] [--state-file PATH]");
    eprintln!(
        "       gmail-auth exchange CODE --client-id ID [--client-secret SECRET] [--redirect-uri URI] [--state STATE] [--state-file PATH] [--token-url URL]"
    );
    std::process::exit(2);
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let Some(command) = argv.next() else { usage() };
    let mut client_id: Option<String> = None;
    let mut client_secret: Option<String> = None;
    let mut redirect_uri: Option<String> = None;
    let mut state: Option<String> = None;
    let mut state_file: Option<PathBuf> = None;
    let mut token_url: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let rest: Vec<String> = argv.collect();
    let mut it = rest.into_iter().peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--client-id" => client_id = it.next(),
            "--client-secret" => client_secret = it.next(),
            "--redirect-uri" => redirect_uri = it.next(),
            "--state" => state = it.next(),
            "--state-file" => state_file = it.next().map(PathBuf::from),
            "--token-url" => token_url = it.next(),
            _ => positional.push(arg),
        }
    }
    let state_file = state_file.unwrap_or_else(default_state_file);
    let rc = match command.as_str() {
        "auth-url" => {
            if !positional.is_empty() {
                usage();
            }
            cmd_auth_url(
                client_id.as_deref(),
                redirect_uri
                    .as_deref()
                    .unwrap_or(dxp4800_notify::gmail::REDIRECT_DEFAULT),
                &state_file,
            )
        }
        "exchange" => {
            if positional.len() != 1 {
                usage();
            }
            cmd_exchange(
                &positional[0],
                client_id.as_deref(),
                client_secret.as_deref(),
                redirect_uri.as_deref(),
                state.as_deref(),
                &state_file,
                token_url.as_deref(),
            )
        }
        _ => usage(),
    };
    std::process::exit(rc);
}
