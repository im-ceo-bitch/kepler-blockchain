//! Native drop-in CLI for gateway/identity_lab_gateway.py.
use spider_chain::gateway::{
    identity::{self, Config},
    Token,
};
use std::{collections::BTreeMap, path::PathBuf, process::ExitCode};

fn run() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let mut values = BTreeMap::new();
    while let Some(key) = args.next() {
        let key = key.into_string().map_err(|_| "invalid argument")?;
        if key == "--help" || key == "-h" {
            println!("spider-identity-gateway --token-file PATH [--listen 29330] [--read-port 29320] [--submit-port 29310]");
            return Ok(());
        }
        if !matches!(
            key.as_str(),
            "--listen" | "--read-port" | "--submit-port" | "--token-file"
        ) {
            return Err("unknown argument".into());
        }
        let value = args.next().ok_or("missing argument value")?;
        if values.insert(key, value).is_some() {
            return Err("duplicate argument".into());
        }
    }
    let port = |key: &str, default| -> Result<u16, String> {
        match values.get(key) {
            Some(value) => value
                .to_str()
                .ok_or("invalid port")?
                .parse()
                .map_err(|_| "invalid port".into()),
            None => Ok(default),
        }
    };
    let token_path = PathBuf::from(
        values
            .get("--token-file")
            .ok_or("--token-file required")?
            .clone(),
    );
    let config = Config {
        listen: port("--listen", 29330)?,
        read_port: port("--read-port", 29320)?,
        submit_port: port("--submit-port", 29310)?,
        token: Token::load(&token_path).map_err(|e| e.to_string())?,
    };
    identity::serve(config).map_err(|e| e.to_string())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Identity gateway: {e}");
            ExitCode::FAILURE
        }
    }
}
