//! `email_api tokens ...`: issue, list, inspect and revoke API tokens.
//!
//! Run where the API runs (it reads the same MongoDB settings), e.g.
//! `docker compose exec email-api email_api tokens create --user alice --label "support agent"`.

use chrono::Utc;
use mongodb::bson::doc;
use simple_smtp_server::api_tokens::{self, store, Scope, TokenSpec};

use crate::mongo_db_name;

const USAGE: &str = "\
Usage: email_api tokens <command>

  create --user <local-part> --label <text>
         [--scopes read,draft,send]   default: read
         [--days <n>]                 validity, default 30, at most 365
         [--requests-per-day <n>]     default 500
         [--sends-per-day <n>]        default 0, needed with the send scope
         [--allow-domain <domain>]    repeat to allow several; none: any domain
  list   [--user <local-part>]
  usage  <token-id> [--days <n>]     daily use, default the last 14 days
  revoke <token-id>";

/// If the process was started as `email_api tokens ...`, run that command and
/// return its exit code; otherwise return `None` and let the API start.
pub(crate) async fn run_token_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("tokens") {
        return None;
    }
    let code = match run(&args[1..]).await {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("{msg}\n\n{USAGE}");
            2
        }
    };
    Some(code)
}

/// Values of `--name value` options; `--name` may repeat.
fn opts<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].as_str())
        .collect()
}

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    opts(args, name).into_iter().last()
}

fn num<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> Result<T, String> {
    opt(args, name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("{name}: not a number: {v}")))
}

/// Build a token spec from the options of `create`.
fn spec_from(args: &[String]) -> Result<TokenSpec, String> {
    let user_id = opt(args, "--user").ok_or("--user is required")?.to_string();
    if !api_tokens::valid_user_id(&user_id) {
        return Err(format!("--user must be a mailbox local part (alice, not alice@domain): {user_id}"));
    }
    let label = opt(args, "--label").ok_or("--label is required: who or what will hold the token")?;
    let scopes = opt(args, "--scopes")
        .unwrap_or("read")
        .split(',')
        .map(|s| Scope::parse(s).ok_or(format!("unknown scope: {s}")))
        .collect::<Result<Vec<_>, _>>()?;
    let spec = TokenSpec {
        user_id,
        label: label.to_string(),
        valid_days: num(args, "--days", 30)?,
        daily_requests: num(args, "--requests-per-day", 500)?,
        daily_sends: num(args, "--sends-per-day", 0)?,
        allowed_domains: opts(args, "--allow-domain").into_iter().map(String::from).collect(),
        scopes,
    };
    if !(1..=365).contains(&spec.valid_days) {
        return Err("--days must be between 1 and 365".into());
    }
    if spec.scopes.contains(&Scope::Send) && spec.daily_sends == 0 {
        return Err("the send scope needs --sends-per-day greater than 0".into());
    }
    Ok(spec)
}

async fn connect() -> Result<mongodb::Client, String> {
    mongodb::Client::with_uri_str(crate::startup::build_mongo_uri())
        .await
        .map_err(|e| format!("cannot reach MongoDB: {e}"))
}

async fn run(args: &[String]) -> Result<(), String> {
    let command = args.first().map(String::as_str).ok_or("missing command")?;
    let rest = &args[1..];
    let client = connect().await?;
    let db = mongo_db_name();
    store::ensure_indexes(&client, &db).await.map_err(|e| format!("MongoDB: {e}"))?;
    match command {
        "create" => create(&client, &db, rest).await,
        "list" => list(&client, &db, opt(rest, "--user")).await,
        "usage" => usage(&client, &db, rest).await,
        "revoke" => revoke(&client, &db, rest).await,
        other => Err(format!("unknown command: {other}")),
    }
}

async fn user_exists(client: &mongodb::Client, db: &str, user_id: &str) -> bool {
    let pattern = format!("^{}(@|$)", user_id.replace('.', "\\."));
    client
        .database(db)
        .collection::<mongodb::bson::Document>("users")
        .find_one(doc! { "username": { "$regex": pattern, "$options": "i" } })
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn create(client: &mongodb::Client, db: &str, args: &[String]) -> Result<(), String> {
    let spec = spec_from(args)?;
    if !user_exists(client, db, &spec.user_id).await {
        eprintln!("warning: no account named {} in `users`: create it first if mail must reach it", spec.user_id);
    }
    let issued = api_tokens::issue(&spec, Utc::now());
    store::insert(client, db, &issued.record).await.map_err(|e| format!("MongoDB: {e}"))?;
    let r = &issued.record;
    println!("Token {} for {} ({})", r.token_id, r.user_id, r.label);
    println!("  scopes: {}  expires: {}", r.scopes.join(","), r.expires_at.format("%Y-%m-%d"));
    println!("  per day: {} requests, {} sends", r.daily_requests, r.daily_sends);
    println!("\n{}\n", issued.token);
    println!("Give it to its holder now, over a private channel: it is not stored and cannot be shown again.");
    Ok(())
}

async fn list(client: &mongodb::Client, db: &str, user: Option<&str>) -> Result<(), String> {
    let all = store::list(client, db, user).await.map_err(|e| format!("MongoDB: {e}"))?;
    let now = Utc::now();
    for t in all {
        let state = if t.revoked { "revoked" } else if t.expires_at <= now { "expired" } else { "active" };
        println!(
            "{}  {:8} {:12} {:20} expires {}  {}",
            t.token_id, state, t.user_id, t.scopes.join(","), t.expires_at.format("%Y-%m-%d"), t.label
        );
    }
    Ok(())
}

async fn usage(client: &mongodb::Client, db: &str, args: &[String]) -> Result<(), String> {
    let id = args.first().ok_or("usage needs a token id")?;
    let token = store::find(client, db, id).await.map_err(|e| format!("MongoDB: {e}"))?.ok_or("unknown token")?;
    let days = num(args, "--days", 14i64)?;
    println!("{} ({}) limits per day: {} requests, {} sends", token.token_id, token.label, token.daily_requests, token.daily_sends);
    for d in store::usage_history(client, db, id, days).await.map_err(|e| format!("MongoDB: {e}"))? {
        println!("  {}  {:6} requests  {:4} sends", d.day, d.requests, d.sends);
    }
    Ok(())
}

async fn revoke(client: &mongodb::Client, db: &str, args: &[String]) -> Result<(), String> {
    let id = args.first().ok_or("revoke needs a token id")?;
    match store::revoke(client, db, id).await.map_err(|e| format!("MongoDB: {e}"))? {
        true => println!("Token {id} revoked: it is refused from now on."),
        false => return Err(format!("unknown token: {id}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn create_defaults_are_read_only_30_days() {
        let s = spec_from(&args("--user alice --label agent")).unwrap();
        assert_eq!(s.scopes, vec![Scope::Read]);
        assert_eq!((s.valid_days, s.daily_requests, s.daily_sends), (30, 500, 0));
        assert!(s.allowed_domains.is_empty());
    }

    #[test]
    fn create_reads_every_option() {
        let s = spec_from(&args(
            "--user bob --label ci --scopes read,send --days 7 --requests-per-day 50 \
             --sends-per-day 5 --allow-domain a.test --allow-domain b.test",
        ))
        .unwrap();
        assert_eq!(s.scopes, vec![Scope::Read, Scope::Send]);
        assert_eq!((s.valid_days, s.daily_requests, s.daily_sends), (7, 50, 5));
        assert_eq!(s.allowed_domains, vec!["a.test", "b.test"]);
    }

    #[test]
    fn create_refuses_bad_input() {
        assert!(spec_from(&args("--label x")).is_err());
        assert!(spec_from(&args("--user alice")).is_err());
        assert!(spec_from(&args("--user alice@x.test --label x")).is_err());
        assert!(spec_from(&args("--user alice --label x --scopes admin")).is_err());
        assert!(spec_from(&args("--user alice --label x --days 400")).is_err());
        assert!(spec_from(&args("--user alice --label x --scopes send")).is_err());
        assert!(spec_from(&args("--user alice --label x --days many")).is_err());
    }
}
