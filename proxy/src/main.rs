mod forward;
mod platform;
mod routes;
mod session;
mod unlock;
mod wire;

#[cfg(test)]
#[path = "../tests/loopback/mod.rs"]
mod loopback;

use routes::Routes;
use session::Session;
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};

type Result<T> = std::result::Result<T, &'static str>;
const USAGE: &str = "usbvault-proxy run --vault <库路径> [--keyfile <钥匙路径>] --routes <配置路径> -- <子进程绝对路径.exe> [公开参数...]\n\
usbvault-proxy serve --vault <库路径> [--keyfile <钥匙路径>] --routes <配置路径> [--stdin-pass]";

struct Args {
    serve: bool,
    stdin_pass: bool,
    vault: PathBuf,
    keyfile: Option<PathBuf>,
    routes: PathBuf,
    child: PathBuf,
    public: Vec<OsString>,
}

impl Args {
    fn parse(root: &Path, mut args: impl Iterator<Item = OsString>) -> Result<Self> {
        let mode = args.next();
        let serve = match mode.as_deref().and_then(|s| s.to_str()) {
            Some("run") => false,
            Some("serve") => true,
            _ => return Err(USAGE),
        };
        let (mut vault, mut keyfile, mut routes) = (None, None, None);
        let mut stdin_pass = false;
        let mut saw_dashdash = false;
        while let Some(arg) = args.next() {
            let field = match arg.to_str() {
                Some("--") if !serve => {
                    saw_dashdash = true;
                    break;
                }
                Some("--stdin-pass") if serve => {
                    if stdin_pass {
                        return Err(USAGE);
                    }
                    stdin_pass = true;
                    continue;
                }
                Some("--vault") => &mut vault,
                Some("--keyfile") => &mut keyfile,
                Some("--routes") => &mut routes,
                _ => return Err(USAGE),
            };
            let path = args.next().ok_or(USAGE)?;
            if path.is_empty() || field.replace(root.join(path)).is_some() {
                return Err(USAGE);
            }
        }
        if serve {
            return Ok(Self {
                serve: true,
                stdin_pass,
                vault: vault.ok_or(USAGE)?,
                keyfile,
                routes: routes.ok_or(USAGE)?,
                child: PathBuf::new(),
                public: Vec::new(),
            });
        }
        if !saw_dashdash {
            return Err(USAGE);
        }
        let child = PathBuf::from(args.next().ok_or(USAGE)?);
        if !child.is_absolute()
            || !child
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        {
            return Err("需要子进程的绝对 EXE 路径");
        }
        Ok(Self {
            serve: false,
            stdin_pass: false,
            vault: vault.ok_or(USAGE)?,
            keyfile,
            routes: routes.ok_or(USAGE)?,
            child,
            public: args.collect(),
        })
    }
}

async fn execute() -> Result<ExitCode> {
    let exe = env::current_exe().map_err(|_| "程序路径不可用")?;
    let mut input = env::args_os().skip(1).peekable();
    if input.peek().is_some_and(|v| v == "--help" || v == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let args = Args::parse(exe.parent().ok_or("程序目录不可用")?, input)?;
    let raw = unlock::read_limited(&args.routes, 256 * 1024)?;
    let routes = Routes::parse(std::str::from_utf8(&raw).map_err(|_| "配置必须为 UTF-8")?)?;
    let mut watch = vec![exe, args.vault.clone(), args.routes.clone()];
    watch.extend(args.keyfile.clone());
    let stop = platform::guard(watch)?;
    let prompt = if args.stdin_pass {
        platform::prompt_stdin
    } else {
        platform::prompt
    };
    let values = unlock::load(&routes, &args.vault, args.keyfile.as_deref(), prompt)?;
    let session = Session::bind(routes, values).await?;
    if args.serve {
        let eof = platform::stdin_eof();
        let combined_stop = async move {
            tokio::select! {
                biased;
                () = stop => {},
                () = eof => {},
            }
        };
        session.serve(combined_stop).await?;
        Ok(ExitCode::SUCCESS)
    } else {
        let status = session.run(&args.child, &args.public, stop).await?;
        Ok(ExitCode::from(
            status
                .code()
                .and_then(|n| u8::try_from(n).ok())
                .unwrap_or(1),
        ))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("代理异常终止")));
    match execute().await {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod serve_tests {
    use super::*;
    use crate::session::{Metrics, Quota, format_ready_json, json_escape};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    fn sample_routes() -> Routes {
        let cfg = "idle_seconds = 30\nlifetime_seconds = 60\nmax_streams = 1\n\n\
            [[routes]]\nroute_id = \"alpha\"\nscheme = \"http\"\nhost = \"127.0.0.1\"\n\
            port = 8080\npaths = [\"/v1\"]\nheader = \"X-Demo\"\nprefix = \"Bearer \"\n\
            reference = \"uvref://demo/first\"\nmax_requests = 1\nmax_rx_bytes = 10\n\n\
            [[routes]]\nroute_id = \"beta\"\nscheme = \"http\"\nhost = \"127.0.0.1\"\n\
            port = 8081\npaths = [\"/v2\"]\nheader = \"X-Demo\"\nprefix = \"Bearer \"\n\
            reference = \"uvref://demo/second\"\n";
        Routes::parse(cfg).unwrap()
    }

    #[test]
    fn args_parse_serve_and_stdin_pass() {
        let root = Path::new(r"C:\demo");
        let parsed = Args::parse(
            root,
            [
                "serve",
                "--vault",
                "vault.uv",
                "--keyfile",
                "key.bin",
                "--routes",
                "routes.toml",
                "--stdin-pass",
            ]
            .into_iter()
            .map(Into::into),
        )
        .unwrap();
        assert!(parsed.serve);
        assert!(parsed.stdin_pass);
        assert_eq!(parsed.vault, root.join("vault.uv"));
        assert_eq!(parsed.keyfile, Some(root.join("key.bin")));
        assert_eq!(parsed.routes, root.join("routes.toml"));
        assert!(parsed.public.is_empty());

        let without_stdin = Args::parse(
            root,
            ["serve", "--vault", "v", "--routes", "r"]
                .into_iter()
                .map(Into::into),
        )
        .unwrap();
        assert!(
            without_stdin.serve && !without_stdin.stdin_pass && without_stdin.keyfile.is_none()
        );

        for bad in [
            vec!["serve", "--vault", "v"],
            vec![
                "serve",
                "--vault",
                "v",
                "--routes",
                "r",
                "--stdin-pass",
                "--stdin-pass",
            ],
            vec!["serve", "--vault", "v", "--routes", "r", "--", "C:\\x.exe"],
            vec![
                "run",
                "--vault",
                "v",
                "--routes",
                "r",
                "--stdin-pass",
                "--",
                "C:\\x.exe",
            ],
            vec!["run", "--vault", "v", "--routes", "r"],
        ] {
            assert!(Args::parse(root, bad.into_iter().map(Into::into)).is_err());
        }
    }

    #[test]
    fn ready_and_stats_json_escape_and_never_leak() {
        assert_eq!(
            json_escape("a\"b\\c\n\r\t\u{01}"),
            "a\\\"b\\\\c\\n\\r\\t\\u0001"
        );
        let routes = sample_routes();
        let fake_token = "uvpx-ephemeral-0123456789abcdef";
        let master = "SYNTHETIC_MASTER_PASS_999";
        let upstream_key = "SYNTHETIC_UPSTREAM_KEY_888";
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 43210));
        let ready = format_ready_json(addr, fake_token, &routes);
        assert_eq!(
            ready,
            r#"{"event":"ready","addr":"127.0.0.1:43210","token":"uvpx-ephemeral-0123456789abcdef","routes":["alpha","beta"]}"#
        );
        assert!(!ready.contains(master) && !ready.contains(upstream_key));

        let metrics = Metrics::default();
        metrics.record_request(12);
        metrics.record_rx(34);
        metrics.record_blocked_429();
        metrics.record_redacted(2);
        metrics.record_sse_error();
        metrics.record_timeout();
        let stats = metrics.format_stats_json();
        assert_eq!(
            stats,
            r#"{"event":"stats","requests":1,"rx_bytes":34,"tx_bytes":12,"blocked_429":1,"redacted":2,"sse_errors":1,"timeouts":1}"#
        );
    }

    #[test]
    fn metrics_update_through_quota_without_double_counting() {
        let routes = sample_routes();
        let metrics = Arc::new(Metrics::default());
        let quota = Quota::with_metrics(
            routes.items.len(),
            routes.max_streams,
            Arc::clone(&metrics),
            false,
        );

        assert!(quota.check_request(0, &routes.items[0], 25).is_ok());
        assert_eq!(quota.check_request(0, &routes.items[0], 5), Err(429));
        assert!(quota.add_rx(0, &routes.items[0], 8).is_ok());
        assert_eq!(quota.add_rx(0, &routes.items[0], 5), Err(429));

        let guard = quota.try_acquire_stream();
        assert!(guard.is_some());
        assert!(quota.try_acquire_stream().is_none());
        drop(guard);

        metrics.record_redacted(3);
        assert_eq!(metrics.snapshot(), (1, 8, 25, 3, 3, 0, 0));
    }

    #[test]
    fn stdin_pass_reads_single_line_and_enforces_limits() {
        let mut lf = &b"DEMO_PASS_1\nTRAILING"[..];
        assert_eq!(
            platform::read_stdin_line(&mut lf).unwrap().as_slice(),
            b"DEMO_PASS_1"
        );
        assert_eq!(lf, b"TRAILING");

        let mut crlf = &b"DEMO_PASS_2\r\n"[..];
        assert_eq!(
            platform::read_stdin_line(&mut crlf).unwrap().as_slice(),
            b"DEMO_PASS_2"
        );

        let mut eof = &b"DEMO_PASS_3"[..];
        assert_eq!(
            platform::read_stdin_line(&mut eof).unwrap().as_slice(),
            b"DEMO_PASS_3"
        );

        let exact_1024 = format!("{}\r\n", "a".repeat(1024));
        assert_eq!(
            platform::read_stdin_line(&mut exact_1024.as_bytes())
                .unwrap()
                .len(),
            1024
        );

        let too_long = format!("{}\n", "a".repeat(1025));
        assert!(platform::read_stdin_line(&mut too_long.as_bytes()).is_err());

        assert!(platform::read_stdin_line(&mut &b"\n"[..]).is_err());
        assert!(platform::read_stdin_line(&mut &b""[..]).is_err());
        assert!(platform::read_stdin_line(&mut &b"\xff\xfe\n"[..]).is_err());
    }
}
