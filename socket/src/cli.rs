//! The command line of a thin main that serves a socket: the flags of the guard and the `version` command. Feature `cli`.
//!
//! The same flags, with the same meaning, are on every thin main (the Go ones too; see `socket/docs/guard.md` in the repository's
//! `docs`):
//!
//! ```text
//! --allow-uid UID       a uid that may call (repeatable); without it only the uid of the process may
//! --allow-any-uid       no check of the caller's uid: the socket's file permission is the only guard
//! --socket-gid GID      the group of the socket; with it the default mode is 0660
//! --socket-mode MODE    the mode of the socket, octal (default 0600, or 0660 with --socket-gid)
//! ```
//!
//! A host of the network listener (record 0027) adds [`TlsArgs`], the flags of the Go `socket.TLSFlags` for projected ServiceAccount
//! tokens:
//!
//! ```text
//! --listen ADDR                     the TCP address to listen on, host:port
//! --tls-cert FILE                   the server certificate (PEM, with its chain), reloaded when it changes
//! --tls-key FILE                    its key (PEM)
//! --token-issuer URL                the cluster's ServiceAccount token issuer (iss), compared as an exact string
//! --token-audience NAME             the audience of this service, which a token must hold
//! --token-jwks-url URL              the key set's https URL; default: the issuer's discovery document
//! --token-jwks-ca FILE              the CA file the key set's server is verified against; default: the system's roots
//! --token-jwks-bearer-file FILE     a bearer token sent with the fetch of the key set (the pod's own token, for the API server's)
//! --token-max-lifetime DURATION     the longest lifetime of a token (exp - iat) accepted; default 24h
//! ```
//!
//! No environment variable is read.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::bail;
use clap::{Arg, ArgAction, ArgMatches, Args, Command, value_parser};

use crate::{Allow, ServerConfig, TlsConfig, TokenAuthenticator, satoken};

/// The flags of the guard of one socket (or of all the sockets of one main). Flatten it into a derive parser
/// (`#[command(flatten)]`) or add it to a builder command with [`clap::Args::augment_args`]; read it back with
/// [`clap::FromArgMatches::from_arg_matches`].
#[derive(Args, Clone, Debug, Default)]
pub struct GuardArgs {
    /// A uid that may call the socket; repeat the flag for several. Without it only the uid of this process may.
    #[arg(long = "allow-uid", value_name = "UID", action = ArgAction::Append, value_parser = value_parser!(u32))]
    pub allow_uid: Vec<u32>,
    /// Do not check the caller's uid: any process that can open the socket may call (the file mode is the only guard).
    #[arg(long = "allow-any-uid", conflicts_with = "allow_uid")]
    pub allow_any_uid: bool,
    /// The group of the socket, so that the members of the group can open it; the default mode is then 0660. Not 0.
    #[arg(long = "socket-gid", value_name = "GID", value_parser = parse_gid)]
    pub socket_gid: Option<u32>,
    /// The mode of the socket, octal. The default is 0600, or 0660 with --socket-gid.
    #[arg(long = "socket-mode", value_name = "MODE", value_parser = parse_mode)]
    pub socket_mode: Option<u32>,
}

fn parse_gid(s: &str) -> Result<u32, String> {
    match s.parse::<u32>() {
        Ok(g) if g != 0 => Ok(g),
        _ => Err("a group number other than 0".to_owned()),
    }
}

fn parse_mode(s: &str) -> Result<u32, String> {
    match u32::from_str_radix(s, 8) {
        Ok(m) if m <= 0o777 => Ok(m),
        _ => Err("an octal mode (at most 0777)".to_owned()),
    }
}

impl GuardArgs {
    /// Who may call: the named uids, every uid, or (the default) the uid of this process.
    #[must_use]
    pub fn allow(&self) -> Allow {
        if self.allow_any_uid {
            Allow::Any
        } else if self.allow_uid.is_empty() {
            Allow::SameUid
        } else {
            Allow::Uids(self.allow_uid.clone())
        }
    }

    /// The configuration of the server on `socket`: the mode, the group and the allowed callers of these flags.
    #[must_use]
    pub fn config(&self, socket: impl Into<PathBuf>) -> ServerConfig {
        self.config_allowing(socket, self.allow())
    }

    /// [`config`](Self::config) with a set of callers of its own, for a second socket of the same main (see [`allow_flag`]).
    #[must_use]
    pub fn config_allowing(&self, socket: impl Into<PathBuf>, allow: Allow) -> ServerConfig {
        let mut cfg = ServerConfig::new(socket);
        cfg.socket_gid = self.socket_gid;
        cfg.mode = self.socket_mode.unwrap_or(if self.socket_gid.is_some() {
            0o660
        } else {
            0o600
        });
        cfg.allow = allow;
        cfg
    }

    /// The callers of the second socket `name`, from `--<name>-allow-uid` (added by [`allow_flag`]); the callers of the main
    /// flags when that flag is not given.
    #[must_use]
    pub fn allow_of(&self, m: &ArgMatches, name: &str) -> Allow {
        match m.get_many::<u32>(&format!("{name}-allow-uid")) {
            Some(uids) => Allow::Uids(uids.copied().collect()),
            None => self.allow(),
        }
    }
}

/// Adds `--<name>-allow-uid UID` (repeatable) to `cmd`: the callers of a second socket of the same main, which defaults to the
/// callers of `--allow-uid`. Read it with [`GuardArgs::allow_of`].
#[must_use]
pub fn allow_flag(cmd: Command, name: &str, what: &str) -> Command {
    cmd.arg(
        Arg::new(format!("{name}-allow-uid"))
            .long(format!("{name}-allow-uid"))
            .value_name("UID")
            .action(ArgAction::Append)
            .value_parser(value_parser!(u32))
            .help(format!(
                "A uid that may call {what} (repeatable); the default is the uids of --allow-uid"
            )),
    )
}

/// The flags of the network listener with the verifier of projected ServiceAccount tokens (record 0027). Flatten it into a derive
/// parser, as [`GuardArgs`]; [`TlsArgs::config`] makes the configuration. The host sets the rule ([`TlsConfig::with_allow`] with
/// [`Allow::check_caller`]) and names its callers itself.
#[derive(Args, Clone, Debug, Default)]
pub struct TlsArgs {
    /// The TCP address of the network listener, host:port.
    #[arg(long = "listen", value_name = "ADDR")]
    pub listen: Option<String>,
    /// The PEM file of the server certificate, with its chain; reloaded when it changes.
    #[arg(long = "tls-cert", value_name = "FILE")]
    pub tls_cert: Option<PathBuf>,
    /// The PEM file of the server certificate's key.
    #[arg(long = "tls-key", value_name = "FILE")]
    pub tls_key: Option<PathBuf>,
    /// The issuer of the projected ServiceAccount tokens (iss), as an exact string.
    #[arg(long = "token-issuer", value_name = "URL")]
    pub token_issuer: Option<String>,
    /// The audience of this service, which a token must hold.
    #[arg(long = "token-audience", value_name = "NAME")]
    pub token_audience: Option<String>,
    /// The https URL of the issuer's key set (default: the issuer's discovery document).
    #[arg(long = "token-jwks-url", value_name = "URL")]
    pub token_jwks_url: Option<String>,
    /// The PEM file of the CAs of the key set's server (default: the system's roots).
    #[arg(long = "token-jwks-ca", value_name = "FILE")]
    pub token_jwks_ca: Option<PathBuf>,
    /// A file whose token is sent as a bearer token with the fetch of the key set.
    #[arg(long = "token-jwks-bearer-file", value_name = "FILE")]
    pub token_jwks_bearer_file: Option<PathBuf>,
    /// The longest lifetime (exp - iat) of a token accepted, such as 1h or 90m (default 24h).
    #[arg(long = "token-max-lifetime", value_name = "DURATION", value_parser = parse_duration)]
    pub token_max_lifetime: Option<Duration>,
}

/// A positive duration in the units of Go's `time.ParseDuration` that matter here: `h`, `m`, `s` and `ms`, such as `24h` or `1h30m`.
fn parse_duration(s: &str) -> Result<Duration, String> {
    let bad = || "a positive duration, such as 24h, 90m or 1h30m".to_owned();
    let mut total = Duration::ZERO;
    let mut rest = s;
    if rest.is_empty() {
        return Err(bad());
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
        let n: u64 = rest[..digits].parse().map_err(|_| bad())?;
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = match &rest[..unit_len] {
            "h" => Duration::from_secs(3600),
            "m" => Duration::from_secs(60),
            "s" => Duration::from_secs(1),
            "ms" => Duration::from_millis(1),
            _ => return Err(bad()),
        };
        total += unit
            .checked_mul(u32::try_from(n).map_err(|_| bad())?)
            .ok_or_else(bad)?;
        rest = &rest[unit_len..];
    }
    if total.is_zero() {
        return Err(bad());
    }
    Ok(total)
}

impl TlsArgs {
    /// The configuration of the network listener of these flags, with the verifier of projected ServiceAccount tokens, which starts
    /// fetching the issuer's key set in the background on the current Tokio runtime; [`TlsConfig::ready`] says when it can verify.
    /// The rule is left to the host.
    ///
    /// # Errors
    ///
    /// What is wrong with the flags (a usage error): a required flag missing, a key-set URL that is not https, a CA file that cannot
    /// be read.
    pub fn config(&self) -> anyhow::Result<TlsConfig> {
        let Some(listen) = &self.listen else {
            bail!("--listen is required");
        };
        let (Some(cert), Some(key)) = (&self.tls_cert, &self.tls_key) else {
            bail!("--tls-cert and --tls-key are required");
        };
        let (Some(issuer), Some(audience)) = (&self.token_issuer, &self.token_audience) else {
            bail!("--token-issuer and --token-audience are required");
        };
        let mut o = satoken::Options::new(issuer.clone(), audience.clone());
        o.jwks_url.clone_from(&self.token_jwks_url);
        o.jwks_ca_file.clone_from(&self.token_jwks_ca);
        o.jwks_bearer_file.clone_from(&self.token_jwks_bearer_file);
        o.max_lifetime = self
            .token_max_lifetime
            .unwrap_or(satoken::DEFAULT_MAX_LIFETIME);
        let v = satoken::Verifier::new(o)?;
        Ok(TlsConfig::new(listen.clone(), cert.clone(), key.clone())
            .with_authenticator(TokenAuthenticator::new(v)))
    }
}

/// The `version` subcommand of a thin main: prints `<name> <version>` and exits 0. The same version answers `--version`.
#[must_use]
pub fn version_command() -> Command {
    Command::new("version").about("Print the version of this build")
}

/// Prints what the `version` subcommand prints.
pub fn print_version(name: &str) {
    println!("{name} {}", crate::VERSION);
}

#[cfg(test)]
mod tests {
    use clap::FromArgMatches;

    use super::*;

    fn parse(args: &[&str]) -> Result<(GuardArgs, ArgMatches), clap::Error> {
        let cmd = allow_flag(
            GuardArgs::augment_args(Command::new("t")),
            "read",
            "the read side",
        );
        let m = cmd.try_get_matches_from(std::iter::once("t").chain(args.iter().copied()))?;
        Ok((GuardArgs::from_arg_matches(&m)?, m))
    }

    #[test]
    fn the_default_is_the_same_uid_in_mode_0600() {
        let (g, _) = parse(&[]).unwrap();
        assert_eq!(g.allow(), Allow::SameUid);
        let cfg = g.config("/s");
        assert_eq!((cfg.mode, cfg.socket_gid), (0o600, None));
    }

    #[test]
    fn named_uids_are_exactly_the_allowed_set() {
        let (g, _) = parse(&["--allow-uid", "1001", "--allow-uid", "7"]).unwrap();
        assert_eq!(g.allow(), Allow::Uids(vec![1001, 7]));
    }

    #[test]
    fn a_group_opens_the_mode_to_0660_unless_a_mode_is_given() {
        let (g, _) = parse(&["--socket-gid", "70"]).unwrap();
        let cfg = g.config("/s");
        assert_eq!((cfg.mode, cfg.socket_gid), (0o660, Some(70)));
        let (g, _) = parse(&["--socket-gid", "70", "--socket-mode", "0640"]).unwrap();
        assert_eq!(g.config("/s").mode, 0o640);
    }

    #[test]
    fn a_bad_gid_or_mode_or_a_conflict_is_a_usage_error() {
        for bad in [
            &["--socket-gid", "0"][..],
            &["--socket-gid", "x"],
            &["--socket-mode", "zz"],
            &["--socket-mode", "1777"],
            &["--allow-uid", "x"],
            &["--allow-any-uid", "--allow-uid", "1"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn any_uid_is_the_plain_behaviour() {
        let (g, _) = parse(&["--allow-any-uid"]).unwrap();
        assert_eq!(g.allow(), Allow::Any);
    }

    #[test]
    fn a_duration_is_read_as_go_reads_it() {
        for (s, secs) in [("24h", 86_400), ("1h30m", 5_400), ("90s", 90), ("10m", 600)] {
            assert_eq!(parse_duration(s), Ok(Duration::from_secs(secs)), "{s}");
        }
        for bad in ["", "0s", "1d", "h", "1.5h", "-1h", "1h-"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn the_tls_flags_make_the_configuration() {
        let iss = crate::testing::issuer::Issuer::start().await;
        let ca = crate::testing::pki::Ca::new("ca");
        let (cert, key) = ca.server_files(&["127.0.0.1"]);
        let (cert, key, jwks_ca) = (
            cert.to_str().unwrap().to_owned(),
            key.to_str().unwrap().to_owned(),
            iss.ca_file().to_str().unwrap().to_owned(),
        );
        let parse = |args: &[&str]| -> anyhow::Result<TlsConfig> {
            let m = TlsArgs::augment_args(Command::new("t"))
                .try_get_matches_from(std::iter::once("t").chain(args.iter().copied()))?;
            TlsArgs::from_arg_matches(&m)?.config()
        };
        let base = [
            "--listen",
            "127.0.0.1:0",
            "--tls-cert",
            &cert,
            "--tls-key",
            &key,
            "--token-issuer",
            &iss.url,
            "--token-audience",
            "seal-test",
            "--token-jwks-ca",
            &jwks_ca,
        ];
        let cfg = parse(&base).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:0");
        assert_eq!(
            (cfg.cert_file.to_str(), cfg.key_file.to_str()),
            (Some(&*cert), Some(&*key))
        );
        for _ in 0..1000 {
            if cfg.ready() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(cfg.ready(), "the verifier of the flags fetched no key set");
        let jwks = iss.jwks_url();
        let more = [
            &base[..],
            &["--token-jwks-url", &jwks, "--token-max-lifetime", "1h"],
        ]
        .concat();
        parse(&more).unwrap();
        let http = [
            &base[..],
            &["--token-jwks-url", "http://issuer.example/keys"],
        ]
        .concat();
        let zero = [&base[..], &["--token-max-lifetime", "0s"]].concat();
        let cases: Vec<(&str, Vec<&str>)> = vec![
            (
                "no --listen",
                vec![
                    "--tls-cert",
                    &cert,
                    "--tls-key",
                    &key,
                    "--token-issuer",
                    &iss.url,
                    "--token-audience",
                    "a",
                ],
            ),
            (
                "no --tls-key",
                vec![
                    "--listen",
                    ":1",
                    "--tls-cert",
                    &cert,
                    "--token-issuer",
                    &iss.url,
                    "--token-audience",
                    "a",
                ],
            ),
            (
                "no --token-issuer",
                vec![
                    "--listen",
                    ":1",
                    "--tls-cert",
                    &cert,
                    "--tls-key",
                    &key,
                    "--token-audience",
                    "a",
                ],
            ),
            (
                "no --token-audience",
                vec![
                    "--listen",
                    ":1",
                    "--tls-cert",
                    &cert,
                    "--tls-key",
                    &key,
                    "--token-issuer",
                    &iss.url,
                ],
            ),
            ("an http --token-jwks-url", http),
            ("a zero lifetime", zero),
        ];
        for (what, args) in cases {
            assert!(parse(&args).is_err(), "{what}: taken");
        }
    }

    #[test]
    fn a_second_socket_has_its_own_callers_or_inherits() {
        let (g, m) = parse(&["--allow-uid", "5", "--read-allow-uid", "9"]).unwrap();
        assert_eq!(g.allow_of(&m, "read"), Allow::Uids(vec![9]));
        let (g, m) = parse(&["--allow-uid", "5"]).unwrap();
        assert_eq!(g.allow_of(&m, "read"), Allow::Uids(vec![5]));
    }
}
