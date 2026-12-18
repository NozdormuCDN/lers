# lers

[![CI](https://github.com/NozdormuCDN/lers/actions/workflows/ci.yml/badge.svg)](https://github.com/NozdormuCDN/lers/actions/workflows/ci.yml)
[![Rust 1.99.0](https://img.shields.io/badge/rust-1.99.0-orange)](rust-toolchain.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![standard-readme compliant](https://img.shields.io/badge/readme%20style-standard-brightgreen)](https://github.com/RichardLitt/standard-readme)
[![简体中文](https://img.shields.io/badge/README-%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-blue)](README.zh-Hans.md)

> An ACME (RFC 8555) client and certificate lifecycle engine in Rust, with a renewal daemon and DNS-01 providers

lers obtains, renews and deploys TLS certificates from any certificate authority that speaks ACME,
such as Let's Encrypt. It is inspired by [lego](https://github.com/go-acme/lego) but is not a port:
protocol states are typestates, inputs are parsed into validated newtypes, secrets are zeroized,
and every tenant is configured explicitly, so one process can serve many accounts and CAs. It
answers HTTP-01, TLS-ALPN-01 and DNS-01 challenges, renews when the CA's renewal information (ARI)
suggests, and runs either as a one-shot command or as a daemon that also deploys what it renews.

The repository is a Cargo workspace: the `lers` command comes from its `lers-cli` crate, and the
library crates behind it are named `lers-<part>` (see [API](#api)). None of them is published to
crates.io yet.

**Status: early development.**

## Table of Contents

- [Security](#security)
- [Background](#background)
- [Install](#install)
  - [Dependencies](#dependencies)
  - [Updating](#updating)
- [Usage](#usage)
  - [CLI](#cli)
  - [Daemon](#daemon)
- [DNS providers](#dns-providers)
- [Key defaults](#key-defaults)
- [Merkle Tree Certificates](#merkle-tree-certificates)
- [Roadmap](#roadmap)
- [API](#api)
- [Maintainers](#maintainers)
- [Contributing](#contributing)
  - [Development gates](#development-gates)
  - [End-to-end tests](#end-to-end-tests)
  - [Adding a DNS provider](#adding-a-dns-provider)
- [License](#license)

## Security

lers holds private keys and API credentials, and keeps them out of reach by construction:

- aws-lc-rs is the only cryptography backend. `cargo deny` bans `openssl`, `openssl-sys`,
  `native-tls`, `rsa` (RUSTSEC-2023-0071), `ring` and `rustls-pemfile`.
- Private keys, PEM buffers, HMAC keys and credentials live in `zeroize` / `secrecy` types, and
  their `Debug` output is redacted.
- DNS provider settings are parsed into a tree that zeroizes its strings on drop, and each provider
  deserializes its configuration straight from that tree. Errors name the setting but never repeat
  its value. Credentials can stay in separate files (`<key>_file`); `ProviderRegistry` never reads
  them, so only a caller that trusts the configuration resolves them.
- Library crates never read environment variables; all configuration is passed in explicitly.
  Clippy's `disallowed-methods` enforces this, and `ReqwestTransport` turns off reqwest's
  automatic use of proxy settings such as `HTTPS_PROXY`: it goes through a proxy only when
  `TransportOptions::proxy` names one. The proxy's password is a `SecretString`, and the CLI
  reads it only from a file.
- `unsafe_code` is forbidden workspace-wide. `FsStore` creates private key files with mode
  `0o600` from the start, so there is no window in which they are readable by others.

## Background

ACME lets a certificate authority check that a client controls a domain name and issue it a
certificate without human steps. The library crates of lers cover the whole issuance path: account
registration, orders, DNS-01 / HTTP-01 / TLS-ALPN-01 challenges, finalization, download, ARI,
revocation and account deactivation. The `Issuer` engine in `lers-core` drives one order along
that path: it reuses valid authorizations, validates the rest concurrently, honors `Retry-After`,
and handles certificate profiles, ARI `replaces` and alternate chains. The `Renewer` keeps
certificates valid: it fetches ARI as the CA's `Retry-After` directs, renews at a random time
inside the suggested window, backs off after failures and keeps that state in storage across
restarts.

lers is built on [aws-lc-rs](https://github.com/aws/aws-lc-rs) for cryptography,
[rustls](https://github.com/rustls/rustls) and [reqwest](https://github.com/seanmonstar/reqwest)
for HTTPS, [hickory-resolver](https://github.com/hickory-dns/hickory-dns) for DNS lookups and
[tokio](https://tokio.rs) for I/O. Its end-to-end tests run against Let's Encrypt's test CA,
[Pebble](https://github.com/letsencrypt/pebble): they issue and renew certificates and validate
all three challenge types, DNS-01 through Pebble's test DNS server, and HTTP-01 and TLS-ALPN-01
against the standalone servers of `lers-solver`.

See also the standards that lers implements:

- [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555): Automatic Certificate Management
  Environment (ACME)
- [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737): the TLS-ALPN-01 challenge
- [RFC 8738](https://www.rfc-editor.org/rfc/rfc8738): IP address identifiers
- [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773): ACME Renewal Information (ARI)
- [RFC 7807](https://www.rfc-editor.org/rfc/rfc7807): problem details for HTTP APIs
- [draft-ietf-acme-profiles](https://datatracker.ietf.org/doc/draft-ietf-acme-profiles/):
  certificate profiles
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final),
  [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) and
  [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964): ML-DSA keys in certificates and in JWS
- [draft-ietf-plants-merkle-tree-certs](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/)
  and [draft-ietf-tls-trust-anchor-ids](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/):
  Merkle Tree Certificates

## Install

lers is built from source with Cargo:

```sh
git clone https://github.com/NozdormuCDN/lers.git
cd lers
cargo install --path crates/lers-cli --locked
```

This installs the `lers` binary, with every DNS provider, in `~/.cargo/bin`. Two cargo features
add more: `ml-dsa` for ML-DSA certificate and account keys, and `mtc` for Merkle Tree
Certificates, as in `cargo install --path crates/lers-cli --locked --features ml-dsa,mtc`.

### Dependencies

- Linux or macOS. The CLI and `FsStore` support Unix only, because they rely on POSIX permission
  bits, atomic renames and Unix signals.
- Rust 1.99.0, which `rust-toolchain.toml` selects for rustup; `rustup toolchain install 1.99.0`
  installs it.
- A C compiler, with which aws-lc-rs builds AWS-LC. CMake and Go are not needed.

### Updating

```sh
cd lers
git pull
cargo install --path crates/lers-cli --locked --force
```

## Usage

Every setting comes from command-line arguments and explicitly named files; lers reads no
environment variables. Accounts and certificates are kept in the storage directory: `.lers` in the
current directory, unless `--storage` names another.

```sh
# Register an account with the Let's Encrypt staging CA.
lers account register --server letsencrypt-staging --email ops@example.com --accept-tos

# Issue a certificate through the built-in HTTP-01 server on port 80.
lers cert issue -d example.com -d www.example.com

# Issue a wildcard certificate through DNS-01 and the Cloudflare API.
lers cert issue -d '*.example.com' --challenge dns --dns-provider cloudflare --dns-config cloudflare.toml

# Show the stored certificates, then renew those that are due.
lers cert inspect
lers cert renew
```

`--webroot <DIR>` writes the HTTP-01 challenge files under the document root of a running web
server instead, and `--challenge alpn` answers TLS-ALPN-01 on port 443. `cloudflare.toml` holds
the settings of the DNS provider, here an API token kept in a file of its own:

```toml
api_token_file = "/etc/lers/cloudflare.token"
```

### CLI

```text
$ lers -h
Certificate lifecycle engine based on ACME (RFC 8555)

Usage: lers [OPTIONS] <COMMAND>

Commands:
  cert     Issue, renew, revoke and inspect certificates
  account  Register, query and deactivate ACME accounts
  dns      Inspect DNS providers
  daemon   Run as a daemon from a configuration file: issue, renew and deploy its certificates
  help     Print this message or the help of the given subcommand(s)

Options:
      --log-level <LEVEL>  Log level; logs are written to standard error [default: info] [possible values: error, warn, info, debug, trace]
  -h, --help               Print help (see more with '--help')
  -V, --version            Print version
```

| Command | What it does |
|---|---|
| `lers account register`, `info`, `update`, `key-rollover`, `deactivate` | Manage ACME accounts. `update` replaces the contact emails. `key-rollover` saves the new key before the CA is asked to switch, and the next command that uses the account keeps whichever key the CA accepts, so a lost answer cannot lock the account out |
| `lers cert issue` | Obtain a certificate through the built-in HTTP-01 server, a webroot, the built-in TLS-ALPN-01 listener or a DNS provider, and save it to the storage directory |
| `lers cert renew` | Renew the stored certificates that are due; `--dry-run` only shows which ones are |
| `lers cert inspect` | Show the stored certificates with the ARI window, the next fetch and the last failure that renewal saved, and decide with them. `--remote` shows the certificate that a TLS server presents, and `--server` the CA's ARI window for it or for a PEM file |
| `lers cert revoke` | Revoke a stored certificate |
| `lers dns list`, `lers dns info <KIND>` | List the DNS provider kinds of the build, and show the settings of one |
| `lers daemon` | Run from a configuration file; see [Daemon](#daemon) |

The commands that change the storage directory, and each round of the daemon, hold a lock on it,
so a command fails instead of changing the directory during a round, and can simply be run again.
Behind an HTTP proxy, `--proxy` (with `--proxy-user` and `--proxy-password-file`) or
`[daemon.proxy]` sends the requests to the CA and to the DNS provider APIs through it. Every
command explains its options with `--help`.

### Daemon

`lers daemon` runs the `Renewer` for every certificate in its configuration file,
`/etc/lers/lers.toml` unless `-c` names another. It restores or registers each tenant's account,
gives a restored account the contact in the configuration, switches to the new key after
`account key-rollover`, shares one connection to each CA between the tenants that use it, issues
missing certificates, renews due ones through shared challenge servers, publishes them to
`CertWatch` and runs their deploy hooks. SIGHUP reloads the configuration; SIGINT and SIGTERM clean
up and stop the daemon.

```toml
[daemon]
storage = "/var/lib/lers"

[[dns_provider]]
name = "public-dns"
kind = "cloudflare"

[dns_provider.config]
api_token_file = "/etc/lers/cloudflare.token"

[[tenant]]
name = "example"
directory = "letsencrypt"
contact = ["mailto:ops@example.com"]
terms_of_service = "agreed"

[[tenant.certificate]]
name = "www.example.com"
subjects = ["www.example.com", "example.com"]
challenge = "http-01"

[[tenant.certificate]]
name = "_.example.com"
subjects = ["*.example.com"]
challenge = "dns-01"
dns_provider = "public-dns"
```

`lers daemon --check -c lers.toml` validates a configuration without touching the network: its
syntax, its cross-references, the DNS provider settings and the files that it names. The
configuration format, with every setting, is documented in
[`examples/lers.example.toml`](examples/lers.example.toml).

## DNS providers

Each DNS provider is a cargo feature of `lers-dns`. Its `all-providers` feature turns on every
provider, and the `lers` binary is built with it. `lers dns list` shows the providers of a build
and the aliases of their kinds, and `lers dns info <KIND>` shows the settings of a kind: which ones
are required, which hold credentials and what the others default to.

| `kind` | Feature | DNS service | Credentials |
|---|---|---|---|
| `memory` | `provider-memory` (default) | None: the records stay in process memory, for tests and dry runs | None |
| `exec` | `provider-exec` (default) | Any, through an external program | Whatever the program needs, passed in its environment |
| `cloudflare` | `provider-cloudflare` | Cloudflare, API v4 | API token |
| `alidns` | `provider-alidns` | Alibaba Cloud DNS | AccessKey ID and secret, and an STS token with temporary credentials |
| `dnspod` | `provider-dnspod` | DNSPod (Tencent Cloud), API 3.0 | SecretId and SecretKey, and a token with temporary credentials |
| `route53` | `provider-route53` | Amazon Route 53 | Access key ID and secret access key, and a session token with temporary credentials |

The cloud providers keep the other TXT values of a record name, so the challenges of a domain and
of its wildcard can be in place at the same time. They find the zone of a record among the zones
that the credentials can manage, unless the configuration names it, which the Cloudflare and Route
53 providers allow. They retry rate limits and transient failures. The request signatures of
Alibaba Cloud (ACS3), Tencent Cloud (TC3) and AWS (Signature Version 4) are built on aws-lc-rs and
checked against published test vectors. The example configuration describes the settings of each
kind.

Before the CA is asked to validate a DNS-01 challenge, lers follows the CNAME records of the
`_acme-challenge` name, so that a delegated name gets its TXT record at the end of the CNAME
chain. It then waits until every authoritative name server of the zone serves the record: it asks
them directly, without recursion, every 2 seconds for at most the provider's
`propagation_timeout_secs` (120 by default). `--dns-resolver`, or `dns_resolvers` in the daemon
configuration, names the recursive resolvers that look up the CNAME records, the zone and its name
servers instead of the system's. Where the name servers cannot be reached on port 53,
`--dns-skip-propagation-check`, or `dns_propagation_check = false`, has the CA validate as soon as
the provider has published the record.

## Key defaults

| Key | Default | Why |
|---|---|---|
| Account key | ECDSA P-256 (`ec-p256`, ES256) | RFC 8555 §6.2 requires every ACME server to implement ES256 |
| Certificate key | ECDSA P-384 (`ec-p384`) | [Let's Encrypt recommends](https://letsencrypt.org/2026/12/03/crypto-algorithms) defaulting to 384-bit ECDSA, or 3072-bit RSA (`rsa3072`) when RSA is needed |

`ec-p256`, `ed25519`, `rsa2048` and `rsa4096` are also available. CA support for Ed25519
certificate keys varies.

With the `ml-dsa` cargo feature, which `lers-cli` passes on to `lers-crypto`, certificate keys
and account keys can also be ML-DSA (FIPS 204): `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`. New
keys are saved in the seed format that RFC 9881 recommends, and keys in any of its three private
key formats can be loaded. An ML-DSA account key signs ACME requests with the JWS algorithm of
the same name and is sent as an `AKP` JWK (RFC 9964), so the CA must accept ML-DSA account keys,
as Pebble does. The feature is off by default. Its tests check keys, CSRs and certificates
against the examples in RFC 9881 and account key thumbprints against those in RFC 9964. A Pebble
end-to-end test registers an ML-DSA account, obtains a certificate for an ML-DSA key and rolls
the account over to another ML-DSA key.

## Merkle Tree Certificates

With the `mtc` cargo feature of `lers-core`, which also turns on `mtc` in `lers-proto` and
`lers-storage`, certificate downloads ask for the
`application/pem-certificate-chain-with-properties` format of draft-ietf-tls-trust-anchor-ids-08,
in which CAs deliver Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09), and still
accept a plain PEM chain from CAs that do not offer it. `IssuedCertificate` then holds the
certificate properties that came with the chain, such as the trust anchor ID that a TLS server
matches against the trust anchors a client asks for, and the URLs that the CA links with
`rel="acme-optional-alternate"`, such as that of the landmark-relative certificate.

Issuance does not wait for an optional alternate chain. `AcmeClient::download_optional_alternate`
fetches one when asked: while the CA answers HTTP 202, it returns `OptionalAlternate::Pending` with
the CA's `Retry-After`, and it accepts the chain only if its certificate has the same public key,
subject and subject alternative names as the order's certificate. A failure there does not affect
the order's certificate.

With `mtc` in `lers-storage`, a `CertificateBundle` keeps the certificate properties and the
optional alternate chains, downloaded or not, and `FsStore` saves them beside `fullchain.pem`,
which stays the standalone certificate: `credentials.pem` is a PEM credential list
(draft-ietf-tls-trust-anchor-ids-08 §7.5) of every certification path with its properties, the
standalone certificate first, for TLS servers that pick the path a client asks for, and
`alternates.json` lists the URLs of the optional alternate chains and which of them are
downloaded. Each check of the `Renewer` also downloads the certificate's optional alternate
chains that are due, such as the landmark-relative certificate once the CA's next landmark makes
it available, until the certificate expires. While the CA answers HTTP 202, it asks again when the
CA's `Retry-After` says, kept between one minute and one day, or after 15 minutes without it, and
it backs off after errors. Each download saves a new version of the certificate and runs its
deploy hook; `CertWatch` keeps serving the standalone certificate, because choosing between the
two forms for each client takes trust anchor IDs, which rustls does not support yet.

The `mtc` feature of `lers-cli` turns all of this on for `cert issue`, `cert renew`, which
downloads the due optional alternate chains of the certificates it does not renew, and the
daemon. Deploy hooks then also receive `LERS_CREDENTIALS_PATH`, and `cert inspect` shows the CA,
the log entry, the subtree and the cosigners of a Merkle Tree Certificate and, from storage, its
trust anchor IDs, its optional alternate chains and its credential list. The features are off by
default. Their tests run against a mock CA and the examples in the drafts.

## Roadmap

- The rest of Merkle Tree Certificate support: a check against a live CA; optionally waiting for
  the landmark-relative certificate of a renewed certificate before deploying it, while the
  previous certificate remains valid (draft-ietf-plants-merkle-tree-certs-09 §9.1); and serving
  each client the form it trusts, once rustls supports trust anchor IDs. Let's Encrypt aims to make
  MTCs generally available in early February 2027.

## API

The library crates can be used without the CLI. They are not published to crates.io yet; `cargo
doc --workspace --no-deps --all-features --open` builds their documentation.

| Crate | Purpose |
|---|---|
| `lers-proto` | ACME wire types and validated newtypes (identifiers, nonces, JWS, problem details, ARI); certificate properties and trust anchor IDs with the `mtc` feature |
| `lers-http` | `HttpTransport` trait and the default `ReqwestTransport` (reqwest + rustls on aws-lc-rs), shared by the ACME client and the DNS providers |
| `lers-crypto` | aws-lc-rs keys, JWS signing, EAB, CSR builder, TLS-ALPN-01 certificates; ML-DSA certificate and account keys with the `ml-dsa` feature |
| `lers-dns` | `DnsProvider` trait, provider registry, zone discovery and a check that asks a zone's authoritative name servers for a TXT record; the `memory` and `exec` providers, and providers for Cloudflare, Alibaba Cloud DNS, DNSPod and Amazon Route 53 |
| `lers-solver` | Challenge solvers with RAII leases and a cleanup reaper, so cleanup survives cancellation; a DNS-01 solver that waits until the authoritative name servers serve each record; standalone HTTP-01 and TLS-ALPN-01 servers and a webroot solver |
| `lers-storage` | `AccountStore` / `CertStore` / `RenewalStateStore` traits, `MemoryStore` and the atomic `FsStore` with its directory lock; certificate properties, optional alternate chains and PEM credential lists with the `mtc` feature |
| `lers-core` | Typestate `AcmeClient` and `OrderFlow`, the `Issuer` engine, nonce handling and retries, renewal policy, the `Renewer`, `CertWatch` hot reload; Merkle Tree Certificate downloads, including the landmark-relative certificate, with the `mtc` feature |
| `lers-cli` | The `lers` binary: `account`, `cert`, `dns` and `daemon` commands; Merkle Tree Certificates with the `mtc` feature |

## Maintainers

[@JamCh01](https://github.com/JamCh01)

## Contributing

Questions and bug reports are welcome in
[GitHub issues](https://github.com/NozdormuCDN/lers/issues). So are pull requests: each must pass
the development gates below, and is squash-merged once CI is green. The project follows these
conventions:

- Commit messages follow the Angular convention, `type(scope): subject`, with the crate as the
  scope.
- Code follows [Google's Rust style guide](https://google.github.io/styleguide/rustguide.html) and
  passes Clippy's pedantic lints. `unwrap` and `expect` are denied outside tests, and `unsafe` code
  is forbidden.
- Library crates report errors with `thiserror`; only the CLI uses `miette`.
- `README.md` and its Simplified Chinese version, `README.zh-Hans.md`, say the same thing and follow
  the [standard-readme](https://github.com/RichardLitt/standard-readme) specification.

### Development gates

CI (`.github/workflows/ci.yml`) runs exactly these commands with toolchain 1.99.0 (pinned in
`rust-toolchain.toml`) and `RUSTFLAGS="-D warnings"`. Each one must pass with zero warnings:

```sh
cargo xtask fmt --check
cargo xtask lint
cargo xtask check-features
cargo xtask test --profile ci     # on Linux and macOS
cargo xtask doc
cargo xtask deny                  # cargo-deny 0.20.2
cargo xtask pebble --profile ci   # needs Docker, see below
```

`cargo xtask` is a cargo alias (`.cargo/config.toml`) for the `xtask` crate, which runs each task
from the workspace root and prints every command before it runs it. `cargo xtask ci` runs all of
these tasks but `pebble`, in this order, and stops at the first failure. The tests run with
[cargo-nextest](https://nexte.st) 0.9.152 (`cargo install cargo-nextest --locked`), configured in
`.config/nextest.toml`: its `default` profile stops at the first failure, and its `ci` profile runs
every test and repeats the output of each failure at the end.

| Task | Runs |
|---|---|
| `fmt [--check]` | `cargo fmt --all`, with `-- --check` |
| `lint` | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| `check-features` | a check that the `all-providers` feature of `lers-dns` turns on each of its `provider-*` features; `cargo clippy --all-targets -- -D warnings` and `cargo nextest run` for `lers-dns` with no provider, with each `provider-*` feature of its `Cargo.toml` alone and with all features; `cargo clippy --all-targets -- -D warnings` for every other package with no features and with all features, and for `lers-cli` with each feature alone; `cargo clippy -p lers-solver --lib -- -D warnings`, which builds `lers-dns` with no provider |
| `test [ARGS]` | `cargo nextest run --workspace --all-features [ARGS]`; `cargo test --workspace --doc --all-features`, because cargo-nextest does not run doctests; the smoke tests `cargo run --bin lers -- --help`, `cargo run --bin lers -- daemon --help` and `cargo run --bin lers -- daemon --check -c examples/lers.example.toml` |
| `doc` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features` |
| `deny` | `cargo deny check` |
| `pebble [ARGS]` | the end-to-end tests against Pebble, below |

### End-to-end tests

The end-to-end tests of the library and of the `lers` binary run against
[Pebble](https://github.com/letsencrypt/pebble). Pebble rejects 15% of nonces, so the tests also
exercise the `badNonce` retry path. `cargo xtask pebble` runs them as the CI job does: it starts
Pebble with `docker compose -f docker-compose.pebble.yml up -d`, waits up to 60 seconds for
`https://localhost:14000/dir`, copies Pebble's minica root out of the container to
`crates/lers-core/tests/fixtures/pebble.minica.pem` and runs

```sh
cargo nextest run -p lers-core -p lers-cli --features lers-cli/ml-dsa --test pebble --run-ignored only
```

with any extra arguments. If anything fails, it prints Pebble's logs. Either way, it then stops
Pebble and removes the copied root; after an interrupted run, such as one stopped with Ctrl-C,
`docker compose -f docker-compose.pebble.yml down` stops Pebble. The tests run one at a time, as
the `pebble` test group of `.config/nextest.toml` requires, and the `ml-dsa` feature adds the test
with ML-DSA keys.

The HTTP-01 and TLS-ALPN-01 tests answer Pebble's validation requests from this machine, on
ports 5002 and 5001. Pebble reaches the machine at the compose network's gateway, 10.30.50.1,
which works where Docker runs natively on Linux. With Docker Desktop, set `LERS_PEBBLE_HOST_IP`
to the address of `host.docker.internal` instead, usually 192.168.65.254. Docker Desktop's
forwarding occasionally loses one of the connections Pebble opens to the machine; the test then
fails once Pebble's 15-second validation timeout expires, and a rerun passes.

### Adding a DNS provider

A provider is one module of `lers-dns` that drives one of two record engines: one for APIs that
create and delete a TXT record per value, as Cloudflare's does, and one for APIs that replace the
whole TXT record set of a name, as Route 53's does. The engines find and cache the zone, keep the
other values of a name, retry rate limits and transient failures, and let cleanup run again. The
module holds only what is particular to the API: the configuration, and a vendor type with the
requests, their authentication and the meaning of the API's errors. The provider type is an alias
of the engine over that vendor, such as `CrudProvider<Cloudflare<T>>`, and the engine builds it
from its configuration. The `lers` binary picks up a new provider without a change of its own.

```sh
cargo xtask new-provider <KIND> --archetype crud    # or --archetype rrset
```

writes `crates/lers-dns/src/dns_provider_<KIND>.rs` and `crates/lers-dns/tests/<KIND>.rs`, which
pass the shared contract tests against a made-up JSON API from the start. `<KIND>` is the name that
configurations use: lowercase letters and digits, with words joined by `_`, such as
`example_vendor`, whose types are `ExampleVendorDnsProvider` and `ExampleVendorDnsConfig`. It then
prints the lines to add to `crates/lers-dns/Cargo.toml`, which are the `provider-<KIND>` feature,
its entry in `all-providers` and its test target, and to `crates/lers-dns/src/lib.rs`, which are the
module and its line in `register_plugins!`. Replace the made-up API with the real one where the TODO
comments point, and run `cargo xtask check-features`, which builds and tests `lers-dns` with each
provider alone. The contract tests in `crates/lers-dns/tests/support/contract.rs` check what every
cloud provider does: it builds from its settings, with credentials read from files and kept out of
its `Debug` output; it sends its requests through the configured proxy; it keeps two values of one
name; it cleans up a record that is gone; and it retries or reports API errors by their kind.
`crates/lers-dns/tests/proxy.rs` also builds every cloud provider in the registry from its required
settings alone, a new one included, and checks that its requests go through the proxy.

## Production Integration & Benchmarks

`lers` powers the distributed ACME certificate automation engine inside **NozdormuCDN** (`nozdormu-ctrl-acme`), and the `lers` CLI/daemon binary (`lers-cli`) uses **`mimalloc v3`** as its global allocator.

In a 7-node 40 GbE SR-IOV cluster (`AMD EPYC 7B13`, Debian 13, PostgreSQL 17 + Pebble ACME + `nozdormu-dns` authoritative DNS-01 solver):

| Scenario | Concurrent Data-Plane Load | Live ACME Issuance & Rotation | Availability & Errors |
| :--- | :--- | :--- | :---: |
| **Live ACME DNS-01 Cert Rotation (`ECDSA P-384`)** | `h2load` 20s continuous HTTPS/2 (`194,644 req/s`, `3,892,885` reqs) + 95 parallel full-TLS-handshake `curl` probes | End-to-end DNS-01 TXT propagation, ACME order finalization, and live edge cert serial swap in **`2,067 ms`** | **`3,892,885 / 3,892,885` `2xx` (`0` errors)** · **`95 / 95` new TLS handshakes OK (`0` failures)** |

### 2026-12-19 Frozen Baseline Verification Summary

Detailed verification records are documented in [docs/RELEASE_VERIFICATION_20261219.zh-CN.md](docs/RELEASE_VERIFICATION_20261219.zh-CN.md) (baseline `a83ca54`):

- **Code & Tooling Updates**: Pure-Rust RFC 8555 ACME client/renewer (`Renewer::with_clock` deterministic clock injection, expanded `issuer`/`renewer` unit tests), `mimalloc v3` global allocator in `lers-cli`, `cargo doc --workspace --no-deps --all-features` under `-D warnings` (`rc=0`), and `15/15` whitelisted unit tests passing (`failed=0`).
- **Live Cluster Pebble ACME & Zero-Drop Rotation (`G4.3` & `G5.2`)**: Verified live `ECDSA P-384` issuance and forward/reverse rotation against Pebble (`G4.3` zero-drop rotation during a `67,108,864`-byte in-flight stream; `G5.2` end-to-end ACME order/challenge/reload cycle in **`2.47 s`** on `A'` and **`477.8 ms`** on `B'`), with `0` errors across all HTTP/1.1, HTTP/2, and HTTP/3 traffic.
- **Release Readiness**: Standalone offline `lers` Pebble integration tests remain `blocked` offline (no local Pebble image/binary), while live cluster `G4.3`/`G5.2` Pebble rotation passed; multi-day cluster soak (`G5.2`/`G5.3`/`G1`) and external `cargo-deny` auditing remain pre-release follow-up items.

## License

[MIT](LICENSE) © 2026 the lers authors
