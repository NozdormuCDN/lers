use std::io::{self, Write};

use clap::Subcommand;
use lers_dns::{FieldSpec, ProviderMeta, ProviderRegistry};

use crate::cli_error::CliError;

/// What `lers dns info` writes after the settings: where they go, and how to keep one in a file.
const SETTINGS_NOTE: &str = "\
Settings go in the file that `--dns-config` names, or in `[dns_provider.config]` of the daemon \
configuration.
Any setting can be kept in a separate file: `<name>_file = \"<path>\"` sets `<name>` to the \
content of that file.
";

/// DNS provider subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum DnsCommand {
    /// List the DNS provider kinds compiled into this binary, with their aliases
    List,
    /// Show the aliases and the settings of a DNS provider kind
    Info {
        /// Provider kind, or an alias of one; see `lers dns list`
        #[arg(value_name = "KIND")]
        kind: String,
    },
}

impl DnsCommand {
    /// Runs the subcommand.
    pub(crate) fn run(&self, out: &mut impl Write) -> Result<(), CliError> {
        let registry = ProviderRegistry::with_builtin_providers();
        match self {
            Self::List => write_list(&registry, out)?,
            Self::Info { kind } => {
                let meta = registry
                    .meta(kind)
                    .ok_or_else(|| CliError::UnknownDnsProvider { kind: kind.clone() })?;
                write_info(&meta, out)?;
            }
        }
        Ok(())
    }
}

/// Writes one line for each provider of `registry`: its kind, its description and its aliases.
fn write_list(registry: &ProviderRegistry, out: &mut impl Write) -> io::Result<()> {
    let width = registry
        .providers()
        .map(|meta| meta.kind.len())
        .max()
        .unwrap_or_default();
    for meta in registry.providers() {
        writeln!(
            out,
            "{:<width$}  {}{}",
            meta.kind,
            meta.description,
            alias_note(meta.aliases)
        )?;
    }
    Ok(())
}

/// Returns what follows the description of a provider in the list: its aliases, if it has any.
fn alias_note(aliases: &[&str]) -> String {
    match aliases {
        [] => String::new(),
        [alias] => format!(" (alias: {alias})"),
        aliases => format!(" (aliases: {})", aliases.join(", ")),
    }
}

/// Writes the kind, the aliases, the description and the settings of a provider.
fn write_info(meta: &ProviderMeta, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Kind: {}", meta.kind)?;
    if !meta.aliases.is_empty() {
        writeln!(out, "Aliases: {}", meta.aliases.join(", "))?;
    }
    writeln!(out, "Description: {}", meta.description)?;
    writeln!(out)?;
    write_settings(meta.fields, out)
}

/// Writes each setting with whether it is required, whether it holds a credential, its default
/// and its description, then [`SETTINGS_NOTE`].
fn write_settings(fields: &[FieldSpec], out: &mut impl Write) -> io::Result<()> {
    if fields.is_empty() {
        return writeln!(out, "Settings: none described");
    }
    writeln!(out, "Settings:")?;
    for field in fields {
        let presence = if field.is_required() {
            "required"
        } else {
            "optional"
        };
        write!(out, "  {} ({presence}", field.name())?;
        if field.is_secret() {
            write!(out, ", secret")?;
        }
        if let Some(value) = field.default_value() {
            write!(out, ", default: {value}")?;
        }
        writeln!(out, ")")?;
        writeln!(out, "      {}", field.description())?;
    }
    writeln!(out)?;
    out.write_all(SETTINGS_NOTE.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(command: &DnsCommand) -> Result<String, CliError> {
        let mut out = Vec::new();
        command.run(&mut out)?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    #[test]
    fn list_prints_every_builtin_provider_with_its_aliases() -> Result<(), CliError> {
        let text = run(&DnsCommand::List)?;
        let providers: Vec<ProviderMeta> = ProviderRegistry::with_builtin_providers()
            .providers()
            .collect();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), providers.len(), "{text}");
        for (line, meta) in lines.iter().zip(&providers) {
            assert_eq!(line.split_whitespace().next(), Some(meta.kind), "{line}");
            let end = format!("  {}{}", meta.description, alias_note(meta.aliases));
            assert!(line.ends_with(&end), "{line}");
        }
        Ok(())
    }

    #[test]
    fn aliases_follow_the_description() {
        assert_eq!(alias_note(&[]), "");
        assert_eq!(alias_note(&["aws"]), " (alias: aws)");
        assert_eq!(
            alias_note(&["aliyun", "alidns"]),
            " (aliases: aliyun, alidns)"
        );
    }

    #[test]
    fn info_describes_every_builtin_provider_by_kind_and_by_alias() -> Result<(), CliError> {
        for meta in ProviderRegistry::with_builtin_providers().providers() {
            let mut settings = Vec::new();
            write_settings(meta.fields, &mut settings)?;
            let settings = String::from_utf8_lossy(&settings);
            let aliases = if meta.aliases.is_empty() {
                String::new()
            } else {
                format!("Aliases: {}\n", meta.aliases.join(", "))
            };
            let expected = format!(
                "Kind: {}\n{aliases}Description: {}\n\n{settings}",
                meta.kind, meta.description
            );
            for name in std::iter::once(meta.kind).chain(meta.aliases.iter().copied()) {
                let text = run(&DnsCommand::Info {
                    kind: name.to_owned(),
                })?;
                assert_eq!(text, expected, "{name}");
            }
        }
        Ok(())
    }

    #[test]
    fn info_rejects_an_unknown_kind() {
        let result = run(&DnsCommand::Info {
            kind: "nope".to_owned(),
        });
        assert!(
            matches!(&result, Err(CliError::UnknownDnsProvider { kind }) if kind == "nope"),
            "{result:?}"
        );
    }

    #[test]
    fn settings_show_whether_they_are_required_or_secret_and_their_default() -> io::Result<()> {
        let fields = [
            FieldSpec::required("api_token", "API token").secret(),
            FieldSpec::optional("session_token", "Token of temporary credentials").secret(),
            FieldSpec::optional("ttl", "TTL of the TXT records, in seconds").with_default("120"),
            FieldSpec::optional("zone_id", "ID of the zone"),
        ];
        let mut out = Vec::new();
        write_settings(&fields, &mut out)?;
        let expected = format!(
            "\
Settings:
  api_token (required, secret)
      API token
  session_token (optional, secret)
      Token of temporary credentials
  ttl (optional, default: 120)
      TTL of the TXT records, in seconds
  zone_id (optional)
      ID of the zone

{SETTINGS_NOTE}"
        );
        assert_eq!(String::from_utf8_lossy(&out), expected);

        let mut out = Vec::new();
        write_settings(&[], &mut out)?;
        assert_eq!(String::from_utf8_lossy(&out), "Settings: none described\n");
        Ok(())
    }
}
