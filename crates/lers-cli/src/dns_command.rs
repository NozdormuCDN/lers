use std::io::Write;

use clap::Subcommand;
use lers_dns::ProviderRegistry;

use crate::cli_error::CliError;

/// DNS provider subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum DnsCommand {
    /// List the DNS provider kinds compiled into this binary
    List,
}

impl DnsCommand {
    /// Runs the subcommand.
    pub(crate) fn run(&self, out: &mut impl Write) -> Result<(), CliError> {
        match self {
            Self::List => {
                let registry = ProviderRegistry::with_builtin_providers();
                let width = registry
                    .providers()
                    .map(|info| info.kind.len())
                    .max()
                    .unwrap_or_default();
                for info in registry.providers() {
                    writeln!(out, "{:<width$}  {}", info.kind, info.description)?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_prints_every_builtin_provider() -> Result<(), CliError> {
        let mut out = Vec::new();
        DnsCommand::List.run(&mut out)?;
        let text = String::from_utf8_lossy(&out);
        let kinds: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert_eq!(
            kinds,
            [
                "alidns",
                "cloudflare",
                "dnspod",
                "exec",
                "memory",
                "route53"
            ]
        );
        Ok(())
    }
}
