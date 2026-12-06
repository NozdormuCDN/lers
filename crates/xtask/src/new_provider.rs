//! `cargo xtask new-provider`: the start of a new DNS provider of lers-dns.
//!
//! The task writes a provider and its tests from the templates in `crates/xtask/templates`, which
//! talk to a made-up JSON API, so that the new provider builds and passes the contract tests
//! before any of it is changed. It then prints the lines that compile and register the provider,
//! for the developer to add by hand.

use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use clap::ValueEnum;

use crate::dns_manifest::{self, ALL_PROVIDERS_FEATURE, DNS_MANIFEST, PROVIDER_FEATURE_PREFIX};
use crate::step::{Step, workspace_root};
use crate::task_error::TaskError;

/// The longest kind name that the task accepts.
const MAX_KIND_LEN: usize = 32;

/// The placeholder for the kind name in the templates, such as `hetzner`.
const KIND_PLACEHOLDER: &str = "__kind__";

/// The placeholder for the type name prefix in the templates, such as `Hetzner`.
const NAME_PLACEHOLDER: &str = "__Name__";

/// The record engine that a new provider drives.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Archetype {
    /// The API keeps each TXT value in a record of its own, which it creates and deletes one at
    /// a time, as the Cloudflare API does
    Crud,
    /// The API keeps the TXT values of a name in one record set, which it replaces as a whole, as
    /// the Route 53 API does
    Rrset,
}

impl Archetype {
    /// The templates of the provider and of its tests.
    fn templates(self) -> (&'static str, &'static str) {
        match self {
            Self::Crud => (
                include_str!("../templates/crud_dns_provider.rs.tmpl"),
                include_str!("../templates/crud_test.rs.tmpl"),
            ),
            Self::Rrset => (
                include_str!("../templates/rrset_dns_provider.rs.tmpl"),
                include_str!("../templates/rrset_test.rs.tmpl"),
            ),
        }
    }

    /// The features of lers-dns that the provider of the templates uses.
    fn features(self) -> &'static [&'static str] {
        match self {
            Self::Crud => &[
                "_engine-crud",
                "_json",
                "_signer-bearer",
                "_url-encoding",
                "_url-path",
            ],
            Self::Rrset => &[
                "_engine-rrset",
                "_json",
                "_signer-bearer",
                "_url-encoding",
                "_url-path",
            ],
        }
    }
}

/// The names of a new provider, which all follow from its kind name.
#[derive(Debug, PartialEq, Eq)]
struct Names {
    /// The kind name, such as `hetzner` or `example_vendor`.
    kind: String,
    /// The prefix of the type names: the words of the kind name, each capitalized, such as
    /// `ExampleVendor` in `ExampleVendorDnsProvider`.
    type_prefix: String,
    /// The module of the provider, such as `dns_provider_example_vendor`.
    module: String,
    /// The feature that compiles the provider, such as `provider-example_vendor`.
    feature: String,
}

impl Names {
    /// Returns the names of the provider of kind `kind`, which must be words of lowercase ASCII
    /// letters and digits joined by single `_`, starting with a letter.
    fn new(kind: &str) -> Result<Self, TaskError> {
        let is_word = |word: &str| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        };
        let valid = kind.len() <= MAX_KIND_LEN
            && kind.starts_with(|first: char| first.is_ascii_lowercase())
            && kind.split('_').all(is_word);
        if !valid {
            return Err(TaskError::InvalidKind(kind.to_owned()));
        }
        let type_prefix = kind
            .split('_')
            .map(|word| {
                let (first, rest) = word.split_at(1);
                first.to_ascii_uppercase() + rest
            })
            .collect();
        Ok(Self {
            kind: kind.to_owned(),
            type_prefix,
            module: format!("dns_provider_{kind}"),
            feature: format!("{PROVIDER_FEATURE_PREFIX}{kind}"),
        })
    }

    /// The path of the provider's module, relative to the workspace root.
    fn provider_path(&self) -> String {
        format!("crates/lers-dns/src/{}.rs", self.module)
    }

    /// The path of the provider's tests, relative to the workspace root.
    fn test_path(&self) -> String {
        format!("crates/lers-dns/tests/{}.rs", self.kind)
    }

    /// Fills the placeholders of `template` with these names.
    fn render(&self, template: &str) -> String {
        template
            .replace(KIND_PLACEHOLDER, &self.kind)
            .replace(NAME_PLACEHOLDER, &self.type_prefix)
    }
}

/// Writes a provider of kind `kind` that drives the engine of `archetype`, and its tests; formats
/// them with rustfmt and prints the lines that compile and register the provider.
pub(crate) fn run(kind: &str, archetype: Archetype) -> Result<(), TaskError> {
    let names = Names::new(kind)?;
    let (_, manifest) = dns_manifest::read()?;
    if dns_manifest::provider_features(&manifest).contains(&names.feature) {
        return Err(TaskError::ProviderExists {
            feature: names.feature,
            path: PathBuf::from(DNS_MANIFEST),
        });
    }
    let root = workspace_root();
    let provider_path = root.join(names.provider_path());
    let test_path = root.join(names.test_path());
    // Check both files first, so that a failure leaves neither behind.
    for path in [&provider_path, &test_path] {
        if path.exists() {
            return Err(TaskError::Io {
                path: path.clone(),
                source: io::ErrorKind::AlreadyExists.into(),
            });
        }
    }
    let (provider, tests) = archetype.templates();
    create(&provider_path, &names.render(provider))?;
    create(&test_path, &names.render(tests))?;
    Step::new("rustfmt", [names.provider_path(), names.test_path()]).run()?;
    io::stdout()
        .lock()
        .write_all(instructions(&names, archetype).as_bytes())
        .map_err(TaskError::Output)
}

/// Creates the file `path` with `contents`; fails if it exists.
fn create(path: &Path, contents: &str) -> Result<(), TaskError> {
    let io_error = |source| TaskError::Io {
        path: path.to_owned(),
        source,
    };
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_error)?
        .write_all(contents.as_bytes())
        .map_err(io_error)
}

/// What to add to the manifest and the crate root of lers-dns, and what to do next.
fn instructions(names: &Names, archetype: Archetype) -> String {
    let Names {
        kind,
        type_prefix,
        module,
        feature,
    } = names;
    let features: String = archetype
        .features()
        .iter()
        .map(|dependency| ["  \"", dependency, "\",\n"].concat())
        .collect();
    format!(
        "\
Wrote {provider} and {tests}, which talk to a made-up JSON API.

1. In the [features] table of {DNS_MANIFEST}, add the feature after the other providers:

# TODO: the DNS service, its API and the credentials that it takes.
{feature} = [
{features}]

   and add the feature to the list of `{ALL_PROVIDERS_FEATURE}`:

  \"{feature}\",

   then add the tests after the other [[test]] tables:

[[test]]
name = \"{kind}\"
required-features = [\"{feature}\"]

2. In crates/lers-dns/src/lib.rs, declare the module among the others, in alphabetical order:

#[cfg(feature = \"{feature}\")]
mod {module};

   and add the provider to `register_plugins!`, in alphabetical order:

    \"{feature}\" => {module}::{{{type_prefix}DnsProvider, {type_prefix}DnsConfig}},

3. Replace the made-up API with the real one where the TODO comments of both files point, and
   describe the provider in the DNS providers tables of README.md and README.zh-Hans.md:

| `{kind}` | `{feature}` | TODO | TODO |

   `cargo xtask check-features` then builds and tests lers-dns with the new provider alone.
",
        provider = names.provider_path(),
        tests = names.test_path(),
    )
}

#[cfg(test)]
mod tests {
    use super::{Archetype, KIND_PLACEHOLDER, NAME_PLACEHOLDER, Names, instructions};
    use crate::task_error::TaskError;

    fn names(kind: &str) -> Names {
        Names::new(kind).expect("the kind name is valid")
    }

    #[test]
    fn names_follow_from_the_kind() {
        assert_eq!(
            names("hetzner"),
            Names {
                kind: "hetzner".to_owned(),
                type_prefix: "Hetzner".to_owned(),
                module: "dns_provider_hetzner".to_owned(),
                feature: "provider-hetzner".to_owned(),
            }
        );
        assert_eq!(names("ns1").type_prefix, "Ns1");
        assert_eq!(names("ns1").test_path(), "crates/lers-dns/tests/ns1.rs");
        assert_eq!(
            names("ns1").provider_path(),
            "crates/lers-dns/src/dns_provider_ns1.rs"
        );
        assert_eq!(
            names("example_vendor"),
            Names {
                kind: "example_vendor".to_owned(),
                type_prefix: "ExampleVendor".to_owned(),
                module: "dns_provider_example_vendor".to_owned(),
                feature: "provider-example_vendor".to_owned(),
            }
        );
        assert_eq!(names("dns_2go").type_prefix, "Dns2go");
    }

    #[test]
    fn kinds_are_words_of_lowercase_letters_and_digits() {
        let too_long = "a".repeat(33);
        for kind in [
            "",
            "1password",
            "Hetzner",
            "gandi-live",
            "_gandi",
            "gandi_",
            "gandi__live",
            "gandi_Live",
            "dns.example",
            "é",
            &too_long,
        ] {
            let result = Names::new(kind);
            assert!(
                matches!(&result, Err(TaskError::InvalidKind(rejected)) if rejected == kind),
                "{kind:?}: {result:?}"
            );
        }
        assert!(Names::new(&"a".repeat(32)).is_ok());
        assert!(Names::new("gandi_live").is_ok());
        assert!(Names::new("a_1").is_ok());
    }

    #[test]
    fn rendered_templates_keep_no_placeholder() {
        let names = names("example_vendor");
        for archetype in [Archetype::Crud, Archetype::Rrset] {
            let (provider, tests) = archetype.templates();
            for template in [provider, tests] {
                assert!(template.contains(KIND_PLACEHOLDER));
                assert!(template.contains(NAME_PLACEHOLDER));
                let rendered = names.render(template);
                assert!(!rendered.contains("__"), "{archetype:?}: {rendered}");
            }
            let provider = names.render(provider);
            assert!(provider.contains("const KIND: &str = \"example_vendor\";"));
            assert!(
                provider.contains("pub type ExampleVendorDnsProvider<T = ReqwestTransport>"),
                "{archetype:?}"
            );
            assert!(
                names
                    .render(tests)
                    .contains("contract_tests!(ExampleVendorApi);")
            );
        }
    }

    #[test]
    fn instructions_name_the_feature_the_module_and_the_types() {
        let text = instructions(&names("hetzner"), Archetype::Rrset);
        for line in [
            "provider-hetzner = [\n  \"_engine-rrset\",\n",
            "\n  \"provider-hetzner\",\n",
            "[[test]]\nname = \"hetzner\"\nrequired-features = [\"provider-hetzner\"]\n",
            "#[cfg(feature = \"provider-hetzner\")]\nmod dns_provider_hetzner;\n",
            "\"provider-hetzner\" => \
             dns_provider_hetzner::{HetznerDnsProvider, HetznerDnsConfig},\n",
            "| `hetzner` | `provider-hetzner` | TODO | TODO |\n",
        ] {
            assert!(text.contains(line), "{line}\n---\n{text}");
        }
    }
}
