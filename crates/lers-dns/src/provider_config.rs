use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::mem;
use std::path::Path;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Unexpected, Visitor};
use zeroize::{Zeroize, Zeroizing};

use crate::config_deserializer::ConfigDeserializer;
use crate::config_error::{self, ConfigError};

/// Suffix of a key whose value names a file that holds the value of another key.
const FILE_REFERENCE_SUFFIX: &str = "_file";
/// Largest file that a file reference may name, in bytes.
const MAX_REFERENCED_FILE_LEN: usize = 64 * 1024;

/// Table of settings, by key.
pub(crate) type Table = BTreeMap<String, ConfigValue>;

/// Settings of one DNS provider instance, as read from a configuration file.
///
/// A tree of tables, arrays, strings, integers, floats and booleans, which
/// [`ProviderRegistry::build`](crate::ProviderRegistry::build) deserializes straight into the
/// provider's `Config` type. Any string can be a credential, so strings are zeroized when the tree
/// is dropped, `Debug` prints them as `[REDACTED]`, and [`ConfigError`] messages name the key of a
/// setting but never repeat its value.
///
/// Deserialize it from TOML, JSON or another self-describing format, for example with
/// `toml::from_str`. The root must be a table, and `null` is not a valid value.
///
/// # File references
///
/// A setting can be kept in a separate file: `<key>_file = "<path>"` in place of
/// `<key> = "<value>"`. [`resolve_file_references`](Self::resolve_file_references) reads these
/// files. The registry never reads files, so a configuration from an untrusted source, such as one
/// tenant among many, cannot make it read one.
#[derive(Default)]
pub struct ProviderConfig {
    table: Table,
}

/// One value in a [`ProviderConfig`].
pub(crate) enum ConfigValue {
    /// String, zeroized on drop.
    String(Zeroizing<String>),
    /// Integer.
    Integer(i64),
    /// Floating-point number.
    Float(f64),
    /// Boolean.
    Boolean(bool),
    /// Array.
    Array(Vec<ConfigValue>),
    /// Nested table.
    Table(Table),
}

impl ProviderConfig {
    /// Reads the settings that are kept in separate files.
    ///
    /// In every table of the configuration, a key `<key>_file` whose value is a path is replaced
    /// by `<key>`, set to the content of that file as a string. Line breaks at the end of the file
    /// are dropped. Relative paths are resolved against the working directory. For this reason,
    /// the settings of a provider never end in `_file`.
    ///
    /// Call this only for a configuration from a trusted source, because it reads any file the
    /// configuration names.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::DuplicateSetting`] if both `<key>` and `<key>_file` are set,
    /// [`ConfigError::InvalidFileReference`] if the value of `<key>_file` is not a string, and
    /// [`ConfigError::ReadFile`] if the file cannot be read, is empty, is larger than 64 KiB or
    /// is not UTF-8.
    pub fn resolve_file_references(&mut self) -> Result<(), ConfigError> {
        resolve_table(&mut self.table, "")
    }

    /// Deserializes the configuration into a provider's `Config` type.
    pub(crate) fn parse<'de, T: Deserialize<'de>>(&'de self) -> Result<T, ConfigError> {
        T::deserialize(ConfigDeserializer::Table(&self.table))
    }
}

/// Resolves the file references in `table`, whose dotted key is `path`, and in the values below
/// it.
fn resolve_table(table: &mut Table, path: &str) -> Result<(), ConfigError> {
    let references: Vec<String> = table
        .keys()
        .filter(|key| referenced_key(key).is_some())
        .cloned()
        .collect();
    for reference in references {
        let Some(key) = referenced_key(&reference) else {
            continue;
        };
        let key_path = config_error::join_key(path.to_owned(), key);
        if table.contains_key(key) {
            return Err(ConfigError::DuplicateSetting { key: key_path });
        }
        let Some(ConfigValue::String(file)) = table.get(&reference) else {
            return Err(ConfigError::InvalidFileReference { key: key_path });
        };
        let file = Path::new(file.as_str());
        let content = read_referenced_file(file).map_err(|source| ConfigError::ReadFile {
            key: key_path,
            path: file.to_owned(),
            source,
        })?;
        table.remove(&reference);
        table.insert(key.to_owned(), ConfigValue::String(content));
    }
    for (key, value) in table {
        resolve_value(value, &config_error::join_key(path.to_owned(), key))?;
    }
    Ok(())
}

/// Resolves the file references in the tables below `value`, whose dotted key is `path`.
fn resolve_value(value: &mut ConfigValue, path: &str) -> Result<(), ConfigError> {
    match value {
        ConfigValue::Table(table) => resolve_table(table, path),
        ConfigValue::Array(values) => {
            for (index, value) in values.iter_mut().enumerate() {
                resolve_value(value, &format!("{path}[{index}]"))?;
            }
            Ok(())
        }
        ConfigValue::String(_)
        | ConfigValue::Integer(_)
        | ConfigValue::Float(_)
        | ConfigValue::Boolean(_) => Ok(()),
    }
}

/// Returns the key that `reference` sets, if `reference` is a file reference.
fn referenced_key(reference: &str) -> Option<&str> {
    reference
        .strip_suffix(FILE_REFERENCE_SUFFIX)
        .filter(|key| !key.is_empty())
}

/// Reads the file of a file reference without leaving copies of its content in memory that is
/// not zeroized.
fn read_referenced_file(path: &Path) -> io::Result<Zeroizing<String>> {
    let file = File::open(path)?;
    // One byte more than the limit tells a file at the limit from a larger one. The buffer never
    // grows, because growing would leave a copy of the content in freed memory.
    let capacity = MAX_REFERENCED_FILE_LEN + 1;
    let mut buffer = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(capacity as u64).read_to_end(&mut buffer)?;
    if buffer.len() > MAX_REFERENCED_FILE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "the file is larger than 64 KiB",
        ));
    }
    let mut content = match String::from_utf8(mem::take(&mut *buffer)) {
        Ok(content) => Zeroizing::new(content),
        Err(error) => {
            error.into_bytes().zeroize();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the file is not valid UTF-8",
            ));
        }
    };
    let length = content.trim_end_matches(['\r', '\n']).len();
    content.truncate(length);
    if content.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is empty",
        ));
    }
    Ok(content)
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ProviderConfig")
            .field(&self.table)
            .finish()
    }
}

impl fmt::Debug for ConfigValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(_) => formatter.write_str("[REDACTED]"),
            Self::Integer(value) => fmt::Debug::fmt(value, formatter),
            Self::Float(value) => fmt::Debug::fmt(value, formatter),
            Self::Boolean(value) => fmt::Debug::fmt(value, formatter),
            Self::Array(values) => fmt::Debug::fmt(values, formatter),
            Self::Table(table) => fmt::Debug::fmt(table, formatter),
        }
    }
}

impl<'de> Deserialize<'de> for ProviderConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Not `deserialize_map`: with it, a format such as JSON rejects a root that is not a table
        // by itself, in a message that repeats a string root.
        deserializer
            .deserialize_any(TableVisitor)
            .map(|table| Self { table })
    }
}

impl<'de> Deserialize<'de> for ConfigValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ValueVisitor)
    }
}

/// Builds a [`Table`].
struct TableVisitor;

impl<'de> Visitor<'de> for TableVisitor {
    type Value = Table;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a table")
    }

    // serde's message would repeat the string, which can be a credential.
    fn visit_str<E: de::Error>(self, _value: &str) -> Result<Table, E> {
        Err(E::invalid_type(Unexpected::Other("string"), &self))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Table, A::Error> {
        let mut table = Table::new();
        while let Some(key) = map.next_key::<String>()? {
            match table.entry(key) {
                Entry::Occupied(entry) => {
                    return Err(de::Error::custom(format_args!(
                        "duplicate key `{}`",
                        entry.key()
                    )));
                }
                Entry::Vacant(entry) => {
                    entry.insert(map.next_value()?);
                }
            }
        }
        Ok(table)
    }
}

/// Builds a [`ConfigValue`].
struct ValueVisitor;

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = ConfigValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string, integer, float, boolean, array or table")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<ConfigValue, E> {
        Ok(ConfigValue::Boolean(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<ConfigValue, E> {
        Ok(ConfigValue::Integer(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<ConfigValue, E> {
        i64::try_from(value).map(ConfigValue::Integer).map_err(|_| {
            E::invalid_value(
                Unexpected::Unsigned(value),
                &"an integer of at most 2^63 - 1",
            )
        })
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<ConfigValue, E> {
        Ok(ConfigValue::Float(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<ConfigValue, E> {
        Ok(ConfigValue::String(Zeroizing::new(value.to_owned())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<ConfigValue, E> {
        Ok(ConfigValue::String(Zeroizing::new(value)))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<ConfigValue, D::Error> {
        ConfigValue::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ConfigValue, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element()? {
            values.push(value);
        }
        Ok(ConfigValue::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<ConfigValue, A::Error> {
        TableVisitor.visit_map(map).map(ConfigValue::Table)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::fs;
    use std::io::ErrorKind;
    use std::num::NonZeroU8;
    use std::path::PathBuf;

    use secrecy::{ExposeSecret, SecretString};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    /// Configuration type with every kind of setting a provider might declare.
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        token: SecretString,
        mode: Mode,
        #[serde(default)]
        retries: Option<NonZeroU8>,
        #[serde(default)]
        ratio: f64,
        #[serde(default)]
        verbose: bool,
        #[serde(default)]
        servers: Vec<Server>,
        #[serde(default)]
        labels: BTreeMap<String, SecretString>,
        #[serde(default)]
        auth: Option<Auth>,
    }

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Mode {
        Fast,
        Careful,
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Server {
        address: String,
        port: u16,
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Auth {
        Token(SecretString),
        Key { id: String, secret: SecretString },
    }

    fn parse_sample(text: &str) -> Result<Sample, Box<dyn Error>> {
        let config: ProviderConfig = toml::from_str(text)?;
        Ok(config.parse()?)
    }

    /// Returns the message of the error that parsing `text` as a [`Sample`] gives.
    fn sample_error(text: &str) -> Result<String, Box<dyn Error>> {
        let config: ProviderConfig = toml::from_str(text)?;
        match config.parse::<Sample>() {
            Ok(sample) => Err(format!("expected an error, got {sample:?}").into()),
            Err(error) => Ok(error.to_string()),
        }
    }

    fn write_file(dir: &Path, name: &str, content: impl AsRef<[u8]>) -> io::Result<PathBuf> {
        let path = dir.join(name);
        fs::write(&path, content)?;
        Ok(path)
    }

    /// Quotes a path as a TOML string.
    fn toml_string(path: &Path) -> String {
        toml::Value::String(path.display().to_string()).to_string()
    }

    #[test]
    fn settings_deserialize_into_the_provider_config_type() -> TestResult {
        let sample = parse_sample(
            r#"
token = "s3cr3t-token"
mode = "careful"
retries = 3
ratio = 0.5
verbose = true
servers = [{ address = "ns1.example", port = 53 }]
labels = { team = "label-secret" }
auth = { key = { id = "key-1", secret = "key-secret" } }
"#,
        )?;
        assert_eq!(sample.token.expose_secret(), "s3cr3t-token");
        assert_eq!(sample.mode, Mode::Careful);
        assert_eq!(sample.retries.map(NonZeroU8::get), Some(3));
        assert!((sample.ratio - 0.5).abs() < f64::EPSILON);
        assert!(sample.verbose);
        assert_eq!(
            sample
                .servers
                .iter()
                .map(|server| (server.address.as_str(), server.port))
                .collect::<Vec<_>>(),
            [("ns1.example", 53)]
        );
        assert_eq!(sample.labels["team"].expose_secret(), "label-secret");
        assert!(
            matches!(&sample.auth, Some(Auth::Key { id, secret })
                if id == "key-1" && secret.expose_secret() == "key-secret"),
            "{:?}",
            sample.auth
        );

        let sample = parse_sample("token = \"t\"\nmode = \"fast\"\nauth = { token = \"bearer\" }")?;
        assert!(
            matches!(&sample.auth, Some(Auth::Token(token)) if token.expose_secret() == "bearer"),
            "{:?}",
            sample.auth
        );
        Ok(())
    }

    #[test]
    fn errors_name_the_setting_but_never_repeat_its_value() -> TestResult {
        let cases = [
            (
                "token = 5\nmode = \"fast\"",
                "`token`: invalid type: integer `5`, expected a string",
            ),
            (
                "token = \"t\"\nmode = \"s3cr3t\"",
                "`mode`: unknown variant, expected `fast` or `careful`",
            ),
            (
                "token = \"t\"\nmode = \"fast\"\n\
                 servers = [{ address = \"a\", port = 53 }, { address = \"b\", port = \"s3cr3t\" }]",
                "`servers[1].port`: invalid type: string, expected u16",
            ),
            (
                "token = \"t\"\nmode = \"fast\"\nlabels = { team = 7 }",
                "`labels.team`: invalid type: integer `7`, expected a string",
            ),
            (
                "token = \"t\"\nmode = \"fast\"\nretries = 0",
                "`retries`: invalid value: integer `0`, expected a nonzero u8",
            ),
            (
                "token = \"t\"\nmode = \"fast\"\nauth = { key = { id = \"s3cr3t\" } }",
                "`auth.key`: missing field `secret`",
            ),
            ("mode = \"fast\"", "missing field `token`"),
        ];
        for (text, expected) in cases {
            assert_eq!(sample_error(text)?, expected, "{text}");
        }
        let message = sample_error("token = \"t\"\nmode = \"fast\"\ntoken_file = \"s3cr3t\"")?;
        assert!(
            message.starts_with("unknown field `token_file`, expected one of `token`"),
            "{message}"
        );
        Ok(())
    }

    #[test]
    fn debug_output_redacts_every_string() -> TestResult {
        let config: ProviderConfig = toml::from_str(
            r#"
api_token = "s3cr3t-token"
port = 53
ratio = 0.5
enabled = true
[nested]
list = ["s3cr3t-in-array", 1]
"#,
        )?;
        assert_eq!(
            format!("{config:?}"),
            r#"ProviderConfig({"api_token": [REDACTED], "enabled": true, "nested": {"list": [[REDACTED], 1]}, "port": 53, "ratio": 0.5})"#
        );
        Ok(())
    }

    #[test]
    fn values_a_configuration_cannot_hold_are_rejected() {
        let cases = [
            (r#""s3cr3t""#, "invalid type: string, expected a table"),
            (r#"{"a": null}"#, "invalid type: null"),
            (
                r#"{"a": 18446744073709551615}"#,
                "invalid value: integer `18446744073709551615`, expected an integer of at most \
                 2^63 - 1",
            ),
            (r#"{"a": 1, "a": 2}"#, "duplicate key `a`"),
        ];
        for (json, expected) in cases {
            let message = serde_json::from_str::<ProviderConfig>(json)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default();
            assert!(message.starts_with(expected), "{json}: {message}");
            assert!(!message.contains("s3cr3t"), "{message}");
        }
    }

    #[test]
    fn file_references_set_the_settings_they_name() -> TestResult {
        let dir = tempfile::tempdir()?;
        let token = write_file(dir.path(), "token", "s3cr3t-token\r\n")?;
        let address = write_file(dir.path(), "address", "ns1.example")?;
        let label = write_file(dir.path(), "label", "label-secret\n\n")?;
        let limit = write_file(dir.path(), "limit", "x".repeat(MAX_REFERENCED_FILE_LEN))?;
        let mut config: ProviderConfig = toml::from_str(&format!(
            "token_file = {}\nmode = \"fast\"\n\
             servers = [{{ address_file = {}, port = 53 }}]\n\
             [labels]\nteam_file = {}\nlarge_file = {}\n",
            toml_string(&token),
            toml_string(&address),
            toml_string(&label),
            toml_string(&limit),
        ))?;
        config.resolve_file_references()?;
        let sample: Sample = config.parse()?;
        assert_eq!(sample.token.expose_secret(), "s3cr3t-token");
        assert_eq!(sample.servers[0].address, "ns1.example");
        assert_eq!(sample.labels["team"].expose_secret(), "label-secret");
        assert_eq!(
            sample.labels["large"].expose_secret().len(),
            MAX_REFERENCED_FILE_LEN
        );

        let mut config: ProviderConfig = toml::from_str("_file = \"not a reference\"")?;
        config.resolve_file_references()?;
        assert_eq!(
            format!("{config:?}"),
            r#"ProviderConfig({"_file": [REDACTED]})"#
        );
        Ok(())
    }

    #[test]
    fn unusable_file_references_are_rejected() -> TestResult {
        let dir = tempfile::tempdir()?;
        let token = write_file(dir.path(), "token", "s3cr3t-token\n")?;
        let empty = write_file(dir.path(), "empty", "\r\n")?;
        let large = write_file(dir.path(), "large", "x".repeat(MAX_REFERENCED_FILE_LEN + 1))?;
        let binary = write_file(dir.path(), "binary", [0xff, 0xfe])?;
        let missing = dir.path().join("missing");
        let resolve = |text: String| -> Result<ConfigError, Box<dyn Error>> {
            let mut config: ProviderConfig = toml::from_str(&text)?;
            match config.resolve_file_references() {
                Ok(()) => Err(format!("expected an error for {text}").into()),
                Err(error) => Ok(error),
            }
        };

        let error = resolve(format!(
            "token = \"t\"\ntoken_file = {}",
            toml_string(&token)
        ))?;
        assert!(
            matches!(&error, ConfigError::DuplicateSetting { key } if key == "token"),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "`token` and `token_file` cannot both be set"
        );

        let error = resolve("[labels]\nteam_file = 5".to_owned())?;
        assert!(
            matches!(&error, ConfigError::InvalidFileReference { key } if key == "labels.team"),
            "{error:?}"
        );
        assert_eq!(error.to_string(), "`labels.team_file` must be a file path");

        let error = resolve(format!(
            "servers = [{{ address_file = {} }}]",
            toml_string(&missing)
        ))?;
        assert!(
            matches!(&error, ConfigError::ReadFile { key, path, source }
                if key == "servers[0].address" && *path == missing
                    && source.kind() == ErrorKind::NotFound),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "cannot read `{}`, named by `servers[0].address_file`",
                missing.display()
            )
        );

        for (path, kind, reason) in [
            (&empty, ErrorKind::InvalidData, "the file is empty"),
            (
                &large,
                ErrorKind::FileTooLarge,
                "the file is larger than 64 KiB",
            ),
            (
                &binary,
                ErrorKind::InvalidData,
                "the file is not valid UTF-8",
            ),
        ] {
            let error = resolve(format!("token_file = {}", toml_string(path)))?;
            assert!(
                matches!(&error, ConfigError::ReadFile { key, source, .. }
                    if key == "token" && source.kind() == kind
                        && source.to_string() == reason),
                "{error:?}"
            );
        }
        Ok(())
    }
}
