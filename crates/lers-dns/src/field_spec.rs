/// One setting of a provider's configuration, as listings such as `lers dns info` show it.
///
/// A provider describes the settings of its `Config` type with a list of these in
/// [`ConfigurableProvider::FIELDS`](crate::ConfigurableProvider::FIELDS), built with the `const`
/// constructors:
///
/// ```
/// use lers_dns::FieldSpec;
///
/// const FIELDS: &[FieldSpec] = &[
///     FieldSpec::required("api_token", "API token with the DNS:Edit permission").secret(),
///     FieldSpec::optional("ttl", "TTL of the TXT records, in seconds").with_default("120"),
/// ];
/// assert!(FIELDS[0].is_required() && FIELDS[0].is_secret());
/// assert_eq!(FIELDS[1].default_value(), Some("120"));
/// ```
///
/// Any setting can be kept in a separate file instead, as `<name>_file`; see
/// [`ProviderConfig::resolve_file_references`](crate::ProviderConfig::resolve_file_references).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    name: &'static str,
    description: &'static str,
    required: bool,
    secret: bool,
    default_value: Option<&'static str>,
}

impl FieldSpec {
    /// Describes a setting that every configuration must set.
    #[must_use]
    pub const fn required(name: &'static str, description: &'static str) -> Self {
        Self {
            name,
            description,
            required: true,
            secret: false,
            default_value: None,
        }
    }

    /// Describes a setting that a configuration may leave out.
    #[must_use]
    pub const fn optional(name: &'static str, description: &'static str) -> Self {
        Self {
            name,
            description,
            required: false,
            secret: false,
            default_value: None,
        }
    }

    /// Marks the setting as a credential, whose value listings never show.
    #[must_use]
    pub const fn secret(self) -> Self {
        Self {
            secret: true,
            ..self
        }
    }

    /// Sets the value that a configuration without the setting gets, as listings show it.
    #[must_use]
    pub const fn with_default(self, value: &'static str) -> Self {
        Self {
            default_value: Some(value),
            ..self
        }
    }

    /// Returns the key of the setting, such as `api_token`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Returns a one-sentence description of the setting.
    #[must_use]
    pub const fn description(&self) -> &'static str {
        self.description
    }

    /// Returns whether every configuration must set the setting.
    #[must_use]
    pub const fn is_required(&self) -> bool {
        self.required
    }

    /// Returns whether the setting holds a credential.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        self.secret
    }

    /// Returns the value that a configuration without the setting gets, if it has one.
    #[must_use]
    pub const fn default_value(&self) -> Option<&'static str> {
        self.default_value
    }
}

/// Checks that `fields`, the [`FieldSpec`]s of the provider kind `kind`, describe its `Config`
/// type `C`: one spec for each field, in the order of the fields, and the right ones marked
/// required and secret.
///
/// Required settings are checked with a placeholder string, which suits every required setting of
/// the built-in providers. Secret settings are checked through `Debug`, which must not show them.
///
/// # Panics
///
/// Panics if a spec does not describe its field.
#[cfg(test)]
pub(crate) fn assert_describes_config<C>(kind: &str, fields: &[FieldSpec])
where
    C: serde::de::DeserializeOwned + std::fmt::Debug,
{
    use crate::provider_config::ProviderConfig;

    let names: Vec<&str> = fields.iter().map(FieldSpec::name).collect();
    assert_eq!(
        names,
        config_field_names::<C>(),
        "the FIELDS of `{kind}` must name the fields of its Config, in order"
    );

    let required: Vec<&str> = fields
        .iter()
        .filter(|field| field.is_required())
        .map(FieldSpec::name)
        .collect();
    let placeholder = |name: &str| format!("{name}-placeholder");
    let parse = |names: &[&str]| {
        let text = names
            .iter()
            .map(|name| format!("{name} = \"{}\"", placeholder(name)))
            .collect::<Vec<_>>()
            .join("\n");
        let config: ProviderConfig = toml::from_str(&text).expect("placeholder TOML is valid");
        config.parse::<C>().map(|config| format!("{config:?}"))
    };

    let debug = parse(&required).unwrap_or_else(|error| {
        panic!("`{kind}` must accept its required settings and nothing else: {error}")
    });
    for (index, name) in required.iter().enumerate() {
        let mut others = required.clone();
        others.remove(index);
        assert!(
            parse(&others).is_err(),
            "`{kind}` accepts a configuration without `{name}`, which FIELDS marks required"
        );
    }
    for field in fields.iter().filter(|field| field.is_required()) {
        let shown = debug.contains(&placeholder(field.name()));
        assert_eq!(
            shown,
            !field.is_secret(),
            "the Debug output of the Config of `{kind}` shows `{}` exactly when FIELDS does not \
             mark it secret: {debug}",
            field.name()
        );
    }
}

/// Returns the fields of the struct `C` that serde's derive lists, by their names in the
/// configuration.
#[cfg(test)]
fn config_field_names<C: serde::de::DeserializeOwned>() -> &'static [&'static str] {
    use serde::de::{self, Visitor};

    /// Deserializer that records the field names that a struct asks for and fails.
    struct FieldNames(&'static [&'static str]);

    impl<'de> de::Deserializer<'de> for &mut FieldNames {
        type Error = de::value::Error;

        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
            Err(de::Error::custom("only structs have field names"))
        }

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            self.0 = fields;
            Err(de::Error::custom("only the field names are needed"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
            option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
            ignored_any
        }
    }

    let mut names = FieldNames(&[]);
    let _ = C::deserialize(&mut names);
    names.0
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret, SecretString};
    use serde::Deserialize;

    use super::*;
    use crate::provider_config::ProviderConfig;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleConfig {
        token: SecretString,
        #[serde(rename = "zone")]
        zone_name: String,
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        ttl: Option<u32>,
    }

    const SAMPLE_FIELDS: &[FieldSpec] = &[
        FieldSpec::required("token", "API token").secret(),
        FieldSpec::required("zone", "Zone that holds the records"),
        FieldSpec::optional("endpoint", "Host name of the API"),
        FieldSpec::optional("ttl", "TTL of the TXT records, in seconds").with_default("120"),
    ];

    #[test]
    fn specs_keep_what_the_constructors_set() {
        let token = SAMPLE_FIELDS[0];
        assert_eq!(token.name(), "token");
        assert_eq!(token.description(), "API token");
        assert!(token.is_required() && token.is_secret());
        assert_eq!(token.default_value(), None);
        let ttl = SAMPLE_FIELDS[3];
        assert!(!ttl.is_required() && !ttl.is_secret());
        assert_eq!(ttl.default_value(), Some("120"));
    }

    #[test]
    fn sample_configuration_parses() {
        let config: ProviderConfig =
            toml::from_str("token = \"t0ken\"\nzone = \"example.com\"").expect("TOML is valid");
        let config: SampleConfig = config.parse().expect("the sample configuration is valid");
        assert_eq!(config.token.expose_secret(), "t0ken");
        assert_eq!(config.zone_name, "example.com");
        assert_eq!(config.endpoint, None);
        assert_eq!(config.ttl, None);
    }

    #[test]
    fn field_names_are_those_of_the_configuration() {
        assert_eq!(
            config_field_names::<SampleConfig>(),
            ["token", "zone", "endpoint", "ttl"]
        );
        assert_describes_config::<SampleConfig>("sample", SAMPLE_FIELDS);
    }

    #[test]
    #[should_panic(expected = "must name the fields of its Config")]
    fn specs_in_another_order_are_rejected() {
        let fields = [
            SAMPLE_FIELDS[1],
            SAMPLE_FIELDS[0],
            SAMPLE_FIELDS[2],
            SAMPLE_FIELDS[3],
        ];
        assert_describes_config::<SampleConfig>("sample", &fields);
    }

    #[test]
    #[should_panic(expected = "accepts a configuration without `endpoint`")]
    fn optional_settings_marked_required_are_rejected() {
        let fields = [
            SAMPLE_FIELDS[0],
            SAMPLE_FIELDS[1],
            FieldSpec::required("endpoint", "Host name of the API"),
            SAMPLE_FIELDS[3],
        ];
        assert_describes_config::<SampleConfig>("sample", &fields);
    }

    #[test]
    #[should_panic(expected = "must accept its required settings")]
    fn required_settings_marked_optional_are_rejected() {
        let fields = [
            SAMPLE_FIELDS[0],
            FieldSpec::optional("zone", "Zone"),
            SAMPLE_FIELDS[2],
            SAMPLE_FIELDS[3],
        ];
        assert_describes_config::<SampleConfig>("sample", &fields);
    }

    #[test]
    #[should_panic(expected = "exactly when FIELDS does not mark it secret")]
    fn credentials_not_marked_secret_are_rejected() {
        let fields = [
            FieldSpec::required("token", "API token"),
            SAMPLE_FIELDS[1],
            SAMPLE_FIELDS[2],
            SAMPLE_FIELDS[3],
        ];
        assert_describes_config::<SampleConfig>("sample", &fields);
    }
}
