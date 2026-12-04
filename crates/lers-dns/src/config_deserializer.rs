use std::collections::btree_map;
use std::iter::Enumerate;
use std::slice;

use serde::de::value::{BorrowedStrDeserializer, MapAccessDeserializer};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::config_error::ConfigError;
use crate::provider_config::{ConfigValue, Table};

/// Deserializer that reads a provider's `Config` type straight from a
/// [`ProviderConfig`](crate::ProviderConfig).
///
/// Strings are lent to the visitor, so the only copy of a credential is the one that the `Config`
/// type keeps. Errors carry the path of the setting they concern.
#[derive(Clone, Copy)]
pub(crate) enum ConfigDeserializer<'de> {
    /// The root table.
    Table(&'de Table),
    /// A value below the root.
    Value(&'de ConfigValue),
}

impl<'de> Deserializer<'de> for ConfigDeserializer<'de> {
    type Error = ConfigError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigError> {
        match self {
            Self::Table(table) | Self::Value(ConfigValue::Table(table)) => {
                visit_table(table, visitor)
            }
            Self::Value(ConfigValue::String(value)) => visitor.visit_borrowed_str(value.as_str()),
            Self::Value(ConfigValue::Integer(value)) => visitor.visit_i64(*value),
            Self::Value(ConfigValue::Float(value)) => visitor.visit_f64(*value),
            Self::Value(ConfigValue::Boolean(value)) => visitor.visit_bool(*value),
            Self::Value(ConfigValue::Array(values)) => visit_array(values, visitor),
        }
    }

    // Configuration formats have no null: a value that is present is `Some`, and serde treats a
    // missing `Option` field as `None`.
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigError> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, ConfigError> {
        visitor.visit_newtype_struct(self)
    }

    // A unit variant is a string; any other variant is a table whose only key is the variant.
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, ConfigError> {
        match self {
            Self::Value(ConfigValue::String(variant)) => {
                visitor.visit_enum(BorrowedStrDeserializer::new(variant.as_str()))
            }
            Self::Table(table) | Self::Value(ConfigValue::Table(table)) if table.len() == 1 => {
                visitor.visit_enum(MapAccessDeserializer::new(TableAccess::new(table)))
            }
            _ => self.deserialize_any(visitor),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigError> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit
        unit_struct seq tuple tuple_struct map struct identifier
    }
}

/// Lets `visitor` read `table`, and rejects entries it leaves unread.
fn visit_table<'de, V: Visitor<'de>>(
    table: &'de Table,
    visitor: V,
) -> Result<V::Value, ConfigError> {
    let mut access = TableAccess::new(table);
    let value = visitor.visit_map(&mut access)?;
    match access.entries.len() {
        0 => Ok(value),
        unread => Err(de::Error::invalid_length(
            table.len(),
            &format!("{} entries", table.len() - unread).as_str(),
        )),
    }
}

/// Lets `visitor` read `values`, and rejects elements it leaves unread.
fn visit_array<'de, V: Visitor<'de>>(
    values: &'de [ConfigValue],
    visitor: V,
) -> Result<V::Value, ConfigError> {
    let mut access = ArrayAccess {
        values: values.iter().enumerate(),
    };
    let value = visitor.visit_seq(&mut access)?;
    match access.values.len() {
        0 => Ok(value),
        unread => Err(de::Error::invalid_length(
            values.len(),
            &format!("{} elements", values.len() - unread).as_str(),
        )),
    }
}

/// Entries of a table, read in key order.
struct TableAccess<'de> {
    entries: btree_map::Iter<'de, String, ConfigValue>,
    /// Entry whose key was read last.
    current: Option<(&'de str, &'de ConfigValue)>,
}

impl<'de> TableAccess<'de> {
    fn new(table: &'de Table) -> Self {
        Self {
            entries: table.iter(),
            current: None,
        }
    }
}

impl<'de> MapAccess<'de> for TableAccess<'de> {
    type Error = ConfigError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, ConfigError> {
        let Some((key, value)) = self.entries.next() else {
            return Ok(None);
        };
        self.current = Some((key.as_str(), value));
        seed.deserialize(BorrowedStrDeserializer::new(key.as_str()))
            .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, ConfigError> {
        let Some((key, value)) = self.current.take() else {
            return Err(de::Error::custom("a value was read before its key"));
        };
        seed.deserialize(ConfigDeserializer::Value(value))
            .map_err(|error| error.under_key(key))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len())
    }
}

/// Elements of an array, read in order.
struct ArrayAccess<'de> {
    values: Enumerate<slice::Iter<'de, ConfigValue>>,
}

impl<'de> SeqAccess<'de> for ArrayAccess<'de> {
    type Error = ConfigError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, ConfigError> {
        let Some((index, value)) = self.values.next() else {
            return Ok(None);
        };
        seed.deserialize(ConfigDeserializer::Value(value))
            .map(Some)
            .map_err(|error| error.under_index(index))
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.values.len())
    }
}
