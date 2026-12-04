use lers_proto::{ProtoError, SubjectId};
use serde::Deserialize;

/// Certificate subject in the configuration file: a domain name, wildcard or IP address string.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct ConfigSubject(SubjectId);

impl ConfigSubject {
    /// The parsed identifier.
    pub(crate) fn get(&self) -> &SubjectId {
        &self.0
    }
}

impl TryFrom<String> for ConfigSubject {
    type Error = ProtoError;

    fn try_from(input: String) -> Result<Self, Self::Error> {
        input.parse().map(Self)
    }
}
