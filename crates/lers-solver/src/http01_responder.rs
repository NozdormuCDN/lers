use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use lers_proto::KeyAuthorization;

use crate::solver_error::SolverError;

/// HTTP-01 validation path prefix (RFC 8555 §8.3).
const WELL_KNOWN_PREFIX: &str = "/.well-known/acme-challenge/";

/// HTTP-01 response table that maps tokens to key authorizations for any HTTP server to query.
///
/// Clones share one table: hand one clone to [`Http01Solver`](crate::Http01Solver) and another
/// to the HTTP service.
#[derive(Clone, Debug, Default)]
pub struct Http01Responder {
    tokens: Arc<RwLock<HashMap<String, KeyAuthorization>>>,
}

impl Http01Responder {
    /// Creates an empty response table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the response body for a request path.
    ///
    /// Returns `None` if the path does not match or the token has not been set up.
    #[must_use]
    pub fn respond(&self, path: &str) -> Option<KeyAuthorization> {
        let token = path.strip_prefix(WELL_KNOWN_PREFIX)?;
        self.tokens.read().ok()?.get(token).cloned()
    }

    pub(crate) fn insert(
        &self,
        token: String,
        key_authorization: KeyAuthorization,
    ) -> Result<(), SolverError> {
        let mut tokens = self
            .tokens
            .write()
            .map_err(|_| SolverError::PoisonedTable)?;
        tokens.insert(token, key_authorization);
        Ok(())
    }

    pub(crate) fn remove(&self, token: &str) -> Result<(), SolverError> {
        let mut tokens = self
            .tokens
            .write()
            .map_err(|_| SolverError::PoisonedTable)?;
        tokens.remove(token);
        Ok(())
    }
}
