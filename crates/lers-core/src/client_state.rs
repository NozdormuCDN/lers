use std::sync::Arc;

use lers_crypto::AcmeSigner;
use lers_proto::Account;
use url::Url;

use crate::sealed::Sealed;

/// State marker for [`AcmeClient`](crate::AcmeClient).
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not an `AcmeClient` state",
    label = "expected `Unregistered` or `AccountBound`",
    note = "`connect`, `register_account` and `restore_account` produce the states, which cannot be implemented outside lers-core"
)]
pub trait ClientState: Sealed {}

/// No account is bound yet.
///
/// Allows only reading the directory and registering or restoring an account.
#[derive(Clone, Copy, Debug)]
pub struct Unregistered {
    _private: (),
}

impl Unregistered {
    pub(crate) const fn new() -> Self {
        Self { _private: () }
    }
}

impl Sealed for Unregistered {}
impl ClientState for Unregistered {}

/// An account is bound.
///
/// Allows placing orders, revoking certificates, querying ARI and deactivating the account.
#[derive(Clone, Debug)]
pub struct AccountBound {
    pub(crate) signer: Arc<AcmeSigner>,
    pub(crate) account_url: Url,
    pub(crate) account: Account,
}

impl Sealed for AccountBound {}
impl ClientState for AccountBound {}
