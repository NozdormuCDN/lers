use std::sync::Arc;

use lers_crypto::AcmeSigner;
use lers_proto::Account;
use url::Url;

use crate::sealed::Sealed;

/// State marker for [`AcmeClient`](crate::AcmeClient).
#[diagnostic::on_unimplemented(
    message = "`{Self}` 不是 `AcmeClient` 的状态 / `{Self}` is not an `AcmeClient` state",
    label = "这里需要 `Unregistered` 或 `AccountBound` / expected `Unregistered` or `AccountBound`",
    note = "状态只能由 `connect`、`register_account`、`restore_account` 转换得到，不能在 lers-core 之外实现 / states are produced by `connect`, `register_account` and `restore_account` and cannot be implemented outside lers-core"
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
