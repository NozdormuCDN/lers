use clap::Args;
use lers_core::{AccountBound, AcmeClient, RetryPolicy};
use lers_crypto::{AcmeSigner, PrivateKeyMaterial};
use lers_storage::{AccountId, AccountStore, FsStore, StoredAccount};

use crate::cli_error::CliError;
use crate::trust_args::TrustArgs;

/// Selects an account in the storage directory.
#[derive(Debug, Args)]
pub(crate) struct AccountArgs {
    /// Account name (its subdirectory under `accounts/` in the storage directory)
    #[arg(long, short = 'a', value_name = "NAME", default_value = "default")]
    pub(crate) account: AccountId,
}

impl AccountArgs {
    /// Loads the saved account.
    pub(crate) async fn load(&self, store: &FsStore) -> Result<StoredAccount, CliError> {
        store
            .load_account(&self.account)
            .await?
            .ok_or_else(|| CliError::AccountNotFound {
                account: self.account.clone(),
            })
    }

    /// Loads the account and restores its binding with the CA.
    pub(crate) async fn connect(
        &self,
        store: &FsStore,
        trust: &TrustArgs,
    ) -> Result<AcmeClient<AccountBound>, CliError> {
        let stored = self.load(store).await?;
        connect_stored(&stored, trust).await
    }
}

/// Connects to the CA with a saved account.
pub(crate) async fn connect_stored(
    stored: &StoredAccount,
    trust: &TrustArgs,
) -> Result<AcmeClient<AccountBound>, CliError> {
    let signer = AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_pem(&stored.private_key_pem)?)?;
    let client = AcmeClient::connect(
        trust.transport()?,
        &stored.directory,
        RetryPolicy::default(),
    )
    .await?;
    Ok(client
        .restore_account(signer, stored.account_url.clone())
        .await?)
}
