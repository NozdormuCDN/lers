use std::fs;
use std::path::Path;

use clap::Args;
use lers_core::{AccountBound, AcmeClient, NewAccountOptions, RetryPolicy, Unregistered};
use lers_crypto::{AcmeSigner, KeyAlgorithm, PrivateKeyMaterial};
use lers_proto::base64url;
use lers_storage::{AccountId, AccountStore, FsStore, StoredAccount};
use secrecy::SecretSlice;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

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
    let signer = account_signer(stored)?;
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

/// Returns the signer of a saved account.
pub(crate) fn account_signer(stored: &StoredAccount) -> Result<AcmeSigner, CliError> {
    Ok(AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_pem(
        &stored.private_key_pem,
    )?)?)
}

/// Registers an account with a new `key_algorithm` key at the CA behind `client`, whose
/// directory is `directory`, saves it under `id` and returns the client bound to it.
pub(crate) async fn register_account(
    client: &AcmeClient<Unregistered>,
    directory: &Url,
    store: &FsStore,
    id: &AccountId,
    key_algorithm: KeyAlgorithm,
    options: &NewAccountOptions,
) -> Result<AcmeClient<AccountBound>, CliError> {
    let key = PrivateKeyMaterial::generate(key_algorithm)?;
    let private_key_pem = key.to_pkcs8_pem();
    let client = client
        .register_account(AcmeSigner::new(key)?, options)
        .await?;
    let account = StoredAccount {
        directory: directory.clone(),
        account_url: client.account_url().clone(),
        contact: options.contact.clone(),
        private_key_pem,
        pending_private_key_pem: None,
        created_at: OffsetDateTime::now_utc(),
    };
    store.save_account(id, &account).await?;
    Ok(client)
}

/// Reads an EAB HMAC key file; neither the file content nor the decoded key is left behind in
/// memory as plaintext.
pub(crate) fn read_hmac_key(path: &Path) -> Result<SecretSlice<u8>, CliError> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(|source| CliError::ReadFile {
            path: path.to_owned(),
            source,
        })?,
    );
    let key = base64url::decode(text.trim()).map_err(|source| CliError::InvalidEabKey {
        path: path.to_owned(),
        source,
    })?;
    Ok(SecretSlice::from(key))
}
