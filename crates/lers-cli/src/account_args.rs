use std::fs;
use std::path::Path;

use clap::Args;
use lers_core::{AccountBound, AcmeClient, NewAccountOptions, RetryPolicy, Unregistered};
use lers_crypto::{AcmeSigner, KeyAlgorithm, PrivateKeyMaterial};
use lers_proto::base64url;
use lers_storage::{AccountId, AccountStore, FsStore, StoredAccount};
use secrecy::{SecretSlice, SecretString};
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
        let (_, client) = connect_stored(store, &self.account, stored, trust).await?;
        Ok(client)
    }
}

/// Connects to the CA of the saved account `id` and restores the account, as
/// [`restore_account`] does.
pub(crate) async fn connect_stored(
    store: &FsStore,
    id: &AccountId,
    stored: StoredAccount,
    trust: &TrustArgs,
) -> Result<(StoredAccount, AcmeClient<AccountBound>), CliError> {
    let client = AcmeClient::connect(
        trust.transport()?,
        &stored.directory,
        RetryPolicy::default(),
    )
    .await?;
    restore_account(&client, store, id, stored).await
}

/// Restores the saved account `id` at the CA behind `client`. Returns the account as saved
/// afterwards and the client bound to it.
///
/// After an interrupted key rollover, the saved account has a pending key besides its current
/// one. The CA knows the account by exactly one key, so the key that restores the account is
/// saved alone. When neither key does, both stay saved for the next attempt.
pub(crate) async fn restore_account(
    client: &AcmeClient<Unregistered>,
    store: &FsStore,
    id: &AccountId,
    mut stored: StoredAccount,
) -> Result<(StoredAccount, AcmeClient<AccountBound>), CliError> {
    let url = stored.account_url.clone();
    let Some(pending) = stored.pending_private_key_pem.take() else {
        let bound = client
            .restore_account(account_signer(&stored.private_key_pem)?, url)
            .await?;
        return Ok((stored, bound));
    };
    let restored = client
        .restore_account(account_signer(&pending)?, url.clone())
        .await;
    let bound = if let Ok(bound) = restored {
        tracing::info!(account = %id, "an unfinished key rollover took effect; keeping the new key");
        stored.private_key_pem = pending;
        bound
    } else {
        let bound = client
            .restore_account(account_signer(&stored.private_key_pem)?, url)
            .await
            .map_err(|source| CliError::KeyRolloverUnresolved {
                account: id.clone(),
                source: Box::new(source),
            })?;
        tracing::info!(
            account = %id,
            "an unfinished key rollover did not take effect; keeping the old key"
        );
        bound
    };
    store.save_account(id, &stored).await?;
    Ok((stored, bound))
}

/// Returns the signer of a saved account key.
pub(crate) fn account_signer(private_key_pem: &SecretString) -> Result<AcmeSigner, CliError> {
    Ok(AcmeSigner::new(PrivateKeyMaterial::from_pkcs8_pem(
        private_key_pem,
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
