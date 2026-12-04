use std::io::Write;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use lers_core::{AcmeClient, ExternalAccountKey, NewAccountOptions, RetryPolicy, TermsOfService};
use lers_crypto::KeyAlgorithm;
use lers_storage::AccountStore;

use crate::account_args::{self, AccountArgs};
use crate::ca_directory::CaDirectory;
use crate::cli_error::CliError;
use crate::contact::Contact;
use crate::key_type::KeyType;
use crate::report;
use crate::storage_args::StorageArgs;
use crate::trust_args::TrustArgs;

/// Account subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum AccountCommand {
    /// Register a new account
    ///
    /// The account key is saved to the storage directory with mode 0600.
    Register(RegisterArgs),
    /// Query the account status from the CA
    Info(InfoArgs),
    /// Roll over the account key (RFC 8555 §7.3.5)
    KeyRollover(KeyRolloverArgs),
    /// Deactivate the account permanently
    ///
    /// A deactivated account can no longer place orders. This cannot be undone.
    Deactivate(DeactivateArgs),
}

/// `lers account register`.
#[derive(Debug, Args)]
pub(crate) struct RegisterArgs {
    #[command(flatten)]
    account: AccountArgs,
    /// ACME directory: `letsencrypt`, `letsencrypt-staging`, `pebble` or an https URL
    #[arg(
        long,
        short = 's',
        value_name = "DIRECTORY",
        default_value = "letsencrypt"
    )]
    server: CaDirectory,
    /// Contact email; may be repeated
    #[arg(long = "email", short = 'm', value_name = "EMAIL")]
    contacts: Vec<Contact>,
    /// Agree to the CA's terms of service
    #[arg(long)]
    accept_tos: bool,
    /// Account key algorithm
    #[arg(long, value_enum, value_name = "ALGORITHM", default_value_t = KeyType::ACCOUNT_DEFAULT)]
    key_type: KeyType,
    /// Key ID for External Account Binding (EAB)
    #[arg(long, value_name = "KID", requires = "eab_hmac_key_file")]
    eab_kid: Option<String>,
    /// File containing the base64url EAB HMAC key
    ///
    /// The key is read from a file rather than passed as an argument, so it never shows up in the
    /// process list.
    #[arg(long, value_name = "FILE", requires = "eab_kid")]
    eab_hmac_key_file: Option<PathBuf>,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
}

/// `lers account info`.
#[derive(Debug, Args)]
pub(crate) struct InfoArgs {
    #[command(flatten)]
    account: AccountArgs,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
}

/// `lers account key-rollover`.
#[derive(Debug, Args)]
pub(crate) struct KeyRolloverArgs {
    #[command(flatten)]
    account: AccountArgs,
    /// Algorithm of the new account key
    #[arg(long, value_enum, value_name = "ALGORITHM", default_value_t = KeyType::ACCOUNT_DEFAULT)]
    key_type: KeyType,
    #[command(flatten)]
    storage: StorageArgs,
}

/// `lers account deactivate`.
#[derive(Debug, Args)]
pub(crate) struct DeactivateArgs {
    #[command(flatten)]
    account: AccountArgs,
    /// Confirm the deactivation
    #[arg(long)]
    yes: bool,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
}

impl AccountCommand {
    /// Runs the subcommand.
    pub(crate) async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        match self {
            Self::Register(args) => args.run(out).await,
            Self::Info(args) => args.run(out).await,
            Self::KeyRollover(args) => args.run(out).await,
            Self::Deactivate(args) => args.run(out).await,
        }
    }
}

impl RegisterArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let store = self.storage.store();
        let id = &self.account.account;
        if store.load_account(id).await?.is_some() {
            return Err(CliError::AccountExists {
                account: id.clone(),
            });
        }
        let external_account = match (self.eab_kid, self.eab_hmac_key_file.as_deref()) {
            (Some(key_id), Some(path)) => Some(ExternalAccountKey {
                key_id,
                hmac_key: account_args::read_hmac_key(path)?,
            }),
            _ => None,
        };
        let client = AcmeClient::connect(
            self.trust.transport()?,
            self.server.url(),
            RetryPolicy::default(),
        )
        .await?;
        if let Some(terms) = &client.directory().meta.terms_of_service
            && !self.accept_tos
        {
            return Err(CliError::TermsNotAccepted {
                terms: terms.clone(),
            });
        }
        let options = NewAccountOptions {
            contact: self
                .contacts
                .iter()
                .map(|contact| contact.url().clone())
                .collect(),
            terms_of_service: if self.accept_tos {
                TermsOfService::Agreed
            } else {
                TermsOfService::NotAgreed
            },
            external_account,
        };
        let client = account_args::register_account(
            &client,
            self.server.url(),
            &store,
            id,
            self.key_type.into(),
            &options,
        )
        .await?;
        writeln!(out, "Account `{id}` registered: {}", client.account_url())?;
        writeln!(
            out,
            "Account data saved to {}",
            store.account_path(id).display()
        )?;
        Ok(())
    }
}

impl InfoArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let store = self.storage.store();
        let stored = self.account.load(&store).await?;
        let client = account_args::connect_stored(&stored, &self.trust).await?;
        let account = client.account();
        let signer = client.signer();
        writeln!(out, "Account       {}", self.account.account)?;
        writeln!(out, "URL           {}", client.account_url())?;
        writeln!(
            out,
            "Status        {}",
            report::account_status(account.status)
        )?;
        writeln!(out, "Contact       {}", report::join(&account.contact))?;
        writeln!(out, "CA directory  {}", stored.directory)?;
        writeln!(out, "Created       {}", report::rfc3339(stored.created_at))?;
        writeln!(
            out,
            "Account key   {} (JWK thumbprint {})",
            signer.algorithm(),
            signer.thumbprint().as_str()
        )?;
        Ok(())
    }
}

impl KeyRolloverArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let store = self.storage.store();
        let stored = self.account.load(&store).await?;
        writeln!(
            out,
            "Would replace the key of account `{}` ({}) with a new {} key",
            self.account.account,
            stored.account_url,
            KeyAlgorithm::from(self.key_type)
        )?;
        Err(CliError::NotYetImplemented {
            feature: "account key rollover",
            workaround: None,
        })
    }
}

impl DeactivateArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        if !self.yes {
            return Err(CliError::ConfirmationRequired {
                action: "deactivating the account",
            });
        }
        let store = self.storage.store();
        let client = self.account.connect(&store, &self.trust).await?;
        let account = client.deactivate_account().await?;
        writeln!(
            out,
            "Account `{}` deactivated (status: {})",
            self.account.account,
            report::account_status(account.status)
        )?;
        Ok(())
    }
}
