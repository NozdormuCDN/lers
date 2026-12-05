use std::io::Write;
use std::path::PathBuf;

use clap::{ArgGroup, Args, Subcommand};
use lers_core::{AcmeClient, ExternalAccountKey, NewAccountOptions, RetryPolicy, TermsOfService};
use lers_crypto::{AcmeSigner, PrivateKeyMaterial};
use lers_storage::AccountStore;
use url::Url;

use crate::account_args::{self, AccountArgs};
use crate::ca_directory::CaDirectory;
use crate::cli_error::CliError;
use crate::contact::Contact;
use crate::key_type::AccountKeyType;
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
    /// Replace the account's contact emails (RFC 8555 §7.3.2)
    ///
    /// For an account of `lers daemon`, change the tenant's `contact` in the configuration
    /// instead: when the daemon connects the account, it gives the account that contact.
    Update(UpdateArgs),
    /// Replace the account key with a new one (RFC 8555 §7.3.5)
    ///
    /// The new key is saved before the CA is asked to switch, so it survives a lost answer: the
    /// next command that uses the account keeps whichever key the CA accepts. A running `lers
    /// daemon` switches to the new key in its next round.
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
    #[arg(long, value_enum, value_name = "ALGORITHM", default_value_t = AccountKeyType::DEFAULT)]
    key_type: AccountKeyType,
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

/// `lers account update`.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("contact").args(["contacts", "no_email"]).required(true))]
pub(crate) struct UpdateArgs {
    #[command(flatten)]
    account: AccountArgs,
    /// Contact email, replacing the current ones; may be repeated
    #[arg(long = "email", short = 'm', value_name = "EMAIL")]
    contacts: Vec<Contact>,
    /// Remove every contact email
    #[arg(long)]
    no_email: bool,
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
    #[arg(long, value_enum, value_name = "ALGORITHM", default_value_t = AccountKeyType::DEFAULT)]
    key_type: AccountKeyType,
    #[command(flatten)]
    storage: StorageArgs,
    #[command(flatten)]
    trust: TrustArgs,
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
            Self::Update(args) => args.run(out).await,
            Self::KeyRollover(args) => args.run(out).await,
            Self::Deactivate(args) => args.run(out).await,
        }
    }
}

impl RegisterArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let (store, _lock) = self.storage.lock().await?;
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
        let (store, _lock) = self.storage.lock().await?;
        let stored = self.account.load(&store).await?;
        let (stored, client) =
            account_args::connect_stored(&store, &self.account.account, stored, &self.trust)
                .await?;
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

impl UpdateArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let (store, _lock) = self.storage.lock().await?;
        let id = &self.account.account;
        let stored = self.account.load(&store).await?;
        let (mut stored, mut client) =
            account_args::connect_stored(&store, id, stored, &self.trust).await?;
        let contact: Vec<Url> = self
            .contacts
            .iter()
            .map(|contact| contact.url().clone())
            .collect();
        let account = client.update_contact(&contact).await?;
        writeln!(out, "Account `{id}` updated")?;
        writeln!(out, "Contact       {}", report::join(&account.contact))?;
        stored.contact = contact;
        store.save_account(id, &stored).await?;
        Ok(())
    }
}

impl KeyRolloverArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        let (store, _lock) = self.storage.lock().await?;
        let id = &self.account.account;
        let stored = self.account.load(&store).await?;
        let ca = AcmeClient::connect(
            self.trust.transport()?,
            &stored.directory,
            RetryPolicy::default(),
        )
        .await?;
        let (mut stored, client) = account_args::restore_account(&ca, &store, id, stored).await?;
        let key = PrivateKeyMaterial::generate(self.key_type.into())?;
        let key_pem = key.to_pkcs8_pem();
        let signer = AcmeSigner::new(key)?;
        let thumbprint = signer.thumbprint().clone();
        // Saved first, so that a lost answer cannot lose the key the CA may have switched to.
        stored.pending_private_key_pem = Some(key_pem.clone());
        store.save_account(id, &stored).await?;
        let client = match client.rollover_key(signer).await {
            Ok(client) => {
                stored.private_key_pem = key_pem;
                stored.pending_private_key_pem = None;
                store.save_account(id, &stored).await?;
                client
            }
            Err(error) => {
                // The CA may have switched keys even though its answer did not arrive.
                let (_, client) = account_args::restore_account(&ca, &store, id, stored).await?;
                if *client.signer().thumbprint() != thumbprint {
                    return Err(error.into());
                }
                client
            }
        };
        writeln!(
            out,
            "Account `{id}` now uses a new {} key (JWK thumbprint {})",
            client.signer().algorithm(),
            thumbprint.as_str()
        )?;
        writeln!(
            out,
            "Account data saved to {}",
            store.account_path(id).display()
        )?;
        Ok(())
    }
}

impl DeactivateArgs {
    async fn run(self, out: &mut impl Write) -> Result<(), CliError> {
        if !self.yes {
            return Err(CliError::ConfirmationRequired {
                action: "deactivating the account",
            });
        }
        let (store, _lock) = self.storage.lock().await?;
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
