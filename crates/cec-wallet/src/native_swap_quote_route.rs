//! Read-only native quote lifecycle over the selected S07 custody.
use super::{
    AccountRoute, Credential, ExternalSwapAccounts, NativeNetwork, NativeWallet, Session, ViewToken,
};
use crate::{
    Id, WalletError,
    native_swap_quote::{
        CheckedSwapAgreement, CheckedSwapQuote, FixedSwapQuote, SwapQuote, SwapQuoteError,
        SwapQuotePolicy, check_installed_context, verify_discovered_quote, verify_quote,
    },
    native_swap_quote_source::{
        LocalSwapQuoteSource, SwapQuoteSelector, SwapQuoteSourceDisclosure, SwapQuoteSourceError,
    },
    protected_setup::current_read_lease,
};
use cec_swap_btc::bitcoin::PublicKey as BitcoinPublicKey;
use cec_swap_core::nam_terms::NativeContext;
use rand_core::{OsRng, RngCore};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REVIEW_LIFETIME: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum SwapQuoteReadError {
    #[error(transparent)]
    Native(#[from] WalletError),
    #[error(transparent)]
    Quote(#[from] SwapQuoteError),
    #[error(transparent)]
    Source(#[from] SwapQuoteSourceError),
    #[error("no independently installed local quote source")]
    SourceUnavailable,
    #[error("quote amounts are hidden")]
    AmountsHidden,
    #[error("quote review is expired, superseded or outside its original native scope")]
    InvalidReview,
}

type Result<T> = std::result::Result<T, SwapQuoteReadError>;

/// A trusted host can order quote-network admission and publication against
/// retirement of the workspace that explicitly approved the lookup.
pub trait SwapQuoteFindScope {
    fn admit<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T>;
}

struct NativeQuoteFind;

impl SwapQuoteFindScope for NativeQuoteFind {
    fn admit<T>(&self, run: impl FnOnce() -> Result<T>) -> Result<T> {
        run()
    }
}

/// Native session scope for one selected protected wallet/account and network
/// revision. It holds the protected account's read projection and local source.
pub struct NativeSwapQuoteContext {
    identity: Id,
    session: Session,
    selection: ViewToken,
    native: NativeContext,
    accounts: ExternalSwapAccounts,
    bitcoin_public_key: BitcoinPublicKey,
    source: Option<LocalSwapQuoteSource>,
    review_revision: u64,
}

/// Opaque renderer handle. Release its projection with the current scope.
pub struct SwapQuoteReview {
    stamp: ReviewStamp,
    quote: CheckedSwapQuote,
    discovered: bool,
}

#[cfg(feature = "pndr-local-network-candidate")]
impl SwapQuoteReview {
    pub(crate) fn valid_until(&self) -> u64 {
        self.quote.display.valid_until()
    }
}

/// One exact shown disclosure. Approving consumes it even on failure.
pub struct SwapQuoteFindReview {
    stamp: ReviewStamp,
    disclosure: SwapQuoteSourceDisclosure,
    policy: SwapQuotePolicy,
}

struct ReviewStamp {
    context: Id,
    revision: u64,
    wall: u64,
    monotonic: Instant,
}

fn unix_time() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| SwapQuoteReadError::InvalidReview)
}

impl NativeWallet {
    /// Authenticate the S07 custody read against the independently installed
    /// full native context. Its selected revision stays bound to CURRENT.
    pub fn open_swap_quote_context(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        native: &NativeContext,
        current: Credential<'_>,
    ) -> Result<NativeSwapQuoteContext> {
        check_installed_context(native, account.context())?;
        let selection = network.token()?;
        let (accounts, bitcoin_public_key) = self
            .read_external_swap_record(
                session,
                network,
                &selection,
                account,
                current,
                |revision, record| {
                    let bitcoin = record.signers()?.0.bitcoin_public_key()?;
                    Ok((record.accounts(revision)?, bitcoin))
                },
            )?
            .ok_or(WalletError::RecoveryGuarded)?;
        let mut identity = [0; 32];
        OsRng
            .try_fill_bytes(&mut identity)
            .map_err(|_| WalletError::Entropy)?;
        let context = NativeSwapQuoteContext {
            identity,
            session: session.clone(),
            selection,
            native: native.clone(),
            accounts,
            bitcoin_public_key,
            source: None,
            review_revision: 0,
        };
        context.with_current(self, network, account, || Ok(()))?;
        Ok(context)
    }
}

impl NativeSwapQuoteContext {
    fn with_current<T>(
        &self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        read: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        wallet.check_account_capability_scope()?;
        let _current = current_read_lease(&wallet.directory)?;
        let (source, owner) = network.external_swap_cached_binding(
            &self.selection,
            wallet,
            &self.session,
            account,
        )?;
        if (source, owner) != (self.accounts.source, self.accounts.owner) {
            return Err(SwapQuoteReadError::InvalidReview);
        }
        // The session and durable network revision stay held through this
        // publication. A separate selector or a Hide change revokes the cut.
        network.publish_activity(&self.selection, |hide| {
            if hide {
                return Err(SwapQuoteReadError::AmountsHidden);
            }
            read()
        })?
    }

    fn advance_review(&mut self) -> Result<()> {
        self.review_revision = self
            .review_revision
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        Ok(())
    }

    fn advance_and_stamp(&mut self) -> Result<ReviewStamp> {
        self.advance_review()?;
        Ok(ReviewStamp {
            context: self.identity,
            revision: self.review_revision,
            wall: unix_time()?,
            monotonic: Instant::now(),
        })
    }

    fn review_time(&self, stamp: &ReviewStamp) -> Result<u64> {
        let elapsed = stamp.monotonic.elapsed();
        let wall = unix_time()?;
        if stamp.context != self.identity
            || stamp.revision != self.review_revision
            || elapsed >= REVIEW_LIFETIME
            || wall < stamp.wall
        {
            return Err(SwapQuoteReadError::InvalidReview);
        }
        Ok(wall.max(stamp.wall.saturating_add(elapsed.as_secs())))
    }

    fn check_quote(&self, stamp: &ReviewStamp, quote: &SwapQuote) -> Result<()> {
        if self.review_time(stamp)? >= quote.valid_until() {
            return Err(SwapQuoteReadError::InvalidReview);
        }
        Ok(())
    }

    /// Publish the selected public custody identities through the same
    /// native presentation scope as the quote. Private keys stay in custody.
    pub fn publish_accounts<T>(
        &self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        publish: impl FnOnce(&ExternalSwapAccounts) -> T,
    ) -> Result<T> {
        self.with_current(wallet, network, account, || Ok(publish(&self.accounts)))
    }

    /// The trusted local host may use the selected S07 key to independently
    /// pin a Bitcoin agreement. Find requests carry a separate public selector.
    pub fn selected_bitcoin_public_key(
        &self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<BitcoinPublicKey> {
        self.with_current(wallet, network, account, || Ok(self.bitcoin_public_key))
    }

    /// Select or clear the independently installed, disposable local source.
    /// A source replacement invalidates every outstanding review in this scope.
    pub fn set_local_source(
        &mut self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        source: Option<LocalSwapQuoteSource>,
    ) -> Result<()> {
        self.advance_review()?;
        self.with_current(wallet, network, account, || {
            if let Some(source) = &source {
                source.check_current()?;
            }
            Ok(())
        })?;
        self.source = source;
        Ok(())
    }

    /// Verify imported offer material in the native process using the
    /// independently selected policy.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_direct(
        &mut self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        selector: &SwapQuoteSelector,
        policy: &SwapQuotePolicy,
        advertisement: &[u8],
        acceptance: Option<&[u8]>,
        cancellation: Option<&[u8]>,
    ) -> Result<SwapQuoteReview> {
        self.preview_direct_for_party(
            wallet,
            network,
            account,
            selector,
            policy,
            advertisement,
            acceptance,
            cancellation,
            false,
        )
    }

    /// Retain the local issuer's exact completed offer only. The resident owner
    /// independently checks the persisted agreement and local offer identity.
    #[cfg(feature = "pndr-local-network-candidate")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preview_own_direct(
        &mut self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        selector: &SwapQuoteSelector,
        policy: &SwapQuotePolicy,
        advertisement: &[u8],
        acceptance: &[u8],
    ) -> Result<SwapQuoteReview> {
        self.preview_direct_for_party(
            wallet,
            network,
            account,
            selector,
            policy,
            advertisement,
            Some(acceptance),
            None,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn preview_direct_for_party(
        &mut self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        selector: &SwapQuoteSelector,
        policy: &SwapQuotePolicy,
        advertisement: &[u8],
        acceptance: Option<&[u8]>,
        cancellation: Option<&[u8]>,
        own_listing: bool,
    ) -> Result<SwapQuoteReview> {
        let stamp = self.advance_and_stamp()?;
        let now = self.with_current(wallet, network, account, || {
            policy.check_scope(selector, &self.native, &self.accounts)?;
            self.review_time(&stamp)
        })?;
        let quote = verify_quote(
            advertisement,
            acceptance,
            cancellation,
            selector,
            policy,
            &self.accounts,
            now,
            own_listing,
        )?;
        self.with_current(wallet, network, account, || {
            self.check_quote(&stamp, &quote.display)
        })?;
        Ok(SwapQuoteReview {
            stamp,
            quote,
            discovered: false,
        })
    }

    /// Render the exact installed source and request disclosure before asking
    /// for consent. The callback only renders and must return promptly.
    pub fn prepare_find(
        &mut self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        selector: SwapQuoteSelector,
        policy: SwapQuotePolicy,
        show: impl FnOnce(&SwapQuoteSourceDisclosure),
    ) -> Result<SwapQuoteFindReview> {
        let stamp = self.advance_and_stamp()?;
        let disclosure = self.with_current(wallet, network, account, || {
            let source = self
                .source
                .as_ref()
                .ok_or(SwapQuoteReadError::SourceUnavailable)?;
            policy.check_scope(&selector, &self.native, &self.accounts)?;
            policy.check_find_time(self.review_time(&stamp)?)?;
            let disclosure = source.disclosure(&selector)?;
            show(&disclosure);
            Ok(disclosure)
        })?;
        Ok(SwapQuoteFindReview {
            stamp,
            disclosure,
            policy,
        })
    }

    /// The trusted host calls this only after deliberate consent for the exact
    /// disclosure. An approved lookup writes one bounded loopback request.
    pub fn approve_find(
        &self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: SwapQuoteFindReview,
    ) -> Result<Option<SwapQuoteReview>> {
        self.approve_find_scoped(wallet, network, account, review, &NativeQuoteFind)
    }

    /// Admit each bounded stage under the host scope before acquiring native
    /// locks. Neither guard is kept while waiting for proof or the reply.
    pub fn approve_find_scoped(
        &self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: SwapQuoteFindReview,
        scope: &impl SwapQuoteFindScope,
    ) -> Result<Option<SwapQuoteReview>> {
        let SwapQuoteFindReview {
            stamp,
            disclosure,
            policy,
        } = review;
        let selector = &disclosure.selector;
        let source = self
            .source
            .as_ref()
            .ok_or(SwapQuoteReadError::SourceUnavailable)?;
        let challenge = scope.admit(|| {
            self.with_current(wallet, network, account, || {
                if source.binding() != disclosure.enrollment {
                    return Err(SwapQuoteReadError::InvalidReview);
                }
                policy.check_scope(selector, &self.native, &self.accounts)?;
                policy.check_find_time(self.review_time(&stamp)?)?;
                Ok(source.begin(selector)?)
            })
        })?;
        // The preface only sends a challenge. Wait for the pinned peer's
        // proof without blocking Lock or changes to CURRENT or selection.
        let authenticated = challenge.authenticate()?;
        let pending = scope.admit(|| {
            self.with_current(wallet, network, account, || {
                policy.check_find_time(self.review_time(&stamp)?)?;
                Ok(authenticated.send()?)
            })
        })?;
        // Release the lifecycle guards before waiting for the signed reply.
        let response = pending.read()?;
        let now = self.review_time(&stamp)?;
        let quote = response
            .map(|(acceptance, expiry)| {
                let mut quote =
                    verify_discovered_quote(acceptance, selector, &policy, &self.accounts, now)?;
                quote.display.bind_local_source(&disclosure, expiry)?;
                Ok::<_, SwapQuoteError>(quote)
            })
            .transpose()?;
        scope.admit(|| {
            self.with_current(wallet, network, account, || {
                source.check_current()?;
                policy.check_find_time(self.review_time(&stamp)?)?;
                if let Some(quote) = &quote {
                    self.check_quote(&stamp, &quote.display)?;
                }
                Ok(quote.map(|quote| SwapQuoteReview {
                    stamp,
                    quote,
                    discovered: true,
                }))
            })
        })
    }

    /// Release current visible quote DATA to the trusted host's renderer.
    /// The callback must not reenter native authority or mutate selection.
    pub fn publish_preview<T>(
        &self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: &SwapQuoteReview,
        show: impl FnOnce(&SwapQuote) -> T,
    ) -> Result<T> {
        self.with_current(wallet, network, account, || {
            self.check_quote(&review.stamp, &review.quote.display)?;
            if review.discovered {
                self.source
                    .as_ref()
                    .ok_or(SwapQuoteReadError::SourceUnavailable)?
                    .check_current()?;
            }
            Ok(show(&review.quote.display))
        })
    }

    /// Recheck the current native scope and source before an exact financial
    /// review can consume the independently checked S08 agreement.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn with_fixed_agreement<T>(
        &self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: &SwapQuoteReview,
        check: impl FnOnce(&FixedSwapQuote, &CheckedSwapAgreement) -> Result<T>,
    ) -> Result<T> {
        self.publish_preview(wallet, network, account, review, |quote| {
            let (SwapQuote::Fixed(quote), Some(agreement)) = (quote, &review.quote.agreement)
            else {
                return Err(SwapQuoteReadError::InvalidReview);
            };
            check(quote, agreement)
        })?
    }

    /// Cancel the current read review by advancing its revision.
    pub fn cancel_review(
        &mut self,
        wallet: &NativeWallet,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<()> {
        self.with_current(wallet, network, account, || Ok(()))?;
        self.advance_review()
    }
}
