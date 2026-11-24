//! S15 ordinary Linux consumer. The launcher supplies isolated copies at the
//! exact previously selected S13 paths and leaves its stopped original alone.
#[path = "home_assets_fixture/app.rs"]
mod app;
#[path = "home_assets_fixture/export.rs"]
mod export;

use super::*;
use cec_wallet::{
    native_balances::BalanceFreshness,
    native_network::{
        CapabilityRole, NativeActivityWindow, NativeLogicalActivityStatus, SendPrecondition,
        local_apps::{AppPermissions, LocalAppGrant},
        presentation::{
            ActivityPresentation, AssetActivityObservation, BalanceRead, BalanceReader, Home,
            PresentationOwner, PresentationToken, ReadUnavailable, ReceivePrecondition,
            RecentActivity, RecentActivityFreshness, RecentActivitySource, WalletsAssets,
        },
    },
    native_privacy_display::{AssetDisplayKind, DisplayValue},
    ordinary_balances::OrdinaryBalanceCut,
    pndr_api::{ActivityDirection, FinancialState},
    protected_setup::ProtectedSetup,
    runtime_client::RuntimeClient,
};
use ed25519_dalek::Signer;
use std::os::unix::fs::MetadataExt;

const UNRESOLVED: Id = [0xa5; 32];
const SELECTED: Id = [0x33; 32];
const ALTERNATE: Id = [0x37; 32];
const RETAINED_HEIGHT: u64 = 61;
// S13's owner accounting retained the original 70 CEC, the 499 change,
// and both genesis token holdings through the independently signed Sync.
const HELD: [(Id, u128); 3] = [(NATIVE, 569), ([1; 32], 700), ([2; 32], 900)];

fn evidence() -> PathBuf {
    PathBuf::from(std::env::var_os("CEC_S15_HOME_ASSETS_EVIDENCE").unwrap())
}

pub(super) fn check_disposable_root() {
    let evidence = evidence();
    assert_eq!(evidence.canonicalize().unwrap(), evidence);
    let copy = evidence.join("custody-copy");
    assert_eq!(copy.canonicalize().unwrap(), copy);
    assert_ne!(copy, root());
    let clone = fs::metadata(copy).unwrap();
    let mounted = fs::metadata(root()).unwrap();
    assert_eq!((clone.dev(), clone.ino()), (mounted.dev(), mounted.ino()));
}

fn saved_run(name: &str) -> Value {
    serde_json::from_slice(&fs::read(evidence().join(format!("{name}.json"))).unwrap()).unwrap()
}

fn read(path: &str) -> Value {
    serde_json::from_slice(&fs::read(root().join(path)).unwrap()).unwrap()
}

fn signed_replay(env: &SetupEnvironment<'_>) -> VerifiedReplay {
    let pin = read("native/independent-pin-59.json");
    let replay = VerifiedReplay::replay_until(
        &env.genesis,
        env.history_helper,
        env.engine_genesis,
        env.history_blocks,
        RETAINED_HEIGHT + 1,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap();
    let anchor = &replay.blocks()[58];
    assert_eq!(anchor.height, pin["header_height"].as_u64().unwrap());
    assert_eq!(
        hex::encode(anchor.block_hash),
        pin["header_hash"].as_str().unwrap()
    );
    assert_eq!(replay.ledger().committed_payments().len(), 1);
    replay
}

fn checked_originals(owner: &Owner, client: &Arc<RuntimeClient>) -> Value {
    let expected = read("review-resume-01/s13-separate-approval.json");
    let old = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            expected["old_original"].as_str().unwrap(),
        )
        .unwrap();
    let new = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            expected["new_original"].as_str().unwrap(),
        )
        .unwrap();
    let receipt = old.recorded_response_with_client(client).unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&receipt).unwrap(),
        read("direct-cold-passive.json")["historical_receipt"]
    );
    assert_eq!(
        new.request_sha256_hex(),
        expected["new_request_sha256"].as_str().unwrap()
    );
    assert!(new.recorded_response_with_client(client).unwrap().is_none());
    json!({
        "confirmed": [old.local_request_id(), old.request_sha256_hex()],
        "approved_undispatched": [new.local_request_id(), new.request_sha256_hex()],
        "old_delivery_receipt_retained": true,
    })
}

fn checked_draft(owner: &Owner) -> Value {
    let expected = read("review-resume-01/s13-resumed-exact-edited-draft.json");
    let draft = owner
        .network
        .working_draft(&owner.network.token().unwrap(), &owner.account)
        .unwrap()
        .unwrap();
    assert_eq!(json!(draft.id), expected["id"]);
    assert_eq!(json!(draft.revision), expected["revision"]);
    assert_eq!(json!(draft.parent), expected["parent"]);
    assert_eq!(json!(draft.selected_fee), expected["retained_fee_atoms"]);
    expected
}

fn add_disposable_grant(owner: &Owner) {
    let key = SigningKey::from_bytes(&random());
    let preview = owner
        .network
        .preview_local_app_enrollment(
            &owner.wallet,
            &owner.session,
            &owner.account,
            key.verifying_key().to_bytes(),
            "Disposable S15 grant",
            AppPermissions {
                ready: true,
                read_own_draft: false,
                create_draft: false,
            },
        )
        .unwrap();
    let proof = key.sign(&preview.enrollment_challenge().unwrap());
    let approval = owner
        .wallet
        .authorize_sensitive(
            &owner.session,
            preview.authorization_preview(),
            credential(),
        )
        .unwrap();
    owner
        .network
        .apply_local_app_grant(
            &owner.wallet,
            &owner.session,
            &owner.account,
            preview,
            &approval,
            Some(proof.to_bytes()),
        )
        .unwrap();
}

fn grants(
    network: &NativeNetwork,
    wallet: &NativeWallet,
    session: &Session,
    account: &AccountRoute,
) -> Vec<LocalAppGrant> {
    network.local_app_grants(wallet, session, account).unwrap()
}

fn open_methods(
    env: &SetupEnvironment<'_>,
) -> (NativeWallet, Session, NativeNetwork, AccountRoute) {
    let selected = read("owner-q.json");
    let vault: Id = serde_json::from_value(selected["vault"].clone()).unwrap();
    let context = AccountContext::from_setup(env);
    let binding = AccountBinding {
        backend: serde_json::from_value(selected["backend"].clone()).unwrap(),
        context,
    };
    let directory = root().join("custody/q");
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let mut network = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(context),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    (wallet, session, network, account)
}

fn expected_cut() -> OrdinaryBalanceCut {
    serde_json::from_value(
        read("review-resume-01/s13-resumed-owner-sync.json")["current_private_cut"].clone(),
    )
    .unwrap()
}

fn select(pages: &mut PresentationOwner, owner: &Owner) -> PresentationToken {
    pages
        .select(
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            Some(NATIVE),
        )
        .unwrap()
}

fn home(
    pages: &PresentationOwner,
    token: &PresentationToken,
    owner: &Owner,
    activity: Option<ActivityPresentation<'_>>,
) -> cec_wallet::Result<Home> {
    pages.publish_home(
        token,
        &owner.network,
        &owner.wallet,
        &owner.session,
        &owner.account,
        activity,
        |home| home,
    )
}

fn assets(
    pages: &PresentationOwner,
    token: &PresentationToken,
    owner: &Owner,
) -> cec_wallet::Result<WalletsAssets> {
    pages.publish_wallets_assets(
        token,
        &owner.network,
        &owner.wallet,
        &owner.session,
        &owner.account,
        |assets| assets,
    )
}

fn unacquired(pages: &PresentationOwner, token: &PresentationToken, owner: &Owner) {
    assert!(matches!(
        home(pages, token, owner, None).unwrap().balances,
        BalanceRead::Unavailable {
            reason: ReadUnavailable::OwnerReadRequired
        }
    ));
    assert!(assets(pages, token, owner).unwrap().assets.is_none());
}

fn assert_positive(home: &Home, assets: &WalletsAssets, hide: bool, cut: &OrdinaryBalanceCut) {
    assert_eq!(home.context, assets.context);
    assert_eq!(home.context.role, CapabilityRole::SelectedOwner);
    assert_eq!(home.context.hide_amounts, hide);
    assert_eq!(home.context.network_choice, hex::encode(SELECTED));
    assert_eq!(home.context.network, hex::encode(cut.network));
    assert_eq!(home.context.configuration, hex::encode(cut.config));
    assert_eq!(home.context.profile, hex::encode(cut.profile));
    assert_eq!(home.context.genesis, hex::encode(cut.genesis));
    assert_eq!(
        home.payments.send,
        SendPrecondition::CurrentPlanAndExactReviewRequired
    );
    assert_eq!(
        home.payments.receive,
        ReceivePrecondition::AuthenticatedReceivingDetailsRequired
    );
    assert!(home.optional_next_action.is_none());

    let BalanceRead::LastVerifiedAtCut {
        evidence,
        available,
    } = &home.balances
    else {
        panic!("authenticated Home balance absent");
    };
    assert_eq!(evidence.reader, BalanceReader::StoppedOwner);
    assert_eq!(evidence.freshness, BalanceFreshness::LastVerifiedAtCut);
    assert!(!evidence.current_at_publication);
    assert_eq!(assets.balance_evidence.as_ref(), Some(evidence));
    assert_eq!(&evidence.cut, cut);
    assert!(evidence.coverage.local_enumeration_complete && evidence.coverage.scan_coherent);
    assert_eq!(available.len(), HELD.len());
    for (row, (asset, atoms)) in available.iter().zip(HELD) {
        assert_eq!(row.asset, hex::encode(asset));
        assert_eq!(row.precision, Some(0));
        assert_eq!(
            row.available_at_cut
                .as_ref()
                .unwrap()
                .exact()
                .map(|amount| amount.atomic().0),
            (!hide).then_some(atoms)
        );
    }

    let RecentActivity::Available(recent) = &home.activity else {
        panic!("independently acquired recent Activity absent");
    };
    assert_eq!(recent.source, RecentActivitySource::StoppedRetainedOwner);
    assert_eq!(
        recent.freshness,
        RecentActivityFreshness::LastVerifiedOwnerCut
    );
    assert_eq!(
        recent.coverage.checkpoint.as_ref().unwrap().height,
        cut.verified_height
    );
    assert!(recent.coverage.incoming_partial);
    assert!(!recent.rows.is_empty() && recent.rows.len() <= 5);
    assert!(recent.rows.iter().any(|row| {
        row.status == NativeLogicalActivityStatus::Confirmed
            && row.dates.authenticated_height == Some(34)
    }));

    let snapshot = assets.assets.as_ref().unwrap().snapshot.as_ref().unwrap();
    assert_eq!(snapshot.balances.cut.as_ref(), Some(cut));
    assert_eq!(snapshot.rows.len(), HELD.len() + 1);
    for (row, (asset, atoms)) in snapshot.rows.iter().zip(HELD) {
        assert_eq!(row.asset, asset);
        assert!(row.held && !row.followed);
        assert_eq!(row.precision, Some(0));
        assert_eq!(
            row.kind,
            if asset == NATIVE {
                AssetDisplayKind::Native
            } else {
                AssetDisplayKind::Token
            }
        );
        let ordinary = &row.ordinary.as_ref().unwrap().amounts;
        if hide {
            assert!(matches!(ordinary, DisplayValue::Hidden));
        } else {
            let ordinary = ordinary.exact().unwrap();
            assert_eq!(ordinary.ordinary_held.atomic().0, atoms);
            assert_eq!(ordinary.available_at_cut.atomic().0, atoms);
            assert_eq!(ordinary.reserved_inputs.atomic().0, 0);
        }
    }
    let followed = &snapshot.rows[HELD.len()];
    assert_eq!(followed.asset, UNRESOLVED);
    assert_eq!(followed.kind, AssetDisplayKind::Unresolved);
    assert!(
        followed.followed
            && !followed.held
            && followed.precision.is_none()
            && followed.ordinary.is_none()
    );
    if let Some(restrictions) = &snapshot.balances.restrictions {
        assert_eq!(restrictions.values.exact().is_none(), hide);
    }

    let detail = assets.detail.as_ref().unwrap();
    assert_eq!(detail.row.asset, NATIVE);
    let activity = detail.activity.as_ref().unwrap();
    assert_eq!(activity.asset, NATIVE);
    assert!(
        matches!(&activity.observation, AssetActivityObservation::StoppedRetainedOwner { checkpoint }
        if checkpoint.height == cut.verified_height)
    );
    assert!(
        activity
            .items
            .iter()
            .all(|row| row.direction == ActivityDirection::Outgoing)
    );
    let original = activity
        .items
        .iter()
        .find(|row| row.financial == FinancialState::VerifiedFinal)
        .expect("the signed outgoing payment appears as exact asset Activity");
    if hide {
        assert!(
            activity
                .items
                .iter()
                .all(|item| matches!(item.amounts, DisplayValue::Hidden))
        );
        let serialized = serde_json::to_string(&(home, assets)).unwrap();
        for field in [
            "\"499\"",
            "\"500\"",
            "\"569\"",
            "\"700\"",
            "\"900\"",
            "\"selected_asset_legs\"",
            "\"approved_fee_cec\"",
            "\"ordinary_held\"",
            "\"reserved_inputs\"",
        ] {
            assert!(
                !serialized.contains(field),
                "hidden projection contained {field}"
            );
        }
    } else {
        let amounts = original.amounts.exact().unwrap();
        assert_eq!(amounts.selected_asset_legs.len(), 1);
        assert_eq!(amounts.selected_asset_legs[0].atomic().0, 500);
        assert_eq!(amounts.approved_fee_cec.unwrap().atomic().0, 1);
    }
}

fn acquire(
    pages: &mut PresentationOwner,
    token: &PresentationToken,
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    client: &Arc<RuntimeClient>,
    replay: &VerifiedReplay,
    cut: &OrdinaryBalanceCut,
) -> (Home, WalletsAssets, NativeActivityWindow) {
    let reader = owner
        .wallet
        .open_retained_activity_owner(&owner.session, &env.genesis)
        .unwrap();
    pages
        .acquire_retained_assets(
            token,
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            &reader,
            replay,
        )
        .unwrap();
    pages
        .acquire_retained_asset_activity(
            token,
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account,
            &reader,
            replay,
        )
        .unwrap();
    let window = owner
        .network
        .acquire_retained_activity(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            &reader,
        )
        .unwrap();
    let recent = || Some(ActivityPresentation::new(client, None, &window));
    let initial = home(pages, token, owner, recent()).unwrap();
    let assets_initial = assets(pages, token, owner).unwrap();
    assert_positive(
        &initial,
        &assets_initial,
        owner.network.hide_amounts().unwrap(),
        cut,
    );
    assert_eq!(
        json!(home(pages, token, owner, recent()).unwrap()),
        json!(initial)
    );
    assert_eq!(
        json!(assets(pages, token, owner).unwrap()),
        json!(assets_initial)
    );
    (initial, assets_initial, window)
}

fn selected_sibling(
    pages: &mut PresentationOwner,
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    a: &PresentationToken,
    replay: &VerifiedReplay,
) -> Home {
    let sibling = open_retained_role(env, Role::Recipient);
    let b = select(pages, &sibling);
    assert!(home(pages, a, owner, None).is_err());
    unacquired(pages, &b, &sibling);
    let payer_reader = owner
        .wallet
        .open_retained_activity_owner(&owner.session, &env.genesis)
        .unwrap();
    assert!(
        pages
            .acquire_retained_assets(
                &b,
                &sibling.network,
                &sibling.wallet,
                &sibling.session,
                &sibling.account,
                &payer_reader,
                replay,
            )
            .is_err()
    );
    let result = home(pages, &b, &sibling, None).unwrap();
    assert!(matches!(
        result.balances,
        BalanceRead::Unavailable {
            reason: ReadUnavailable::OwnerReadRefused
        }
    ));
    let sibling_assets = assets(pages, &b, &sibling).unwrap();
    assert!(sibling_assets.assets.is_none() && sibling_assets.detail.is_none());
    assert_eq!(
        sibling_assets.read_unavailable,
        Some(ReadUnavailable::OwnerReadRefused)
    );
    assert!(
        sibling
            .network
            .working_draft(&sibling.network.token().unwrap(), &sibling.account)
            .unwrap()
            .is_none()
    );
    assert!(
        grants(
            &sibling.network,
            &sibling.wallet,
            &sibling.session,
            &sibling.account
        )
        .is_empty()
    );
    assert_eq!(result.context.role, CapabilityRole::SelectedOwner);
    assert!(sibling.wallet.close().unwrap().is_none());
    result
}

fn methods_only(
    pages: &mut PresentationOwner,
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    a: &PresentationToken,
) -> Home {
    let (wallet, session, network, account) = open_methods(env);
    let b = pages
        .select(&network, &wallet, &session, &account, Some(NATIVE))
        .unwrap();
    assert!(home(pages, a, owner, None).is_err());
    assert!(home(pages, &b, owner, None).is_err());
    assert!(
        wallet
            .open_retained_activity_owner(&session, &env.genesis)
            .is_err()
    );
    let original_state = root().join("custody/q/account/runtime-client");
    assert!(
        wallet
            .runtime_client(
                &session,
                &root().join("custody/q/account/client.sock"),
                &original_state
            )
            .is_err()
    );
    assert!(
        network
            .working_draft(&network.token().unwrap(), &account)
            .unwrap()
            .is_none()
    );
    assert!(grants(&network, &wallet, &session, &account).is_empty());
    let home_b = pages
        .publish_home(&b, &network, &wallet, &session, &account, None, |home| home)
        .unwrap();
    assert_eq!(home_b.context.role, CapabilityRole::MethodsOnly);
    assert_eq!(
        home_b.payments.send,
        SendPrecondition::SelectedOwnerRequired
    );
    assert_eq!(
        home_b.payments.receive,
        ReceivePrecondition::NoOwningReceivingProof
    );
    assert!(matches!(home_b.activity, RecentActivity::Unavailable(_)));
    assert!(matches!(
        home_b.balances,
        BalanceRead::Unavailable {
            reason: ReadUnavailable::SelectedOwnerRequired
        }
    ));
    let assets_b = pages
        .publish_wallets_assets(&b, &network, &wallet, &session, &account, |assets| assets)
        .unwrap();
    assert!(assets_b.assets.is_none() && assets_b.detail.is_none());
    assert!(wallet.close().unwrap().is_none());
    home_b
}

fn check_external_current(pages: &PresentationOwner, token: &PresentationToken, owner: &Owner) {
    let directory = owner.request.directory.parent().unwrap();
    let (mut methods, session) = NativeWallet::begin_open(directory, owner.vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let records = methods
        .open_personal_records(&session, credential())
        .unwrap();
    drop(records);
    assert!(home(pages, token, owner, None).is_err());
    assert!(methods.close().unwrap().is_none());
}

pub(super) fn accepts_phase(phase: &str) -> bool {
    matches!(
        phase,
        "w21-home-assets"
            | "w21-home-assets-cold"
            | "w21-integrated-handoff"
            | "w21-integrated-handoff-cold"
            | "w21-integrated-revoked"
    )
}

pub(super) fn run(env: &SetupEnvironment<'_>, selection: &Path, phase: &str) {
    let cold = phase.ends_with("-cold");
    let integrated = phase.starts_with("w21-integrated-handoff");
    if phase == "w21-integrated-revoked" {
        let warm = saved_run("warm");
        let cold = saved_run("cold");
        assert_ne!(warm["pid"], cold["pid"]);
        assert_ne!(cold["pid"], json!(std::process::id()));
        let mut owner = open_retained_owner(env);
        let observed = app::verify_revoked(&mut owner, &cold);
        assert!(owner.wallet.lock().unwrap().is_none());
        put(
            &evidence().join("revoked.json"),
            &serde_json::to_vec_pretty(&json!({"pid": std::process::id(), "app": observed}))
                .unwrap(),
        );
        return;
    }
    let replay = signed_replay(env);
    let cut = expected_cut();
    assert_eq!(cut.verified_height, RETAINED_HEIGHT);
    assert_eq!(cut.private_scan_height, RETAINED_HEIGHT);
    let mut owner = open_retained_owner(env);
    let state = owner.request.directory.join("runtime-client");
    // S13's direct consumer binds this exact socket path into protected client
    // history. The retained readers below never connect to its stopped endpoint.
    let socket = owner.request.directory.join("actor.sock");
    assert!(state.join("context.json").is_file() && !socket.exists());
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &socket, &state)
            .unwrap(),
    );
    assert!(
        owner
            .wallet
            .current_chain_observation(&owner.session)
            .is_err()
    );
    let before = checked_originals(&owner, &client);
    let historical_draft = (!cold || !integrated).then(|| checked_draft(&owner));
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let mut pages = PresentationOwner::default();
    let initial = select(&mut pages, &owner);
    unacquired(&pages, &initial, &owner);

    let mut decisions = json!({});
    if !cold {
        assert!(
            grants(
                &owner.network,
                &owner.wallet,
                &owner.session,
                &owner.account
            )
            .is_empty()
        );
        add_disposable_grant(&owner);
        assert!(home(&pages, &initial, &owner, None).is_err());
        let stale_follow = select(&mut pages, &owner);
        owner
            .network
            .set_asset_follow(&owner.network.token().unwrap(), random(), UNRESOLVED, true)
            .unwrap();
        assert!(home(&pages, &stale_follow, &owner, None).is_err());
        decisions["grant_and_follow_revision_refused"] = json!(true);
    }
    let saved_grants = grants(
        &owner.network,
        &owner.wallet,
        &owner.session,
        &owner.account,
    );
    assert_eq!(saved_grants.len(), if cold && integrated { 2 } else { 1 });
    let saved_grant = hex::encode(
        saved_grants
            .iter()
            .find(|g| !g.permissions.create_draft)
            .unwrap()
            .digest,
    );
    let a = select(&mut pages, &owner);
    let start = Instant::now();
    let (page, assets_page, activity_window) =
        acquire(&mut pages, &a, &owner, env, &client, &replay, &cut);
    let read_millis = start.elapsed().as_millis();
    let integrated_activity =
        integrated.then(|| export::observe(&owner, &client, &activity_window, &before, cold));
    if cold {
        let warm = saved_run("warm");
        assert_ne!(warm["pid"], json!(std::process::id()));
        assert_eq!(warm["grant"], json!(saved_grant));
        if let Some(draft) = &historical_draft {
            assert_eq!(&warm["draft"], draft);
        }
        assert_eq!(warm["originals"], before);
        if let Some(activity) = &integrated_activity {
            assert_eq!(warm["activity"]["detail"], activity["detail"]);
            assert_eq!(
                hex::encode(sha(&evidence().join("selected-history.json"))),
                warm["activity"]["export"]["sha256"]
            );
        }
        assert_eq!(
            warm["home"]["context"]["account"],
            json!(page.context.account)
        );
        assert_eq!(warm["home"]["balances"], json!(page.balances));
        decisions["independent_cold_reread"] = json!(true);
    } else {
        let b = selected_sibling(&mut pages, &owner, env, &a, &replay);
        assert_ne!(b.context.account, page.context.account);
        assert_ne!(b.context.wallet, page.context.wallet);
        assert_eq!(b.context.network, page.context.network);
        let methods = methods_only(&mut pages, &owner, env, &a);
        assert_eq!(b.context.account, methods.context.account);
        assert_eq!(b.context.wallet, methods.context.wallet);
        owner.network.select(random(), ALTERNATE).unwrap();
        assert!(
            pages
                .select(
                    &owner.network,
                    &owner.wallet,
                    &owner.session,
                    &owner.account,
                    None
                )
                .is_err()
        );
        assert!(
            owner
                .network
                .working_draft(&owner.network.token().unwrap(), &owner.account)
                .is_err()
        );
        owner.network.select(random(), SELECTED).unwrap();
        assert!(home(&pages, &a, &owner, None).is_err());
        let returned = select(&mut pages, &owner);
        unacquired(&pages, &returned, &owner);
        if integrated {
            export::assert_preview_refused(&owner, &client, &activity_window, "stale");
            decisions["stale_export_refused"] = json!(true);
        }
        let (again, _, _) = acquire(&mut pages, &returned, &owner, env, &client, &replay, &cut);
        assert_eq!(again.context.account, page.context.account);
        assert_eq!(json!(again.balances), json!(page.balances));
        decisions["a_to_b_to_a"] = json!(true);
        decisions["second_selected_owner"] = json!(b);
        decisions["methods_only"] = json!(methods);

        owner.network.set_hide_amounts(random(), true).unwrap();
        assert!(home(&pages, &returned, &owner, None).is_err());
        let hidden = select(&mut pages, &owner);
        let (_, _, hidden_window) =
            acquire(&mut pages, &hidden, &owner, env, &client, &replay, &cut);
        if integrated {
            export::assert_preview_refused(&owner, &client, &hidden_window, "hidden");
            decisions["hidden_export_refused"] = json!(true);
        }
        decisions["nested_masked_before_publication"] = json!(true);
        owner.network.set_hide_amounts(random(), false).unwrap();

        for _ in 0..40 {
            let temporary = select(&mut pages, &owner);
            unacquired(&pages, &temporary, &owner);
            pages.clear();
            assert!(home(&pages, &temporary, &owner, None).is_err());
        }
        decisions["repeated_selection_retired"] = json!(40);
    }

    assert_eq!(
        saved_grants,
        grants(
            &owner.network,
            &owner.wallet,
            &owner.session,
            &owner.account
        )
    );
    assert_eq!(before, checked_originals(&owner, &client));
    if let Some(draft) = &historical_draft {
        assert_eq!(*draft, checked_draft(&owner));
    }
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    let (locked, app) = if cold {
        let app = integrated.then(|| app::retry_and_revoke(&mut owner, &saved_run("warm")["app"]));
        assert_eq!(before, checked_originals(&owner, &client));
        if integrated {
            let token = select(&mut pages, &owner);
            assert!(home(&pages, &token, &owner, None).is_ok());
            check_external_current(&pages, &token, &owner);
            decisions["external_current_refused"] = json!(true);
        }
        (a, app)
    } else if integrated {
        let (token, app) = app::create(&mut owner, |owner| {
            let token = select(&mut pages, owner);
            let (before_lock, _, _) =
                acquire(&mut pages, &token, owner, env, &client, &replay, &cut);
            assert_eq!(json!(before_lock.balances), json!(page.balances));
            token
        });
        (token, Some(app))
    } else {
        let token = select(&mut pages, &owner);
        check_external_current(&pages, &token, &owner);
        decisions["external_current_refused"] = json!(true);
        (token, None)
    };
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert!(owner.wallet.lock().unwrap().is_none());
    assert!(home(&pages, &locked, &owner, None).is_err());
    assert!(assets(&pages, &locked, &owner).is_err());
    decisions["publication_after_lock_refused"] = json!(true);
    let mut report = json!({
        "pid": std::process::id(), "home": page, "wallets_assets": assets_page, "draft": historical_draft,
        "originals": before, "grant": saved_grant, "read_millis": read_millis,
        "signed_successor": hex::encode(replay.blocks().last().unwrap().block_hash),
        "no_current_chain_observation": true, "financial_dispatch_counts": client.financial_dispatch_counts(),
        "checks": decisions,
    });
    if integrated {
        report["app"] = json!(app);
        report["activity"] = json!(integrated_activity);
    }
    put(
        &evidence().join(if cold { "cold.json" } else { "warm.json" }),
        &serde_json::to_vec_pretty(&report).unwrap(),
    );
    let next = match phase {
        "w21-home-assets" => Some("w21-home-assets-cold"),
        "w21-integrated-handoff" => Some("w21-integrated-handoff-cold"),
        "w21-integrated-handoff-cold" => Some("w21-integrated-revoked"),
        _ => None,
    };
    if let Some(next) = next {
        assert!(
            Command::new(std::env::current_exe().unwrap())
                .arg(selection)
                .args(["--phase", next])
                .status()
                .unwrap()
                .success()
        );
    }
}
