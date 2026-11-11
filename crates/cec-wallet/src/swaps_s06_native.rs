//! S06 fixture: current signed terms, the real owner and independently selected
//! local EVM. JSON results schedule work; they never supply funding authority.
use super::*;
use crate::swap_owner::Command as Swap;

fn identity(root: &Path) -> Check {
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s06-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S06_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

impl Run {
    /// Fresh-history observation of the original r3 Fund after its pre-write
    /// handover refusal. It can only query the retained SDK request.
    fn s06_r3_original_fund_query(&self, target: u64) -> Check {
        const COMMAND: &str = "01fa01c769217ce8c5fd1c87f61dcba1";
        const REQUEST_HASH: &str =
            "4384dd348799e3273b0d84b663f544982ae1c12417c6003fae052e438de235a6";
        const FUND_END: u64 = 494562879543840;
        const CONTROLLER_END: u64 = 501227469520553;
        let name = "native-fund-original-query";
        let actor_label = "s06-native-fund-original-query";
        let output = self.root.join("results/native-fund-original-query.json");
        let financial = self
            .root
            .join("results/native-fund-original-query-financial.json");
        let started = self
            .root
            .join("results/native-fund-original-query-started.json");
        need(
            self.root
                == Path::new(
                    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S06/r3",
                )
                && self.swaps_s06_journey()
                && !output.exists()
                && !financial.exists()
                && !started.exists()
                && std::env::var_os("CEC_SWAPS_S06_FUND_CONTINUATION").is_none(),
            "S06_R3_QUERY_EXACT_ONCE_WITHOUT_FINANCIAL_CAPABILITY",
        )?;
        need(
            read(&self.root.join("requests/native-fund.retained"), 64)? == COMMAND.as_bytes(),
            "S06_R3_QUERY_RETAINED_ID",
        )?;
        let request: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/native-fund.json"), 65536)?),
            "S06_R3_QUERY_REQUEST",
        )?;
        need(
            request["owner"] == 2
                && request["operation"]["op"] == "fund"
                && request["operation"]["command_id"] == COMMAND
                && request["operation"]["approval_id_hex"]
                    == "ed33fb7d528d62f94e163b60e5c54172120360c97646c8c028f466e34f53bad5"
                && request["operation"]["claimant_root_hex"]
                    == "4d2adccdd8d2fbf86693bc5fe4e14b9482fc1e07e72b47aa0fabc4dac80d6d35"
                && request["operation"]["fee"] == 1,
            "S06_R3_QUERY_ORIGINAL_FUND",
        )?;
        let parent: Value = ck(
            serde_json::from_slice(&read(&self.root.join("controller-parent.json"), 4096)?),
            "S06_R3_QUERY_PARENT",
        )?;
        let phase_parent: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join("captures/s06-command-native-fund/native-ready-parent.json"),
                4096,
            )?),
            "S06_R3_QUERY_PHASE_PARENT",
        )?;
        let boot = ck(
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
            "S06_R3_QUERY_BOOT",
        )?;
        need(
            parent["schema"] == "cec-swaps-s06-parent-v1"
                && parent["boot_id"] == boot.trim()
                && parent["deadline_monotonic_ns"] == CONTROLLER_END
                && parent["cleanup_reserve_seconds"] == 480
                && phase_parent["boot_id"] == boot.trim()
                && phase_parent["capture"] == "s06-command-native-fund"
                && phase_parent["deadline_monotonic_ns"] == FUND_END,
            "S06_R3_QUERY_UNCHANGED_PARENTS",
        )?;
        let wait: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("captures/s06-command-native-fund/wait.json"),
                4096,
            )?),
            "S06_R3_QUERY_FAILED_WAIT",
        )?;
        let stderr = read(
            &self.root.join("captures/s06-command-native-fund/stderr"),
            262144,
        )?;
        need(
            wait["actual_exit"] == -15
                && wait["timed_out"] == false
                && wait["native_ready_handoff"] == true
                && stderr
                    .windows(b"write_guard_count=0".len())
                    .any(|v| v == b"write_guard_count=0"),
            "S06_R3_QUERY_RETAINED_PREWRITE_FAILURE",
        )?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "S06_R3_QUERY_CLOCK",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let remaining = u128::from(FUND_END)
            .checked_sub(now)
            .filter(|n| *n > 0)
            .ok_or("S06_R3_QUERY_ORIGINAL_PARENT_EXPIRED")?;
        let deadline = fees::phase_deadline()?.min(
            Instant::now()
                + Duration::from_nanos(
                    u64::try_from(remaining).map_err(|_| "S06_R3_QUERY_ORIGINAL_PARENT_EXPIRED")?,
                ),
        );
        let executable = pin(&ck(std::env::current_exe(), "S06_R3_QUERY_EXECUTABLE")?)?;
        save(
            &started,
            &json!({"schema":"cec-swaps-s06-r3-original-fund-query-started-v1","command_id":COMMAND,
            "owner":2,"target":target,"controller_deadline_monotonic_ns":CONTROLLER_END,
            "original_phase_deadline_monotonic_ns":FUND_END,"owner_executable":executable}),
        )?;
        let config = self.config(2, target, true)?;
        {
            let services = self.services(&config)?;
            let mut state = self.published_until(2, &config, Some(deadline))?;
            ck(
                services.refresh_swaps_history(&mut state.wallet, &mut state.view, deadline),
                "S06_R3_QUERY_FRESH_HISTORY",
            )?;
        }
        let response = self.actor_until(2,target,true,actor_label,Some(deadline),None,|client,_| {
            let retained = ck(client.load(COMMAND),"S06_R3_QUERY_LOAD_ORIGINAL")?;
            need(retained.local_request_id() == COMMAND && retained.request_sha256_hex() == REQUEST_HASH,
                "S06_R3_QUERY_EXACT_SDK_REQUEST")?;
            let response = ck(client.query_original(&retained),"S06_R3_QUERY_ORIGINAL_ONLY")?;
            Ok(json!({"schema":"cec-swaps-s06-r3-original-fund-query-v1","observation_only":true,
                "local_request_id":COMMAND,"request_sha256":REQUEST_HASH,"owner_executable":executable,
                "response":response}))
        })?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{actor_label}-actor.json")),
                16384,
            )?),
            "S06_R3_QUERY_REPORT",
        )?;
        need(
            report["outcome"] == "stopped"
                && report["terminal_error"].is_null()
                && report["proof_jobs_started"] == 0
                && report["network_jobs_started"] == 0
                && report["worker_failures"] == 0,
            "S06_R3_QUERY_HEALTHY_ZERO_JOBS",
        )?;
        self.swaps_command_capture(2, target, name, COMMAND, None)?;
        let capture: Value = ck(
            serde_json::from_slice(&read(&financial, 262144)?),
            "S06_R3_QUERY_FINANCIAL",
        )?;
        need(
            capture["command_id"] == COMMAND
                && capture["branch"] == 1
                && capture["fee"] == 1
                && capture["proof_dispatched"] == true
                && capture["possibly_exposed"] == false
                && Instant::now() < deadline,
            "S06_R3_QUERY_RETAINED_ORIGINAL_CAPTURE",
        )?;
        save(&output, &response)
    }

    /// Observe only the original interrupted r2 Fund. The retained SDK request
    /// selects CommandStatus; this path never delivers or continues a command.
    fn s06_original_fund_query(&self, target: u64, attempt: u8) -> Check {
        need(attempt <= 1, "S06_ORIGINAL_FUND_QUERY_SELECTED_ATTEMPT")?;
        let name = "native-fund-original-query";
        let output = self.root.join("results").join(format!("{name}.json"));
        let started_name = if attempt == 1 {
            "native-fund-original-query-attempt-1"
        } else {
            name
        };
        let started = self
            .root
            .join("results")
            .join(format!("{started_name}-started.json"));
        let financial = self
            .root
            .join("results")
            .join(format!("{name}-financial.json"));
        let command_id = "de259c8421f1ea41feddafe090b15b10";
        need(
            self.swaps_s06_journey()
                && !output.exists()
                && !financial.exists()
                && !started.exists(),
            "S06_ORIGINAL_FUND_QUERY_ONCE",
        )?;
        need(
            std::env::var_os("CEC_SWAPS_S06_FUND_CONTINUATION").is_none(),
            "S06_ORIGINAL_FUND_QUERY_NO_FINANCIAL_CAPABILITY",
        )?;
        let prior_failure = if attempt == 1 {
            for (name, digest) in [
                (
                    "continuation-original-fund-query.json",
                    "ce7c45f5c19ad9441091ceb2f374d6a883413961eef7df43865423aff529c6cf",
                ),
                (
                    "continuation-original-fund-query-started.json",
                    "e6725efd9401f96574efc3d830ca17c68223c2d431c95781f617cab0f5108b29",
                ),
                (
                    "continuation-original-fund-query-startup-correction.json",
                    "012a3f4143bf44168267225bbb1486e0c1c7e8d4d5dc994f5bc7dc7f0ea43e06",
                ),
                (
                    "continuation-original-fund-query-startup-correction-started.json",
                    "981173ddc25bce0e96ac5c677d4946d3643485ade012004d2446f460be9616b1",
                ),
                (
                    "results/native-fund-original-query-started.json",
                    "9b5af1a5a9ab99671791503bc38f892f0c92e578ee449fbbde2a2463d8830dbf",
                ),
                (
                    "s06-native-fund-original-query-config.json",
                    "1ab8bd04a421688b5230a72205c489560763ac5a726c059df4188362085dd0ae",
                ),
                (
                    "captures/s06-query-original-fund/process.json",
                    "54f3115c42604900909405d52c1b3782d459930d7e213a1d9d41cef32b2c707f",
                ),
                (
                    "captures/s06-query-original-fund/wait.json",
                    "393afb45d852a871730d4b9e659e42c8ee21c13152fe00db61c3a8bf9eed3e3b",
                ),
                (
                    "captures/s06-query-original-fund/stderr",
                    "43d5c188e1ba9c441751562dcd4462e4891968719d7cbcbc6c15ebb5384ea65f",
                ),
                (
                    "captures/s06-native-stop-03/lifecycle.json",
                    "78045fefc6e8fbdd2419c39eeaf2bff88ed3492c2722daddb4931c4830edee78",
                ),
                (
                    "cleanup-1794191181159196281.json",
                    "e5c28e2984dfd57f2b2f3e9fcf5afbbe239669171069ec60cf843292baedc1ce",
                ),
            ] {
                need(
                    hex::encode(Sha256::digest(read(&self.root.join(name), 65536)?)) == digest,
                    "S06_ORIGINAL_FUND_QUERY_PRIOR_FAILURE_PIN",
                )?;
            }
            let old: Value = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join("results/native-fund-original-query-started.json"),
                    4096,
                )?),
                "S06_ORIGINAL_FUND_QUERY_PRIOR_START",
            )?;
            let wait: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join("captures/s06-query-original-fund/wait.json"),
                    4096,
                )?),
                "S06_ORIGINAL_FUND_QUERY_PRIOR_WAIT",
            )?;
            let stderr = read(
                &self.root.join("captures/s06-query-original-fund/stderr"),
                65536,
            )?;
            need(
                old["command_id"] == command_id
                    && old["owner"] == 2
                    && wait["actual_exit"] == 101
                    && wait["timed_out"] == false
                    && stderr
                        .windows(b"SWAPS_S06_PHASE_FAIL class=ACTOR_START".len())
                        .any(|v| v == b"SWAPS_S06_PHASE_FAIL class=ACTOR_START")
                    && !self
                        .root
                        .join("s06-native-fund-original-query-actor.json")
                        .exists(),
                "S06_ORIGINAL_FUND_QUERY_PRIOR_STARTUP_FAILURE",
            )?;
            json!({"config":pin(&self.root.join("s06-native-fund-original-query-config.json"))?,
                "process":pin(&self.root.join("captures/s06-query-original-fund/process.json"))?,
                "wait":pin(&self.root.join("captures/s06-query-original-fund/wait.json"))?,
                "started":pin(&self.root.join("results/native-fund-original-query-started.json"))?,
                "stderr":pin(&self.root.join("captures/s06-query-original-fund/stderr"))?,
                "native_stop":pin(&self.root.join("captures/s06-native-stop-03/lifecycle.json"))?,
                "cleanup":pin(&self.root.join("cleanup-1794191181159196281.json"))?})
        } else {
            Value::Null
        };
        need(
            read(&self.root.join("requests/native-fund.retained"), 64)? == command_id.as_bytes(),
            "S06_ORIGINAL_FUND_QUERY_ID",
        )?;
        let original = read(&self.root.join("requests/native-fund.json"), 65536)?;
        need(
            hex::encode(Sha256::digest(&original))
                == "1576df22cde1343059e900b2ee244180feb4d9a4253ab1033a8e80da30da5507",
            "S06_ORIGINAL_FUND_QUERY_REQUEST",
        )?;
        let original: Value = ck(
            serde_json::from_slice(&original),
            "S06_ORIGINAL_FUND_QUERY_CODEC",
        )?;
        need(
            original["owner"] == 2
                && original["operation"]["op"] == "fund"
                && original["operation"]["command_id"] == command_id,
            "S06_ORIGINAL_FUND_QUERY_REQUEST",
        )?;
        let parent: Value = ck(
            serde_json::from_slice(&read(&self.root.join("controller-parent.json"), 4096)?),
            "S06_ORIGINAL_FUND_QUERY_PARENT",
        )?;
        let phase_parent: Value = ck(
            serde_json::from_slice(&read(
                &self
                    .root
                    .join("captures/s06-command-native-fund/native-ready-parent.json"),
                4096,
            )?),
            "S06_ORIGINAL_FUND_QUERY_PHASE_PARENT",
        )?;
        let boot = ck(
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
            "S06_ORIGINAL_FUND_QUERY_BOOT",
        )?;
        need(
            parent["schema"] == "cec-swaps-s06-parent-v1"
                && parent["boot_id"] == boot.trim()
                && parent["deadline_monotonic_ns"] == 492176680851346u64
                && parent["cleanup_reserve_seconds"] == 480
                && phase_parent["schema"] == "cec-nam-native-ready-parent-v1"
                && phase_parent["capture"] == "s06-command-native-fund"
                && phase_parent["boot_id"] == boot.trim()
                && phase_parent["deadline_monotonic_ns"] == 485497690678974u64,
            "S06_ORIGINAL_FUND_QUERY_UNCHANGED_PARENTS",
        )?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "S06_ORIGINAL_FUND_QUERY_CLOCK",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let attempt_end = if attempt == 1 {
            let selected: Value = ck(
                serde_json::from_slice(&read(
                    &self
                        .root
                        .join("continuation-original-fund-query-socket-correction-started.json"),
                    4096,
                )?),
                "S06_ORIGINAL_FUND_QUERY_SOCKET_ATTEMPT_PARENT",
            )?;
            let start = selected["observation_started_ns"]
                .as_u64()
                .ok_or("S06_ORIGINAL_FUND_QUERY_SOCKET_ATTEMPT_START")?;
            let end = selected["work_deadline_ns"]
                .as_u64()
                .ok_or("S06_ORIGINAL_FUND_QUERY_SOCKET_ATTEMPT_END")?;
            need(
                selected["action"] == "query"
                    && selected["observation_seconds"] == 600
                    && selected["original_controller_deadline_ns"] == 492176680851346u64
                    && selected["original_fund_deadline_ns"] == 485497690678974u64
                    && u128::from(start) <= now
                    && now < u128::from(end)
                    && end
                        <= start
                            .checked_add(600_000_000_000)
                            .ok_or("S06_ORIGINAL_FUND_QUERY_SOCKET_ATTEMPT_RANGE")?,
                "S06_ORIGINAL_FUND_QUERY_SOCKET_ATTEMPT_BOUND",
            )?;
            u128::from(end)
        } else {
            485497690678974u128
        };
        let remaining = 485497690678974u128
            .min(attempt_end)
            .checked_sub(now)
            .filter(|n| *n > 0)
            .ok_or("S06_ORIGINAL_FUND_QUERY_PARENT_EXPIRED")?;
        let deadline = fees::phase_deadline()?.min(
            Instant::now()
                + Duration::from_nanos(
                    u64::try_from(remaining)
                        .map_err(|_| "S06_ORIGINAL_FUND_QUERY_PARENT_EXPIRED")?,
                ),
        );
        let executable = pin(&ck(
            std::env::current_exe(),
            "S06_ORIGINAL_FUND_QUERY_EXECUTABLE",
        )?)?;
        save(
            &started,
            &json!({"schema":"cec-swaps-s06-original-fund-query-started-v1",
            "command_id":command_id,"owner":2,"target":target,"attempt":attempt,
            "controller_deadline_monotonic_ns":492176680851346u64,
            "original_phase_deadline_monotonic_ns":485497690678974u64,"owner_executable":executable,
            "prior_query_failure":prior_failure}),
        )?;
        let config = self.config(2, target, true)?;
        {
            let services = self.services(&config)?;
            let mut state = self.published_until(2, &config, Some(deadline))?;
            ck(
                services.refresh_swaps_history(&mut state.wallet, &mut state.view, deadline),
                "S06_ORIGINAL_FUND_QUERY_FRESH_HISTORY",
            )?;
        }
        let actor_label = self.unused_label(if attempt == 1 {
            "s06-native-fund-original-query-attempt-1"
        } else {
            "s06-native-fund-original-query"
        })?;
        let response = self.actor_until(2, target, true, &actor_label, Some(deadline), None, |client, _| {
            let retained = ck(client.load(command_id), "S06_ORIGINAL_FUND_QUERY_RETAINED")?;
            need(retained.local_request_id() == command_id
                && retained.request_sha256_hex() == "f0238e1f070b0c6833f23e6eab2ca0dc6de7d2cd40b9f23521b382071ea4bcdc",
                "S06_ORIGINAL_FUND_QUERY_BINDING")?;
            let response = ck(client.query_original(&retained), "S06_ORIGINAL_FUND_QUERY")?;
            Ok(json!({"schema":"cec-swaps-s06-original-fund-query-v1",
                "local_request_id":retained.local_request_id(),"request_sha256":retained.request_sha256_hex(),
                "owner_executable":executable,"attempt":attempt,
                "prior_query_failure":prior_failure,"response":response}))
        })?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{actor_label}-actor.json")),
                16384,
            )?),
            "S06_ORIGINAL_FUND_QUERY_REPORT",
        )?;
        need(
            report["outcome"] == "stopped"
                && report["terminal_error"].is_null()
                && report["proof_jobs_started"] == 0
                && report["network_jobs_started"] == 0
                && report["worker_failures"] == 0,
            "S06_ORIGINAL_FUND_QUERY_HEALTHY_ZERO_JOBS",
        )?;
        self.swaps_command_capture(2, target, name, command_id, None)?;
        let capture: Value = ck(
            serde_json::from_slice(&read(&financial, 262144)?),
            "S06_ORIGINAL_FUND_QUERY_FINANCIAL",
        )?;
        need(
            capture["command_id"] == command_id
                && capture["branch"] == 1
                && capture["native_command"]
                    == "718285151cf028810dd183d3a902c6e6b16eb19473c45f4e13b106aa15c792e4"
                && capture["trade_id"]
                    == "4e3f995c08caa0f9d3bec4cf0a37aaf0c3fb55a5f0c165218f826373f65fd861"
                && Instant::now() < deadline,
            "S06_ORIGINAL_FUND_QUERY_EXACT_CAPTURE",
        )?;
        save(&output, &response)
    }

    /// Read the admitted original after collector uncertainty. This path never
    /// selects the consumed financial capability or queues any financial work.
    fn s06_fund_post_admission_query(&self, target: u64) -> Check {
        const COMMAND: &str = "de259c8421f1ea41feddafe090b15b10";
        const TX: &str = "ef2d50794e3e3ca40ea72c04e5e6230613eba3ceb332d95a213edfdfed4a691b";
        const FUND_END: u64 = 485497690678974;
        const CONTROLLER_END: u64 = 492176680851346;
        let name = "native-fund-post-admission-query";
        let actor_label = "s06-native-fund-post-admission-query";
        let output = self.root.join("results").join(format!("{name}.json"));
        let financial = self
            .root
            .join("results")
            .join(format!("{name}-financial.json"));
        let started = self
            .root
            .join("results")
            .join(format!("{name}-started.json"));
        let marker = self
            .root
            .join("continuation-original-fund-post-admission-query-started.json");
        need(
            self.root
                == Path::new(
                    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S06/r2",
                )
                && self.swaps_s06_journey()
                && std::env::var_os("CEC_SWAPS_S06_FUND_CONTINUATION").is_none()
                && std::env::var_os("CEC_SWAPS_S05_CLAIM_CONTINUATION").is_none(),
            "S06_POST_ADMISSION_QUERY_SCOPE",
        )?;
        for path in [
            &output,
            &financial,
            &started,
            &self.root.join(format!("{actor_label}-config.json")),
            &self.root.join(format!("{actor_label}-actor.json")),
        ] {
            need(!path.exists(), "S06_POST_ADMISSION_QUERY_CREATE_NEW")?;
        }
        let mut evidence = serde_json::Map::new();
        for (name, expected) in [
            (
                "results/native-fund-original-query.json",
                "dc8e84249bee93fc66b5b50a7b0740da55dca0d6c30ae52eba64a692b6ad406c",
            ),
            (
                "results/native-fund-original-query-financial.json",
                "77e838b16739e8d21cbb0bd212d85096b34ec533e56bf093a38528df49a20e41",
            ),
            (
                "s06-native-fund-original-query-attempt-1-actor.json",
                "ce6be2bd6839b2a18b03670f630ab2730d206387e7e95787193f3aad9c0af4bb",
            ),
            (
                "w/r/swap-fund-continuation.json",
                "8a58f4faa996b57ed0005f51e8a9d99ec2e25e0039479c3ada508ea05e4f0494",
            ),
            (
                "w/r/swap-fund-continuation.used",
                "64503b8c61011f3addac2e86f9c4aef946ac097614d005cc4f62fbb87b17b6e2",
            ),
            (
                "s06-native-fund-continue-actor.json",
                "d1a56243c0da2d593926a77d1a4317614ad2293e7c4fdf8e26176003e4ba22bf",
            ),
            (
                "s06-native-fund-continue-config.json",
                "d7dd923df441ad46f995c557c32d63d9ccd62877bf0347021991dd761fa054c0",
            ),
            (
                "captures/s06-command-native-fund-continue/process.json",
                "5f9dc397a0b8100c0d863384382bf07c90bc26680bef624d8862eab748cd5e43",
            ),
            (
                "captures/s06-command-native-fund-continue/wait.json",
                "393afb45d852a871730d4b9e659e42c8ee21c13152fe00db61c3a8bf9eed3e3b",
            ),
            (
                "captures/s06-command-native-fund-continue/stderr",
                "f6d4d45cfbcde42ece584dff5d9a086942e52381f154630cf366ec643f29dcb5",
            ),
            (
                "results/native-fund-continue-financial.json",
                "a4712d9b5693a2b1f54b7ecce4f9cc63045f09a3001eb5938c53b0afb54f2053",
            ),
            (
                "continuation-original-fund.json",
                "0a0fdf31e3558a03d260e2cfec7213c6086e12a599ffc13867ba423dd61cce1f",
            ),
            (
                "continuation-original-fund-started.json",
                "f5de844a4c87ec9c77db0a376463c3e92712d973b223d34fc5f1d9ccba20e97a",
            ),
            (
                "fee-assemble-2-output.json",
                "2283eb10820d21eb74b3154c65744ced0171db0e232fad898b867aa22c9e678d",
            ),
            (
                "fee-assemble-3-output.json",
                "271441f521ab4b2f54a6383ea33e243fdc106dbca2ca28ebdcfc4bae0bb0de5b",
            ),
            (
                "continuation-handover-after-native-fund-continue.json",
                "8abbb021f286e1da939d7b1f8cd8b503e601d56b54afa4cbe5aae867bdcf9781",
            ),
            (
                "cleanup-1794192925955194623.json",
                "1eb8b6f0ef0731447f26a015ea2e49a62a57e40c0e779ba619dfa3f16e3e8954",
            ),
        ] {
            let path = self.root.join(name);
            need(
                hex::encode(Sha256::digest(read(&path, 262144)?)) == expected,
                "S06_POST_ADMISSION_RETAINED_PIN",
            )?;
            evidence.insert(
                name.into(),
                ck(
                    serde_json::to_value(pin(&path)?),
                    "S06_POST_ADMISSION_PIN_CODEC",
                )?,
            );
        }
        let load = |name: &str| -> Check<Value> {
            ck(
                serde_json::from_slice(&read(&self.root.join(name), 262144)?),
                "S06_POST_ADMISSION_EVIDENCE_CODEC",
            )
        };
        let original = load("results/native-fund-original-query-financial.json")?;
        let admitted = load("results/native-fund-continue-financial.json")?;
        for field in [
            "command_id",
            "native_command",
            "trade_id",
            "transaction",
            "candidate_sha256",
            "proof_sha256",
            "frames",
            "inputs",
            "locks",
        ] {
            need(
                original[field] == admitted[field],
                "S06_POST_ADMISSION_ORIGINAL_BYTES",
            )?;
        }
        need(
            admitted["command_id"] == COMMAND
                && admitted["transaction"] == TX
                && admitted["native_observation"]["status"] == "PENDING_UNKNOWN"
                && admitted["native_observation"]["last_error"] == "UNAVAILABLE"
                && read(&self.root.join("w/r/swap-fund-continuation.used"), 64)?
                    == b"8a58f4faa996b57ed0005f51e8a9d99ec2e25e0039479c3ada508ea05e4f0494"
                && read(&self.root.join("requests/native-fund.retained"), 64)?
                    == COMMAND.as_bytes(),
            "S06_POST_ADMISSION_EXACT_ORIGINAL",
        )?;
        let actor = load("s06-native-fund-continue-actor.json")?;
        need(
            actor["outcome"] == "stopped"
                && actor["terminal_error"].is_null()
                && actor["proof_jobs_started"] == 0
                && actor["network_jobs_started"] == 2
                && actor["worker_failures"] == 0,
            "S06_POST_ADMISSION_PRIOR_HEALTHY_ACTOR",
        )?;
        let handover = load("fee-assemble-2-output.json")?;
        let completed = load("fee-assemble-3-output.json")?;
        let statuses = load("continuation-handover-after-native-fund-continue.json")?;
        need(
            handover["target_authority"]["effective_height"] == 122
                && completed["completion_hex"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
                && statuses["statuses"].as_array().is_some_and(|rows| {
                    rows.len() == 4
                        && rows.iter().all(|r| {
                            r["financial_ready"] == true
                                && r["consensus_ready"] == true
                                && r["sealed"] == false
                                && r["installed_root_hex"] == handover["root_hex"]
                        })
                }),
            "S06_POST_ADMISSION_FOUR_HANDOVERS",
        )?;
        let cleanup = load("cleanup-1794192925955194623.json")?;
        need(
            cleanup["native_stop_complete"] == true
                && cleanup["success"] == false
                && cleanup["original_parent_deadline_ns"] == CONTROLLER_END,
            "S06_POST_ADMISSION_GUARDED_STOP",
        )?;
        let parent = load("controller-parent.json")?;
        let phase = load("captures/s06-command-native-fund/native-ready-parent.json")?;
        let boot = ck(
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
            "S06_POST_ADMISSION_BOOT",
        )?;
        need(
            parent["schema"] == "cec-swaps-s06-parent-v1"
                && parent["boot_id"] == boot.trim()
                && parent["deadline_monotonic_ns"] == CONTROLLER_END
                && phase["boot_id"] == boot.trim()
                && phase["deadline_monotonic_ns"] == FUND_END,
            "S06_POST_ADMISSION_ORIGINAL_PARENTS",
        )?;
        let selected = load("continuation-original-fund-post-admission-query-started.json")?;
        let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
        need(
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
                && clock.tv_sec >= 0
                && clock.tv_nsec >= 0,
            "S06_POST_ADMISSION_CLOCK",
        )?;
        let now = clock.tv_sec as u128 * 1_000_000_000 + clock.tv_nsec as u128;
        let start = selected["observation_started_ns"]
            .as_u64()
            .ok_or("S06_POST_ADMISSION_START")?;
        let end = selected["work_deadline_ns"]
            .as_u64()
            .ok_or("S06_POST_ADMISSION_END")?;
        need(
            selected["schema"] == "cec-swaps-s06-original-fund-post-admission-query-started-v1"
                && selected["action"] == "query"
                && selected["command_id"] == COMMAND
                && selected["observation_seconds"] == 600
                && selected["original_controller_deadline_ns"] == CONTROLLER_END
                && selected["original_fund_deadline_ns"] == FUND_END
                && u128::from(start) <= now
                && now < u128::from(end)
                && end <= FUND_END
                && end <= CONTROLLER_END
                && end
                    <= start
                        .checked_add(600_000_000_000)
                        .ok_or("S06_POST_ADMISSION_RANGE")?,
            "S06_POST_ADMISSION_OBSERVATION_BOUND",
        )?;
        let deadline = fees::phase_deadline()?.min(
            Instant::now()
                + Duration::from_nanos(
                    u64::try_from(u128::from(end) - now).map_err(|_| "S06_POST_ADMISSION_RANGE")?,
                ),
        );
        let executable = pin(&ck(
            std::env::current_exe(),
            "S06_POST_ADMISSION_EXECUTABLE",
        )?)?;
        let marker_pin = pin(&marker)?;
        let started_value = json!({"schema":"cec-swaps-s06-post-admission-query-started-v1","command_id":COMMAND,"transaction":TX,"owner":2,"target":target,"owner_executable":executable,"observation_parent":marker_pin,"retained_evidence":evidence});
        ck(
            setup::write_new(
                &started,
                &ck(
                    serde_json::to_vec(&started_value),
                    "S06_POST_ADMISSION_START_CODEC",
                )?,
            ),
            "S06_POST_ADMISSION_START_NEW",
        )?;
        let config = self.config(2, target, true)?;
        need(
            config["swap_fund_continuation"].is_null()
                && config["swap_claim_continuation"].is_null(),
            "S06_POST_ADMISSION_CONFIG_NO_CAP",
        )?;
        let verified_height = {
            let services = self.services(&config)?;
            let mut state = self.published_until(2, &config, Some(deadline))?;
            ck(
                services.refresh_swaps_history(&mut state.wallet, &mut state.view, deadline),
                "S06_POST_ADMISSION_FRESH_HISTORY",
            )?
        };
        let response = self.actor_until(
            2,
            target,
            true,
            actor_label,
            Some(deadline),
            None,
            |client, _| {
                let retained = ck(client.load(COMMAND), "S06_POST_ADMISSION_RETAINED_REQUEST")?;
                need(
                    retained.local_request_id() == COMMAND
                        && retained.request_sha256_hex()
                            == "f0238e1f070b0c6833f23e6eab2ca0dc6de7d2cd40b9f23521b382071ea4bcdc",
                    "S06_POST_ADMISSION_REQUEST_HASH",
                )?;
                let response = ck(
                    client.query_original(&retained),
                    "S06_POST_ADMISSION_QUERY_ONLY",
                )?;
                let value = ck(
                    serde_json::to_value(response),
                    "S06_POST_ADMISSION_RESPONSE_CODEC",
                )?;
                need(
                    value["status"] == "observed"
                        && value["command_id"] == COMMAND
                        && value["contact_payment"]["operation"]["transaction_id_hex"] == TX
                        && matches!(
                            value["contact_payment"]["operation"]["financial"].as_str(),
                            Some("verified_final" | "outcome_uncertain")
                        ),
                    "S06_POST_ADMISSION_ORIGINAL_OBSERVATION",
                )?;
                Ok(value)
            },
        )?;
        let report = load(&format!("{actor_label}-actor.json"))?;
        need(
            report["outcome"] == "stopped"
                && report["terminal_error"].is_null()
                && report["proof_jobs_started"] == 0
                && report["network_jobs_started"] == 0
                && report["worker_failures"] == 0,
            "S06_POST_ADMISSION_HEALTHY_ZERO_JOBS",
        )?;
        self.swaps_command_capture(2, target, name, COMMAND, None)?;
        let captured = load(&format!("results/{name}-financial.json"))?;
        for field in [
            "command_id",
            "native_command",
            "trade_id",
            "transaction",
            "candidate_sha256",
            "proof_sha256",
            "frames",
            "inputs",
        ] {
            need(
                captured[field] == admitted[field],
                "S06_POST_ADMISSION_RETAINED_BYTES",
            )?;
        }
        if response["contact_payment"]["operation"]["financial"] == "outcome_uncertain" {
            need(
                captured["locks"] == admitted["locks"],
                "S06_POST_ADMISSION_UNCERTAIN_LOCKS",
            )?;
        }
        need(
            Instant::now() < deadline,
            "S06_POST_ADMISSION_UNCHANGED_DEADLINE",
        )?;
        let result = json!({"schema":"cec-swaps-s06-native-fund-post-admission-query-v1","local_request_id":COMMAND,"request_sha256":"f0238e1f070b0c6833f23e6eab2ca0dc6de7d2cd40b9f23521b382071ea4bcdc","transaction":TX,"owner_executable":executable,"verified_history_height":verified_height,"observation_parent":marker_pin,"retained_evidence":evidence,"actor":pin(&self.root.join(format!("{actor_label}-actor.json")))?,"financial_capture":pin(&financial)?,"response":response,"observation_only":true});
        ck(
            setup::write_new(
                &output,
                &ck(
                    serde_json::to_vec(&result),
                    "S06_POST_ADMISSION_RESULT_CODEC",
                )?,
            ),
            "S06_POST_ADMISSION_RESULT_NEW",
        )
    }

    /// Bind the actual spendable genesis commitments before signing terms. No
    /// note, setup payment or balance label can stand in for these originals.
    pub(super) fn s06_genesis_inputs(&self, target: u64) -> Check<Value> {
        let mut selected = serde_json::Map::new();
        for (index, name, expected) in [
            (0, "alice", vec![1000]),
            (1, "bob", vec![30]),
            (2, "carol", vec![30, 40]),
        ] {
            let mut owner = self.published(index, &self.config(index, target, false)?)?;
            need(
                owner.view.payment_count() == 0,
                "S06_NO_SETUP_NATIVE_PAYMENT",
            )?;
            let mut rows = Vec::new();
            for note in ck(owner.wallet.store.nam_notes(None, 128), "S06_GENESIS_NOTES")? {
                let opening = ck(note.opening(), "S06_GENESIS_OPENING")?;
                if opening.asset != cec_nam::note::NATIVE
                    || owner
                        .wallet
                        .pndr_eligible(&mut owner.view, note.nullifier)
                        .is_err()
                {
                    continue;
                }
                need(
                    self.genesis
                        .ledger()
                        .descriptor()
                        .nam_genesis()
                        .commitments()
                        .get(note.position as usize)
                        .map(|c| c.bytes())
                        == Some(note.commitment),
                    "S06_ORIGINAL_GENESIS_COMMITMENT",
                )?;
                rows.push((opening.amount, note.nullifier, note.commitment));
            }
            rows.sort();
            need(
                rows.iter().map(|r| r.0).collect::<Vec<_>>() == expected,
                "S06_ACTUAL_GENESIS_ALLOCATIONS",
            )?;
            selected.insert(
                name.into(),
                json!(rows.iter().map(|(amount,nf,cm)|
                json!({"amount":amount,"nullifier":hex::encode(nf),"commitment":hex::encode(cm)}))
                .collect::<Vec<_>>()),
            );
        }
        let result = Value::Object(selected);
        need(
            result["carol"][0]["nullifier"] != result["carol"][1]["nullifier"]
                && result["carol"][0]["commitment"] != result["carol"][1]["commitment"]
                && result["bob"][0]["nullifier"] != result["carol"][0]["nullifier"],
            "S06_DISTINCT_PRINCIPAL_AND_FEE_IDENTITIES",
        )?;
        Ok(result)
    }
    fn s06_trade_requests(&self, target: u64) -> Check {
        use cec_swap_base::nam::SelectedLocalPolicy;
        use cec_swap_core::nam_terms::*;
        use ed25519_dalek::SigningKey;
        need(
            self.swaps_s06_journey() && self.root.join("setup-result.json").is_file(),
            "S06_ORIGINAL_PROTECTED_SETUP",
        )?;
        let output = self.root.join("trade.json");
        need(!output.exists(), "S06_ORIGINAL_TERMS_ALREADY_SIGNED")?;
        let input: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/terms.json"), 16384)?),
            "S06_TERMS_SELECTION",
        )?;
        let selection: Value = ck(
            serde_json::from_slice(&read(
                &self.owner(2).join("swap-external-selection.json"),
                16384,
            )?),
            "S06_EXTERNAL_SELECTION",
        )?;
        let policy: SelectedLocalPolicy = ck(
            serde_json::from_value(selection["policy"].clone()),
            "S06_SELECTED_POLICY",
        )?;
        need(
            policy.route == cec_swap_base::nam::LocalRoute::NativeEth
                && policy.token == [0; 20]
                && policy.token_code_hash == [0; 32],
            "S06_INDEPENDENT_NATIVE_ETH_ROUTE",
        )?;
        let deployment: Value = ck(
            serde_json::from_slice(&read(&self.root.join("evm/deployment.json"), 65536)?),
            "S06_DEPLOYMENT",
        )?;
        let address = |actor: &str| -> Check<[u8; 20]> {
            ck(
                hex::decode(
                    deployment["roles"][actor]
                        .as_str()
                        .ok_or("S06_EXTERNAL_ACTOR")?
                        .trim_start_matches("0x"),
                ),
                "S06_EXTERNAL_ADDRESS",
            )?
            .try_into()
            .map_err(|_| "S06_EXTERNAL_ADDRESS".into())
        };
        let owners: Value = ck(
            serde_json::from_slice(&read(&self.root.join("owners.json"), 16384)?),
            "S06_OWNERS",
        )?;
        let carol = hash(owners["carol"].as_str().ok_or("S06_CAROL")?)?;
        let bob = hash(owners["bob"].as_str().ok_or("S06_BOB")?)?;
        let mut state = self.published(2, &self.config(2, target, false)?)?;
        let native = ck(
            crate::swap_owner::native_context(&state.view),
            "S06_ACTUAL_NATIVE_CONTEXT",
        )?;
        let asset = hash(input["asset_hex"].as_str().ok_or("S06_ASSET")?)?;
        let amount = input["principal_atoms"].as_u64().ok_or("S06_AMOUNT")?;
        let fee = input["fee"].as_u64().ok_or("S06_FEE")?;
        need(
            asset == cec_nam::note::NATIVE && amount == 40 && fee == 1,
            "S06_SELECTED_40_CEC_AND_SEPARATE_FEE",
        )?;
        drop(state);
        let genesis_inputs = self.s06_genesis_inputs(target)?;
        let now = u64::from_be_bytes(
            read(&self.root.join("clock"), 8)?
                .try_into()
                .map_err(|_| "S06_CLOCK")?,
        );
        let timing: Timing = ck(
            serde_json::from_value(input["timing"].clone()),
            "S06_PROSPECTIVE_TIMING",
        )?;
        let mut n_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut e_seed = zeroize::Zeroizing::new([0u8; 32]);
        let mut secret = zeroize::Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut *n_seed);
        OsRng.fill_bytes(&mut *e_seed);
        OsRng.fill_bytes(&mut *secret);
        OsRng.fill_bytes(&mut nonce);
        let n = SigningKey::from_bytes(&n_seed);
        let e = SigningKey::from_bytes(&e_seed);
        let external_atoms = input["external_atoms"]
            .as_str()
            .ok_or("S06_EXTERNAL_AMOUNT")?
            .parse::<u128>()
            .map_err(|_| "S06_EXTERNAL_U128")?;
        let external_fee = input["external_fee_ceiling"]
            .as_str()
            .ok_or("S06_EXTERNAL_FEE")?
            .parse::<u128>()
            .map_err(|_| "S06_EXTERNAL_FEE_U128")?;
        let terms = Terms {
            format: Format::V1,
            protocol: Protocol::WholeSha256Htlc,
            context: native,
            native_asset: asset,
            native_atoms: amount,
            external: External::Evm {
                chain_id: 31337,
                genesis: policy.genesis,
                asset: EvmAsset::NativeCoin {},
                escrow: policy.escrow,
                escrow_code_hash: policy.escrow_code_hash,
                template: policy.selected_template(),
            },
            external_atoms,
            external_minimum: external_atoms,
            native_identity: n.verifying_key().to_bytes(),
            external_identity: e.verifying_key().to_bytes(),
            beneficiaries: Beneficiaries {
                native_claim: bob,
                native_refund: carol,
                external_claim: ExternalDestination::EvmAddress(address("alice")?),
                external_refund: ExternalDestination::EvmAddress(address("bob")?),
            },
            fees: Fees {
                native_funding: NativeFee {
                    ceiling: fee,
                    payer: Role::NativeContributor,
                },
                native_claim: NativeFee {
                    ceiling: fee,
                    payer: Role::ExternalContributor,
                },
                native_refund: NativeFee {
                    ceiling: fee,
                    payer: Role::NativeContributor,
                },
                external_funding: ExternalFee {
                    ceiling: external_fee,
                    payer: Role::ExternalContributor,
                },
                external_claim: ExternalFee {
                    ceiling: external_fee,
                    payer: Role::NativeContributor,
                },
                external_refund: ExternalFee {
                    ceiling: external_fee,
                    payer: Role::ExternalContributor,
                },
                external_withdrawal: ExternalFee {
                    ceiling: external_fee,
                    payer: Role::NativeContributor,
                },
            },
            timing,
            hashlock: Sha256::digest(&*secret).into(),
            nonce,
            execution_policy: policy.selected_execution_digest(),
            finality_policy: policy.selected_finality_digest(),
            asset_behavior_policy: policy.selected_asset_behavior_digest(),
        };
        // Both independently retained approval selections precede negotiation.
        let ne = ck(
            ExpectedTerms::new(
                &terms,
                Role::NativeContributor,
                n.verifying_key().to_bytes(),
            ),
            "S06_CAROL_EXPECTED",
        )?;
        let ee = ck(
            ExpectedTerms::new(
                &terms,
                Role::ExternalContributor,
                e.verifying_key().to_bytes(),
            ),
            "S06_BOB_EXPECTED",
        )?;
        let signed = ck(
            ck(
                SignedOffer::create(terms.clone(), &n, &ne, now),
                "S06_CAROL_OFFER",
            )?
            .countersign(&e, &ee, now),
            "S06_BOB_ACCEPT",
        )?;
        let agreement_b64 = cec_api::encode(&ck(signed.canonical(), "S06_CANONICAL_TERMS")?);
        for (owner, actor, expected) in [(2, "carol", ne), (1, "bob", ee)] {
            save(
                &self
                    .root
                    .join("requests")
                    .join(format!("approve-{actor}.json")),
                &json!({"schema":"cec-swaps-s06-command-v1","label":format!("approve-{actor}"),"owner":owner,
                    "operation":Swap::Approve {agreement_b64:agreement_b64.clone(),expected_b64:cec_api::encode(&expected.encode_private()),
                        role:expected.role(),identity_hex:hex::encode(expected.identity())},"drop_native_ack":false}),
            )?;
        }
        // Carol's original secret stays in Carol's private owner directory. Bob
        // learns it only through the external adapter's fetched public calldata.
        ck(
            setup::write_new(&self.owner(2).join("swap-secret"), &*secret),
            "S06_CAROL_SECRET",
        )?;
        save(
            &output,
            &json!({"schema":"cec-swaps-s06-selected-trade-v1","terms":terms,
            "terms_digest":hex::encode(ck(terms.digest(),"S06_DIGEST")?),"genesis_principal_and_fee_verified":true,"genesis_inputs":genesis_inputs}),
        )
    }
}

#[test]
#[ignore = "exact S06 controller, matching artifacts and actual native/EVM services required"]
fn native_swaps_s06_phase() {
    let result = (|| -> Check {
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S06_ROOT").ok_or("S06_ROOT")?);
        need(
            cec_core::pndr_swaps_s06_binding::is_fixture_root(&root),
            "S06_EXACT_ROOT",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S06_PHASE").map_err(|_| "S06_PHASE")?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.swaps_s06_journey()
                && run.genesis.ledger().descriptor().swaps_s06_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S06_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 5,
            "S06_ACTUAL_PROFILE_AND_FIVE_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S06_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S06_HEIGHT")?;
        match phase.as_str() {
            "create" => run.create(),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "trade-requests" => run.s06_trade_requests(target),
            "query-original-fund-r3" => run.s06_r3_original_fund_query(target),
            "query-original-fund" => run.s06_original_fund_query(target, 0),
            "query-original-fund-socket-corrected" => run.s06_original_fund_query(target, 1),
            "query-original-fund-after-admission" => run.s06_fund_post_admission_query(target),
            "command" => run.swaps_command(target),
            "snapshot" => run.swaps_snapshot(target),
            "transfer" => run.swaps_transfer(target),
            _ => Err("S06_UNKNOWN_PHASE".into()),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S06_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S06_PHASE_FAILED");
    println!("SWAPS_S06_PHASE_PASS");
}
