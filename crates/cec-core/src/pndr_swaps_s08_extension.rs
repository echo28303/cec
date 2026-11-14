//! One reviewed r2 operational extension. Static DATA only: neither this permit
//! nor its digest supplies a clock, signing authority, funds, or a payment.
use crate::{Error, Id, Result, cj};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const RUN_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/swaps-s01-source/.local/CEC-SWAPS/S08/r2";
pub const SCHEMA: &str = "cec-swaps-s08-operational-extension-permit-v1";
pub const CLOCK_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v2";
pub const CLOCK_LEASE_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v3";
pub const CLOCK_RUN3_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v4";
pub const CLOCK_RUN4_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v5";
pub const RUN4_PREDECESSOR_CLOCK_SHA256: &str = RUN3_PREDECESSOR_CLOCK_SHA256;
pub const SUCCESSOR_SCHEMA: &str = "cec-swaps-s08-operational-extension-successor-v1";
pub const TAIL_SUCCESSOR_SCHEMA: &str = "cec-swaps-s08-operational-tail-height-successor-v1";
pub const TAIL_SUCCESSOR_PERMIT_SHA256: &str =
    "01f571735b046257e179575cfa1ab06a5b53cd24337de215d83330484141e235";
pub const TAIL_SUCCESSOR_PERMIT_DIGEST_HEX: &str =
    "42d630d11559f95864de8d391d0f1f8ac0199c0d442253853d5d87b3211b7a12";
pub const TAIL_CHECKPOINT_HEIGHT: u64 = 4961;
pub const TAIL_CHECKPOINT_BLOCK_HEX: &str =
    "77fa1c93d051b6e65b9aae9f847fc89148b4c977b4876198659df0d92c5f4b01";
pub const TAIL_CHECKPOINT_HEADER_HEX: &str =
    "71027320cf686bb80a682b1ab4278e9e0f03f273130c7ace87e01331a9c3c9f4";
pub const TAIL_CHECKPOINT_STATE_HEX: &str =
    "bfcfeb75b854f749bbf211a7d1677df41a6a700abc23cafd248a3710af4fa3c6";
pub const TAIL_PREDECESSOR_CLOCK_SHA256: &str =
    "f21703ad9ec72780caed1f3f8e666b91d755f3330de6b918f02984cd68040725";
pub const TAIL_MAX_NATIVE_HEIGHT: u64 = 6144;
pub const TAIL_MONITOR_MAX_HEIGHT: u64 = 6143;
pub const CLOCK_RUN5_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v6";
pub const CLOCK_FURTHER_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v7";
/// The separately approved single original-Contact continuation, never a sixth
/// allocation from either historical five-run master.
pub const CLOCK_CONTACT_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v8";
/// One prospective time/artifact correction; financial consumption remains r14's.
pub const CLOCK_CONTACT_SUCCESSOR_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v9";
/// One closed NS2 window after the actually installed ordinal-12 lease.
pub const CLOCK_CONTACT_NS2_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v10";
/// One prospective NS3 window after the installed ordinal-13 lease. The
/// checkpoint comes from all four retained committed state/blockstore records,
/// independently checked against their signed block, not last-signed hints.
pub const CLOCK_CONTACT_NS3_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v11";
/// One closed receive/accounting window. The master and confirmed payment are
/// retained history; this clock grants no new reconstruction or spending slot.
pub const CLOCK_CONTACT_NS4_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v12";
pub const CONTACT_NS4_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r18.json";
/// Exact prospective receive-only owner record, pinned before role selection.
pub const CONTACT_NS4_TIME_OWNER_SHA256: &str =
    "a00479e6650e5c00b1f06f8f6d1be572311f02ff474bbd83e4d5f9057662f5ed";
pub const CONTACT_NS4_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_NS4_PREDECESSOR_CLOCK_SHA256: &str =
    "a67c8d01fb6385a2e758d8cb26b502859b76dfe69c8167a7715e31cb3ac37a37";
pub const CONTACT_NS4_PREDECESSOR_SELECTION_SHA256: &str =
    "e9bb66de54a95f435a12efd05287ec920e8fb2e531fd11295d4d32b976f357fc";
pub const CONTACT_NS4_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794523695853024568.json";
pub const CONTACT_NS4_PREDECESSOR_CLEANUP_SHA256: &str =
    "c6ad4e9eb23e1bb273b0e1944fcce0c7cf893ee2721d21dad1160ab3e2f10e7c";
pub const CONTACT_NS4_AFTER_UNIX: u64 = 1794523695;
pub const CONTACT_NS4_CHECKPOINT_HEIGHT: u64 = 5599;
pub const CONTACT_NS4_CHECKPOINT_BLOCK_HEX: &str =
    "0d9d52f5f61a37dddb97a4a2addec38b81e5d7682cb51763dfafed59acd420a9";
pub const CONTACT_NS4_CHECKPOINT_STATE_HEX: &str =
    "9c2ec4850f4bc004e04ce61f5735e60c22306cbc056354c8e3c91c7fcf0635b2";
/// Corrected-provider adoption after the installed NS4 receiving lease.
pub const CLOCK_CONTACT_NS5_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v13";
pub const CONTACT_NS5_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r19.json";
/// Exact prospective receive-only owner record, pinned before role selection.
pub const CONTACT_NS5_TIME_OWNER_SHA256: &str =
    "704a7bf80fa6c3bb73e61d6ec33f2000007d78dfee98a6f553fac43e24505359";
pub const CONTACT_NS5_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_NS5_PREDECESSOR_CLOCK_SHA256: &str =
    "52378ae18faa7f0c748c45c2d3d5d95e2cb09499d0304e3b66d3d473fe0d9ff9";
pub const CONTACT_NS5_PREDECESSOR_SELECTION_SHA256: &str =
    "78f6147e9072706fb3770501e6568f4260f4927ffe0241a61710cd839473f9c1";
pub const CONTACT_NS5_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794542516656180362.json";
pub const CONTACT_NS5_PREDECESSOR_CLEANUP_SHA256: &str =
    "74c154d59556cf92de7213095f43dc24faae46a8c9e316d6b5aba69ff73373aa";
pub const CONTACT_NS5_AFTER_UNIX: u64 = 1794542516;
pub const CONTACT_NS5_CHECKPOINT_HEIGHT: u64 = 5599;
pub const CONTACT_NS5_CHECKPOINT_BLOCK_HEX: &str =
    "0d9d52f5f61a37dddb97a4a2addec38b81e5d7682cb51763dfafed59acd420a9";
pub const CONTACT_NS5_CHECKPOINT_STATE_HEX: &str =
    "9c2ec4850f4bc004e04ce61f5735e60c22306cbc056354c8e3c91c7fcf0635b2";
/// Corrected receiving-namespace adoption after the installed NS5 receiving lease.
pub const CLOCK_CONTACT_NS6_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v14";
pub const CONTACT_NS6_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r20.json";
/// Exact prospective receive-only owner record, pinned before role selection.
pub const CONTACT_NS6_TIME_OWNER_SHA256: &str =
    "3c34714fea5afb21f34f1b1c3a1233aa3e20ef6e435261c2b2582f1b29f58d6a";
pub const CONTACT_NS6_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_NS6_PREDECESSOR_CLOCK_SHA256: &str =
    "38797f684e1763d2cac1dd763d3e09e99ce0c06256c54ff368e3449f4e175868";
pub const CONTACT_NS6_PREDECESSOR_SELECTION_SHA256: &str =
    "251580d7a6f60a53099d05a315050679e12e9b7d0b680475a788f8def4d37f01";
pub const CONTACT_NS6_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794564601348571233.json";
pub const CONTACT_NS6_PREDECESSOR_CLEANUP_SHA256: &str =
    "66aca1450a308b4101aec8b2d6a1f5610cfc604b0d1f7ccde7fc2eed2b64981f";
pub const CONTACT_NS6_AFTER_UNIX: u64 = 1794564601;
pub const CONTACT_NS6_CHECKPOINT_HEIGHT: u64 = 5623;
pub const CONTACT_NS6_CHECKPOINT_BLOCK_HEX: &str =
    "f56f6601714332ec8c11f3e44cb02db847108039272b56222820962b208a7ffd";
pub const CONTACT_NS6_CHECKPOINT_STATE_HEX: &str =
    "59748ad83ec22d3aa73db0203cee453e8f18b9f405bb21a68b2766d3294ae59d";
pub const CLOCK_CONTACT_NS7_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v15";
pub const CONTACT_NS7_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r21.json";
/// Exact prospective receive-only owner record, pinned before role selection.
pub const CONTACT_NS7_TIME_OWNER_SHA256: &str =
    "29a2dec563031fc8c4649767a1ffc7a48c9e60f25918f0a0fcd2251e17aeec76";
pub const CONTACT_NS7_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_NS7_PREDECESSOR_CLOCK_SHA256: &str =
    "b1956b3af5fa581e9fae4cca2caaaaae493d0ef5abebd25792557aef786363a4";
pub const CONTACT_NS7_PREDECESSOR_SELECTION_SHA256: &str =
    "27547cf433cfd4f3667ad747f50323e8e2e3b96ac18c414af64d09d46017e777";
pub const CONTACT_NS7_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794577156813343059.json";
pub const CONTACT_NS7_PREDECESSOR_CLEANUP_SHA256: &str =
    "29d9ef6040c8e2cae4931e8cbb417db6f2aed754645690baac1e52135064237a";
pub const CONTACT_NS7_AFTER_UNIX: u64 = 1794577156;
pub const CONTACT_NS7_CHECKPOINT_HEIGHT: u64 = 5641;
pub const CONTACT_NS7_CHECKPOINT_BLOCK_HEX: &str =
    "c5dbafbe02bda3303f2663237aa654d38b900d688d694e39f445d361796e208b";
pub const CONTACT_NS7_CHECKPOINT_STATE_HEX: &str =
    "7563d845a8ffd4fb5daed53ab578c058d6d7fa1014ecd70d65fe78a667f7793d";
pub const CLOCK_CONTACT_NS8_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v16";
pub const CONTACT_NS8_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r22.json";
/// Exact prospective external-accounting-only owner record, pinned before role selection.
pub const CONTACT_NS8_TIME_OWNER_SHA256: &str =
    "497887b6c6b67bfe3893a2d5f7ed1c4c79e767ee43e71bc0be78678588513f1c";
pub const CONTACT_NS8_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_NS8_PREDECESSOR_CLOCK_SHA256: &str =
    "dab70b03efe1ab0599042ef8be1d79ebf53e4ff2241ffb8d8e6ac54bcfb7725d";
pub const CONTACT_NS8_PREDECESSOR_SELECTION_SHA256: &str =
    "ff09ce6b71860d4cf670c314cc07121eac69a36cc8b6a7a093f726c24039a909";
pub const CONTACT_NS8_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794584156328980117.json";
pub const CONTACT_NS8_PREDECESSOR_CLEANUP_SHA256: &str =
    "9d01d1be0dc6ca8b0e73221b379733a0e0fb2c881925aaf33516ddb898ca9a1b";
pub const CONTACT_NS8_AFTER_UNIX: u64 = 1794584156;
pub const CONTACT_NS8_CHECKPOINT_HEIGHT: u64 = 5733;
pub const CONTACT_NS8_CHECKPOINT_BLOCK_HEX: &str =
    "b91139c821bc2fd8683ecfb7f1b09a0777914dfe01a9199013bb47dc91f99957";
pub const CONTACT_NS8_CHECKPOINT_STATE_HEX: &str =
    "d5ab060e25ddd6f4043a8b6c887617bdae4541f0bcde1a53e0dfe1a8a6c6fee2";
pub const CLOCK_CONTACT_NS8_R1_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v17";
pub const CONTACT_NS8_R1_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r23.json";
/// Exact prospective external-accounting-only owner record, pinned before role selection.
pub const CONTACT_NS8_R1_TIME_OWNER_SHA256: &str =
    "99323027debbdd8ea521838eda211683b32753b3390768eb48f4f27641f297a2";
pub const CONTACT_NS8_R1_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256: &str =
    "39edc79d7eab23b2d8c35e6b21886c824800cc077887971a254943327c945502";
pub const CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256: &str =
    "7f1c665ec1650100b49f2d2b5d8f6a3de874aa7ef390a9b93febac001242864e";
pub const CONTACT_NS8_R1_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794588336455143560.json";
pub const CONTACT_NS8_R1_PREDECESSOR_CLEANUP_SHA256: &str =
    "5bb8fdb68dd4595b9c1a08c99ff76264d2608471c5082b6612ad302abfd13004";
pub const CONTACT_NS8_R1_AFTER_UNIX: u64 = 1794588336;
pub const CONTACT_NS8_R1_CHECKPOINT_HEIGHT: u64 = 5783;
pub const CONTACT_NS8_R1_CHECKPOINT_BLOCK_HEX: &str =
    "5316c5f8c341236a47fd98904d7125f9979514ef7a86f1a0337bcd036c323af4";
pub const CONTACT_NS8_R1_CHECKPOINT_STATE_HEX: &str =
    "c399586352354a0879d76643f94f06a3b3575db565d22d7347b94bb740e49587";
/// One OBS2 adoption/observation window after the closed ordinal-20 lease.
/// This time/artifact selection never adds a financial grant.
pub const CLOCK_CONTACT_OBS2_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v18";
pub const CONTACT_OBS2_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r24.json";
pub const CONTACT_OBS2_TIME_OWNER_SHA256: &str =
    "112731ccd0c881a054e6dc06055fb5c5acb8d4e77dd61d96f88c1977585bb05a";
pub const CONTACT_OBS2_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256: &str =
    "608af244c6d3b0ed12462c4f95b93de33f79b7443bb52d55694c5137a9d9c1cf";
pub const CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256: &str =
    "cdd49cf1633368fcedb352a59a753dd86435d2353cb8dffa62f202d35a52e253";
pub const CONTACT_OBS2_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794592487498766408.json";
pub const CONTACT_OBS2_PREDECESSOR_CLEANUP_SHA256: &str =
    "b89a417558434b2202ce4ecba4a83cb239afe1d80294e67b7bba22b4ed4bc26d";
pub const CONTACT_OBS2_AFTER_UNIX: u64 = 1794592487;
pub const CONTACT_OBS2_CHECKPOINT_HEIGHT: u64 = 5848;
pub const CONTACT_OBS2_CHECKPOINT_BLOCK_HEX: &str =
    "9e3f0b31208fac5b78bc8aa703c8acd67ec18cb731c477961616d6b4db6bda5c";
pub const CONTACT_OBS2_CHECKPOINT_STATE_HEX: &str =
    "346a20eca64cab2c683342dc74d1c8f4e0fc066492fb4025698bcb7a6c6a1a0b";
/// One OBS3 adoption/observation window after the closed ordinal-21 lease.
/// This time/artifact selection never adds a financial grant.
pub const CLOCK_CONTACT_OBS3_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v19";
pub const CONTACT_OBS3_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r25.json";
pub const CONTACT_OBS3_TIME_OWNER_SHA256: &str =
    "81e4f5eaa924f817a2d5615afcb72ea220b8061dac4640ff09584a45e5790c9d";
pub const CONTACT_OBS3_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256: &str =
    "b3a1d707f2f01ccd4a9ad65dd6334d401bc385cd598872a1e1bcf1e740822f7d";
pub const CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256: &str =
    "c7e66dc73d7462c1ea363245aba1e7ed2441be2527011b8b7d02ba25ac4bad54";
pub const CONTACT_OBS3_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794614967281200417.json";
pub const CONTACT_OBS3_PREDECESSOR_CLEANUP_SHA256: &str =
    "b44517223c9d57e578dc89e2dd4a211d6a859764bb88efca0481dc20827d6989";
pub const CONTACT_OBS3_AFTER_UNIX: u64 = 1794614967;
pub const CONTACT_OBS3_CHECKPOINT_HEIGHT: u64 = 5892;
pub const CONTACT_OBS3_CHECKPOINT_BLOCK_HEX: &str =
    "a07c8040380ed4f5a122452f52cd9264dba23f19fcc560ff36956bbcca4f7d72";
pub const CONTACT_OBS3_CHECKPOINT_STATE_HEX: &str =
    "2d49d497cd547f1815c61986dae7a2d00867f63dc945fdd4d4234fd3fb9d9dbe";
/// One OBS5 adoption/observation window after the closed ordinal-22 lease.
/// This time/artifact selection never adds a financial grant.
pub const CLOCK_CONTACT_OBS5_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v20";
pub const CONTACT_OBS5_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r26.json";
pub const CONTACT_OBS5_TIME_OWNER_SHA256: &str =
    "ccf7c04eed2e71bef0580cea9c23e457a53d1d5ab5d212204112ea46c06abd46";
pub const CONTACT_OBS5_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256: &str =
    "e8c4c35fdbdb2d72ea07d52815429b8076bdf8857c2c92120267cc9690162eba";
pub const CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256: &str =
    "366c3f6c578424921bfd23821e7852bb9506da949a499be77724e2da57a6af24";
pub const CONTACT_OBS5_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794619945690617554.json";
pub const CONTACT_OBS5_PREDECESSOR_CLEANUP_SHA256: &str =
    "d996c72c7613b21cf6de18a91322a2e5efb224425045897b9dbbe37a636eb931";
pub const CONTACT_OBS5_AFTER_UNIX: u64 = 1794619945;
pub const CONTACT_OBS5_CHECKPOINT_HEIGHT: u64 = 5928;
pub const CONTACT_OBS5_CHECKPOINT_BLOCK_HEX: &str =
    "19b4fa0dca0a37a6abccea2be94397ea31e37a42e8b7e0c163c80c2c06cc5b07";
pub const CONTACT_OBS5_CHECKPOINT_STATE_HEX: &str =
    "a7595a4fc426bfceca3367fa4e9fb02cdee447a5fd0c4cb5ef5bb297a8d0871f";
/// One OBS6 adoption/observation window after the closed ordinal-23 lease.
/// This time/artifact selection never adds a financial grant.
pub const CLOCK_CONTACT_OBS6_SCHEMA: &str = "cec-swaps-s08-operational-extension-clock-v21";
pub const CONTACT_OBS6_TIME_OWNER_FILE: &str = "s08-intake-only-time-artifact-successor-r27.json";
pub const CONTACT_OBS6_TIME_OWNER_SHA256: &str =
    "a062a131aa4c257ed4764f8e36e53f93f7a8a28e74311a7146c2f1877429f12c";
pub const CONTACT_OBS6_CONFIRMED_TRANSFER_SHA256: &str =
    "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
pub const CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256: &str =
    "27b01236b1b8aec6a218e9a861878f09c7373cd0b652a568074fd4e3887074cb";
pub const CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256: &str =
    "a0ec947b6ffd5853820401fe8bdc151fc84b03bd77ad51a026ce4550430fa687";
pub const CONTACT_OBS6_PREDECESSOR_CLEANUP_FILE: &str = "cleanup-1794627957419068643.json";
pub const CONTACT_OBS6_PREDECESSOR_CLEANUP_SHA256: &str =
    "e19ca83eb1077e822630344f1135baba5ebfcd00502bf711d40a2cedade371fb";
pub const CONTACT_OBS6_AFTER_UNIX: u64 = 1794627957;
pub const CONTACT_OBS6_CHECKPOINT_HEIGHT: u64 = 5968;
pub const CONTACT_OBS6_CHECKPOINT_BLOCK_HEX: &str =
    "031c72f598bfc701e873f4b5ca2514b77ed14ff1fcd957fcf02cdac574ab286e";
pub const CONTACT_OBS6_CHECKPOINT_STATE_HEX: &str =
    "b29338ed1e26c86552dc7ab7b7f8a8ab529b8fafcadb7daba96a614680c7309e";
pub const CONTACT_NS3_TIME_OWNER_FILE: &str =
    "s08-original-transfer-time-artifact-successor-r17.json";
pub const CONTACT_NS3_TIME_OWNER_SHA256: &str =
    "1a9afd5f07a4e8db3192c52c974f0c49a13a35d9e94f2e7ef8ab9cda6cfdf622";
pub const CONTACT_NS3_FAILED_CLOCK_SHA256: &str =
    "cc19937ca28bccb929447117a5bb67f13295181db3f56625a39b67bdb31878bc";
pub const CONTACT_NS3_FAILED_SELECTION_SHA256: &str =
    "3fa5aa2e4e43814c33954fd8871402f184f9732745ad71ce745f0ed91cfa8035";
pub const CONTACT_NS3_FAILED_CLEANUP_FILE: &str = "cleanup-1794504905032195056.json";
pub const CONTACT_NS3_FAILED_CLEANUP_SHA256: &str =
    "9356995a98665df857124ddce40412780082c2b4cc65bf9f559f20d082cf7621";
pub const CONTACT_NS3_AFTER_UNIX: u64 = 1794504905;
pub const CONTACT_NS3_CHECKPOINT_HEIGHT: u64 = 5075;
pub const CONTACT_NS3_CHECKPOINT_BLOCK_HEX: &str =
    "30c5a3bf5b8155111eea8bfc64eb8cb3998d27af0d8647f4b5939cf5ffa957ed";
pub const CONTACT_NS3_CHECKPOINT_STATE_HEX: &str =
    "396e9e3d6d1e9bc1ff9ba1a02f40869472d01699d18f452f95b307620656c081";
pub const CONTACT_NS2_TIME_OWNER_FILE: &str =
    "s08-original-transfer-time-artifact-successor-r16.json";
pub const CONTACT_NS2_TIME_OWNER_SHA256: &str =
    "aaaff14f2045bba5eba52dbbcc5cb5da360a9ec595a84e1819474fe82d6d7bd6";
pub const CONTACT_NS2_FAILED_CLOCK_SHA256: &str =
    "f04e7721aa9264642e66de17402701aa0a57c9c5d5adf4d958d77674fdc3f5e5";
pub const CONTACT_NS2_FAILED_SELECTION_SHA256: &str =
    "374732dc1956be3876cc075c17699f9a9bea7b2a2215a25576ae90c1888db24f";
pub const CONTACT_NS2_FAILED_CLEANUP_FILE: &str = "cleanup-1794501210966547642.json";
pub const CONTACT_NS2_FAILED_CLEANUP_SHA256: &str =
    "3b8249d0ad45327bf15afbdac568c96cfa276a09a902533fd4a63864402ff54b";
pub const CONTACT_NS2_AFTER_UNIX: u64 = 1794501210;
pub const CONTACT_NS2_CHECKPOINT_HEIGHT: u64 = 5012;
pub const CONTACT_NS2_CHECKPOINT_BLOCK_HEX: &str =
    "55581ccf6388e32cde164edc845388260afc18da9db3e7e9699a0f3d8df838b4";
pub const CONTACT_NS2_CHECKPOINT_STATE_HEX: &str =
    "8b576b151de8d72eb270ec47723f23bb85967c0d9ed797d985eee04f8bea36dc";
pub const CONTACT_SUCCESSOR_TIME_OWNER_FILE: &str =
    "s08-original-transfer-time-artifact-successor-r15.json";
pub const CONTACT_SUCCESSOR_TIME_OWNER_SHA256: &str =
    "fc89ff44922db85185ea8ce5e242f218f7c8301266f53ab47966fbb7ceb07d7c";
pub const CONTACT_FAILED_CLOCK_SHA256: &str =
    "a2bc30ebd92fd01bc5dbdabdcdc173bd05db5bbdc5c8acbcd00da30ddf8d8689";
pub const CONTACT_FAILED_SELECTION_SHA256: &str =
    "42309e730ca4e470ff1ef2e9578539028e16f1675f2d2fa1fffca66073a0a318";
pub const CONTACT_FAILED_CLEANUP_SHA256: &str =
    "0121fc48b911c89cd4292b6b609c30f5a2fd4ea01c966a772a9edfe1357c52b9";
pub const CONTACT_PREPARATION_RECEIPT_SHA256: &str =
    "ba6d6a1806be71e18db1bf25590cf7bf296ce3ac96432d0415480aebac7eb336";
pub const CONTACT_MASTER_FILE: &str = "s08-original-transfer-owner-amendment-r14.json";
pub const CONTACT_MASTER_SHA256: &str =
    "4c78f2ae6261755bf5618cf68955eeeebc6d25646bdb218de227d863169c813b";
pub const CONTACT_PREDECESSOR_CLOCK_SHA256: &str =
    "de272cb55a254a35fa797bcbf4460aeeb2c785473ef903ba6a1a295aa16f427f";
pub const FURTHER_MASTER_SHA256: &str =
    "a40996ad287164b2f6ba3d31119457e6dfea7fecb79b9cdc538ca42d63ab831c";
pub const FURTHER_PREDECESSOR_CLOCK_SHA256: &str =
    "a0d3ed8af9897f0db330bbf412d53dbf15ef89fb5db27da011b3482dda826588";
pub const FURTHER_CHECKPOINT_HEIGHT: u64 = 4129;
pub const FURTHER_CHECKPOINT_BLOCK_HEX: &str =
    "37990b65490315c0b8638646b82f87251ec44b910b5a02c60f55cf1858c9f935";
pub const FURTHER_CHECKPOINT_STATE_HEX: &str =
    "972534af0a290f4dc398dc133098faf4bf3e7dac8a8c1f6dbf5a5d7c05b3ccc7";
/// A single diagnosed artifact correction within the unchanged r15 clock.
/// These records never extend time or create a financial reconstruction grant.
pub const STORE_CORRECTION_AUTHORITY_FILE: &str =
    "s08-r15-store-artifact-correction-authority.json";
pub const STORE_CORRECTION_AUTHORITY_SHA256: &str =
    "02bb43a4ccbca3bb7987eefb7c7b742ec7b1d9c85c509a89644dde6c8f10a375";
pub const STORE_CORRECTION_CLOCK_SHA256: &str =
    "f04e7721aa9264642e66de17402701aa0a57c9c5d5adf4d958d77674fdc3f5e5";
pub const STORE_CORRECTION_ORIGINAL_SELECTION_SHA256: &str =
    "736277ae927f8e463ef0b75ee41580f3bb7c0fe79290bed34295f91afb51a7db";
pub const STORE_CORRECTION_CLEANUP_FILE: &str = "cleanup-1794498986803438756.json";
pub const STORE_CORRECTION_CLEANUP_SHA256: &str =
    "c9a691ac51af057e89eaee68c5d8df86ff8aaf8a84b9a881d8be848396a1f16c";
pub const STORE_CORRECTION_FAILED_NODE_SHA256: &str =
    "62719af91d6f0307b09c9acd67664cf1c7f3f4857f9219bda658994ded4d1fbc";

/// Pure correction DATA validation. The returned identity belongs to the
/// unchanged financial clock; callers separately pin the corrected artifacts.
pub fn store_corrected_clock_selection(
    selection_raw: &[u8],
    authority_raw: &[u8],
    clock_raw: &[u8],
    original_selection_raw: &[u8],
    cleanup_raw: &[u8],
    roles_raw: &[u8],
) -> Result<Id> {
    for (raw, expected) in [
        (authority_raw, STORE_CORRECTION_AUTHORITY_SHA256),
        (clock_raw, STORE_CORRECTION_CLOCK_SHA256),
        (
            original_selection_raw,
            STORE_CORRECTION_ORIGINAL_SELECTION_SHA256,
        ),
        (cleanup_raw, STORE_CORRECTION_CLEANUP_SHA256),
    ] {
        if <Id>::from(Sha256::digest(raw)) != id(expected)? {
            return Err(Error::InvalidAuthorization);
        }
    }
    let selected = cj::parse_unique(selection_raw, 1 << 20)?;
    let original = cj::parse_unique(original_selection_raw, 1 << 20)?;
    let roles = cj::parse_unique(roles_raw, 1 << 20)?;
    let paths = OperationalExecutionPaths::store_corrected();
    let exact = |name: &str| {
        std::path::Path::new(RUN_ROOT)
            .join(name)
            .to_string_lossy()
            .into_owned()
    };
    if selected["schema"] != "cec-swaps-s08-operational-extension-selection-v1"
        || selected["root"] != RUN_ROOT
        || selected["owner_decision_sha256"] != DECISION_SHA256
        || selected["permit"] != original["permit"]
        || selected["roles"]["path"] != exact(&paths.roles)
        || selected["roles"]["sha256_hex"] != hex::encode(Sha256::digest(roles_raw))
        || selected["source_head"] == original["source_head"]
        || selected["source_head"].as_str().is_none_or(|s| {
            s.len() != 40
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        || selected["node"] != roles["node"]
        || selected["generator"] != roles["generator"]
        || selected["node"]["sha256_hex"] == STORE_CORRECTION_FAILED_NODE_SHA256
        || selected["node"]["sha256_hex"]
            == "7b4defd87896cc569b8e7066111670617129c5b24616c9082a0c5ff09488411e"
        || selected["node"] == original["node"]
    {
        return Err(Error::InvalidAuthorization);
    }
    id(STORE_CORRECTION_ORIGINAL_SELECTION_SHA256)
}

/// Bounded metadata loading for the explicit correction route. Historical
/// clock parsing and stored grant replay remain pure and never call this.
fn store_correction_file(name: &str, maximum: u64) -> Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let path = std::path::Path::new(RUN_ROOT).join(name);
    let fail = |_| Error::InvalidAuthorization;
    if path.canonicalize().map_err(fail)? != path {
        return Err(Error::InvalidAuthorization);
    }
    let metadata = std::fs::symlink_metadata(&path).map_err(fail)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > maximum
        || metadata.mode() & 0o022 != 0
        || metadata.uid() != std::fs::metadata(RUN_ROOT).map_err(fail)?.uid()
    {
        return Err(Error::InvalidAuthorization);
    }
    std::fs::read(path).map_err(fail)
}
/// Finite exact-r2 file selection; no mutable active pointer or open-ended run.
#[derive(Clone, Debug)]
pub struct OperationalExecutionPaths {
    pub ordinal: u8,
    pub selection: String,
    pub roles: String,
    pub clock: String,
    pub reader_adoption: String,
    pub query: String,
    pub pin: String,
    pub time_owner: String,
}
impl OperationalExecutionPaths {
    pub fn permit_file(&self) -> &'static str {
        match self.ordinal {
            1..=4 => "s08-operational-extension-permit.json",
            5..=8 => "s08-operational-extension-run5-permit.json",
            _ => "s08-operational-extension-tail-permit.json",
        }
    }
    pub fn for_ordinal(ordinal: u8) -> Result<Self> {
        if !(1..=24).contains(&ordinal) {
            return Err(Error::InvalidAuthorization);
        }
        let revision = ordinal + 3;
        Ok(Self {
            ordinal,
            // Initial r17/r18 artifacts remain frozen after prestart refusals.
            // Each exact correction keeps its original clock and financial
            // lineage; no retained writer had started on the rejected route.
            selection: if ordinal == 24 {
                "s08-operational-extension-selection-r27-checked.json".into()
            } else if ordinal == 23 {
                "s08-operational-extension-selection-r26-checked.json".into()
            } else if ordinal == 22 {
                "s08-operational-extension-selection-r25-checked.json".into()
            } else if ordinal == 21 {
                "s08-operational-extension-selection-r24-checked.json".into()
            } else if ordinal == 20 {
                "s08-operational-extension-selection-r23-checked.json".into()
            } else if ordinal == 19 {
                "s08-operational-extension-selection-r22-checked.json".into()
            } else if ordinal == 18 {
                "s08-operational-extension-selection-r21-checked.json".into()
            } else if ordinal == 17 {
                "s08-operational-extension-selection-r20-checked.json".into()
            } else if ordinal == 16 {
                "s08-operational-extension-selection-r19-checked.json".into()
            } else if ordinal == 15 {
                "s08-operational-extension-selection-r18-checked.json".into()
            } else if ordinal == 14 {
                "s08-operational-extension-selection-r17-ready.json".into()
            } else {
                format!("s08-operational-extension-selection-r{revision}.json")
            },
            roles: if ordinal == 24 {
                "s08-operational-extension-roles-r27-checked.json".into()
            } else if ordinal == 23 {
                "s08-operational-extension-roles-r26-checked.json".into()
            } else if ordinal == 22 {
                "s08-operational-extension-roles-r25-checked.json".into()
            } else if ordinal == 21 {
                "s08-operational-extension-roles-r24-checked.json".into()
            } else if ordinal == 20 {
                "s08-operational-extension-roles-r23-checked.json".into()
            } else if ordinal == 19 {
                "s08-operational-extension-roles-r22-checked.json".into()
            } else if ordinal == 18 {
                "s08-operational-extension-roles-r21-checked.json".into()
            } else if ordinal == 17 {
                "s08-operational-extension-roles-r20-checked.json".into()
            } else if ordinal == 16 {
                "s08-operational-extension-roles-r19-checked.json".into()
            } else if ordinal == 15 {
                "s08-operational-extension-roles-r18-checked.json".into()
            } else if ordinal == 14 {
                "s08-operational-extension-roles-r17-ready.json".into()
            } else {
                format!("s08-operational-extension-roles-r{revision}.json")
            },
            clock: format!("s08-operational-extension-started-r{revision}.json"),
            reader_adoption: if ordinal == 24 {
                "s08-operational-extension-reader-adoption-r27-checked.json".into()
            } else if ordinal == 23 {
                "s08-operational-extension-reader-adoption-r26-checked.json".into()
            } else if ordinal == 22 {
                "s08-operational-extension-reader-adoption-r25-checked.json".into()
            } else if ordinal == 21 {
                "s08-operational-extension-reader-adoption-r24-checked.json".into()
            } else if ordinal == 20 {
                "s08-operational-extension-reader-adoption-r23-checked.json".into()
            } else if ordinal == 19 {
                "s08-operational-extension-reader-adoption-r22-checked.json".into()
            } else if ordinal == 18 {
                "s08-operational-extension-reader-adoption-r21-checked.json".into()
            } else if ordinal == 17 {
                "s08-operational-extension-reader-adoption-r20-checked.json".into()
            } else if ordinal == 16 {
                "s08-operational-extension-reader-adoption-r19-checked.json".to_owned()
            } else if ordinal == 15 {
                "s08-operational-extension-reader-adoption-r18-checked.json".to_owned()
            } else if ordinal == 14 {
                "s08-operational-extension-reader-adoption-r17-ready.json".to_owned()
            } else if ordinal == 12 {
                "s08-operational-extension-reader-adoption-r15-checked.json".to_owned()
            } else {
                format!("s08-operational-extension-reader-adoption-r{revision}.json")
            },
            query: format!("s08-operational-extension-query-r{revision}.json"),
            pin: format!("swap-s08-operational-effect-lease-r{revision}.json"),
            time_owner: if ordinal == 24 {
                CONTACT_OBS6_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 23 {
                CONTACT_OBS5_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 22 {
                CONTACT_OBS3_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 21 {
                CONTACT_OBS2_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 20 {
                CONTACT_NS8_R1_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 19 {
                CONTACT_NS8_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 18 {
                CONTACT_NS7_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 17 {
                CONTACT_NS6_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 16 {
                CONTACT_NS5_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 15 {
                CONTACT_NS4_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 14 {
                CONTACT_NS3_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 13 {
                CONTACT_NS2_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 12 {
                CONTACT_SUCCESSOR_TIME_OWNER_FILE.to_owned()
            } else if ordinal == 11 {
                CONTACT_MASTER_FILE.to_owned()
            } else {
                format!(
                    "protected-claim-operational-extension-time-owner-decision-r{revision}.json"
                )
            },
        })
    }
    pub fn store_corrected() -> Self {
        let mut paths = Self::for_ordinal(12).expect("fixed ordinal");
        paths.selection = "s08-operational-extension-selection-r15-store-corrected.json".into();
        paths.roles = "s08-operational-extension-roles-r15-store-corrected.json".into();
        paths.reader_adoption =
            "s08-operational-extension-reader-adoption-r15-store-corrected.json".into();
        paths
    }
    pub fn is_store_corrected(&self) -> bool {
        self.ordinal == 12 && self.selection == Self::store_corrected().selection
    }
    pub fn clock_selection_digest(&self, selection_raw: &[u8]) -> Result<Id> {
        if !self.is_store_corrected() {
            return Ok(Sha256::digest(selection_raw).into());
        }
        if store_correction_file(&self.selection, 1 << 20)? != selection_raw {
            return Err(Error::InvalidAuthorization);
        }
        store_corrected_clock_selection(
            selection_raw,
            &store_correction_file(STORE_CORRECTION_AUTHORITY_FILE, 131072)?,
            &store_correction_file("s08-operational-extension-started-r15.json", 16384)?,
            &store_correction_file("s08-operational-extension-selection-r15.json", 1 << 20)?,
            &store_correction_file(STORE_CORRECTION_CLEANUP_FILE, 131072)?,
            &store_correction_file(&self.roles, 1 << 20)?,
        )
    }
    pub fn from_selection(path: &std::path::Path) -> Result<Self> {
        let corrected = Self::store_corrected();
        if path == std::path::Path::new(RUN_ROOT).join(&corrected.selection) {
            return Ok(corrected);
        }
        (1..=24)
            .find_map(|n| {
                let p = Self::for_ordinal(n).ok()?;
                (path == std::path::Path::new(RUN_ROOT).join(&p.selection)).then_some(p)
            })
            .ok_or(Error::InvalidAuthorization)
    }
    pub fn selected() -> Result<Self> {
        Self::from_selection(&std::path::PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION")
                .ok_or(Error::InvalidAuthorization)?,
        ))
    }
}
pub const RUN5_PREDECESSOR_CLOCK_SHA256: &str =
    "793d256eb431ed389c1d2178579d9a1fb833df4043c6e64718d7cca9db26c62d";
pub const BASE_PERMIT_SHA256: &str =
    "2a8a92617a63b14e6e2a06c49b244b5a650ade21f7a624d751b2ec46058e3138";
pub const BASE_PERMIT_DIGEST_HEX: &str =
    "4357a8f705d7330ea7a85ceaa8966cd91d0db139ed829b1d4800347248e5735a";
pub const SUCCESSOR_PERMIT_SHA256: &str =
    "e7d87834de4a1b612c3c61f4ffec08373f56f780919fde07c1fdf23ca3ac5041";
pub const SUCCESSOR_PERMIT_DIGEST_HEX: &str =
    "0db5cbef3bcc0e5d59dfed2985b00a0f9c239d6bfb88f467b5b3c9fe72af1b50";
pub const RUN5_CHECKPOINT_HEIGHT: u64 = 4081;
pub const RUN5_CHECKPOINT_BLOCK_HEX: &str =
    "159604dc0a531ee0545094293e5163bb3a7fc383a0a1f462be0ede174530516e";
pub const RUN5_CHECKPOINT_HEADER_HEX: &str =
    "ce27de5a1de2269897aaf96a1660099efe6c9f0a5939688295106c4821fe5078";
pub const RUN5_CHECKPOINT_STATE_HEX: &str =
    "79e8c032db91ee741c9316b902da95e228ebb8e90ecf16eb4907f1e5bc7ade14";
pub const EFFECT_CLOCK_SCHEMA: &str = CLOCK_LEASE_SCHEMA;
pub const RUN3_PREDECESSOR_CLOCK_SHA256: &str =
    "7f6f237e6e23384d04ef270776868083f6e2d365e985ce10a8f9febbc1f4e6e6";
pub const RUN3_CHECKPOINT_HEIGHT: u64 = 4064;
pub const RUN3_CHECKPOINT_BLOCK_HEX: &str =
    "a3e681dcf70f993e368a93c3aa49d844e20c94f51772806ad7efba3b0672a831";
pub const RUN3_CHECKPOINT_STATE_HEX: &str =
    "6ea9f3a055e1e74cfd102ed7ef23233a82f289c2ec1817039cc3e5f6b889529e";
pub const EFFECT_MASTER_SHA256: &str =
    "6238f3002190fa2006536d3a7564e21f0b50c131b7ea62a70ab1eff5fc9d2da9";
pub const EFFECT_CHECKPOINT_HEIGHT: u64 = 3951;
pub const EFFECT_CHECKPOINT_BLOCK_HEX: &str =
    "1f0b77d4e2d53104b03e500c1918b3feff4052517f9bda0c4d946c574028a345";
pub const EFFECT_CHECKPOINT_STATE_HEX: &str =
    "877312c1308d723211ec55361762914441e2a2f75ad38f3dc49b2e234e863ca4";
pub const ACTIVATION_HEIGHT: u64 = 3826;
pub const PRIOR_HANDOVERS: u8 = 8;
pub const MAX_HANDOVERS: u8 = 14;
pub const MAX_NATIVE_HEIGHT: u64 = 4608;
pub const MONITOR_MAX_HEIGHT: u64 = 4607;
pub const JOURNAL_MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub const MAX_PERMIT_BYTES: usize = 16 * 1024;
pub const DECISION_SHA256: &str =
    "0f4c532d8615eea6af51e1f548c61afda415a5b58e4d3ed2f5e3538d5fb73bc8";
// Filled from the independently replayed stopped anchor, never a header's
// previous application hash disguised as the post-height state.
pub const ANCHOR_STATE_HASH_HEX: &str =
    "670f540dcb7aae088d0981b4e61501441a189f9f0ec6b74ddaf87f0bdc370251";
pub const PUBLICATION_PAIR_ID_HEX: &str =
    "89534a22514b5953695f6725d3afed6b6f9c40701a66a24f8d7597b730d84210";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub height: u64,
    pub block_hash: Id,
    pub header_app_hash: Id,
    pub state_hash: Id,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationalCheckpoint {
    pub height: u64,
    pub block_hash: Id,
    pub state_hash: Id,
}
/// Checked-clock metadata. These fields alone grant no effect authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationalEffectLeaseBinding {
    pub master_authorization_sha256: Id,
    pub run_ordinal: u8,
    pub predecessor_clock_sha256: Id,
    pub checkpoint: OperationalCheckpoint,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalNamContext {
    pub bootstrap: Id,
    pub genesis: Id,
    pub proof: Id,
    pub policy: Id,
}
impl OriginalNamContext {
    pub fn operation_context(self) -> cec_nam::operation::Context {
        cec_nam::operation::Context {
            bootstrap: self.bootstrap,
            genesis: self.genesis,
            proof: self.proof,
            policy: self.policy,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalContext {
    pub network: Id,
    pub config: Id,
    pub profile: Id,
    pub genesis: Id,
    pub descriptor_sha256: Id,
    pub descriptor_identity: Id,
    pub engine_genesis_sha256: Id,
    pub suite: u32,
    pub nam: OriginalNamContext,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginalClaim {
    pub command: [u8; 16],
    pub native_command: Id,
    pub trade: Id,
    pub transaction: Id,
    pub candidate_sha256: Id,
    pub proof_sha256: Id,
    pub escrow: Id,
    pub consumption: Id,
    pub fee_nullifier: Id,
    pub consumed_marker_sha256: Id,
    pub consumed_pin_sha256: Id,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    schema: String,
    root: String,
    owner_decision_sha256: String,
    original_context: ContextWire,
    anchor: AnchorWire,
    original_claim: ClaimWire,
    publication_pair_identity: String,
    bounds: Bounds,
    scope: String,
    new_claim_proof_allowed: bool,
    new_financial_command_allowed: bool,
    onward_recipient: String,
    onward_amount: u64,
    onward_fee: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextWire {
    network: String,
    config: String,
    profile: String,
    genesis: String,
    descriptor_sha256: String,
    descriptor_identity: String,
    engine_genesis_sha256: String,
    suite: u32,
    nam_bootstrap: String,
    nam_genesis: String,
    nam_proof: String,
    nam_policy: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorWire {
    height: u64,
    block_hash: String,
    header_app_hash: String,
    state_hash: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimWire {
    command: String,
    native_command: String,
    trade: String,
    transaction: String,
    candidate_sha256: String,
    proof_sha256: String,
    escrow: String,
    consumption: String,
    fee_nullifier: String,
    consumed_marker_sha256: String,
    consumed_pin_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bounds {
    prior_handovers: u8,
    max_total_handovers: u8,
    native_max_height: u64,
    monitor_max_height: u64,
    total_seconds: u64,
    action_seconds: u64,
    cleanup_seconds: u64,
    full_tail_forecast_seconds: u64,
    late_tail_forecast_seconds: u64,
    block_interval_ms: u64,
    epoch_blocks: u64,
    journal_max_bytes: u64,
    reservation_rule: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOperationalExtension {
    identity: Id,
    raw: Vec<u8>,
    context: OriginalContext,
    anchor: Anchor,
    pair: Id,
    predecessor: Option<Box<VerifiedOperationalExtension>>,
}
fn id(raw: &str) -> Result<Id> {
    if raw.len() != 64
        || raw
            .bytes()
            .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
    {
        return Err(Error::Malformed);
    }
    let value: Id = hex::decode(raw)
        .map_err(|_| Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    if value == [0; 32] {
        return Err(Error::InvalidAuthorization);
    }
    Ok(value)
}
fn approved() -> Permit {
    Permit {
        schema: SCHEMA.into(),
        root: RUN_ROOT.into(),
        owner_decision_sha256: DECISION_SHA256.into(),
        original_context: ContextWire {
            network: "3aa96942b287f564427e297b6df2c85d76923e8b1da49c5492a91b2a6f0ce331".into(),
            config: "8a71edd7137adaebfb931b0ef1530aedf3ddc8487455cb0f3f94c409a2a305a9".into(),
            profile: "5a9b6fa1c3e0b8f5c5fd2778ed8d6e442799257d0259999b3b1a14b9b95f822b".into(),
            genesis: "2b1e1622e6c1266aff58de8c76656e4172fee14e58283c81ee103ac80934cbc0".into(),
            descriptor_sha256: "d8b67ebf5a0f4cc18a73ba824761c8fd2bb0a826fa4c8f84161cb471191c77f6"
                .into(),
            descriptor_identity: "109e6d260159ed6246a8ea74c9236d56abefda1febb4fed89ec8d01fdbea319c"
                .into(),
            engine_genesis_sha256:
                "173d18fdae0ce0ab8f9910eb7e66ee838b0855f9a84694802c050170d28360bd".into(),
            suite: 1,
            nam_bootstrap: "25b64e28af7688db5f81c2ed38ac400031d37f32f505e6e49d001b9af6716178"
                .into(),
            nam_genesis: "2b1e1622e6c1266aff58de8c76656e4172fee14e58283c81ee103ac80934cbc0".into(),
            nam_proof: "5a9b6fa1c3e0b8f5c5fd2778ed8d6e442799257d0259999b3b1a14b9b95f822b".into(),
            nam_policy: "fd5d41eadb2214e341ccb2cbfcc66427490d53b2aabb7f13453e546b83cdef49".into(),
        },
        anchor: AnchorWire {
            height: ACTIVATION_HEIGHT,
            block_hash: "4f6117cf921faaa7f144017268d47f65d43144eabf41b8e0e68df418adb1f6a6".into(),
            header_app_hash: "9ecb5fabea2eff3e48d79cbabf77fdfc34aaa5293377390694629a5ef6ea5eaf"
                .into(),
            state_hash: ANCHOR_STATE_HASH_HEX.into(),
        },
        original_claim: ClaimWire {
            command: "629d90668817ea2307fa1ed66ed5cc7f".into(),
            native_command: "e14a6bb9d98e0e9d4af56a6dfbf274f58b0ad4fc0cca55f7b4e6337c4e6942de"
                .into(),
            trade: "ce89a486c7d35d60eac64a6d58022b333b443ed35a63939fda1205177789dd24".into(),
            transaction: "1debc93ea9c56aa85f6a5e34d08edaf3ccf038fe734fe2fe99aa2b3febc99a0c".into(),
            candidate_sha256: "e4f359934f919eb930e92ca42e8322bdc8bf06714da4c5990a83231afc73d706"
                .into(),
            proof_sha256: "1b4f20469d1985186f9ab04d022cf4bc09338caf8e5ef04e9a8671859aaedafe".into(),
            escrow: "08222355764b8bc15a59c639ce30fed07f1f6e9b0a3d7798f0896567f2fa5513".into(),
            consumption: "11ab51be6aea22c3576124a0b72960b32ae660f50411621c63aa087f1c31782d".into(),
            fee_nullifier: "ea489484b53fc2e823ea190c64c6a40d29c39e2b129f7ff40f43477701115039"
                .into(),
            consumed_marker_sha256:
                "d63cee9acc0eabd089f4785fe84e892152353ffb7ce90276794e878f6b600bff".into(),
            consumed_pin_sha256: "2f4ea115a7cc7cb087ed83f3d6863c0013bc1543aae3083b0f6498290f2bd8da"
                .into(),
        },
        publication_pair_identity: PUBLICATION_PAIR_ID_HEX.into(),
        bounds: Bounds {
            prior_handovers: 8,
            max_total_handovers: 14,
            native_max_height: 4608,
            monitor_max_height: 4607,
            total_seconds: 9000,
            action_seconds: 8400,
            cleanup_seconds: 600,
            full_tail_forecast_seconds: 6300,
            late_tail_forecast_seconds: 4700,
            block_interval_ms: 12000,
            epoch_blocks: 5,
            journal_max_bytes: JOURNAL_MAX_BYTES,
            reservation_rule: "additive_remaining_handover_and_native_headroom_v1".into(),
        },
        scope: "EXACT_ORIGINAL_S08_R2_CLAIM_AND_EXACT_PAYOUT_ONWARD".into(),
        new_claim_proof_allowed: false,
        new_financial_command_allowed: false,
        onward_recipient: "alice".into(),
        onward_amount: 39,
        onward_fee: 1,
    }
}
/// Exact approved DATA for publication and tests, not a checked constructor.
pub fn approved_permit_bytes() -> Result<Vec<u8>> {
    cj::encode(&serde_json::to_value(approved()).map_err(|_| Error::Malformed)?)
}
/// The last owner-authorized run's fixed limit successor. It is DATA only.
pub fn approved_successor_permit_bytes() -> Result<Vec<u8>> {
    cj::encode(&serde_json::json!({
        "schema":SUCCESSOR_SCHEMA,"root":RUN_ROOT,"base_permit_sha256":BASE_PERMIT_SHA256,
        "base_permit_digest_hex":BASE_PERMIT_DIGEST_HEX,"master_authorization_sha256":EFFECT_MASTER_SHA256,
        "run_ordinal":5,"predecessor_clock_sha256":RUN5_PREDECESSOR_CLOCK_SHA256,
        "checkpoint_height":RUN5_CHECKPOINT_HEIGHT,"checkpoint_block_hash_hex":RUN5_CHECKPOINT_BLOCK_HEX,
        "checkpoint_state_hash_hex":RUN5_CHECKPOINT_STATE_HEX,"max_handovers":14,
        "max_native_height":5120,"monitor_max_height":5119,"budget_seconds":10800,"action_seconds":10200,
        "cleanup_reserve_seconds":600
    }))
}
/// One separately retained height successor. Its anchor is an expectation:
/// ordinary private-history reopen must authenticate it before activation.
pub fn approved_tail_successor_permit_bytes() -> Result<Vec<u8>> {
    cj::encode(&serde_json::json!({
        "schema":TAIL_SUCCESSOR_SCHEMA,"root":RUN_ROOT,
        "predecessor_permit_sha256":SUCCESSOR_PERMIT_SHA256,
        "predecessor_permit_digest_hex":SUCCESSOR_PERMIT_DIGEST_HEX,
        "master_authorization_sha256":FURTHER_MASTER_SHA256,"run_ordinal":9,
        "predecessor_clock_sha256":TAIL_PREDECESSOR_CLOCK_SHA256,
        "anchor":{"height":TAIL_CHECKPOINT_HEIGHT,"block_hash":TAIL_CHECKPOINT_BLOCK_HEX,
            "header_app_hash":TAIL_CHECKPOINT_HEADER_HEX,"state_hash":TAIL_CHECKPOINT_STATE_HEX},
        "max_handovers":14,"max_native_height":TAIL_MAX_NATIVE_HEIGHT,
        "monitor_max_height":TAIL_MONITOR_MAX_HEIGHT,"budget_seconds":10800,
        "action_seconds":10200,"cleanup_reserve_seconds":600,
        "scope":"EXACT_ORIGINAL_S08_R2_ONWARD_AND_FINAL_REPLAY",
        "new_claim_proof_allowed":false,"new_financial_command_allowed":false
    }))
}
impl VerifiedOperationalExtension {
    pub fn verify(raw: &[u8]) -> Result<Self> {
        let input_raw = raw;
        let value = cj::parse_unique(raw, MAX_PERMIT_BYTES)?;
        if value["schema"] == TAIL_SUCCESSOR_SCHEMA {
            if raw != approved_tail_successor_permit_bytes()?.as_slice()
                || hex::encode(Sha256::digest(raw)) != TAIL_SUCCESSOR_PERMIT_SHA256
            {
                return Err(Error::InvalidAuthorization);
            }
            let mut previous = Self::verify(&approved_successor_permit_bytes()?)?;
            let predecessor = Box::new(previous.clone());
            previous.identity = cec_nam::digest(
                b"CEC/SWAPS/S08/operational-tail-height-successor/v1",
                &[raw],
            );
            if hex::encode(previous.identity) != TAIL_SUCCESSOR_PERMIT_DIGEST_HEX {
                return Err(Error::InvalidAuthorization);
            }
            previous.raw = raw.to_vec();
            previous.anchor = Anchor {
                height: TAIL_CHECKPOINT_HEIGHT,
                block_hash: id(TAIL_CHECKPOINT_BLOCK_HEX)?,
                header_app_hash: id(TAIL_CHECKPOINT_HEADER_HEX)?,
                state_hash: id(TAIL_CHECKPOINT_STATE_HEX)?,
            };
            previous.predecessor = Some(predecessor);
            return Ok(previous);
        }
        if value["schema"] == SUCCESSOR_SCHEMA {
            if raw != approved_successor_permit_bytes()?.as_slice()
                || hex::encode(Sha256::digest(raw)) != SUCCESSOR_PERMIT_SHA256
            {
                return Err(Error::InvalidAuthorization);
            }
            let mut base = Self::verify(&approved_permit_bytes()?)?;
            let predecessor = Box::new(base.clone());
            base.identity =
                cec_nam::digest(b"CEC/SWAPS/S08/operational-extension-successor/v1", &[raw]);
            if hex::encode(base.identity) != SUCCESSOR_PERMIT_DIGEST_HEX {
                return Err(Error::InvalidAuthorization);
            }
            base.raw = raw.to_vec();
            base.anchor = Anchor {
                height: RUN5_CHECKPOINT_HEIGHT,
                block_hash: id(RUN5_CHECKPOINT_BLOCK_HEX)?,
                header_app_hash: id(RUN5_CHECKPOINT_HEADER_HEX)?,
                state_hash: id(RUN5_CHECKPOINT_STATE_HEX)?,
            };
            base.predecessor = Some(predecessor);
            return Ok(base);
        }
        let wire: Permit = serde_json::from_value(value).map_err(|_| Error::Malformed)?;
        if wire != approved() {
            return Err(Error::InvalidAuthorization);
        }
        let c = &wire.original_context;
        let context = OriginalContext {
            network: id(&c.network)?,
            config: id(&c.config)?,
            profile: id(&c.profile)?,
            genesis: id(&c.genesis)?,
            descriptor_sha256: id(&c.descriptor_sha256)?,
            descriptor_identity: id(&c.descriptor_identity)?,
            engine_genesis_sha256: id(&c.engine_genesis_sha256)?,
            suite: c.suite,
            nam: OriginalNamContext {
                bootstrap: id(&c.nam_bootstrap)?,
                genesis: id(&c.nam_genesis)?,
                proof: id(&c.nam_proof)?,
                policy: id(&c.nam_policy)?,
            },
        };
        let a = &wire.anchor;
        let anchor = Anchor {
            height: a.height,
            block_hash: id(&a.block_hash)?,
            header_app_hash: id(&a.header_app_hash)?,
            state_hash: id(&a.state_hash)?,
        };
        let raw = cj::encode(&serde_json::to_value(&wire).map_err(|_| Error::Malformed)?)?;
        if raw.as_slice() != input_raw {
            return Err(Error::Malformed);
        }
        let identity = cec_nam::digest(b"CEC/SWAPS/S08/operational-extension/v1", &[&raw]);
        Ok(Self {
            identity,
            raw,
            context,
            anchor,
            pair: id(&wire.publication_pair_identity)?,
            predecessor: None,
        })
    }
    pub fn is_successor(&self) -> bool {
        self.predecessor.is_some()
    }
    pub fn is_tail_successor(&self) -> bool {
        hex::encode(self.identity) == TAIL_SUCCESSOR_PERMIT_DIGEST_HEX
    }
    pub fn permit_filename(&self) -> &'static str {
        if self.is_tail_successor() {
            "s08-operational-extension-tail-permit.json"
        } else if self.is_successor() {
            "s08-operational-extension-run5-permit.json"
        } else {
            "s08-operational-extension-permit.json"
        }
    }
    pub fn predecessor(&self) -> Option<&Self> {
        self.predecessor.as_deref()
    }
    pub fn is_successor_of(&self, previous: &Self) -> bool {
        self.predecessor() == Some(previous)
    }
    pub fn permits_history(&self, active: &Self) -> bool {
        self == active
            || self
                .predecessor()
                .is_some_and(|p| p.permits_history(active))
    }
    pub fn for_activation_height(&self, height: u64) -> Option<&Self> {
        if self.anchor.height == height {
            Some(self)
        } else {
            self.predecessor()
                .and_then(|p| p.for_activation_height(height))
        }
    }
    pub fn for_state_height(&self, height: u64) -> &Self {
        if height <= self.anchor.height {
            self.predecessor()
                .map_or(self, |p| p.for_state_height(height))
        } else {
            self
        }
    }
    pub fn permit_sha256(&self) -> Id {
        Sha256::digest(&self.raw).into()
    }
    pub fn identity(&self) -> Id {
        self.identity
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn anchor(&self) -> Anchor {
        self.anchor
    }
    pub fn original_context(&self) -> &OriginalContext {
        &self.context
    }
    pub fn matches_context(&self, network: Id, config: Id, profile: Id, genesis: Id) -> bool {
        (network, config, profile, genesis)
            == (
                self.context.network,
                self.context.config,
                self.context.profile,
                self.context.genesis,
            )
    }
    pub fn engine_genesis_sha256(&self) -> Id {
        self.context.engine_genesis_sha256
    }
    pub fn publication_pair_identity(&self) -> Id {
        self.pair
    }
    pub fn max_handovers(&self) -> u8 {
        MAX_HANDOVERS
    }
    pub fn max_native_height(&self) -> u64 {
        if self.is_tail_successor() {
            TAIL_MAX_NATIVE_HEIGHT
        } else if self.is_successor() {
            5120
        } else {
            MAX_NATIVE_HEIGHT
        }
    }
    pub fn monitor_max_height(&self) -> u64 {
        if self.is_tail_successor() {
            TAIL_MONITOR_MAX_HEIGHT
        } else if self.is_successor() {
            5119
        } else {
            MONITOR_MAX_HEIGHT
        }
    }
    pub fn original_claim(&self) -> OriginalClaim {
        let c = approved().original_claim;
        OriginalClaim {
            command: hex::decode(&c.command)
                .expect("fixed command")
                .try_into()
                .expect("fixed command width"),
            native_command: id(&c.native_command).expect("fixed claim"),
            trade: id(&c.trade).expect("fixed claim"),
            transaction: id(&c.transaction).expect("fixed claim"),
            candidate_sha256: id(&c.candidate_sha256).expect("fixed claim"),
            proof_sha256: id(&c.proof_sha256).expect("fixed claim"),
            escrow: id(&c.escrow).expect("fixed claim"),
            consumption: id(&c.consumption).expect("fixed claim"),
            fee_nullifier: id(&c.fee_nullifier).expect("fixed claim"),
            consumed_marker_sha256: id(&c.consumed_marker_sha256).expect("fixed claim"),
            consumed_pin_sha256: id(&c.consumed_pin_sha256).expect("fixed claim"),
        }
    }
    pub fn claim_transaction(&self) -> Id {
        id(&approved().original_claim.transaction).expect("fixed approved transaction")
    }
    pub fn consumption(&self) -> Id {
        id(&approved().original_claim.consumption).expect("fixed approved consumption")
    }
    pub fn fee_nullifier(&self) -> Id {
        id(&approved().original_claim.fee_nullifier).expect("fixed approved fee")
    }
    pub fn verify_live_clock(&self, raw: &[u8], selection: Id) -> Result<VerifiedOperationalClock> {
        self.check_live_clock(raw, selection)?;
        self.verify_clock_binding(raw, selection)
    }
    /// Historical binding validation, never current effect authority.
    pub fn verify_clock_binding(
        &self,
        raw: &[u8],
        selection: Id,
    ) -> Result<VerifiedOperationalClock> {
        let effect_lease = self.check_clock_binding(raw, selection)?;
        Ok(VerifiedOperationalClock {
            raw: raw.to_vec(),
            selection,
            permit: self.identity,
            effect_lease,
        })
    }
    fn check_clock_binding(
        &self,
        raw: &[u8],
        selection: Id,
    ) -> Result<Option<OperationalEffectLeaseBinding>> {
        let v = cj::parse_unique(raw, MAX_PERMIT_BYTES)?;
        let run3 = v["schema"] == CLOCK_RUN3_SCHEMA;
        let run4 = v["schema"] == CLOCK_RUN4_SCHEMA;
        let run5 = v["schema"] == CLOCK_RUN5_SCHEMA;
        let further = v["schema"] == CLOCK_FURTHER_SCHEMA;
        let contact_obs6 = v["schema"] == CLOCK_CONTACT_OBS6_SCHEMA;
        let contact_obs5 = v["schema"] == CLOCK_CONTACT_OBS5_SCHEMA;
        let contact_obs3 = v["schema"] == CLOCK_CONTACT_OBS3_SCHEMA;
        let contact_obs2 = v["schema"] == CLOCK_CONTACT_OBS2_SCHEMA;
        let contact_ns8_r1 = v["schema"] == CLOCK_CONTACT_NS8_R1_SCHEMA;
        let contact_ns8 = v["schema"] == CLOCK_CONTACT_NS8_SCHEMA;
        let contact_ns7 = v["schema"] == CLOCK_CONTACT_NS7_SCHEMA;
        let contact_ns6 = v["schema"] == CLOCK_CONTACT_NS6_SCHEMA;
        let contact_ns5 = v["schema"] == CLOCK_CONTACT_NS5_SCHEMA;
        let contact_ns4 = v["schema"] == CLOCK_CONTACT_NS4_SCHEMA;
        let contact_ns3 = v["schema"] == CLOCK_CONTACT_NS3_SCHEMA;
        let contact_ns2 = v["schema"] == CLOCK_CONTACT_NS2_SCHEMA;
        let contact_successor = v["schema"] == CLOCK_CONTACT_SUCCESSOR_SCHEMA;
        let contact = v["schema"] == CLOCK_CONTACT_SCHEMA
            || contact_successor
            || contact_ns2
            || contact_ns3
            || contact_ns4
            || contact_ns5
            || contact_ns6
            || contact_ns7
            || contact_ns8
            || contact_ns8_r1
            || contact_obs2
            || contact_obs3
            || contact_obs5
            || contact_obs6;
        if (run5 || further || contact) != self.is_successor()
            || (self.is_tail_successor() && !(further || contact))
            || (contact && !self.is_tail_successor())
        {
            return Err(Error::InvalidAuthorization);
        }
        let effect =
            v["schema"] == CLOCK_LEASE_SCHEMA || run3 || run4 || run5 || further || contact;
        let mut fields = vec![
            "schema",
            "root",
            "owner_decision_sha256",
            "time_owner_decision_sha256",
            "selection_sha256",
            "permit_sha256",
            "boot_id",
            "started_monotonic_ns",
            "action_deadline_monotonic_ns",
            "deadline_monotonic_ns",
            "start_unix",
            "action_deadline_unix",
            "deadline_unix",
            "budget_seconds",
            "cleanup_reserve_seconds",
        ];
        if effect {
            fields.extend([
                "master_authorization_sha256",
                "run_ordinal",
                "predecessor_clock_sha256",
                "checkpoint_height",
                "checkpoint_block_hash_hex",
                "checkpoint_state_hash_hex",
            ]);
        }
        if contact_successor
            || contact_ns2
            || contact_ns3
            || contact_ns4
            || contact_ns5
            || contact_ns6
            || contact_ns7
            || contact_ns8
            || contact_ns8_r1
            || contact_obs2
            || contact_obs3
            || contact_obs5
            || contact_obs6
        {
            fields.extend([
                "failed_clock_sha256",
                "failed_selection_sha256",
                "failed_cleanup_sha256",
                "original_preparation_receipt_sha256",
            ]);
        }
        if contact_ns4
            || contact_ns5
            || contact_ns6
            || contact_ns7
            || contact_ns8
            || contact_ns8_r1
            || contact_obs2
            || contact_obs3
            || contact_obs5
            || contact_obs6
        {
            fields.push("confirmed_transfer_sha256");
        }
        cj::exact_fields(&v, &fields)?;
        let n = |k: &str| v[k].as_u64().ok_or(Error::InvalidAuthorization);
        let i = |k: &str| id(v[k].as_str().ok_or(Error::InvalidAuthorization)?);
        i("time_owner_decision_sha256")?;
        let (budget, action) = if contact {
            (7200, 6600)
        } else if effect {
            (10800, 10200)
        } else {
            (9000, 8400)
        };
        if selection == [0; 32]
            || (!effect && v["schema"] != CLOCK_SCHEMA)
            || v["root"] != RUN_ROOT
            || v["permit_sha256"] != hex::encode(self.permit_sha256())
            || v["selection_sha256"] != hex::encode(selection)
            || v["owner_decision_sha256"] != DECISION_SHA256
            || n("budget_seconds")? != budget
            || n("cleanup_reserve_seconds")? != 600
            || n("started_monotonic_ns")?.checked_add(action * 1_000_000_000)
                != Some(n("action_deadline_monotonic_ns")?)
            || n("started_monotonic_ns")?.checked_add(budget * 1_000_000_000)
                != Some(n("deadline_monotonic_ns")?)
            || n("start_unix")?.checked_add(action) != Some(n("action_deadline_unix")?)
            || n("start_unix")?.checked_add(budget) != Some(n("deadline_unix")?)
            || v["boot_id"].as_str().is_none_or(|s| s.is_empty())
        {
            return Err(Error::InvalidAuthorization);
        }
        if !effect {
            return Ok(None);
        }
        let (ordinal, height, block, state) = if contact {
            if n("run_ordinal")?
                != if contact_obs6 {
                    24
                } else if contact_obs5 {
                    23
                } else if contact_obs3 {
                    22
                } else if contact_obs2 {
                    21
                } else if contact_ns8_r1 {
                    20
                } else if contact_ns8 {
                    19
                } else if contact_ns7 {
                    18
                } else if contact_ns6 {
                    17
                } else if contact_ns5 {
                    16
                } else if contact_ns4 {
                    15
                } else if contact_ns3 {
                    14
                } else if contact_ns2 {
                    13
                } else if contact_successor {
                    12
                } else {
                    11
                }
                || v["time_owner_decision_sha256"]
                    != if contact_obs6 {
                        CONTACT_OBS6_TIME_OWNER_SHA256
                    } else if contact_obs5 {
                        CONTACT_OBS5_TIME_OWNER_SHA256
                    } else if contact_obs3 {
                        CONTACT_OBS3_TIME_OWNER_SHA256
                    } else if contact_obs2 {
                        CONTACT_OBS2_TIME_OWNER_SHA256
                    } else if contact_ns8_r1 {
                        CONTACT_NS8_R1_TIME_OWNER_SHA256
                    } else if contact_ns8 {
                        CONTACT_NS8_TIME_OWNER_SHA256
                    } else if contact_ns7 {
                        CONTACT_NS7_TIME_OWNER_SHA256
                    } else if contact_ns6 {
                        CONTACT_NS6_TIME_OWNER_SHA256
                    } else if contact_ns5 {
                        CONTACT_NS5_TIME_OWNER_SHA256
                    } else if contact_ns4 {
                        CONTACT_NS4_TIME_OWNER_SHA256
                    } else if contact_ns3 {
                        CONTACT_NS3_TIME_OWNER_SHA256
                    } else if contact_ns2 {
                        CONTACT_NS2_TIME_OWNER_SHA256
                    } else if contact_successor {
                        CONTACT_SUCCESSOR_TIME_OWNER_SHA256
                    } else {
                        CONTACT_MASTER_SHA256
                    }
                || (contact_successor
                    && (v["failed_clock_sha256"] != CONTACT_FAILED_CLOCK_SHA256
                        || v["failed_selection_sha256"] != CONTACT_FAILED_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_FAILED_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || n("start_unix")? <= 1794496015
                        || n("checkpoint_height")? != 5001
                        || v["checkpoint_block_hash_hex"]
                            != "b081a6c4b1fd44c37d64a815df4962f0ea0a25778b7bcebe48ad8440f902361d"
                        || v["checkpoint_state_hash_hex"]
                            != "6b4f98aeacc10bd79fbd3d7f01336da01b5cec1edbd4d09d467b4b805f5d25af"))
                || (contact_ns2
                    && (v["failed_clock_sha256"] != CONTACT_NS2_FAILED_CLOCK_SHA256
                        || v["failed_selection_sha256"] != CONTACT_NS2_FAILED_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS2_FAILED_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || n("start_unix")? <= CONTACT_NS2_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS2_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS2_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS2_CHECKPOINT_STATE_HEX))
                || (contact_ns3
                    && (v["failed_clock_sha256"] != CONTACT_NS3_FAILED_CLOCK_SHA256
                        || v["failed_selection_sha256"] != CONTACT_NS3_FAILED_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS3_FAILED_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || n("start_unix")? <= CONTACT_NS3_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS3_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS3_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS3_CHECKPOINT_STATE_HEX))
                || (contact_ns4
                    && (v["failed_clock_sha256"] != CONTACT_NS4_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_NS4_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS4_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"] != CONTACT_NS4_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_NS4_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS4_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS4_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS4_CHECKPOINT_STATE_HEX))
                || (contact_ns5
                    && (v["failed_clock_sha256"] != CONTACT_NS5_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_NS5_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS5_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"] != CONTACT_NS5_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_NS5_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS5_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS5_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS5_CHECKPOINT_STATE_HEX))
                || (contact_ns6
                    && (v["failed_clock_sha256"] != CONTACT_NS6_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_NS6_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS6_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"] != CONTACT_NS6_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_NS6_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS6_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS6_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS6_CHECKPOINT_STATE_HEX))
                || (contact_ns7
                    && (v["failed_clock_sha256"] != CONTACT_NS7_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_NS7_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS7_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"] != CONTACT_NS7_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_NS7_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS7_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS7_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS7_CHECKPOINT_STATE_HEX))
                || (contact_ns8
                    && (v["failed_clock_sha256"] != CONTACT_NS8_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_NS8_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS8_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"] != CONTACT_NS8_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_NS8_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS8_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS8_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS8_CHECKPOINT_STATE_HEX))
                || (contact_ns8_r1
                    && (v["failed_clock_sha256"] != CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_NS8_R1_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"]
                            != CONTACT_NS8_R1_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_NS8_R1_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_NS8_R1_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_NS8_R1_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_NS8_R1_CHECKPOINT_STATE_HEX))
                || (contact_obs2
                    && (v["failed_clock_sha256"] != CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_OBS2_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"]
                            != CONTACT_OBS2_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_OBS2_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_OBS2_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_OBS2_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_OBS2_CHECKPOINT_STATE_HEX))
                || (contact_obs3
                    && (v["failed_clock_sha256"] != CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_OBS3_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"]
                            != CONTACT_OBS3_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_OBS3_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_OBS3_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_OBS3_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_OBS3_CHECKPOINT_STATE_HEX))
                || (contact_obs5
                    && (v["failed_clock_sha256"] != CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_OBS5_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"]
                            != CONTACT_OBS5_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_OBS5_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_OBS5_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_OBS5_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_OBS5_CHECKPOINT_STATE_HEX))
                || (contact_obs6
                    && (v["failed_clock_sha256"] != CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256
                        || v["failed_selection_sha256"]
                            != CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256
                        || v["failed_cleanup_sha256"] != CONTACT_OBS6_PREDECESSOR_CLEANUP_SHA256
                        || v["original_preparation_receipt_sha256"]
                            != CONTACT_PREPARATION_RECEIPT_SHA256
                        || v["confirmed_transfer_sha256"]
                            != CONTACT_OBS6_CONFIRMED_TRANSFER_SHA256
                        || n("start_unix")? <= CONTACT_OBS6_AFTER_UNIX
                        || n("checkpoint_height")? != CONTACT_OBS6_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != CONTACT_OBS6_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != CONTACT_OBS6_CHECKPOINT_STATE_HEX))
                || v["predecessor_clock_sha256"]
                    != if contact_obs6 {
                        CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256
                    } else if contact_obs5 {
                        CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256
                    } else if contact_obs3 {
                        CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256
                    } else if contact_obs2 {
                        CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256
                    } else if contact_ns8_r1 {
                        CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256
                    } else if contact_ns8 {
                        CONTACT_NS8_PREDECESSOR_CLOCK_SHA256
                    } else if contact_ns7 {
                        CONTACT_NS7_PREDECESSOR_CLOCK_SHA256
                    } else if contact_ns6 {
                        CONTACT_NS6_PREDECESSOR_CLOCK_SHA256
                    } else if contact_ns5 {
                        CONTACT_NS5_PREDECESSOR_CLOCK_SHA256
                    } else if contact_ns4 {
                        CONTACT_NS4_PREDECESSOR_CLOCK_SHA256
                    } else if contact_ns3 {
                        CONTACT_NS3_FAILED_CLOCK_SHA256
                    } else if contact_ns2 {
                        CONTACT_NS2_FAILED_CLOCK_SHA256
                    } else {
                        CONTACT_PREDECESSOR_CLOCK_SHA256
                    }
                || n("checkpoint_height")? < TAIL_CHECKPOINT_HEIGHT
                || i("checkpoint_block_hash_hex")? == [0; 32]
                || i("checkpoint_state_hash_hex")? == [0; 32]
            {
                return Err(Error::InvalidAuthorization);
            }
            (
                if contact_obs6 {
                    24
                } else if contact_obs5 {
                    23
                } else if contact_obs3 {
                    22
                } else if contact_obs2 {
                    21
                } else if contact_ns8_r1 {
                    20
                } else if contact_ns8 {
                    19
                } else if contact_ns7 {
                    18
                } else if contact_ns6 {
                    17
                } else if contact_ns5 {
                    16
                } else if contact_ns4 {
                    15
                } else if contact_ns3 {
                    14
                } else if contact_ns2 {
                    13
                } else if contact_successor {
                    12
                } else {
                    11
                },
                n("checkpoint_height")?,
                v["checkpoint_block_hash_hex"]
                    .as_str()
                    .ok_or(Error::InvalidAuthorization)?,
                v["checkpoint_state_hash_hex"]
                    .as_str()
                    .ok_or(Error::InvalidAuthorization)?,
            )
        } else if further {
            let ordinal = n("run_ordinal")?;
            if !(6..=10).contains(&ordinal)
                || (self.is_tail_successor()
                    && (!(9..=10).contains(&ordinal)
                        || n("checkpoint_height")? < TAIL_CHECKPOINT_HEIGHT
                        || (ordinal == 9
                            && (n("checkpoint_height")? != TAIL_CHECKPOINT_HEIGHT
                                || v["checkpoint_block_hash_hex"] != TAIL_CHECKPOINT_BLOCK_HEX
                                || v["checkpoint_state_hash_hex"] != TAIL_CHECKPOINT_STATE_HEX
                                || v["predecessor_clock_sha256"]
                                    != TAIL_PREDECESSOR_CLOCK_SHA256))))
                || n("checkpoint_height")? < FURTHER_CHECKPOINT_HEIGHT
                || (ordinal == 6
                    && (n("checkpoint_height")? != FURTHER_CHECKPOINT_HEIGHT
                        || v["checkpoint_block_hash_hex"] != FURTHER_CHECKPOINT_BLOCK_HEX
                        || v["checkpoint_state_hash_hex"] != FURTHER_CHECKPOINT_STATE_HEX))
                || i("checkpoint_block_hash_hex")? == [0; 32]
                || i("checkpoint_state_hash_hex")? == [0; 32]
            {
                return Err(Error::InvalidAuthorization);
            }
            (
                ordinal,
                n("checkpoint_height")?,
                v["checkpoint_block_hash_hex"]
                    .as_str()
                    .ok_or(Error::InvalidAuthorization)?,
                v["checkpoint_state_hash_hex"]
                    .as_str()
                    .ok_or(Error::InvalidAuthorization)?,
            )
        } else if run5 {
            (
                5,
                RUN5_CHECKPOINT_HEIGHT,
                RUN5_CHECKPOINT_BLOCK_HEX,
                RUN5_CHECKPOINT_STATE_HEX,
            )
        } else if run3 || run4 {
            (
                if run4 { 4 } else { 3 },
                RUN3_CHECKPOINT_HEIGHT,
                RUN3_CHECKPOINT_BLOCK_HEX,
                RUN3_CHECKPOINT_STATE_HEX,
            )
        } else {
            (
                2,
                EFFECT_CHECKPOINT_HEIGHT,
                EFFECT_CHECKPOINT_BLOCK_HEX,
                EFFECT_CHECKPOINT_STATE_HEX,
            )
        };
        if v["master_authorization_sha256"]
            != if contact {
                CONTACT_MASTER_SHA256
            } else if further {
                FURTHER_MASTER_SHA256
            } else {
                EFFECT_MASTER_SHA256
            }
            || n("checkpoint_height")? != height
            || v["checkpoint_block_hash_hex"] != block
            || v["checkpoint_state_hash_hex"] != state
            || n("run_ordinal")? != ordinal
            || !(ACTIVATION_HEIGHT..=self.max_native_height()).contains(&n("checkpoint_height")?)
        {
            return Err(Error::InvalidAuthorization);
        }
        Ok(Some(OperationalEffectLeaseBinding {
            master_authorization_sha256: i("master_authorization_sha256")?,
            run_ordinal: ordinal as u8,
            predecessor_clock_sha256: i("predecessor_clock_sha256")?,
            checkpoint: OperationalCheckpoint {
                height: n("checkpoint_height")?,
                block_hash: i("checkpoint_block_hash_hex")?,
                state_hash: i("checkpoint_state_hash_hex")?,
            },
        }))
    }
    pub fn check_live_clock(&self, raw: &[u8], selection: Id) -> Result<()> {
        let effect = self.check_clock_binding(raw, selection)?.is_some();
        let v = cj::parse_unique(raw, MAX_PERMIT_BYTES)?;
        let n = |k: &str| v[k].as_u64().ok_or(Error::InvalidAuthorization);
        let (now, mono, boot) = live_now()?;
        if v["boot_id"] != boot
            || now < n("start_unix")?
            || now >= n("action_deadline_unix")?
            || mono < n("started_monotonic_ns")?
            || mono >= n("action_deadline_monotonic_ns")?
            || (effect
                && (mono.saturating_sub(n("started_monotonic_ns")?) / 1_000_000_000)
                    .abs_diff(now.saturating_sub(n("start_unix")?))
                    > 2)
        {
            return Err(Error::InvalidAuthorization);
        }
        Ok(())
    }
}
/// An immutable current-clock binding. It supplies no ledger or signing
/// authority and must be rechecked immediately before every actual effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOperationalClock {
    raw: Vec<u8>,
    selection: Id,
    permit: Id,
    effect_lease: Option<OperationalEffectLeaseBinding>,
}
fn installed_effect_predecessor_matches(
    binding: OperationalEffectLeaseBinding,
    previous_binding: Option<OperationalEffectLeaseBinding>,
    previous_clock_sha256: Id,
) -> bool {
    match (binding.run_ordinal, previous_binding) {
        (2, None) => true,
        (3, Some(previous)) => {
            previous.run_ordinal == 2
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
        }
        (4, Some(previous)) => {
            previous.run_ordinal == 2
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == RUN4_PREDECESSOR_CLOCK_SHA256
        }
        (5, Some(previous)) => {
            previous.run_ordinal == 4
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == RUN5_PREDECESSOR_CLOCK_SHA256
        }
        (6..=10, Some(previous)) => {
            hex::encode(binding.master_authorization_sha256) == FURTHER_MASTER_SHA256
                && ((previous.run_ordinal == 5
                    && hex::encode(previous.master_authorization_sha256) == EFFECT_MASTER_SHA256
                    && hex::encode(previous_clock_sha256) == FURTHER_PREDECESSOR_CLOCK_SHA256)
                    || ((6..binding.run_ordinal).contains(&previous.run_ordinal)
                        && previous.master_authorization_sha256
                            == binding.master_authorization_sha256))
        }
        (11 | 12, Some(previous)) => {
            previous.run_ordinal == 10
                && hex::encode(previous.master_authorization_sha256) == FURTHER_MASTER_SHA256
                && hex::encode(binding.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && hex::encode(previous_clock_sha256) == CONTACT_PREDECESSOR_CLOCK_SHA256
        }
        (24, Some(previous)) => {
            previous.run_ordinal == 23
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256
        }
        (23, Some(previous)) => {
            previous.run_ordinal == 22
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256
        }
        (22, Some(previous)) => {
            previous.run_ordinal == 21
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256
        }
        (21, Some(previous)) => {
            previous.run_ordinal == 20
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256
        }
        (20, Some(previous)) => {
            previous.run_ordinal == 19
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256
        }
        (19, Some(previous)) => {
            previous.run_ordinal == 18
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS8_PREDECESSOR_CLOCK_SHA256
        }
        (18, Some(previous)) => {
            previous.run_ordinal == 17
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS7_PREDECESSOR_CLOCK_SHA256
        }
        (17, Some(previous)) => {
            previous.run_ordinal == 16
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS6_PREDECESSOR_CLOCK_SHA256
        }
        (16, Some(previous)) => {
            previous.run_ordinal == 15
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS5_PREDECESSOR_CLOCK_SHA256
        }
        (15, Some(previous)) => {
            previous.run_ordinal == 14
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS4_PREDECESSOR_CLOCK_SHA256
        }
        (14, Some(previous)) => {
            previous.run_ordinal == 13
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS3_FAILED_CLOCK_SHA256
        }
        (13, Some(previous)) => {
            previous.run_ordinal == 12
                && hex::encode(previous.master_authorization_sha256) == CONTACT_MASTER_SHA256
                && previous.master_authorization_sha256 == binding.master_authorization_sha256
                && hex::encode(previous_clock_sha256) == CONTACT_NS2_FAILED_CLOCK_SHA256
        }
        _ => false,
    }
}
fn operational_permit_successor_matches(
    next: Id,
    previous: Id,
    binding: OperationalEffectLeaseBinding,
    previous_binding: Option<OperationalEffectLeaseBinding>,
    previous_clock: Id,
) -> bool {
    next == previous
        || (binding.run_ordinal == 5
            && hex::encode(next) == SUCCESSOR_PERMIT_DIGEST_HEX
            && hex::encode(previous) == BASE_PERMIT_DIGEST_HEX)
        || (binding.run_ordinal == 9
            && previous_binding.is_some_and(|p| p.run_ordinal == 8)
            && hex::encode(next) == TAIL_SUCCESSOR_PERMIT_DIGEST_HEX
            && hex::encode(previous) == SUCCESSOR_PERMIT_DIGEST_HEX
            && hex::encode(previous_clock) == TAIL_PREDECESSOR_CLOCK_SHA256)
}
impl VerifiedOperationalClock {
    pub fn check_live(&self, permit: &VerifiedOperationalExtension) -> Result<()> {
        if self.permit != permit.identity {
            return Err(Error::InvalidAuthorization);
        }
        permit.check_live_clock(&self.raw, self.selection)
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn clock_sha256(&self) -> Id {
        Sha256::digest(&self.raw).into()
    }
    pub fn effect_lease(&self) -> Option<OperationalEffectLeaseBinding> {
        self.effect_lease
    }
    /// No temporal check of the retained predecessor is made here.
    pub fn check_successor_of(&self, prior: &Self) -> Result<()> {
        let binding = self.effect_lease.ok_or(Error::InvalidAuthorization)?;
        // Exact reviewed installed-lease transitions, never an ordinal loop.
        // Run 3 consumed its allowance without installing a native lease.
        let allowed =
            installed_effect_predecessor_matches(binding, prior.effect_lease, prior.clock_sha256());
        if !allowed
            || !operational_permit_successor_matches(
                self.permit,
                prior.permit,
                binding,
                prior.effect_lease,
                prior.clock_sha256(),
            )
            || binding.predecessor_clock_sha256 != prior.clock_sha256()
            || self.selection == prior.selection
        {
            return Err(Error::InvalidAuthorization);
        }
        let old = cj::parse_unique(&prior.raw, MAX_PERMIT_BYTES)?;
        let new = cj::parse_unique(&self.raw, MAX_PERMIT_BYTES)?;
        let n = |v: &serde_json::Value, k: &str| v[k].as_u64().ok_or(Error::InvalidAuthorization);
        if prior.effect_lease.is_some_and(|p| {
            binding.checkpoint.height < p.checkpoint.height
                || (binding.checkpoint.height == p.checkpoint.height
                    && binding.checkpoint != p.checkpoint)
        }) || n(&new, "start_unix")? <= n(&old, "start_unix")?
            || (old["boot_id"] == new["boot_id"]
                && n(&new, "started_monotonic_ns")? <= n(&old, "started_monotonic_ns")?)
        {
            return Err(Error::InvalidAuthorization);
        }
        Ok(())
    }
    pub fn monitor_max_height(&self) -> u64 {
        if hex::encode(self.permit) == TAIL_SUCCESSOR_PERMIT_DIGEST_HEX
            && self
                .effect_lease
                .is_some_and(|b| (9..=24).contains(&b.run_ordinal))
        {
            TAIL_MONITOR_MAX_HEIGHT
        } else if hex::encode(self.permit) == SUCCESSOR_PERMIT_DIGEST_HEX
            && self
                .effect_lease
                .is_some_and(|b| (5..=10).contains(&b.run_ordinal))
        {
            5119
        } else {
            4607
        }
    }
    pub fn selection_digest(&self) -> Id {
        self.selection
    }
}
#[cfg(target_os = "linux")]
fn live_now() -> Result<(u64, u64, String)> {
    #[repr(C)]
    struct Timespec {
        seconds: std::os::raw::c_long,
        nanos: std::os::raw::c_long,
    }
    unsafe extern "C" {
        fn clock_gettime(clock: i32, out: *mut Timespec) -> i32;
    }
    let mut time = Timespec {
        seconds: 0,
        nanos: 0,
    };
    if unsafe { clock_gettime(1, &mut time) } != 0
        || time.seconds < 0
        || !(0..1_000_000_000).contains(&time.nanos)
    {
        return Err(Error::InvalidAuthorization);
    }
    let mono = (time.seconds as u64)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(time.nanos as u64))
        .ok_or(Error::LimitExceeded)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::InvalidAuthorization)?
        .as_secs();
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| Error::InvalidAuthorization)?
        .trim()
        .to_owned();
    Ok((now, mono, boot))
}
#[cfg(not(target_os = "linux"))]
fn live_now() -> Result<(u64, u64, String)> {
    Err(Error::InvalidAuthorization)
}

pub const TAIL_ALICE_PAIR_ID_HEX: &str =
    "ab405e260aec804d356dbac4ebf1f03949f0d36d3611871825f869f22d24998c";
pub const TAIL_CAROL_PAIR_ID_HEX: &str =
    "d9e1584e635bfb3444313531cf54b801c1285a185836c82ef9ab8cc1aa87fdaf";
const TAIL_ALICE_ORIGINAL_SHA256: &str =
    "2ee41676cbb2d32baf7595a281a714a1b0b82d17c89f1a1287e8fa799fe28279";
const TAIL_CAROL_ORIGINAL_SHA256: &str =
    "135bd057a1ba214faabc10ba1612f45e7713775aab9d695a48793b581ce4d475";
/// Exact existing participants needed for the approved intake/final snapshots.
/// This token changes no financial authorization and mints no capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOperationalTailParticipant {
    extension: VerifiedOperationalExtension,
    original_sha256: Id,
    pair: Id,
}
impl VerifiedOperationalTailParticipant {
    pub fn verify(
        extension: &VerifiedOperationalExtension,
        original: &[u8; 160],
        pair: Id,
    ) -> Result<Self> {
        let context = extension.original_context();
        if original[..128]
            != [
                context.network,
                context.config,
                context.profile,
                context.genesis,
            ]
            .concat()
        {
            return Err(Error::InvalidAuthorization);
        }
        Self::from_digest(extension, Sha256::digest(original).into(), pair)
    }
    fn from_digest(
        extension: &VerifiedOperationalExtension,
        original_sha256: Id,
        pair: Id,
    ) -> Result<Self> {
        if ![
            (id(TAIL_ALICE_ORIGINAL_SHA256)?, id(TAIL_ALICE_PAIR_ID_HEX)?),
            (id(TAIL_CAROL_ORIGINAL_SHA256)?, id(TAIL_CAROL_PAIR_ID_HEX)?),
        ]
        .contains(&(original_sha256, pair))
        {
            return Err(Error::InvalidAuthorization);
        }
        Ok(Self {
            extension: extension.clone(),
            original_sha256,
            pair,
        })
    }
    pub fn pair_identity(&self) -> Id {
        self.pair
    }
    pub fn permit_identity(&self) -> Id {
        self.extension.identity()
    }
    pub fn check_original(&self, original: &[u8; 160]) -> Result<()> {
        if Self::verify(&self.extension, original, self.pair)? != *self {
            return Err(Error::InvalidAuthorization);
        }
        Ok(())
    }
}

pub const READER_ADOPTION_SCHEMA: &str = "cec-swaps-s08-operational-reader-adoption-v1";
pub const READER_ADOPTION_FILE: &str = "s08-operational-extension-reader-adoption-r8.json";
pub const READER_ADOPTION_SCOPE: &str = "READER_IMPLEMENTATION_ONLY_FOR_APPROVED_EXTENSION";
pub const READER_ADOPTION_BASIS: &str =
    "EXISTING_STANDING_COMPLETION_GRANT_AND_APPROVED_OPERATIONAL_EXTENSION";
pub const ENROLLED_PRIMARY_SHA256: &str =
    "6b2a74acd9f84ba782a5982d902701e5907b1ac1fcc52dfb75c0303f9d5f1287";
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderAdoptionWire {
    schema: String,
    root: String,
    owner_decision_sha256: String,
    permit_sha256: String,
    permit_digest_hex: String,
    enrolled_primary_sha256: String,
    adopted_reader_sha256: String,
    supplemental_sha256: String,
    scope: String,
    source_head: String,
    production_compiled_source_json_sha256: String,
    authority_basis: String,
}
/// Qualified reader DATA, never a financial capability or a clock. Enrollment
/// remains the old executable identity; actual audit attribution stays separate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReaderAdoption {
    raw: Vec<u8>,
    identity: Id,
    extension: VerifiedOperationalExtension,
    enrolled: Id,
    reader: Id,
    supplemental: Id,
    source_head: String,
    compiled_source: Id,
}
impl VerifiedReaderAdoption {
    pub fn verify(raw: &[u8], extension: &VerifiedOperationalExtension) -> Result<Self> {
        let wire: ReaderAdoptionWire =
            serde_json::from_value(cj::parse_unique(raw, MAX_PERMIT_BYTES)?)
                .map_err(|_| Error::Malformed)?;
        let enrolled = id(&wire.enrolled_primary_sha256)?;
        let reader = id(&wire.adopted_reader_sha256)?;
        let supplemental = id(&wire.supplemental_sha256)?;
        let compiled_source = id(&wire.production_compiled_source_json_sha256)?;
        if wire.schema != READER_ADOPTION_SCHEMA
            || wire.root != RUN_ROOT
            || wire.owner_decision_sha256 != DECISION_SHA256
            || id(&wire.permit_sha256)? != extension.permit_sha256()
            || id(&wire.permit_digest_hex)? != extension.identity()
            || wire.enrolled_primary_sha256 != ENROLLED_PRIMARY_SHA256
            || reader == enrolled
            || reader != supplemental
            || wire.scope != READER_ADOPTION_SCOPE
            || wire.authority_basis != READER_ADOPTION_BASIS
            || wire.source_head.len() != 40
            || !wire
                .source_head
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::InvalidAuthorization);
        }
        Ok(Self {
            raw: raw.to_vec(),
            identity: cec_nam::digest(b"CEC/SWAPS/S08/reader-adoption/v1", &[raw]),
            extension: extension.clone(),
            enrolled,
            reader,
            supplemental,
            source_head: wire.source_head,
            compiled_source,
        })
    }
    pub fn identity(&self) -> Id {
        self.identity
    }
    pub fn enrolled_identity(&self) -> Id {
        self.enrolled
    }
    pub fn reader_identity(&self) -> Id {
        self.reader
    }
    pub fn supplemental_identity(&self) -> Id {
        self.supplemental
    }
    pub fn permit_identity(&self) -> Id {
        self.extension.identity()
    }
    pub fn operational_extension(&self) -> &VerifiedOperationalExtension {
        &self.extension
    }
    pub fn record_sha256(&self) -> Id {
        Sha256::digest(&self.raw).into()
    }
    pub fn check_original(&self, original: &[u8; 160]) -> Result<()> {
        let context = self.extension.original_context();
        if original[..128]
            != [
                context.network,
                context.config,
                context.profile,
                context.genesis,
            ]
            .concat()
        {
            return Err(Error::InvalidAuthorization);
        }
        Ok(())
    }
    /// Recheck the selected immutable record/roles/permit chain. A reader must
    /// remain available for historical audit after clock expiry, so no clock is
    /// interpreted here. Authority owns the independent live-effect clock.
    pub fn check_current(&self) -> Result<()> {
        use std::path::Path;
        let root = Path::new(RUN_ROOT);
        let paths = OperationalExecutionPaths::selected()?;
        if !(5..=24).contains(&paths.ordinal) {
            return Err(Error::InvalidAuthorization);
        }
        let selection_path = root.join(&paths.selection);
        let permit_path = root.join(paths.permit_file());
        if paths.permit_file() != self.extension.permit_filename() {
            return Err(Error::InvalidAuthorization);
        }
        if std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION").as_deref()
            != Some(selection_path.as_os_str())
            || std::env::var_os("CEC_SWAPS_S08_OPERATIONAL_EXTENSION").as_deref()
                != Some(permit_path.as_os_str())
        {
            return Err(Error::InvalidAuthorization);
        }
        let selection = cj::parse_unique(&reader_private(&selection_path, 1 << 20)?, 1 << 20)?;
        cj::exact_fields(
            &selection,
            &[
                "schema",
                "root",
                "owner_decision_sha256",
                "permit",
                "roles",
                "node",
                "generator",
                "source_head",
                "stopped_reconciliation_sha256",
            ],
        )?;
        if selection["schema"] != "cec-swaps-s08-operational-extension-selection-v1"
            || selection["root"] != RUN_ROOT
            || selection["owner_decision_sha256"] != DECISION_SHA256
            || selection["source_head"] != self.source_head
        {
            return Err(Error::InvalidAuthorization);
        }
        let permit = reader_pin(&selection["permit"], &permit_path, MAX_PERMIT_BYTES)?;
        if permit.as_slice() != self.extension.canonical_bytes() {
            return Err(Error::InvalidAuthorization);
        }
        let roles = cj::parse_unique(
            &reader_pin(&selection["roles"], &root.join(&paths.roles), 1 << 20)?,
            1 << 20,
        )?;
        let selected_record = reader_pin(
            &roles["_build_metadata"]["reader_adoption"],
            &root.join(&paths.reader_adoption),
            MAX_PERMIT_BYTES,
        )?;
        if selected_record != self.raw
            || roles["verifier"]["sha256_hex"] != hex::encode(self.enrolled)
            || roles["supplemental_verifier"]["sha256_hex"] != hex::encode(self.reader)
            || roles["_build_metadata"]["compiled_contents_equal_committed_head"]
                != self.source_head
        {
            return Err(Error::InvalidAuthorization);
        }
        let source = &roles["_build_metadata"]["production_compiled_source"];
        if !source.is_object() {
            return Err(Error::InvalidAuthorization);
        }
        // Match the maintained compact canonical host provenance encoding.
        let compiled = cj::encode(source)?;
        if <Id>::from(Sha256::digest(&compiled)) != self.compiled_source {
            return Err(Error::InvalidAuthorization);
        }
        let decision = reader_private(
            &root.join("protected-claim-operational-extension-owner-decision.json"),
            131072,
        )?;
        if hex::encode(Sha256::digest(decision)) != DECISION_SHA256 {
            return Err(Error::InvalidAuthorization);
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
fn reader_private(path: &std::path::Path, maximum: usize) -> Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::InvalidAuthorization)?;
    let status =
        std::fs::read_to_string("/proc/self/status").map_err(|_| Error::InvalidAuthorization)?;
    let uid = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(2))
        .and_then(|raw| raw.parse::<u32>().ok())
        .ok_or(Error::InvalidAuthorization)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > maximum as u64
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != uid
        || path
            .canonicalize()
            .map_err(|_| Error::InvalidAuthorization)?
            != path
    {
        return Err(Error::InvalidAuthorization);
    }
    let bytes = std::fs::read(path).map_err(|_| Error::InvalidAuthorization)?;
    if bytes.len() > maximum {
        return Err(Error::InvalidAuthorization);
    }
    Ok(bytes)
}
#[cfg(not(target_os = "linux"))]
fn reader_private(_path: &std::path::Path, _maximum: usize) -> Result<Vec<u8>> {
    Err(Error::InvalidAuthorization)
}
fn reader_pin(
    value: &serde_json::Value,
    expected: &std::path::Path,
    maximum: usize,
) -> Result<Vec<u8>> {
    cj::exact_fields(value, &["path", "sha256_hex"])?;
    if value["path"].as_str() != expected.to_str() {
        return Err(Error::InvalidAuthorization);
    }
    let expected_digest = id(value["sha256_hex"].as_str().ok_or(Error::Malformed)?)?;
    let bytes = reader_private(expected, maximum)?;
    if <Id>::from(Sha256::digest(&bytes)) != expected_digest {
        return Err(Error::InvalidAuthorization);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn store_artifact_correction_has_one_closed_path_and_preserves_clock_paths() {
        let corrected = OperationalExecutionPaths::store_corrected();
        let original = OperationalExecutionPaths::for_ordinal(12).unwrap();
        assert_eq!(corrected.ordinal, 12);
        assert_eq!(corrected.clock, original.clock);
        assert_eq!(corrected.pin, original.pin);
        assert_eq!(corrected.query, original.query);
        assert_eq!(corrected.time_owner, original.time_owner);
        assert!(corrected.is_store_corrected());
        assert!(!original.is_store_corrected());
        let root = std::path::Path::new(RUN_ROOT);
        assert!(
            OperationalExecutionPaths::from_selection(&root.join(&corrected.selection))
                .unwrap()
                .is_store_corrected()
        );
        for bad in [
            "s08-operational-extension-selection-r15-store-corrected-2.json",
            "s08-operational-extension-selection-r16-store-corrected.json",
        ] {
            assert!(OperationalExecutionPaths::from_selection(&root.join(bad)).is_err());
        }
        assert_eq!(
            original
                .clock_selection_digest(b"unchanged selection")
                .unwrap(),
            <Id>::from(Sha256::digest(b"unchanged selection"))
        );
    }

    #[test]
    fn contact_time_artifact_successor_keeps_failed_and_installed_clocks_distinct() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [121; 32];
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_SUCCESSOR_SCHEMA,"root":RUN_ROOT,
            "owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_SUCCESSOR_TIME_OWNER_SHA256,
            "selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(tail.permit_sha256()),
            "boot_id":boot,"started_monotonic_ns":mono,
            "action_deadline_monotonic_ns":mono+6_600_000_000_000u64,
            "deadline_monotonic_ns":mono+7_200_000_000_000u64,"start_unix":unix,
            "action_deadline_unix":unix+6600,"deadline_unix":unix+7200,"budget_seconds":7200,
            "cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":12,"predecessor_clock_sha256":CONTACT_PREDECESSOR_CLOCK_SHA256,
            "checkpoint_height":5001,
            "checkpoint_block_hash_hex":"b081a6c4b1fd44c37d64a815df4962f0ea0a25778b7bcebe48ad8440f902361d",
            "checkpoint_state_hash_hex":"6b4f98aeacc10bd79fbd3d7f01336da01b5cec1edbd4d09d467b4b805f5d25af",
            "failed_clock_sha256":CONTACT_FAILED_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_FAILED_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_FAILED_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
        });
        let raw = cj::encode(&wire).unwrap();
        let clock = tail.verify_live_clock(&raw, selection).unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        let binding = clock.effect_lease().unwrap();
        assert_eq!(binding.run_ordinal, 12);
        assert_eq!(
            hex::encode(binding.master_authorization_sha256),
            CONTACT_MASTER_SHA256
        );
        let mut previous = binding;
        previous.run_ordinal = 10;
        previous.master_authorization_sha256 = id(FURTHER_MASTER_SHA256).unwrap();
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        previous.run_ordinal = 11;
        previous.master_authorization_sha256 = id(CONTACT_MASTER_SHA256).unwrap();
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_FAILED_CLOCK_SHA256).unwrap()
        ));
        assert!(
            tail.verify_clock_binding(&raw, id(CONTACT_FAILED_SELECTION_SHA256).unwrap())
                .is_err()
        );
        for (field, value) in [
            ("schema", serde_json::json!(CLOCK_CONTACT_SCHEMA)),
            ("run_ordinal", serde_json::json!(11)),
            ("run_ordinal", serde_json::json!(13)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_MASTER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_SUCCESSOR_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_FAILED_CLOCK_SHA256),
            ),
            ("checkpoint_height", serde_json::json!(5002)),
            (
                "checkpoint_block_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "original_preparation_receipt_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
            ("action_deadline_unix", serde_json::json!(unix + 6601)),
        ] {
            let mut changed = wire.clone();
            changed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&changed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("failed_clock_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let mut pre_cleanup = wire.clone();
        pre_cleanup["start_unix"] = 1794496015u64.into();
        pre_cleanup["action_deadline_unix"] = (1794496015u64 + 6600).into();
        pre_cleanup["deadline_unix"] = (1794496015u64 + 7200).into();
        assert!(
            tail.verify_clock_binding(&cj::encode(&pre_cleanup).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(12).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r15.json"
        );
        assert_eq!(paths.time_owner, CONTACT_SUCCESSOR_TIME_OWNER_FILE);
        assert_eq!(paths.permit_file(), tail.permit_filename());
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
    }
    #[test]
    fn ns2_time_artifact_successor_requires_actual_installed_lease_and_stopped_checkpoint() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [121; 32];
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS2_SCHEMA,"root":RUN_ROOT,
            "owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS2_TIME_OWNER_SHA256,
            "selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(tail.permit_sha256()),
            "boot_id":boot,"started_monotonic_ns":mono,
            "action_deadline_monotonic_ns":mono+6_600_000_000_000u64,
            "deadline_monotonic_ns":mono+7_200_000_000_000u64,"start_unix":unix,
            "action_deadline_unix":unix+6600,"deadline_unix":unix+7200,"budget_seconds":7200,
            "cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":13,"predecessor_clock_sha256":CONTACT_NS2_FAILED_CLOCK_SHA256,
            "checkpoint_height":CONTACT_NS2_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS2_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS2_CHECKPOINT_STATE_HEX,
            "failed_clock_sha256":CONTACT_NS2_FAILED_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS2_FAILED_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS2_FAILED_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
        });
        let raw = cj::encode(&wire).unwrap();
        let clock = tail.verify_live_clock(&raw, selection).unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        let binding = clock.effect_lease().unwrap();
        assert_eq!(binding.run_ordinal, 13);
        assert_eq!(
            hex::encode(binding.master_authorization_sha256),
            CONTACT_MASTER_SHA256
        );
        let mut previous = binding;
        previous.run_ordinal = 12;
        previous.master_authorization_sha256 = id(CONTACT_MASTER_SHA256).unwrap();
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_NS2_FAILED_CLOCK_SHA256).unwrap()
        ));
        previous.run_ordinal = 11;
        previous.master_authorization_sha256 = id(CONTACT_MASTER_SHA256).unwrap();
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_NS2_FAILED_CLOCK_SHA256).unwrap()
        ));
        assert!(
            tail.verify_clock_binding(&raw, id(CONTACT_NS2_FAILED_SELECTION_SHA256).unwrap())
                .is_err()
        );
        for (field, value) in [
            ("schema", serde_json::json!(CLOCK_CONTACT_SCHEMA)),
            ("run_ordinal", serde_json::json!(11)),
            ("run_ordinal", serde_json::json!(12)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_MASTER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS2_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_PREDECESSOR_CLOCK_SHA256),
            ),
            ("checkpoint_height", serde_json::json!(5001)),
            (
                "checkpoint_block_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "original_preparation_receipt_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
            ("action_deadline_unix", serde_json::json!(unix + 6601)),
        ] {
            let mut changed = wire.clone();
            changed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&changed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("failed_clock_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let mut pre_cleanup = wire.clone();
        pre_cleanup["start_unix"] = CONTACT_NS2_AFTER_UNIX.into();
        pre_cleanup["action_deadline_unix"] = (CONTACT_NS2_AFTER_UNIX + 6600).into();
        pre_cleanup["deadline_unix"] = (CONTACT_NS2_AFTER_UNIX + 7200).into();
        assert!(
            tail.verify_clock_binding(&cj::encode(&pre_cleanup).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(13).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r16.json"
        );
        assert_eq!(paths.time_owner, CONTACT_NS2_TIME_OWNER_FILE);
        assert_eq!(paths.permit_file(), tail.permit_filename());
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
    }
    #[test]
    fn ns3_time_artifact_successor_requires_actual_installed_lease_and_stopped_checkpoint() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [121; 32];
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS3_SCHEMA,"root":RUN_ROOT,
            "owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS3_TIME_OWNER_SHA256,
            "selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(tail.permit_sha256()),
            "boot_id":boot,"started_monotonic_ns":mono,
            "action_deadline_monotonic_ns":mono+6_600_000_000_000u64,
            "deadline_monotonic_ns":mono+7_200_000_000_000u64,"start_unix":unix,
            "action_deadline_unix":unix+6600,"deadline_unix":unix+7200,"budget_seconds":7200,
            "cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":14,"predecessor_clock_sha256":CONTACT_NS3_FAILED_CLOCK_SHA256,
            "checkpoint_height":CONTACT_NS3_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS3_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS3_CHECKPOINT_STATE_HEX,
            "failed_clock_sha256":CONTACT_NS3_FAILED_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS3_FAILED_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS3_FAILED_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
        });
        let raw = cj::encode(&wire).unwrap();
        let clock = tail.verify_live_clock(&raw, selection).unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        let binding = clock.effect_lease().unwrap();
        assert_eq!(binding.run_ordinal, 14);
        assert_eq!(
            hex::encode(binding.master_authorization_sha256),
            CONTACT_MASTER_SHA256
        );
        let mut previous = binding;
        previous.run_ordinal = 13;
        previous.master_authorization_sha256 = id(CONTACT_MASTER_SHA256).unwrap();
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_NS3_FAILED_CLOCK_SHA256).unwrap()
        ));
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_NS2_FAILED_CLOCK_SHA256).unwrap()
        ));
        previous.master_authorization_sha256 = id(FURTHER_MASTER_SHA256).unwrap();
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_NS3_FAILED_CLOCK_SHA256).unwrap()
        ));
        previous.run_ordinal = 12;
        previous.master_authorization_sha256 = id(CONTACT_MASTER_SHA256).unwrap();
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(previous),
            id(CONTACT_NS3_FAILED_CLOCK_SHA256).unwrap()
        ));
        assert!(
            tail.verify_clock_binding(&raw, id(CONTACT_NS3_FAILED_SELECTION_SHA256).unwrap())
                .is_err()
        );
        for (field, value) in [
            ("schema", serde_json::json!(CLOCK_CONTACT_SCHEMA)),
            ("run_ordinal", serde_json::json!(11)),
            ("run_ordinal", serde_json::json!(12)),
            ("run_ordinal", serde_json::json!(13)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_MASTER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_PREDECESSOR_CLOCK_SHA256),
            ),
            ("checkpoint_height", serde_json::json!(5001)),
            (
                "checkpoint_block_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "original_preparation_receipt_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
            ("action_deadline_unix", serde_json::json!(unix + 6601)),
        ] {
            let mut changed = wire.clone();
            changed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&changed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("failed_clock_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let mut pre_cleanup = wire.clone();
        pre_cleanup["start_unix"] = CONTACT_NS3_AFTER_UNIX.into();
        pre_cleanup["action_deadline_unix"] = (CONTACT_NS3_AFTER_UNIX + 6600).into();
        pre_cleanup["deadline_unix"] = (CONTACT_NS3_AFTER_UNIX + 7200).into();
        assert!(
            tail.verify_clock_binding(&cj::encode(&pre_cleanup).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(14).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r17-ready.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r17-ready.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r17-ready.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r17.json");
        assert_eq!(paths.query, "s08-operational-extension-query-r17.json");
        assert_eq!(paths.pin, "swap-s08-operational-effect-lease-r17.json");
        let root = std::path::Path::new(RUN_ROOT);
        assert_eq!(
            OperationalExecutionPaths::from_selection(&root.join(&paths.selection))
                .unwrap()
                .ordinal,
            14
        );
        for refused in [
            "s08-operational-extension-selection-r17.json",
            "s08-operational-extension-selection-r17-checked.json",
            "s08-operational-extension-selection-r17-final.json",
            "s08-operational-extension-selection-r17-ready-copy.json",
            "s08-operational-extension-selection-r18-ready.json",
        ] {
            assert!(OperationalExecutionPaths::from_selection(&root.join(refused)).is_err());
        }
        assert_eq!(paths.time_owner, CONTACT_NS3_TIME_OWNER_FILE);
        assert_eq!(paths.permit_file(), tail.permit_filename());
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
    }
    #[test]
    fn ns4_clock_is_one_receive_only_successor_of_the_installed_ns3_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_NS4_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS4_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS4_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"ns4-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":15,"predecessor_clock_sha256":CONTACT_NS4_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_NS4_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS4_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS4_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_NS4_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_NS4_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS4_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS4_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 14;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS4_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 13;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS4_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(16)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS4_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_NS4_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(15).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r18-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r18-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r18-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r18.json");
        assert_eq!(paths.time_owner, CONTACT_NS4_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            15
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r18.json",
            "s08-operational-extension-selection-r18-ready.json",
            "s08-operational-extension-selection-r18-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn ns5_clock_is_one_receive_only_successor_of_the_installed_ns4_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_NS5_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS5_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS5_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"ns5-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":16,"predecessor_clock_sha256":CONTACT_NS5_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_NS5_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS5_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS5_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_NS5_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_NS5_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS5_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS5_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 15;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS5_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 14;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS5_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(17)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS5_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_NS5_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(16).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r19-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r19-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r19-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r19.json");
        assert_eq!(paths.time_owner, CONTACT_NS5_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            16
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r19-copy.json",
            "s08-operational-extension-selection-r19-ready.json",
            "s08-operational-extension-selection-r19-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn ns6_clock_is_one_receive_only_successor_of_the_installed_ns5_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_NS6_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS6_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS6_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"ns6-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":17,"predecessor_clock_sha256":CONTACT_NS6_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_NS6_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS6_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS6_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_NS6_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_NS6_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS6_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS6_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 16;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS6_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 14;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS6_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(18)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS6_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_NS6_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(17).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r20-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r20-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r20-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r20.json");
        assert_eq!(paths.time_owner, CONTACT_NS6_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            17
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r20.json",
            "s08-operational-extension-selection-r20-ready.json",
            "s08-operational-extension-selection-r20-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn ns7_clock_is_one_receive_only_successor_of_the_installed_ns6_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_NS7_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS7_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS7_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"ns7-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":18,"predecessor_clock_sha256":CONTACT_NS7_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_NS7_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS7_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS7_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_NS7_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_NS7_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS7_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS7_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 17;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS7_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 14;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS7_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(19)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS7_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_NS7_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(18).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r21-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r21-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r21-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r21.json");
        assert_eq!(paths.time_owner, CONTACT_NS7_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            18
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r21.json",
            "s08-operational-extension-selection-r21-ready.json",
            "s08-operational-extension-selection-r21-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn ns8_clock_is_one_external_only_successor_of_the_installed_ns7_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_NS8_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS8_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS8_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"ns8-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":19,"predecessor_clock_sha256":CONTACT_NS8_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_NS8_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS8_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS8_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_NS8_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_NS8_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS8_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS8_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 18;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS8_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 14;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS8_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(20)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS8_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_NS8_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(19).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r22-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r22-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r22-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r22.json");
        assert_eq!(paths.time_owner, CONTACT_NS8_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            19
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r22.json",
            "s08-operational-extension-selection-r22-ready.json",
            "s08-operational-extension-selection-r22-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn ns8_r1_clock_is_one_external_only_successor_of_the_installed_ns8_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_NS8_R1_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_NS8_R1_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_NS8_R1_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"ns8_r1-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":20,"predecessor_clock_sha256":CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_NS8_R1_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_NS8_R1_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_NS8_R1_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_NS8_R1_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_NS8_R1_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_NS8_R1_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 19;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 14;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_NS8_R1_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(21)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_NS8_R1_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_NS8_R1_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(20).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r23-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r23-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r23-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r23.json");
        assert_eq!(paths.time_owner, CONTACT_NS8_R1_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            20
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r23.json",
            "s08-operational-extension-selection-r23-ready.json",
            "s08-operational-extension-selection-r23-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn obs2_clock_is_one_external_only_successor_of_the_closed_ns8_r1_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_OBS2_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_OBS2_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_OBS2_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"obs2-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":21,"predecessor_clock_sha256":CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_OBS2_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_OBS2_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_OBS2_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_OBS2_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_OBS2_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_OBS2_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 20;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 14;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_OBS2_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(22)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_OBS2_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_OBS2_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(21).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r24-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r24-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r24-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r24.json");
        assert_eq!(paths.time_owner, CONTACT_OBS2_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            21
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r24.json",
            "s08-operational-extension-selection-r24-ready.json",
            "s08-operational-extension-selection-r24-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn original_contact_clock_is_one_separate_bounded_successor() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [111; 32];
        let wire = serde_json::json!({"schema":CLOCK_CONTACT_SCHEMA,"root":RUN_ROOT,
            "owner_decision_sha256":DECISION_SHA256,"time_owner_decision_sha256":CONTACT_MASTER_SHA256,
            "selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(tail.permit_sha256()),
            "boot_id":boot,"started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+6_600_000_000_000u64,
            "deadline_monotonic_ns":mono+7_200_000_000_000u64,"start_unix":unix,
            "action_deadline_unix":unix+6600,"deadline_unix":unix+7200,"budget_seconds":7200,
            "cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,"run_ordinal":11,
            "predecessor_clock_sha256":CONTACT_PREDECESSOR_CLOCK_SHA256,"checkpoint_height":5000,
            "checkpoint_block_hash_hex":hex::encode([112;32]),"checkpoint_state_hash_hex":hex::encode([113;32])});
        let raw = cj::encode(&wire).unwrap();
        let clock = tail.verify_live_clock(&raw, selection).unwrap();
        assert_eq!(clock.canonical_bytes(), raw);
        assert_eq!(clock.monitor_max_height(), TAIL_MONITOR_MAX_HEIGHT);
        let binding = clock.effect_lease().unwrap();
        let mut previous = binding;
        previous.run_ordinal = 10;
        previous.master_authorization_sha256 = id(FURTHER_MASTER_SHA256).unwrap();
        let prior_sha = id(CONTACT_PREDECESSOR_CLOCK_SHA256).unwrap();
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(previous),
            prior_sha
        ));
        previous.run_ordinal = 9;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(previous),
            prior_sha
        ));
        previous.run_ordinal = 10;
        previous.master_authorization_sha256 = id(CONTACT_MASTER_SHA256).unwrap();
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(previous),
            prior_sha
        ));
        assert!(!installed_effect_predecessor_matches(
            binding, None, prior_sha
        ));
        for (field, value) in [
            ("schema", serde_json::json!(CLOCK_FURTHER_SCHEMA)),
            ("run_ordinal", serde_json::json!(10)),
            ("run_ordinal", serde_json::json!(12)),
            (
                "master_authorization_sha256",
                serde_json::json!(FURTHER_MASTER_SHA256),
            ),
            (
                "time_owner_decision_sha256",
                serde_json::json!(FURTHER_MASTER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(TAIL_PREDECESSOR_CLOCK_SHA256),
            ),
            ("budget_seconds", serde_json::json!(10800)),
            ("checkpoint_height", serde_json::json!(6145)),
        ] {
            let mut changed = wire.clone();
            changed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&changed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let run5 =
            VerifiedOperationalExtension::verify(&approved_successor_permit_bytes().unwrap())
                .unwrap();
        assert!(run5.verify_clock_binding(&raw, selection).is_err());
        let paths = OperationalExecutionPaths::for_ordinal(11).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r14.json"
        );
        assert_eq!(paths.time_owner, CONTACT_MASTER_FILE);
        assert_eq!(paths.permit_file(), tail.permit_filename());
    }
    #[test]
    fn obs3_clock_is_one_external_only_successor_of_the_closed_obs2_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_OBS3_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_OBS3_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_OBS3_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"obs3-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":22,"predecessor_clock_sha256":CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_OBS3_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_OBS3_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_OBS3_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_OBS3_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_OBS3_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_OBS3_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 21;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        prior.run_ordinal = 14;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_OBS3_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(23)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_OBS3_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_OBS3_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(22).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r25-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r25-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r25-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r25.json");
        assert_eq!(paths.time_owner, CONTACT_OBS3_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            22
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r25.json",
            "s08-operational-extension-selection-r25-ready.json",
            "s08-operational-extension-selection-r25-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn obs5_clock_is_one_external_only_successor_of_the_closed_obs3_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_OBS5_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_OBS5_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_OBS5_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"obs5-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":23,"predecessor_clock_sha256":CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_OBS5_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_OBS5_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_OBS5_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_OBS5_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_OBS5_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_OBS5_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 22;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for refused_predecessor in [14, 21, 23] {
            prior.run_ordinal = refused_predecessor;
            assert!(!installed_effect_predecessor_matches(
                binding,
                Some(prior),
                id(CONTACT_OBS5_PREDECESSOR_CLOCK_SHA256).unwrap()
            ));
        }
        prior.run_ordinal = 22;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            [0xaa; 32]
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(24)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_OBS5_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_OBS5_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(23).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r26-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r26-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r26-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r26.json");
        assert_eq!(paths.time_owner, CONTACT_OBS5_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            23
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r26.json",
            "s08-operational-extension-selection-r26-ready.json",
            "s08-operational-extension-selection-r26-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn obs6_clock_is_one_external_only_successor_of_the_closed_obs5_lease() {
        let tail =
            VerifiedOperationalExtension::verify(&approved_tail_successor_permit_bytes().unwrap())
                .unwrap();
        let selection = [122; 32];
        let start = CONTACT_OBS6_AFTER_UNIX + 1;
        let wire = serde_json::json!({
            "schema":CLOCK_CONTACT_OBS6_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":CONTACT_OBS6_TIME_OWNER_SHA256,"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(tail.permit_sha256()),"boot_id":"obs6-data-only",
            "started_monotonic_ns":1u64,"action_deadline_monotonic_ns":6_600_000_000_001u64,
            "deadline_monotonic_ns":7_200_000_000_001u64,"start_unix":start,
            "action_deadline_unix":start+6600,"deadline_unix":start+7200,
            "budget_seconds":7200,"cleanup_reserve_seconds":600,"master_authorization_sha256":CONTACT_MASTER_SHA256,
            "run_ordinal":24,"predecessor_clock_sha256":CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256,
            "failed_clock_sha256":CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256,
            "failed_selection_sha256":CONTACT_OBS6_PREDECESSOR_SELECTION_SHA256,
            "failed_cleanup_sha256":CONTACT_OBS6_PREDECESSOR_CLEANUP_SHA256,
            "original_preparation_receipt_sha256":CONTACT_PREPARATION_RECEIPT_SHA256,
            "confirmed_transfer_sha256":CONTACT_OBS6_CONFIRMED_TRANSFER_SHA256,
            "checkpoint_height":CONTACT_OBS6_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":CONTACT_OBS6_CHECKPOINT_BLOCK_HEX,
            "checkpoint_state_hash_hex":CONTACT_OBS6_CHECKPOINT_STATE_HEX
        });
        let clock = tail
            .verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        assert_eq!((tail.max_native_height(), MAX_HANDOVERS), (6144, 14));
        assert!(clock.check_live(&tail).is_err());
        let binding = clock.effect_lease().unwrap();
        let mut prior = binding;
        prior.run_ordinal = 23;
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(prior),
            id(CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        for refused_predecessor in [14, 22, 24] {
            prior.run_ordinal = refused_predecessor;
            assert!(!installed_effect_predecessor_matches(
                binding,
                Some(prior),
                id(CONTACT_OBS6_PREDECESSOR_CLOCK_SHA256).unwrap()
            ));
        }
        prior.run_ordinal = 23;
        assert!(!installed_effect_predecessor_matches(
            binding,
            Some(prior),
            [0xaa; 32]
        ));
        for (field, value) in [
            ("run_ordinal", serde_json::json!(25)),
            ("schema", serde_json::json!(CLOCK_CONTACT_NS3_SCHEMA)),
            (
                "time_owner_decision_sha256",
                serde_json::json!(CONTACT_NS3_TIME_OWNER_SHA256),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(CONTACT_OBS6_TIME_OWNER_SHA256),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(CONTACT_NS3_FAILED_CLOCK_SHA256),
            ),
            ("failed_clock_sha256", serde_json::json!("aa".repeat(32))),
            (
                "failed_selection_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            ("failed_cleanup_sha256", serde_json::json!("aa".repeat(32))),
            (
                "confirmed_transfer_sha256",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "checkpoint_height",
                serde_json::json!(CONTACT_OBS6_CHECKPOINT_HEIGHT - 1),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!("aa".repeat(32)),
            ),
            ("budget_seconds", serde_json::json!(10800)),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut missing = wire.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("confirmed_transfer_sha256");
        assert!(
            tail.verify_clock_binding(&cj::encode(&missing).unwrap(), selection)
                .is_err()
        );
        let paths = OperationalExecutionPaths::for_ordinal(24).unwrap();
        assert_eq!(
            paths.selection,
            "s08-operational-extension-selection-r27-checked.json"
        );
        assert_eq!(
            paths.roles,
            "s08-operational-extension-roles-r27-checked.json"
        );
        assert_eq!(
            paths.reader_adoption,
            "s08-operational-extension-reader-adoption-r27-checked.json"
        );
        assert_eq!(paths.clock, "s08-operational-extension-started-r27.json");
        assert_eq!(paths.time_owner, CONTACT_OBS6_TIME_OWNER_FILE);
        assert_eq!(
            OperationalExecutionPaths::from_selection(
                &std::path::Path::new(RUN_ROOT).join(&paths.selection)
            )
            .unwrap()
            .ordinal,
            24
        );
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        for refused in [
            "s08-operational-extension-selection-r27.json",
            "s08-operational-extension-selection-r27-ready.json",
            "s08-operational-extension-selection-r27-checked-copy.json",
        ] {
            assert!(
                OperationalExecutionPaths::from_selection(
                    &std::path::Path::new(RUN_ROOT).join(refused)
                )
                .is_err()
            );
        }
    }
    #[test]
    fn five_further_clocks_are_bounded_and_keep_installed_predecessor_separate() {
        let permit =
            VerifiedOperationalExtension::verify(&approved_successor_permit_bytes().unwrap())
                .unwrap();
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [71; 32];
        let mut wire = serde_json::json!({"schema":CLOCK_FURTHER_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([72;32]),"selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(permit.permit_sha256()),
            "boot_id":boot,"started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+10_200_000_000_000u64,
            "deadline_monotonic_ns":mono+10_800_000_000_000u64,"start_unix":unix,"action_deadline_unix":unix+10200,"deadline_unix":unix+10800,
            "budget_seconds":10800,"cleanup_reserve_seconds":600,"master_authorization_sha256":FURTHER_MASTER_SHA256,"run_ordinal":6,
            "predecessor_clock_sha256":FURTHER_PREDECESSOR_CLOCK_SHA256,"checkpoint_height":FURTHER_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":FURTHER_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":FURTHER_CHECKPOINT_STATE_HEX});
        let first = permit
            .verify_live_clock(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(first.monitor_max_height(), 5119);
        let mut predecessor = first.effect_lease().unwrap();
        predecessor.run_ordinal = 5;
        predecessor.master_authorization_sha256 = id(EFFECT_MASTER_SHA256).unwrap();
        assert!(installed_effect_predecessor_matches(
            first.effect_lease().unwrap(),
            Some(predecessor),
            id(FURTHER_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        assert!(!installed_effect_predecessor_matches(
            first.effect_lease().unwrap(),
            Some(predecessor),
            [0; 32]
        ));
        assert!(!installed_effect_predecessor_matches(
            first.effect_lease().unwrap(),
            None,
            [0; 32]
        ));
        for (key, value) in [
            ("run_ordinal", serde_json::json!(11)),
            ("run_ordinal", serde_json::json!(5)),
            (
                "master_authorization_sha256",
                serde_json::json!(EFFECT_MASTER_SHA256),
            ),
            ("permit_sha256", serde_json::json!(BASE_PERMIT_SHA256)),
            ("checkpoint_height", serde_json::json!(4128)),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!(RUN5_CHECKPOINT_STATE_HEX),
            ),
        ] {
            let mut bad = wire.clone();
            bad[key] = value;
            assert!(
                permit
                    .verify_clock_binding(&cj::encode(&bad).unwrap(), selection)
                    .is_err()
            );
        }
        let mut prior = first;
        for ordinal in 7..=10 {
            wire["run_ordinal"] = ordinal.into();
            wire["predecessor_clock_sha256"] = hex::encode(prior.clock_sha256()).into();
            wire["selection_sha256"] = hex::encode([ordinal; 32]).into();
            for key in ["start_unix", "action_deadline_unix", "deadline_unix"] {
                wire[key] = (wire[key].as_u64().unwrap() + 1).into();
            }
            for key in [
                "started_monotonic_ns",
                "action_deadline_monotonic_ns",
                "deadline_monotonic_ns",
            ] {
                wire[key] = (wire[key].as_u64().unwrap() + 1_000_000_000).into();
            }
            let next = permit
                .verify_clock_binding(&cj::encode(&wire).unwrap(), [ordinal; 32])
                .unwrap();
            next.check_successor_of(&prior).unwrap();
            assert!(next.check_successor_of(&next).is_err());
            assert!(prior.check_successor_of(&next).is_err());
            assert_eq!(
                OperationalExecutionPaths::for_ordinal(ordinal)
                    .unwrap()
                    .selection,
                format!("s08-operational-extension-selection-r{}.json", ordinal + 3)
            );
            prior = next;
        }
        assert!(OperationalExecutionPaths::for_ordinal(25).is_err());
        assert!(
            OperationalExecutionPaths::from_selection(std::path::Path::new(
                "/tmp/s08-operational-extension-selection-r9.json"
            ))
            .is_err()
        );
        wire["boot_id"] = "crossed-boot".into();
        assert!(
            permit
                .verify_live_clock(&cj::encode(&wire).unwrap(), [10; 32])
                .is_err()
        );
    }
    #[test]
    fn run5_successor_preserves_v1_prefix_and_refuses_crossed_limits() {
        let old_raw = approved_permit_bytes().unwrap();
        let old = VerifiedOperationalExtension::verify(&old_raw).unwrap();
        let raw = approved_successor_permit_bytes().unwrap();
        assert_eq!(hex::encode(Sha256::digest(&old_raw)), BASE_PERMIT_SHA256);
        assert_eq!(hex::encode(Sha256::digest(&raw)), SUCCESSOR_PERMIT_SHA256);
        let next = VerifiedOperationalExtension::verify(&raw).unwrap();
        assert_eq!(hex::encode(next.identity()), SUCCESSOR_PERMIT_DIGEST_HEX);
        assert!(next.is_successor_of(&old));
        assert!(!old.permits_history(&next));
        assert_eq!(next.predecessor().unwrap().canonical_bytes(), old_raw);
        assert_eq!(next.original_context(), old.original_context());
        assert_eq!(
            (
                next.max_handovers(),
                next.max_native_height(),
                next.monitor_max_height()
            ),
            (14, 5120, 5119)
        );
        assert_eq!(next.anchor().height, 4081);
        assert_eq!(next.for_activation_height(3826), Some(&old));
        assert_eq!(next.for_activation_height(4081), Some(&next));
        for height in [0, 3826, 3827, 4080, 4081] {
            assert_eq!(next.for_state_height(height), &old);
        }
        assert_eq!(next.for_state_height(4082), &next);
        for (key, value) in [
            ("max_native_height", serde_json::json!(5121)),
            ("monitor_max_height", serde_json::json!(5120)),
            ("max_handovers", serde_json::json!(15)),
            ("run_ordinal", serde_json::json!(6)),
            (
                "base_permit_sha256",
                serde_json::json!(hex::encode([0; 32])),
            ),
            (
                "predecessor_clock_sha256",
                serde_json::json!(RUN4_PREDECESSOR_CLOCK_SHA256),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!(ANCHOR_STATE_HASH_HEX),
            ),
        ] {
            let mut crossed = cj::parse_unique(&raw, MAX_PERMIT_BYTES).unwrap();
            crossed[key] = value;
            assert!(
                VerifiedOperationalExtension::verify(&cj::encode(&crossed).unwrap()).is_err(),
                "{key}"
            );
        }
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [51; 32];
        let mut wire = serde_json::json!({"schema":CLOCK_RUN5_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([52;32]),"selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(next.permit_sha256()),
            "boot_id":boot,"started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+10_200_000_000_000u64,
            "deadline_monotonic_ns":mono+10_800_000_000_000u64,"start_unix":unix,"action_deadline_unix":unix+10200,"deadline_unix":unix+10800,
            "budget_seconds":10800,"cleanup_reserve_seconds":600,"master_authorization_sha256":EFFECT_MASTER_SHA256,
            "run_ordinal":5,"predecessor_clock_sha256":RUN5_PREDECESSOR_CLOCK_SHA256,"checkpoint_height":RUN5_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":RUN5_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":RUN5_CHECKPOINT_STATE_HEX});
        let clock = next
            .verify_live_clock(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 5119);
        let mut installed = clock.effect_lease().unwrap();
        installed.run_ordinal = 4;
        assert!(installed_effect_predecessor_matches(
            clock.effect_lease().unwrap(),
            Some(installed),
            id(RUN5_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        assert!(!installed_effect_predecessor_matches(
            clock.effect_lease().unwrap(),
            Some(installed),
            id(RUN4_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        assert!(
            old.verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
                .is_err()
        );
        wire["run_ordinal"] = 6.into();
        assert!(
            next.verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
                .is_err()
        );
    }
    #[test]
    fn tail_height_successor_keeps_historical_anchors_and_exact_run9_boundary() {
        let base_raw = approved_permit_bytes().unwrap();
        let run5_raw = approved_successor_permit_bytes().unwrap();
        let base = VerifiedOperationalExtension::verify(&base_raw).unwrap();
        let run5 = VerifiedOperationalExtension::verify(&run5_raw).unwrap();
        let raw = approved_tail_successor_permit_bytes().unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&raw)),
            TAIL_SUCCESSOR_PERMIT_SHA256
        );
        let tail = VerifiedOperationalExtension::verify(&raw).unwrap();
        assert_eq!(
            hex::encode(tail.identity()),
            TAIL_SUCCESSOR_PERMIT_DIGEST_HEX
        );
        assert!(tail.is_tail_successor());
        assert!(tail.is_successor_of(&run5));
        assert!(!tail.is_successor_of(&base));
        assert!(tail.permits_history(&base));
        assert!(tail.permits_history(&run5));
        assert!(!run5.permits_history(&tail));
        assert_eq!(tail.predecessor().unwrap().canonical_bytes(), run5_raw);
        assert_eq!(
            tail.predecessor()
                .unwrap()
                .predecessor()
                .unwrap()
                .canonical_bytes(),
            base_raw
        );
        assert_eq!(
            (
                tail.max_handovers(),
                tail.max_native_height(),
                tail.monitor_max_height()
            ),
            (14, 6144, 6143)
        );
        for (height, expected) in [(3826, &base), (4081, &run5), (4961, &tail)] {
            assert_eq!(tail.for_activation_height(height), Some(expected));
        }
        for (height, expected) in [
            (3826, &base),
            (4081, &base),
            (4082, &run5),
            (4961, &run5),
            (4962, &tail),
        ] {
            assert_eq!(tail.for_state_height(height), expected);
        }
        for ordinal in [9, 10] {
            assert_eq!(
                OperationalExecutionPaths::for_ordinal(ordinal)
                    .unwrap()
                    .permit_file(),
                tail.permit_filename()
            );
        }
        for (field, value) in [
            ("max_native_height", serde_json::json!(6145)),
            ("monitor_max_height", serde_json::json!(6144)),
            ("max_handovers", serde_json::json!(15)),
            ("run_ordinal", serde_json::json!(8)),
            (
                "predecessor_clock_sha256",
                serde_json::json!(RUN5_PREDECESSOR_CLOCK_SHA256),
            ),
            (
                "predecessor_permit_sha256",
                serde_json::json!(BASE_PERMIT_SHA256),
            ),
        ] {
            let mut crossed = cj::parse_unique(&raw, MAX_PERMIT_BYTES).unwrap();
            crossed[field] = value;
            assert!(
                VerifiedOperationalExtension::verify(&cj::encode(&crossed).unwrap()).is_err(),
                "{field}"
            );
        }
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [91; 32];
        let wire = serde_json::json!({"schema":CLOCK_FURTHER_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([92;32]),"selection_sha256":hex::encode(selection),"permit_sha256":TAIL_SUCCESSOR_PERMIT_SHA256,
            "boot_id":boot,"started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+10_200_000_000_000u64,
            "deadline_monotonic_ns":mono+10_800_000_000_000u64,"start_unix":unix,"action_deadline_unix":unix+10200,"deadline_unix":unix+10800,
            "budget_seconds":10800,"cleanup_reserve_seconds":600,"master_authorization_sha256":FURTHER_MASTER_SHA256,"run_ordinal":9,
            "predecessor_clock_sha256":TAIL_PREDECESSOR_CLOCK_SHA256,"checkpoint_height":TAIL_CHECKPOINT_HEIGHT,
            "checkpoint_block_hash_hex":TAIL_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":TAIL_CHECKPOINT_STATE_HEX});
        let clock = tail
            .verify_live_clock(&cj::encode(&wire).unwrap(), selection)
            .unwrap();
        assert_eq!(clock.monitor_max_height(), 6143);
        let binding = clock.effect_lease().unwrap();
        let mut previous_binding = binding;
        previous_binding.run_ordinal = 8;
        let predecessor_clock = id(TAIL_PREDECESSOR_CLOCK_SHA256).unwrap();
        assert!(installed_effect_predecessor_matches(
            binding,
            Some(previous_binding),
            predecessor_clock
        ));
        assert!(operational_permit_successor_matches(
            tail.identity(),
            run5.identity(),
            binding,
            Some(previous_binding),
            predecessor_clock
        ));
        for (previous_permit, previous, previous_clock) in [
            (base.identity(), Some(previous_binding), predecessor_clock),
            (run5.identity(), None, predecessor_clock),
            (run5.identity(), Some(previous_binding), [0; 32]),
        ] {
            assert!(!operational_permit_successor_matches(
                tail.identity(),
                previous_permit,
                binding,
                previous,
                previous_clock
            ));
        }
        previous_binding.run_ordinal = 7;
        assert!(!operational_permit_successor_matches(
            tail.identity(),
            run5.identity(),
            binding,
            Some(previous_binding),
            predecessor_clock
        ));
        assert!(
            run5.verify_clock_binding(&cj::encode(&wire).unwrap(), selection)
                .is_err()
        );
        for (field, value) in [
            ("schema", serde_json::json!(CLOCK_RUN5_SCHEMA)),
            ("run_ordinal", serde_json::json!(8)),
            (
                "predecessor_clock_sha256",
                serde_json::json!(FURTHER_PREDECESSOR_CLOCK_SHA256),
            ),
            ("checkpoint_height", serde_json::json!(4962)),
            (
                "checkpoint_block_hash_hex",
                serde_json::json!(RUN5_CHECKPOINT_BLOCK_HEX),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!(RUN5_CHECKPOINT_STATE_HEX),
            ),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                tail.verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err(),
                "{field}"
            );
        }
        let mut expired = wire.clone();
        expired["started_monotonic_ns"] = 1.into();
        expired["action_deadline_monotonic_ns"] = 10_200_000_000_001u64.into();
        expired["deadline_monotonic_ns"] = 10_800_000_000_001u64.into();
        expired["start_unix"] = 1.into();
        expired["action_deadline_unix"] = 10201.into();
        expired["deadline_unix"] = 10801.into();
        assert!(
            tail.verify_clock_binding(&cj::encode(&expired).unwrap(), selection)
                .is_ok()
        );
        assert!(
            tail.verify_live_clock(&cj::encode(&expired).unwrap(), selection)
                .is_err()
        );
        let mut next = wire.clone();
        next["run_ordinal"] = 10.into();
        next["predecessor_clock_sha256"] = hex::encode(clock.clock_sha256()).into();
        next["selection_sha256"] = hex::encode([93; 32]).into();
        for field in ["start_unix", "action_deadline_unix", "deadline_unix"] {
            next[field] = (next[field].as_u64().unwrap() + 1).into();
        }
        for field in [
            "started_monotonic_ns",
            "action_deadline_monotonic_ns",
            "deadline_monotonic_ns",
        ] {
            next[field] = (next[field].as_u64().unwrap() + 1_000_000_000).into();
        }
        let renewed = tail
            .verify_clock_binding(&cj::encode(&next).unwrap(), [93; 32])
            .unwrap();
        renewed.check_successor_of(&clock).unwrap();
        assert!(clock.check_successor_of(&renewed).is_err());
    }
    #[test]
    fn operational_tail_participants_bind_exact_original_digests_and_pairs() {
        let permit =
            VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
        let alice_original = id(TAIL_ALICE_ORIGINAL_SHA256).unwrap();
        let alice_pair = id(TAIL_ALICE_PAIR_ID_HEX).unwrap();
        let carol_original = id(TAIL_CAROL_ORIGINAL_SHA256).unwrap();
        let carol_pair = id(TAIL_CAROL_PAIR_ID_HEX).unwrap();
        // Internal digest fixtures avoid retaining any Original160 wallet bytes.
        let alice =
            VerifiedOperationalTailParticipant::from_digest(&permit, alice_original, alice_pair)
                .unwrap();
        let carol =
            VerifiedOperationalTailParticipant::from_digest(&permit, carol_original, carol_pair)
                .unwrap();
        assert_eq!(alice.permit_identity(), permit.identity());
        assert_eq!(alice.pair_identity(), alice_pair);
        assert_eq!(carol.pair_identity(), carol_pair);
        assert!(
            VerifiedOperationalTailParticipant::from_digest(&permit, alice_original, carol_pair)
                .is_err()
        );
        assert!(
            VerifiedOperationalTailParticipant::from_digest(&permit, carol_original, alice_pair)
                .is_err()
        );
        assert!(
            VerifiedOperationalTailParticipant::from_digest(&permit, [0; 32], alice_pair).is_err()
        );
        assert!(
            VerifiedOperationalTailParticipant::from_digest(
                &permit,
                alice_original,
                permit.publication_pair_identity()
            )
            .is_err()
        );
        let bob_original =
            id("1914def4ab64074aea2dabd39c94da013d52d0c0c66c3677805432d4eed7f8c7").unwrap();
        assert!(
            VerifiedOperationalTailParticipant::from_digest(
                &permit,
                bob_original,
                permit.publication_pair_identity()
            )
            .is_err()
        );
        assert!(
            VerifiedOperationalTailParticipant::verify(&permit, &[0; 160], alice_pair).is_err()
        );
        assert!(alice.check_original(&[0; 160]).is_err());
        assert_eq!(
            hex::encode(Sha256::digest(approved_permit_bytes().unwrap())),
            "2a8a92617a63b14e6e2a06c49b244b5a650ade21f7a624d751b2ec46058e3138"
        );
    }
    #[test]
    fn reader_adoption_preserves_published_permit_and_checks_config_lineage() {
        let approved = approved_permit_bytes().unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&approved)),
            "2a8a92617a63b14e6e2a06c49b244b5a650ade21f7a624d751b2ec46058e3138"
        );
        let extension = VerifiedOperationalExtension::verify(&approved).unwrap();
        let reader = hex::encode([3; 32]);
        let wire = serde_json::json!({"schema":READER_ADOPTION_SCHEMA,"root":RUN_ROOT,
            "owner_decision_sha256":DECISION_SHA256,"permit_sha256":hex::encode(extension.permit_sha256()),
            "permit_digest_hex":hex::encode(extension.identity()),"enrolled_primary_sha256":ENROLLED_PRIMARY_SHA256,
            "adopted_reader_sha256":reader,"supplemental_sha256":reader,"scope":READER_ADOPTION_SCOPE,
            "source_head":"11".repeat(20),"production_compiled_source_json_sha256":"22".repeat(32),
            "authority_basis":READER_ADOPTION_BASIS});
        let raw = cj::encode(&wire).unwrap();
        let checked = VerifiedReaderAdoption::verify(&raw, &extension).unwrap();
        assert_eq!(
            checked.enrolled_identity(),
            id(ENROLLED_PRIMARY_SHA256).unwrap()
        );
        assert_eq!(checked.reader_identity(), [3; 32]);
        assert_eq!(checked.reader_identity(), checked.supplemental_identity());
        assert_eq!(checked.permit_identity(), extension.identity());
        let context = extension.original_context();
        let mut original: [u8; 160] = [
            context.network,
            context.config,
            context.profile,
            context.genesis,
            [7; 32],
        ]
        .concat()
        .try_into()
        .unwrap();
        assert_eq!(checked.check_original(&original), Ok(()));
        original[0] ^= 1;
        assert!(checked.check_original(&original).is_err());
        for (field, value) in [
            ("schema", serde_json::json!("other")),
            ("root", serde_json::json!("/tmp/other")),
            ("owner_decision_sha256", serde_json::json!("44".repeat(32))),
            ("permit_sha256", serde_json::json!("44".repeat(32))),
            ("permit_digest_hex", serde_json::json!("44".repeat(32))),
            (
                "enrolled_primary_sha256",
                serde_json::json!("44".repeat(32)),
            ),
            (
                "adopted_reader_sha256",
                serde_json::json!(ENROLLED_PRIMARY_SHA256),
            ),
            ("supplemental_sha256", serde_json::json!("44".repeat(32))),
            ("scope", serde_json::json!("generic")),
            ("source_head", serde_json::json!("short")),
            (
                "production_compiled_source_json_sha256",
                serde_json::json!("00".repeat(32)),
            ),
            ("authority_basis", serde_json::json!("new user reply")),
        ] {
            let mut crossed = wire.clone();
            crossed[field] = value;
            assert!(
                VerifiedReaderAdoption::verify(&cj::encode(&crossed).unwrap(), &extension).is_err(),
                "{field}"
            );
        }
        let mut unknown = wire.clone();
        unknown["new_clock"] = serde_json::json!(true);
        assert!(
            VerifiedReaderAdoption::verify(&cj::encode(&unknown).unwrap(), &extension).is_err()
        );
        let duplicate = format!(
            "{{\"schema\":\"other\",{}",
            std::str::from_utf8(&raw).unwrap().trim_start_matches('{')
        );
        assert!(VerifiedReaderAdoption::verify(duplicate.as_bytes(), &extension).is_err());
        assert_eq!(approved_permit_bytes().unwrap(), approved);
    }
    #[test]
    fn s08_operational_effect_lease_clock_keeps_expired_predecessor_and_fixed_run_two() {
        let permit =
            VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
        let (unix, mono, boot) = live_now().unwrap();
        let old_selection = [42; 32];
        let selection = [45; 32];
        let old = serde_json::json!({"schema":CLOCK_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([43;32]),"selection_sha256":hex::encode(old_selection),"permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":boot,
            "started_monotonic_ns":1,"action_deadline_monotonic_ns":8_400_000_000_001u64,"deadline_monotonic_ns":9_000_000_000_001u64,
            "start_unix":unix-21601,"action_deadline_unix":unix-13201,"deadline_unix":unix-12601,"budget_seconds":9000,"cleanup_reserve_seconds":600});
        let old = permit
            .verify_clock_binding(&cj::encode(&old).unwrap(), old_selection)
            .unwrap();
        assert!(old.check_live(&permit).is_err());
        let mut next = serde_json::json!({"schema":CLOCK_LEASE_SCHEMA,"root":RUN_ROOT,"owner_decision_sha256":DECISION_SHA256,
            "time_owner_decision_sha256":hex::encode([44;32]),"selection_sha256":hex::encode(selection),"permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":boot,
            "started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+10_200_000_000_000u64,"deadline_monotonic_ns":mono+10_800_000_000_000u64,
            "start_unix":unix,"action_deadline_unix":unix+10200,"deadline_unix":unix+10800,"budget_seconds":10800,"cleanup_reserve_seconds":600,
            "master_authorization_sha256":EFFECT_MASTER_SHA256,"run_ordinal":2,"predecessor_clock_sha256":hex::encode(old.clock_sha256()),
            "checkpoint_height":EFFECT_CHECKPOINT_HEIGHT,"checkpoint_block_hash_hex":EFFECT_CHECKPOINT_BLOCK_HEX,"checkpoint_state_hash_hex":EFFECT_CHECKPOINT_STATE_HEX});
        let checked = permit
            .verify_live_clock(&cj::encode(&next).unwrap(), selection)
            .unwrap();
        checked.check_successor_of(&old).unwrap();
        assert!(checked.check_successor_of(&checked).is_err());
        for (key, value) in [
            ("run_ordinal", serde_json::json!(3)),
            (
                "master_authorization_sha256",
                serde_json::json!(hex::encode([9; 32])),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!(hex::encode([9; 32])),
            ),
            ("budget_seconds", serde_json::json!(9000)),
        ] {
            let mut crossed = next.clone();
            crossed[key] = value;
            assert!(
                permit
                    .verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                    .is_err()
            );
        }
        let mut crossed = next.clone();
        crossed["predecessor_clock_sha256"] = hex::encode([9; 32]).into();
        assert!(
            permit
                .verify_clock_binding(&cj::encode(&crossed).unwrap(), selection)
                .unwrap()
                .check_successor_of(&old)
                .is_err()
        );
        assert!(
            permit
                .verify_clock_binding(&cj::encode(&next).unwrap(), [9; 32])
                .is_err()
        );
        next["started_monotonic_ns"] = 2.into();
        next["action_deadline_monotonic_ns"] = 10_200_000_000_002u64.into();
        next["deadline_monotonic_ns"] = 10_800_000_000_002u64.into();
        next["start_unix"] = (unix - 10801).into();
        next["action_deadline_unix"] = (unix - 601).into();
        next["deadline_unix"] = (unix - 1).into();
        let expired = permit
            .verify_clock_binding(&cj::encode(&next).unwrap(), selection)
            .unwrap();
        expired.check_successor_of(&old).unwrap();
        assert!(expired.check_live(&permit).is_err());

        // A fixed third run may succeed the retained, expired second run,
        // never the original activation directly or another third-run clock.
        let third_selection = [46; 32];
        let mut third = next.clone();
        third["schema"] = CLOCK_RUN3_SCHEMA.into();
        third["selection_sha256"] = hex::encode(third_selection).into();
        third["run_ordinal"] = 3.into();
        third["predecessor_clock_sha256"] = hex::encode(expired.clock_sha256()).into();
        third["checkpoint_height"] = RUN3_CHECKPOINT_HEIGHT.into();
        third["checkpoint_block_hash_hex"] = RUN3_CHECKPOINT_BLOCK_HEX.into();
        third["checkpoint_state_hash_hex"] = RUN3_CHECKPOINT_STATE_HEX.into();
        third["started_monotonic_ns"] = mono.into();
        third["action_deadline_monotonic_ns"] = (mono + 10_200_000_000_000u64).into();
        third["deadline_monotonic_ns"] = (mono + 10_800_000_000_000u64).into();
        third["start_unix"] = unix.into();
        third["action_deadline_unix"] = (unix + 10200).into();
        third["deadline_unix"] = (unix + 10800).into();
        let run3 = permit
            .verify_live_clock(&cj::encode(&third).unwrap(), third_selection)
            .unwrap();
        run3.check_successor_of(&expired).unwrap();
        assert_eq!(run3.effect_lease().unwrap().run_ordinal, 3);
        assert!(run3.check_successor_of(&old).is_err());
        assert!(run3.check_successor_of(&run3).is_err());
        // The fourth allowance succeeds the actually installed fixed R5 lease;
        // the uninstalled third allowance is not substituted as native history.
        let fourth_selection = [47; 32];
        let mut fourth = third.clone();
        fourth["schema"] = CLOCK_RUN4_SCHEMA.into();
        fourth["selection_sha256"] = hex::encode(fourth_selection).into();
        fourth["run_ordinal"] = 4.into();
        fourth["predecessor_clock_sha256"] = RUN4_PREDECESSOR_CLOCK_SHA256.into();
        let run4 = permit
            .verify_live_clock(&cj::encode(&fourth).unwrap(), fourth_selection)
            .unwrap();
        let binding4 = run4.effect_lease().unwrap();
        assert!(installed_effect_predecessor_matches(
            binding4,
            expired.effect_lease(),
            id(RUN4_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        assert!(!installed_effect_predecessor_matches(
            binding4,
            expired.effect_lease(),
            expired.clock_sha256()
        ));
        assert!(!installed_effect_predecessor_matches(
            binding4,
            run3.effect_lease(),
            id(RUN4_PREDECESSOR_CLOCK_SHA256).unwrap()
        ));
        assert!(run4.check_successor_of(&run3).is_err());
        assert!(run4.check_successor_of(&expired).is_err()); // synthetic second clock is not retained R5
        for (key, value) in [
            ("schema", serde_json::json!(CLOCK_RUN3_SCHEMA)),
            ("run_ordinal", serde_json::json!(5)),
            (
                "master_authorization_sha256",
                serde_json::json!(hex::encode([0; 32])),
            ),
            (
                "checkpoint_height",
                serde_json::json!(EFFECT_CHECKPOINT_HEIGHT),
            ),
        ] {
            let mut wrong = fourth.clone();
            wrong[key] = value;
            assert!(
                permit
                    .verify_clock_binding(&cj::encode(&wrong).unwrap(), fourth_selection)
                    .is_err(),
                "{key}"
            );
        }
        fourth["started_monotonic_ns"] = 4.into();
        fourth["action_deadline_monotonic_ns"] = 10_200_000_000_004u64.into();
        fourth["deadline_monotonic_ns"] = 10_800_000_000_004u64.into();
        fourth["start_unix"] = (unix - 10801).into();
        fourth["action_deadline_unix"] = (unix - 601).into();
        fourth["deadline_unix"] = (unix - 1).into();
        let expired4 = permit
            .verify_clock_binding(&cj::encode(&fourth).unwrap(), fourth_selection)
            .unwrap();
        assert_eq!(expired4.effect_lease().unwrap().run_ordinal, 4);
        assert!(expired4.check_live(&permit).is_err());
        for (key, value) in [
            ("schema", serde_json::json!(CLOCK_LEASE_SCHEMA)),
            ("run_ordinal", serde_json::json!(4)),
            (
                "checkpoint_height",
                serde_json::json!(EFFECT_CHECKPOINT_HEIGHT),
            ),
            (
                "checkpoint_block_hash_hex",
                serde_json::json!(EFFECT_CHECKPOINT_BLOCK_HEX),
            ),
            (
                "checkpoint_state_hash_hex",
                serde_json::json!(EFFECT_CHECKPOINT_STATE_HEX),
            ),
            (
                "master_authorization_sha256",
                serde_json::json!(hex::encode([9; 32])),
            ),
            ("budget_seconds", serde_json::json!(9000)),
        ] {
            let mut crossed = third.clone();
            crossed[key] = value;
            assert!(
                permit
                    .verify_clock_binding(&cj::encode(&crossed).unwrap(), third_selection)
                    .is_err(),
                "{key}"
            );
        }
        let mut crossed = third.clone();
        crossed["predecessor_clock_sha256"] = hex::encode(old.clock_sha256()).into();
        assert!(
            permit
                .verify_clock_binding(&cj::encode(&crossed).unwrap(), third_selection)
                .unwrap()
                .check_successor_of(&expired)
                .is_err()
        );
        // Expiry affects live effects, not replay of the complete v2/v3/v4 DATA chain.
        third["started_monotonic_ns"] = 3.into();
        third["action_deadline_monotonic_ns"] = 10_200_000_000_003u64.into();
        third["deadline_monotonic_ns"] = 10_800_000_000_003u64.into();
        third["start_unix"] = (unix - 10800).into();
        third["action_deadline_unix"] = (unix - 600).into();
        third["deadline_unix"] = unix.into();
        let expired3 = permit
            .verify_clock_binding(&cj::encode(&third).unwrap(), third_selection)
            .unwrap();
        expired3.check_successor_of(&expired).unwrap();
        assert!(expired3.check_live(&permit).is_err());
        assert!(expired.check_successor_of(&expired3).is_err());
        assert_eq!(
            (
                permit.max_handovers(),
                permit.max_native_height(),
                permit.monitor_max_height()
            ),
            (14, 4608, 4607)
        );
    }

    #[test]
    fn s08_operational_extension_strict_permit_and_live_clock() {
        let raw = approved_permit_bytes().unwrap();
        let permit = VerifiedOperationalExtension::verify(&raw).unwrap();
        assert_eq!(
            (
                permit.max_handovers(),
                permit.max_native_height(),
                permit.monitor_max_height()
            ),
            (14, 4608, 4607)
        );
        assert_eq!(permit.canonical_bytes(), raw);
        let mut crossed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        crossed["bounds"]["max_total_handovers"] = 15.into();
        assert!(VerifiedOperationalExtension::verify(&cj::encode(&crossed).unwrap()).is_err());
        crossed = serde_json::from_slice(&raw).unwrap();
        crossed["original_context"]["genesis"] = hex::encode([4; 32]).into();
        assert!(VerifiedOperationalExtension::verify(&cj::encode(&crossed).unwrap()).is_err());
        let mut extended = raw.clone();
        extended.push(b'\n');
        assert!(VerifiedOperationalExtension::verify(&extended).is_err());
        let (unix, mono, boot) = live_now().unwrap();
        let selection = [42; 32];
        let mut clock = serde_json::json!({"schema":CLOCK_SCHEMA,"root":RUN_ROOT,
            "owner_decision_sha256":DECISION_SHA256,"time_owner_decision_sha256":hex::encode([43;32]),"selection_sha256":hex::encode(selection),
            "permit_sha256":hex::encode(permit.permit_sha256()),"boot_id":boot,
            "started_monotonic_ns":mono,"action_deadline_monotonic_ns":mono+8_400_000_000_000u64,
            "deadline_monotonic_ns":mono+9_000_000_000_000u64,"start_unix":unix,
            "action_deadline_unix":unix+8400,"deadline_unix":unix+9000,"budget_seconds":9000,
            "cleanup_reserve_seconds":600});
        let raw = cj::encode(&clock).unwrap();
        permit
            .verify_live_clock(&raw, selection)
            .unwrap()
            .check_live(&permit)
            .unwrap();
        let mut missing_time_grant = clock.clone();
        missing_time_grant
            .as_object_mut()
            .unwrap()
            .remove("time_owner_decision_sha256");
        assert!(
            permit
                .verify_clock_binding(&cj::encode(&missing_time_grant).unwrap(), selection)
                .is_err()
        );
        missing_time_grant["time_owner_decision_sha256"] = hex::encode([0; 32]).into();
        assert!(
            permit
                .verify_clock_binding(&cj::encode(&missing_time_grant).unwrap(), selection)
                .is_err()
        );
        assert!(permit.check_live_clock(&raw, [41; 32]).is_err());
        clock["boot_id"] = "crossed".into();
        assert!(
            permit
                .check_live_clock(&cj::encode(&clock).unwrap(), selection)
                .is_err()
        );
        clock["boot_id"] = boot.into();
        clock["start_unix"] = (unix - 9001).into();
        clock["action_deadline_unix"] = (unix - 601).into();
        clock["deadline_unix"] = (unix - 1).into();
        let expired = cj::encode(&clock).unwrap();
        assert!(permit.verify_clock_binding(&expired, selection).is_ok());
        assert!(permit.check_live_clock(&expired, selection).is_err());
        // Replaying old activation DATA and renewing effect authority are distinct.
        assert_ne!(
            permit.verify_clock_binding(&expired, selection).unwrap(),
            permit.verify_clock_binding(&raw, selection).unwrap()
        );
    }
}
