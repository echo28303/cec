#!/usr/bin/env python3
"""One funded current-NAM swap captured before disclosure and recovered on a replacement owner."""
from __future__ import annotations
import argparse
import contextlib
import array
import base64
import errno
import socket
import select
import sys
import json
import re
import os
from pathlib import Path
import signal
import stat
import subprocess
import time
import threading

C = Path(__file__).resolve().parents[1]
import importlib.machinery
import importlib.util

def module(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, str(path)))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

previous = module('swaps_s08_readiness', C/'scripts/swaps-s06.py')
native = module('swaps_s08_native_helpers', C/'scripts/swaps-s04.py')
base = native.base
need, read, save, exact, sha, private_dir = base.need, base.read, base.save, base.exact, base.sha, base.private_dir
# The owner selected this one replacement after r1 failed before services.
# Historical r1 stays frozen; it is never a continuation or alternate root.
ROOT = C/'.local/CEC-SWAPS/S08/r2'
previous.ROOT = ROOT
OPERATIONAL_BASE_PERMIT = 's08-operational-extension-permit.json'
OPERATIONAL_BASE_PERMIT_SHA = '2a8a92617a63b14e6e2a06c49b244b5a650ade21f7a624d751b2ec46058e3138'
OPERATIONAL_BASE_PERMIT_DIGEST = '4357a8f705d7330ea7a85ceaa8966cd91d0db139ed829b1d4800347248e5735a'
OPERATIONAL_PERMIT = 's08-operational-extension-run5-permit.json'
OPERATIONAL_SELECTION = 's08-operational-extension-selection-r8.json'
OPERATIONAL_CLOCK = 's08-operational-extension-started-r8.json'
OPERATIONAL_ROLES = 's08-operational-extension-roles-r8.json'
OPERATIONAL_STOPPED = 's08-operational-extension-stopped-state-r8.json'
OPERATIONAL_DECISION = 'protected-claim-operational-extension-owner-decision.json'
OPERATIONAL_QUERY = 's08-operational-extension-query-r8.json'
OPERATIONAL_BASE_QUERY = 's08-operational-extension-query.json'
OPERATIONAL_BASE_PIN = 'restored/bob/swap-s08-operational-extension.json'
OPERATIONAL_LEASE_PIN = 'restored/bob/swap-s08-operational-effect-lease-r8.json'
OPERATIONAL_RETAINED_METADATA = ('s08-operational-extension-roles-r7.json',
    's08-operational-extension-selection-r4.json','s08-operational-extension-started-r4.json',
    's08-operational-extension-roles-r4.json')
OPERATIONAL_BASE_QUERY_SHA = '2cb5d0a893deafa36b04f964db150164cf7aa262e4571f343a4b9fcd3a451008'
OPERATIONAL_BASE_PIN_SHA = '7d123702d61844748d146f21e85f3a5fccc4f7d18449e355a960a94365e93f59'
OPERATIONAL_MASTER = 's08-five-additional-runs-owner-decision.json'
OPERATIONAL_MASTER_SHA = '6238f3002190fa2006536d3a7564e21f0b50c131b7ea62a70ab1eff5fc9d2da9'
OPERATIONAL_MASTER_REPLY = 'Yes, I authorize 5 more runs if needed. You can make limit adjustments for each run if needed.'
OPERATIONAL_PRIOR_RUN = 's08-five-additional-runs-started-r7.json'
OPERATIONAL_CHECKPOINT_FIELDS = ('checkpoint_height','checkpoint_block_hash_hex','checkpoint_state_hash_hex')
OPERATIONAL_HOST_CORRECTION = 's08-operational-extension-host-startup-correction.json'
OPERATIONAL_HOST_USED = 's08-operational-extension-host-startup-correction.used'
OPERATIONAL_HOST_FAILURE = 's08-operational-extension-host-startup-failure.json'
OPERATIONAL_PROBE_CORRECTION = 's08-operational-probe-correction-r8.json'
OPERATIONAL_PROBE_STOPPED = 's08-operational-probe-correction-stopped-r8.json'
OPERATIONAL_PROBE_USED = 's08-operational-probe-correction-r8.used'
_OPERATIONAL_PROBE_PIN = None
TAIL_SDK_CORRECTION = 's08-tail-sdk-correction-r13.json'
TAIL_SDK_STOPPED = 's08-tail-sdk-correction-stopped-r13.json'
TAIL_SDK_USED = 's08-tail-sdk-correction-r13.used'
_TAIL_SDK_PIN = None
_TAIL_SDK_REVISION = 1
TIMING_HOST_CORRECTION = 's08-r15-timing-host-correction-v3.json'
TIMING_HOST_STOPPED = 's08-r15-timing-retry-stopped-v3.json'
TIMING_HOST_USED = 's08-r15-timing-host-correction-v3.used'
_TIMING_HOST_PIN = None
TRANSFER_STARTUP_CORRECTION = 's08-original-transfer-startup-correction-r14.json'
TRANSFER_STARTUP_USED = 's08-original-transfer-startup-correction-r14.used'
TRANSFER_STARTUP_CLOCK_SHA = 'a2bc30ebd92fd01bc5dbdabdcdc173bd05db5bbdc5c8acbcd00da30ddf8d8689'
_TRANSFER_STARTUP_PIN = None
OPERATIONAL_READER_ADOPTION = 's08-operational-extension-reader-adoption-r8.json'
OPERATIONAL_TIME_OWNER = 'protected-claim-operational-extension-time-owner-decision-r8.json'
OPERATIONAL_PRIOR_SELECTION = 's08-operational-extension-selection-r7.json'
OPERATIONAL_PRIOR_CLOCK = 's08-operational-extension-started-r7.json'
OPERATIONAL_PRIOR_SELECTION_SHA = '5569675a9b892b39d44b1ead377f3f1bf108e2c74b11ebe35d27df69a2bd88e3'
OPERATIONAL_PRIOR_CLOCK_SHA = '793d256eb431ed389c1d2178579d9a1fb833df4043c6e64718d7cca9db26c62d'
OPERATIONAL_INSTALLED_CLOCK_SHA = OPERATIONAL_PRIOR_CLOCK_SHA
OPERATIONAL_FAILURE_SHA = '1cede8b8a420388662079cef8e92c308714fe0d24424dcc15a79edc4224a99f9'
OPERATIONAL_OWNER_SHA = '0f4c532d8615eea6af51e1f548c61afda415a5b58e4d3ed2f5e3538d5fb73bc8'
OPERATIONAL_PERMIT_SHA = 'e7d87834de4a1b612c3c61f4ffec08373f56f780919fde07c1fdf23ca3ac5041'
OPERATIONAL_PERMIT_DIGEST = '0db5cbef3bcc0e5d59dfed2985b00a0f9c239d6bfb88f467b5b3c9fe72af1b50'
OPERATIONAL_ENVS = ('CEC_SWAPS_S08_OPERATIONAL_EXTENSION','CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION','CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK')
OPERATIONAL_MUTABLE_ROLES = {'node','generator','wallet_test','wallet','supplemental_verifier','provider','current_discovery','history'}
OPERATIONAL_RUN_ORDINAL = 5
OPERATIONAL_TAIL_ONLY = False
OPERATIONAL_FURTHER_MASTER = 's08-five-further-runs-owner-decision.json'
OPERATIONAL_FURTHER_MASTER_SHA = 'a40996ad287164b2f6ba3d31119457e6dfea7fecb79b9cdc538ca42d63ab831c'
OPERATIONAL_TRANSFER_MASTER = 's08-original-transfer-owner-amendment-r14.json'
OPERATIONAL_TRANSFER_MASTER_SHA = '4c78f2ae6261755bf5618cf68955eeeebc6d25646bdb218de227d863169c813b'
OPERATIONAL_TRANSFER_SUCCESSOR = 's08-original-transfer-time-artifact-successor-r15.json'
OPERATIONAL_NS2_OWNER = 's08-original-transfer-time-artifact-successor-r16.json'
OPERATIONAL_NS2_OWNER_SHA = 'aaaff14f2045bba5eba52dbbcc5cb5da360a9ec595a84e1819474fe82d6d7bd6'
OPERATIONAL_NS2_PREDECESSOR_SHA = 'f04e7721aa9264642e66de17402701aa0a57c9c5d5adf4d958d77674fdc3f5e5'
OPERATIONAL_NS2_SELECTION_SHA = '374732dc1956be3876cc075c17699f9a9bea7b2a2215a25576ae90c1888db24f'
OPERATIONAL_NS2_CLEANUP = 'cleanup-1794501210966547642.json'
OPERATIONAL_NS2_CLEANUP_SHA = '3b8249d0ad45327bf15afbdac568c96cfa276a09a902533fd4a63864402ff54b'
# One prospective NS3 instruction; this never changes the r14 financial key.
OPERATIONAL_NS3_OWNER = 's08-original-transfer-time-artifact-successor-r17.json'
OPERATIONAL_NS3_OWNER_SHA = '1a9afd5f07a4e8db3192c52c974f0c49a13a35d9e94f2e7ef8ab9cda6cfdf622'
OPERATIONAL_NS3_GOAL_SHA = 'c017baada2506e83de50a3cea0a9217289614fd09cb54d492485e18630c746e1'
OPERATIONAL_NS3_PREDECESSOR_SHA = 'cc19937ca28bccb929447117a5bb67f13295181db3f56625a39b67bdb31878bc'
OPERATIONAL_NS3_SELECTION_SHA = '3fa5aa2e4e43814c33954fd8871402f184f9732745ad71ce745f0ed91cfa8035'
OPERATIONAL_NS3_CLEANUP = 'cleanup-1794504905032195056.json'
OPERATIONAL_NS3_CLEANUP_SHA = '9356995a98665df857124ddce40412780082c2b4cc65bf9f559f20d082cf7621'
OPERATIONAL_NS3_PRESTART_CORRECTION = 's08-ns3-ready-prestart-artifact-correction.json'
OPERATIONAL_NS3_PRESTART_CORRECTION_SHA = '5139f1be231209b4262f791c79e75fec2b24330b2d8ca2647ba17633f81f7d0a'
# NS4 is a closed receiving/accounting successor. The old master is history.
OPERATIONAL_NS4_OWNER = 's08-intake-only-time-artifact-successor-r18.json'
OPERATIONAL_NS4_OWNER_SHA = 'a00479e6650e5c00b1f06f8f6d1be572311f02ff474bbd83e4d5f9057662f5ed'
OPERATIONAL_NS4_GOAL_SHA = '71b5592594e1ac2f261c75bb024cfcb3a03396500f1afeb5fc17ed2edf17076d'
OPERATIONAL_NS4_PREDECESSOR_SHA = 'a67c8d01fb6385a2e758d8cb26b502859b76dfe69c8167a7715e31cb3ac37a37'
OPERATIONAL_NS4_SELECTION_SHA = 'e9bb66de54a95f435a12efd05287ec920e8fb2e531fd11295d4d32b976f357fc'
OPERATIONAL_NS4_CLEANUP = 'cleanup-1794523695853024568.json'
OPERATIONAL_NS4_CLEANUP_SHA = 'c6ad4e9eb23e1bb273b0e1944fcce0c7cf893ee2721d21dad1160ab3e2f10e7c'
OPERATIONAL_NS4_PRESTART_CORRECTION = 's08-ns4-checked-prestart-artifact-correction.json'
OPERATIONAL_NS4_PRESTART_CORRECTION_SHA = '1c1565ae5c736eca9b0fd15744328ce75b6972f6ca37a8513f34963b4d5da48c'
# One prospective corrected-provider receiving successor; no financial grant.
OPERATIONAL_NS5_OWNER = 's08-intake-only-time-artifact-successor-r19.json'
OPERATIONAL_NS5_OWNER_SHA = '704a7bf80fa6c3bb73e61d6ec33f2000007d78dfee98a6f553fac43e24505359'
OPERATIONAL_NS5_GOAL_SHA = '00b3338b828514dc32e9b5240726f9a73c3c0790fafd7f38fc7aeb8c22059626'
OPERATIONAL_NS5_PREDECESSOR_SHA = '52378ae18faa7f0c748c45c2d3d5d95e2cb09499d0304e3b66d3d473fe0d9ff9'
OPERATIONAL_NS5_SELECTION_SHA = '78f6147e9072706fb3770501e6568f4260f4927ffe0241a61710cd839473f9c1'
OPERATIONAL_NS5_CLEANUP = 'cleanup-1794542516656180362.json'
OPERATIONAL_NS5_CLEANUP_SHA = '74c154d59556cf92de7213095f43dc24faae46a8c9e316d6b5aba69ff73373aa'
# One prospective NS6 namespace-adoption slot; no new monetary capability.
OPERATIONAL_NS6_OWNER = 's08-intake-only-time-artifact-successor-r20.json'
OPERATIONAL_NS6_OWNER_SHA = '3c34714fea5afb21f34f1b1c3a1233aa3e20ef6e435261c2b2582f1b29f58d6a'
OPERATIONAL_NS6_GOAL_SHA = '7fd22089df05bf48a7c376a1ed0af504a88c3e0ba65ad45aa2172b476ec5a24f'
OPERATIONAL_NS6_PREDECESSOR_SHA = '38797f684e1763d2cac1dd763d3e09e99ce0c06256c54ff368e3449f4e175868'
OPERATIONAL_NS6_SELECTION_SHA = '251580d7a6f60a53099d05a315050679e12e9b7d0b680475a788f8def4d37f01'
OPERATIONAL_NS6_CLEANUP = 'cleanup-1794564601348571233.json'
OPERATIONAL_NS6_CLEANUP_SHA = '66aca1450a308b4101aec8b2d6a1f5610cfc604b0d1f7ccde7fc2eed2b64981f'
OPERATIONAL_NS6_CHECKPOINT = dict(checkpoint_height=5623,
    checkpoint_block_hash_hex='f56f6601714332ec8c11f3e44cb02db847108039272b56222820962b208a7ffd',
    checkpoint_state_hash_hex='59748ad83ec22d3aa73db0203cee453e8f18b9f405bb21a68b2766d3294ae59d')
# One prospective NS7 corrected-transport adoption slot; receiving only.
OPERATIONAL_NS7_OWNER = 's08-intake-only-time-artifact-successor-r21.json'
OPERATIONAL_NS7_OWNER_SHA = '29a2dec563031fc8c4649767a1ffc7a48c9e60f25918f0a0fcd2251e17aeec76'
OPERATIONAL_NS7_GOAL_SHA = '1c5946e6628ab850188ab62e1e88782056b3a6bbf150e1a10a8a615fecc18307'
OPERATIONAL_NS7_PREDECESSOR_SHA = 'b1956b3af5fa581e9fae4cca2caaaaae493d0ef5abebd25792557aef786363a4'
OPERATIONAL_NS7_SELECTION_SHA = '27547cf433cfd4f3667ad747f50323e8e2e3b96ac18c414af64d09d46017e777'
OPERATIONAL_NS7_CLEANUP = 'cleanup-1794577156813343059.json'
OPERATIONAL_NS7_CLEANUP_SHA = '29d9ef6040c8e2cae4931e8cbb417db6f2aed754645690baac1e52135064237a'
OPERATIONAL_NS7_CHECKPOINT = dict(checkpoint_height=5641,
    checkpoint_block_hash_hex='c5dbafbe02bda3303f2663237aa654d38b900d688d694e39f445d361796e208b',
    checkpoint_state_hash_hex='7563d845a8ffd4fb5daed53ab578c058d6d7fa1014ecd70d65fe78a667f7793d')
# One prospective NS8 external-only successor; NS7 receiving is immutable DATA.
OPERATIONAL_NS8_OWNER = 's08-intake-only-time-artifact-successor-r22.json'
OPERATIONAL_NS8_OWNER_SHA = '497887b6c6b67bfe3893a2d5f7ed1c4c79e767ee43e71bc0be78678588513f1c'
OPERATIONAL_NS8_GOAL_SHA = '0103a9fe19b52bec40178aee08e80971130b858e58b9df2b6e99e9790ff812e8'
OPERATIONAL_NS8_PREDECESSOR_SHA = 'dab70b03efe1ab0599042ef8be1d79ebf53e4ff2241ffb8d8e6ac54bcfb7725d'
OPERATIONAL_NS8_SELECTION_SHA = 'ff09ce6b71860d4cf670c314cc07121eac69a36cc8b6a7a093f726c24039a909'
OPERATIONAL_NS8_CLEANUP = 'cleanup-1794584156328980117.json'
OPERATIONAL_NS8_CLEANUP_SHA = '9d01d1be0dc6ca8b0e73221b379733a0e0fb2c881925aaf33516ddb898ca9a1b'
OPERATIONAL_NS8_CHECKPOINT = dict(checkpoint_height=5733,
    checkpoint_block_hash_hex='b91139c821bc2fd8683ecfb7f1b09a0777914dfe01a9199013bb47dc91f99957',
    checkpoint_state_hash_hex='d5ab060e25ddd6f4043a8b6c887617bdae4541f0bcde1a53e0dfe1a8a6c6fee2')
# One separately proposed NS8 correction attempt; no live authority until the
# exact owner record is approved and installed at the maintained selected path.
OPERATIONAL_NS8_R1_OWNER = 's08-intake-only-time-artifact-successor-r23.json'
OPERATIONAL_NS8_R1_OWNER_SHA = '99323027debbdd8ea521838eda211683b32753b3390768eb48f4f27641f297a2'
OPERATIONAL_NS8_R1_PREDECESSOR_SHA = '39edc79d7eab23b2d8c35e6b21886c824800cc077887971a254943327c945502'
OPERATIONAL_NS8_R1_SELECTION_SHA = '7f1c665ec1650100b49f2d2b5d8f6a3de874aa7ef390a9b93febac001242864e'
OPERATIONAL_NS8_R1_CLEANUP = 'cleanup-1794588336455143560.json'
OPERATIONAL_NS8_R1_CLEANUP_SHA = '5bb8fdb68dd4595b9c1a08c99ff76264d2608471c5082b6612ad302abfd13004'
OPERATIONAL_NS8_R1_CHECKPOINT = dict(checkpoint_height=5783,
    checkpoint_block_hash_hex='5316c5f8c341236a47fd98904d7125f9979514ef7a86f1a0337bcd036c323af4',
    checkpoint_state_hash_hex='c399586352354a0879d76643f94f06a3b3575db565d22d7347b94bb740e49587')
# Exact OBS2 successor; these pins bind one current nonfinancial observation.
OPERATIONAL_OBS2_OWNER = 's08-intake-only-time-artifact-successor-r24.json'
OPERATIONAL_OBS2_OWNER_SHA = '112731ccd0c881a054e6dc06055fb5c5acb8d4e77dd61d96f88c1977585bb05a'
OPERATIONAL_OBS2_GOAL_SHA = '232e0392523bff2de502de85864a0e5cbec5952ec9de9fd4660228cb1247abe7'
OPERATIONAL_OBS2_PREDECESSOR_SHA = '608af244c6d3b0ed12462c4f95b93de33f79b7443bb52d55694c5137a9d9c1cf'
OPERATIONAL_OBS2_SELECTION_SHA = 'cdd49cf1633368fcedb352a59a753dd86435d2353cb8dffa62f202d35a52e253'
OPERATIONAL_OBS2_CLEANUP = 'cleanup-1794592487498766408.json'
OPERATIONAL_OBS2_CLEANUP_SHA = 'b89a417558434b2202ce4ecba4a83cb239afe1d80294e67b7bba22b4ed4bc26d'
OPERATIONAL_OBS2_CHECKPOINT = dict(checkpoint_height=5848,
    checkpoint_block_hash_hex='9e3f0b31208fac5b78bc8aa703c8acd67ec18cb731c477961616d6b4db6bda5c',
    checkpoint_state_hash_hex='346a20eca64cab2c683342dc74d1c8f4e0fc066492fb4025698bcb7a6c6a1a0b')


# ONE prospective OBS6 reply-adoption successor; all earlier lanes remain closed.
OPERATIONAL_OBS6_OWNER = 's08-intake-only-time-artifact-successor-r27.json'
OPERATIONAL_OBS6_OWNER_SHA = 'a062a131aa4c257ed4764f8e36e53f93f7a8a28e74311a7146c2f1877429f12c'
OPERATIONAL_OBS6_GOAL_SHA = '1cacaf91e7257ee7421f89baa2e3016bedb13755d5339311faa1506709f87bbb'
OPERATIONAL_OBS6_PREDECESSOR_SHA = '27b01236b1b8aec6a218e9a861878f09c7373cd0b652a568074fd4e3887074cb'
OPERATIONAL_OBS6_SELECTION_SHA = 'a0ec947b6ffd5853820401fe8bdc151fc84b03bd77ad51a026ce4550430fa687'
OPERATIONAL_OBS6_CLEANUP = 'cleanup-1794627957419068643.json'
OPERATIONAL_OBS6_CLEANUP_SHA = 'e19ca83eb1077e822630344f1135baba5ebfcd00502bf711d40a2cedade371fb'
OPERATIONAL_OBS6_CHECKPOINT = {'checkpoint_block_hash_hex': '031c72f598bfc701e873f4b5ca2514b77ed14ff1fcd957fcf02cdac574ab286e', 'checkpoint_height': 5968, 'checkpoint_state_hash_hex': 'b29338ed1e26c86552dc7ab7b7f8a8ab529b8fafcadb7daba96a614680c7309e'}

# Exact OBS5 successor pins; prior OBS3 authority remains immutable.
OPERATIONAL_OBS5_OWNER = 's08-intake-only-time-artifact-successor-r26.json'
OPERATIONAL_OBS5_OWNER_SHA = 'ccf7c04eed2e71bef0580cea9c23e457a53d1d5ab5d212204112ea46c06abd46'
OPERATIONAL_OBS5_GOAL_SHA = '5943f609ea3d61fdece2da5916bd86ca753a1a19daf6fc5cbd0efe88e3db3cc9'
OPERATIONAL_OBS5_PREDECESSOR_SHA = 'e8c4c35fdbdb2d72ea07d52815429b8076bdf8857c2c92120267cc9690162eba'
OPERATIONAL_OBS5_SELECTION_SHA = '366c3f6c578424921bfd23821e7852bb9506da949a499be77724e2da57a6af24'
OPERATIONAL_OBS5_CLEANUP = 'cleanup-1794619945690617554.json'
OPERATIONAL_OBS5_CLEANUP_SHA = 'd996c72c7613b21cf6de18a91322a2e5efb224425045897b9dbbe37a636eb931'
OPERATIONAL_OBS5_CHECKPOINT = dict(checkpoint_height=5928,
    checkpoint_block_hash_hex='19b4fa0dca0a37a6abccea2be94397ea31e37a42e8b7e0c163c80c2c06cc5b07',
    checkpoint_state_hash_hex='a7595a4fc426bfceca3367fa4e9fb02cdee447a5fd0c4cb5ef5bb297a8d0871f')
OBS5_CHECKPOINT_READER = C/'.local/CEC-SWAPS/S08/ns4/checkpoint/read-public-checkpoint'
OBS5_CHECKPOINT_READER_SHA = 'cf2d33a6aa698c072c466cf49bf4c7f1f34f3fd23129bad21261c17869d77313'

OPERATIONAL_OBS3_OWNER = 's08-intake-only-time-artifact-successor-r25.json'
OPERATIONAL_OBS3_OWNER_SHA = '81e4f5eaa924f817a2d5615afcb72ea220b8061dac4640ff09584a45e5790c9d'
OPERATIONAL_OBS3_GOAL_SHA = '871df19794b39e81cf565c2578e439f7e5f596adea72e3c985f5d3763754e209'
OPERATIONAL_OBS3_PREDECESSOR_SHA = 'b3a1d707f2f01ccd4a9ad65dd6334d401bc385cd598872a1e1bcf1e740822f7d'
OPERATIONAL_OBS3_SELECTION_SHA = 'c7e66dc73d7462c1ea363245aba1e7ed2441be2527011b8b7d02ba25ac4bad54'
OPERATIONAL_OBS3_CLEANUP = 'cleanup-1794614967281200417.json'
OPERATIONAL_OBS3_CLEANUP_SHA = 'b44517223c9d57e578dc89e2dd4a211d6a859764bb88efca0481dc20827d6989'
OPERATIONAL_OBS3_CHECKPOINT = dict(checkpoint_height=5892,
    checkpoint_block_hash_hex='a07c8040380ed4f5a122452f52cd9264dba23f19fcc560ff36956bbcca4f7d72',checkpoint_state_hash_hex='2d49d497cd547f1815c61986dae7a2d00867f63dc945fdd4d4234fd3fb9d9dbe')

NS7_TRANSPORT_SHA = '01bd36ba7ee14c52a96b7cee7e0a03904e4e54199382e3013976ef8829f9c7de'
NS5_PROVIDER_SHA = 'b387f04416ec89e70b01593998688d1381d4115f9a3dd38ae4e62d73ee20a072'
NS4_TRANSFER = 'b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592'
NS4_COMMAND = 'a6a0443b3d4a5619071227d2dd45687e'
NS4_NATIVE_COMMAND = 'ec00acd69fd5df4ecb2a19f691da54f41fb418eb946357f68e43323c2fae39ab'
NS4_PREPARATION = 'f595332ee3f8dc5ff218dd20ec46f14e345128bdc0c6317b53bfd64953f7b811'
OPERATIONAL_STORE_CORRECTED = False
OPERATIONAL_STORE_CORRECTION = 's08-r15-store-artifact-correction-authority.json'
OPERATIONAL_STORE_CORRECTION_USED = 's08-r15-store-artifact-correction.used'
OPERATIONAL_STORE_CORRECTION_SHA = '02bb43a4ccbca3bb7987eefb7c7b742ec7b1d9c85c509a89644dde6c8f10a375'
OPERATIONAL_STORE_ORIGINAL_CLOCK_SHA = 'f04e7721aa9264642e66de17402701aa0a57c9c5d5adf4d958d77674fdc3f5e5'
OPERATIONAL_STORE_ORIGINAL_SELECTION_SHA = '736277ae927f8e463ef0b75ee41580f3bb7c0fe79290bed34295f91afb51a7db'
OPERATIONAL_STORE_CORRECTION_CLEANUP_SHA = 'c9a691ac51af057e89eaee68c5d8df86ff8aaf8a84b9a881d8be848396a1f16c'
OPERATIONAL_TRANSFER_SUCCESSOR_SHA = 'fc89ff44922db85185ea8ce5e242f218f7c8301266f53ab47966fbb7ceb07d7c'
OPERATIONAL_TRANSFER_FAILED_SELECTION_SHA = '42309e730ca4e470ff1ef2e9578539028e16f1675f2d2fa1fffca66073a0a318'
OPERATIONAL_TRANSFER_FAILED_CLEANUP_SHA = '0121fc48b911c89cd4292b6b609c30f5a2fd4ea01c966a772a9edfe1357c52b9'
OPERATIONAL_TRANSFER_PREPARATION_SHA = 'ba6d6a1806be71e18db1bf25590cf7bf296ce3ac96432d0415480aebac7eb336'
OPERATIONAL_TRANSFER_PREDECESSOR_SHA = 'de272cb55a254a35fa797bcbf4460aeeb2c785473ef903ba6a1a295aa16f427f'
OPERATIONAL_RUN5_CLOCK_SHA = 'a0d3ed8af9897f0db330bbf412d53dbf15ef89fb5db27da011b3482dda826588'
OPERATIONAL_RUN5_PERMIT_SHA = OPERATIONAL_PERMIT_SHA
OPERATIONAL_RUN5_PERMIT_DIGEST = OPERATIONAL_PERMIT_DIGEST
OPERATIONAL_RUN8_CLOCK_SHA = 'f21703ad9ec72780caed1f3f8e666b91d755f3330de6b918f02984cd68040725'
OPERATIONAL_TAIL_PERMIT_SHA = '01f571735b046257e179575cfa1ab06a5b53cd24337de215d83330484141e235'
OPERATIONAL_TAIL_PERMIT_DIGEST = '42d630d11559f95864de8d391d0f1f8ac0199c0d442253853d5d87b3211b7a12'


def select_further_operational_run(ordinal):
    """Historical five slots plus the separately approved exact Transfer slot."""
    global OPERATIONAL_RUN_ORDINAL,OPERATIONAL_SELECTION,OPERATIONAL_CLOCK,OPERATIONAL_ROLES
    global OPERATIONAL_STOPPED,OPERATIONAL_QUERY,OPERATIONAL_LEASE_PIN,OPERATIONAL_READER_ADOPTION
    global OPERATIONAL_TIME_OWNER,OPERATIONAL_MASTER,OPERATIONAL_MASTER_SHA,OPERATIONAL_PRIOR_RUN
    need(type(ordinal) is int and 6<=ordinal<=24 and OPERATIONAL_RUN_ORDINAL in (5,ordinal),
         'S08_FIVE_FURTHER_EXACT_SLOT')
    OPERATIONAL_RUN_ORDINAL=ordinal;revision=ordinal+3
    OPERATIONAL_SELECTION=f's08-operational-extension-selection-r{revision}.json'
    OPERATIONAL_CLOCK=f's08-operational-extension-started-r{revision}.json'
    OPERATIONAL_ROLES=f's08-operational-extension-roles-r{revision}.json'
    OPERATIONAL_STOPPED=f's08-operational-extension-stopped-state-r{revision}.json'
    OPERATIONAL_QUERY=f's08-operational-extension-query-r{revision}.json'
    OPERATIONAL_LEASE_PIN=f'restored/bob/swap-s08-operational-effect-lease-r{revision}.json'
    OPERATIONAL_READER_ADOPTION=f's08-operational-extension-reader-adoption-r{revision}.json'
    OPERATIONAL_TIME_OWNER=f'protected-claim-operational-extension-time-owner-decision-r{revision}.json'
    OPERATIONAL_MASTER=OPERATIONAL_FURTHER_MASTER;OPERATIONAL_MASTER_SHA=OPERATIONAL_FURTHER_MASTER_SHA
    OPERATIONAL_PRIOR_RUN=('s08-five-additional-runs-started-r8.json' if ordinal==6
        else f's08-five-further-runs-started-r{revision-1}.json')
    if ordinal in (11,12,13,14,15,16,17,18,19,20,21,22,23,24):
        OPERATIONAL_MASTER=OPERATIONAL_TRANSFER_MASTER;OPERATIONAL_MASTER_SHA=OPERATIONAL_TRANSFER_MASTER_SHA
        OPERATIONAL_TIME_OWNER=OPERATIONAL_TRANSFER_MASTER
        if ordinal==12:OPERATIONAL_TIME_OWNER=OPERATIONAL_TRANSFER_SUCCESSOR;OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r15-checked.json'
        if ordinal==13:OPERATIONAL_TIME_OWNER=OPERATIONAL_NS2_OWNER
        if ordinal==14:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_NS3_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r17-ready.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r17-ready.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r17-ready.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r17-ready.json'
        if ordinal==24:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_OBS6_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r27-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r27-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r27-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r27-checked.json'
        if ordinal==23:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_OBS5_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r26-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r26-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r26-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r26-checked.json'
        if ordinal==22:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_OBS3_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r25-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r25-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r25-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r25-checked.json'
        if ordinal==21:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_OBS2_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r24-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r24-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r24-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r24-checked.json'
        if ordinal==20:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_NS8_R1_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r23-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r23-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r23-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r23-checked.json'
        if ordinal==19:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_NS8_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r22-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r22-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r22-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r22-checked.json'
        if ordinal==18:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_NS7_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r21-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r21-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r21-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r21-checked.json'
        if ordinal==17:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_NS6_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r20-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r20-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r20-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r20-checked.json'
        if ordinal==16:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_NS5_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r19-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r19-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r19-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r19-checked.json'
        if ordinal==15:
            OPERATIONAL_TIME_OWNER=OPERATIONAL_NS4_OWNER
            OPERATIONAL_SELECTION='s08-operational-extension-selection-r18-checked.json'
            OPERATIONAL_ROLES='s08-operational-extension-roles-r18-checked.json'
            OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r18-checked.json'
            OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r18-checked.json'


def select_operational_store_correction():
    global OPERATIONAL_STORE_CORRECTED,OPERATIONAL_SELECTION,OPERATIONAL_ROLES,OPERATIONAL_STOPPED,OPERATIONAL_READER_ADOPTION
    need(OPERATIONAL_RUN_ORDINAL==12,'S08_STORE_CORRECTION_EXACT_SLOT')
    OPERATIONAL_STORE_CORRECTED=True
    OPERATIONAL_SELECTION='s08-operational-extension-selection-r15-store-corrected.json'
    OPERATIONAL_ROLES='s08-operational-extension-roles-r15-store-corrected.json'
    OPERATIONAL_STOPPED='s08-operational-extension-stopped-state-r15-store-corrected.json'
    OPERATIONAL_READER_ADOPTION='s08-operational-extension-reader-adoption-r15-store-corrected.json'


def operational_store_correction(selected=None,require_unused=False,require_used=False):
    need(OPERATIONAL_STORE_CORRECTED and OPERATIONAL_RUN_ORDINAL==12 and OPERATIONAL_TAIL_ONLY,
         'S08_STORE_CORRECTION_CLOSED_ROUTE')
    path=_operational_pin(dict(path=str(ROOT/OPERATIONAL_STORE_CORRECTION),sha256_hex=OPERATIONAL_STORE_CORRECTION_SHA))
    value=read(path)
    need(value['schema']=='cec-swaps-s08-r15-store-artifact-correction-authority-v1' and value['root']==str(ROOT)
         and value['authorized_run_ordinal']==12 and value['correction_count']==1
         and value['no_additional_time'] is True and value['no_additional_reconstruction'] is True
         and value['clock_must_remain_byte_identical'] is True and value['r15_financial_work_started'] is False
         and value['installed_predecessor_clock_sha256']==OPERATIONAL_TRANSFER_PREDECESSOR_SHA
         and all(value[name]==data for name,data in operational_checkpoint().items())
         and value['corrected_selection']==str(ROOT/OPERATIONAL_SELECTION)
         and value['corrected_roles']==str(ROOT/OPERATIONAL_ROLES)
         and value['corrected_reader_adoption']==str(ROOT/OPERATIONAL_READER_ADOPTION),
         'S08_STORE_CORRECTION_EXACT_AUTHORITY')
    for key,name,digest in (
            ('original_clock',OPERATIONAL_CLOCK,OPERATIONAL_STORE_ORIGINAL_CLOCK_SHA),
            ('original_selection','s08-operational-extension-selection-r15.json',OPERATIONAL_STORE_ORIGINAL_SELECTION_SHA),
            ('failed_cleanup','cleanup-1794498986803438756.json',OPERATIONAL_STORE_CORRECTION_CLEANUP_SHA),
            ('original_amendment',OPERATIONAL_TRANSFER_MASTER,OPERATIONAL_TRANSFER_MASTER_SHA),
            ('original_preparation','s08-original-transfer-preparation-r14.json',OPERATIONAL_TRANSFER_PREPARATION_SHA),
            ('prospective_authority',OPERATIONAL_TRANSFER_SUCCESSOR,OPERATIONAL_TRANSFER_SUCCESSOR_SHA)):
        need(value[key]==dict(path=str(ROOT/name),sha256_hex=digest),'S08_STORE_CORRECTION_FIXED_HISTORY')
        _operational_pin(value[key],ROOT/name)
    clock=read(ROOT/OPERATIONAL_CLOCK);old=read(ROOT/'s08-operational-extension-selection-r15.json')
    cleanup=read(ROOT/'cleanup-1794498986803438756.json')
    need(clock['selection_sha256']==OPERATIONAL_STORE_ORIGINAL_SELECTION_SHA
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0,
         'S08_STORE_CORRECTION_CLEANUP_AND_ORIGINAL_CLOCK')
    if selected is not None:
        need(selected['node']!=old['node'] and selected['roles']!=old['roles'] and selected['source_head']!=old['source_head'],
             'S08_STORE_CORRECTION_COMPILED_SUCCESSOR')
    used=ROOT/OPERATIONAL_STORE_CORRECTION_USED
    need(not require_unused or not os.path.lexists(used),'S08_STORE_CORRECTION_ONCE')
    need(not require_used or used.exists(),'S08_STORE_CORRECTION_EXPLICIT_USED_RECORD')
    if used.exists():
        row=read(used)
        need(row['schema']=='cec-swaps-s08-r15-store-artifact-correction-used-v1'
             and row['authority_sha256']==OPERATIONAL_STORE_CORRECTION_SHA
             and row['clock_sha256']==OPERATIONAL_STORE_ORIGINAL_CLOCK_SHA
             and row['original_selection_sha256']==OPERATIONAL_STORE_ORIGINAL_SELECTION_SHA
             and row['corrected_selection_sha256']==sha(ROOT/OPERATIONAL_SELECTION)
             and row['action_deadline_monotonic_ns']==clock['action_deadline_monotonic_ns']
             and row['deadline_monotonic_ns']==clock['deadline_monotonic_ns'],'S08_STORE_CORRECTION_USED_BINDING')
    return value


def operational_clock_selection_sha():
    if OPERATIONAL_STORE_CORRECTED:
        operational_store_correction()
        return OPERATIONAL_STORE_ORIGINAL_SELECTION_SHA
    return sha(ROOT/OPERATIONAL_SELECTION)


def select_operational_tail():
    global OPERATIONAL_TAIL_ONLY,OPERATIONAL_PERMIT,OPERATIONAL_PERMIT_SHA,OPERATIONAL_PERMIT_DIGEST
    need(OPERATIONAL_RUN_ORDINAL in (9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24),'S08_TAIL_REMAINING_FINITE_SLOT')
    OPERATIONAL_TAIL_ONLY=True
    OPERATIONAL_PERMIT='s08-operational-extension-tail-permit.json'
    OPERATIONAL_PERMIT_SHA=OPERATIONAL_TAIL_PERMIT_SHA
    OPERATIONAL_PERMIT_DIGEST=OPERATIONAL_TAIL_PERMIT_DIGEST


def operational_selected_bounds():
    return (6144,6143) if OPERATIONAL_TAIL_ONLY else (5120,5119)


def operational_mutable_roles():
    return OPERATIONAL_MUTABLE_ROLES|({'helper'} if OPERATIONAL_TAIL_ONLY and OPERATIONAL_RUN_ORDINAL in (10,11,12,13,14,15,16,17,18,19,20,21,22,23,24) else set())


def completed_operational_claim(import_approval=False):
    """Pinned completed DATA; never another Claim continuation capability."""
    completion_owner=('protected-claim-operational-extension-time-owner-decision-r13.json'
                      if OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24) else OPERATIONAL_TIME_OWNER)
    decision=read(ROOT/completion_owner)
    need(decision.get('completion_stage')=='PAYOUT_ONWARD_ONLY','S08_TAIL_EXPLICIT_COMPLETED_STAGE')
    pins=decision.get('completed_claim')
    need(type(pins) is dict and set(pins) in ({'monitor','financial','query','used'},
         {'monitor','financial','query','used','onward_approval'}),'S08_TAIL_EXACT_COMPLETION_PINS')
    fixed={'monitor':ROOT/'monitor-completion.json','financial':ROOT/'results/native-claim-financial.json',
        'query':ROOT/'s08-operational-extension-query-r11.json',
        'used':ROOT/'restored/bob/swap-s08-operational-extension.used',
        'onward_approval':ROOT/'requests/native-onward-approval.json'}
    if import_approval and 'onward_approval' in pins and not fixed['onward_approval'].exists():
        source=ROOT/'core/service-view/root/requests/native-onward-approval.json'
        pin=pins['onward_approval']
        need(pin['path']==str(fixed['onward_approval']) and source.is_file() and not source.is_symlink()
             and source.resolve()==source and sha(source)==pin['sha256_hex'],'S08_TAIL_PINNED_GUEST_APPROVAL_IMPORT')
        exact(fixed['onward_approval'],source.read_bytes())
    for name,pin in pins.items():_operational_pin(pin,fixed[name])
    monitor=read(fixed['monitor']);financial=read(fixed['financial']);query=read(fixed['query'])
    original=read(ROOT/PROTECTED_HANDOVER_TIME_STARTUP_SELECTION)['context']['candidate_identity']
    need(monitor['status']=='PASS' and monitor['same_original_continue'] is True
         and monitor['operational_original_continue'] is True and monitor['no_new_proof_recovery'] is True
         and monitor['initial_monitor_admission_repeated'] is False and monitor['controller_injected_preimage'] is False
         and monitor['original_command_id']==C1_COMMAND
         and financial['command_id']==C1_COMMAND and financial['native_command']==C1_NATIVE_COMMAND
         and financial['trade_id']==C1_TRADE and financial['branch']==2 and financial['fee']==1
         and monitor['transaction_id_hex']==financial['transaction']==query['transaction_id_hex']==original['transaction_id_hex']
         and financial['candidate_sha256']==original['candidate_sha256'] and financial['proof_sha256']==original['proof_sha256']
         and query['native_command_hex']==C1_NATIVE_COMMAND and query['original_command_id']==C1_COMMAND
         and fixed['used'].read_bytes()==OPERATIONAL_BASE_PIN_SHA.encode(),
         'S08_TAIL_COMPLETED_EXACT_ORIGINAL_CLAIM')
    approval=ROOT/'requests/native-onward-approval.json'
    if 'onward_approval' in pins:
        raw=fixed['onward_approval'].read_bytes()
        saved=json.loads(raw)
        need(set(saved)=={'command','local_request_id','request_sha256'},'S08_TAIL_ORIGINAL_ONWARD_APPROVAL')
        if import_approval:exact(approval,raw)
        elif approval.exists():need(approval.read_bytes()==raw,'S08_TAIL_APPROVAL_UNCHANGED')
    elif not (ROOT/OPERATIONAL_CLOCK).exists():
        need(not os.path.lexists(approval)
             and not os.path.lexists(ROOT/'core/service-view/root/requests/native-onward-approval.json'),
             'S08_TAIL_UNPINNED_ONWARD_APPROVAL')
    if not (ROOT/OPERATIONAL_CLOCK).exists() and (ROOT/'requests/native-onward.json').exists():
        need('onward_approval' in pins,'S08_TAIL_REQUEST_WITHOUT_APPROVAL_QUERY_REQUIRED')
    return pins,monitor,financial


def operational_tail_query_file():
    return 's08-operational-extension-query-r11.json' if OPERATIONAL_TAIL_ONLY else OPERATIONAL_QUERY


def operational_clock_schema():
    if OPERATIONAL_RUN_ORDINAL==24:return 'cec-swaps-s08-operational-extension-clock-v21'
    if OPERATIONAL_RUN_ORDINAL==23:return 'cec-swaps-s08-operational-extension-clock-v20'
    if OPERATIONAL_RUN_ORDINAL==22:return 'cec-swaps-s08-operational-extension-clock-v19'
    if OPERATIONAL_RUN_ORDINAL==21:return 'cec-swaps-s08-operational-extension-clock-v18'
    if OPERATIONAL_RUN_ORDINAL==20:return 'cec-swaps-s08-operational-extension-clock-v17'
    if OPERATIONAL_RUN_ORDINAL==19:return 'cec-swaps-s08-operational-extension-clock-v16'
    if OPERATIONAL_RUN_ORDINAL==18:return 'cec-swaps-s08-operational-extension-clock-v15'
    if OPERATIONAL_RUN_ORDINAL==17:return 'cec-swaps-s08-operational-extension-clock-v14'
    if OPERATIONAL_RUN_ORDINAL==16:return 'cec-swaps-s08-operational-extension-clock-v13'
    if OPERATIONAL_RUN_ORDINAL==15:return 'cec-swaps-s08-operational-extension-clock-v12'
    if OPERATIONAL_RUN_ORDINAL==14:return 'cec-swaps-s08-operational-extension-clock-v11'
    if OPERATIONAL_RUN_ORDINAL==13:return 'cec-swaps-s08-operational-extension-clock-v10'
    if OPERATIONAL_RUN_ORDINAL==12:return 'cec-swaps-s08-operational-extension-clock-v9'
    if OPERATIONAL_RUN_ORDINAL==11:return 'cec-swaps-s08-operational-extension-clock-v8'
    return 'cec-swaps-s08-operational-extension-clock-v7' if OPERATIONAL_RUN_ORDINAL>=6 else 'cec-swaps-s08-operational-extension-clock-v6'


def operational_installed_clock_sha():
    if OPERATIONAL_RUN_ORDINAL==24:return OPERATIONAL_OBS6_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==23:return OPERATIONAL_OBS5_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==22:return OPERATIONAL_OBS3_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==21:return OPERATIONAL_OBS2_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==20:return OPERATIONAL_NS8_R1_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==19:return OPERATIONAL_NS8_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==18:return OPERATIONAL_NS7_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==17:return OPERATIONAL_NS6_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==16:return OPERATIONAL_NS5_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==15:return OPERATIONAL_NS4_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==14:return OPERATIONAL_NS3_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL==13:return OPERATIONAL_NS2_PREDECESSOR_SHA
    if OPERATIONAL_RUN_ORDINAL in (11,12):return OPERATIONAL_TRANSFER_PREDECESSOR_SHA
    return (read(ROOT/OPERATIONAL_TIME_OWNER)['prior_clock_sha256'] if OPERATIONAL_RUN_ORDINAL>=6
            else OPERATIONAL_INSTALLED_CLOCK_SHA)


_selected_environment=os.environ.get('CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION')
if _selected_environment:
    _selection_match=re.fullmatch(re.escape(str(ROOT))+r'/s08-operational-extension-selection-r(9|1[0-6])\.json',_selected_environment)
    if _selection_match:select_further_operational_run(int(_selection_match[1])-3)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r17-ready.json'):select_further_operational_run(14)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r27-checked.json'):select_further_operational_run(24)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r26-checked.json'):select_further_operational_run(23)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r25-checked.json'):select_further_operational_run(22)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r24-checked.json'):select_further_operational_run(21)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r23-checked.json'):select_further_operational_run(20)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r22-checked.json'):select_further_operational_run(19)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r21-checked.json'):select_further_operational_run(18)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r20-checked.json'):select_further_operational_run(17)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r19-checked.json'):select_further_operational_run(16)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r18-checked.json'):select_further_operational_run(15)
    if _selected_environment==str(ROOT/'s08-operational-extension-selection-r15-store-corrected.json'):
        select_further_operational_run(12);select_operational_store_correction()
    if os.environ.get('CEC_SWAPS_S08_OPERATIONAL_EXTENSION')==str(ROOT/'s08-operational-extension-tail-permit.json'):
        select_operational_tail()


if os.environ.get('CEC_SWAPS_S08_TIMING_HOST_CORRECTION'):
    _TIMING_HOST_PIN=dict(path=os.environ['CEC_SWAPS_S08_TIMING_HOST_CORRECTION'],sha256_hex=os.environ.get('CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256'))

_OPERATIONAL_EXTENSION_VERIFIED = object()
_OPERATIONAL_EXECUTABLE_IMAGES = {}
_NS4_SIGNED_REPLAY_DATA = {}


class VerifiedOperationalExtension:
    """Opaque output of the shared permit/helper verification adapter.

    The selected Run invokes the pinned native DATA verifier before this
    adapter seals an instance. This supplies prospective bounds; the current
    clock and native activation remain independent effect requirements.
    """
    __slots__ = ('_seal','_root','_selection_path','_selection_sha256','_permit_digest_hex','_verified_data')

    def __new__(cls,*args,**kwargs):
        raise RuntimeError('S08_OPERATIONAL_EXTENSION_COMMON_VERIFIER_REQUIRED')

    @classmethod
    def from_run(cls,run):
        selected=operational_selection()
        verified=run.select_s08_operational_extension(ROOT/OPERATIONAL_SELECTION,sha(ROOT/OPERATIONAL_SELECTION))
        require_operational_verified_data(verified,selected)
        value=object.__new__(cls)
        value._seal=_OPERATIONAL_EXTENSION_VERIFIED;value._root=ROOT
        value._selection_path=ROOT/OPERATIONAL_SELECTION;value._selection_sha256=sha(value._selection_path)
        value._permit_digest_hex=verified['permit_digest_hex'];value._verified_data=verified
        operational_extension_height_bounds(value)
        return value


def require_operational_verified_data(verified,selected):
    need(verified['schema'] == 'cec-swaps-s08-operational-extension-verified-v1'
             and verified['status'] == 'VERIFIED_OPERATIONAL_EXTENSION_DATA'
             and verified['permit_file_sha256'] == selected['permit']['sha256_hex']
             and verified['permit_file_sha256'] == OPERATIONAL_PERMIT_SHA
             and verified['permit_digest_hex'] == OPERATIONAL_PERMIT_DIGEST
             and verified['native_directory'] == str(ROOT/'native') and verified['anchor_height'] == (4961 if OPERATIONAL_TAIL_ONLY else 4081)
             and verified['base_permit_sha256'] == OPERATIONAL_BASE_PERMIT_SHA
             and verified['base_permit_digest_hex'] == OPERATIONAL_BASE_PERMIT_DIGEST
             and (verified['max_handovers'],verified['max_native_height'],verified['monitor_max_height']) == (14,*operational_selected_bounds())
             and all(verified[key] is False for key in ('clock_started','writer_opened','financial_authority')),
             'S08_OPERATIONAL_EXTENSION_ACTUAL_HELPER_DATA')
    if OPERATIONAL_TAIL_ONLY:
        need(verified['immediate_parent_permit_sha256']==OPERATIONAL_RUN5_PERMIT_SHA
             and verified['immediate_parent_permit_digest_hex']==OPERATIONAL_RUN5_PERMIT_DIGEST,
             'S08_TAIL_EXACT_IMMEDIATE_PARENT_PERMIT')



def operational_extension_height_bounds(selected):
    need(type(selected) is VerifiedOperationalExtension
         and getattr(selected,'_seal',None) is _OPERATIONAL_EXTENSION_VERIFIED,
         'S08_OPERATIONAL_EXTENSION_VALIDATED_SELECTION_REQUIRED')
    path=selected._selection_path
    need(selected._root == ROOT and isinstance(path,Path) and path.parent == ROOT
         and path.is_file() and not path.is_symlink() and path.resolve() == path
         and selected._selection_sha256 == sha(path)
         and isinstance(selected._permit_digest_hex,str) and re.fullmatch('[0-9a-f]{64}',selected._permit_digest_hex)
         and selected._permit_digest_hex != '00'*32,
         'S08_OPERATIONAL_EXTENSION_CURRENT_SELECTION_BINDING')
    return operational_selected_bounds()


def observer_file_image(path):
    info=Path(path).stat()
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_mode,info.st_uid)


def revalidate_observer_images(pins,images):
    """Metadata recopy is diagnostic; the selected expected bytes stay fixed."""
    events=[]
    for name,expected in pins.items():
        path=Path(name)
        need(path.is_file() and not path.is_symlink() and path.resolve()==path,'S08_OBSERVER_PIN_PATH_CHANGED')
        before=observer_file_image(path)
        if before==images[name]:continue
        previous=images[name]
        for attempt in range(3):
            need(path.is_file() and not path.is_symlink() and path.resolve()==path,'S08_OBSERVER_PIN_PATH_CHANGED')
            before=observer_file_image(path);actual=sha(path);after=observer_file_image(path)
            need(actual==expected,'S08_OBSERVER_EXPECTED_BYTES_CHANGED:'+name)
            if before==after:
                images[name]=after
                events.append(dict(path=name,expected_sha256=expected,previous_image=previous,current_image=after,
                    reason='EXPECTED_GUEST_MIRROR_RECOPY' if path.is_relative_to(ROOT/'core/service-view/root') else 'EXPECTED_BYTES_REVALIDATED'))
                break
        else:raise RuntimeError('S08_OBSERVER_PIN_METADATA_UNSTABLE:'+name)
    return events


class OperationalPerformanceProbe:
    """Progress from one block to five and ten before advanced service setup."""
    STAGES = ((1,36),(5,90),(10,180))

    def __init__(self,journey,records,timings):
        self.journey=journey;self.records=records;self.timings=timings
        self.validator_sets={}
        need(len(records)==8 and len({(r['operator'],r['kind']) for r in records})==8
             and all(journey.run.check_process(r) for r in records),'S08_PERFORMANCE_ORIGINAL_EIGHT_PROCESSES')

    def _process_sample(self):
        rows={};ticks=os.sysconf('SC_CLK_TCK');page=os.sysconf('SC_PAGE_SIZE')
        for record in self.records:
            pid=record['pid'];directory=Path('/proc')/str(pid)
            fields=(directory/'stat').read_text().rsplit(')',1)[1].split()
            need(fields[19]==record['start_ticks'],'S08_PERFORMANCE_PID_REUSED')
            io={key:int(value) for key,value in (line.split(':',1) for line in (directory/'io').read_text().splitlines())}
            status=dict(line.split(':',1) for line in (directory/'status').read_text().splitlines() if ':' in line)
            high_water=int(status['VmHWM'].split()[0])*1024
            rows[str(pid)]=dict(operator=record['operator'],kind=record['kind'],start_ticks=record['start_ticks'],
                cpu_seconds=(int(fields[11])+int(fields[12]))/ticks,rss_bytes=int(fields[21])*page,rss_high_water_bytes=high_water,
                **{key:io[key] for key in ('rchar','wchar','read_bytes','write_bytes')})
        return rows

    def _health(self):
        # Comet status counts committed blocks, while the ABCI writer can be
        # one FinalizeBlock ahead of the engine's publicly available commit.
        return [dict(height=int(self._rpc(index,'status',None)[0]['sync_info']['latest_block_height'])) for index in range(4)]

    def _rpc(self,index,method,height):
        address=self.journey.run.manifest['validators'][index]['engine_rpc']
        need(re.fullmatch(r'127\.0\.0\.1:[0-9]+',address) is not None,'S08_PERFORMANCE_ORIGINAL_RPC')
        remaining=self.observation_deadline-time.monotonic()
        need(remaining>0,f'S08_PERFORMANCE_{self.stage_blocks}_BLOCKS_DEADLINE')
        suffix='' if height is None else f'?height={height}'
        with self.journey.lab.OPENER.open(f'http://{address}/{method}{suffix}',timeout=min(2,remaining)) as response:
            raw=response.read(1024*1024+1)
        need(0<len(raw)<=1024*1024,'S08_PERFORMANCE_BOUNDED_RPC')
        value=json.loads(raw);need('error' not in value and 'result' in value,'S08_PERFORMANCE_RPC_RESULT')
        return value['result'],base.hashlib.sha256(raw).hexdigest()

    def _validators(self,index,height,expected_hash):
        need(isinstance(expected_hash,str) and re.fullmatch('[0-9a-fA-F]{64}',expected_hash),
             'S08_PERFORMANCE_VALIDATOR_HASH')
        key=expected_hash.upper()
        if key in self.validator_sets:return self.validator_sets[key]
        value,_=self._rpc(index,'validators',height)
        rows=value['validators']
        need(int(value['block_height'])==height and int(value['count'])==int(value['total'])==len(rows)==4,
             'S08_PERFORMANCE_CURRENT_FOUR_VALIDATORS')
        validators=[];leaves=[]
        for row in rows:
            public=row['pub_key'];power=int(row['voting_power'])
            need(public['type']=='tendermint/PubKeyEd25519' and 0<power<(1<<63),
                 'S08_PERFORMANCE_VALIDATOR_KEY_AND_POWER')
            public_key=base64.b64decode(public['value'],validate=True)
            need(len(public_key)==32,'S08_PERFORMANCE_VALIDATOR_KEY_LENGTH')
            address=base.hashlib.sha256(public_key).digest()[:20].hex().upper()
            need(row['address'].upper()==address,'S08_PERFORMANCE_VALIDATOR_ADDRESS')
            # Comet SimpleValidator protobuf: Ed25519 public key and int64 power.
            number=power;encoded_power=bytearray()
            while number>=128:encoded_power.append((number&127)|128);number>>=7
            encoded_power.append(number)
            encoded=b'\x0a\x22\x0a\x20'+public_key+b'\x10'+encoded_power
            leaves.append(base.hashlib.sha256(b'\x00'+encoded).digest())
            validators.append((address,power))
        need(len({address for address,_ in validators})==4 and sum(power for _,power in validators)<(1<<63),
             'S08_PERFORMANCE_UNIQUE_VALIDATOR_POWER')
        left=base.hashlib.sha256(b'\x01'+leaves[0]+leaves[1]).digest()
        right=base.hashlib.sha256(b'\x01'+leaves[2]+leaves[3]).digest()
        need(base.hashlib.sha256(b'\x01'+left+right).hexdigest().upper()==key,
             'S08_PERFORMANCE_AUTHENTICATED_VALIDATOR_SET')
        self.validator_sets[key]=tuple(validators)
        return self.validator_sets[key]

    def _committed(self,height):
        rows=[]
        for index in range(4):
            block,block_sha=self._rpc(index,'block',height);commit,commit_sha=self._rpc(index,'commit',height)
            signed=commit['signed_header'];header=block['block']['header'];certificate=signed['commit']
            need(int(header['height'])==height==int(certificate['height'])
                 and header==signed['header'] and block['block']['data'].get('txs') in (None,[])
                 and block['block_id']['hash']==certificate['block_id']['hash'],
                 'S08_PERFORMANCE_EMPTY_COMMITTED_BLOCK')
            validators=self._validators(index,height,header['validators_hash']);signatures=certificate['signatures']
            need(len(signatures)==len(validators),'S08_PERFORMANCE_CURRENT_COMMIT_VECTOR')
            signed_power=0
            for signature,(address,power) in zip(signatures,validators):
                flag=signature['block_id_flag']
                need(type(flag) is int and flag in (1,2,3),'S08_PERFORMANCE_COMMIT_FLAG')
                if flag==1:
                    need(signature.get('validator_address') in (None,'') and signature.get('signature') in (None,''),
                         'S08_PERFORMANCE_ABSENT_SIGNATURE')
                    continue
                need(signature['validator_address'].upper()==address
                     and len(base64.b64decode(signature['signature'],validate=True))==64,
                     'S08_PERFORMANCE_UNIQUE_CURRENT_SIGNER')
                if flag==2:signed_power+=power
            need(3*signed_power>2*sum(power for _,power in validators),'S08_PERFORMANCE_COMMIT_VOTING_POWER')
            rows.append(dict(block_hash=block['block_id']['hash'],block_sha256=block_sha,commit_sha256=commit_sha,block_time=header['time']))
        need(len({(r['block_hash'],r['block_time']) for r in rows})==1,'S08_PERFORMANCE_FOUR_MATCHING_COMMITS')
        return dict(height=height,block_hash=rows[0]['block_hash'],block_time=rows[0]['block_time'],validators=rows)

    def _collect(self):
        started=time.monotonic();blocks=[];first={};last={};peaks={};initial_height=None;stages=[]
        deadline=min(started+180,(self.journey.capture.deadline_ns-6300*10**9)/10**9)
        self.stage_blocks=1;self.observation_deadline=min(deadline,started+36)
        try:
            first=self._process_sample();peaks={pid:r['rss_bytes'] for pid,r in first.items()}
            initial_height=max(row['height'] for row in self._health())
            while len(blocks)<10:
                self.stage_blocks,stage_seconds=next((count,seconds) for count,seconds in self.STAGES if len(blocks)<count)
                self.observation_deadline=min(deadline,started+stage_seconds)
                need(time.monotonic()<self.observation_deadline,f'S08_PERFORMANCE_{self.stage_blocks}_BLOCKS_DEADLINE')
                last=self._process_sample()
                for pid,row in last.items():peaks[pid]=max(peaks[pid],row['rss_bytes'])
                available=min(row['height'] for row in self._health())
                while len(blocks)<10 and initial_height+len(blocks)+1<=available:
                    need(time.monotonic()<self.observation_deadline,f'S08_PERFORMANCE_{self.stage_blocks}_BLOCKS_DEADLINE')
                    blocks.append(self._committed(initial_height+len(blocks)+1))
                    if len(blocks)==self.stage_blocks:
                        elapsed=time.monotonic()-started
                        need(elapsed<=stage_seconds,f'S08_PERFORMANCE_{self.stage_blocks}_BLOCKS_DEADLINE')
                        stage=dict(schema='cec-swaps-s08-progressive-smoke-v1',status='PASS',run_ordinal=5,
                            committed_blocks=len(blocks),starting_height=initial_height,ending_height=blocks[-1]['height'],
                            ending_block_hash=blocks[-1]['block_hash'],configured_epoch_blocks=5,
                            elapsed_seconds=elapsed,cumulative_budget_seconds=stage_seconds,
                            commit_evidence='FOUR_LOCAL_RPC_COMMIT_OBSERVATIONS_NOT_INDEPENDENT_SIGNATURE_VERIFICATION')
                        persist_c1_record(operational_performance_path(f'-block-{len(blocks)}'),stage)
                        stages.append(stage)
                        print(json.dumps(dict(event='S08_PROGRESSIVE_SMOKE_PASS',**stage),sort_keys=True),flush=True)
                        if len(blocks)<10:
                            self.stage_blocks,stage_seconds=next((count,seconds) for count,seconds in self.STAGES if len(blocks)<count)
                            self.observation_deadline=min(deadline,started+stage_seconds)
                if len(blocks)<10:time.sleep(min(2,max(0,self.observation_deadline-time.monotonic())))
            last=self._process_sample();elapsed=time.monotonic()-started
            need(elapsed<=180,'S08_PERFORMANCE_TEN_COMMIT_OBSERVATION_TIMEOUT')
            from datetime import datetime
            stamps=[datetime.fromisoformat(row['block_time'].replace('Z','+00:00')).timestamp() for row in blocks]
            intervals=[b-a for a,b in zip(stamps,stamps[1:])]
            need(all(interval>0 for interval in intervals),'S08_PERFORMANCE_MONOTONIC_COMMIT_TIMES')
            metrics={pid:dict(operator=row['operator'],kind=row['kind'],cpu_seconds=last[pid]['cpu_seconds']-row['cpu_seconds'],
                sampled_peak_rss_bytes=max(peaks[pid],last[pid]['rss_bytes']),final_rss_high_water_bytes=last[pid]['rss_high_water_bytes'],
                **{key:last[pid][key]-row[key] for key in ('rchar','wchar','read_bytes','write_bytes')}) for pid,row in first.items()}
            need(all(value>=0 for row in metrics.values() for key,value in row.items() if key not in ('operator','kind')),
                 'S08_PERFORMANCE_PROCESS_COUNTER_REWIND')
            return dict(status='PASS',elapsed_seconds=elapsed,starting_height=initial_height,blocks=blocks,stages=stages,
                configured_block_seconds=12,configured_epoch_blocks=5,observed_commit_intervals_seconds=intervals,
                commit_evidence='FOUR_LOCAL_RPC_COMMIT_OBSERVATIONS_NOT_INDEPENDENT_SIGNATURE_VERIFICATION',
                process_metrics_scope='TEN_BLOCK_OBSERVATION_ONLY',process_metrics=metrics,
                cold_process_metrics_since_spawn=first,cold_process_metrics_capture='AT_ALL_FOUR_NATIVE_READY',
                io_units=dict(rchar='logical_read_bytes',wchar='logical_write_bytes',read_bytes='physical_read_bytes',write_bytes='physical_write_bytes'))
        except Exception as failure:
            return dict(status='FAIL',error=str(failure),elapsed_seconds=time.monotonic()-started,
                starting_height=initial_height,blocks=blocks,stages=stages)

    def run(self):
        report=dict(schema='cec-swaps-s08-operational-performance-v1',run_ordinal=5,**self.timings,**self._collect())
        persist_c1_record(operational_performance_path(),report)
        need(report['status']=='PASS','S08_PERFORMANCE_GATE_BEFORE_CLAIM')
        return report


def operational_selected():
    return (ROOT/OPERATIONAL_SELECTION).exists()


def operational_environment():
    result=dict(zip(OPERATIONAL_ENVS,map(str,(ROOT/OPERATIONAL_PERMIT,ROOT/OPERATIONAL_SELECTION,ROOT/OPERATIONAL_CLOCK))))
    if _TIMING_HOST_PIN is not None:
        result['CEC_SWAPS_S08_TIMING_HOST_CORRECTION']=_TIMING_HOST_PIN['path']
        result['CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256']=_TIMING_HOST_PIN['sha256_hex']
    return result




def _operational_pin(row,expected=None,check_bytes=True):
    need(type(row) is dict and set(row) == {'path','sha256_hex'}
         and isinstance(row['path'],str) and isinstance(row['sha256_hex'],str)
         and re.fullmatch('[0-9a-f]{64}',row['sha256_hex']), 'S08_OPERATIONAL_PIN')
    path=Path(row['path'])
    need(path.is_absolute() and path.is_file() and not path.is_symlink() and path.resolve() == path
         and (expected is None or path == expected) and (not check_bytes or sha(path) == row['sha256_hex']),
         'S08_OPERATIONAL_PIN_CHANGED')
    return path


def _operational_executable_pin(row):
    """Reuse verified immutable bytes, never selection or current authority."""
    path=_operational_pin(row,check_bytes=False)
    before=observer_file_image(path)
    need(before[5]&0o111 and not before[5]&0o222,'S08_OPERATIONAL_IMMUTABLE_EXECUTABLE')
    expected=(row['sha256_hex'],before)
    shared=getattr(sys,'_cec_s08_checked_executables',{})
    if _OPERATIONAL_EXECUTABLE_IMAGES.get(path) != expected and shared.get((str(path),row['sha256_hex'])) != before:
        need(sha(path)==row['sha256_hex'],'S08_OPERATIONAL_PIN_CHANGED')
        need(_operational_pin(row,check_bytes=False)==path and observer_file_image(path)==before,
             'S08_OPERATIONAL_PIN_CHANGED_DURING_READ')
        _OPERATIONAL_EXECUTABLE_IMAGES[path]=expected
    shared[(str(path),row['sha256_hex'])]=before
    sys._cec_s08_checked_executables=shared
    return path


def _operational_source_head():
    return subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True,timeout=30).strip()


def operational_performance_path(suffix=''):
    correction='-probe-corrected' if _OPERATIONAL_PROBE_PIN is not None else ''
    if _TAIL_SDK_PIN is not None:correction='-sdk-corrected'+('-02' if _TAIL_SDK_REVISION==2 else '')
    if _TRANSFER_STARTUP_PIN is not None:correction='-preopen-corrected'
    if OPERATIONAL_STORE_CORRECTED:correction='-store-corrected'
    if _TIMING_HOST_PIN is not None:correction='-timing-retry-v3'
    return ROOT/f's08-operational-extension-performance-r{OPERATIONAL_RUN_ORDINAL+3}{correction}{suffix}.json'


def operational_capacity_path():
    path=operational_performance_path('-capacity')
    attempt=0
    while os.path.lexists(path):
        attempt+=1
        path=operational_performance_path(f'-capacity-attempt-{attempt}')
    return path


def reuse_completed_operational_smoke():
    name='s08-operational-extension-performance-r8-probe-corrected.json'
    expected='abdc1a8f53dad937221a49a882beb13b48013a3331c2cb2692604adbc372a050'
    path=_operational_pin(dict(path=str(ROOT/name),sha256_hex=expected))
    value=read(path)
    need(value['status']=='PASS' and value['configured_epoch_blocks']==5
         and value['configured_block_seconds']==12 and len(value['blocks'])==10
         and [row['committed_blocks'] for row in value['stages']]==[1,5,10],
         'S08_REUSE_COMPLETED_BLOCK_EPOCH_GATES')
    return dict(path=str(path),sha256_hex=expected)


def operational_probe_correction(pin,require_used=False):
    """A host-only repair reuses the exact Run5 clock and compiled objects."""
    global _OPERATIONAL_PROBE_PIN
    need(type(pin) is dict and set(pin)=={'path','sha256_hex'}
         and pin['path']==str(ROOT/OPERATIONAL_PROBE_CORRECTION),'S08_PROBE_CORRECTION_EXACT_PIN')
    value=read(_operational_pin(pin,ROOT/OPERATIONAL_PROBE_CORRECTION))
    need(value['schema']=='cec-swaps-s08-probe-correction-v1' and value['root']==str(ROOT)
         and value['source_head']==_operational_source_head()=='895f89deafefa16ef452676d9ea4959a2ab3a2a5'
         and value['selection_sha256']==sha(ROOT/OPERATIONAL_SELECTION)=='a032b9aff67e1e225abb574bed181ac4412304e6d20640fb0a6d704f2dd00c80'
         and value['clock_sha256']==sha(ROOT/OPERATIONAL_CLOCK)=='a0d3ed8af9897f0db330bbf412d53dbf15ef89fb5db27da011b3482dda826588'
         and value['new_clock'] is False and value['new_claim_proof'] is False,
         'S08_PROBE_CORRECTION_ORIGINAL_RUN5')
    sources=value['host_sources']
    need(set(sources)=={'scripts/swaps-s08.py','scripts/test_swaps_s08_release.py'}
         and all(set(row)=={'previous_sha256','current_sha256'}
                 and sha(C/name)==row['current_sha256'] for name,row in sources.items()),
         'S08_PROBE_CORRECTION_ONLY_REVIEWED_HOST_SOURCES')
    pins=value['evidence_sha256']
    required={OPERATIONAL_PROBE_STOPPED,OPERATIONAL_STOPPED,OPERATIONAL_ROLES,
              's08-operational-extension-performance-r8.json','cleanup-1794447098389601065.json',
              's08-operational-probe-block-check-r8.json','offline-validation.json'}
    need(set(pins)==required and all(sha(ROOT/name)==digest for name,digest in pins.items()),
         'S08_PROBE_CORRECTION_RETAINED_EVIDENCE')
    failed=read(ROOT/'s08-operational-extension-performance-r8.json')
    need(failed['status']=='FAIL' and failed['error']=='S08_PERFORMANCE_EMPTY_COMMITTED_BLOCK'
         and failed['blocks']==[] and failed['stages']==[], 'S08_PROBE_CORRECTION_FAILED_FIRST_GATE')
    if require_used:
        need(read(ROOT/OPERATIONAL_PROBE_USED)==dict(schema='cec-swaps-s08-probe-correction-used-v1',
             correction_sha256=pin['sha256_hex'],clock_sha256=value['clock_sha256']),
             'S08_PROBE_CORRECTION_CONSUMED_SAME_CLOCK')
    _OPERATIONAL_PROBE_PIN=dict(pin)
    return value


def select_tail_sdk_revision(revision):
    global TAIL_SDK_CORRECTION,TAIL_SDK_STOPPED,TAIL_SDK_USED,_TAIL_SDK_REVISION
    need(revision in (1,2),'S08_TAIL_SDK_FIXED_CORRECTION_REVISION')
    _TAIL_SDK_REVISION=revision;suffix='' if revision==1 else '-02'
    TAIL_SDK_CORRECTION=f's08-tail-sdk-correction-r13{suffix}.json'
    TAIL_SDK_STOPPED=f's08-tail-sdk-correction-stopped-r13{suffix}.json'
    TAIL_SDK_USED=f's08-tail-sdk-correction-r13{suffix}.used'


def tail_sdk_correction(pin=None,require_used=False,check_build=False):
    """One diagnosed SDK repair, with the original r13 clock and all other roles."""
    global _TAIL_SDK_PIN
    pin=_TAIL_SDK_PIN if pin is None else pin
    if pin is not None:
        need(pin.get('path') in (str(ROOT/'s08-tail-sdk-correction-r13.json'),str(ROOT/'s08-tail-sdk-correction-r13-02.json')),
             'S08_TAIL_SDK_FIXED_CORRECTION_PATH')
        select_tail_sdk_revision(2 if pin['path'].endswith('-02.json') else 1)
    need(OPERATIONAL_TAIL_ONLY and OPERATIONAL_RUN_ORDINAL==10 and pin is not None,
         'S08_TAIL_SDK_EXACT_SLOT')
    value=read(_operational_pin(pin,ROOT/TAIL_SDK_CORRECTION))
    need(value['schema']=='cec-swaps-s08-tail-sdk-correction-v1' and value['root']==str(ROOT)
         and value['run_ordinal']==10 and value['query_required'] is True
         and value['new_clock'] is value['new_financial_command'] is value['new_claim_proof'] is False
         and value['source_head']==_operational_source_head()=='4323be833f47ed887cdb7b0d1175d8f741285e96',
         'S08_TAIL_SDK_SAME_ALLOWANCE_SCOPE')
    selected=read(_operational_pin(value['original_selection'],ROOT/OPERATIONAL_SELECTION))
    clock=read(_operational_pin(value['original_clock'],ROOT/OPERATIONAL_CLOCK))
    old=read(_operational_pin(value['original_roles'],ROOT/OPERATIONAL_ROLES))
    need(value['original_selection']['sha256_hex']=='567252bbc200ac15e0d70c7a2867a0be19c7ac54bfc66402aac2c96ce4db88a1'
         and value['original_clock']['sha256_hex']=='de272cb55a254a35fa797bcbf4460aeeb2c785473ef903ba6a1a295aa16f427f'
         and selected['roles']==value['original_roles'] and selected['source_head']==value['source_head']
         and clock['selection_sha256']==value['original_selection']['sha256_hex'] and clock['run_ordinal']==10,
         'S08_TAIL_SDK_ORIGINAL_BINDINGS')
    paths={'failure_wait':'captures/s08-transfer-native-onward-tail-r13/wait.json',
           'failure_stderr':'captures/s08-transfer-native-onward-tail-r13/stderr',
           'phase_parent':'captures/s08-transfer-native-onward-tail-r13/native-ready-parent.json',
           'stopped':TAIL_SDK_STOPPED,'cleanup':'cleanup-1794471103250359931.json'}
    checked={name:_operational_pin(value[name],ROOT/path) for name,path in paths.items()}
    failure=read(checked['failure_wait']);cleanup=read(checked['cleanup']);parent=read(checked['phase_parent'])
    need(failure==dict(actual_exit=101,completed_without_native_ready=True,timed_out=False)
         and b'NAM_OWNER_ACTOR stage=START class=PNDR_OWNER_NATIVE_GENESIS' in checked['failure_stderr'].read_bytes()
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==clock['deadline_monotonic_ns']
         and parent['schema']=='cec-nam-native-ready-parent-v1'
         and parent['label']=='s08-transfer-native-onward-tail-r13'
         and parent['boot_id']==clock['boot_id']
         and parent['deadline_monotonic_ns']==767230459651599<=clock['action_deadline_monotonic_ns'],
         'S08_TAIL_SDK_DIAGNOSED_STARTUP_AND_ORIGINAL_PHASE')
    successor_fields={'predecessor_correction','predecessor_used','retry_failure_wait','retry_failure_stderr','retry_cleanup'}
    if _TAIL_SDK_REVISION==2:
        need(successor_fields<=set(value),'S08_TAIL_SDK_PARSER_CORRECTION_PREDECESSOR')
        previous=_operational_pin(value['predecessor_correction'],ROOT/'s08-tail-sdk-correction-r13.json')
        previous_used=_operational_pin(value['predecessor_used'],ROOT/'s08-tail-sdk-correction-r13.used')
        retry_wait=_operational_pin(value['retry_failure_wait'],ROOT/'captures/s08-transfer-native-onward-tail-r13-sdk-corrected/wait.json')
        retry_error=_operational_pin(value['retry_failure_stderr'],ROOT/'captures/s08-transfer-native-onward-tail-r13-sdk-corrected/stderr')
        retry_cleanup=_operational_pin(value['retry_cleanup'],ROOT/'cleanup-1794472778482148724.json')
        need(sha(previous)=='95c8cc0ce3df616c74738ce6490a348192ba03368b980a413ba90e2e8e693d24'
             and sha(previous_used)=='fee870e426bdee8761eed96dc28991f2c3506e1fa3ddb60dff251f7d9d24d3b5'
             and read(previous_used)['clock_sha256']==value['original_clock']['sha256_hex']
             and read(retry_wait)==failure and b'S08_SDK_CORRECTION_EVIDENCE_JSON' in retry_error.read_bytes()
             and read(retry_cleanup)['native_stop_complete'] is True and read(retry_cleanup)['cleanup_overrun_seconds']==0
             and read(checked['stopped'])['cleanup_sha256']==value['retry_cleanup']['sha256_hex'],
             'S08_TAIL_SDK_DIAGNOSED_METADATA_CORRECTION')
    else:need(not(successor_fields&set(value)),'S08_TAIL_SDK_UNEXPECTED_SUCCESSOR')
    sources=value['source_files']
    need(set(sources)=={'scripts/swaps-s08.py','crates/cec-wallet/src/nam_payments_native.rs'}
         and all(set(row)=={'previous_sha256','current_sha256'}
                 and all(isinstance(d,str) and re.fullmatch('[0-9a-f]{64}',d) for d in row.values())
                 and sha(C/name)==row['current_sha256'] for name,row in sources.items())
         and sources['crates/cec-wallet/src/nam_payments_native.rs']['previous_sha256']
             ==old['_build_metadata']['sdk_compiled_source']['source_files']['crates/cec-wallet/src/nam_payments_native.rs'],
         'S08_TAIL_SDK_EXACT_SOURCE_DELTA')
    need(value['sdk']!=old['wallet_test'],'S08_TAIL_SDK_CHANGED_ROLE_ONLY')
    _operational_executable_pin(value['sdk'])
    if check_build:
        artifacts=module('s08_tail_sdk_artifacts',C/'scripts/cec_artifacts.py');store=artifacts.Store(create=False)
        _,built=base.validated_build_selection(store,value['sdk_build_id'])
        compiled=value['sdk_compiled_source']
        need(set(built['roles'])=={'wallet_test'} and built['roles']['wallet_test']['sha256']==value['sdk']['sha256_hex']
             and built['provenance']['sdk_compiled_source']==compiled
             and compiled['source_head']==value['source_head'] and compiled['contents_equal_committed_head'] is False
             and compiled['source_files']['crates/cec-wallet/src/nam_payments_native.rs']==sources['crates/cec-wallet/src/nam_payments_native.rs']['current_sha256']
             and all(sha(C/name)==digest for name,digest in compiled['source_files'].items()),
             'S08_TAIL_SDK_ACTUAL_BUILD_PROVENANCE')
    if require_used:
        used=read(ROOT/TAIL_SDK_USED)
        need(used['schema']=='cec-swaps-s08-tail-sdk-correction-used-v1' and used['root']==str(ROOT)
             and used['correction_sha256']==pin['sha256_hex'] and used['clock_sha256']==value['original_clock']['sha256_hex']
             and clock['started_monotonic_ns']<=used['used_monotonic_ns']<parent['deadline_monotonic_ns']
             and all(used[k]==clock[k] for k in ('action_deadline_monotonic_ns','deadline_monotonic_ns')),
             'S08_TAIL_SDK_ONE_USE_UNCHANGED_DEADLINES')
    _TAIL_SDK_PIN=dict(pin)
    return value


def original_transfer_startup_correction(pin,require_unused=True):
    """One host correction before any r14 native/actor start; never new time."""
    global _TRANSFER_STARTUP_PIN
    need(OPERATIONAL_RUN_ORDINAL==11 and OPERATIONAL_TAIL_ONLY
         and _TAIL_SDK_PIN is None and _OPERATIONAL_PROBE_PIN is None
         and type(pin) is dict and set(pin)=={'path','sha256_hex'}
         and pin['path']==str(ROOT/TRANSFER_STARTUP_CORRECTION), 'S08_TRANSFER_STARTUP_EXACT_CORRECTION')
    value=read(_operational_pin(pin,ROOT/TRANSFER_STARTUP_CORRECTION))
    need(set(value)=={'schema','root','source_head','host_sources','evidence'}
         and value['schema']=='cec-swaps-s08-original-transfer-startup-correction-v1'
         and value['root']==str(ROOT) and value['source_head']==_operational_source_head(),
         'S08_TRANSFER_STARTUP_UNCHANGED_SOURCE_HEAD')
    sources=value['host_sources']
    need(set(sources)=={'scripts/swaps-s08.py','scripts/test_swaps_s08_release.py'}
         and all(set(row)=={'previous_sha256','current_sha256'}
             and sha(C/name)==row['current_sha256']
             and base.hashlib.sha256(subprocess.check_output(['git','show','HEAD:'+name],cwd=C,timeout=30)).hexdigest()==row['previous_sha256']
             for name,row in sources.items()), 'S08_TRANSFER_STARTUP_ONLY_REVIEWED_HOST_SOURCES')
    changed=subprocess.check_output(['git','diff','--name-only','HEAD','--','crates','experiments','tools','scripts','Cargo.toml','Cargo.lock'],cwd=C,text=True,timeout=30).splitlines()
    need(set(changed)<=set(sources),'S08_TRANSFER_STARTUP_NO_COMPILED_SOURCE_CHANGE')
    paths=dict(clock=ROOT/OPERATIONAL_CLOCK,selection=ROOT/OPERATIONAL_SELECTION,roles=ROOT/OPERATIONAL_ROLES,
        stopped=ROOT/OPERATIONAL_STOPPED,profile=ROOT/'s08-original-transfer-offline-profile-r14.json',
        offline_validation=ROOT/'offline-validation.json',started=ROOT/'s08-original-transfer-started-r14.json',
        cleanup=ROOT/'cleanup-1794495454795313075.json',native_stop=ROOT/'captures/s08-native-stop-59/lifecycle.json',
        stderr=C/'.local/CEC-SWAPS/S08/build/c2r/operational-extension/original-transfer-r14/run.stderr')
    need(set(value['evidence'])==set(paths),'S08_TRANSFER_STARTUP_EXACT_FAILURE_EVIDENCE')
    for name,path in paths.items():_operational_pin(value['evidence'][name],path)
    clock=read(paths['clock']);cleanup=read(paths['cleanup']);started=read(paths['started'])
    selected=read(paths['selection']);stopped=read(paths['stopped'])
    need(sha(paths['clock'])==TRANSFER_STARTUP_CLOCK_SHA
         and clock['selection_sha256']==sha(paths['selection']) and selected['source_head']==value['source_head']
         and selected['roles']==value['evidence']['roles']
         and selected['stopped_reconciliation_sha256']==sha(paths['stopped'])
         and started['clock_sha256']==TRANSFER_STARTUP_CLOCK_SHA
         and started['selection_sha256']==sha(paths['selection']) and started['remaining_additional_runs']==0,
         'S08_TRANSFER_STARTUP_ORIGINAL_CLOCK_SELECTION')
    error=paths['stderr'].read_text()
    native_stop=read(paths['native_stop'])
    need(error.endswith('RuntimeError: S08_HANDOVER_PREOPEN_FULL_PHASE_AND_POST_NODE_RESERVE\n')
         and 'protected_handover_preopen_deadlines(self.capture.deadline_ns)' in error
         and cleanup['success'] is False and cleanup['scope']=='S08-OPERATIONAL-EXTENSION'
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==clock['deadline_monotonic_ns']
         and clock['started_monotonic_ns']<=cleanup['cleanup_finished_monotonic_ns']<clock['action_deadline_monotonic_ns']
         and len(cleanup['owned_children'])==1
         and cleanup['owned_children'][0]['label']=='s08-validate-profile'
         and cleanup['owned_children'][0]['actual_exit']==0 and cleanup['owned_children'][0]['actual_signal'] is None
         and historical_owned_process_absent(cleanup['owned_children'][0]['pid'])
         and sha(ROOT/'native/processes.json')==stopped['process_records_sha256'],
         'S08_TRANSFER_STARTUP_STOPPED_BEFORE_NATIVE_AND_ACTOR')
    need(native_stop['operation']=='stop' and native_stop['success'] is True
         and native_stop['same_validated_run'] is True and native_stop['result']['status']=='STOPPED'
         and native_stop['result']['history_preserved'] is True
         and native_stop['result']['process_records']==stopped['native_records'],
         'S08_TRANSFER_STARTUP_ORIGINAL_STOP_PRESERVED_HISTORY')
    need(not any(os.path.lexists(ROOT/name) for name in (OPERATIONAL_QUERY,'core/service-view/root/'+OPERATIONAL_QUERY,
         OPERATIONAL_LEASE_PIN,'captures/s08-transfer-native-onward-tail-r14',
         's08-original-transfer-startup-capacity-r14.json','s08-operational-extension-performance-r14.json')),
         'S08_TRANSFER_STARTUP_NO_PRIOR_FINANCIAL_OR_NATIVE_PHASE')
    need(not require_unused or not os.path.lexists(ROOT/TRANSFER_STARTUP_USED),'S08_TRANSFER_STARTUP_CORRECTION_ONCE')
    _TRANSFER_STARTUP_PIN=dict(pin)
    return value


def timing_host_correction(pin=None,require_unused=False,require_used=False):
    global _TIMING_HOST_PIN
    pin=_TIMING_HOST_PIN if pin is None else pin
    need(OPERATIONAL_RUN_ORDINAL==12 and OPERATIONAL_STORE_CORRECTED and OPERATIONAL_TAIL_ONLY
         and type(pin) is dict and pin.get('path')==str(ROOT/TIMING_HOST_CORRECTION),'S08_TIMING_HOST_EXACT_ROUTE')
    value=read(_operational_pin(pin,ROOT/TIMING_HOST_CORRECTION))
    need(set(value)=={'schema','root','source_head','host_sources','evidence'}
         and value['schema']=='cec-swaps-s08-r15-timing-host-correction-v3'
         and value['root']==str(ROOT) and value['source_head']==_operational_source_head(),'S08_TIMING_HOST_SELECTED_SOURCE')
    sources=value['host_sources']
    need(set(sources)=={'scripts/swaps-s08.py','scripts/test_swaps_s08_release.py'}
         and all(set(row)=={'previous_sha256','current_sha256'} and sha(C/name)==row['current_sha256']
             and base.hashlib.sha256(subprocess.check_output(['git','show','HEAD:'+name],cwd=C,timeout=30)).hexdigest()==row['previous_sha256']
             for name,row in sources.items()),'S08_TIMING_HOST_REVIEWED_SOURCES')
    changed=subprocess.check_output(['git','diff','--name-only','HEAD','--','crates','experiments','tools','scripts','Cargo.toml','Cargo.lock'],cwd=C,text=True,timeout=30).splitlines()
    need(set(changed)<=set(sources),'S08_TIMING_HOST_NO_COMPILED_CHANGE')
    paths=dict(clock=ROOT/OPERATIONAL_CLOCK,selection=ROOT/OPERATIONAL_SELECTION,roles=ROOT/OPERATIONAL_ROLES,
        original_stopped=ROOT/OPERATIONAL_STOPPED,stopped=ROOT/TIMING_HOST_STOPPED,store_used=ROOT/OPERATIONAL_STORE_CORRECTION_USED,
        cleanup=ROOT/'cleanup-1794500706999310205.json',
        stderr=ROOT/'s08-r15-supervisor-env-failure.json',
        predecessor_correction=ROOT/'s08-r15-timing-host-correction-v2.json',
        predecessor_used=ROOT/'s08-r15-timing-host-correction.used',
        performance=ROOT/'s08-operational-extension-performance-r15-timing-retry.json',
        timings=ROOT/'s08-six-durations-r15-before-env-fix.json',
        profile=ROOT/'s08-original-transfer-offline-profile-r15-store-corrected.json')
    need(set(value['evidence'])==set(paths),'S08_TIMING_HOST_EXACT_EVIDENCE')
    for key,path in paths.items():_operational_pin(value['evidence'][key],path)
    selected=read(paths['selection']);clock=read(paths['clock']);cleanup=read(paths['cleanup'])
    need(selected['source_head']==value['source_head'] and selected['roles']==value['evidence']['roles']
         and selected['stopped_reconciliation_sha256']==sha(paths['original_stopped'])
         and sha(paths['clock'])==OPERATIONAL_STORE_ORIGINAL_CLOCK_SHA
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==clock['deadline_monotonic_ns']
         and read(paths['stderr'])['code']=='S08_SUPERVISOR_ENV_SCOPE',
         'S08_TIMING_HOST_DIAGNOSED_SAME_ARTIFACTS')
    previous=read(paths['predecessor_used'])
    need(previous['correction_sha256']==sha(paths['predecessor_correction'])
         and previous['clock_sha256']==sha(paths['clock']) and previous['selection_sha256']==sha(paths['selection'])
         and previous['action_deadline_monotonic_ns']==clock['action_deadline_monotonic_ns']
         and previous['deadline_monotonic_ns']==clock['deadline_monotonic_ns'],'S08_TIMING_HOST_V3_EXACT_CONSUMED_PREDECESSOR')
    need(not require_unused or not os.path.lexists(ROOT/TIMING_HOST_USED),'S08_TIMING_HOST_ONCE')
    need(not require_used or os.path.lexists(ROOT/TIMING_HOST_USED),'S08_TIMING_HOST_USED_REQUIRED')
    if os.path.lexists(ROOT/TIMING_HOST_USED):
        used=read(ROOT/TIMING_HOST_USED)
        need(used['correction_sha256']==pin['sha256_hex'] and used['clock_sha256']==sha(paths['clock'])
             and used['selection_sha256']==sha(paths['selection'])
             and used['action_deadline_monotonic_ns']==clock['action_deadline_monotonic_ns']
             and used['deadline_monotonic_ns']==clock['deadline_monotonic_ns'],'S08_TIMING_HOST_UNCHANGED_CUTOFFS')
    _TIMING_HOST_PIN=dict(pin)
    return value


def timing_retry_startup_forecast():
    correction=read(_operational_pin(_TIMING_HOST_PIN,ROOT/TIMING_HOST_CORRECTION))
    evidence=correction['evidence']
    performance=read(_operational_pin(evidence['performance'],ROOT/'s08-operational-extension-performance-r15-timing-retry.json'))
    timings=read(_operational_pin(evidence['timings'],ROOT/'s08-six-durations-r15-before-env-fix.json'))
    profile=read(_operational_pin(evidence['profile'],ROOT/'s08-original-transfer-offline-profile-r15-store-corrected.json'))
    stages={row['stage']:row for row in timings['stages'] if row.get('attempt')=='r15-timing-retry'}
    need(performance['status']=='PASS' and performance['run_ordinal']==12
         and performance['scope']=='CURRENT_NATIVE_ACTIVATION_WITH_REUSED_BLOCK_EPOCH_GATES'
         and profile['status']=='PASS' and profile['full_unchanged_active_profile_check'] is True
         and stages['native_startup']['status']==stages['provider_initialization']['status']=='PASS'
         and abs(performance['native_preopen_and_adoption_seconds']-stages['native_startup']['seconds'])<1,
         'S08_TIMING_HOST_MATCHED_STARTUP_MEASUREMENTS')
    native=performance['native_preopen_and_adoption_seconds'];providers=stages['provider_initialization']['seconds']
    core=stages['original_onward_workflow']['seconds']
    #65s includes the measured artifact/profile setup and remaining launch overhead;
    #500s leaves the measured residual margin; the unchanged financial tail stays3600s.
    need(all(isinstance(n,(int,float)) and 0<=n for n in (native,providers,core,profile['duration_seconds'],performance['artifact_setup_seconds']))
         and profile['duration_seconds']+performance['artifact_setup_seconds']<=65
         and native+providers+core+65<500,'S08_TIMING_HOST_MEASURED_STARTUP_DOES_NOT_FIT')
    return 500


def operational_source_matches(name,expected):
    if sha(C/name)==expected:return True
    if _TIMING_HOST_PIN is not None:
        row=read(_operational_pin(_TIMING_HOST_PIN,ROOT/TIMING_HOST_CORRECTION))['host_sources'].get(name)
        return row is not None and row['previous_sha256']==expected and sha(C/name)==row['current_sha256']
    if _TRANSFER_STARTUP_PIN is not None:
        row=read(_operational_pin(_TRANSFER_STARTUP_PIN,ROOT/TRANSFER_STARTUP_CORRECTION))['host_sources'].get(name)
        return row is not None and row['previous_sha256']==expected and sha(C/name)==row['current_sha256']
    if _TAIL_SDK_PIN is not None:
        row=tail_sdk_correction()['source_files'].get(name)
        return row is not None and row['previous_sha256']==expected and sha(C/name)==row['current_sha256']
    if _OPERATIONAL_PROBE_PIN is None:return False
    row=read(_operational_pin(_OPERATIONAL_PROBE_PIN,ROOT/OPERATIONAL_PROBE_CORRECTION))['host_sources'].get(name)
    return row is not None and row['previous_sha256']==expected and sha(C/name)==row['current_sha256']


def operational_selection(value=None,check_builds=False):
    selected=read(ROOT/OPERATIONAL_SELECTION) if value is None else value
    fields={'schema','root','owner_decision_sha256','permit','roles','node','generator','source_head','stopped_reconciliation_sha256'}
    need(type(selected) is dict and set(selected) == fields
         and selected['schema'] == 'cec-swaps-s08-operational-extension-selection-v1'
         and selected['root'] == str(ROOT) and selected['owner_decision_sha256'] == OPERATIONAL_OWNER_SHA
         and sha(ROOT/OPERATIONAL_DECISION) == OPERATIONAL_OWNER_SHA
         and selected['source_head'] == _operational_source_head()
         and selected['stopped_reconciliation_sha256'] == sha(ROOT/OPERATIONAL_STOPPED),
         'S08_OPERATIONAL_FROZEN_SELECTION')
    if OPERATIONAL_STORE_CORRECTED:operational_store_correction(selected)
    if OPERATIONAL_RUN_ORDINAL==14:ns3_prestart_artifact_correction()
    if OPERATIONAL_RUN_ORDINAL==15:ns4_prestart_artifact_correction()
    _operational_pin(selected['permit'],ROOT/OPERATIONAL_PERMIT)
    _operational_pin(dict(path=str(ROOT/OPERATIONAL_BASE_PERMIT),sha256_hex=OPERATIONAL_BASE_PERMIT_SHA),ROOT/OPERATIONAL_BASE_PERMIT)
    roles=read(_operational_pin(selected['roles'],ROOT/OPERATIONAL_ROLES))
    need(type(roles) is dict and roles.get('node') == selected['node'] and roles.get('generator') == selected['generator'],
         'S08_OPERATIONAL_SELECTED_NODE_GENERATOR')
    operational_roles(roles,check_builds=check_builds)
    return selected


def operational_roles(value,check_builds=False):
    roles={key:row for key,row in value.items() if key != '_build_metadata'}
    previous=read(ROOT/PROTECTED_HANDOVER_TIME_STARTUP_SELECTION)['roles']
    need(set(roles) == set(previous)|{'node','generator'}
         and roles['verifier']['sha256_hex'] == C1_PRIMARY_SHA
         and roles['provider'] == roles['current_discovery']
         and all(roles[name] != previous[name] for name in ('provider','current_discovery','history'))
         and all(roles[name] == previous[name] for name in previous if name not in operational_mutable_roles()),
         'S08_OPERATIONAL_UNAFFECTED_ROLE_PINS')
    if OPERATIONAL_RUN_ORDINAL in (16,17,18,19,20,21,22,23,24):
        need(roles['provider']['sha256_hex']==NS5_PROVIDER_SHA,'S08_NS5_CORRECTED_PROVIDER_ROLES')
    for row in roles.values():
        path=_operational_pin(row,check_bytes=False)
        need(path.stat().st_mode & 0o111 and not path.stat().st_mode & 0o222,'S08_OPERATIONAL_IMMUTABLE_EXECUTABLE')
    metadata=value.get('_build_metadata')
    need(isinstance(metadata,dict) and metadata,'S08_OPERATIONAL_BUILD_METADATA')
    if OPERATIONAL_RUN_ORDINAL in (12,13,14,15,16,17,18,19,20,21,22,23,24):
        owner,owner_sha=((OPERATIONAL_OBS6_OWNER,OPERATIONAL_OBS6_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==24 else
                         (OPERATIONAL_OBS5_OWNER,OPERATIONAL_OBS5_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==23 else
                         (OPERATIONAL_OBS3_OWNER,OPERATIONAL_OBS3_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==22 else
                         (OPERATIONAL_OBS2_OWNER,OPERATIONAL_OBS2_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==21 else
                         (OPERATIONAL_NS8_R1_OWNER,OPERATIONAL_NS8_R1_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==20 else
                         (OPERATIONAL_NS8_OWNER,OPERATIONAL_NS8_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==19 else
                         (OPERATIONAL_NS7_OWNER,OPERATIONAL_NS7_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==18 else
                         (OPERATIONAL_NS6_OWNER,OPERATIONAL_NS6_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==17 else
                         (OPERATIONAL_NS5_OWNER,OPERATIONAL_NS5_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==16 else
                         (OPERATIONAL_NS4_OWNER,OPERATIONAL_NS4_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==15 else
                         (OPERATIONAL_NS3_OWNER,OPERATIONAL_NS3_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==14 else
                         (OPERATIONAL_NS2_OWNER,OPERATIONAL_NS2_OWNER_SHA) if OPERATIONAL_RUN_ORDINAL==13 else
                         (OPERATIONAL_TRANSFER_SUCCESSOR,OPERATIONAL_TRANSFER_SUCCESSOR_SHA))
        _operational_pin(metadata['original_transfer_successor'],ROOT/owner)
        need(metadata['original_transfer_successor']['sha256_hex']==owner_sha,
             'S08_TRANSFER_SUCCESSOR_METADATA_PIN')
    if OPERATIONAL_RUN_ORDINAL==14:
        need(metadata['ns3_prestart_correction']==dict(path=str(ROOT/OPERATIONAL_NS3_PRESTART_CORRECTION),
             sha256_hex=OPERATIONAL_NS3_PRESTART_CORRECTION_SHA),'S08_NS3_PRESTART_METADATA_PIN')
        ns3_prestart_artifact_correction()
    if OPERATIONAL_RUN_ORDINAL==15:
        need(metadata['ns4_prestart_correction']==dict(path=str(ROOT/OPERATIONAL_NS4_PRESTART_CORRECTION),
             sha256_hex=OPERATIONAL_NS4_PRESTART_CORRECTION_SHA),'S08_NS4_PRESTART_METADATA_PIN')
        ns4_prestart_artifact_correction()
    if OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24):
        evidence=read(_operational_pin(metadata['original_transfer_recovery_evidence'],
            ROOT/'s08-original-transfer-recovery-evidence-r14.json'))
        need(evidence['schema']=='cec-swaps-s08-original-transfer-recovery-evidence-v1'
             and evidence['root']==str(ROOT) and evidence['owner_amendment_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
             and evidence['original_worker_outcome']=='UNKNOWN'
             and evidence['original_dispatch_marker_preserved'] is True
             and evidence['proof_nonexecution_not_asserted'] is True,
             'S08_TRANSFER_ORIGINAL_UNCERTAINTY_EVIDENCE')
        for key,expected in [('local_diagnostic',ROOT/'captures/s08-offline-restored-config-original-onward-r13-02/diagnostic.json'),
                ('original_failure_stderr',ROOT/'core/service-view/root/executor-stderr/transfer-11a60f7ebb9c6f5d83e1b76bebaa3520.stderr'),
                ('original_request',ROOT/'requests/native-onward.json'),('original_approval',ROOT/'requests/native-onward-approval.json')]:
            _operational_pin(evidence[key],expected)
        need(evidence['original_failure_stderr']['sha256_hex']==evidence['original_failure_stderr_sha256'],
             'S08_TRANSFER_ORIGINAL_FAILURE_BINDING')
        preparation=read(_operational_pin(metadata['original_transfer_preparation'],
            ROOT/'s08-original-transfer-preparation-r14.json'))
        need(preparation['schema']=='cec-swaps-s08-original-transfer-preparation-v1'
             and preparation['owner_amendment_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
             and re.fullmatch('[0-9a-f]{64}',preparation['original_preparation_sha256']) is not None,
             'S08_TRANSFER_AUTHENTICATED_ORIGINAL_PREPARATION')
        diagnostic=read(_operational_pin(preparation['diagnostic'],
            ROOT/'captures/s08-original-transfer-preparation-r14/diagnostic.json'))
        need(diagnostic['financial_scope_match'] is True and diagnostic['selection_and_marker_unchanged'] is True
             and diagnostic['transfer_recovery_metadata']['immutable_preparation_sha256']==preparation['original_preparation_sha256']
             and diagnostic['command_id']==preparation['original_owner_command'],
             'S08_TRANSFER_ORIGINAL_PREPARATION_OBSERVATION')
    host=operational_host_execution(metadata,roles,check_bytes=not check_builds)
    operational_reader_adoption(metadata,roles)
    if OPERATIONAL_TAIL_ONLY and OPERATIONAL_RUN_ORDINAL in (10,11,12,13,14,15,16,17,18,19,20,21,22,23,24):
        observer_path=_operational_pin(metadata['native_observer_build'],ROOT/'s08-native-observer-tail-build.json')
        observer=read(observer_path)
        need(observer['schema']=='cec-native-observer-build-v1' and observer['status']=='VERIFIED_LOCAL_BUILD'
             and observer['capability']=='cec-swaps-s04-fixed-four-v1'
             and observer['finalized_block_transport']=='rpc-or-fixed-tail-blocks-v1'
             and observer['binary_sha256']==roles['helper']['sha256_hex']
             and metadata['native_observer_build']['sha256_hex']==sha(C/'artifacts/abci-observer-swaps-s08-tail-lock.json')
             and observer['engine_lock_sha256']==sha(C/'artifacts/abci-engine-lock.json')
             and all(sha(C/name)==digest for name,digest in observer['sources_sha256'].items()),
             'S08_TAIL_QUALIFIED_FINALIZED_OBSERVER')
    if check_builds:
        checked_roles={**roles,'driver':host['driver']}
        images={name:observer_file_image(row['path']) for name,row in checked_roles.items()}
        artifacts=module('s08_operational_artifacts',C/'scripts/cec_artifacts.py');store=artifacts.Store(create=False)
        _,runtime=base.validated_build_selection(store,metadata['runtime_build'])
        _,workers=base.validated_build_selection(store,metadata['worker_build'])
        _,supplemental=base.validated_build_selection(store,metadata['supplemental_build'])
        need(runtime['provenance'] == workers['provenance'] == supplemental['provenance'], 'S08_OPERATIONAL_MATCHING_BUILD_PROVENANCE')
        actual={name:row['sha256'] for build in (runtime,workers,supplemental) for name,row in build['roles'].items()}
        need(all(roles[name] == dict(path=str(store.object(actual[name])),sha256_hex=actual[name]) for name in roles)
             and all(actual[name] == digest for name,digest in metadata['selected_role_sha256'].items())
             and operational_mutable_roles()|{'driver'} <= set(metadata['selected_role_sha256'])
             and host['driver']==dict(path=str(store.object(actual['driver'])),sha256_hex=actual['driver'])
             and metadata['compiled_contents_equal_committed_head'] == _operational_source_head(),
             'S08_OPERATIONAL_ACTUAL_COMPILED_ROLE_PINS')
        for label,required in (('sdk_compiled_source',{'crates/cec-wallet/src/nam_payments_native.rs','crates/cec-core/src/pndr_swaps_s08_extension.rs'}),
                               ('production_compiled_source',{'crates/cec-wallet/src/pndr_owner_backend.rs','crates/cec-core/src/pndr_swaps_s08_extension.rs'}),
                               ('native_compiled_source',{'crates/cec-node/src/runtime.rs','crates/cec-lab/src/lib.rs','crates/cec-core/src/pndr_swaps_s08_extension.rs'})):
            compiled=metadata[label];files=compiled['source_files']
            need(isinstance(compiled['source_head'],str) and re.fullmatch('[0-9a-f]{40}',compiled['source_head'])
                 and isinstance(compiled['selected_features'],list) and compiled['selected_features']
                 and all(isinstance(feature,str) and feature for feature in compiled['selected_features'])
                 and isinstance(files,dict) and required <= set(files)
                 and compiled['cargo_lock_sha256'] == sha(C/'Cargo.lock')
                 and all(isinstance(name,str) and not Path(name).is_absolute() and name.startswith(('crates/','experiments/','tools/'))
                         and (C/name).resolve() == C/name and (C/name).is_file()
                         and not (C/name).is_symlink() and operational_source_matches(name,digest) for name,digest in files.items()),
                 'S08_OPERATIONAL_COMPILED_SOURCE_CONTENTS')
        for name,row in runtime['provenance']['source_files'].items():
            need(operational_source_matches(name,row['sha256']),'S08_OPERATIONAL_CURRENT_SOURCE_PROVENANCE')
        # Store.select above owns the byte checks. Share their immutable images
        # with this startup's controller and driver, without another traversal.
        shared=getattr(sys,'_cec_s08_checked_executables',{})
        for name,row in checked_roles.items():
            need(observer_file_image(row['path'])==images[name],'S08_OPERATIONAL_PIN_CHANGED_DURING_READ')
            shared[(row['path'],row['sha256_hex'])]=images[name]
        sys._cec_s08_checked_executables=shared
    if _TAIL_SDK_PIN is not None:
        roles['wallet_test']=tail_sdk_correction(check_build=check_builds)['sdk']
    return roles


def operational_host_execution(metadata,roles,check_bytes=True):
    host=metadata.get('host_execution')
    need(type(host) is dict and set(host)=={'driver','generator','source_head','driver_source_sha256'}
         and host['generator']==roles['generator'] and host['source_head']==metadata['compiled_contents_equal_committed_head']==_operational_source_head()
         and host['driver_source_sha256']==host['driver']['sha256_hex']==sha(C/'scripts/cec-lab'),
         'S08_OPERATIONAL_QUALIFIED_HOST_EXECUTION')
    for name in ('driver','generator'):
        path=_operational_executable_pin(host[name]) if check_bytes else _operational_pin(host[name],check_bytes=False)
        need(path.stat().st_mode&0o111 and not path.stat().st_mode&0o222,'S08_OPERATIONAL_IMMUTABLE_HOST_EXECUTABLE')
    return host


def further_operational_time_owner():
    master_path=_operational_pin(dict(path=str(ROOT/OPERATIONAL_FURTHER_MASTER),sha256_hex=OPERATIONAL_FURTHER_MASTER_SHA))
    master=read(master_path);path=ROOT/OPERATIONAL_TIME_OWNER
    need(path.is_file() and not path.is_symlink() and path.resolve()==path
         and path.stat().st_uid==os.getuid() and not path.stat().st_mode&0o077
         and 0<path.stat().st_size<=131072,
         'S08_FURTHER_PRIVATE_TIME_APPROVAL')
    decision=read(path)
    need(master['schema']=='cec-swaps-s08-owner-five-further-runs-v1' and master['status']=='APPROVED'
         and master['root']==str(ROOT) and master['authorized_additional_runs']==5
         and master['authorization_reply']=='I authorize 5 additional runs if needed.'
         and master['new_claim_proof_allowed'] is False and master['new_financial_command_allowed'] is False
         and master['prospective_only'] is True and master['prior_clocks_and_records_unchanged'] is True
         and master['financial_scope']=='EXACT_ORIGINAL_CLAIM_AND_EXACT_PAYOUT_ONWARD'
         and (master['original_command_id'],master['native_command_hex'],master['trade_id_hex'])==(C1_COMMAND,C1_NATIVE_COMMAND,C1_TRADE),
         'S08_FURTHER_EXACT_OWNER_SCOPE')
    prior=read(ROOT/OPERATIONAL_PRIOR_RUN)
    if OPERATIONAL_RUN_ORDINAL==6:
        need(sha(ROOT/OPERATIONAL_PRIOR_RUN)==master['prior_fifth_run_ledger_sha256']
             and prior['authorized_run_ordinal']==5 and prior['remaining_additional_runs']==0,
             'S08_FURTHER_FOLLOWS_CONSUMED_ORIGINAL_FIVE')
    else:
        need(prior['schema']=='cec-swaps-s08-authorized-further-run-started-v1'
             and prior['authorization_sha256']==OPERATIONAL_FURTHER_MASTER_SHA
             and prior['authorized_run_ordinal']==OPERATIONAL_RUN_ORDINAL-1
             and prior['remaining_additional_runs']==11-OPERATIONAL_RUN_ORDINAL,
             'S08_FURTHER_SEQUENTIAL_CONSUMED_ALLOWANCE')
    stopped=read(ROOT/OPERATIONAL_STOPPED)
    predecessor=decision['prior_clock_file']
    matched=re.fullmatch(r's08-operational-extension-started-r(8|9|1[0-2])\.json',predecessor)
    need(matched is not None and int(matched[1])<OPERATIONAL_RUN_ORDINAL+3
         and sha(ROOT/predecessor)==decision['prior_clock_sha256']==stopped['installed_clock_sha256'],
         'S08_FURTHER_ACTUAL_INSTALLED_PREDECESSOR')
    previous=read(ROOT/predecessor)
    prior_permit=OPERATIONAL_RUN5_PERMIT_SHA if OPERATIONAL_TAIL_ONLY and previous['run_ordinal']==8 else OPERATIONAL_PERMIT_SHA
    if OPERATIONAL_TAIL_ONLY and OPERATIONAL_RUN_ORDINAL==9:
        need(predecessor=='s08-operational-extension-started-r11.json'
             and decision['prior_clock_sha256']==OPERATIONAL_RUN8_CLOCK_SHA,'S08_TAIL_EXACT_RUN8_PREDECESSOR')
    need(previous['root']==str(ROOT) and previous['permit_sha256']==prior_permit
         and previous['run_ordinal']==int(matched[1])-3
         and (decision['prior_clock_sha256']==OPERATIONAL_RUN5_CLOCK_SHA if int(matched[1])==8
              else previous['master_authorization_sha256']==OPERATIONAL_FURTHER_MASTER_SHA),
         'S08_FURTHER_INSTALLED_LEASE_LINEAGE')
    need(decision['schema']=='cec-swaps-s08-operational-extension-time-owner-decision-v2'
         and decision['root']==str(ROOT) and decision['status']=='APPROVED'
         and decision['scope']=='EXACT_ORIGINAL_FIVE_FURTHER_RUNS'
         and decision['authorization_record_sha256']==OPERATIONAL_FURTHER_MASTER_SHA
         and decision['authorization_reply']==master['authorization_reply']
         and decision['authorized_run_ordinal']==OPERATIONAL_RUN_ORDINAL
         and decision['allocation_slot']==OPERATIONAL_RUN_ORDINAL-5 and decision['authorized_run_count']==5
         and decision['successor_permit_sha256']==sha(ROOT/OPERATIONAL_PERMIT)==OPERATIONAL_PERMIT_SHA
         and (decision['max_handovers'],decision['max_native_height'],decision['monitor_max_height'])==(14,*operational_selected_bounds())
         and (decision['budget_seconds'],decision['action_seconds'],decision['cleanup_reserve_seconds'])==(10800,10200,600)
         and decision['prior_consumed_allowance_sha256']==sha(ROOT/OPERATIONAL_PRIOR_RUN)
         and decision['stopped_reconciliation_sha256']==sha(ROOT/OPERATIONAL_STOPPED)
         and (decision['original_command_id'],decision['native_command_hex'],decision['trade_id_hex'])==(C1_COMMAND,C1_NATIVE_COMMAND,C1_TRADE)
         and decision['new_claim_proof_allowed'] is False and decision['new_financial_command_allowed'] is False
         and decision['preserve_prior_clocks_and_consumed_records'] is True,
         'S08_FURTHER_EXACT_FINITE_ALLOCATION')
    if OPERATIONAL_TAIL_ONLY:completed_operational_claim()
    else:need('completion_stage' not in decision,'S08_CLAIM_COMPLETION_STAGE_MISMATCH')
    return sha(path)


def record_successor_timing(stage,started,status,*,measured_seconds=None,**details):
    if OPERATIONAL_RUN_ORDINAL not in (12,13,14,15,16,17,18,19,20,21,22,23,24):return
    try:
        path=ROOT/f's08-six-durations-r{OPERATIONAL_RUN_ORDINAL+3}.json'
        if path.exists() and OPERATIONAL_RUN_ORDINAL not in (14,15,16,17,18,19,20,21,22,23,24):
            baseline=ROOT/f's08-six-durations-r{OPERATIONAL_RUN_ORDINAL+3}-before-host-correction.json'
            if not baseline.exists():exact(baseline,path.read_bytes())
        value=read(path) if path.exists() else dict(schema='cec-swaps-s08-six-durations-v1',run_ordinal=OPERATIONAL_RUN_ORDINAL,
            monotonic_clock=True,overlap='onward workflow includes wallet audits/reconciliation; categories are not additive',stages=[])
        attempt='r27-obs6' if OPERATIONAL_RUN_ORDINAL==24 else 'r26-obs5' if OPERATIONAL_RUN_ORDINAL==23 else 'r25-obs3' if OPERATIONAL_RUN_ORDINAL==22 else 'r24-obs2' if OPERATIONAL_RUN_ORDINAL==21 else 'r23-ns8-r1' if OPERATIONAL_RUN_ORDINAL==20 else 'r22-ns8' if OPERATIONAL_RUN_ORDINAL==19 else 'r21-ns7' if OPERATIONAL_RUN_ORDINAL==18 else 'r20-ns6' if OPERATIONAL_RUN_ORDINAL==17 else 'r19-ns5' if OPERATIONAL_RUN_ORDINAL==16 else 'r18-ns4' if OPERATIONAL_RUN_ORDINAL==15 else 'r17-ns3' if OPERATIONAL_RUN_ORDINAL==14 else 'r16-ns2' if OPERATIONAL_RUN_ORDINAL==13 else 'r15-timing-retry-v3' if _TIMING_HOST_PIN is not None else 'r15-store-corrected' if OPERATIONAL_STORE_CORRECTED else 'r15'
        seconds=time.monotonic()-started if measured_seconds is None else measured_seconds
        need(type(seconds) in (int,float) and seconds>=0,'S08_MEASURED_TIMING_INTERVAL')
        value['stages'].append(dict(stage=stage,attempt=attempt,seconds=seconds,status=status,**details))
        replace_view(path,base.encoded(value))
    except Exception as error:
        print(json.dumps(dict(event='S08_TIMING_RECORD_FAILED',stage=stage,status=status,error=str(error))),file=sys.stderr,flush=True)


def record_selected_wallet_timings(folder):
    """Read closed native counters from this phase's existing private capture."""
    if OPERATIONAL_RUN_ORDINAL!=14:return
    try:
        path=Path(folder)/'stderr'
        if not path.is_file() or path.is_symlink() or path.stat().st_size>8*1024*1024:return
        stages={'WALLET_ACTOR_OPEN':'restored_wallet_audit',
                'ORIGINAL_COMMAND_RECONCILIATION':'original_command_reconciliation',
                'PROOF_PROTECTION_PUBLICATION':'proof_protection_publication'}
        # Native stage payloads remain in the existing stderr; only closed class,
        # duration and source reference enter this summary. Absent is never zero.
        for line in path.read_text(errors='replace').splitlines():
            match=re.fullmatch(r'S08_TIMING stage=([A-Z_]+) owner=1 elapsed_ms=([0-9]+) ok=(true|false) '
                r'(?:decision=(UNRESOLVED|REUSE_CHECKPOINT|CONTINUE_RETAINED|CONTINUE_ORIGINAL_RECOVERY) '
                r'response=(NONE|ACCEPTED|OBSERVED|REFUSED|STOPPED|OTHER_RESPONSE|UNKNOWN|DEFERRED|RUNTIME_REFUSED|CLIENT_ERROR) )?'
                r'scope=([a-z0-9_]+)',line)
            if match is None or match[1] not in stages:continue
            if (match[1]=='ORIGINAL_COMMAND_RECONCILIATION')!=(match[4] is not None):continue
            outcome={} if match[4] is None else dict(decision=match[4],response=match[5])
            record_successor_timing(stages[match[1]],None,'PASS' if match[3]=='true' else 'REFUSED_OR_FAILED',
                measured_seconds=int(match[2])/1000,source_capture=str(path.relative_to(ROOT)),
                native_stage=match[1],scope=match[6],**outcome,
                overlap='nested in original onward workflow; intervals are not additive; native ok does not establish payment success')
    except Exception as error:
        print(json.dumps(dict(event='S08_TIMING_READBACK_FAILED',error_class=type(error).__name__)),file=sys.stderr,flush=True)

def operational_successor_clock_fields():
    if OPERATIONAL_RUN_ORDINAL==24:
        return dict(failed_clock_sha256=OPERATIONAL_OBS6_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_OBS6_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_OBS6_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==23:
        return dict(failed_clock_sha256=OPERATIONAL_OBS5_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_OBS5_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_OBS5_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==22:
        return dict(failed_clock_sha256=OPERATIONAL_OBS3_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_OBS3_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_OBS3_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==21:
        return dict(failed_clock_sha256=OPERATIONAL_OBS2_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_OBS2_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_OBS2_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==20:
        return dict(failed_clock_sha256=OPERATIONAL_NS8_R1_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS8_R1_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS8_R1_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==19:
        return dict(failed_clock_sha256=OPERATIONAL_NS8_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS8_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS8_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==18:
        return dict(failed_clock_sha256=OPERATIONAL_NS7_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS7_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS7_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==17:
        return dict(failed_clock_sha256=OPERATIONAL_NS6_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS6_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS6_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==16:
        return dict(failed_clock_sha256=OPERATIONAL_NS5_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS5_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS5_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==15:
        return dict(failed_clock_sha256=OPERATIONAL_NS4_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS4_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS4_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA,confirmed_transfer_sha256=NS4_TRANSFER)
    if OPERATIONAL_RUN_ORDINAL==14:
        return dict(failed_clock_sha256=OPERATIONAL_NS3_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS3_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS3_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA)
    if OPERATIONAL_RUN_ORDINAL==13:
        return dict(failed_clock_sha256=OPERATIONAL_NS2_PREDECESSOR_SHA,
            failed_selection_sha256=OPERATIONAL_NS2_SELECTION_SHA,failed_cleanup_sha256=OPERATIONAL_NS2_CLEANUP_SHA,
            original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA)
    if OPERATIONAL_RUN_ORDINAL!=12:return {}
    return dict(failed_clock_sha256=TRANSFER_STARTUP_CLOCK_SHA,
        failed_selection_sha256=OPERATIONAL_TRANSFER_FAILED_SELECTION_SHA,
        failed_cleanup_sha256=OPERATIONAL_TRANSFER_FAILED_CLEANUP_SHA,
        original_preparation_receipt_sha256=OPERATIONAL_TRANSFER_PREPARATION_SHA)


def original_transfer_successor_authority():
    """The current prospective instruction changes execution time, never the proof lineage."""
    path=_operational_pin(dict(path=str(ROOT/OPERATIONAL_TRANSFER_SUCCESSOR),sha256_hex=OPERATIONAL_TRANSFER_SUCCESSOR_SHA))
    value=read(path)
    need(value['schema']=='cec-swaps-s08-original-transfer-time-artifact-successor-v1'
         and value['root']==str(ROOT) and value['task']=='S08-NS1'
         and value['authorized_run_ordinal']==12 and value['maximum_runs']==1
         and (value['budget_seconds'],value['action_seconds'],value['cleanup_reserve_seconds'])==(7200,6600,600)
         and value['new_financial_permissions']==0
         and value['goal_sha256']=='4e7bc5d4356a2adef1447d459c164c289b7caea6e3c47aae0c5d1ad481e0f014'
         and value['predecessor_clock_sha256']==OPERATIONAL_TRANSFER_PREDECESSOR_SHA
         and value['checkpoint']==operational_checkpoint(), 'S08_TRANSFER_SUCCESSOR_PROSPECTIVE_AUTHORITY')
    fixed={
        'failed_clock':('s08-operational-extension-started-r14.json',TRANSFER_STARTUP_CLOCK_SHA),
        'failed_selection':('s08-operational-extension-selection-r14.json',OPERATIONAL_TRANSFER_FAILED_SELECTION_SHA),
        'failed_cleanup':('cleanup-1794496015748363570.json',OPERATIONAL_TRANSFER_FAILED_CLEANUP_SHA),
        'failed_performance':('s08-operational-extension-performance-r14-preopen-corrected.json','d90879a397f0f83389fe00e1e9ff7173461c2fcb15b2bc25307273308419f649'),
        'original_amendment':(OPERATIONAL_TRANSFER_MASTER,OPERATIONAL_TRANSFER_MASTER_SHA),
        'original_preparation':('s08-original-transfer-preparation-r14.json',OPERATIONAL_TRANSFER_PREPARATION_SHA)}
    for key,(name,digest) in fixed.items():
        need(value[key]==dict(path=str(ROOT/name),sha256_hex=digest),'S08_TRANSFER_SUCCESSOR_FIXED_HISTORY')
        _operational_pin(value[key],ROOT/name)
    failed=read(ROOT/'s08-operational-extension-started-r14.json')
    cleanup=read(ROOT/'cleanup-1794496015748363570.json')
    performance=read(ROOT/'s08-operational-extension-performance-r14-preopen-corrected.json')
    stopped=read(ROOT/OPERATIONAL_STOPPED)
    need(failed['selection_sha256']==OPERATIONAL_TRANSFER_FAILED_SELECTION_SHA
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and performance['status']=='FAIL' and performance['claim_phase_started'] is False
         and stopped['installed_clock_sha256']==OPERATIONAL_TRANSFER_PREDECESSOR_SHA
         and sha(ROOT/'s08-operational-extension-started-r13.json')==OPERATIONAL_TRANSFER_PREDECESSOR_SHA,
         'S08_TRANSFER_SUCCESSOR_FAILED_VS_INSTALLED_LEASE')
    old_selection=read(ROOT/'s08-operational-extension-selection-r14.json')
    if (ROOT/OPERATIONAL_SELECTION).exists():
        selected=read(ROOT/OPERATIONAL_SELECTION)
        need(selected['node']!=old_selection['node'] and selected['roles']!=old_selection['roles'],
             'S08_TRANSFER_SUCCESSOR_CORRECTED_EXECUTABLE_REQUIRED')
    completed_operational_claim()
    return OPERATIONAL_TRANSFER_SUCCESSOR_SHA


def original_transfer_ns2_authority():
    """One prospective execution successor; the original financial quota is shared."""
    value=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_NS2_OWNER),sha256_hex=OPERATIONAL_NS2_OWNER_SHA)))
    need(value['schema']=='cec-swaps-s08-original-transfer-time-artifact-successor-v1'
         and value['root']==str(ROOT) and value['task']=='S08-NS2'
         and value['authorized_run_ordinal']==13 and value['maximum_runs']==1
         and (value['budget_seconds'],value['action_seconds'],value['cleanup_reserve_seconds'])==(7200,6600,600)
         and value['new_financial_permissions']==0
         and value['goal_sha256']=='90c8dd7b32a4c950bd89922c9198ed345c9bd907a7a80d83ac7e5ad29d5255ff'
         and value['predecessor_clock_sha256']==OPERATIONAL_NS2_PREDECESSOR_SHA
         and value['checkpoint']==operational_checkpoint(), 'S08_NS2_PROSPECTIVE_AUTHORITY')
    fixed={'failed_clock':('s08-operational-extension-started-r15.json',OPERATIONAL_NS2_PREDECESSOR_SHA),
        'failed_selection':('s08-operational-extension-selection-r15-store-corrected.json',OPERATIONAL_NS2_SELECTION_SHA),
        'failed_cleanup':(OPERATIONAL_NS2_CLEANUP,OPERATIONAL_NS2_CLEANUP_SHA),
        'original_amendment':(OPERATIONAL_TRANSFER_MASTER,OPERATIONAL_TRANSFER_MASTER_SHA),
        'original_preparation':('s08-original-transfer-preparation-r14.json',OPERATIONAL_TRANSFER_PREPARATION_SHA)}
    for key,(name,digest) in fixed.items():
        need(value[key]==dict(path=str(ROOT/name),sha256_hex=digest),'S08_NS2_FIXED_HISTORY')
        _operational_pin(value[key],ROOT/name)
    for key in ('failed_performance','prior_closeout'):_operational_pin(value[key])
    cleanup=read(ROOT/OPERATIONAL_NS2_CLEANUP);stopped=read(ROOT/OPERATIONAL_STOPPED)
    need(cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and stopped['installed_clock_sha256']==OPERATIONAL_NS2_PREDECESSOR_SHA
         and operational_checkpoint()==dict(checkpoint_height=5012,
             checkpoint_block_hash_hex='55581ccf6388e32cde164edc845388260afc18da9db3e7e9699a0f3d8df838b4',
             checkpoint_state_hash_hex='8b576b151de8d72eb270ec47723f23bb85967c0d9ed797d985eee04f8bea36dc'),
         'S08_NS2_ACTUAL_INSTALLED_PREDECESSOR')
    completed_operational_claim()
    return OPERATIONAL_NS2_OWNER_SHA


def ns3_prestart_artifact_correction(require_unstarted=False):
    """One failed pre-clock selection has one fixed replacement, never new time."""
    value=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_NS3_PRESTART_CORRECTION),
        sha256_hex=OPERATIONAL_NS3_PRESTART_CORRECTION_SHA)))
    need(value['schema']=='cec-swaps-s08-ns3-prestart-artifact-correction-v1'
         and value['task']=='S08-NS3' and value['root']==str(ROOT)
         and value['goal_sha256']==OPERATIONAL_NS3_GOAL_SHA
         and value['financial_master_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
         and value['clock']==str(ROOT/'s08-operational-extension-started-r17.json')
         and value['clock_started'] is False and value['retained_services_started'] is False
         and value['no_additional_time'] is True and value['no_additional_reconstruction'] is True
         and value['preserve_all_prior_records'] is True
         and value['failure_stage']=='DUPLICATE_PROFILE_QUERY_BEFORE_CLOCK'
         and value['corrected_selection']==str(ROOT/OPERATIONAL_SELECTION)
         and value['corrected_roles']==str(ROOT/OPERATIONAL_ROLES)
         and value['corrected_reader_adoption']==str(ROOT/OPERATIONAL_READER_ADOPTION)
         and value['corrected_stopped']==str(ROOT/OPERATIONAL_STOPPED),
         'S08_NS3_EXACT_PRESTART_CORRECTION')
    for key,name in (('failed_selection','s08-operational-extension-selection-r17-final.json'),
                     ('failed_roles','s08-operational-extension-roles-r17-final.json'),
                     ('failed_reader_adoption','s08-operational-extension-reader-adoption-r17-final.json'),
                     ('prospective_authority',OPERATIONAL_NS3_OWNER),
                     ('original_financial_master',OPERATIONAL_TRANSFER_MASTER)):
        _operational_pin(value[key],ROOT/name)
    need(value['initial_correction']==dict(path=str(ROOT/'s08-ns3-final-prestart-artifact-correction.json'),
         sha256_hex='fa5db9f5ec38db2ae07839b7a17923755988b18181471e05e2f304ed7800fafb'),'S08_NS3_INITIAL_PRESTART_HISTORY')
    for key in ('failed_stderr','original_preflight','initial_correction'):_operational_pin(value[key])
    need(value['prospective_authority']['sha256_hex']==OPERATIONAL_NS3_OWNER_SHA
         and value['original_financial_master']['sha256_hex']==OPERATIONAL_TRANSFER_MASTER_SHA,
         'S08_NS3_PRESTART_UNCHANGED_AUTHORITY')
    if require_unstarted:
        need(not os.path.lexists(ROOT/OPERATIONAL_CLOCK),'S08_NS3_PRESTART_CLOCK_NOT_STARTED')
    return value


def original_transfer_ns3_authority():
    """Submitted NS3 instruction owns one new window, never another proof quota."""
    ns3_prestart_artifact_correction()
    value=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_NS3_OWNER),sha256_hex=OPERATIONAL_NS3_OWNER_SHA)))
    need(value['schema']=='cec-swaps-s08-original-transfer-time-artifact-successor-v1'
         and value['root']==str(ROOT) and value['task']=='S08-NS3'
         and value['authorized_run_ordinal']==14 and value['maximum_runs']==1
         and (value['budget_seconds'],value['action_seconds'],value['cleanup_reserve_seconds'])==(7200,6600,600)
         and value['new_financial_permissions']==0 and value['goal_sha256']==OPERATIONAL_NS3_GOAL_SHA
         and value['predecessor_clock_sha256']==OPERATIONAL_NS3_PREDECESSOR_SHA
         and value['checkpoint']==operational_checkpoint()
         and value['financial_master_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
         and value['original_owner_command']=='a6a0443b3d4a5619071227d2dd45687e'
         and value['original_native_command']=='ec00acd69fd5df4ecb2a19f691da54f41fb418eb946357f68e43323c2fae39ab'
         and value['original_preparation_sha256']=='f595332ee3f8dc5ff218dd20ec46f14e345128bdc0c6317b53bfd64953f7b811'
         and (value['restart_forecast_seconds'],value['startup_forecast_seconds'],
              value['onward_and_intakes_forecast_seconds'],value['final_accounting_replay_forecast_seconds'])==(4100,500,3000,600)
         and (value['maximum_handovers'],value['maximum_native_height'],value['maximum_monitor_height'])==(14,6144,6143)
         and value['prospective_only'] is True and value['preserve_prior_clocks_and_consumed_records'] is True,
         'S08_NS3_PROSPECTIVE_AUTHORITY')
    fixed={'failed_clock':('s08-operational-extension-started-r16.json',OPERATIONAL_NS3_PREDECESSOR_SHA),
        'failed_selection':('s08-operational-extension-selection-r16.json',OPERATIONAL_NS3_SELECTION_SHA),
        'failed_cleanup':(OPERATIONAL_NS3_CLEANUP,OPERATIONAL_NS3_CLEANUP_SHA),
        'original_amendment':(OPERATIONAL_TRANSFER_MASTER,OPERATIONAL_TRANSFER_MASTER_SHA),
        'original_preparation':('s08-original-transfer-preparation-r14.json',OPERATIONAL_TRANSFER_PREPARATION_SHA)}
    for key,(name,digest) in fixed.items():
        need(value[key]==dict(path=str(ROOT/name),sha256_hex=digest),'S08_NS3_FIXED_HISTORY')
        _operational_pin(value[key],ROOT/name)
    for key in ('failed_performance','prior_closeout'):_operational_pin(value[key])
    cleanup=read(ROOT/OPERATIONAL_NS3_CLEANUP);stopped=read(ROOT/OPERATIONAL_STOPPED)
    previous=read(ROOT/'s08-operational-extension-started-r16.json')
    # The stopped inventory names the installed lease. A last-signed height is
    # never a committed checkpoint, nor a substitute for this predecessor join.
    need(cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and stopped['installed_clock_sha256']==OPERATIONAL_NS3_PREDECESSOR_SHA
         and previous['run_ordinal']==13 and previous['master_authorization_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
         and previous['root']==str(ROOT) and previous['permit_sha256']==OPERATIONAL_TAIL_PERMIT_SHA,
         'S08_NS3_ACTUAL_INSTALLED_PREDECESSOR')
    completed_operational_claim()
    return OPERATIONAL_NS3_OWNER_SHA


def ns4_signed_replay(pin):
    """Reuse this immutable DATA result within one process after checking bytes."""
    path=_operational_pin(pin,check_bytes=False);image=observer_file_image(path)
    cached=_NS4_SIGNED_REPLAY_DATA.get(path)
    if cached is not None and cached[:2]==(pin['sha256_hex'],image):return cached[2]
    _operational_pin(pin);value=read(path)
    need(image==observer_file_image(path),'S08_NS4_SIGNED_REPLAY_CHANGED_DURING_READ')
    _NS4_SIGNED_REPLAY_DATA[path]=(pin['sha256_hex'],image,value)
    return value


def ns4_original_outcome(value):
    """Pinned guarded DATA and original receipts; absence can never mint work."""
    report=read(_operational_pin(value['original_outcome_evidence']))
    need(report['schema']=='cec-swaps-s08-ns4-guarded-data-v1' and report['status']=='PASS'
         and report['ns3_selection_sha256']==OPERATIONAL_NS4_SELECTION_SHA
         and report['source_unchanged'] is True and report['services_started'] is False
         and report['financial_authority'] is False,'S08_NS4_GUARDED_ORIGINAL_DATA')
    original=report['original']
    request=read(_operational_pin(value['original_request'],ROOT/'requests/native-onward.json'))
    result=read(_operational_pin(value['original_result'],ROOT/'results/native-onward.json'))
    inputs=read(_operational_pin(value['original_inputs'],ROOT/'results/native-onward-inputs.json'))
    need(original['owner_command']==result['command']==NS4_COMMAND
         and original['native_command']==NS4_NATIVE_COMMAND
         and original['preparation_sha256']==NS4_PREPARATION
         and original['transaction']==result['transaction']==inputs['transaction']==NS4_TRANSFER
         and original['consumption_pair']=='CONSUMED_MATCHING_PAIR'
         and original['result_sha256']==value['original_result']['sha256_hex']
         and original['candidate_sha256']==inputs['candidate_sha256']
         and re.fullmatch('[0-9a-f]{64}',original['consumed_record_sha256']) is not None
         and result['schema']=='cec-swaps-s08-transfer-result-v1'
         and request['schema']=='cec-swaps-s08-transfer-v1' and request['label']=='native-onward'
         and request['owner']==1 and request['recipient']==0
         and request['asset_hex']==result['asset_hex']==CEC
         and request['amount']==result['amount']==39 and request['fee']==result['fee']==1
         and inputs['inputs']==[result['required_input']]==[inputs['required_input']]==[request['required_input']]
         and re.fullmatch('[0-9a-f]{64}',inputs['candidate_sha256']) is not None,
         'S08_NS4_CONFIRMED_ORIGINAL_AND_CONSUMED_PAIR')
    cut=value['shared_cut']
    snapshot=read(_operational_pin(cut['bob_snapshot'],ROOT/'s08-native-onward-received-reopened-owner-1-snapshot.json'))
    audit=read(_operational_pin(cut['bob_audit'],ROOT/'results/state-native-onward-received-1.json'))
    replay=ns4_signed_replay(cut['signed_replay'])
    need(cut['height']==snapshot['height']==audit['height']==replay['height']==5477
         and cut['state_hash_hex']==snapshot['state_hash']==replay['state_hash_hex']
         and audit['disk_reopened'] is True and audit['trade_closure_audited'] is True
         and snapshot['private_generation']==139 and snapshot['payment_count']==3
         and int(snapshot['balances'].get(CEC,0))==29
         and replay['status']=='VERIFIED_SIGNED_FULL_REPLAY'
         and replay['signed_state_checkpoint']['signed_follow_on_height']==5478
         and any(row['transaction']==NS4_TRANSFER for row in replay['applied_transactions']),
         'S08_NS4_AUTHENTICATED_BOB_SHARED_CUT_AND_SIGNED_ANCHOR')
    return result,inputs,snapshot,audit


_NS8_COMPLETED_EVIDENCE = {}


def ns8_completed_owner_evidence(authority):
    """Checked immutable NS7 receiving bundles; never an actor-open fallback."""
    pins=authority['reused_ns7']
    expected={'closeout','native_accounting','phase_evidence','alice_snapshot','alice_audit','alice_terminal',
              'carol_snapshot','carol_audit','carol_terminal'}
    need(type(pins) is dict and set(pins)==expected,'S08_NS8_EXACT_REUSE_BUNDLE')
    images=tuple((key,pins[key]['sha256_hex'],observer_file_image(_operational_pin(pins[key],check_bytes=False)))
                 for key in sorted(pins))
    key=base.encoded(pins)
    cached=_NS8_COMPLETED_EVIDENCE.get(key)
    if cached is not None and cached[0]==images:return cached[1]
    started=time.monotonic()
    data={name:read(_operational_pin(pin)) for name,pin in pins.items()}
    result,inputs,bob,bob_audit=ns4_original_outcome(authority)
    replay=ns4_signed_replay(authority['shared_cut']['signed_replay'])
    close=data['closeout'];native_data=data['native_accounting'];phase=data['phase_evidence']
    need(close['ordinal']==18 and close['revision']=='r21'
         and close['clock']['sha256_hex']==OPERATIONAL_NS8_PREDECESSOR_SHA
         and close['selection']['sha256_hex']==OPERATIONAL_NS8_SELECTION_SHA
         and close['native_accounting']==pins['native_accounting']
         and close['failure']['refresh_invocations']==0 and close['failure']['refresh_used_record_created'] is False
         and close['failure']['bob_abort_dispatches']==0 and close['failure']['bob_actor']=='NOT_RUN'
         and close['reconstruction']=='CONSUMED_UNCHANGED'
         and native_data['status']=='PASS' and native_data['cut']==5477 and native_data['signed_successor']==5478
         and native_data['balances']==[1039,29,29] and native_data['private_generations']==[17,139,39]
         and native_data['native_fees']==3 and native_data['transactions'][-1]==NS4_TRANSFER
         and native_data['replay_sha256']==authority['shared_cut']['signed_replay']['sha256_hex']
         and all(native_data[name] is True for name in ('alice_unspent_unlocked_eligible','exact_transfer_output0',
             'sole_original_onward_input','subsidy_supply_separate','unchanged_registry_and_tokens','unique_nullifiers')),
         'S08_NS8_COMPLETED_NATIVE_SCOPE')
    need(phase['schema']=='cec-swaps-s08-intake-only-phase-evidence-v1' and phase['run_ordinal']==18
         and len(phase['phases'])==len(phase['actor_reports'])==2,'S08_NS8_COMPLETED_PHASES')
    for name,owner,label,generation,balance in (('alice','p','native-onward-received',17,1039),('carol','r','final-carol',39,29)):
        snapshot=data[name+'_snapshot'];audit=data[name+'_audit'];terminal=data[name+'_terminal']
        need(snapshot['owner']==owner and snapshot['height']==audit['height']==bob['height']==5477
             and snapshot['state_hash']==bob['state_hash']==replay['state_hash_hex']
             and snapshot['private_generation']==generation and snapshot['payment_count']==3
             and int(snapshot['balances'].get(CEC,0))==balance
             and audit['disk_reopened'] is True and audit['trade_closure_audited'] is True
             and audit['native_context']==bob_audit['native_context']
             and audit['trade_ids']==([] if name=='alice' else [C1_TRADE]),
             'S08_NS8_COMPLETED_OWNER_SNAPSHOT_AUDIT')
        need(terminal['schema']=='cec-pndr-owner-runtime-v3' and terminal['outcome']=='stopped'
             and terminal['terminal_error'] is None and terminal['terminal_stage'] is None
             and terminal['terminal_wallet_error'] is None
             and terminal['proof_jobs_started']==terminal['unfinished_workers']==terminal['worker_failures']==0
             and terminal['network_jobs_started']==1,'S08_NS8_COMPLETED_OWNER_HEALTHY_STOP')
        owner_number='0' if name=='alice' else '2'
        matched=[row for row in phase['phases'] if row['phase']=='snapshot' and row['owner']==owner_number and row['label']==label]
        need(len(matched)==1 and matched[0]['phase_status']==matched[0]['terminal_report_status']=='PASS'
             and len(matched[0]['actor_reports'])==1,'S08_NS8_COMPLETED_OWNER_PHASE')
        report=matched[0]['actor_reports'][0]
        need({field:report[field] for field in ('path','sha256_hex')}==pins[name+'_terminal']
             and report in phase['actor_reports'] and report in close['terminal_reports']
             and report['terminal_fields_complete'] is True
             and all(report[field]==terminal[field] for field in ('outcome','terminal_error','proof_jobs_started',
                 'network_jobs_started','unfinished_workers','worker_failures')),'S08_NS8_TERMINAL_BUNDLE_JOIN')
    received=[row for row in data['alice_snapshot']['notes'] if row['origin']==NS4_TRANSFER and row['index']==0]
    transfer=[row for row in replay['monetary_records'] if row['transaction']==NS4_TRANSFER]
    need(len(received)==len(transfer)==1 and transfer[0]['nullifiers']==[result['required_input']]
         and transfer[0]['outputs']==[received[0]['commitment']]
         and received[0]['asset']==CEC and received[0]['amount']=='39'
         and received[0]['eligible'] is True and received[0]['spent'] is False and received[0]['locked'] is False,
         'S08_NS8_EXACT_REUSED_ORIGINAL_OUTPUT')
    _NS8_COMPLETED_EVIDENCE[key]=(images,data)
    return data


def freshness_header(header,expected_hash):
    """Only exact decision fields cross the strict JSON evidence boundary."""
    need(type(header) is dict and type(expected_hash) is str and re.fullmatch('[0-9a-f]{64}',expected_hash)
         and expected_hash!='00'*32 and header.get('hash')==expected_hash,'S08_INTAKE_CORE_HEADER_IDENTITY')
    for field,minimum,maximum in (('height',0,0x7fffffff),('time',1,0xffffffff),('mediantime',1,0xffffffff)):
        need(type(header.get(field)) is int and minimum<=header[field]<=maximum,'S08_INTAKE_CORE_HEADER_INTEGER_'+field.upper())
    need(header['mediantime']<=header['time'],'S08_INTAKE_CORE_HEADER_MEDIAN_TIME')
    return dict(schema='cec-swaps-s08-core-freshness-header-v1',hash=expected_hash,
                height=header['height'],time=header['time'],mediantime=header['mediantime'])


def ns8_prior_freshness(authority,setup=None,core=None):
    """Reconcile NS8's consumed/AFTER pair; a successor never erases it."""
    need(authority['task']=='S08-NS8-R1' and authority['authorized_run_ordinal']==20
         and type(authority['additional_freshness_invocations_maximum']) is int
         and authority['additional_freshness_invocations_maximum']==1
         and authority['paired_helper_seconds']==120,'S08_NS8_R1_EXACT_PROPOSED_BOUNDS')
    used_pin=authority['prior_freshness_consumption'];after_pin=authority['prior_freshness_result']
    used=read(_operational_pin(used_pin,ROOT/'s08-intake-core-freshness-r22.used'))
    after=read(_operational_pin(after_pin,ROOT/'s08-intake-core-freshness-r22.json'))
    selected_setup=read(ROOT/'core/setup.json') if setup is None else setup
    before_header=freshness_header(used['before'],used['before']['hash'])
    after_header=freshness_header(after['after'],after['after']['hash'])
    need(used['schema']=='cec-swaps-s08-intake-core-freshness-used-v2'
         and after['schema']=='cec-swaps-s08-intake-core-freshness-v2'
         and used['before']==after['before']==before_header and after['after']==after_header
         and after_header['height']==before_header['height']+6 and before_header['hash']!=after_header['hash']
         and after['consumed_record_sha256']==used_pin['sha256_hex']
         and used['run_ordinal']==after['run_ordinal']==19
         and used['request_sha256']==after['request_sha256']==sha(ROOT/'requests/final-external-bob.json')
         and used['core_context_sha256']==after['core_context_sha256']==base.hashlib.sha256(base.encoded(selected_setup)).hexdigest()
         and used['selected_clock_sha256']==after['selected_clock_sha256']==OPERATIONAL_NS8_R1_PREDECESSOR_SHA
         and used['selection_sha256']==after['selection_sha256']==OPERATIONAL_NS8_R1_SELECTION_SHA
         and used['prior_closeout_sha256']==after['prior_closeout_sha256']==authority['reused_ns7']['closeout']['sha256_hex']
         and used['fixture_blocks']==after['fixture_blocks']==6
         and after['scope']=='ORIGINAL_TRADE_READ_ONLY_ABORT_DEPENDENCY'
         and all(after[name] is False for name in ('transaction_signing','transaction_broadcast','mocktime')),
         'S08_NS8_R1_PRIOR_FRESHNESS_COMPLETE_MATCHING_PAIR')
    closeout=read(_operational_pin(authority['prior_closeout']))
    need(closeout['ordinal']==19 and closeout['attempt_closed'] is True
         and closeout['clock']['sha256_hex']==OPERATIONAL_NS8_R1_PREDECESSOR_SHA
         and closeout['selection']['sha256_hex']==OPERATIONAL_NS8_R1_SELECTION_SHA
         and closeout['freshness']['state']=='CONSUMED_WITH_VALIDATED_AFTER'
         and closeout['freshness']['actual_invocations']==1 and closeout['freshness']['actual_blocks']==6
         and closeout['freshness']['marker']==used_pin and closeout['freshness']['result']==after_pin,
         'S08_NS8_R1_CLOSED_ATTEMPT_AND_FRESHNESS_JOIN')
    if core is not None:
        need(core.rpc('getblockhash',[str(before_header['height'])])==before_header['hash']
             and core.rpc('getblockhash',[str(after_header['height'])])==after_header['hash'],
             'S08_NS8_R1_CURRENT_CORE_PRESERVES_PRIOR_REFRESH')
    return used,after


def obs2_prior_evidence(authority,core=None,deadline_ns=None):
    """Check both closed decisions and the original immutable UNKNOWN bytes."""
    need(authority['task']=='S08-OBS2' and authority['authorized_run_ordinal']==21
         and authority['max_observation_admissions']==1 and authority['max_public_targets']==2
         and authority['additional_freshness_invocations_maximum']==1
         and authority['paired_helper_seconds']==120,'S08_OBS2_EXACT_NONFINANCIAL_BOUNDS')
    predecessor=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_NS8_R1_OWNER),sha256_hex=OPERATIONAL_NS8_R1_OWNER_SHA)))
    old_used,old_after=ns8_prior_freshness(predecessor)
    for field in ('prior_freshness_consumption','prior_freshness_result'):
        need(authority[field]==predecessor[field],'S08_OBS2_PRESERVE_R22')
    used_pin=authority['prior_freshness_r23_consumption'];after_pin=authority['prior_freshness_r23_result']
    used=read(_operational_pin(used_pin,ROOT/'s08-intake-core-freshness-r23.used'))
    after=read(_operational_pin(after_pin,ROOT/'s08-intake-core-freshness-r23.json'))
    before=freshness_header(used['before'],used['before']['hash'])
    latest=freshness_header(after['after'],after['after']['hash'])
    need(used['schema']=='cec-swaps-s08-intake-core-freshness-used-v2'
         and after['schema']=='cec-swaps-s08-intake-core-freshness-v2'
         and used['before']==after['before']==before and latest['height']==before['height']+6
         and latest['hash']!=before['hash'] and after['consumed_record_sha256']==used_pin['sha256_hex']
         and all(used[key]==after[key]==value for key,value in dict(run_ordinal=20,fixture_blocks=6,
             request_sha256=sha(ROOT/'requests/final-external-bob.json'),
             selected_clock_sha256=OPERATIONAL_OBS2_PREDECESSOR_SHA,
             selection_sha256=OPERATIONAL_OBS2_SELECTION_SHA,
             core_context_sha256=base.hashlib.sha256(base.encoded(read(ROOT/'core/setup.json'))).hexdigest(),
             prior_closeout_sha256=predecessor['prior_closeout']['sha256_hex']).items())
         and after['scope']=='ORIGINAL_TRADE_READ_ONLY_ABORT_DEPENDENCY'
         and all(after[key] is False for key in ('transaction_signing','transaction_broadcast','mocktime')),
         'S08_OBS2_PRESERVE_R23_COMPLETE_PAIR')
    identity=original_abort_retained_identity((ROOT/'requests/final-external-bob.retained').read_bytes())
    need(identity==authority['prior_original_abort_identity'],'S08_OBS2_PRESERVE_ORIGINAL_UNKNOWN')
    if core is not None:
        need(type(deadline_ns) is int,'S08_OBS2_CURRENT_CORE_REQUIRES_PARENT')
        for header in (old_used['before'],old_after['after'],before,latest):
            need(time.monotonic_ns()<deadline_ns,'S08_LATE_ABORT_PARENT_EXPIRED')
            need(core.rpc('getblockhash',[str(header['height'])],deadline_ns=deadline_ns)==header['hash'],
                 'S08_OBS2_CURRENT_CORE_PRESERVES_PRIOR_REFRESH')
            need(time.monotonic_ns()<deadline_ns,'S08_LATE_ABORT_PARENT_EXPIRED')
    return identity


def obs2_observation_provenance(value):
    observed=value['abort_observation'];provenance=observed.get('native_observation_provenance')
    need(type(provenance) is dict and provenance.get('kind')=='unselected_public_suffix'
         and provenance.get('selected_into_wallet') is False
         and type(provenance.get('protected_base_height')) is int
         and 0<provenance['protected_base_height']<=observed['native_verified_height']
         and provenance.get('observed_target_height')==observed['native_verified_height']
         and provenance.get('observed_target_consensus_seconds')==observed['native_consensus_time']
         and provenance.get('signed_successor_height')==observed['native_verified_height']+1,
         'S08_OBS2_DISTINCT_AUTHENTICATED_OBSERVATION_BASE_AND_TARGET')
    for field in ('protected_base_state_hash_hex','protected_base_selection_sha256_hex',
                  'protected_base_public_record_sha256_hex','observed_target_block_hash_hex',
                  'observed_target_state_hash_hex','signed_successor_block_hash_hex'):
        need(type(provenance.get(field)) is str and re.fullmatch('[0-9a-f]{64}',provenance[field])
             and provenance[field]!='00'*32,'S08_OBS2_AUTHENTICATED_PROVENANCE_'+field.upper())
    return provenance


def observation_record_name(kind):
    need(OPERATIONAL_RUN_ORDINAL in (21,22,23,24),'S08_OBSERVATION_EXACT_SLOT')
    return f"s08-obs{6 if OPERATIONAL_RUN_ORDINAL==24 else 5 if OPERATIONAL_RUN_ORDINAL==23 else OPERATIONAL_RUN_ORDINAL-19}-{kind}-r{OPERATIONAL_RUN_ORDINAL+3}.json"


def observation_attempt_tag():
    """One location per selected execution, never a search for an unused name."""
    need(OPERATIONAL_RUN_ORDINAL in (21,22,23,24),'S08_OBSERVATION_EXACT_SLOT')
    selected=ROOT/OPERATIONAL_SELECTION
    observation_file_bytes(selected)
    return f'obs{6 if OPERATIONAL_RUN_ORDINAL==24 else 5 if OPERATIONAL_RUN_ORDINAL==23 else OPERATIONAL_RUN_ORDINAL-19}-r{OPERATIONAL_RUN_ORDINAL+3}-{sha(selected)}'


def observation_attempt_root():
    return ROOT/'observation-evidence'/observation_attempt_tag()


def observation_service_view(static_preflight=False):
    if OPERATIONAL_RUN_ORDINAL not in (21,22,23,24):return ROOT/'core/service-view'
    return observation_attempt_root()/('preflight-service-view' if static_preflight else 'service-view')


def observation_result_path():
    return observation_attempt_root()/'final-external-bob.json'


def observation_file_bytes(path,allow_empty=False):
    need(path.is_absolute() and path.resolve()==path,'S08_OBSERVATION_CANONICAL_FILE')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
             and info.st_mode & 0o077==0 and (allow_empty or info.st_size>0)
             and info.st_size<=2*1024*1024,'S08_OBSERVATION_PRIVATE_FILE')
        raw=os.read(fd,info.st_size+1)
        need(len(raw)==info.st_size,'S08_OBSERVATION_COMPLETE_FILE')
        return raw
    finally:os.close(fd)


def observation_directory(path,exclusive=False):
    need(path.is_relative_to(ROOT) and ROOT.resolve()==ROOT,'S08_OBSERVATION_DIRECTORY_SCOPE')
    for parent in reversed(path.parents):
        if parent==ROOT or not parent.is_relative_to(ROOT):continue
        if not os.path.lexists(parent):parent.mkdir(mode=0o700)
        info=parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
             and info.st_mode & 0o777==0o700,'S08_OBSERVATION_PRIVATE_DIRECTORY')
    if exclusive:path.mkdir(mode=0o700)
    elif not os.path.lexists(path):path.mkdir(mode=0o700)
    info=path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
         and info.st_mode & 0o777==0o700,'S08_OBSERVATION_PRIVATE_DIRECTORY')


def observation_capture_root(config):
    captured=observation_attempt_root()/'public-source'
    need(config['run_ordinal']==OPERATIONAL_RUN_ORDINAL
         and config['selection']==dict(path=str(ROOT/OPERATIONAL_SELECTION),sha256_hex=sha(ROOT/OPERATIONAL_SELECTION))
         and config['clock']==dict(path=str(ROOT/OPERATIONAL_CLOCK),sha256_hex=sha(ROOT/OPERATIONAL_CLOCK))
         and config['capture_root']==str(captured),'S08_OBSERVATION_CAPTURE_BINDING')
    return captured


def observation_prior_evidence(authority,core=None,deadline_ns=None):
    if OPERATIONAL_RUN_ORDINAL==24:
        need(authority['task']=='S08-OBS6' and authority['authorized_run_ordinal']==24,'S08_OBS6_EXACT_CLOSED_PREDECESSOR')
        original=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_OBS2_OWNER),sha256_hex=OPERATIONAL_OBS2_OWNER_SHA)))
        identity=obs2_prior_evidence(original,core,deadline_ns)
        need(identity==authority['prior_original_abort_identity']
             and authority['max_observation_admissions']==1 and authority['max_public_targets']==2
             and authority['additional_freshness_invocations_maximum']==1
             and authority['paired_helper_seconds']==120,'S08_OBS6_EXACT_NONFINANCIAL_BOUNDS')
        preserved=read(_operational_pin(authority['predecessor_preservation']))
        need(preserved['installed_ordinal']==23 and preserved['stopped_height']==5968
             and preserved['prospective_r27_conflicts']==[] and preserved['guest_dispatch_exists'] is True
             and preserved['guest_refresh_consumed'] is True,'S08_OBS6_PREDECESSOR_PRESERVATION')
        for key in ('prior_observation_admission','prior_observation_dispatch','prior_scheduler_failure','prior_terminal'):_operational_pin(authority[key])
        used=read(_operational_pin(authority['prior_freshness_r26_consumption']))
        after=read(_operational_pin(authority['prior_freshness_r26_result']))
        need(used['before']['height']==493 and after['after']['height']==499
             and after['consumed_record_sha256']==authority['prior_freshness_r26_consumption']['sha256_hex'],
             'S08_OBS6_PRESERVE_R26_COMPLETE_PAIR')
        if core is not None:
            need(core.rpc('getblockhash',['499'],deadline_ns=deadline_ns)==after['after']['hash'],
                 'S08_OBS6_PRIOR_R26_CANONICAL_ANCESTRY')
        return identity
    if OPERATIONAL_RUN_ORDINAL==23:
        need(authority['task']=='S08-OBS5' and authority['authorized_run_ordinal']==23,'S08_OBS5_EXACT_CLOSED_PREDECESSOR')
        predecessor=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_OBS3_OWNER),sha256_hex=OPERATIONAL_OBS3_OWNER_SHA)))
        # All original request/freshness pins remain owned by the OBS2 chain.
        original=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_OBS2_OWNER),sha256_hex=OPERATIONAL_OBS2_OWNER_SHA)))
        identity=obs2_prior_evidence(original,core,deadline_ns)
        need(identity==authority['prior_original_abort_identity']
             and authority['max_observation_admissions']==1 and authority['max_public_targets']==2
             and authority['additional_freshness_invocations_maximum']==1
             and authority['paired_helper_seconds']==120,'S08_OBS5_EXACT_NONFINANCIAL_BOUNDS')
        preserved=read(_operational_pin(authority['predecessor_preservation']))
        need(preserved['installed_ordinal']==22 and preserved['stopped_height']==5928
             and preserved['prospective_r26_conflicts']==[],'S08_OBS5_PREDECESSOR_PRESERVATION')
        for key in ('prior_observation_admission','prior_observation_dispatch','prior_scheduler_failure','prior_terminal'):_operational_pin(authority[key])
        return identity
    if OPERATIONAL_RUN_ORDINAL==21:return obs2_prior_evidence(authority,core,deadline_ns)
    need(OPERATIONAL_RUN_ORDINAL==22 and authority['task']=='S08-OBS3'
         and authority['authorized_run_ordinal']==22,'S08_OBS3_EXACT_CLOSED_PREDECESSOR')
    predecessor=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_OBS2_OWNER),sha256_hex=OPERATIONAL_OBS2_OWNER_SHA)))
    identity=obs2_prior_evidence(predecessor,core,deadline_ns)
    need(identity==authority['prior_original_abort_identity']
         and authority['max_observation_admissions']==1 and authority['max_public_targets']==2
         and authority['additional_freshness_invocations_maximum']==1
         and authority['paired_helper_seconds']==120,'S08_OBS3_EXACT_NONFINANCIAL_BOUNDS')
    # Pins refer to retained BOTH-view records; host alias absence cannot reopen21.
    preserved=read(_operational_pin(authority['predecessor_preservation']))
    need(preserved['installed_ordinal']==21 and preserved['stopped_height']==5892
         and preserved['guest_dispatch_exists'] is True and preserved['prospective_r25_conflicts']==[],
         'S08_OBS3_PREDECESSOR_PRESERVATION')
    for key in ('prior_observation_admission','prior_observation_dispatch','prior_scheduler_failure','prior_terminal'):
        _operational_pin(authority[key])
    return identity


LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR='prefund-core-executor-correction.json'
LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR_SHA='00da9af6963332ebc32fb41e8343c099dc759de7069a3397e3b776271d460ee3'
LATE_ABORT_APPROVAL_INPUTS=(LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR,*(f'{folder}/approve-{actor}.{suffix}'
    for actor in ('bob','carol') for folder,suffix in (('requests','json'),('requests','retained'),('results','json'))))
LATE_ABORT_IMMUTABLE_INPUTS=('requests/terms.json','trade.json','requests/final-external-bob.json',
    'requests/final-external-bob.retained','core/setup.json','core-preflight-policy.json')


def late_abort_static_inputs(authority=None):
    """The scheduler and non-serving guest share this finite, pinned reader."""
    if authority is None:authority=intake_only_successor_authority(return_record=True)
    pins=authority['late_schedule_inputs']
    need(set(pins)==set(LATE_ABORT_IMMUTABLE_INPUTS),'S08_LATE_ABORT_STATIC_INPUT_SET')
    def pinned(name,pin):
        path=ROOT/name
        need(pin['path']==str(path) and path.resolve()==path,'S08_LATE_ABORT_STATIC_CANONICAL_PATH')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            info=os.fstat(fd)
            need(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
                 and info.st_mode & 0o077==0 and 0<info.st_size<=2*1024*1024,
                 'S08_LATE_ABORT_STATIC_PRIVATE_REGULAR_FILE')
            raw=os.read(fd,info.st_size+1)
            need(len(raw)==info.st_size and base.hashlib.sha256(raw).hexdigest()==pin['sha256_hex'],
                 'S08_LATE_ABORT_STATIC_PIN')
        finally:os.close(fd)
        return raw if name.endswith('.retained') else json.loads(raw)
    values={name:pinned(name,pins[name]) for name in LATE_ABORT_IMMUTABLE_INPUTS}
    anchor=pinned(LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR,dict(path=str(ROOT/LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR),
        sha256_hex=LATE_ABORT_ORIGINAL_APPROVAL_ANCHOR_SHA))
    retained=anchor['context']['retained_files']
    need(anchor['context']['original_approvals_and_signed_clocks_reused'] is True
         and all(pins[name]['sha256_hex']==retained[name] for name in ('requests/terms.json','trade.json')),
         'S08_LATE_ABORT_ORIGINAL_SIGNED_INPUT_PINS')
    for name in LATE_ABORT_APPROVAL_INPUTS[1:]:
        values[name]=pinned(name,dict(path=str(ROOT/name),sha256_hex=retained[name]))
    for actor,owner in (('bob',1),('carol',2)):
        request=values[f'requests/approve-{actor}.json'];result=values[f'results/approve-{actor}.json']
        operation=request['operation']
        # Existing retained approval DATA owns the independently signed agreement.
        need(request['owner']==owner and request['label']==f'approve-{actor}' and operation['op']=='approve'
             and result['request_sha256']==retained[f'requests/approve-{actor}.json']
             and result['response']['status']=='observed' and result['response']['swap']['approved'] is True
             and values[f'requests/approve-{actor}.retained'].decode()==result['local_request_id'],
             'S08_CORE_LAUNCH_BOTH_EXACT_ORIGINAL_APPROVALS')
    timing=values['requests/terms.json']['timing'];setup=values['core/setup.json']
    need(timing==values['trade.json']['terms']['timing'],'S08_NS5_ORIGINAL_SIGNED_TERMS')
    policy=values['core-preflight-policy.json']
    need(set(policy)==set(setup['policy'])|{'escrow'}
         and {key:policy[key] for key in setup['policy']}==setup['policy'] and (policy['maximum_tip_age'],timing['external_clock_lag'],timing['clock_uncertainty'])==(300,300,2),
         'S08_LATE_ABORT_STATIC_SIGNED_POLICY')
    terms=values['trade.json']['terms'];escrow=policy['escrow']
    def destination(key):
        public=bytes.fromhex(key)
        need(len(public)==33 and public[0] in (2,3),'S08_LATE_ABORT_STATIC_COMPRESSED_PUBLIC_KEY')
        return b'\x00\x14'+base.hashlib.new('ripemd160',base.hashlib.sha256(public).digest()).digest()
    need(escrow['hash']==terms['hashlock'] and escrow['expiry']==timing['external_refund']
         and destination(escrow['claim_key'])==bytes(terms['beneficiaries']['external_claim']['bytes'])
         and destination(escrow['refund_key'])==bytes(terms['beneficiaries']['external_refund']['bytes']),
         'S08_LATE_ABORT_STATIC_SIGNED_ESCROW')
    need(type(policy['anchor']['height']) is int and policy['anchor']['height']>0
         and re.fullmatch('[0-9a-f]{64}',policy['anchor']['hash']) is not None,'S08_LATE_ABORT_STATIC_ANCHOR')
    original=original_abort_retained_identity(values['requests/final-external-bob.retained'])
    need(original==authority['prior_original_abort_identity'],'S08_LATE_ABORT_STATIC_ORIGINAL_CLIENT')
    return values


def late_abort_immutable_mounts(mount,authority=None):
    """Exact read-only files, reapplied after each writable root restriction."""
    if OPERATIONAL_RUN_ORDINAL not in (22,23,24):return
    late_abort_static_inputs(authority)
    for name in (*LATE_ABORT_IMMUTABLE_INPUTS,*LATE_ABORT_APPROVAL_INPUTS):mount(ROOT/name)


def core_executor_restrictions():
    # This is the production supervisor -> executor restriction layer.
    args=['/usr/bin/bwrap','--ro-bind','/','/','--unshare-user','--unshare-pid','--as-pid-1','--die-with-parent',
        '--dev','/dev','--proc','/proc','--bind',str(ROOT),str(ROOT),
        '--bind',str(ROOT/'core/data'),str(ROOT/'core/data'),
        '--bind',str(ROOT/'restored'),str(ROOT/'restored'),'--bind',str(ROOT/'s08-import'),str(ROOT/'s08-import'),
        '--tmpfs',str(ROOT/'core/control')]
    late_abort_immutable_mounts(lambda path:args.extend(['--ro-bind',str(path),str(path)]))
    return args


def preflight_late_abort_namespace(roles):
    """No RPC, actor, clock, dispatch or refresh marker is created."""
    need(OPERATIONAL_RUN_ORDINAL in (22,23,24) and not os.path.lexists(ROOT/OPERATIONAL_CLOCK),
         'S08_OBS3_PREFLIGHT_BEFORE_CLOCK')
    args,_=service_mounts(roles,static_preflight=True)
    args += [sys.executable,'-B',str(C/'scripts/swaps-s08.py'),'_late-static-outer']
    completed=subprocess.run(args,env={'PATH':'/usr/bin:/bin','PYTHONDONTWRITEBYTECODE':'1',
        'CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION':str(ROOT/OPERATIONAL_SELECTION),
        'CEC_SWAPS_S08_OPERATIONAL_EXTENSION':str(ROOT/'s08-operational-extension-tail-permit.json')},
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
    need(completed.returncode==0 and completed.stdout.strip()==b'S08_LATE_ABORT_STATIC_INPUTS_PASS',
         'S08_OBS3_RESTRICTED_STATIC_PREFLIGHT: '+completed.stderr.decode(errors='replace')[-2048:])
    return dict(status='PASS',scope='ACTUAL_BOTH_RESTRICTIONS_STATIC_INPUTS_ONLY',rpc=False,wallet_open=False,
        clock_started=False,dispatch=False,refresh_marker_created=False)


def observation_parent_plan(clock,current_height,service_horizon,action_deadline_ns,now_ns=None,unix=None):
    """One nonrenewable parent; nominal height runway never replaces live checks."""
    now_ns=time.monotonic_ns() if now_ns is None else now_ns
    unix=time.time() if unix is None else unix
    need(type(current_height) is int and clock['checkpoint_height']<=current_height<6143,
         'S08_OBS6_CURRENT_NATIVE_HEIGHT')
    # Preserve the full600s reserve, plus the existing120s command/source gap.
    # The same selected parent owns both targets, reply, persistence and collection.
    height_stop=6143-(600+11)//12
    deadline=min(action_deadline_ns-120*10**9,clock['action_deadline_monotonic_ns']-120*10**9,
        clock['started_monotonic_ns']+((6143-clock['checkpoint_height'])*12-600)*10**9,
        now_ns+((6143-current_height)*12-600)*10**9,
        now_ns+int((service_horizon-unix-600)*10**9))
    need(now_ns<deadline and current_height<height_stop,'S08_OBS6_NO_SAFE_OBSERVATION_PARENT')
    return dict(deadline_monotonic_ns=deadline,native_safe_stop_height=height_stop,
        selected_at_monotonic_ns=now_ns,selected_height=current_height,cleanup_reserve_seconds=600,
        service_horizon=service_horizon,nominal_cadence_ms=12000,nominal_runway_not_guarantee=True)


def admit_obs2_original_abort(deadline_ns):
    """One durable command admission, separate from the retained client receipt."""
    need(OPERATIONAL_RUN_ORDINAL in (21,22,23,24),'S08_OBS2_EXACT_ADMISSION_SLOT')
    authority=intake_only_successor_authority(return_record=True)
    identity=observation_prior_evidence(authority)
    if OPERATIONAL_RUN_ORDINAL in (22,23,24):late_abort_static_inputs(authority)
    clock=read(ROOT/OPERATIONAL_CLOCK)
    need(time.monotonic_ns()<deadline_ns<=clock['action_deadline_monotonic_ns'],
         'S08_OBS2_ADMISSION_CURRENT_PARENT')
    record=dict(schema='cec-swaps-s08-obs2-original-abort-admitted-v1',run_ordinal=OPERATIONAL_RUN_ORDINAL,
        goal_sha256=OPERATIONAL_OBS6_GOAL_SHA if OPERATIONAL_RUN_ORDINAL==24 else OPERATIONAL_OBS5_GOAL_SHA if OPERATIONAL_RUN_ORDINAL==23 else OPERATIONAL_OBS3_GOAL_SHA if OPERATIONAL_RUN_ORDINAL==22 else OPERATIONAL_OBS2_GOAL_SHA,
        owner_authority_sha256=OPERATIONAL_OBS6_OWNER_SHA if OPERATIONAL_RUN_ORDINAL==24 else OPERATIONAL_OBS5_OWNER_SHA if OPERATIONAL_RUN_ORDINAL==23 else OPERATIONAL_OBS3_OWNER_SHA if OPERATIONAL_RUN_ORDINAL==22 else OPERATIONAL_OBS2_OWNER_SHA,
        original_client_identity=identity,request_sha256=sha(ROOT/'requests/final-external-bob.json'),
        selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
        deadline_monotonic_ns=deadline_ns,outer_parent_deadline_monotonic_ns=clock['deadline_monotonic_ns'],
        max_observation_admissions=1,max_public_targets=2,financial_effects=False)
    persist_freshness_record(ROOT/observation_record_name('original-abort-admitted'),record)
    return record


def persist_freshness_record(path,value):
    # Exclusive creation, file fsync, directory fsync and byte-for-byte readback.
    # A failed write may leave a marker; uncertainty always consumes that slot.
    raw=base.encoded(value)
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(descriptor,'wb') as output:
            output.write(raw);output.flush();os.fsync(output.fileno())
        directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
        need(path.read_bytes()==raw and read(path)==value,'S08_INTAKE_FRESHNESS_DURABLE_READBACK')
    except BaseException:
        # Retain incomplete bytes and the exact error. Never remove to permit retry.
        raise



def conditional_core_freshness(core,request,used,outcome,binding,deadline_ns,wall_time=None,decision_details=None):
    """One conditional six-block effect; uncertainty permanently consumes it."""
    need(time.monotonic_ns()<deadline_ns,'S08_LATE_ABORT_PARENT_EXPIRED')
    need(not os.path.lexists(used) and not os.path.lexists(outcome),
         'S08_INTAKE_FRESHNESS_ALREADY_CONSUMED_OR_UNCERTAIN')
    def current_parent():need(time.monotonic_ns()<deadline_ns,'S08_LATE_ABORT_PARENT_EXPIRED')
    def rpc(method,args=()):
        current_parent();result=core.rpc(method,args,deadline_ns=deadline_ns);current_parent();return result
    setup=core.validate(deadline_ns=deadline_ns);current_parent();policy=setup['policy']
    request_root=request.parent.parent
    timing=read(request_root/'requests/terms.json')['timing']
    need(timing==read(request_root/'trade.json')['terms']['timing'],'S08_NS5_ORIGINAL_SIGNED_TERMS')
    need(all(type(value) is int and value>=0 for value in
        (policy['maximum_tip_age'],timing['external_clock_lag'],timing['clock_uncertainty'])),
        'S08_INTAKE_FRESHNESS_EXACT_POLICY_BOUNDS')
    before=freshness_header(rpc('getblockheader',[head:=rpc('getbestblockhash'),'true']),head)
    if decision_details is not None:
        decision_details.update(before=before,maximum_tip_age=policy['maximum_tip_age'],
            external_clock_lag=timing['external_clock_lag'],clock_uncertainty=timing['clock_uncertainty'],
            sampled_wall_seconds=int((wall_time or time.time)()))
    def fresh(header):
        now=int((wall_time or time.time)())
        return now-header['time']<=policy['maximum_tip_age'] and now-header['mediantime']<=timing['external_clock_lag']+timing['clock_uncertainty']
    if fresh(before):return False
    binding=dict(binding,request_sha256=sha(request),
        core_context_sha256=base.hashlib.sha256(base.encoded(setup)).hexdigest(),before=before,fixture_blocks=6)
    consume=dict(schema='cec-swaps-s08-intake-core-freshness-used-v2',**binding)
    consumed_started=time.monotonic()
    persist_freshness_record(used,consume)
    if decision_details is not None:decision_details['durable_consumption_seconds']=time.monotonic()-consumed_started
    refresh_started=time.monotonic()
    # The same absolute parent bounds persistence, invocation and AFTER. An
    # expired or uncertain invocation cannot acquire a replacement allowance.
    need(time.monotonic_ns()<deadline_ns,'S08_LATE_ABORT_PARENT_EXPIRED')
    core.refresh(deadline_ns=deadline_ns);current_parent()
    after=freshness_header(rpc('getblockheader',[head:=rpc('getbestblockhash'),'true']),head)
    need(after['height']==before['height']+6 and after['hash']!=before['hash'],
         'S08_NS5_BOUNDED_FRESHNESS_BLOCKS')
    need(rpc('getblockhash',[str(before['height'])])==before['hash'],
         'S08_INTAKE_REFRESH_PRESERVES_ORIGINAL_ANCESTRY')
    need(fresh(after),'S08_INTAKE_REFRESH_FRESH_TIP_AND_MEDIAN_TIME')
    current_parent()
    persist_freshness_record(outcome,dict(schema='cec-swaps-s08-intake-core-freshness-v2',
        scope='ORIGINAL_TRADE_READ_ONLY_ABORT_DEPENDENCY',**binding,after=after,
        consumed_record_sha256=sha(used),transaction_signing=False,transaction_broadcast=False,mocktime=False))
    need(time.monotonic_ns()<deadline_ns,'S08_LATE_ABORT_PARENT_EXPIRED')
    if decision_details is not None:
        decision_details.update(after=after,refresh_and_after_seconds=time.monotonic()-refresh_started)
    return True


def obs2_history_source(config_path):
    """One read-only checkpoint bridge at the enrolled original source address."""
    import http.client
    import http.server
    checkpoints=module('s08_obs2_source_checkpoints',C/'scripts/cec_checkpoints.py')
    need(OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and config_path==ROOT/observation_record_name('public-source'),
         'S08_OBS2_PUBLIC_SOURCE_EXACT_SELECTION')
    config=read(config_path)
    need(config['schema']=='cec-swaps-s08-obs2-public-source-v1'
         and config['source_address']=='127.0.0.1:19457','S08_OBS2_PUBLIC_SOURCE_ADDRESS')
    def current():
        need(time.monotonic_ns()<config['deadline_monotonic_ns'],'S08_OBS2_PUBLIC_SOURCE_PARENT_EXPIRED')
        for key in ('clock','selection','history_trust','native_config'):_operational_pin(config[key])
        clock=read(Path(config['clock']['path']))
        need(clock['schema']==operational_clock_schema() and clock['run_ordinal']==OPERATIONAL_RUN_ORDINAL
             and clock['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
             and clock['selection_sha256']==config['selection']['sha256_hex']
             and config['deadline_monotonic_ns']<=clock['action_deadline_monotonic_ns'],
             'S08_OBS2_PUBLIC_SOURCE_CURRENT_CLOCK')
        trust=read(Path(config['history_trust']['path']))
        need(trust['history']['source']['address']==config['source_address'],
             'S08_OBS2_PUBLIC_SOURCE_ORIGINAL_ADDRESS')
        native_config=read(Path(config['native_config']['path']))
        need(native_config['api_address']==config['native_address'] and 'private_api_unix' not in native_config,
             'S08_OBS2_PUBLIC_SOURCE_NATIVE_ADDRESS')
        return min(30,(config['deadline_monotonic_ns']-time.monotonic_ns())/10**9)
    host,port=config['native_address'].rsplit(':',1)
    need(host=='127.0.0.1' and 0<int(port)<65536,'S08_OBS2_PUBLIC_SOURCE_LOOPBACK_NATIVE')
    current();sequence=0
    captured=observation_capture_root(config)
    observation_directory(captured,exclusive=True)
    persist_freshness_record(captured/'source.json',dict(config_path=str(config_path),
        config_sha256=sha(config_path),attempt=observation_attempt_tag(),config=config))
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version='HTTP/1.0'
        def log_message(self,*arguments):pass
        def do_POST(self):
            nonlocal sequence
            connection=None
            sequence+=1;stem=f'{sequence:05}';raw=b'';started=time.monotonic()
            try:
                self.connection.settimeout(current())
                need(self.path=='/v0' and self.headers.get('Transfer-Encoding') is None
                     and self.headers.get('Content-Type')=='application/json','S08_OBS2_PUBLIC_SOURCE_REQUEST')
                length=int(self.headers.get('Content-Length','0'))
                need(0<length<=4096,'S08_OBS2_PUBLIC_SOURCE_REQUEST_BOUND')
                request_started_monotonic_ns=time.monotonic_ns()
                raw=self.rfile.read(length);request=json.loads(raw)
                checkpoint=(type(request) is dict and set(request)=={'operation','from_height','limit'}
                     and request['operation']=='stream_checkpoints' and type(request['limit']) is int and request['limit']==1
                     and type(request['from_height']) is int and 1<=request['from_height']<=6144)
                validators=(type(request) is dict and set(request)=={'operation','height'}
                     and request['operation']=='get_native_validators'
                     and type(request['height']) is int and 1<=request['height']<=6144)
                need(checkpoint or validators,'S08_OBS2_PUBLIC_SOURCE_READ_ONLY_CHECKPOINT')
                admission=read(ROOT/observation_record_name('original-abort-admitted'))
                need(admission['deadline_monotonic_ns']==config['deadline_monotonic_ns']
                     and admission['selection_sha256']==config['selection']['sha256_hex']
                     and admission['clock_sha256']==config['clock']['sha256_hex']
                     and admission['run_ordinal']==OPERATIONAL_RUN_ORDINAL,
                     'S08_OBS2_PUBLIC_SOURCE_CURRENT_COMMAND_PARENT')
                started=time.monotonic()
                connection=http.client.HTTPConnection(host,int(port),timeout=current())
                connection.request('POST','/v0',body=raw,
                    headers={'Content-Type':'application/json','Connection':'close'})
                response=connection.getresponse();current()
                need(response.status==200,'S08_OBS2_PUBLIC_SOURCE_UPSTREAM_STATUS')
                maximum=64*1024*1024 if checkpoint else 65536
                payload=response.read(maximum+1);current()
                need(len(payload)<=maximum,'S08_OBS2_PUBLIC_SOURCE_RESPONSE_BOUND')
                # Reuse the maintained binary frame/shape parser. Consensus,
                # signatures and context still belong to the native observer.
                if checkpoint:
                    checkpoints.decode(payload,request,response.headers)
                    media_type=checkpoints.MEDIA_TYPE
                else:
                    need(response.headers.get_all('Content-Type')==['application/json'],
                         'S08_OBS2_PUBLIC_SOURCE_VALIDATORS_MEDIA_TYPE')
                    value=json.loads(payload)
                    need(type(value) is dict and type(value.get('ok')) is bool,
                         'S08_OBS2_PUBLIC_SOURCE_VALIDATORS_ENVELOPE')
                    media_type='application/json'
                exact(captured/(stem+'.bin'),payload)
                persist_freshness_record(captured/(stem+'.json'),dict(request=request,sequence=sequence,
                    method='POST',path=self.path,request_body_b64=base64.b64encode(raw).decode(),
                    request_sha256_hex=base.hashlib.sha256(raw).hexdigest(),source_sha256=sha(captured/'source.json'),
                    response_sha256_hex=base.hashlib.sha256(payload).hexdigest(),response_bytes=len(payload),
                    elapsed_seconds=time.monotonic()-started,deadline_monotonic_ns=config['deadline_monotonic_ns'],
                    request_started_monotonic_ns=request_started_monotonic_ns,
                    response_captured_monotonic_ns=time.monotonic_ns(),
                    native_address=config['native_address'],native_config_sha256=config['native_config']['sha256_hex']))
                current()
                self.send_response(200);self.send_header('Content-Type',media_type)
                self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
            except Exception as error:
                # Retain the first source error even when evidence persistence fails.
                failure=dict(error_type=type(error).__name__,code=str(error)[:512],sequence=sequence,
                    method='POST',path=self.path,request_body_b64=base64.b64encode(raw).decode(),
                    deadline_monotonic_ns=config['deadline_monotonic_ns'])
                try:persist_freshness_record(captured/('failure-'+stem+'.json'),failure)
                except Exception as collection_error:
                    print(json.dumps(dict(primary=failure,collection_error=str(collection_error))),file=sys.stderr,flush=True)
                self.send_error(400,'READ_ONLY_CHECKPOINT_REFUSED')
            finally:
                if connection is not None:connection.close()
                self.close_connection=True
    with http.server.HTTPServer(('127.0.0.1',19457),Handler) as server:
        server.timeout=.25
        while time.monotonic_ns()<config['deadline_monotonic_ns']:server.handle_request()


def late_abort_schedule_scope(selection,env):
    """Only the separately admitted OBS2 command can create this scheduling lane."""
    if selection.get('operational_run_ordinal') not in (21,22,23,24):return None
    need(OPERATIONAL_RUN_ORDINAL==selection['operational_run_ordinal'],'S08_OBS2_SELECTED_EXECUTOR_SLOT')
    require_service_selection(selection)
    require_intake_only_phase(env['CEC_SWAPS_S08_PHASE'],env)
    need(env['CEC_SWAPS_S08_PHASE']=='command' and not any(key.startswith('CEC_NAM_NATIVE_READY_') for key in env),
         'S08_LATE_ABORT_NO_FINANCIAL_READY')
    request=ROOT/'requests/final-external-bob.json'
    need(env.get('CEC_SWAPS_S08_REQUEST')==str(request),'S08_LATE_ABORT_EXACT_REQUEST_PATH')
    need(read(request)==dict(schema='cec-swaps-s08-command-v1',label='final-external-bob',owner=1,
        operation=dict(op='external',trade_id_hex=C1_TRADE,operation=dict(operation='abort')),drop_native_ack=False),
        'S08_LATE_ABORT_EXACT_REQUEST')
    original=original_abort_retained_identity((ROOT/'requests/final-external-bob.retained').read_bytes())
    need(original['local_request_id']=='f53c14a9e64e914d6361022d6bb7768a','S08_LATE_ABORT_ORIGINAL_LOCAL_REQUEST')
    prior={f'r{revision}_{suffix}':sha(ROOT/f's08-intake-core-freshness-r{revision}.{suffix}')
           for revision in (22,23) for suffix in ('used','json')}
    if OPERATIONAL_RUN_ORDINAL==24:
        authority=intake_only_successor_authority(return_record=True)
        prior.update({f'r26_{suffix}':sha(_operational_pin(authority[key])) for suffix,key in
            (('used','prior_freshness_r26_consumption'),('json','prior_freshness_r26_result'))})
    admitted=read(ROOT/observation_record_name('original-abort-admitted'))
    need(admitted['original_client_identity']==original and admitted['max_public_targets']==2
         and admitted['clock_sha256']==sha(ROOT/OPERATIONAL_CLOCK)
         and admitted['selection_sha256']==sha(ROOT/OPERATIONAL_SELECTION),
         'S08_OBS2_EXACT_DURABLE_ADMISSION')
    parent=int(env['CEC_NAM_PHASE_DEADLINE_NS'])
    need(admitted['deadline_monotonic_ns']==parent,'S08_OBS2_UNCHANGED_COMMAND_PARENT')
    need(time.monotonic_ns()<parent<=selection['deadline_monotonic_ns'],'S08_LATE_ABORT_PARENT_EXPIRED')
    return dict(schema='cec-swaps-s08-late-abort-schedule-v1',owner=1,trade_id_hex=C1_TRADE,
        request_path=str(request),request_sha256=sha(request),run_ordinal=OPERATIONAL_RUN_ORDINAL,
        selected_clock_path=str(ROOT/OPERATIONAL_CLOCK),selected_clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
        selection_path=str(ROOT/OPERATIONAL_SELECTION),selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),
        service_identity_sha256=base.hashlib.sha256(base.encoded(selection)).hexdigest(),
        original_client_identity=original,prior_freshness_sha256=prior,deadline_monotonic_ns=parent,
        executor_incarnation=dict(pid=os.getpid(),start_ticks=Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]))


def late_abort_output_preflight(*paths):
    need(all(path.parent==ROOT and not os.path.lexists(path) for path in paths),
         'S08_LATE_ABORT_OUTPUT_ALREADY_PRESENT')
    need(not os.path.lexists(ROOT/'results/final-external-bob.json'),'S08_LATE_ABORT_RESULT_ALREADY_PRESENT')
    for directory in (ROOT,ROOT/'results'):
        parent=directory.stat()
        need(directory.resolve()==directory and stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.getuid()
             and parent.st_mode & stat.S_IWUSR,'S08_LATE_ABORT_OUTPUT_NOT_WRITABLE')
        probe=directory/('.late-abort-output-check-'+os.urandom(8).hex())
        try:persist_freshness_record(probe,dict(scope='OUTPUT_READBACK_ONLY',financial_effects=False))
        finally:
            if probe.exists():probe.unlink()


def receive_late_abort_schedule(channel,scope,core,handled):
    """A single fixed nonfinancial trigger; there is no pathname or operation input."""
    need(not handled[0],'S08_LATE_ABORT_DUPLICATE_TRIGGER')
    deadline=scope['deadline_monotonic_ns']
    need(time.monotonic_ns()<deadline,'S08_LATE_ABORT_PARENT_EXPIRED')
    channel.settimeout(max(.001,(deadline-time.monotonic_ns())/10**9))
    expected=b'A'+base.hashlib.sha256(base.encoded(scope)).digest()
    pending=bytearray()
    while len(pending)<len(expected):
        part=channel.recv(len(expected)-len(pending))
        if not part and not pending:return False # Native refusal can finish before the first BTC read.
        need(part,'S08_LATE_ABORT_TRIGGER_EOF');pending.extend(part)
        need(expected.startswith(pending),'S08_LATE_ABORT_WRONG_SCOPE')
    handled[0]=True # Even a fresh decision or failed effect cannot trigger again.
    if scope['run_ordinal'] in (22,23,24):late_abort_static_inputs()
    used=Path(scope['request_path']).parent.parent/f"s08-intake-core-freshness-r{scope['run_ordinal']+3}.used"
    if scope['run_ordinal'] in (21,22,23,24):
        observation_prior_evidence(intake_only_successor_authority(return_record=True),core=core,deadline_ns=deadline)
        need(time.monotonic_ns()<deadline,'S08_LATE_ABORT_PARENT_EXPIRED')
    if scope['run_ordinal'] in (22,23,24):
        late_abort_output_preflight(used,used.with_suffix('.json'),used.with_name(observation_record_name('late-decision')))
    decision_started=time.monotonic();decision_details={}
    refreshed=conditional_core_freshness(core,Path(scope['request_path']),used,used.with_suffix('.json'),
        dict(run_ordinal=scope['run_ordinal'],selected_clock_sha256=scope['selected_clock_sha256'],
             selection_sha256=scope['selection_sha256'],late_schedule_scope_sha256=expected[1:].hex(),
             late_schedule_scope=scope),deadline,
        getattr(core,'fixture_wall_time',None),decision_details)
    need(time.monotonic_ns()<deadline,'S08_LATE_ABORT_PARENT_EXPIRED')
    if scope['run_ordinal'] in (21,22,23,24):
        decision=used.with_name(observation_record_name('late-decision'))
        persist_freshness_record(decision,dict(schema='cec-swaps-s08-obs2-late-decision-v1',
            late_schedule_scope_sha256=expected[1:].hex(),refresh_required=refreshed,
            freshness_consumption_sha256=sha(used) if refreshed else None,
            freshness_result_sha256=sha(used.with_suffix('.json')) if refreshed else None,
            deadline_monotonic_ns=deadline,monotonic_ns=time.monotonic_ns(),
            decision_seconds=time.monotonic()-decision_started,**decision_details,financial_effects=False))
    channel.sendall(b'A'+expected[1:])
    return True

def ns4_prestart_artifact_correction(require_unstarted=False):
    """One rejected pre-clock r18 packet has one exact replacement, no new time."""
    need(OPERATIONAL_RUN_ORDINAL==15,'S08_NS4_PRESTART_EXACT_SLOT')
    value=read(_operational_pin(dict(path=str(ROOT/OPERATIONAL_NS4_PRESTART_CORRECTION),
        sha256_hex=OPERATIONAL_NS4_PRESTART_CORRECTION_SHA)))
    need(value['schema']=='cec-swaps-s08-ns4-prestart-artifact-correction-v1'
         and value['task']=='S08-NS4' and value['root']==str(ROOT)
         and value['goal_sha256']==OPERATIONAL_NS4_GOAL_SHA
         and value['financial_master_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
         and value['clock']==str(ROOT/'s08-operational-extension-started-r18.json')
         and value['clock_started'] is False and value['retained_services_started'] is False
         and value['no_additional_time'] is True and value['no_additional_reconstruction'] is True
         and value['no_additional_financial_permissions'] is True
         and value['preserve_all_prior_records'] is True
         and value['failure_stage']=='IMMUTABLE_REPLAY_PIN_SIZE_BEFORE_CLOCK'
         and value['corrected_selection']==str(ROOT/OPERATIONAL_SELECTION)
         and value['corrected_roles']==str(ROOT/OPERATIONAL_ROLES)
         and value['corrected_reader_adoption']==str(ROOT/OPERATIONAL_READER_ADOPTION)
         and value['corrected_stopped']==str(ROOT/OPERATIONAL_STOPPED),'S08_NS4_EXACT_PRESTART_CORRECTION')
    for key,name in (('failed_selection','s08-operational-extension-selection-r18.json'),
                     ('failed_roles','s08-operational-extension-roles-r18.json'),
                     ('failed_reader_adoption','s08-operational-extension-reader-adoption-r18.json'),
                     ('failed_stopped','s08-operational-extension-stopped-state-r18.json'),
                     ('prospective_authority',OPERATIONAL_NS4_OWNER),
                     ('original_financial_master',OPERATIONAL_TRANSFER_MASTER)):
        _operational_pin(value[key],ROOT/name)
    for key in ('failed_stderr','original_preflight'):_operational_pin(value[key])
    need(value['prospective_authority']['sha256_hex']==OPERATIONAL_NS4_OWNER_SHA
         and value['original_financial_master']['sha256_hex']==OPERATIONAL_TRANSFER_MASTER_SHA,
         'S08_NS4_PRESTART_UNCHANGED_AUTHORITY')
    if require_unstarted:
        need(not os.path.lexists(ROOT/OPERATIONAL_CLOCK),'S08_NS4_PRESTART_CLOCK_NOT_STARTED')
    return value


def intake_only_successor_authority(return_record=False):
    ns5=OPERATIONAL_RUN_ORDINAL==16;ns6=OPERATIONAL_RUN_ORDINAL==17;ns7=OPERATIONAL_RUN_ORDINAL==18;ns8=OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24);r1=OPERATIONAL_RUN_ORDINAL==20;obs2=OPERATIONAL_RUN_ORDINAL in (21,22,23,24);obs3=OPERATIONAL_RUN_ORDINAL in (22,23,24);obs5=OPERATIONAL_RUN_ORDINAL in (23,24);obs6=OPERATIONAL_RUN_ORDINAL==24
    owner,owner_sha,goal_sha,predecessor,selection_sha,cleanup_file,cleanup_sha=(
        (OPERATIONAL_OBS6_OWNER,OPERATIONAL_OBS6_OWNER_SHA,OPERATIONAL_OBS6_GOAL_SHA,OPERATIONAL_OBS6_PREDECESSOR_SHA,OPERATIONAL_OBS6_SELECTION_SHA,OPERATIONAL_OBS6_CLEANUP,OPERATIONAL_OBS6_CLEANUP_SHA) if obs6 else
        (OPERATIONAL_OBS5_OWNER,OPERATIONAL_OBS5_OWNER_SHA,OPERATIONAL_OBS5_GOAL_SHA,OPERATIONAL_OBS5_PREDECESSOR_SHA,OPERATIONAL_OBS5_SELECTION_SHA,OPERATIONAL_OBS5_CLEANUP,OPERATIONAL_OBS5_CLEANUP_SHA) if obs5 else
        (OPERATIONAL_OBS3_OWNER,OPERATIONAL_OBS3_OWNER_SHA,OPERATIONAL_OBS3_GOAL_SHA,OPERATIONAL_OBS3_PREDECESSOR_SHA,OPERATIONAL_OBS3_SELECTION_SHA,OPERATIONAL_OBS3_CLEANUP,OPERATIONAL_OBS3_CLEANUP_SHA) if obs3 else
        (OPERATIONAL_OBS2_OWNER,OPERATIONAL_OBS2_OWNER_SHA,OPERATIONAL_OBS2_GOAL_SHA,OPERATIONAL_OBS2_PREDECESSOR_SHA,OPERATIONAL_OBS2_SELECTION_SHA,OPERATIONAL_OBS2_CLEANUP,OPERATIONAL_OBS2_CLEANUP_SHA) if obs2 else
        (OPERATIONAL_NS8_R1_OWNER,OPERATIONAL_NS8_R1_OWNER_SHA,OPERATIONAL_NS8_GOAL_SHA,OPERATIONAL_NS8_R1_PREDECESSOR_SHA,OPERATIONAL_NS8_R1_SELECTION_SHA,OPERATIONAL_NS8_R1_CLEANUP,OPERATIONAL_NS8_R1_CLEANUP_SHA) if r1 else
        (OPERATIONAL_NS8_OWNER,OPERATIONAL_NS8_OWNER_SHA,OPERATIONAL_NS8_GOAL_SHA,OPERATIONAL_NS8_PREDECESSOR_SHA,OPERATIONAL_NS8_SELECTION_SHA,OPERATIONAL_NS8_CLEANUP,OPERATIONAL_NS8_CLEANUP_SHA) if ns8 else
        (OPERATIONAL_NS7_OWNER,OPERATIONAL_NS7_OWNER_SHA,OPERATIONAL_NS7_GOAL_SHA,OPERATIONAL_NS7_PREDECESSOR_SHA,OPERATIONAL_NS7_SELECTION_SHA,OPERATIONAL_NS7_CLEANUP,OPERATIONAL_NS7_CLEANUP_SHA) if ns7 else
        (OPERATIONAL_NS6_OWNER,OPERATIONAL_NS6_OWNER_SHA,OPERATIONAL_NS6_GOAL_SHA,OPERATIONAL_NS6_PREDECESSOR_SHA,OPERATIONAL_NS6_SELECTION_SHA,OPERATIONAL_NS6_CLEANUP,OPERATIONAL_NS6_CLEANUP_SHA) if ns6 else
        (OPERATIONAL_NS5_OWNER,OPERATIONAL_NS5_OWNER_SHA,OPERATIONAL_NS5_GOAL_SHA,OPERATIONAL_NS5_PREDECESSOR_SHA,OPERATIONAL_NS5_SELECTION_SHA,OPERATIONAL_NS5_CLEANUP,OPERATIONAL_NS5_CLEANUP_SHA) if ns5 else
        (OPERATIONAL_NS4_OWNER,OPERATIONAL_NS4_OWNER_SHA,OPERATIONAL_NS4_GOAL_SHA,OPERATIONAL_NS4_PREDECESSOR_SHA,OPERATIONAL_NS4_SELECTION_SHA,OPERATIONAL_NS4_CLEANUP,OPERATIONAL_NS4_CLEANUP_SHA))
    need(OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24) and OPERATIONAL_TAIL_ONLY,'S08_NS4_CLOSED_INTAKE_ONLY_SLOT')
    if not (ns5 or ns6 or ns7 or ns8):ns4_prestart_artifact_correction()
    value=read(_operational_pin(dict(path=str(ROOT/owner),sha256_hex=owner_sha)))
    need(value['schema']=='cec-swaps-s08-intake-only-time-artifact-successor-v1'
         and value['root']==str(ROOT) and value['task']==('S08-OBS6' if obs6 else 'S08-OBS5' if obs5 else 'S08-OBS3' if obs3 else 'S08-OBS2' if obs2 else 'S08-NS8-R1' if r1 else 'S08-NS8' if ns8 else 'S08-NS7' if ns7 else 'S08-NS6' if ns6 else 'S08-NS5' if ns5 else 'S08-NS4')
         and value['authorized_run_ordinal']==OPERATIONAL_RUN_ORDINAL and value['maximum_runs']==1
         and (value['budget_seconds'],value['action_seconds'],value['cleanup_reserve_seconds'])==(7200,6600,600)
         and value['new_financial_permissions']==value['new_reconstruction_attempts']==value['new_monetary_proof_jobs']==0
         and value['goal_sha256']==goal_sha
         and value['confirmed_transfer_sha256']==NS4_TRANSFER
         and value['predecessor_clock_sha256']==predecessor
         and value['checkpoint']==operational_checkpoint()
         and value['financial_master_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
         and value['original_owner_command']==NS4_COMMAND and value['original_native_command']==NS4_NATIVE_COMMAND
         and value['original_preparation_sha256']==NS4_PREPARATION
         and (value['maximum_handovers'],value['maximum_native_height'],value['maximum_monitor_height'])==(14,6144,6143),
         'S08_NS4_PROSPECTIVE_INTAKE_ONLY_AUTHORITY')
    fixed={'failed_clock':('s08-operational-extension-started-r26.json' if obs6 else 's08-operational-extension-started-r25.json' if obs5 else 's08-operational-extension-started-r24.json' if obs3 else 's08-operational-extension-started-r23.json' if obs2 else 's08-operational-extension-started-r22.json' if r1 else 's08-operational-extension-started-r21.json' if ns8 else 's08-operational-extension-started-r20.json' if ns7 else 's08-operational-extension-started-r19.json' if ns6 else 's08-operational-extension-started-r18.json' if ns5 else 's08-operational-extension-started-r17.json',predecessor),
        'failed_selection':('s08-operational-extension-selection-r26-checked.json' if obs6 else 's08-operational-extension-selection-r25-checked.json' if obs5 else 's08-operational-extension-selection-r24-checked.json' if obs3 else 's08-operational-extension-selection-r23-checked.json' if obs2 else 's08-operational-extension-selection-r22-checked.json' if r1 else 's08-operational-extension-selection-r21-checked.json' if ns8 else 's08-operational-extension-selection-r20-checked.json' if ns7 else 's08-operational-extension-selection-r19-checked.json' if ns6 else 's08-operational-extension-selection-r18-checked.json' if ns5 else 's08-operational-extension-selection-r17-ready.json',selection_sha),
        'failed_cleanup':(cleanup_file,cleanup_sha),
        'original_amendment':(OPERATIONAL_TRANSFER_MASTER,OPERATIONAL_TRANSFER_MASTER_SHA),
        'original_preparation':('s08-original-transfer-preparation-r14.json',OPERATIONAL_TRANSFER_PREPARATION_SHA)}
    for key,(name,digest) in fixed.items():
        need(value[key]==dict(path=str(ROOT/name),sha256_hex=digest),'S08_NS4_FIXED_HISTORY')
        _operational_pin(value[key],ROOT/name)
    for key in ('failed_performance','prior_closeout'):_operational_pin(value[key])
    previous=read(ROOT/('s08-operational-extension-started-r26.json' if obs6 else 's08-operational-extension-started-r25.json' if obs5 else 's08-operational-extension-started-r24.json' if obs3 else 's08-operational-extension-started-r23.json' if obs2 else 's08-operational-extension-started-r22.json' if r1 else 's08-operational-extension-started-r21.json' if ns8 else 's08-operational-extension-started-r20.json' if ns7 else 's08-operational-extension-started-r19.json' if ns6 else 's08-operational-extension-started-r18.json' if ns5 else 's08-operational-extension-started-r17.json'))
    cleanup=read(ROOT/cleanup_file)
    need(previous['run_ordinal']==OPERATIONAL_RUN_ORDINAL-1 and previous['selection_sha256']==selection_sha
         and previous['master_authorization_sha256']==OPERATIONAL_TRANSFER_MASTER_SHA
         and read(ROOT/OPERATIONAL_STOPPED)['installed_clock_sha256']==predecessor
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0,
         'S08_NS4_ACTUAL_INSTALLED_PREDECESSOR')
    forecast=value['remaining_intake_forecast']
    stages=('startup_seconds','bob_open_seconds','command_overhead_seconds','target1_seconds','target2_seconds','accounting_seconds','shutdown_seconds') if obs5 else ('startup_seconds','command_overhead_seconds','bob_open_seconds','target1_seconds','target2_seconds','accounting_seconds','final_joins_seconds','shutdown_seconds') if obs3 else ('startup_seconds','bob_open_seconds','target1_seconds','target2_seconds','accounting_seconds','final_joins_seconds','shutdown_seconds') if obs2 else ('startup_seconds','accounting_seconds','corpus_export_seconds','shutdown_seconds') if ns8 else ('startup_seconds','alice_intake_reopen_seconds','carol_observation_seconds','accounting_seconds','corpus_export_seconds','shutdown_seconds')
    need(set(forecast)==set(stages)|{'total_seconds','basis'}
         and all(type(forecast[key]) is int and forecast[key]>0 for key in stages)
         and type(forecast['total_seconds']) is int and sum(forecast[key] for key in stages)==forecast['total_seconds']<=6600
         and isinstance(forecast['basis'],str) and forecast['basis'].strip(),'S08_NS4_REMAINING_INTAKE_FORECAST')
    if obs5 and not obs6:
        need(tuple(forecast[key] for key in stages)==(675,150,180,360,360,360,60)
             and forecast['total_seconds']==2145 and value['native_action_seconds']==1785
             and value['early_native_stop'] is True and value['native_planning_seconds']==2385
             and value['wall_planning_seconds']==2745 and value['post_stop_native_actions']==0,'S08_OBS5_UNCHANGED_TWO_HORIZONS')
    if obs6:
        need(tuple(forecast[key] for key in stages)==(675,150,180,180,180,360,60)
             and forecast['total_seconds']==1785 and value['native_action_seconds']==1425
             and value['early_native_stop'] is True and value['native_planning_seconds']==2025
             and value['wall_planning_seconds']==2385 and value['post_stop_native_actions']==0,
             'S08_OBS6_AUTHORIZED_MEASURED_FORECAST')
    if ns5 or ns6 or ns7 or ns8:
        need(value['corrected_provider_sha256']==NS5_PROVIDER_SHA and value['reconstruction']=='CONSUMED',
             'S08_NS5_CORRECTED_PROVIDER_AND_CONSUMED_QUOTA')
        _operational_pin(value['provider_diagnosis']);_operational_pin(value['stopped_checkpoint'])
    if ns6 or ns7 or ns8:
        _operational_pin(value['receiving_diagnosis'])
        need(value['receiving_correction_commit']=='1c3a40253b2ac59eeaf3d9a570a934e2c05beb1c',
             'S08_NS6_SELECTED_RECEIVING_COMPOSITION')
        need(value['checkpoint']==(OPERATIONAL_OBS6_CHECKPOINT if obs6 else OPERATIONAL_OBS5_CHECKPOINT if obs5 else OPERATIONAL_OBS3_CHECKPOINT if obs3 else OPERATIONAL_OBS2_CHECKPOINT if obs2 else OPERATIONAL_NS8_R1_CHECKPOINT if r1 else OPERATIONAL_NS8_CHECKPOINT if ns8 else OPERATIONAL_NS7_CHECKPOINT if ns7 else OPERATIONAL_NS6_CHECKPOINT)
             and (obs2 or (tuple(forecast[key] for key in stages)==((770,600,300,60) if ns8 else (770,1800,1500,600,300,60))
             and forecast['total_seconds']==(1730 if ns8 else 5030))),'S08_NS6_UNDISCOUNTED_INTAKE_FORECAST')
    if ns7 or ns8:
        _operational_pin(value['transport_diagnosis'])
        need(value['transport_correction_commit']=='3c4edc88246feef85877c7ec93c14b5fd1695ad5'
             and value['transport_source_sha256']==NS7_TRANSPORT_SHA
             and sha(C/'crates/cec-abci/src/pndr_transport.rs')==NS7_TRANSPORT_SHA,
             'S08_NS7_SELECTED_CORRECTED_TRANSPORT')
    ns4_original_outcome(value)
    if ns8:
        need(value.get("external_only") is True,"S08_NS8_EXTERNAL_ONLY_AUTHORITY")
        ns8_completed_owner_evidence(value)
        if obs2:
            observation_prior_evidence(value)
        if r1 or obs2:
            if r1:ns8_prior_freshness(value)
            pointer=ROOT/'requests/final-external-bob.retained'
            need(pointer.is_file() and not pointer.is_symlink(),'S08_NS8_R1_ORIGINAL_ABORT_POINTER_REQUIRED')
            identity=original_abort_retained_identity(pointer.read_bytes())
            need(identity['local_request_id']==value['original_abort_local_request_id']
                 and identity['request_sha256_hex']==value['original_abort_typed_request_sha256'],
                 'S08_NS8_R1_EXACT_ORIGINAL_ABORT_IDENTITY')
    return value if return_record else owner_sha


def require_intake_only_phase(name,env,native_ready=None):
    """The closed controller/broker/guest route has no financial queue."""
    if OPERATIONAL_RUN_ORDINAL not in (15,16,17,18,19,20,21,22,23,24):return
    need(native_ready is None,'S08_NS4_NO_MONETARY_RELEASE')
    if name=='validate-profile':return
    if name=='snapshot':
        need(OPERATIONAL_RUN_ORDINAL not in (19,20,21,22,23,24),'S08_NS8_COMPLETED_RECEIVING_DISPATCH_FORBIDDEN')
        need((env.get('CEC_SWAPS_S08_OWNER'),env.get('CEC_SWAPS_S08_LABEL')) in
             (('0','native-onward-received'),('2','final-carol')),'S08_NS4_MISSING_RECIPIENT_OBSERVATIONS_ONLY')
        return
    need(name=='command','S08_NS4_OUTGOING_PHASE_FORBIDDEN')
    path=Path(env['CEC_SWAPS_S08_REQUEST'])
    need(path==ROOT/'requests/final-external-bob.json' and not path.is_symlink(), 'S08_NS4_FIXED_OBSERVATION_REQUEST')
    request=read(path)
    need(request['schema']=='cec-swaps-s08-command-v1' and request['label']=='final-external-bob'
         and request['owner']==1 and request['operation']==dict(op='external',trade_id_hex=C1_TRADE,operation=dict(operation='abort')),
         'S08_NS4_READ_ONLY_EXTERNAL_OBSERVATION')


def operational_time_owner():
    if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24):return intake_only_successor_authority()
    if OPERATIONAL_RUN_ORDINAL==14:return original_transfer_ns3_authority()
    if OPERATIONAL_RUN_ORDINAL==13:return original_transfer_ns2_authority()
    if OPERATIONAL_RUN_ORDINAL==12:return original_transfer_successor_authority()
    if OPERATIONAL_RUN_ORDINAL==11:
        path=_operational_pin(dict(path=str(ROOT/OPERATIONAL_TRANSFER_MASTER),sha256_hex=OPERATIONAL_TRANSFER_MASTER_SHA))
        decision=read(path)
        need(decision['schema']=='cec-swaps-s08-original-transfer-owner-amendment-v1'
             and decision['root']==str(ROOT) and decision['authorized_run_ordinal']==11
             and decision['maximum_new_operational_slots']==decision['maximum_reconstructions']==1
             and (decision['total_seconds'],decision['action_seconds'],decision['cleanup_seconds'])==(7200,6600,600)
             and (decision['maximum_handovers'],decision['maximum_native_height'],decision['maximum_monitor_height'])==(14,6144,6143)
             and decision['no_automatic_reissue'] is True,'S08_TRANSFER_EXACT_OWNER_AMENDMENT')
        need(sha(ROOT/'s08-operational-extension-started-r13.json')==OPERATIONAL_TRANSFER_PREDECESSOR_SHA
             and read(ROOT/OPERATIONAL_STOPPED)['installed_clock_sha256']==OPERATIONAL_TRANSFER_PREDECESSOR_SHA,
             'S08_TRANSFER_ORIGINAL_INSTALLED_PREDECESSOR')
        prior=read(ROOT/OPERATIONAL_PRIOR_RUN)
        need(prior['authorized_run_ordinal']==10 and prior['remaining_additional_runs']==0
             and prior['authorization_sha256']==OPERATIONAL_FURTHER_MASTER_SHA,'S08_TRANSFER_EXHAUSTED_PRIOR_SLOTS')
        completed_operational_claim()
        return OPERATIONAL_TRANSFER_MASTER_SHA
    if OPERATIONAL_RUN_ORDINAL>=6:return further_operational_time_owner()
    path=ROOT/OPERATIONAL_TIME_OWNER
    need(path.is_file() and not path.is_symlink() and path.resolve()==path,'S08_OPERATIONAL_NEW_TIME_APPROVAL_REQUIRED')
    info=path.stat()
    need(info.st_uid==os.getuid() and not info.st_mode&0o077 and 0<info.st_size<=131072,'S08_OPERATIONAL_PRIVATE_TIME_APPROVAL')
    def pairs(items):
        result={}
        for key,value in items:
            need(key not in result,'S08_OPERATIONAL_DUPLICATE_TIME_APPROVAL_FIELD');result[key]=value
        return result
    decision=json.loads(path.read_bytes(),object_pairs_hook=pairs)
    master_path=ROOT/OPERATIONAL_MASTER
    need(master_path.is_file() and not master_path.is_symlink() and sha(master_path)==OPERATIONAL_MASTER_SHA,'S08_OPERATIONAL_EXACT_FIVE_RUN_MASTER')
    master=json.loads(master_path.read_bytes(),object_pairs_hook=pairs)
    need(master['schema']=='cec-swaps-s08-owner-five-additional-runs-v1' and master['status']=='APPROVED'
         and master['root']==str(ROOT) and master['authorized_additional_runs']==5 and master['limit_adjustments_authorized'] is True
         and master['authorization_reply']==OPERATIONAL_MASTER_REPLY and master['new_claim_proof_allowed'] is False
         and master['financial_scope']=='EXACT_ORIGINAL_CLAIM_AND_EXACT_PAYOUT_ONWARD'
         and (master['original_command_id'],master['native_command_hex'],master['trade_id_hex'])==(C1_COMMAND,C1_NATIVE_COMMAND,C1_TRADE),
         'S08_OPERATIONAL_MASTER_EXACT_ORIGINAL_SCOPE')
    prior=read(ROOT/OPERATIONAL_PRIOR_RUN)
    need(prior['schema']=='cec-swaps-s08-authorized-run-started-v1' and prior['authorization_sha256']==OPERATIONAL_MASTER_SHA
         and prior['authorized_run_ordinal']==4 and prior['maximum_runs']==5 and prior['remaining_additional_runs']==1
         and prior['clock_sha256']==OPERATIONAL_PRIOR_CLOCK_SHA and prior['selection_sha256']==OPERATIONAL_PRIOR_SELECTION_SHA,
         'S08_OPERATIONAL_RUN5_FOLLOWS_SPENT_RUN4')
    need(decision['schema']=='cec-swaps-s08-operational-extension-time-owner-decision-v1'
         and decision['root']==str(ROOT) and decision['status']=='APPROVED'
         and decision['scope']=='EXACT_ORIGINAL_OPERATIONAL_RUN5_SUCCESSOR'
         and decision['successor_permit_sha256']==sha(ROOT/OPERATIONAL_PERMIT)==OPERATIONAL_PERMIT_SHA
         and (decision['max_handovers'],decision['max_native_height'],decision['monitor_max_height'])==(14,5120,5119)
         and decision['explicit_allowance_approval'] is True and decision['new_independent_user_reply'] is False
         and decision['authorization_record_sha256']==OPERATIONAL_MASTER_SHA
         and decision['authorized_run_count']==5 and decision['authorized_run_ordinal']==5
         and decision['authorization_request']==master['authorization_request'] and decision['authorization_reply']==master['authorization_reply']
         and all(isinstance(decision[key],str) and decision[key].strip() for key in ('authorization_request','authorization_reply'))
         and decision['prior_selection_sha256']==sha(ROOT/OPERATIONAL_PRIOR_SELECTION)==OPERATIONAL_PRIOR_SELECTION_SHA
         and decision['prior_clock_sha256']==sha(ROOT/OPERATIONAL_PRIOR_CLOCK)==OPERATIONAL_PRIOR_CLOCK_SHA
         and decision['failure_receipt_sha256']==read(ROOT/OPERATIONAL_STOPPED)['failure_receipt_sha256']
         and decision['base_query_sha256']==sha(ROOT/OPERATIONAL_BASE_QUERY)==OPERATIONAL_BASE_QUERY_SHA
         and decision['base_pin_sha256']==sha(ROOT/OPERATIONAL_BASE_PIN)==OPERATIONAL_BASE_PIN_SHA
         and (decision['budget_seconds'],decision['action_seconds'],decision['cleanup_reserve_seconds'])==(10800,10200,600)
         and (decision['original_command_id'],decision['native_command_hex'],decision['trade_id_hex'])==(C1_COMMAND,C1_NATIVE_COMMAND,C1_TRADE)
         and decision['new_claim_proof_allowed'] is False and decision['new_financial_command_allowed'] is False
         and decision['preserve_prior_clocks_and_consumed_records'] is True,
         'S08_OPERATIONAL_EXACT_MASTER_RUN5_ALLOCATION')
    return sha(path)


def operational_reader_adoption(metadata,roles):
    # This selects the current descriptor reader implementation. The enrolled
    # primary identity remains unchanged; native audits still run separately.
    need('reader_adoption' in metadata,'S08_OPERATIONAL_READER_ADOPTION_PIN_REQUIRED')
    path=_operational_pin(metadata['reader_adoption'],ROOT/OPERATIONAL_READER_ADOPTION)
    info=path.stat()
    need(info.st_uid==os.getuid() and not info.st_mode&0o077 and 0<info.st_size<=16384,
         'S08_OPERATIONAL_PRIVATE_READER_ADOPTION')
    def pairs(items):
        result={}
        for key,value in items:
            need(key not in result,'S08_OPERATIONAL_DUPLICATE_READER_ADOPTION_FIELD')
            result[key]=value
        return result
    adopted=json.loads(path.read_bytes(),object_pairs_hook=pairs)
    fields={'schema','root','owner_decision_sha256','permit_sha256','permit_digest_hex','enrolled_primary_sha256',
            'adopted_reader_sha256','supplemental_sha256','scope','source_head','production_compiled_source_json_sha256','authority_basis'}
    need(type(adopted) is dict and set(adopted)==fields
         and adopted['schema']=='cec-swaps-s08-operational-reader-adoption-v1'
         and adopted['root']==str(ROOT) and adopted['owner_decision_sha256']==OPERATIONAL_OWNER_SHA
         and sha(ROOT/OPERATIONAL_DECISION)==OPERATIONAL_OWNER_SHA
         and adopted['permit_sha256']==sha(ROOT/OPERATIONAL_PERMIT)==OPERATIONAL_PERMIT_SHA
         and adopted['permit_digest_hex']==OPERATIONAL_PERMIT_DIGEST
         and adopted['enrolled_primary_sha256']==roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and adopted['adopted_reader_sha256']==adopted['supplemental_sha256']==roles['supplemental_verifier']['sha256_hex']
         and adopted['adopted_reader_sha256']!=C1_PRIMARY_SHA
         and adopted['scope']=='READER_IMPLEMENTATION_ONLY_FOR_APPROVED_EXTENSION'
         and adopted['authority_basis']=='EXISTING_STANDING_COMPLETION_GRANT_AND_APPROVED_OPERATIONAL_EXTENSION'
         and adopted['source_head']==metadata['compiled_contents_equal_committed_head']==_operational_source_head()
         and adopted['production_compiled_source_json_sha256']==base.hashlib.sha256(base.encoded(metadata['production_compiled_source'])).hexdigest(),
         'S08_OPERATIONAL_EXACT_QUALIFIED_READER_ADOPTION')
    return adopted


OPERATIONAL_JOURNALS = tuple(f'native/validators/v{i:03d}/identity/cec-continuity.bin' for i in range(4))
JOURNAL_IMAGE_FIELDS = {'dev','inode','size','mtime_ns','ctime_ns','mode','uid','gid','nlink'}


def operational_journal_image(path):
    """Observe a private journal's exact file identity without reading its data."""
    path=Path(path)
    need(path.is_absolute() and path.resolve(strict=True)==path,'S08_OPERATIONAL_CANONICAL_JOURNAL')
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_mode&0o077==0
         and info.st_nlink==1,'S08_OPERATIONAL_PRIVATE_SINGLE_LINK_JOURNAL')
    return dict(dev=info.st_dev,inode=info.st_ino,size=info.st_size,mtime_ns=info.st_mtime_ns,
                ctime_ns=info.st_ctime_ns,mode=info.st_mode,uid=info.st_uid,gid=info.st_gid,nlink=info.st_nlink)


def validate_operational_journal_images(receipt):
    images=receipt.get('journal_file_images')
    need(type(images) is dict and set(images)==set(OPERATIONAL_JOURNALS),'S08_OPERATIONAL_EXACT_FOUR_JOURNAL_IMAGES')
    paths={ROOT/name for name in OPERATIONAL_JOURNALS}
    # Even a claimed hash or aliased path must never send a journal through the
    # ordinary metadata hash loops below. Historical receipts remain untouched.
    for map_name in ('immutable_files_sha256','store_metadata_sha256'):
        hashes=receipt[map_name]
        need(type(hashes) is dict and all(isinstance(name,str) and (ROOT/name).resolve() not in paths for name in hashes),
             'S08_OPERATIONAL_JOURNAL_MUST_NOT_BE_HASHED')
    for name,image in images.items():
        need(type(image) is dict and set(image)==JOURNAL_IMAGE_FIELDS and all(type(value) is int for value in image.values())
             and image==operational_journal_image(ROOT/name),'S08_OPERATIONAL_JOURNAL_FILE_IMAGE_CHANGED')


def historical_owned_process_absent(pid):
    """Stopped subprocess IDs name leaders, not subsequently reused task IDs."""
    if type(pid) is not int or not 1<pid<=0x7fffffff:return False
    try:status=Path('/proc',str(pid),'status').read_text()
    except FileNotFoundError:return True
    except (OSError,UnicodeError):return False
    identity={}
    for line in status.splitlines():
        if not line.startswith(('Pid:','Tgid:')):continue
        match=re.fullmatch(r'(Pid|Tgid):\s*([1-9][0-9]{0,9})\s*',line)
        if match is None or match[1] in identity:return False
        identity[match[1]]=int(match[2])
    # A real/current leader is deliberately still refused, even if its start
    # time differs. Only a valid nonleader proves it is not the old subprocess.
    return (set(identity)=={'Pid','Tgid'} and identity['Pid']==pid
            and 1<identity['Tgid']<=0x7fffffff and identity['Tgid']!=pid)


def operational_stopped(receipt_name=None):
    if receipt_name is None:receipt_name=OPERATIONAL_STOPPED
    need(receipt_name in (OPERATIONAL_STOPPED,OPERATIONAL_PROBE_STOPPED)
         or (_TIMING_HOST_PIN is not None and receipt_name==TIMING_HOST_STOPPED)
         or (_TAIL_SDK_PIN is not None and receipt_name==TAIL_SDK_STOPPED),'S08_OPERATIONAL_EXACT_STOPPED_RECORD')
    receipt=read(ROOT/receipt_name)
    validate_operational_journal_images(receipt)
    current=unit3_stopped(retry=True)
    decision=read(ROOT/OPERATIONAL_DECISION);cleanup=read(ROOT/receipt['cleanup_file'])
    pids=set(current['absent_pids'])|set(receipt['absent_owned_pids'])|{row['pid'] for row in cleanup['owned_children']}
    need(receipt['schema'] == 'cec-swaps-s08-operational-extension-stopped-state-v1'
         and receipt['status'] == 'PASS' and receipt['scope'] == 'STOPPED_INVENTORY_ONLY'
         and receipt['owner_decision_sha256'] == OPERATIONAL_OWNER_SHA
         and receipt['anchor_reconciliation_sha256'] == decision['stopped_reconciliation_sha256']
         and receipt['retained_files_unchanged'] is True and receipt['owner_endpoints_absent'] is True
         and receipt['native_records'] == current['native_records']
         and receipt['process_records_sha256'] == sha(ROOT/'native/processes.json')
         and receipt['closed_ports'] == current['closed_ports']
         and all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and sha(ROOT/receipt['cleanup_file']) == receipt['cleanup_sha256']
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds'] == 0,
         'S08_OPERATIONAL_CURRENT_STOPPED_INVENTORY')
    for name,digest in receipt['immutable_files_sha256'].items():need(sha(ROOT/name) == digest,'S08_OPERATIONAL_OLD_RECORD_CHANGED')
    for name,digest in receipt['store_metadata_sha256'].items():need(sha(ROOT/name) == digest,'S08_OPERATIONAL_STOPPED_STORE_METADATA_CHANGED')
    need(sha(ROOT/PREVIOUS_HANDOVER_USED) == decision['consumed_handover_marker_sha256']
         and sha(ROOT/PROTECTED_HANDOVER_TIME_PIN) == decision['consumed_handover_pin_sha256']
         and sha(ROOT/PROTECTED_HANDOVER_TIME_QUERY) == decision['original_query_sha256'], 'S08_OPERATIONAL_CONSUMED_PREDECESSOR')
    need(sha(ROOT/OPERATIONAL_BASE_QUERY)==OPERATIONAL_BASE_QUERY_SHA and sha(ROOT/OPERATIONAL_BASE_PIN)==OPERATIONAL_BASE_PIN_SHA,
         'S08_OPERATIONAL_ORIGINAL_INSTALLED_ROW_PACKET_UNCHANGED')
    for name in (OPERATIONAL_QUERY,'core/service-view/root/'+OPERATIONAL_QUERY,OPERATIONAL_LEASE_PIN):
        need(not os.path.lexists(ROOT/name),'S08_OPERATIONAL_RUN5_UNUSED_ORIGINAL_CAPABILITY')
    if OPERATIONAL_TAIL_ONLY:completed_operational_claim(import_approval=True)
    else:need(not os.path.lexists(ROOT/'restored/bob/swap-s08-operational-extension.used'),'S08_OPERATIONAL_RUN5_UNUSED_ORIGINAL_CAPABILITY')
    operational_checkpoint()
    return dict(current,absent_pids=sorted(pids),receipt_sha256=sha(ROOT/receipt_name))


def operational_checkpoint():
    receipt=read(ROOT/OPERATIONAL_STOPPED)
    checkpoint={name:receipt[name] for name in OPERATIONAL_CHECKPOINT_FIELDS}
    need(type(checkpoint['checkpoint_height']) is int and 4081<=checkpoint['checkpoint_height']<operational_selected_bounds()[1]
         and all(isinstance(checkpoint[name],str) and re.fullmatch('[0-9a-f]{64}',checkpoint[name])
                 and checkpoint[name]!='00'*32 for name in OPERATIONAL_CHECKPOINT_FIELDS[1:]),'S08_OPERATIONAL_COMMITTED_RUN5_CHECKPOINT')
    if OPERATIONAL_RUN_ORDINAL>=6:
        need(checkpoint['checkpoint_height']>=4129,'S08_FURTHER_COMMITTED_CHECKPOINT_FLOOR')
        if OPERATIONAL_RUN_ORDINAL==6:
            need(checkpoint==dict(checkpoint_height=4129,
                checkpoint_block_hash_hex='37990b65490315c0b8638646b82f87251ec44b910b5a02c60f55cf1858c9f935',
                checkpoint_state_hash_hex='972534af0a290f4dc398dc133098faf4bf3e7dac8a8c1f6dbf5a5d7c05b3ccc7'),
                'S08_FURTHER_FIRST_ORIGINAL_STOPPED_ANCHOR')
    return checkpoint




def validate_operational_clock(value,now=None,unix=None,boot=None):
    selected=operational_selection()
    budget,action=(7200,6600) if OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24) else (10800,10200)
    now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    fields={'schema','root','owner_decision_sha256','selection_sha256','permit_sha256','boot_id','started_monotonic_ns',
            'action_deadline_monotonic_ns','deadline_monotonic_ns','start_unix','action_deadline_unix','deadline_unix','budget_seconds','cleanup_reserve_seconds','time_owner_decision_sha256','master_authorization_sha256','run_ordinal','predecessor_clock_sha256',*OPERATIONAL_CHECKPOINT_FIELDS}
    if OPERATIONAL_RUN_ORDINAL in (12,13,14,15,16,17,18,19,20,21,22,23,24):fields.update(operational_successor_clock_fields())
    need(set(value)==fields and all(value.get(key)==data for key,data in operational_successor_clock_fields().items())
         and value['schema']==operational_clock_schema() and value['root']==str(ROOT)
         and value['owner_decision_sha256']==selected['owner_decision_sha256']
         and value['time_owner_decision_sha256']==operational_time_owner()
         and value['selection_sha256']==operational_clock_selection_sha() and value['permit_sha256']==selected['permit']['sha256_hex']
         and value['boot_id']==boot and value['budget_seconds']==budget and value['cleanup_reserve_seconds']==600
         and value['master_authorization_sha256']==OPERATIONAL_MASTER_SHA and value['run_ordinal']==OPERATIONAL_RUN_ORDINAL
         and value['predecessor_clock_sha256']==operational_installed_clock_sha()
         and all(value[name]==data for name,data in operational_checkpoint().items())
         and all(type(value[key]) is int for key in ('started_monotonic_ns','action_deadline_monotonic_ns','deadline_monotonic_ns','start_unix','action_deadline_unix','deadline_unix'))
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+action*10**9
         and value['deadline_monotonic_ns']==value['started_monotonic_ns']+budget*10**9
         and value['action_deadline_unix']==value['start_unix']+action and value['deadline_unix']==value['start_unix']+budget
         and (OPERATIONAL_RUN_ORDINAL!=12 or value['start_unix']>1794496015)
         and (OPERATIONAL_RUN_ORDINAL!=14 or value['start_unix']>1794504905)
         and (OPERATIONAL_RUN_ORDINAL!=15 or value['start_unix']>1794523695)
         and (OPERATIONAL_RUN_ORDINAL!=16 or value['start_unix']>1794542516)
         and (OPERATIONAL_RUN_ORDINAL!=21 or (value['start_unix']>1794592487
              and value['started_monotonic_ns']>read(ROOT/'s08-operational-extension-started-r23.json')['started_monotonic_ns']))
         and (OPERATIONAL_RUN_ORDINAL!=20 or (value['start_unix']>1794588336
              and value['started_monotonic_ns']>50849206437031))
         and (OPERATIONAL_RUN_ORDINAL!=19 or (value['start_unix']>1794584156
              and value['started_monotonic_ns']>46675127870581))
         and (OPERATIONAL_RUN_ORDINAL!=18 or (value['start_unix']>1794577156
              and value['confirmed_transfer_sha256']==NS4_TRANSFER))
         and (OPERATIONAL_RUN_ORDINAL!=17 or (value['start_unix']>1794564601
              and value['started_monotonic_ns']>27120146887354))
         and (OPERATIONAL_RUN_ORDINAL!=13 or value['start_unix']>1794501210)
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2,
         'S08_OPERATIONAL_CURRENT_FINITE_CLOCK')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_operational_clock(selected):
    if OPERATIONAL_RUN_ORDINAL==15:ns4_prestart_artifact_correction(require_unstarted=True)
    need(not os.path.lexists(ROOT/OPERATIONAL_CLOCK) and selected==operational_selection()
         and operational_stopped()['receipt_sha256']==selected['stopped_reconciliation_sha256'], 'S08_OPERATIONAL_ONE_CLOCK_AFTER_OFFLINE_STOP')
    approval=operational_time_owner()
    budget,action=(7200,6600) if OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24) else (10800,10200)
    now=time.monotonic_ns();unix=int(time.time())
    value=dict(schema=operational_clock_schema(),root=str(ROOT),owner_decision_sha256=selected['owner_decision_sha256'],
        selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),permit_sha256=selected['permit']['sha256_hex'],time_owner_decision_sha256=approval,
        master_authorization_sha256=OPERATIONAL_MASTER_SHA,run_ordinal=OPERATIONAL_RUN_ORDINAL,predecessor_clock_sha256=operational_installed_clock_sha(),**operational_checkpoint(),
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=now,action_deadline_monotonic_ns=now+action*10**9,
        deadline_monotonic_ns=now+budget*10**9,start_unix=unix,action_deadline_unix=unix+action,deadline_unix=unix+budget,budget_seconds=budget,cleanup_reserve_seconds=600)
    value.update(operational_successor_clock_fields())
    validate_operational_clock(value);persist_c1_record(ROOT/OPERATIONAL_CLOCK,value)
    if OPERATIONAL_RUN_ORDINAL in (12,13,14,15,16,17,18,19,20,21,22,23,24):
        persist_c1_record(ROOT/f's08-original-transfer-successor-started-r{OPERATIONAL_RUN_ORDINAL+3}.json',dict(
            schema='cec-swaps-s08-original-transfer-successor-started-v1',authorization_sha256=approval,
            original_amendment_sha256=OPERATIONAL_TRANSFER_MASTER_SHA,authorized_run_ordinal=OPERATIONAL_RUN_ORDINAL,maximum_runs=1,
            remaining_additional_runs=0,clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),selection_sha256=sha(ROOT/OPERATIONAL_SELECTION)))
    elif OPERATIONAL_RUN_ORDINAL==11:
        persist_c1_record(ROOT/'s08-original-transfer-started-r14.json',dict(
            schema='cec-swaps-s08-original-transfer-started-v1',authorization_sha256=OPERATIONAL_TRANSFER_MASTER_SHA,
            authorized_run_ordinal=11,maximum_runs=1,remaining_additional_runs=0,
            clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),selection_sha256=sha(ROOT/OPERATIONAL_SELECTION)))
    elif OPERATIONAL_RUN_ORDINAL>=6:
        persist_c1_record(ROOT/f's08-five-further-runs-started-r{OPERATIONAL_RUN_ORDINAL+3}.json',dict(
            schema='cec-swaps-s08-authorized-further-run-started-v1',authorization_sha256=OPERATIONAL_FURTHER_MASTER_SHA,
            run_approval_sha256=approval,authorized_run_ordinal=OPERATIONAL_RUN_ORDINAL,allocation_slot=OPERATIONAL_RUN_ORDINAL-5,
            maximum_runs=5,remaining_additional_runs=10-OPERATIONAL_RUN_ORDINAL,clock_file=str(ROOT/OPERATIONAL_CLOCK),
            clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),
            start_unix=value['start_unix'],action_deadline_unix=value['action_deadline_unix'],deadline_unix=value['deadline_unix']))
    return value


def prepare_operational_extension(roles_path):
    need(not os.path.lexists(ROOT/OPERATIONAL_SELECTION)
         and (OPERATIONAL_STORE_CORRECTED or not os.path.lexists(ROOT/OPERATIONAL_CLOCK))
         and not os.path.lexists(ROOT/OPERATIONAL_ROLES),'S08_OPERATIONAL_PREPARE_ONCE')
    if OPERATIONAL_STORE_CORRECTED:operational_store_correction(require_unused=True)
    if OPERATIONAL_RUN_ORDINAL==14:ns3_prestart_artifact_correction(require_unstarted=True)
    if OPERATIONAL_RUN_ORDINAL==15:ns4_prestart_artifact_correction(require_unstarted=True)
    roles=read(roles_path);operational_roles(roles,check_builds=True)
    stopped=operational_stopped()
    _operational_pin(dict(path=str(ROOT/OPERATIONAL_PERMIT),sha256_hex=sha(ROOT/OPERATIONAL_PERMIT)))
    result=subprocess.run([roles['generator']['path'],'__s08_operational_extension_verify',str(ROOT/'native'),str(ROOT/OPERATIONAL_PERMIT)],
        cwd=C,capture_output=True,timeout=120,env={**os.environ,'RAYON_NUM_THREADS':'2','GOMAXPROCS':'1'})
    need(result.returncode==0 and not result.stderr and 0<len(result.stdout)<=65536,'S08_OPERATIONAL_PREPARE_CHECKED_HELPER')
    verified=json.loads(result.stdout)
    require_operational_verified_data(verified,dict(permit=dict(sha256_hex=sha(ROOT/OPERATIONAL_PERMIT))))
    persist_c1_record(ROOT/OPERATIONAL_ROLES,roles)
    selected=dict(schema='cec-swaps-s08-operational-extension-selection-v1',root=str(ROOT),owner_decision_sha256=OPERATIONAL_OWNER_SHA,
        permit=dict(path=str(ROOT/OPERATIONAL_PERMIT),sha256_hex=sha(ROOT/OPERATIONAL_PERMIT)),
        roles=dict(path=str(ROOT/OPERATIONAL_ROLES),sha256_hex=sha(ROOT/OPERATIONAL_ROLES)),node=roles['node'],generator=roles['generator'],
        source_head=_operational_source_head(),stopped_reconciliation_sha256=stopped['receipt_sha256'])
    operational_selection(selected)
    persist_c1_record(ROOT/OPERATIONAL_SELECTION,selected)


@contextlib.contextmanager
def operational_environment_scope():
    values=operational_environment();previous={key:os.environ.get(key) for key in values}
    os.environ.update(values)
    try:yield
    finally:
        for key,value in previous.items():
            if value is None:os.environ.pop(key,None)
            else:os.environ[key]=value


def load_operational_query(started_unix_ns,extension):
    path=ROOT/OPERATIONAL_QUERY
    need(path.is_file() and not path.is_symlink() and path.stat().st_mtime_ns>=started_unix_ns,'S08_OPERATIONAL_FRESH_QUERY')
    query=read(path);observation=query['observation'];selected=operational_selection();clock=read(ROOT/OPERATIONAL_CLOCK)
    fields={'schema','original_command_id','native_command_hex','trade_id_hex','transaction_id_hex','candidate_sha256','proof_sha256',
            'supplement_sha256','selection_sha256','operational_extension_identity','predecessor_consumed_marker_sha256',
            'initial_protection','signed_stage_verified','retained_time_installed','financial_command_issued','completion_authority','observation','base_operational_completion_digest','base_pin_sha256','base_query_sha256','effect_lease_digest','master_authorization_sha256','run_ordinal','predecessor_effect_lease_digest'}
    candidate=read(ROOT/PROTECTED_HANDOVER_TIME_STARTUP_SELECTION)['context']['candidate_identity']
    decision=read(ROOT/OPERATIONAL_DECISION)
    need(set(query)==fields and query['schema']=='cec-swaps-s08-operational-extension-query-v1'
         and query['original_command_id']==C1_COMMAND and query['native_command_hex']==C1_NATIVE_COMMAND and query['trade_id_hex']==C1_TRADE
         and all(query[key]==candidate[key] for key in PROTECTED_CANDIDATE)
         and query['selection_sha256']==sha(ROOT/OPERATIONAL_SELECTION) and query['supplement_sha256']==sha(ROOT/OPERATIONAL_CLOCK)
         and query['operational_extension_identity']==extension._permit_digest_hex
         and query['predecessor_consumed_marker_sha256']==decision['consumed_handover_marker_sha256']
         and query['base_pin_sha256']==sha(ROOT/OPERATIONAL_BASE_PIN)==OPERATIONAL_BASE_PIN_SHA
         and query['base_query_sha256']==sha(ROOT/OPERATIONAL_BASE_QUERY)==OPERATIONAL_BASE_QUERY_SHA
         and query['master_authorization_sha256']==clock['master_authorization_sha256']==OPERATIONAL_MASTER_SHA and query['run_ordinal']==OPERATIONAL_RUN_ORDINAL
         and all(isinstance(query[key],str) and re.fullmatch('[0-9a-f]{64}',query[key]) and query[key]!='00'*32
                 for key in ('base_operational_completion_digest','effect_lease_digest'))
         and (query['predecessor_effect_lease_digest'] is None
              or (isinstance(query['predecessor_effect_lease_digest'],str)
                  and re.fullmatch('[0-9a-f]{64}',query['predecessor_effect_lease_digest']) is not None
                  and query['predecessor_effect_lease_digest']!='00'*32))
         and query['initial_protection'] is True and query['signed_stage_verified'] is True
         and query['retained_time_installed'] is True and query['financial_command_issued'] is False
         and observation['status']=='PASS' and observation['source_bound'] is True
         and observation['saved_policies_valid'] is True and observation['service_credit_authorization_verified'] is True
         and type(observation['current_height']) is int and clock['checkpoint_height']<=observation['current_height']<=5119
         and observation['owner_actor_started'] is False and observation['proof_jobs_started']==observation['network_jobs_started']==0,
         'S08_OPERATIONAL_CHECKED_ORIGINAL_QUERY')
    grant=query['completion_authority'];require_protected_inner_clock(grant,clock,sha(ROOT/OPERATIONAL_CLOCK))
    need(grant['bounds']['max_height']==5119 and grant['bounds']['max_ticks']==64,'S08_OPERATIONAL_INNER_MONITOR_BOUNDS')
    old_grant=read(ROOT/OPERATIONAL_BASE_QUERY)['completion_authority']
    changed={'boot_id','started_monotonic_ns','action_deadline_monotonic_ns','bounds','supplement'}
    need(set(grant)==set(old_grant) and all(grant[key]==old_grant[key] for key in old_grant if key not in changed)
         and set(grant['bounds'])==set(old_grant['bounds'])
         and all(grant['bounds'][key]==old_grant['bounds'][key] for key in old_grant['bounds'] if key not in ('start_unix','deadline_unix','max_height'))
         and old_grant['bounds']['max_height']==4607,
         'S08_OPERATIONAL_EXACT_ROW_BOUNDED_SUCCESSOR')
    pin=dict(schema='cec-swaps-s08-operational-effect-lease-pin-v1',
        base_pin=dict(path=str(ROOT/OPERATIONAL_BASE_PIN),sha256_hex=OPERATIONAL_BASE_PIN_SHA),
        base_query=dict(path=str(ROOT/OPERATIONAL_BASE_QUERY),sha256_hex=OPERATIONAL_BASE_QUERY_SHA),
        clock=dict(path=str(ROOT/OPERATIONAL_CLOCK),sha256_hex=sha(ROOT/OPERATIONAL_CLOCK)),
        query=dict(path=str(path),sha256_hex=sha(path)),permit=selected['permit'],
        execution_selection=dict(path=str(ROOT/OPERATIONAL_SELECTION),sha256_hex=sha(ROOT/OPERATIONAL_SELECTION)))
    need(read(ROOT/OPERATIONAL_LEASE_PIN)==pin and (ROOT/OPERATIONAL_BASE_PIN).with_suffix('.used').read_bytes()==OPERATIONAL_BASE_PIN_SHA.encode(),
         'S08_OPERATIONAL_ACTUAL_ORIGINAL_MARKER_CONSUMED_ONCE_WITH_LEASE')
    return query


def require_operational_env(env,profile=False):
    if _TIMING_HOST_PIN is not None:timing_host_correction()
    selected=operational_selection()
    if _TAIL_SDK_PIN is not None:
        need(env.get('CEC_SWAPS_S08_TAIL_SDK_CORRECTION')==_TAIL_SDK_PIN['path']
             and env.get('CEC_SWAPS_S08_TAIL_SDK_CORRECTION_SHA256')==_TAIL_SDK_PIN['sha256_hex'],
             'S08_TAIL_SDK_EXPLICIT_WORKER_ENV')
    phases={'snapshot','command','transfer'} if OPERATIONAL_TAIL_ONLY else {'operational-extension-continue','snapshot','command','transfer'}
    need(all(env.get(key)==value for key,value in operational_environment().items())
         and env['CEC_SWAPS_S08_PHASE'] in (phases|{'validate-profile'} if profile else phases)
         and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_','CEC_SWAPS_S08_STARTUP_REISSUE_',
              'CEC_SWAPS_S08_UNIT','CEC_SWAPS_S08_RETAINED_COMPLETION_','CEC_SWAPS_S08_PROTECTED_CLAIM_')) for key in env),
         'S08_OPERATIONAL_EXPLICIT_ONLY_CURRENT_ENV')
    name=env['CEC_SWAPS_S08_PHASE']
    if name=='operational-extension-continue':need(env.get('CEC_SWAPS_S08_TRADE')==C1_TRADE,'S08_OPERATIONAL_ORIGINAL_TRADE')
    if name=='snapshot':need((env.get('CEC_SWAPS_S08_OWNER'),env.get('CEC_SWAPS_S08_LABEL')) in (('1','native-payout'),('1','native-onward-received'),('0','native-onward-received'),('2','final-carol')),'S08_OPERATIONAL_EXACT_TAIL_SNAPSHOT')
    if name in ('command','transfer'):
        path=ROOT/'requests'/('final-external-bob.json' if name=='command' else 'native-onward.json')
        need(env.get('CEC_SWAPS_S08_REQUEST')==str(path),'S08_OPERATIONAL_EXACT_TAIL_REQUEST')
        require_protected_tail_request(name,read(path),query_file=operational_tail_query_file())
    if (ROOT/OPERATIONAL_CLOCK).exists():
        _,action=validate_operational_clock(read(ROOT/OPERATIONAL_CLOCK));need(int(env['CEC_NAM_PHASE_DEADLINE_NS'])<=action,'S08_OPERATIONAL_SUBORDINATE_PHASE')
    else:need(profile and name=='validate-profile','S08_OPERATIONAL_CLOCK_BEFORE_SERVICES')


SELECTOR = 'nam_payments_native::swaps_s08::native_swaps_s08_phase'
RUNTIME, WORKERS = native.RUNTIME, native.WORKERS
ROLES, DEVICES, CEC, TOKEN = native.ROLES, native.DEVICES, native.CEC, native.TOKEN


def default_plan():
    # Select finite prospective headroom from the completed S06 journey. These
    # limits do not renew a phase or promise cross-chain liveness.
    return dict(schema='cec-swaps-s08-reviewed-plan-v1',checkpoint_interval_ms=12000,
        epoch_blocks=5,maximum_height=4096,controller_seconds=18000,cleanup_reserve_seconds=600,
        offered_fee_atoms=1,principal_atoms=40,external_atoms='1000000',external_fee_ceiling='10000',branch_fee_coin_satoshis=100000,
        history_address='127.0.0.1:19457',clock=dict(trust_seconds=86400,evidence_seconds=103680,unbonding_seconds=120960),
        optional_selection=dict(max_public_bytes=131072,max_work='20000000'),
        resource_policy=dict(max_public_bytes=131072,max_work='40000000',weights=[1,63,884499,812,1349,84929,134442]),
        prospective_budget=dict(startup_owners_contacts_baseline=600,terms_approvals_external=900,
            fund_and_intakes=2100,capture_import_restore=3600,claim_reconciliation_payout=2700,onward_and_intakes=3000,
            final_cut_accounting_replay=600,cleanup=600,contingency=3900),
        basis=dict(source='S07 4117.600 seconds through cleanup/replay; S04 genuine recovery retained',
            epoch_selection='fresh replacement S08/r2 authenticated 12-second/five-block epoch profile',
            native_start_seconds=74.316,setup_kit_check_seconds=426.154,
            fund_with_intakes_seconds=1489.292,claim_continue_payout_seconds=1580.257,
            onward_with_intakes_seconds=2101.066,final_replay_seconds=13.591,
            scope='prospective S08 allocation; prior whole journey is not proof-generation time',
            changes='three native monetary effects, BTC exact-principal Fund/Claim; no setup transfer or historical continuation ladder'))


def policy(path):
    plan = read(path)
    need(plan.get('schema') == 'cec-swaps-s08-reviewed-plan-v1','S08_REVIEWED_PLAN')
    need(plan['checkpoint_interval_ms'] == 12000 and plan['epoch_blocks'] == 5
         and plan['maximum_height'] == 4096 and type(plan['controller_seconds']) is int
         and 14400 <= plan['controller_seconds'] <= 21600
         and type(plan['cleanup_reserve_seconds']) is int
         and 480 <= plan['cleanup_reserve_seconds'] < plan['controller_seconds']//4
         and plan['offered_fee_atoms'] == 1 and plan['principal_atoms'] == 40,'S08_FINITE_SELECTED_POLICY')
    for field in ('external_atoms','external_fee_ceiling'):
        value = plan[field]
        need(isinstance(value,str) and value.isascii() and value.isdecimal()
             and str(int(value)) == value and 0 < int(value) < 2**128,'S08_EXACT_POSITIVE_U128')
    need(int(plan['external_atoms']) == 1000000 and int(plan['external_fee_ceiling']) == 10000
         and plan['branch_fee_coin_satoshis'] == 100000,'S08_EXACT_BTC_FIXTURE_CAPACITY')
    budget = plan['prospective_budget']
    need(isinstance(budget,dict) and all(type(v) is int and v > 0 for v in budget.values())
         and sum(budget.values()) == plan['controller_seconds']
         and budget['cleanup'] == plan['cleanup_reserve_seconds'],'S08_FINITE_PROSPECTIVE_BUDGET')
    need(set(plan['clock']) == {'trust_seconds','evidence_seconds','unbonding_seconds'}
         and all(type(n) is int and 0 < n <= 604800 for n in plan['clock'].values()),'S08_NATIVE_CLOCK_POLICY')
    host,port = plan['history_address'].rsplit(':',1)
    need(host == '127.0.0.1' and port.isdigit() and 0 < int(port) < 65536,'S08_HISTORY_LOOPBACK')
    need(isinstance(plan['resource_policy'],dict) and isinstance(plan['optional_selection'],dict),'S08_RESOURCE_POLICY')
    return plan

def fresh_s08_profile_handoff(run,lab):
    """Fresh compiled query over the executable already checked by this host."""
    need(run.path == ROOT/'native' and run.path.resolve(strict=True) == run.path
         and getattr(run,'runtime_selection',None) is None and getattr(run,'_context',None) is None
         and all(getattr(run,name,None) is None for name in ('_s04_application_selection','_nam_supply_controller','_p7_node_selection','_s28_node_selection'))
         and getattr(run,'_compiled_profile_identity',None) is None,'S08_EXACT_FRESH_PROFILE_HANDOFF_SCOPE')
    generator=Path(run.binary('generator'));canonical=generator.resolve(strict=True)
    need(generator == canonical,'S08_PROFILE_GENERATOR_CANONICAL')
    expected_sha=run.binary_sha256('generator');expected={'Cargo.lock':lab.digest(lab.ROOT/'Cargo.lock')}
    fd=os.open(generator,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    image=lambda row:(row.st_dev,row.st_ino,row.st_size,row.st_mtime_ns)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 1024*1024*1024,'S08_PROFILE_EXECUTABLE_BOUND')
        checked=lab.s08_checked_execution_image(generator,expected_sha)
        if checked is None:
            digest=base.hashlib.sha256();remaining=before.st_size
            while remaining:
                part=os.read(fd,min(65536,remaining));need(part,'S08_PROFILE_EXECUTABLE_CHANGED')
                digest.update(part);remaining-=len(part)
            need(not os.read(fd,1) and digest.hexdigest() == expected_sha,'S08_PROFILE_EXECUTABLE_PIN')
        else:
            need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns,
                  before.st_mode,before.st_uid)==checked,'S08_PROFILE_EXECUTABLE_PIN')
        started=time.monotonic()
        result=subprocess.run([str(generator),'__profile_identity'],executable=f'/proc/self/fd/{fd}',pass_fds=(fd,),cwd=lab.ROOT,
            stdin=subprocess.DEVNULL,capture_output=True,timeout=30,check=False,
            env={**os.environ,'RAYON_NUM_THREADS':'2','GOMAXPROCS':'1'})
        duration=time.monotonic()-started
        need(image(before) == image(os.fstat(fd)) == image(generator.stat()),'S08_PROFILE_HELD_IMAGE_CHANGED')
        if checked is not None:
            need(lab.s08_checked_execution_image(generator,expected_sha)==checked,'S08_PROFILE_HELD_IMAGE_CHANGED')
    finally:os.close(fd)
    need(result.returncode == 0 and not result.stderr and 0 < len(result.stdout) <= 4096,'S08_FRESH_PROFILE_QUERY_FAILED')
    value=json.loads(result.stdout,object_pairs_hook=lab.pairs)
    lab.validate_profile_identity(value,expected)
    need(expected == {'Cargo.lock':lab.digest(lab.ROOT/'Cargo.lock')},'S08_PROFILE_CARGO_LOCK_CHANGED')
    selected=getattr(run,'_s08_operational_selection',None)
    binding=(str(canonical),expected_sha,run.binary_sha256('driver'),selected['sha256']) if selected else (str(canonical),expected_sha,None,None)
    run._compiled_profile_identity=(binding,image(before),value)
    # This remains the full unchanged material/source/driver/genesis/permit gate.
    run.require_active_profile()
    return dict(schema='cec-swaps-s08-fresh-profile-query-v1',status='PASS',duration_seconds=duration,timeout_seconds=30,
        rayon_threads=2,gomaxprocs=1,generator_sha256=expected_sha,stdout_sha256=base.hashlib.sha256(result.stdout).hexdigest(),
        stdout_bytes=len(result.stdout),full_unchanged_active_profile_check=True)


def core_module():
    """Reuse the unchanged actual Core fixture with a distinct root and port."""
    value = module('swaps_s08_core',C/'scripts/cec-swap-btc-local.py')
    value.ROOT, value.PORT = ROOT, 19467
    return value


def replace_view(path,data):
    path = Path(path)
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    temporary = path.with_name(path.name+'.next')
    with temporary.open('xb') as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())
    temporary.chmod(0o600);os.replace(temporary,path)


# Immutable original-owner inputs consumed by the shared production service
# constructor. Keep archive authority alongside enrollment in the receiving view.
ORIGINAL_RECEIVING_LOCAL_INPUTS = (
    'enrollment','own-receive-enrollment','own-receive-original',
    'writer-context','original-recovery-kit',
    'sa/config','sb/config','ra/config','rb/config','routes',
)


def original_receiving_local_mounts(mount):
    for actor in ('p','r'):
        for name in ORIGINAL_RECEIVING_LOCAL_INPUTS:
            mount(ROOT/actor/name)


def service_mounts(roles,query_only=False,static_preflight=False):
    """A chain service view contains no original actor or driver private state."""
    view = observation_service_view(static_preflight)
    if OPERATIONAL_RUN_ORDINAL in (21,22,23,24):observation_directory(view)
    private_dir(view)
    for name in ('root','control'):
        private_dir(view/name)
    tree = view/'root'
    ns3_external_evidence=[]
    copied_inputs={}
    def copy_input(path,raw):
        relative=path.relative_to(tree)
        retained_output=(relative.parts[0]=='results' or path.name.endswith('-snapshot.json'))
        if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and retained_output:
            source=ROOT/relative
            need(observation_file_bytes(source)==raw,'S08_COPIED_INPUT_SOURCE')
            private_dir(path.parent);exact(path,raw)
            copied_inputs[str(relative)]=dict(role=str(relative),source_path=str(source),sha256=sha(source))
        elif OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and str(relative)=='core/setup.json':
            # This is an immutable mount input. Replacing identical bytes on a
            # repeated preflight changes the backing inode bound by collection.
            private_dir(path.parent);exact(path,raw)
        else:replace_view(path,raw)

    if OPERATIONAL_RUN_ORDINAL in (21,22,23,24):
        for name in ((OPERATIONAL_OBS5_OWNER,OPERATIONAL_OBS3_OWNER,OPERATIONAL_OBS2_OWNER,OPERATIONAL_NS8_R1_OWNER) if OPERATIONAL_RUN_ORDINAL==24 else (OPERATIONAL_OBS3_OWNER,OPERATIONAL_OBS2_OWNER,OPERATIONAL_NS8_R1_OWNER) if OPERATIONAL_RUN_ORDINAL==23 else (OPERATIONAL_OBS2_OWNER,OPERATIONAL_NS8_R1_OWNER) if OPERATIONAL_RUN_ORDINAL==22 else (OPERATIONAL_NS8_R1_OWNER,)):
            copy_input(tree/name,(ROOT/name).read_bytes())
        predecessor=read(ROOT/OPERATIONAL_NS8_R1_OWNER)
        source=_operational_pin(predecessor['prior_closeout'])
        if source.is_relative_to(ROOT):copy_input(tree/source.relative_to(ROOT),source.read_bytes())
        else:ns3_external_evidence.append(source)
    if OPERATIONAL_RUN_ORDINAL in (20,21,22,23,24):
        # The root retained the existing guest pointer before recreation. Copy
        # exactly that checked identity; absence never creates another local ID.
        intake_only_successor_authority()
        pointer=ROOT/'requests/final-external-bob.retained'
        private_dir(tree/'requests')
        exact(tree/'requests/final-external-bob.retained',pointer.read_bytes())
        exact(tree/'requests/final-external-bob.json',(ROOT/'requests/final-external-bob.json').read_bytes())
        copy_input(tree/'core/setup.json',(ROOT/'core/setup.json').read_bytes())
    if _TIMING_HOST_PIN is not None:
        correction=timing_host_correction(require_used=True)
        for name in (TIMING_HOST_CORRECTION,TIMING_HOST_USED,TIMING_HOST_STOPPED,'cleanup-1794500706999310205.json',
                     's08-r15-timing-host-correction-v2.json','s08-r15-timing-host-correction.used',
                     's08-operational-extension-performance-r15-timing-retry.json','s08-six-durations-r15-before-env-fix.json',
                     's08-original-transfer-offline-profile-r15-store-corrected.json'):
            copy_input(tree/name,(ROOT/name).read_bytes())
        error=Path(correction['evidence']['stderr']['path']);copy_input(tree/error.relative_to(ROOT),error.read_bytes())
    if OPERATIONAL_STORE_CORRECTED:
        for name in (OPERATIONAL_STORE_CORRECTION,OPERATIONAL_STORE_CORRECTION_USED,'s08-operational-extension-selection-r15.json','cleanup-1794498986803438756.json'):
            source=ROOT/name
            if source.exists():copy_input(tree/name,source.read_bytes())
    if OPERATIONAL_RUN_ORDINAL==15:
        correction=ns4_prestart_artifact_correction()
        for key in ('failed_selection','failed_roles','failed_reader_adoption','failed_stopped','failed_stderr','original_preflight'):
            source=_operational_pin(correction[key])
            if source.is_relative_to(ROOT):copy_input(tree/source.relative_to(ROOT),source.read_bytes())
            else:ns3_external_evidence.append(source)
        copy_input(tree/OPERATIONAL_NS4_PRESTART_CORRECTION,(ROOT/OPERATIONAL_NS4_PRESTART_CORRECTION).read_bytes())
        authority=intake_only_successor_authority(return_record=True)
        for pin in (authority['original_outcome_evidence'],authority['shared_cut']['signed_replay']):
            source=_operational_pin(pin)
            if source.is_relative_to(ROOT):copy_input(tree/source.relative_to(ROOT),source.read_bytes())
            else:ns3_external_evidence.append(source)
        for key in ('original_request','original_result','original_inputs'):
            source=_operational_pin(authority[key]);copy_input(tree/source.relative_to(ROOT),source.read_bytes())
    if OPERATIONAL_RUN_ORDINAL in (16,17,18,19,20,21,22,23,24):
        authority=intake_only_successor_authority(return_record=True)
        for pin in (authority['original_outcome_evidence'],authority['shared_cut']['signed_replay'],
                    authority['provider_diagnosis'],authority['stopped_checkpoint'],
                    *((authority['receiving_diagnosis'],) if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24) else ()),
                    *((authority['transport_diagnosis'],) if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24) else ()),
                    *(tuple(authority['reused_ns7'].values()) if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24) else ()),
                    *((authority['prior_freshness_consumption'],authority['prior_freshness_result']) if OPERATIONAL_RUN_ORDINAL in (20,21,22,23,24) else ()),
                    *((authority['prior_freshness_r23_consumption'],authority['prior_freshness_r23_result']) if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) else ()),
                    *((authority['prior_freshness_r26_consumption'],authority['prior_freshness_r26_result']) if OPERATIONAL_RUN_ORDINAL==24 else ())):
            source=_operational_pin(pin)
            if source.is_relative_to(ROOT):copy_input(tree/source.relative_to(ROOT),source.read_bytes())
            else:ns3_external_evidence.append(source)
        for key in ('original_request','original_result','original_inputs'):
            source=_operational_pin(authority[key]);copy_input(tree/source.relative_to(ROOT),source.read_bytes())
    if OPERATIONAL_RUN_ORDINAL in (22,23,24):
        authority=intake_only_successor_authority(return_record=True)
        for key in ('predecessor_preservation','prior_observation_admission','prior_observation_dispatch','prior_scheduler_failure','prior_terminal'):
            source=_operational_pin(authority[key])
            if source.is_relative_to(ROOT):copy_input(tree/source.relative_to(ROOT),source.read_bytes())
            else:ns3_external_evidence.append(source)
    if OPERATIONAL_RUN_ORDINAL==14:
        correction=ns3_prestart_artifact_correction()
        for key in ('failed_selection','failed_roles','failed_reader_adoption','failed_stderr','original_preflight','initial_correction'):
            source=_operational_pin(correction[key])
            if source.is_relative_to(ROOT):copy_input(tree/source.relative_to(ROOT),source.read_bytes())
            else:ns3_external_evidence.append(source)
        copy_input(tree/OPERATIONAL_NS3_PRESTART_CORRECTION,(ROOT/OPERATIONAL_NS3_PRESTART_CORRECTION).read_bytes())
    if OPERATIONAL_RUN_ORDINAL in (12,13,14,15,16,17,18,19,20,21,22,23,24):
        successor=read(ROOT/(OPERATIONAL_OBS6_OWNER if OPERATIONAL_RUN_ORDINAL==24 else OPERATIONAL_OBS5_OWNER if OPERATIONAL_RUN_ORDINAL==23 else OPERATIONAL_OBS3_OWNER if OPERATIONAL_RUN_ORDINAL==22 else OPERATIONAL_OBS2_OWNER if OPERATIONAL_RUN_ORDINAL==21 else OPERATIONAL_NS8_R1_OWNER if OPERATIONAL_RUN_ORDINAL==20 else OPERATIONAL_NS8_OWNER if OPERATIONAL_RUN_ORDINAL==19 else OPERATIONAL_NS7_OWNER if OPERATIONAL_RUN_ORDINAL==18 else OPERATIONAL_NS6_OWNER if OPERATIONAL_RUN_ORDINAL==17 else OPERATIONAL_NS5_OWNER if OPERATIONAL_RUN_ORDINAL==16 else OPERATIONAL_NS4_OWNER if OPERATIONAL_RUN_ORDINAL==15 else
                             OPERATIONAL_NS3_OWNER if OPERATIONAL_RUN_ORDINAL==14 else
                             OPERATIONAL_NS2_OWNER if OPERATIONAL_RUN_ORDINAL==13 else OPERATIONAL_TRANSFER_SUCCESSOR))
        for key in ('failed_clock','failed_selection','failed_cleanup','failed_performance','original_amendment','original_preparation',
                    *(('prior_closeout',) if OPERATIONAL_RUN_ORDINAL in (13,14,15,16,17,18,19,20,21,22,23,24) else ())):
            source=_operational_pin(successor[key])
            if source.is_relative_to(ROOT):copy_input(tree/source.relative_to(ROOT),source.read_bytes())
            else:ns3_external_evidence.append(source)
    if OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24):
        evidence_pin=read(ROOT/OPERATIONAL_ROLES)['_build_metadata']['original_transfer_recovery_evidence']
        source=_operational_pin(evidence_pin,ROOT/'s08-original-transfer-recovery-evidence-r14.json')
        copy_input(tree/source.name,source.read_bytes())
        evidence=read(source)
        for name in ('local_diagnostic','original_failure_stderr','original_request','original_approval'):
            retained=_operational_pin(evidence[name])
            need(retained.is_relative_to(ROOT),'S08_TRANSFER_PRIVATE_EVIDENCE_SCOPE')
            copy_input(tree/retained.relative_to(ROOT),retained.read_bytes())
        preparation_pin=read(ROOT/OPERATIONAL_ROLES)['_build_metadata']['original_transfer_preparation']
        preparation_path=_operational_pin(preparation_pin,ROOT/'s08-original-transfer-preparation-r14.json')
        copy_input(tree/preparation_path.name,preparation_path.read_bytes())
        preparation=read(preparation_path)
        diagnostic=_operational_pin(preparation['diagnostic'],ROOT/'captures/s08-original-transfer-preparation-r14/diagnostic.json')
        copy_input(tree/diagnostic.relative_to(ROOT),diagnostic.read_bytes())
    if _TAIL_SDK_PIN is not None:
        correction=tail_sdk_correction(require_used=True)
        names=[TAIL_SDK_CORRECTION,TAIL_SDK_USED]
        names += [str(Path(correction[key]['path']).relative_to(ROOT))
                  for key in ('stopped','failure_wait','failure_stderr','phase_parent','cleanup')]
        if _TAIL_SDK_REVISION==2:
            names += [str(Path(correction[key]['path']).relative_to(ROOT)) for key in
                      ('predecessor_correction','predecessor_used','retry_failure_wait','retry_failure_stderr','retry_cleanup')]
        for name in names:copy_input(tree/name,(ROOT/name).read_bytes())
    if OPERATIONAL_TAIL_ONLY:
        pins,_,_=completed_operational_claim(import_approval=True)
        for name,pin in pins.items():
            if name != 'used':
                source=Path(pin['path']);copy_input(tree/source.relative_to(ROOT),source.read_bytes())
        for label,owners in [('native-payout',(1,)),('native-onward-received',(1,0)),('final-carol',(2,))]:
            for owner in owners:
                for name in (f's08-{label}-reopened-owner-{owner}-snapshot.json',f'results/state-{label}-{owner}.json'):
                    source=ROOT/name
                    if source.exists():
                        need(source.is_file() and not source.is_symlink(),'S08_TAIL_RETAINED_OBSERVATION_FILE')
                        copy_input(tree/name,source.read_bytes())
        approval=ROOT/'requests/native-onward-approval.json'
        if approval.exists():copy_input(tree/'requests/native-onward-approval.json',approval.read_bytes())
        if OPERATIONAL_RUN_ORDINAL in (10,11,12,13,14,15,16,17,18,19,20,21,22,23,24):
            source=ROOT/'s08-native-observer-tail-build.json'
            copy_input(tree/source.name,source.read_bytes())
    if OPERATIONAL_RUN_ORDINAL>=6:
        names=['s08-five-additional-runs-owner-decision.json','s08-five-additional-runs-started-r8.json']
        for ordinal in range(5,OPERATIONAL_RUN_ORDINAL):
            revision=ordinal+3
            names.extend(f's08-operational-extension-{kind}-r{revision}.json'
                         for kind in ('selection','started','roles','stopped-state','reader-adoption'))
            names.append(f'protected-claim-operational-extension-time-owner-decision-r{revision}.json')
            if ordinal>=6:names.append(f's08-five-further-runs-started-r{revision}.json')
        for name in names:
            source=ROOT/name
            if source.exists():
                need(source.is_file() and not source.is_symlink(),'S08_FURTHER_SAFE_HISTORICAL_METADATA')
                copy_input(tree/name,source.read_bytes())
    # These records select independently reviewed software and public native
    # context. Original request/results/history trees never enter this view.
    for name in ('runtime.json','owners.json','limits.json','controller-parent.json','original-owner-offline.json',C1_SELECTION,C1_SUPPLEMENT,C1_EXECUTION,C1_EXECUTION_CONSUMED,C1_AUTHORITY,C1_AUTHORITY_CONSUMED,C1_PREPROOF,C1_PREPROOF_CONSUMED,'c1-monitor-activation.json',C2_SELECTION,C2_SUPPLEMENT,C2_EXECUTION,C2R_SELECTION,C2R_SUPPLEMENT,C2R_OWNER_DECISION,C2R_FINAL_QUERY,'c2r-failed-actor.json',C2R_EXECUTION,C2R_QUERY_SELECTION,'c2r-status-failed-actor.json',STARTUP_REISSUE_SELECTION,STARTUP_REISSUE_SUPPLEMENT,STARTUP_REISSUE_DECISION,STARTUP_REISSUE_EXECUTION,STARTUP_REISSUE_EXECUTION_2,UNIT2_QUERY_SELECTION,UNIT2_SUPPLEMENT,UNIT2_DECISION,UNIT3_SELECTION,UNIT3_SUPPLEMENT,UNIT3_DECISION,UNIT3_EXECUTION,UNIT3_QUERY,UNIT3_STOPPED,UNIT3_UNKNOWN_EVIDENCE,UNIT4_SELECTION,UNIT4_SUPPLEMENT,UNIT4_DECISION,UNIT4_UNKNOWN,UNIT4_STOPPED,UNIT4_EXECUTION,UNIT4_COMPLETION_SELECTION,UNIT4_COMPLETION_SUPPLEMENT,UNIT4_COMPLETION_DECISION,UNIT4_COMPLETION_STOPPED,UNIT4_COMPLETION_REPLAY,UNIT4_POSTPROOF_SELECTION,UNIT4_POSTPROOF_STOPPED,RETAINED_COMPLETION_SELECTION,RETAINED_COMPLETION_SUPPLEMENT,RETAINED_COMPLETION_DECISION,'retained-completion-headroom-refusal.json',RETAINED_EXECUTION,RETAINED_EXECUTION_STARTED,RETAINED_EXECUTION_STOPPED,'retained-candidate-reconciliation.json','retained-completion-preflight.json',PROTECTED_SELECTION,PROTECTED_CLOCK,PROTECTED_DECISION,PROTECTED_STOPPED,PROTECTED_RECONCILIATION,PROTECTED_QUERY,PROTECTED_READINESS_SELECTION,PROTECTED_READINESS_CLOCK,PROTECTED_READINESS_DECISION,PROTECTED_READINESS_STOPPED,PROTECTED_READINESS_RECONCILIATION,PROTECTED_READINESS_QUERY,PROTECTED_RELEASE_SELECTION,PROTECTED_RELEASE_CLOCK,PROTECTED_RELEASE_DECISION,PROTECTED_RELEASE_STOPPED,PROTECTED_RELEASE_RECONCILIATION,PROTECTED_RELEASE_EXECUTION_SELECTION,PROTECTED_RELEASE_EXECUTION_CLOCK,PROTECTED_RELEASE_EXECUTION_DECISION,PROTECTED_RELEASE_EXECUTION_STOPPED,PROTECTED_RELEASE_EXECUTION_COMPARISON,PROTECTED_HANDOVER_SELECTION,PROTECTED_HANDOVER_CLOCK,PROTECTED_HANDOVER_DECISION,PROTECTED_HANDOVER_STOPPED,PROTECTED_HANDOVER_RECONCILIATION,PROTECTED_RELEASE_QUERY,PROTECTED_HANDOVER_TIME_SELECTION,PROTECTED_HANDOVER_TIME_CLOCK,PROTECTED_HANDOVER_TIME_DECISION,PROTECTED_HANDOVER_TIME_STOPPED,PROTECTED_HANDOVER_QUERY,PROTECTED_HANDOVER_TIME_STARTUP_SELECTION,PROTECTED_HANDOVER_TIME_STARTUP_CLOCK,PROTECTED_HANDOVER_TIME_STARTUP_DECISION,PROTECTED_HANDOVER_TIME_STARTUP_STOPPED,PROTECTED_HANDOVER_TIME_QUERY,*OPERATIONAL_RETAINED_METADATA,OPERATIONAL_BASE_PERMIT,'s08-operational-extension-run5-permit.json',OPERATIONAL_PERMIT,OPERATIONAL_SELECTION,OPERATIONAL_CLOCK,OPERATIONAL_ROLES,OPERATIONAL_STOPPED,OPERATIONAL_DECISION,OPERATIONAL_READER_ADOPTION,OPERATIONAL_HOST_CORRECTION,OPERATIONAL_HOST_USED,OPERATIONAL_HOST_FAILURE,OPERATIONAL_TIME_OWNER,OPERATIONAL_PRIOR_SELECTION,OPERATIONAL_PRIOR_CLOCK,OPERATIONAL_MASTER,OPERATIONAL_PRIOR_RUN,OPERATIONAL_BASE_QUERY):
        source = ROOT/name
        if source.exists():
            need(source.is_file() and not source.is_symlink(),'S08_SAFE_SERVICE_RECORD')
            copy_input(tree/name,source.read_bytes())
    if _OPERATIONAL_PROBE_PIN is not None:
        correction=operational_probe_correction(_OPERATIONAL_PROBE_PIN,require_used=True)
        for name in (OPERATIONAL_PROBE_CORRECTION,OPERATIONAL_PROBE_USED,*correction['evidence_sha256']):
            source=ROOT/name
            need(source.is_file() and not source.is_symlink(),'S08_PROBE_SAFE_SERVICE_RECORD')
            copy_input(tree/name,source.read_bytes())
    if (ROOT/STARTUP_REISSUE_SELECTION).exists():
        selected=read(ROOT/STARTUP_REISSUE_SELECTION);name=selected['context']['predecessor_query_file']
        need(isinstance(name,str) and len(name)<=160
             and re.fullmatch(r'c2r-consumption-reconciliation[a-z0-9.-]*-before\.json',name),
             'S08_STARTUP_REISSUE_QUERY_SAFE_COPY')
        source=ROOT/name
        need(source.is_file() and not source.is_symlink() and source.resolve()==source
             and sha(source)==selected['query_report_sha256']==selected['context']['query_report_sha256'],
             'S08_STARTUP_REISSUE_SELECTED_QUERY_COPY')
        copy_input(tree/name,source.read_bytes())
    for name in ('requests','results','recovery-checks'):
        private_dir(tree/name)
    for name in ('restored','public-contacts','s08-import','recovery-inputs'):
        private_dir(ROOT/name)
    args = ['/usr/bin/bwrap','--ro-bind','/','/','--unshare-user','--unshare-pid','--as-pid-1','--die-with-parent',
            '--dev','/dev','--proc','/proc','--tmpfs','/tmp']
    hidden = set()
    for path in (base.MAIN/'.local',C/'.local'):
        if path not in hidden:
            args += ['--perms','0700','--tmpfs',str(path)]; hidden.add(path)
    directories = set(hidden)
    def directory(path):
        if path in directories or path == Path('/'): return
        directory(path.parent)
        args.extend(['--perms','0700','--dir',str(path)]); directories.add(path)
    def mount(source,destination=None,writable=False):
        destination = source if destination is None else destination
        need(source.is_absolute() and source.exists() and not source.is_symlink()
             and source.resolve() == source,'S08_EXACT_SERVICE_MOUNT')
        directory(destination.parent)
        args.extend(['--bind' if writable else '--ro-bind',str(source),str(destination)])
        if source.is_dir(): directories.add(destination)
    mount(tree,ROOT,True)
    mounted_inputs=[]
    def immutable_mount(path):
        relative=path.relative_to(ROOT);backing=tree/relative
        if not os.path.lexists(backing):
            private_dir(backing.parent);exact(backing,b'')
        raw=observation_file_bytes(backing,allow_empty=True);info=backing.lstat()
        source=observation_file_bytes(path)
        copied={'requests/final-external-bob.json','requests/final-external-bob.retained','core/setup.json'}
        need(raw==(source if str(relative) in copied else b''),'S08_MOUNT_INPUT_UNEXPECTED_BACKING')
        mounted_inputs.append(dict(role=str(relative),source_path=str(path),
            source_sha256=base.hashlib.sha256(source).hexdigest(),
            backing_sha256=base.hashlib.sha256(raw).hexdigest(),
            backing_identity=[info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns]))
        mount(path)
    late_abort_immutable_mounts(immutable_mount)
    if mounted_inputs or copied_inputs:
        exact(view/'mounted-inputs.json',base.encoded(dict(schema='cec-swaps-s08-mounted-inputs-v1',
            root=str(ROOT),tree=str(tree),inputs=mounted_inputs,copied_inputs=[copied_inputs[key] for key in sorted(copied_inputs)])))
    for source in ns3_external_evidence:mount(source)
    mount(view/'control',ROOT/'core/control',True)
    mount(ROOT/'core/data',writable=True)
    for path in (value['path'] for value in roles.values()): mount(Path(path))
    if operational_selected():
        host=operational_host_execution(read(ROOT/OPERATIONAL_ROLES)['_build_metadata'],roles)
        mount(Path(host['driver']['path']))
    btc = core_module()
    for name in ('bitcoin-cli','bitcoind'): mount(btc.TOOLS/name)
    for name in ('manifest.json','engine-genesis.json','pndr-local-authorization.json','profile'):
        mount(ROOT/'native'/name)
    if OPERATIONAL_TAIL_ONLY and OPERATIONAL_RUN_ORDINAL in (10,11,12,13,14,15,16,17,18,19,20,21,22,23,24):
        original_helper=read(ROOT/'runtime.json')['roles']['helper']
        manifest=read(ROOT/'native/manifest.json')
        # Recovery authenticates the original artifact pathname as well as its
        # bytes. Mount the same pin used by the SDK's restored configuration.
        need(original_helper['sha256_hex']==manifest['binaries']['helper']['sha256'],
             'S08_TAIL_ORIGINAL_HISTORY_HELPER')
        mount(_operational_executable_pin(original_helper))
    if _TAIL_SDK_PIN is not None:
        original_sdk=read(ROOT/OPERATIONAL_ROLES)['wallet_test']
        mount(_operational_executable_pin(original_sdk))
    mount(ROOT/'restored',writable=True)
    mount(ROOT/'s08-import',writable=True)
    mount(ROOT/'recovery-inputs')
    mount(ROOT/'clock')
    mount(ROOT/'public-contacts')
    # Existing S04 native recovery explicitly declares these coordinator and
    # archive service capabilities. They contain no client signing factor.
    def endpoint(path):
        # Non-serving adoption checks need the logical capability paths, never
        # a live original service or a fabricated host socket after shutdown.
        if static_preflight:mount(Path('/dev/null'),path)
        else:mount(path,writable=True)
    for name in ('enrollment','own-receive-enrollment','original-recovery-kit',
                 'sa/config','sb/config','ra/config','rb/config'):
        mount(ROOT/'q'/name)
    endpoint(ROOT/'q/c.sock')
    for name in ('sa','sb','ra','rb'):endpoint(ROOT/'q'/name/'m.sock')
    mount(ROOT/'q/routes')
    if OPERATIONAL_RUN_ORDINAL in (15,16,17,18):
        # Alice and Carol use their existing protected owners, in the same
        # private namespace as their authenticated control connection.
        mount(ROOT/'provider-setup-plan');mount(ROOT/'funding-origin');mount(ROOT/'history')
        original_receiving_local_mounts(mount)
        for actor in ('p','r'):
            mount(ROOT/'w'/actor,writable=True)
            mount(ROOT/actor/'c.sock',writable=True)
            for provider in ('sa','sb','ra','rb'):mount(ROOT/actor/provider/'m.sock',writable=True)
    # The supervisor receives only a pin of the selected fixture executable;
    # commands are phase/owner scoped below and cannot execute arbitrary code.
    if static_preflight:return args,view
    parent=selected_service_parent()
    manifest = dict(schema='cec-swaps-s08-core-supervisor-v1',root=str(ROOT),
        wallet=roles['wallet_test'],deadline_monotonic_ns=parent.get('action_deadline_monotonic_ns',parent['deadline_monotonic_ns']),
        parent_sha256=sha(ROOT/(OPERATIONAL_CLOCK if operational_selected() else active_protected_clock_file() if (ROOT/active_protected_selection_file()).exists() else RETAINED_COMPLETION_SUPPLEMENT if (ROOT/RETAINED_COMPLETION_SELECTION).exists() else UNIT4_COMPLETION_SUPPLEMENT if (ROOT/UNIT4_COMPLETION_SELECTION).exists() else UNIT4_SUPPLEMENT if (ROOT/UNIT4_SELECTION).exists() else UNIT3_SUPPLEMENT if (ROOT/UNIT3_SELECTION).exists() else UNIT2_SUPPLEMENT if (ROOT/UNIT2_QUERY_SELECTION).exists() else STARTUP_REISSUE_SUPPLEMENT if (ROOT/STARTUP_REISSUE_SELECTION).exists() else C2R_SUPPLEMENT if (ROOT/C2R_SELECTION).exists() else C2_SUPPLEMENT if (ROOT/C2_SELECTION).exists() else C1_SUPPLEMENT if (ROOT/C1_SELECTION).exists() else 'controller-parent.json')))
    if not (ROOT/STARTUP_REISSUE_SELECTION).exists() and not (ROOT/C2R_SELECTION).exists() and not (ROOT/C2_SELECTION).exists() and (ROOT/C1_EXECUTION).exists():
        validate_c1_execution(read(ROOT/C1_EXECUTION),require_consumed=True)
        manifest['execution_correction_sha256']=sha(ROOT/C1_EXECUTION)
    if not (ROOT/STARTUP_REISSUE_SELECTION).exists() and not (ROOT/C2R_SELECTION).exists() and not (ROOT/C2_SELECTION).exists() and (ROOT/C1_AUTHORITY).exists():
        validate_c1_authority(read(ROOT/C1_AUTHORITY),require_consumed=True)
        manifest['authority_correction_sha256']=sha(ROOT/C1_AUTHORITY)
    if not (ROOT/STARTUP_REISSUE_SELECTION).exists() and not (ROOT/C2R_SELECTION).exists() and not (ROOT/C2_SELECTION).exists() and (ROOT/C1_PREPROOF).exists():
        validate_c1_preproof(read(ROOT/C1_PREPROOF),require_consumed=True)
        manifest['preproof_correction_sha256']=sha(ROOT/C1_PREPROOF)
    if not (ROOT/STARTUP_REISSUE_SELECTION).exists() and not (ROOT/C2R_SELECTION).exists() and (ROOT/C2_SELECTION).exists():manifest['c2_selection_sha256']=sha(ROOT/C2_SELECTION)
    if not (ROOT/STARTUP_REISSUE_SELECTION).exists() and not (ROOT/C2R_SELECTION).exists() and (ROOT/C2_EXECUTION).exists():
        validate_c2_execution(read(ROOT/C2_EXECUTION))
        manifest['execution_correction_sha256']=sha(ROOT/C2_EXECUTION)
    if not (ROOT/STARTUP_REISSUE_SELECTION).exists() and (ROOT/C2R_SELECTION).exists():manifest['c2r_selection_sha256']=sha(ROOT/C2R_SELECTION)
    if not (ROOT/STARTUP_REISSUE_SELECTION).exists() and (ROOT/C2R_EXECUTION).exists():
        validate_c2r_execution(read(ROOT/C2R_EXECUTION))
        manifest['c2r_execution_correction_sha256']=sha(ROOT/C2R_EXECUTION)
    if operational_selected():
        selected=operational_selection();manifest['operational_selection_sha256']=sha(ROOT/OPERATIONAL_SELECTION);manifest['operational_permit_sha256']=selected['permit']['sha256_hex']
        if OPERATIONAL_RUN_ORDINAL>=6:manifest['operational_run_ordinal']=OPERATIONAL_RUN_ORDINAL
        if OPERATIONAL_RUN_ORDINAL==15:manifest['ns4_prestart_correction']=dict(
            path=str(ROOT/OPERATIONAL_NS4_PRESTART_CORRECTION),sha256_hex=OPERATIONAL_NS4_PRESTART_CORRECTION_SHA)
        if OPERATIONAL_RUN_ORDINAL==14:manifest['ns3_prestart_correction']=dict(
            path=str(ROOT/OPERATIONAL_NS3_PRESTART_CORRECTION),sha256_hex=OPERATIONAL_NS3_PRESTART_CORRECTION_SHA)
        if OPERATIONAL_STORE_CORRECTED:manifest['operational_store_correction']=True
        if _TIMING_HOST_PIN is not None:manifest['timing_host_correction']=_TIMING_HOST_PIN
        if OPERATIONAL_TAIL_ONLY:manifest['operational_tail_only']=True
        if _OPERATIONAL_PROBE_PIN is not None:manifest['operational_probe_correction']=_OPERATIONAL_PROBE_PIN
        if _TAIL_SDK_PIN is not None:manifest['tail_sdk_correction']=_TAIL_SDK_PIN
    elif (ROOT/active_protected_selection_file()).exists():
        protected_claim_selection(check_retained=False, readiness=protected_readiness_selected(),release=protected_release_selected(),execution=protected_release_execution_selected(),handover=protected_handover_selected(),handover_time=protected_handover_time_selected(),handover_time_startup=protected_handover_time_startup_selected())
        manifest['protected_claim_selection_sha256']=sha(ROOT/active_protected_selection_file())
    elif (ROOT/RETAINED_COMPLETION_SELECTION).exists():
        retained_completion_selection(check_retained=False);manifest['retained_completion_selection_sha256']=sha(ROOT/RETAINED_COMPLETION_SELECTION)
        if (ROOT/RETAINED_EXECUTION).exists():
            retained_execution_selection(check_retained=False);manifest['retained_execution_sha256']=sha(ROOT/RETAINED_EXECUTION)
    elif (ROOT/UNIT4_COMPLETION_SELECTION).exists():
        manifest['unit4_completion_selection_sha256']=sha(ROOT/UNIT4_COMPLETION_SELECTION)
        if (ROOT/UNIT4_POSTPROOF_SELECTION).exists():
            unit4_postproof_selection(check_retained=False);manifest['unit4_postproof_selection_sha256']=sha(ROOT/UNIT4_POSTPROOF_SELECTION)
    elif (ROOT/UNIT4_SELECTION).exists():
        manifest['unit4_selection_sha256']=sha(ROOT/UNIT4_SELECTION)
        if unit4_execution(check_retained=False) is not None:manifest['unit4_execution_sha256']=sha(ROOT/UNIT4_EXECUTION)
    elif (ROOT/UNIT3_SELECTION).exists():
        manifest['unit3_selection_sha256']=sha(ROOT/UNIT3_SELECTION)
        if unit3_execution() is not None:manifest['unit3_execution_sha256']=sha(ROOT/UNIT3_EXECUTION)
    elif query_only and (ROOT/UNIT2_QUERY_SELECTION).exists():
        unit2_query_selection();manifest.update(query_only=True,unit2_query_selection_sha256=sha(ROOT/UNIT2_QUERY_SELECTION))
    elif query_only:
        validate_c2r_query_selection(read(ROOT/C2R_QUERY_SELECTION))
        manifest['query_selection_sha256']=sha(ROOT/C2R_QUERY_SELECTION)
        manifest['query_only']=True
    if (ROOT/STARTUP_REISSUE_SELECTION).exists():manifest['startup_reissue_selection_sha256']=sha(ROOT/STARTUP_REISSUE_SELECTION)
    if not (ROOT/UNIT2_QUERY_SELECTION).exists() and startup_reissue_execution_path() is not None:
        validate_startup_reissue_execution(read(startup_reissue_execution_path()))
        manifest['startup_reissue_execution_sha256']=sha(startup_reissue_execution_path())
    replace_view(view/'control/selection.json',base.encoded(manifest))
    return args,view


def original_abort_retained_identity(raw):
    """Validate the exact original label/client DATA without opening a wallet."""
    need(re.fullmatch(b'[0-9a-f]{32}',raw) is not None,'S08_ABORT_ORIGINAL_RETAINED_ID')
    local_id=raw.decode('ascii')
    request=read(ROOT/'requests/final-external-bob.json')
    need(request==dict(schema='cec-swaps-s08-command-v1',label='final-external-bob',owner=1,
         operation=dict(op='external',trade_id_hex=C1_TRADE,operation=dict(operation='abort')),drop_native_ack=False),
         'S08_ABORT_ORIGINAL_RETAINED_REQUEST')
    state=ROOT/'restored/bob/owner/client'
    command_path=state/f'{local_id}.request.json';receipt_path=state/f'{local_id}.receipt.json'
    for path in (command_path,receipt_path):
        need(path.is_file() and not path.is_symlink() and path.stat().st_size<=128*1024,
             'S08_ABORT_ORIGINAL_CLIENT_RECORD')
    command=read(command_path);receipt=read(receipt_path)
    need(command['schema']=='cec-wallet-runtime-client-request-v1'
         and command['local_request_id']==local_id
         and command['request']==dict(schema='cec-wallet-runtime-ipc-v1',command=dict(command='swap',operation=request['operation']))
         and re.fullmatch('[0-9a-f]{64}',command['socket_path_sha256_hex']) is not None,
         'S08_ABORT_ORIGINAL_CLIENT_REQUEST')
    # The retained Rust request's field order is preserved by json.loads; this
    # exact ASCII Abort request uses the existing compact serde JSON bytes.
    digest=base.hashlib.sha256(json.dumps(command['request'],separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    need(command['request_sha256_hex']==digest and receipt['schema']=='cec-wallet-runtime-client-receipt-v1'
         and receipt['local_request_id']==local_id and receipt['request_sha256_hex']==digest
         and receipt['phase'] in ('delivery_attempted_unknown','reply_observed'),
         'S08_ABORT_ORIGINAL_CLIENT_RECEIPT')
    return dict(local_request_id=local_id,request_sha256_hex=digest,
                command_sha256_hex=sha(command_path),receipt_sha256_hex=sha(receipt_path))


def collect_original_abort_retained(tree):
    """Preserve the exact label-to-client identity before namespace recreation."""
    source=tree/'requests/final-external-bob.retained'
    if not os.path.lexists(source):return None
    need(source.is_file() and not source.is_symlink() and source.stat().st_size==32,
         'S08_ABORT_ORIGINAL_RETAINED_POINTER')
    raw=source.read_bytes();identity=original_abort_retained_identity(raw)
    destination=ROOT/'requests/final-external-bob.retained'
    exact(destination,raw)
    need(destination.read_bytes()==raw and sha(destination)==sha(source),'S08_ABORT_ORIGINAL_POINTER_READBACK')
    return dict(identity,pointer_sha256_hex=sha(destination))


def mounted_input_roles(view):
    """Validate both host inputs and exact mount backing files after teardown."""
    path=view/'mounted-inputs.json'
    if not os.path.lexists(path):
        need(OPERATIONAL_RUN_ORDINAL not in (22,23,24),'S08_MOUNT_INPUT_DESCRIPTION_REQUIRED')
        return set()
    description=json.loads(observation_file_bytes(path));tree=view/'root'
    need(description['schema']=='cec-swaps-s08-mounted-inputs-v1'
         and description['root']==str(ROOT) and description['tree']==str(tree),
         'S08_MOUNT_INPUT_DESCRIPTION_SCOPE')
    rows=description['inputs'];roles=[row['role'] for row in rows]
    need(len(roles)==len(set(roles)) and (set(roles)==set((*LATE_ABORT_IMMUTABLE_INPUTS,*LATE_ABORT_APPROVAL_INPUTS))
         or (not roles and OPERATIONAL_RUN_ORDINAL==21)),
         'S08_MOUNT_INPUT_FINITE_ROLES')
    if OPERATIONAL_RUN_ORDINAL in (22,23,24):late_abort_static_inputs()
    for row in rows:
        source=ROOT/row['role'];backing=tree/row['role']
        need(row['source_path']==str(source)
             and base.hashlib.sha256(observation_file_bytes(source)).hexdigest()==row['source_sha256'],
             'S08_MOUNT_INPUT_SOURCE_CHANGED')
        raw=observation_file_bytes(backing,allow_empty=True);info=backing.lstat()
        need([info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns]
             ==row['backing_identity'] and base.hashlib.sha256(raw).hexdigest()==row['backing_sha256'],
             'S08_MOUNT_INPUT_BACKING_CHANGED')
    for row in description.get('copied_inputs',[]):
        relative=Path(row['role']);source=ROOT/relative;backing=tree/relative
        need(not relative.is_absolute() and '..' not in relative.parts and row['role'] not in roles
             and (relative.parts[0]=='results' or relative.name.endswith('-snapshot.json'))
             and row['source_path']==str(source),'S08_COPIED_INPUT_SCOPE')
        original=observation_file_bytes(source)
        need(base.hashlib.sha256(original).hexdigest()==row['sha256']
             and observation_file_bytes(backing)==original,'S08_COPIED_INPUT_CHANGED')
        roles.append(row['role'])
    return set(roles)


def collect_observation_result(tree):
    """Promote only this dispatched command, including a refusal as refusal DATA."""
    admission_path=tree/observation_record_name('original-abort-admitted')
    dispatch_path=(tree/observation_record_name('original-abort-dispatched')).with_suffix('.used')
    source=tree/'results/final-external-bob.json'
    if not os.path.lexists(dispatch_path):
        need(not os.path.lexists(source),'S08_OBSERVATION_RESULT_WITHOUT_DISPATCH')
        return
    admitted=json.loads(observation_file_bytes(admission_path))
    dispatch=json.loads(observation_file_bytes(dispatch_path));scope=dispatch['scope']
    identity=original_abort_retained_identity(observation_file_bytes(ROOT/'requests/final-external-bob.retained'))
    need(admitted['run_ordinal']==scope['run_ordinal']==OPERATIONAL_RUN_ORDINAL
         and dispatch['admission_sha256']==sha(admission_path)
         and sha(admission_path)==sha(ROOT/observation_record_name('original-abort-admitted'))
         and admitted['clock_sha256']==scope['selected_clock_sha256']==sha(ROOT/OPERATIONAL_CLOCK)
         and admitted['selection_sha256']==scope['selection_sha256']==sha(ROOT/OPERATIONAL_SELECTION)
         and admitted['request_sha256']==scope['request_sha256']==sha(ROOT/'requests/final-external-bob.json')
         and admitted['original_client_identity']==scope['original_client_identity']==identity
         and admitted['deadline_monotonic_ns']==scope['deadline_monotonic_ns']==dispatch['deadline_monotonic_ns'],
         'S08_OBSERVATION_RESULT_DISPATCH_BINDING')
    diagnostic=tree/'s08-abort-reply-diagnostic.json'
    if os.path.lexists(diagnostic):
        diagnostic_raw=observation_file_bytes(diagnostic)
        value=json.loads(diagnostic_raw)
        need(value['schema']=='cec-swaps-s08-abort-reply-diagnostic-v1'
             and value['request_sha256']==admitted['request_sha256']
             and value['local_request_id']==identity['local_request_id']
             and value['command_request_sha256']==identity['request_sha256_hex']
             and value['scope']=='CURRENT_ATTEMPT_DIAGNOSTIC_NOT_SUCCESS_OR_AUTHORITY',
             'S08_REPLY_DIAGNOSTIC_REQUEST_BINDING')
        destination=observation_attempt_root()/'produced'/diagnostic.name
        observation_directory(destination.parent)
        exact(destination,diagnostic_raw)
    raw=observation_file_bytes(source);result=json.loads(raw)
    need(result['schema']=='cec-swaps-s08-command-result-v1'
         and result['request_sha256']==admitted['request_sha256']
         and result['local_request_id']==identity['local_request_id']
         and result['command_request_sha256']==identity['request_sha256_hex']
         and result['response']['status'] in ('observed','refused','deferred','stopped','unknown'),
         'S08_OBSERVATION_RESULT_SCHEMA_AND_REQUEST')
    completion=None
    if result['response']['status']=='observed':
        # A rename can publish bytes before a final fsync/readback/deadline
        # failure. Sampled bytes alone do not establish successful completion.
        # Reuse the actual Capture.call exit for this single consumed attempt;
        # never infer success from the diagnostic or a healthy actor Stop.
        label=f's08-command-final-external-bob-tail-r{OPERATIONAL_RUN_ORDINAL+3}'
        folder=ROOT/'captures'/label
        wait_path=folder/'wait.json';process_path=folder/'process.json'
        need(wait_path.is_file() and process_path.is_file(),'S08_REPLY_PHASE_COMPLETION_REQUIRED')
        wait=json.loads(observation_file_bytes(wait_path))
        process=json.loads(observation_file_bytes(process_path))
        need(wait==dict(actual_exit=0,completed_without_native_ready=False,timed_out=False)
             and process['label']==process['capture']==label,
             'S08_REPLY_PHASE_COMPLETION_REQUIRED')
        completion=dict(capture=label,wait_sha256=sha(wait_path),process_sha256=sha(process_path))
    destination=observation_result_path();observation_directory(destination.parent)
    exact(destination,raw)
    exact(destination.with_suffix('.binding.json'),base.encoded(dict(
        schema='cec-swaps-s08-observation-result-binding-v1',attempt=observation_attempt_tag(),
        result_sha256=sha(destination),source_path=str(source),admission_sha256=sha(admission_path),
        dispatch_sha256=sha(dispatch_path),clock_sha256=admitted['clock_sha256'],
        selection_sha256=admitted['selection_sha256'],request_sha256=admitted['request_sha256'],
        status=result['response']['status'],phase_completion=completion)))


def selected_observation_result():
    path=observation_result_path()
    if not os.path.lexists(path):return path
    binding=json.loads(observation_file_bytes(path.with_suffix('.binding.json')))
    tree=observation_service_view()/'root'
    # Recheck the exact original dispatch and bytes; collection is idempotent.
    collect_observation_result(tree)
    need(binding['attempt']==observation_attempt_tag() and binding['result_sha256']==sha(path),
         'S08_OBSERVATION_SELECTED_RESULT')
    return path


def observation_source_failure():
    if OPERATIONAL_RUN_ORDINAL not in (21,22,23,24):return None
    config_path=ROOT/observation_record_name('public-source')
    if not os.path.lexists(config_path):return None
    captured=observation_capture_root(json.loads(observation_file_bytes(config_path)))
    failures=sorted(captured.glob('failure-*.json'))
    if not failures:return None
    first=json.loads(observation_file_bytes(failures[0]))
    return RuntimeError('S08_PUBLIC_SOURCE_FIRST_CAUSE: '+first['error_type']+': '+first['code'])


class CoreService:
    """Real Core and replacement owner share a private PID namespace.

    The original controller and all original private actors are outside it.
    Core's real /proc executable/arguments and unchanged config checks work;
    there is no process-root alias back to an original actor filesystem.
    """
    def __init__(self,journey):
        self.journey,self.btc = journey,journey.btc
        self.client = self.btc.LocalCore(ROOT)
        self.process = None
    def __getattr__(self,name): return getattr(self.client,name)
    def __enter__(self):
        args,self.view = service_mounts(self.journey.roles,query_only=getattr(self.journey,'query_only',False))
        args += [sys.executable,'-B',str(C/'scripts/swaps-s08.py'),'_core-supervisor']
        self.process,self.folder = self.journey.capture.spawn('s08-core-private-service',args,dict(PATH='/usr/bin:/bin',PYTHONDONTWRITEBYTECODE='1'))
        deadline = min(self.journey.capture.deadline_ns,time.monotonic_ns()+90*10**9)
        while True:
            need(self.process.poll() is None,'S08_CORE_SUPERVISOR_TERMINAL')
            try:
                need(self.client.rpc('getblockhash',['0']) == self.btc.GENESIS,'S08_ORIGINAL_CORE_GENESIS')
                self.client.validate()
                need((self.view/'control/service.sock').is_socket(),'S08_CORE_SUPERVISOR_SOCKET')
                break
            except (RuntimeError,subprocess.TimeoutExpired):
                need(time.monotonic_ns() < deadline,'S08_CORE_SUPERVISOR_START_TIMEOUT'); time.sleep(.2)
        return self
    def __exit__(self,exc_type=None,exc=None,tb=None):
        if self.process is None:return
        # The selected wallet phase owns actor Stop and its terminal report.
        # Capture that DATA before dismantling the serving namespace, including
        # failed phases; missing reports remain missing, never successful Stop.
        errors=[]
        def attempt(stage,action):
            try:action()
            except BaseException as error:errors.append((stage,error))
        if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24):
            attempt('provider_terminal',self.journey.intake_provider_teardown)
        before_teardown=self.journey.c1 and OPERATIONAL_RUN_ORDINAL in (14,15,16,17,18,19,20,21,22,23,24)
        if before_teardown:attempt('collection_before_teardown',self.collect)
        def stop():
            try:
                if self.process.poll() is None:
                    try:self.client.rpc('stop')
                    except (RuntimeError,subprocess.TimeoutExpired):pass
                    try:self.process.wait(timeout=45)
                    except subprocess.TimeoutExpired:self.journey.capture.stop_one(self.process)
            finally:
                if self.process.poll() is None:self.journey.capture.stop_one(self.process)
        attempt('service_stop',stop)
        attempt('service_stopped',lambda:need(self.process.poll() is not None,'S08_PRIVATE_CORE_SERVICE_STOPPED'))
        if self.journey.c1:attempt('collection_after_teardown',self.collect)
        source_cause=None
        if errors or exc is not None:
            try:source_cause=observation_source_failure()
            except Exception as error:errors.append(('source_failure_lookup',error))
            primary=source_cause or exc
            evidence=dict(primary=(dict(type=type(primary).__name__,error=str(primary)) if primary is not None else
                dict(stage=errors[0][0],type=type(errors[0][1]).__name__,error=str(errors[0][1]))),
                secondary=[dict(stage=stage,type=type(error).__name__,error=str(error)) for stage,error in errors],
                service_stopped=self.process.poll() is not None)
            if source_cause is not None and exc is not None:
                evidence['secondary'].insert(0,dict(stage='phase',type=type(exc).__name__,error=str(exc)))
            self.collection_outcome=evidence
            try:persist_freshness_record(self.view/('collection-failure-'+str(time.monotonic_ns())+'.json'),evidence)
            except Exception as error:
                print(json.dumps(dict(evidence,persistence_error=str(error))),file=sys.stderr,flush=True)
            if source_cause is not None:raise source_cause from exc
            if exc is None:raise errors[0][1]
        return False
    def collect_after_phase(self,primary=None):
        source_cause=None
        if primary is not None:
            try:source_cause=observation_source_failure()
            except Exception as error:primary.add_note('S08_SOURCE_FAILURE_LOOKUP: '+str(error))
        try:self.collect()
        except BaseException as secondary:
            cause=primary
            try:cause=observation_source_failure() or cause
            except Exception as diagnostic_error:
                secondary.add_note('S08_SOURCE_FAILURE_LOOKUP: '+str(diagnostic_error))
            if cause is None:raise
            evidence=dict(primary=dict(type=type(cause).__name__,error=str(cause)),
                secondary=dict(type=type(secondary).__name__,error=str(secondary)))
            cause.add_note('S08_COLLECTION_SECONDARY: '+str(secondary))
            try:persist_freshness_record(self.view/('phase-collection-failure-'+str(time.monotonic_ns())+'.json'),evidence)
            except Exception as error:cause.add_note('S08_COLLECTION_RECORD_FAILURE: '+str(error))
            if cause is not primary:raise cause from secondary
        else:
            if source_cause is not None:raise source_cause from primary
    def sync_input(self,name):
        source = ROOT/name
        need(source.is_file() and not source.is_symlink(),'S08_SELECTED_SERVICE_INPUT')
        if OPERATIONAL_RUN_ORDINAL in (22,23,24) and str(name) in (*LATE_ABORT_IMMUTABLE_INPUTS,*LATE_ABORT_APPROVAL_INPUTS):
            # The selected namespace already binds this exact input. Replacing
            # even identical bytes changes the backing inode pinned by collection.
            need(str(name) in mounted_input_roles(self.view),'S08_SELECTED_MOUNT_INPUT')
            return
        replace_view(self.view/'root'/name,source.read_bytes())
    def collect(self):
        tree = self.view/'root'
        inputs=mounted_input_roles(self.view)
        collect_original_abort_retained(tree)
        if OPERATIONAL_RUN_ORDINAL in (21,22,23,24):collect_observation_result(tree)
        if OPERATIONAL_TAIL_ONLY:
            approval=tree/'requests/native-onward-approval.json'
            if approval.exists():
                need(approval.is_file() and not approval.is_symlink(),'S08_TAIL_APPROVAL_FILE')
                exact(ROOT/'requests/native-onward-approval.json',approval.read_bytes())
        for source in list((tree/'results').glob('*'))+list(tree.glob('s08-*-snapshot.json'))+list(tree.glob('s08-*-actor.json'))+list(tree.glob('core-loss-preflight.json'))+list(tree.glob('monitor-completion.json'))+list(tree.glob('package-activation.json'))+list(tree.glob('s08-c1-*.json'))+list(tree.glob('c1-*.json'))+list(tree.glob('c2-*.json'))+list(tree.glob('c2r-*.json'))+list(tree.glob('startup-reissue-*.json'))+list(tree.glob('unit2-consumption-reconciliation*.json'))+list(tree.glob('unit3-recovery-preflight*.json'))+list(tree.glob('unit4-recovery-preflight*.json'))+list(tree.glob('unit4-consumption-reconciliation*.json'))+list(tree.glob('retained-completion-preflight*.json'))+list(tree.glob('retained-candidate-reconciliation*.json'))+list(tree.glob(PROTECTED_QUERY))+list(tree.glob(PROTECTED_READINESS_QUERY))+list(tree.glob(PROTECTED_RELEASE_QUERY))+list(tree.glob(PROTECTED_HANDOVER_QUERY))+list(tree.glob(PROTECTED_HANDOVER_TIME_QUERY))+list(tree.glob(OPERATIONAL_QUERY))+list(tree.glob('s08-obs[2356]-*.json'))+list(tree.glob('s08-obs[2356]-*.used'))+list(tree.glob('s08-intake-core-freshness-r2[4567].*'))+list((tree/'executor-stderr').glob('abort-schedule-failure-*.json')):
            relative=str(source.relative_to(tree))
            if relative in inputs:continue
            if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and relative=='results/final-external-bob.json':continue
            need(OPERATIONAL_RUN_ORDINAL not in (21,22,23,24) or source.parent!=tree/'results',
                 'S08_OBSERVATION_UNEXPECTED_RESULT_OUTPUT')
            need(source.is_file() and not source.is_symlink(),'S08_SERVICE_RESULT_FILE')
            need(source.stat().st_size>0,'S08_SERVICE_RESULT_EMPTY')
            attempt_output=(OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and
                            (source.parent==tree/'results' or source.name.endswith(('-actor.json','-snapshot.json'))))
            destination = (observation_attempt_root()/'produced' if attempt_output else ROOT)/source.relative_to(tree)
            if attempt_output:observation_directory(destination.parent)
            if destination.exists(): need(destination.read_bytes() == source.read_bytes(),'S08_ORIGINAL_RESULT_UNCHANGED')
            else: exact(destination,source.read_bytes())


def bind_control_socket(channel,directory):
    # AF_UNIX bounds the supplied sockaddr, including parent directories.
    # Resolve only the fixed socket basename after entering the checked mount.
    with contextlib.chdir(directory):channel.bind('service.sock')


def connect_control_socket(channel,directory):
    with contextlib.chdir(directory):channel.connect('service.sock')


def prepare_control_socket(directory):
    """Remove only the fixed private control endpoint after a refused probe."""
    directory=Path(directory)
    need(directory==ROOT/'core/control' and directory.resolve()==directory,
         'S08_CORE_CONTROL_DIRECTORY')
    descriptor=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        parent=os.fstat(descriptor)
        need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid()
             and parent.st_mode&0o777==0o700,'S08_CORE_CONTROL_PRIVATE_DIRECTORY')
        try:before=os.stat('service.sock',dir_fd=descriptor,follow_symlinks=False)
        except FileNotFoundError:return False
        need(stat.S_ISSOCK(before.st_mode) and before.st_uid==os.geteuid()
             and not before.st_mode&0o077,'S08_CORE_CONTROL_SOCKET_METADATA')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
            probe.settimeout(.2)
            with contextlib.chdir(directory):
                current=os.stat('.')
                need((current.st_dev,current.st_ino)==(parent.st_dev,parent.st_ino),
                     'S08_CORE_CONTROL_DIRECTORY_CHANGED')
                result=probe.connect_ex('service.sock')
        need(result==errno.ECONNREFUSED,'S08_CORE_CONTROL_SOCKET_LIVE_OR_UNCERTAIN')
        current=directory.lstat()
        need((current.st_dev,current.st_ino,current.st_mode,current.st_uid)==
             (parent.st_dev,parent.st_ino,parent.st_mode,parent.st_uid),
             'S08_CORE_CONTROL_DIRECTORY_CHANGED')
        after=os.stat('service.sock',dir_fd=descriptor,follow_symlinks=False)
        fields=lambda info:(info.st_dev,info.st_ino,info.st_mode,info.st_uid,
                            info.st_mtime_ns,info.st_ctime_ns)
        need(fields(before)==fields(after),'S08_CORE_CONTROL_SOCKET_CHANGED')
        os.unlink('service.sock',dir_fd=descriptor)
        return True
    finally:os.close(descriptor)


def read_message(stream,maximum=131072):
    header = bytearray()
    while len(header) < 8:
        part = stream.recv(8-len(header)); need(part,'S08_SUPERVISOR_FRAME'); header.extend(part)
    length = int.from_bytes(header,'big'); need(0 < length <= maximum,'S08_SUPERVISOR_BOUND')
    data = bytearray()
    while len(data) < length:
        part = stream.recv(min(65536,length-len(data))); need(part,'S08_SUPERVISOR_FRAME');data.extend(part)
    return json.loads(data)


def send_message(stream,value):
    data = base.encoded(value);stream.sendall(len(data).to_bytes(8,'big')+data)


def receive_executor_request(connection):
    fds=array.array('i')
    marker,ancillary,flags,_=connection.recvmsg(1,socket.CMSG_SPACE(fds.itemsize))
    if not marker:return None,[]
    need(marker == b'E' and not flags,'S08_SUPERVISOR_FD_FRAME')
    for level,kind,payload in ancillary:
        need(level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS,'S08_SUPERVISOR_FD_KIND')
        fds.frombytes(payload[:len(payload)-(len(payload)%fds.itemsize)])
    need(len(fds) <= 1,'S08_SUPERVISOR_ONE_READY_FD')
    return read_message(connection),list(fds)


def send_executor_request(connection,request,fds):
    ancillary=[] if not fds else [(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',fds))]
    connection.sendmsg([b'E'],ancillary);send_message(connection,request)


OWNER_STOP_GRACE_SECONDS = 15
OWNER_STOP_REQUEST = {'operation':'owner_stop'}


def receive_owner_stop(channel):
    """Read one exact closed frame within a whole-frame transport deadline."""
    encoded=base.encoded(OWNER_STOP_REQUEST)
    expected=len(encoded).to_bytes(8,'big')+encoded
    pending=bytearray();deadline=time.monotonic()+1
    previous=channel.gettimeout()
    try:
        while len(pending)<len(expected):
            remaining=deadline-time.monotonic()
            need(remaining>0,'S08_CLOSED_OWNER_STOP_FRAME_TIMEOUT')
            channel.settimeout(remaining)
            part=channel.recv(len(expected)-len(pending))
            need(part,'S08_CLOSED_OWNER_STOP_FRAME_EOF');pending.extend(part)
            need(expected.startswith(pending),'S08_CLOSED_OWNER_STOP_FRAME')
    finally:channel.settimeout(previous)


OWNER_ACTOR_FIELDS = ('CEC_SWAPS_S08_ACTOR_SESSION','CEC_SWAPS_S08_ACTOR_PHASE','CEC_SWAPS_S08_ACTOR_OWNER')
OWNER_ONE_PHASES = {'command','transfer','monitor-tick','monitor-idle','monitor-successor-activate',
    'monitor-successor-reconcile','completion-authorize','completion-continue','c2r-recovery-preflight',
    'c2r-recovery-continue','c2r-consumption-reconcile','startup-reissue-preflight','startup-reissue-continue',
    'startup-reissue-unit2-consumption-reconcile','unit3-recovery-preflight','unit3-recovery-continue',
    'unit4-recovery-preflight','unit4-recovery-continue','retained-completion-continue','protected-claim-continue',
    'operational-extension-continue','recovery-restore-to-fence','recovery-resume-to-fence',
    'recovery-guard-refusal','recovery-resume'}


def execution_owner_context(env):
    """Derive the actor once from the already validated phase and request."""
    need(not any(key in env for key in OWNER_ACTOR_FIELDS),'S08_ACTOR_CONTEXT_NOT_CALLER_SELECTED')
    phase=env.get('CEC_SWAPS_S08_PHASE')
    if phase=='snapshot':
        owner=env.get('CEC_SWAPS_S08_OWNER')
        need(owner in ('0','1','2'),'S08_ACTOR_SNAPSHOT_OWNER')
        need(owner=='1' or (owner,env.get('CEC_SWAPS_S08_LABEL')) in
             (('0','native-onward-received'),('2','final-carol')),'S08_ACTOR_SELECTED_SNAPSHOT')
    elif phase in OWNER_ONE_PHASES:
        owner='1'
        if phase in ('command','transfer'):
            request=Path(env['CEC_SWAPS_S08_REQUEST'])
            need(request.parent==ROOT/'requests' and read(request)['owner']==1,'S08_ACTOR_REQUEST_OWNER')
    else:return None
    return dict(CEC_SWAPS_S08_ACTOR_SESSION=os.urandom(16).hex(),
        CEC_SWAPS_S08_ACTOR_PHASE=phase,CEC_SWAPS_S08_ACTOR_OWNER=owner)


def stop_serving_owner(wallet,context,timeout=14):
    """Stop this request's exact actor from inside its original PID namespace."""
    need(type(context) is dict and set(context)==set(OWNER_ACTOR_FIELDS)
         and re.fullmatch('[0-9a-f]{32}',context['CEC_SWAPS_S08_ACTOR_SESSION']) is not None
         and ((context['CEC_SWAPS_S08_ACTOR_PHASE']=='snapshot' and context['CEC_SWAPS_S08_ACTOR_OWNER'] in ('0','1','2'))
              or (context['CEC_SWAPS_S08_ACTOR_PHASE'] in OWNER_ONE_PHASES and context['CEC_SWAPS_S08_ACTOR_OWNER']=='1')),
         'S08_OWNER_STOP_EXACT_ACTOR_CONTEXT')
    need(0<timeout<=14,'S08_OWNER_STOP_FINITE_REMAINING_GRACE')
    result=subprocess.run([wallet['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1'],
        env={'PATH':'/usr/bin:/bin','RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
             'CEC_SWAPS_S08_ROOT':str(ROOT),'CEC_SWAPS_S08_PHASE':'owner-stop',**context},
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True,timeout=timeout)
    if result.returncode!=0 or b'SWAPS_S08_PHASE_PASS' not in result.stdout:
        folder=ROOT/'executor-stderr';private_dir(folder)
        exact(folder/('owner-stop-'+context['CEC_SWAPS_S08_ACTOR_SESSION']+'.stderr'),result.stderr)
        exact(folder/('owner-stop-'+context['CEC_SWAPS_S08_ACTOR_SESSION']+'.stdout'),result.stdout)
        raise RuntimeError('S08_OWNER_STOP_REFUSED_OR_UNKNOWN')


def late_abort_first_cause(outer):
    """Recover the selected guest's durable cause across outer Deadline/Frame."""
    if OPERATIONAL_RUN_ORDINAL not in (22,23,24):return None
    paths=set((ROOT/'executor-stderr').glob('abort-schedule-failure-*.json'))
    # The executor already has the local spool; a failed setup may precede its
    # selection mount. Diagnostics must not replace that first cause.
    if (ROOT/OPERATIONAL_SELECTION).exists():
        paths.update((observation_service_view()/'root/executor-stderr').glob('abort-schedule-failure-*.json'))
    records=[]
    for path in paths:
        need(path.is_file() and not path.is_symlink() and path.stat().st_size<=128*1024,
             'S08_LATE_ABORT_FAILURE_RECORD')
        record=read(path)
        if record.get('run_ordinal')!=OPERATIONAL_RUN_ORDINAL:continue
        if (ROOT/OPERATIONAL_CLOCK).exists():
            need(record['selected_clock_sha256']==sha(ROOT/OPERATIONAL_CLOCK),'S08_LATE_ABORT_FAILURE_CLOCK')
        records.append((record['monotonic_ns'],record['error']))
    if not records:return None
    return RuntimeError('S08_LATE_ABORT_FIRST_CAUSE: '+min(records)[1]+'; outer='+type(outer).__name__+': '+str(outer))


def execute_bounded_wallet(wallet,env,fds,timeout,control=None,late_schedule=None,core=None):
    """One direct child in Core's user/PID namespace, with bounded pipes."""
    import selectors
    need(len(fds) <= 1,'S08_EXECUTOR_ONE_READY_FD')
    deadline=time.monotonic()+timeout
    if 'CEC_NAM_PHASE_DEADLINE_NS' in env:deadline=min(deadline,int(env['CEC_NAM_PHASE_DEADLINE_NS'])/10**9)
    schedule_parent=schedule_child=None
    context=execution_owner_context(env)
    if late_schedule is not None:
        late_schedule=dict(late_schedule,owner_actor_context=context)
        need(not fds and core is not None,'S08_LATE_ABORT_NO_READY_FD')
        schedule_parent,schedule_child=socket.socketpair()
        env={**env,'CEC_SWAPS_S08_ABORT_SCHEDULE_FD':str(schedule_child.fileno()),
             'CEC_SWAPS_S08_ABORT_SCHEDULE_SCOPE':base.encoded(late_schedule).decode()}
    if context is not None:env={**env,**context}
    phase_name=env.get('CEC_SWAPS_S08_PHASE','wallet')
    need(re.fullmatch(r'[a-z0-9-]{1,80}',phase_name) is not None,'S08_EXECUTOR_SAFE_SPOOL_PHASE')
    spool_dir=ROOT/'executor-stderr';private_dir(spool_dir)
    spool=os.open(spool_dir/(phase_name+'-'+os.urandom(16).hex()+'.stderr'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    def ready_fd():
        if fds:
            if fds[0] != 3:
                os.dup2(fds[0],3);os.close(fds[0])
            os.set_inheritable(3,True)
    argv=[wallet['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1']
    # FD3 is the anonymous executor transport in this process. In the child it
    # is replaced with nativeReady (when present), and every duplicate closes.
    keep=tuple(set(fds)|({3} if fds else set())|({schedule_child.fileno()} if schedule_child else set()))
    try:
        process=subprocess.Popen(argv,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            close_fds=True,pass_fds=keep,preexec_fn=ready_fd if fds else None)
    except BaseException:
        os.close(spool)
        if schedule_parent is not None:schedule_parent.close();schedule_child.close()
        raise
    if schedule_child is not None:schedule_child.close()
    buffers={'stdout':bytearray(),'stderr':bytearray()}
    selector=selectors.DefaultSelector()
    selector.register(process.stdout,selectors.EVENT_READ,'stdout');selector.register(process.stderr,selectors.EVENT_READ,'stderr')
    if control is not None:selector.register(control,selectors.EVENT_READ,'control')
    if schedule_parent is not None:selector.register(schedule_parent,selectors.EVENT_READ,'abort_schedule')
    schedule_handled=[False];schedule_failure=None
    stop_requested=False
    def request_owner_stop():
        if process.poll() is not None:return
        try:
            need(context is not None,'S08_OWNER_STOP_NO_SELECTED_ACTOR')
            stop_serving_owner(wallet,context,timeout=min(14,max(.001,deadline-time.monotonic())))
        except (RuntimeError,subprocess.TimeoutExpired):
            # Natural terminal completion can remove IPC while Stop races it.
            # Preserve that actual exit/report; an active child still fails.
            if process.poll() is None:raise
    try:
        while any(key.data not in ('control','abort_schedule') for key in selector.get_map().values()):
            remaining=deadline-time.monotonic()
            if remaining<=0 and not stop_requested:
                need(control is not None,'S08_EXECUTOR_ORIGINAL_COMMAND_DEADLINE')
                stop_requested=True
                # Cleanup is finite and grants no further action time. Stop
                # still works when the original action clock has expired.
                deadline=time.monotonic()+OWNER_STOP_GRACE_SECONDS
                request_owner_stop()
                remaining=deadline-time.monotonic()
            need(remaining > 0,'S08_EXECUTOR_OWNER_STOP_TERMINAL_TIMEOUT')
            for key,_ in selector.select(min(1,remaining)):
                if key.data=='abort_schedule':
                    try:receive_late_abort_schedule(schedule_parent,late_schedule,core,schedule_handled)
                    except Exception as error:
                        # Close without ACK so the actor refuses normally and
                        # emits its authenticated Stop/terminal before teardown.
                        schedule_failure=type(error).__name__+': '+str(error)
                        persist_freshness_record(spool_dir/('abort-schedule-failure-'+str(time.monotonic_ns())+'.json'),
                            dict(scope_sha256=base.hashlib.sha256(base.encoded(late_schedule)).hexdigest(),error=schedule_failure,
                                run_ordinal=late_schedule['run_ordinal'],selected_clock_sha256=late_schedule['selected_clock_sha256'],
                                monotonic_ns=time.monotonic_ns()))
                    selector.unregister(schedule_parent);schedule_parent.close();schedule_parent=None
                    continue
                if key.data=='control':
                    receive_owner_stop(control)
                    # The broker and guest may observe the same deadline in
                    # either order. A duplicate Stop does not restart grace.
                    if not stop_requested:
                        stop_requested=True
                        deadline=time.monotonic()+OWNER_STOP_GRACE_SECONDS
                        request_owner_stop()
                    continue
                part=os.read(key.fileobj.fileno(),65536)
                if not part:selector.unregister(key.fileobj);continue
                buffers[key.data].extend(part)
                need(sum(len(value) for value in buffers.values()) <= 8*1024*1024,'S08_SUPERVISOR_OUTPUT_BOUND')
                if key.data=='stderr':
                    need(os.write(spool,part)==len(part),'S08_EXECUTOR_COMPLETE_PRIVATE_STDERR_WRITE');os.fsync(spool)
        code=process.wait(timeout=max(.001,deadline-time.monotonic()))
        need(schedule_failure is None,'S08_LATE_ABORT_SCHEDULING_REFUSED_AFTER_ACTOR_TERMINAL: '+str(schedule_failure))
        return dict(code=code,stdout=base64.b64encode(buffers['stdout']).decode(),stderr=base64.b64encode(buffers['stderr']).decode())
    except BaseException as outer:
        if schedule_failure is not None:
            raise RuntimeError('S08_LATE_ABORT_FIRST_CAUSE: '+schedule_failure+'; outer='+type(outer).__name__+': '+str(outer)) from outer
        raise
    finally:
        selector.close()
        if schedule_parent is not None:schedule_parent.close()
        if process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        process.stdout.close();process.stderr.close();os.close(spool)


def execute_wallet_request(selection,request,fds,control=None,core=None):
    """Guest receiver validation and bounded execution, shared by offline composition."""
    timeout=min(float(request['timeout']),(selection['deadline_monotonic_ns']-time.monotonic_ns())/10**9)
    need(0 < timeout <= 7200,'S08_EXECUTOR_FINITE_COMMAND')
    require_service_selection(selection)
    require_intake_only_phase(request['env']['CEC_SWAPS_S08_PHASE'],request['env'])
    require_c1_env(request['env'])
    if selection.get('unit2_query_selection_sha256'):
        require_unit2_query_env(request['env']);need(not fds,'S08_UNIT2_QUERY_NO_READY_FD')
    elif selection.get('query_only'):
        need(request['env'].get('CEC_SWAPS_S08_C2R_QUERY_SELECTION')==str(ROOT/C2R_QUERY_SELECTION)
             and request['env']['CEC_SWAPS_S08_PHASE']=='c2r-consumption-reconcile','S08_C2R_QUERY_EXECUTOR_ONLY')
    env={'PATH':'/usr/bin:/bin','RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',**request['env']}
    if fds:env.update(CEC_NAM_NATIVE_READY_FD='3',CEC_NAM_NATIVE_READY_LAUNCHER='bwrap-private-pid')
    scope=late_abort_schedule_scope(selection,env)
    if scope is not None:
        need(not fds,'S08_OBS2_NO_FINANCIAL_READY_FD')
        persist_freshness_record((ROOT/observation_record_name('original-abort-dispatched')).with_suffix('.used'),dict(
            schema='cec-swaps-s08-obs2-original-abort-dispatched-v1',
            admission_sha256=sha(ROOT/observation_record_name('original-abort-admitted')),
            scope=scope,deadline_monotonic_ns=scope['deadline_monotonic_ns']))
    return execute_bounded_wallet(selection['wallet'],env,fds,timeout,control,scope,core)


def core_executor():
    """Persistent masked namespace: Core and every wallet share real provenance."""
    os.umask(0o077)
    channel=socket.socket(fileno=3)
    selection=read_message(channel)
    need(selection['schema'] == 'cec-swaps-s08-core-supervisor-v1' and selection['root'] == str(ROOT)
         and sha(Path(selection['wallet']['path'])) == selection['wallet']['sha256_hex'],'S08_EXECUTOR_EXACT_SOFTWARE_SELECTION')
    require_service_selection(selection)
    btc=core_module()
    with btc.LocalCore(ROOT) as core:
        if core.wallet not in core.rpc('listwallets'):core.rpc('loadwallet',[core.wallet])
        while core.process.poll() is None:
            remaining=(selection['deadline_monotonic_ns']-time.monotonic_ns())/10**9
            need(remaining > 0,'S08_ORIGINAL_EXECUTOR_DEADLINE')
            readable,_,_=select.select([channel],[],[],min(.5,remaining))
            if not readable:continue
            channel.settimeout(min(30,remaining))
            request,fds=receive_executor_request(channel)
            if request is None:break
            try:
                send_message(channel,execute_wallet_request(selection,request,fds,channel,core))
            finally:
                for fd in fds:os.close(fd)
    channel.close()


def require_supervisor_env_scope(env):
    allowed={'CEC_SWAPS_S08_ROOT','CEC_SWAPS_S08_PHASE','CEC_SWAPS_S08_HEIGHT','CEC_SWAPS_S08_REQUEST',
        'CEC_SWAPS_S08_OWNER','CEC_SWAPS_S08_LABEL','CEC_SWAPS_S08_TRADE','CEC_NAM_PHASE_DEADLINE_NS',
        'CEC_NAM_NATIVE_READY_NONCE','CEC_NAM_NATIVE_READY_DEADLINE_NS','CEC_NAM_NATIVE_READY_CONTROLLER_PID',
        'CEC_SWAPS_S08_C1_SUPPLEMENT','CEC_SWAPS_S08_C1_EXECUTION_CORRECTION','CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION','CEC_SWAPS_S08_C1_PREPROOF_CORRECTION','CEC_SWAPS_S08_C2_SELECTION','CEC_SWAPS_S08_C2_SUPPLEMENT','CEC_SWAPS_S08_C2_EXECUTION_CORRECTION','CEC_SWAPS_S08_C2R_SELECTION','CEC_SWAPS_S08_C2R_SUPPLEMENT','CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION','CEC_SWAPS_S08_C2R_QUERY_SELECTION','CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION','CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT','CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION','CEC_SWAPS_S08_UNIT2_QUERY_SELECTION','CEC_SWAPS_S08_UNIT2_SUPPLEMENT','CEC_SWAPS_S08_UNIT3_SELECTION','CEC_SWAPS_S08_UNIT3_SUPPLEMENT','CEC_SWAPS_S08_UNIT3_EXECUTION_CORRECTION','CEC_SWAPS_S08_UNIT4_SELECTION','CEC_SWAPS_S08_UNIT4_SUPPLEMENT','CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION','CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION','CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT','CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION','CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION','CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT','CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION','CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION','CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK',*OPERATIONAL_ENVS}
    if _TAIL_SDK_PIN is not None:
        allowed.update(('CEC_SWAPS_S08_TAIL_SDK_CORRECTION','CEC_SWAPS_S08_TAIL_SDK_CORRECTION_SHA256'))
    if _TIMING_HOST_PIN is not None:
        allowed.update(('CEC_SWAPS_S08_TIMING_HOST_CORRECTION','CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256'))
        need(env.get('CEC_SWAPS_S08_TIMING_HOST_CORRECTION')==_TIMING_HOST_PIN['path']
             and env.get('CEC_SWAPS_S08_TIMING_HOST_CORRECTION_SHA256')==_TIMING_HOST_PIN['sha256_hex'],
             'S08_SUPERVISOR_TIMING_HOST_PIN')
    need(set(env) <= allowed and env.get('CEC_SWAPS_S08_ROOT') == str(ROOT),'S08_SUPERVISOR_ENV_SCOPE')


def broker_executor_request(selection,connection,parent,remaining):
    """Actual private supervisor receiver and handoff; also used by the rehearsal."""
    request,fds=receive_executor_request(connection)
    if request is None:
        need(not fds,'S08_SUPERVISOR_EMPTY_CONNECTION_FD')
        return  # A live-endpoint probe sends no command or FD.
    try:
        need(set(request) == {'env','timeout'} and isinstance(request['env'],dict),'S08_SUPERVISOR_TYPED_REQUEST')
        env=request['env']
        require_supervisor_env_scope(env)
        require_service_selection(selection)
        require_intake_only_phase(env['CEC_SWAPS_S08_PHASE'],env)
        require_c1_env(env)
        if selection.get('unit2_query_selection_sha256'):
            require_unit2_query_env(env);need(not fds,'S08_UNIT2_QUERY_NO_READY_FD')
        elif selection.get('query_only'):
            need(env.get('CEC_SWAPS_S08_C2R_QUERY_SELECTION')==str(ROOT/C2R_QUERY_SELECTION)
                 and env['CEC_SWAPS_S08_PHASE']=='c2r-consumption-reconcile','S08_C2R_QUERY_BROKER_ONLY')
        name=env['CEC_SWAPS_S08_PHASE']
        require_intake_only_phase(name,env)
        need(name in {'validate-profile','core-loss-preflight','package-import','package-activate','recovery-restore-to-fence',
            'recovery-resume-to-fence','recovery-guard-refusal','recovery-resume','command','snapshot','transfer','monitor-tick','monitor-successor-activate','monitor-successor-reconcile','completion-authorize','completion-continue','c2r-recovery-preflight','c2r-recovery-continue','c2r-consumption-reconcile','startup-reissue-preflight','startup-reissue-continue',UNIT2_QUERY_PHASE,'unit3-recovery-preflight','unit3-recovery-continue','unit4-recovery-preflight','unit4-recovery-continue','retained-completion-continue','protected-claim-continue','operational-extension-continue'},
            'S08_SUPERVISOR_PHASE_SCOPE')
        if name == 'snapshot':
            execution_owner_context(env)  # Validate the finite owner/label mapping; guest mints the real session.
        if name in ('command','transfer'):
            path=Path(env['CEC_SWAPS_S08_REQUEST']);command=read(path)
            need(path.parent == ROOT/'requests' and command['owner'] == 1,'S08_RESTORED_REQUEST_SCOPE')
            if (ROOT/C1_SUPPLEMENT).exists() and not (ROOT/active_protected_selection_file()).exists():require_c1_request(name,command)
        timeout=min(float(request['timeout']),remaining,(int(env['CEC_NAM_PHASE_DEADLINE_NS'])-time.monotonic_ns())/10**9)
        need(0 < timeout <= 7200,'S08_SUPERVISOR_FINITE_COMMAND')
        parent.settimeout(timeout+OWNER_STOP_GRACE_SECONDS)
        send_executor_request(parent,dict(env=env,timeout=timeout),fds)
        # The command's existing private connection owns its cancellation. A
        # second owner, arbitrary socket or host PID-zero peer is never admitted.
        end=time.monotonic()+timeout
        stopping=False
        while True:
            wait=end-time.monotonic()
            if wait<=0 and not stopping:
                send_message(parent,OWNER_STOP_REQUEST)
                stopping=True;end=time.monotonic()+OWNER_STOP_GRACE_SECONDS
                wait=end-time.monotonic()
            need(wait>0,'S08_SUPERVISOR_OWNER_STOP_TERMINAL_TIMEOUT')
            ready,_,_=select.select([parent] if stopping else [parent,connection],[],[],wait)
            if parent in ready:break
            if connection in ready:
                receive_owner_stop(connection)
                send_message(parent,OWNER_STOP_REQUEST)
                if not stopping:stopping=True;end=time.monotonic()+OWNER_STOP_GRACE_SECONDS
        parent.settimeout(max(.001,end-time.monotonic()))
        send_message(connection,read_message(parent,12*1024*1024))
    finally:
        for fd in fds:os.close(fd)


def supervisor():
    """Outer protocol broker; its control mount never enters the Core executor."""
    os.umask(0o077)
    null=os.open('/dev/null',os.O_RDWR)
    for descriptor in (0,1,2):os.dup2(null,descriptor)
    if null > 2:os.close(null)
    selection=read(ROOT/'core/control/selection.json')
    need(selection['schema'] == 'cec-swaps-s08-core-supervisor-v1' and selection['root'] == str(ROOT)
         and sha(Path(selection['wallet']['path'])) == selection['wallet']['sha256_hex'],'S08_SUPERVISOR_EXACT_SELECTION')
    require_service_selection(selection)
    endpoint=ROOT/'core/control/service.sock'
    prepare_control_socket(endpoint.parent)
    server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    bind_control_socket(server,endpoint.parent);server.listen(1);server.settimeout(.5)
    parent,child=socket.socketpair()
    def executor_fd():
        if child.fileno() != 3:
            os.dup2(child.fileno(),3);os.close(child.fileno())
        os.set_inheritable(3,True)
    argv=core_executor_restrictions()+[sys.executable,'-B',str(C/'scripts/swaps-s08.py'),'_core-inner']
    inner=subprocess.Popen(argv,env={'PATH':'/usr/bin:/bin','PYTHONDONTWRITEBYTECODE':'1'},stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,close_fds=True,pass_fds=tuple({3,child.fileno()}),preexec_fn=executor_fd)
    child.close()
    try:
        send_message(parent,selection)
        while inner.poll() is None:
            remaining=(selection['deadline_monotonic_ns']-time.monotonic_ns())/10**9
            need(remaining > 0,'S08_ORIGINAL_SUPERVISOR_DEADLINE')
            try:connection,_=server.accept()
            except socket.timeout:continue
            with connection:
                connection.settimeout(min(30,remaining))
                broker_executor_request(selection,connection,parent,remaining)
    finally:
        parent.close();server.close()
        if inner.poll() is None:
            inner.terminate()
            try:inner.wait(timeout=30)
            except subprocess.TimeoutExpired:inner.kill();inner.wait(timeout=5)
        if inner.returncode != 0:
            diagnostic=inner.stderr.read(65537)
            exact(ROOT/'core/control'/('executor-startup-failure-'+str(time.time_ns())+'.json'),base.encoded(dict(
                schema='cec-swaps-s08-executor-startup-failure-v1',exit_code=inner.returncode,
                stderr_utf8=diagnostic[:65536].decode('utf-8','replace'),truncated=len(diagnostic)>65536)))
        inner.stderr.close()
        if endpoint.exists():endpoint.unlink()
    need(inner.returncode == 0,'S08_CORE_EXECUTOR_TERMINAL_FAILURE')

def supervised_exec():
    endpoint = observation_service_view()/'control/service.sock'
    env = {key:value for key,value in os.environ.items() if key.startswith(('CEC_SWAPS_S08_',
        'CEC_NAM_PHASE_DEADLINE_NS','CEC_NAM_NATIVE_READY_')) and key not in
        ('CEC_NAM_NATIVE_READY_FD','CEC_NAM_NATIVE_READY_LAUNCHER')}
    deadline = int(env['CEC_NAM_PHASE_DEADLINE_NS'])
    fd = os.environ.get('CEC_NAM_NATIVE_READY_FD')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as channel:
        channel.settimeout(max(.001,(deadline-time.monotonic_ns())/10**9)+OWNER_STOP_GRACE_SECONDS)
        requested=False;sent=False;stopping=False
        def request_stop(_signal,_frame):
            nonlocal requested,stopping
            requested=True
            if sent and not stopping:
                stopping=True
                send_message(channel,OWNER_STOP_REQUEST)
        previous=signal.signal(signal.SIGTERM,request_stop)
        try:
            if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24):
                # Watchers signal only after this handler is installed. No
                # inherited signal mask or unauthenticated owner IPC is added.
                persist_c1_record(ROOT/f's08-{intake_lifecycle_label()}-stop-ready-{os.getpid()}.json',dict(
                    pid=os.getpid(),start_ticks=Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]))
            connect_control_socket(channel,endpoint.parent)
            need(not requested,'S08_PROVIDER_EXIT_BEFORE_OWNER_DISPATCH')
            ancillary = [] if fd is None else [(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[int(fd)]))]
            channel.sendmsg([b'E'],ancillary)
            send_message(channel,dict(env=env,timeout=max(.001,(deadline-time.monotonic_ns())/10**9)))
            sent=True
            if requested:request_stop(None,None)
            result = read_message(channel,12*1024*1024)
        finally:signal.signal(signal.SIGTERM,previous)
    sys.stdout.buffer.write(base64.b64decode(result['stdout'],validate=True))
    sys.stderr.buffer.write(base64.b64decode(result['stderr'],validate=True))
    raise SystemExit(result['code'])

def phase(capture,roles,name,height=1,native_ready=None,completed_without_ready=False,**extra):
    if 'CEC_SWAPS_S08_C2R_QUERY_SELECTION' in extra:
        need(name in ('validate-profile','c2r-consumption-reconcile') and native_ready is None,'S08_C2R_QUERY_PHASE_ONLY')
    require_intake_only_phase(name,extra,native_ready)
    label = 's08-'+name
    deadline = min(capture.deadline_ns-(120*10**9 if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24) and name!='validate-profile' else 0),time.monotonic_ns()+7200*10**9)
    if name in ('command','transfer'):
        request = read(extra['CEC_SWAPS_S08_REQUEST'])
        label += '-'+request['label']
        if OPERATIONAL_TAIL_ONLY:
            # A new finite tail slot owns its own phase parent. The request
            # label and saved financial command remain the exact originals.
            label += f'-tail-r{OPERATIONAL_RUN_ORDINAL+3}'
        if _TAIL_SDK_PIN is not None and name=='transfer':
            correction=tail_sdk_correction(require_used=True)
            deadline=min(deadline,read(Path(correction['phase_parent']['path']))['deadline_monotonic_ns'])
            label+='-sdk-corrected'+('-02' if _TAIL_SDK_REVISION==2 else '')
        if not OPERATIONAL_TAIL_ONLY or native_ready is not None:
            original = capture.retained_native_ready_parent(label)
            if original is not None: deadline = min(deadline,original)
    if OPERATIONAL_RUN_ORDINAL==24 and name=='command':
        source=read(ROOT/observation_record_name('public-source'))
        need(source['clock']['sha256_hex']==sha(ROOT/OPERATIONAL_CLOCK)
             and source['selection']['sha256_hex']==sha(ROOT/OPERATIONAL_SELECTION),
             'S08_OBS6_REPLY_SOURCE_PARENT_BINDING')
        deadline=min(deadline,source['deadline_monotonic_ns'])
    need(time.monotonic_ns() < deadline,'S08_ORIGINAL_PHASE_PARENT_EXPIRED')
    env = {**os.environ,'RAYON_NUM_THREADS':'2','RUST_TEST_THREADS':'1',
        'CEC_SWAPS_S08_ROOT':str(ROOT),'CEC_SWAPS_S08_PHASE':name,'CEC_SWAPS_S08_HEIGHT':str(height),
        **extra,'CEC_NAM_PHASE_DEADLINE_NS':str(deadline)}
    if operational_selected():
        env.update(operational_environment())
        if _TAIL_SDK_PIN is not None:
            env.update(CEC_SWAPS_S08_TAIL_SDK_CORRECTION=_TAIL_SDK_PIN['path'],
                       CEC_SWAPS_S08_TAIL_SDK_CORRECTION_SHA256=_TAIL_SDK_PIN['sha256_hex'])
        require_operational_env(env,profile=True)
    elif (ROOT/active_protected_selection_file()).exists():
        env['CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION']=str(ROOT/active_protected_selection_file())
        clock_file=ROOT/active_protected_clock_file()
        if clock_file.exists():env['CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK']=str(clock_file)
        require_protected_claim_env(env,profile=True)
    elif (ROOT/RETAINED_COMPLETION_SELECTION).exists():
        env['CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION']=str(ROOT/RETAINED_COMPLETION_SELECTION)
        if (ROOT/RETAINED_COMPLETION_SUPPLEMENT).exists():env['CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT']=str(ROOT/RETAINED_COMPLETION_SUPPLEMENT)
        if (ROOT/RETAINED_EXECUTION).exists():env['CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION']=str(ROOT/RETAINED_EXECUTION)
        require_retained_completion_env(env,profile=True)
    elif (ROOT/UNIT4_COMPLETION_SELECTION).exists():
        env['CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION']=str(ROOT/UNIT4_COMPLETION_SELECTION)
        if (ROOT/UNIT4_COMPLETION_SUPPLEMENT).exists():env['CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT']=str(ROOT/UNIT4_COMPLETION_SUPPLEMENT)
        if (ROOT/UNIT4_POSTPROOF_SELECTION).exists():env['CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION']=str(ROOT/UNIT4_POSTPROOF_SELECTION)
        require_unit4_completion_env(env,profile=True)
    elif (ROOT/UNIT4_SELECTION).exists():
        env['CEC_SWAPS_S08_UNIT4_SELECTION']=str(ROOT/UNIT4_SELECTION)
        if (ROOT/UNIT4_SUPPLEMENT).exists():env['CEC_SWAPS_S08_UNIT4_SUPPLEMENT']=str(ROOT/UNIT4_SUPPLEMENT)
        if unit4_execution(check_retained=False) is not None:env['CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION']=str(ROOT/UNIT4_EXECUTION)
        require_unit4_env(env,profile=True)
    elif (ROOT/UNIT3_SELECTION).exists():
        env['CEC_SWAPS_S08_UNIT3_SELECTION']=str(ROOT/UNIT3_SELECTION)
        if (ROOT/UNIT3_SUPPLEMENT).exists():env['CEC_SWAPS_S08_UNIT3_SUPPLEMENT']=str(ROOT/UNIT3_SUPPLEMENT)
        if unit3_execution() is not None:env['CEC_SWAPS_S08_UNIT3_EXECUTION_CORRECTION']=str(ROOT/UNIT3_EXECUTION)
        require_unit3_env(env,profile=True)
    elif (ROOT/UNIT2_QUERY_SELECTION).exists():
        need(name in ('validate-profile',UNIT2_QUERY_PHASE) and native_ready is None,'S08_UNIT2_QUERY_ONLY_PHASE')
        env['CEC_SWAPS_S08_UNIT2_QUERY_SELECTION']=str(ROOT/UNIT2_QUERY_SELECTION)
        if (ROOT/UNIT2_SUPPLEMENT).exists():env['CEC_SWAPS_S08_UNIT2_SUPPLEMENT']=str(ROOT/UNIT2_SUPPLEMENT)
        require_unit2_query_env(env,profile=True)
    elif (ROOT/STARTUP_REISSUE_SELECTION).exists():
        env['CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION']=str(ROOT/STARTUP_REISSUE_SELECTION)
        if startup_reissue_execution_path() is not None:
            validate_startup_reissue_execution(read(startup_reissue_execution_path()))
            env['CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION']=str(startup_reissue_execution_path())
        # The native selector reads this ancestor as immutable DATA only. No
        # ancestor supplement, execution correction or timer is selected.
        env['CEC_SWAPS_S08_C2R_SELECTION']=str(ROOT/C2R_SELECTION)
        if (ROOT/STARTUP_REISSUE_SUPPLEMENT).exists():
            _,action_deadline=validate_startup_reissue_supplement(read(ROOT/STARTUP_REISSUE_SUPPLEMENT))
            need(deadline<=action_deadline,'S08_STARTUP_REISSUE_PHASE_SUBORDINATE')
            env['CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT']=str(ROOT/STARTUP_REISSUE_SUPPLEMENT)
        else:need(name=='validate-profile','S08_STARTUP_REISSUE_START_REQUIRED')
    elif (ROOT/C2R_SELECTION).exists():
        env['CEC_SWAPS_S08_C2R_SELECTION']=str(ROOT/C2R_SELECTION)
        if (ROOT/C2R_EXECUTION).exists():
            validate_c2r_execution(read(ROOT/C2R_EXECUTION))
            env['CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION']=str(ROOT/C2R_EXECUTION)
        if (ROOT/C2R_SUPPLEMENT).exists():
            _,action_deadline=validate_c2r_supplement(read(ROOT/C2R_SUPPLEMENT))
            need(deadline<=action_deadline,'S08_C2R_PHASE_SUBORDINATE')
            env['CEC_SWAPS_S08_C2R_SUPPLEMENT']=str(ROOT/C2R_SUPPLEMENT)
        else:need(name=='validate-profile','S08_C2R_START_REQUIRED_BEFORE_DEPENDENT_PHASE')
    elif (ROOT/C2_SELECTION).exists():
        env['CEC_SWAPS_S08_C2_SELECTION']=str(ROOT/C2_SELECTION)
        if (ROOT/C2_EXECUTION).exists():
            validate_c2_execution(read(ROOT/C2_EXECUTION))
            env['CEC_SWAPS_S08_C2_EXECUTION_CORRECTION']=str(ROOT/C2_EXECUTION)
        if (ROOT/C2_SUPPLEMENT).exists():
            _,action_deadline=validate_c2_supplement(read(ROOT/C2_SUPPLEMENT))
            need(deadline<=action_deadline,'S08_C2_PHASE_SUBORDINATE')
            env['CEC_SWAPS_S08_C2_SUPPLEMENT']=str(ROOT/C2_SUPPLEMENT)
        else:need(name=='validate-profile','S08_C2_START_REQUIRED_BEFORE_DEPENDENT_PHASE')
    elif (ROOT/C1_SUPPLEMENT).exists():
        _,action_deadline=validate_c1_supplement(read(ROOT/C1_SUPPLEMENT))
        need(deadline<=action_deadline,'S08_C1_PHASE_SUBORDINATE')
        env['CEC_SWAPS_S08_C1_SUPPLEMENT']=str(ROOT/C1_SUPPLEMENT)
        if (ROOT/C1_EXECUTION).exists():
            validate_c1_execution(read(ROOT/C1_EXECUTION),require_consumed=name!='validate-profile')
            env['CEC_SWAPS_S08_C1_EXECUTION_CORRECTION']=str(ROOT/C1_EXECUTION)
        if (ROOT/C1_AUTHORITY).exists():
            validate_c1_authority(read(ROOT/C1_AUTHORITY),require_consumed=name!='validate-profile')
            env['CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION']=str(ROOT/C1_AUTHORITY)
        if (ROOT/C1_PREPROOF).exists():
            validate_c1_preproof(read(ROOT/C1_PREPROOF),require_consumed=name!='validate-profile')
            env['CEC_SWAPS_S08_C1_PREPROOF_CORRECTION']=str(ROOT/C1_PREPROOF)
    if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and name=='command':
        admit_obs2_original_abort(deadline)
        tree=observation_service_view()/'root'
        if tree.is_dir():
            exact(tree/observation_record_name('original-abort-admitted'),(ROOT/observation_record_name('original-abort-admitted')).read_bytes())
    if 'CEC_SWAPS_S08_C2R_QUERY_SELECTION' in env:
        need(name in ('validate-profile','c2r-consumption-reconcile') and native_ready is None,'S08_C2R_QUERY_PHASE_ONLY')
        need(env['CEC_SWAPS_S08_C2R_QUERY_SELECTION']==str(ROOT/C2R_QUERY_SELECTION),'S08_C2R_EXACT_QUERY_SELECTION_PATH')
        validate_c2r_query_selection(read(ROOT/C2R_QUERY_SELECTION))
    if native_ready is not None: env['CEC_NAM_NATIVE_READY_NONCE'] = os.urandom(32).hex()
    command = [roles['wallet_test']['path'],SELECTOR,'--ignored','--exact','--nocapture','--test-threads=1']
    supervised = name == 'core-loss-preflight'
    if (ROOT/'original-owner-offline.json').exists():
        supervised = name.startswith(('recovery-','package-')) or name in ('monitor-tick','monitor-successor-activate','monitor-successor-reconcile','completion-authorize','completion-continue','c2r-recovery-preflight','c2r-recovery-continue','c2r-consumption-reconcile','startup-reissue-preflight','startup-reissue-continue',UNIT2_QUERY_PHASE,'unit3-recovery-preflight','unit3-recovery-continue','unit4-recovery-preflight','unit4-recovery-continue','retained-completion-continue','protected-claim-continue','operational-extension-continue')
        if name == 'recovery-stale-writer-check':supervised = False
        if name in ('command','transfer'):supervised = read(extra['CEC_SWAPS_S08_REQUEST'])['owner'] == 1
        if name == 'snapshot':supervised = OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24) or extra['CEC_SWAPS_S08_OWNER'] == '1'
    if supervised: command = [sys.executable,'-B',str(C/'scripts/swaps-s08.py'),'_core-exec']
    children=getattr(capture,'children',())
    first_child=len(children) if isinstance(children,(tuple,list)) else 0
    try:
        folder = capture.call(label,command,env,
            timeout=max(.001,(deadline-time.monotonic_ns())/10**9),native_ready=native_ready,
            native_ready_deadline_ns=deadline if native_ready else None,completed_without_ready=completed_without_ready)
    except BaseException as outer:
        cause=late_abort_first_cause(outer) if name=='command' else None
        if cause is not None:raise cause from outer
        raise
    finally:
        # A refused phase still has meaningful audit/reconciliation intervals.
        # Only the just-launched capture is read, never historical attempts.
        if OPERATIONAL_RUN_ORDINAL==14:
            for _,child_folder,_ in getattr(capture,'children',())[first_child:]:
                record_selected_wallet_timings(child_folder)
    output = (folder/'stdout').read_bytes()
    need(b'1 passed; 0 failed; 0 ignored' in output and b'SWAPS_S08_PHASE_PASS' in output,'S08_NONEMPTY_PHASE')


def publish_selection(roles_path,correction=None,extra_role=None):
    selection = read(roles_path)
    if extra_role is not None:
        need(selection.pop('supplemental_verifier')==extra_role,'S08_C1_BUILD_SUPPLEMENTAL_PIN')
    metadata = selection.pop('_build_metadata')
    need(set(selection) == RUNTIME|WORKERS and isinstance(metadata,dict) and metadata,'S08_MATCHING_ARTIFACT_ROLES')
    paths = {n:Path(v['path'] if isinstance(v,dict) else v).resolve(strict=True) for n,v in selection.items()}
    need(paths['driver'] == C/'scripts/cec-lab' and paths['artifact_helper'] == C/'scripts/cec_artifacts.py','S08_CURRENT_LAUNCHERS')
    artifacts = module('swaps_s08_artifacts',C/'scripts/cec_artifacts.py')
    store = artifacts.Store()
    changed = set()
    for command in (['git','diff','--name-only','-z','HEAD'],['git','ls-files','--others','--exclude-standard','-z']):
        changed.update(n.decode() for n in subprocess.check_output(command,cwd=C).split(b'\0') if n)
    sources = {n for n in changed if n.startswith(('crates/','experiments/','scripts/','tools/','artifacts/')) and (C/n).is_file()}
    sources.update(('scripts/swaps-s08.py','scripts/swaps-s04.py','scripts/nam-payments.py','scripts/dpos-s06.py',
                    'scripts/cec-swap-btc-local.py','scripts/swaps-s06.py','scripts/cec-lab','scripts/cec_artifacts.py',
                    'artifacts/abci-observer-swaps-s08-lock.json','artifacts/abci-engine-lock.json'))
    for name in sources:
        need((C/name).is_file() and not (C/name).is_symlink() and (C/name).resolve() == C/name,'S08_EXACT_SOURCE_INVENTORY')
    provenance = dict(scope='CEC-SWAPS S08 one current-NAM CEC/Bitcoin pair',
        source_head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=C,text=True).strip(),
        tracked_diff_sha256=base.hashlib.sha256(subprocess.check_output(['git','diff','--binary','HEAD'],cwd=C)).hexdigest(),
        source_files={n:dict(sha256=sha(C/n),bytes=(C/n).stat().st_size) for n in sorted(sources)},
        cargo_locks={str(p.relative_to(C)):sha(p) for p in (C/'Cargo.lock',C/'experiments/pndr-private/Cargo.lock',C/'experiments/pndr-mailbox/Cargo.lock')},build_metadata=metadata)
    if correction is not None: provenance['retained_fixture_correction'] = correction
    if extra_role is not None:provenance['supplemental_verifier']=extra_role
    runtime_id = store.publish_build({n:paths[n] for n in RUNTIME},provenance)
    worker_id = store.publish_build({n:paths[n] for n in WORKERS},provenance)
    _,runtime = base.validated_build_selection(store,runtime_id)
    _,workers = base.validated_build_selection(store,worker_id)
    roles = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
    roles['helper'] = dict(path=str(store.object(runtime['roles']['helper']['sha256'])),sha256_hex=runtime['roles']['helper']['sha256'])
    return artifacts,store,runtime_id,worker_id,runtime,workers,roles


def core_preflight():
    """One finite service-only setup, before native identities or contract terms."""
    private_dir(ROOT.parent);private_dir(ROOT)
    parent=ROOT/'core-preflight-parent.json'
    need(not parent.exists() and not (ROOT/'runtime.json').exists(),'S08_CORE_PREFLIGHT_ONCE')
    started=time.monotonic_ns();deadline=started+600*10**9;work=deadline-60*10**9
    exact(parent,base.encoded(dict(schema='cec-swaps-s08-core-preflight-parent-v1',
        started_monotonic_ns=started,deadline_monotonic_ns=deadline,cleanup_reserve_seconds=60,
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())))
    btc=core_module()
    class BoundedCore(btc.LocalCore):
        def rpc(self,*args,**kwargs):
            need(time.monotonic_ns()+30*10**9 < work,'S08_CORE_PREFLIGHT_ORIGINAL_DEADLINE')
            return super().rpc(*args,**kwargs)
    core=BoundedCore(ROOT)
    success=False
    try:
        with core:
            value=core.preflight();success=True
            exact(ROOT/'core-preflight-result.json',base.encoded(dict(status='PASS',
                core_version=value['policy']['core_version'],genesis=value['genesis'],
                elapsed_seconds=(time.monotonic_ns()-started)/10**9,
                no_native_or_swap_trade=True,mocktime_used=False)))
    finally:
        exact(ROOT/'core-preflight-cleanup.json',base.encoded(dict(status='PASS' if core.process is None or core.process.poll() is not None else 'FAIL',
            setup_success=success,elapsed_seconds=(time.monotonic_ns()-started)/10**9,
            overrun_seconds=max(0,(time.monotonic_ns()-deadline)/10**9))))


def prepare(args):
    plan = policy(args.plan)
    need(args.root == ROOT and ROOT.is_dir() and not ROOT.is_symlink()
         and set(p.name for p in ROOT.iterdir()) == {'core','core-preflight-parent.json','core-preflight-result.json','core-preflight-cleanup.json'}
         and read(ROOT/'core/setup.json')['schema'] == 'cec-swaps-s07-core-preflight-v1','S08_FRESH_NATIVE_AFTER_CORE_PREFLIGHT')
    _,store,runtime_id,worker_id,runtime,workers,roles = publish_selection(args.roles)
    provenance = runtime['provenance']
    for path in (C/'.local/CEC-SWAPS',C/'.local/CEC-SWAPS/S08',ROOT): private_dir(path)
    for name in ('captures','history','requests','results','surfaces'): private_dir(ROOT/name)
    save(ROOT/'reviewed-plan.json',plan)
    save(ROOT/'artifact-bindings.json',dict(runtime=runtime,workers=workers,provenance=provenance))
    save(ROOT/'runtime.json',dict(schema='cec-swaps-s08-runtime-v1',native_directory=str(ROOT/'native'),roles=roles,
        runtime_build=runtime_id,worker_build=worker_id,coordinator=roles['provider'],proof_timeout_seconds=1800,
        native_ready_parent_seconds=7200,current_discovery=roles['current_discovery'],escrow_worker=roles['escrow'],
        history_address=plan['history_address'],token_hex=TOKEN,token_b_hex='02'*32,token_c_hex='03'*32,token_d_hex='04'*32))
    capture = base.Capture(ROOT/'captures')
    capture.deadline_ns = time.monotonic_ns()+1800*10**9
    try:
        phase(capture,roles,'identity')
        lab = module('swaps_s08_initializer',C/'scripts/cec-lab')
        profile,_,_ = lab.reference_profile_identity(Path(store.object(runtime['roles']['generator']['sha256'])),runtime['roles']['generator']['sha256'])
        value = read(C/'crates/cec-lab/examples/local-plan.json')
        value.update(wallets=list(ROLES),validator_count=4,nam_owners=read(ROOT/'owners.json'),
            nam_admission_key_hex=read(ROOT/'identities.json')['admission_key_hex'],pndr_local_authorization=True,resource_policy=plan['resource_policy'])
        value['swaps_s08'] = dict(initial_height=1,protocol_minimum=1000000,local_profile_hex=profile['swaps_s08_local_profile_hex'],**plan['clock'])
        value['swaps_s08_binding'] = dict(capacity_id_hex=profile['nam_s12_service_capacity_hex'],restored_owner_root=str(ROOT/'restored/bob'),
            owners=[dict(owner=n,owner_key_hex=value['nam_owners'][n],owner_root=str(ROOT/'w'/d),endpoint_root=str(ROOT/d)) for n,d in zip(ROLES,DEVICES)],
            workers={r:{**roles[r],'abi':abi} for r,abi in native.worker_abis().items()})
        value['consensus_limits'].update(max_transaction_bytes=67000,max_frame_bytes=131072,max_checkpoint_bytes=1048576,max_checkpoint_transactions=64)
        value['local'].update(optional_selection=plan['optional_selection'],checkpoint_interval_ms=12000,
            initializer_proof_threads=2,node_proof_threads=2,proof_workers=2,verification_workers=1,collector_workers=1,engine_workers=1,
            aggregate_worker_budget=24,request_timeout_ms=30000)
        save(ROOT/'plan.json',value)
        capture.call('s08-initialize',[os.sys.executable,'-B',C/'scripts/cec-lab','init','--artifact-build',runtime_id,'--input',ROOT/'plan.json',
            '--run',ROOT/'native','--engine-guard-candidate',args.engine_guard_candidate],{**os.environ,'CEC_LAB_REPOSITORY':str(C)},timeout=1800)
        phase(capture,roles,'validate-profile')
        save(ROOT/'offline-validation.json',dict(status='PASS',clocks_started=False,native_services_started=False,
            actual_epoch_blocks=5,local_profile_hex=profile['swaps_s08_local_profile_hex']))
    finally: save(ROOT/'prepare-cleanup.json',capture.stop())



PRETERMS_CORRECTION = 'preterms-owner-routing-correction.json'
PRETERMS_CONSUMED = 'preterms-owner-routing-continuation-started.json'
PRETERMS_CLEANUP = 'cleanup-1794247943164844412.json'


def retained_parent(parent,plan,now,boot):
    need(parent.get('schema') == 'cec-swaps-s08-parent-v1'
         and parent.get('boot_id') == boot
         and type(parent.get('started_monotonic_ns')) is int
         and type(parent.get('deadline_monotonic_ns')) is int
         and parent.get('budget_seconds') == plan['controller_seconds']
         and parent.get('cleanup_reserve_seconds') == plan['cleanup_reserve_seconds']
         and parent['deadline_monotonic_ns']-parent['started_monotonic_ns'] == plan['controller_seconds']*10**9,
         'S08_ORIGINAL_PRETERMS_PARENT_BINDING')
    work=parent['deadline_monotonic_ns']-parent['cleanup_reserve_seconds']*10**9
    tail=sum(plan['prospective_budget'][name] for name in ('terms_approvals_external','fund_and_intakes',
        'capture_import_restore','claim_reconciliation_payout','onward_and_intakes','final_cut_accounting_replay','cleanup'))
    need(parent['started_monotonic_ns'] <= now < work and parent['deadline_monotonic_ns']-now > tail*10**9,
         'S08_ORIGINAL_PRETERMS_COMPLETE_TAIL_EXPIRED')
    return parent['deadline_monotonic_ns'],work


def require_only_wallet_test_changed(old_runtime,old_workers,new_runtime,new_workers):
    need(set(old_runtime['roles']) == set(new_runtime['roles']) == RUNTIME
         and old_runtime['roles'] == new_runtime['roles'],'S08_PRETERMS_RUNTIME_OBJECTS_UNCHANGED')
    need(set(old_workers['roles']) == set(new_workers['roles']) == WORKERS
         and {name for name in WORKERS if old_workers['roles'][name] != new_workers['roles'][name]} == {'wallet_test'},
         'S08_PRETERMS_ONLY_FIXTURE_IMAGE_CHANGED')


def preterms_failure_context(root,plan):
    """Only the retained first S04_OWNER snapshot failure, before any terms."""
    need(root == ROOT and not (root/PRETERMS_CONSUMED).exists(),'S08_EXACT_PRETERMS_CONTINUATION_ONCE')
    parent=read(root/'controller-parent.json')
    retained_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    absent=('trade.json','original-note-selection.json','original-owner-offline.json','core-preflight-policy.json',
        'journey-completion.json','journey-result.json','monitor-policy.json','monitor-enroll-input.json',
        'package-capture.json','recovery-inputs','s08-import','restored','core/service-view')
    need(not any(os.path.lexists(root/name) for name in absent)
         and not list((root/'requests').iterdir()) and not list((root/'results').iterdir())
         and not list(root.glob('s08-original-*-snapshot.json')),'S08_PRETERMS_NO_TERMS_OR_FINANCIAL_OR_RESTORED_STATE')
    need((root/'captures/s08-snapshot/stderr').read_bytes().startswith(b'SWAPS_S08_PHASE_FAIL class=S04_OWNER\n')
         and read(root/'captures/s08-snapshot/wait.json') == dict(actual_exit=101,completed_without_native_ready=False,timed_out=False),
         'S08_EXACT_OWNER_ENV_FAILURE')
    cleanup=read(root/PRETERMS_CLEANUP)
    need(cleanup['success'] is False and cleanup['native_stop_complete'] is True
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns']
         and cleanup['cleanup_overrun_seconds'] == 0,'S08_PRETERMS_ORIGINAL_CLEANUP_COMPLETE')
    need(read(root/'setup-result.json') == dict(status='PASS',owners=3,actual_two_copy_protection=True,saved_kit_checked=True)
         and read(root/'contacts-result.json') == dict(status='PASS',owners=3,trusted_current_contacts_per_owner=4)
         and read(root/'recovery-kit-check.json')['status'] == 'PASS'
         and read(root/'core/setup.json')['trade_transactions'] == 0,'S08_PRETERMS_COMPLETED_ORIGINAL_SETUP_ONLY')
    processes=read(root/'native/processes.json')['processes']
    need(len(processes) == 8 and all(row.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in processes),
         'S08_PRETERMS_ORIGINAL_EIGHT_SERVICES_STOPPED')
    pids={row['pid'] for row in processes}|{row['pid'] for row in cleanup['owned_children']}
    need(all(historical_owned_process_absent(pid) for pid in pids),'S08_PRETERMS_ORIGINAL_PROCESSES_ABSENT')
    # Bind the selected owner heads and retained native signing histories. No
    # source state is copied, reset, reprotected or silently reinitialized.
    files=['controller-parent.json','runtime.json','artifact-bindings.json','native/manifest.json',
        'native/engine-genesis.json','native/pndr-local-authorization.json','reviewed-plan.json','clock-origin.json',
        'captures/s08-snapshot/stderr','captures/s08-snapshot/wait.json',PRETERMS_CLEANUP,
        'setup-result.json','contacts-result.json','recovery-kit-check.json',
        'saved-recovery/bob-original-kit','saved-recovery/bob-original-card.json']
    for device in DEVICES:
        files += [f'w/{device}/{name}' for name in ('setup-secrets','identity-ready','original','original-kit','keyring/current-head','keyring/llwr-wallet-id')]
    files += [str(path.relative_to(root)) for path in (root/'native/native-signing-guards').glob('*.json')]
    files += [str(path.relative_to(root)) for path in (root/'native/validators').glob('*/identity/cec-continuity.bin')]
    for name in files:
        path=root/name
        need(path.is_file() and not path.is_symlink() and path.resolve() == path,'S08_PRETERMS_CANONICAL_RETAINED_FILE')
    return dict(schema='cec-swaps-s08-preterms-owner-routing-context-v1',root=str(root),
        retained_files={name:sha(root/name) for name in sorted(files)},original_parent=parent,
        failed_capture='captures/s08-snapshot',original_setup_reused=True,terms_or_financial_commands_created=False)


def publish_preterms_correction(roles_path):
    need(not (ROOT/PRETERMS_CORRECTION).exists(),'S08_PRETERMS_CORRECTION_ALREADY_SELECTED')
    plan=policy(ROOT/'reviewed-plan.json');context=preterms_failure_context(ROOT,plan)
    original=read(ROOT/'runtime.json');bindings=read(ROOT/'artifact-bindings.json')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    require_only_wallet_test_changed(bindings['runtime'],bindings['workers'],runtime,workers)
    need(original['runtime_build'] != runtime_id and original['worker_build'] != worker_id,
         'S08_PRETERMS_FRESH_IMMUTABLE_PROVENANCE')
    need(preterms_failure_context(ROOT,plan) == context,'S08_PRETERMS_STATE_UNCHANGED_DURING_PUBLICATION')
    selection=dict(schema='cec-swaps-s08-preterms-owner-routing-correction-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,
        corrected_fixture=roles['wallet_test'],original_runtime_sha256=sha(ROOT/'runtime.json'),
        original_artifact_bindings_sha256=sha(ROOT/'artifact-bindings.json'),
        unchanged_runtime_role_objects=True,unchanged_other_worker_objects=True)
    exact(ROOT/PRETERMS_CORRECTION,base.encoded(selection))


def preterms_selection():
    selected=read(ROOT/PRETERMS_CORRECTION)
    need(selected.get('schema') == 'cec-swaps-s08-preterms-owner-routing-correction-v1'
         and selected['original_runtime_sha256'] == sha(ROOT/'runtime.json')
         and selected['original_artifact_bindings_sha256'] == sha(ROOT/'artifact-bindings.json')
         and selected['context'] == preterms_failure_context(ROOT,policy(ROOT/'reviewed-plan.json')),
         'S08_EXACT_PRETERMS_CORRECTION_SELECTION')
    return selected

BOB_ROUTE_CORRECTION='preloss-bob-routing-correction.json'
BOB_ROUTE_CONSUMED='preloss-bob-routing-continuation-started.json'
BOB_ROUTE_CLEANUP='cleanup-1794248500617481747.json'
ALICE_ORIGINAL='s08-original-reopened-owner-0-snapshot.json'


def bob_route_failure_context(root,plan):
    """The retained PRIVATE_READ before Bob opens; Alice H21 stays untouched."""
    need(root == ROOT and not (root/BOB_ROUTE_CONSUMED).exists(),'S08_BOB_ROUTE_CORRECTION_ONCE')
    first=read(root/PRETERMS_CORRECTION);used=read(root/PRETERMS_CONSUMED)
    need(first['schema'] == 'cec-swaps-s08-preterms-owner-routing-correction-v1'
         and used['schema'] == 'cec-swaps-s08-preterms-owner-routing-continuation-v1'
         and used['correction_sha256'] == sha(root/PRETERMS_CORRECTION)
         and used['original_parent_sha256'] == sha(root/'controller-parent.json'),
         'S08_ORIGINAL_ROUTING_CORRECTION_RETAINED_CONSUMED')
    parent=read(root/'controller-parent.json')
    need(parent == first['context']['original_parent'],'S08_BOB_ROUTE_SAME_ABSOLUTE_PARENT')
    retained_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    absent=('trade.json','original-note-selection.json','original-owner-offline.json','core-preflight-policy.json',
        'journey-completion.json','journey-result.json','monitor-policy.json','monitor-enroll-input.json',
        'package-capture.json','recovery-inputs','s08-import','restored','core/service-view',
        's08-original-reopened-owner-1-snapshot.json','s08-original-reopened-owner-2-snapshot.json')
    need(not any(os.path.lexists(root/name) for name in absent) and not list((root/'requests').iterdir())
         and {p.name for p in (root/'results').iterdir()} == {'state-original-0.json'},
         'S08_BOB_ROUTE_BEFORE_TERMS_ONLY_ALICE_RESULT')
    need((root/'captures/s08-snapshot-03/stderr').read_bytes().startswith(b'SWAPS_S08_PHASE_FAIL class=PRIVATE_READ\n')
         and read(root/'captures/s08-snapshot-03/wait.json') == dict(actual_exit=101,completed_without_native_ready=False,timed_out=False)
         and read(root/'captures/s08-snapshot-02/wait.json')['actual_exit'] == 0,
         'S08_EXACT_PRELOSS_BOB_PRIVATE_READ_FAILURE')
    alice=read(root/ALICE_ORIGINAL);audit=read(root/'results/state-original-0.json')
    actor=read(root/'s08-original-owner-0-actor.json')
    need(alice['height'] == audit['height'] == 21 and audit['disk_reopened'] is True
         and audit['restored'] is False and audit['trade_closure_audited'] is True and audit['trade_ids'] == []
         and int(alice['balances'][CEC]) == 1000 and actor['outcome'] == 'stopped'
         and actor['proof_jobs_started'] == actor['worker_failures'] == 0,'S08_RETAINED_ALICE_H21_ORIGINAL_PAIR')
    cleanup=read(root/BOB_ROUTE_CLEANUP)
    need(cleanup['success'] is False and cleanup['native_stop_complete'] is True
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns']
         and cleanup['cleanup_overrun_seconds'] == 0,'S08_BOB_ROUTE_CLEANUP_COMPLETE')
    processes=read(root/'native/processes.json')['processes']
    need(len(processes) == 16 and all(row.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in processes),
         'S08_BOB_ROUTE_ORIGINAL_AND_CONTINUED_SERVICES_STOPPED')
    need(all(historical_owned_process_absent(pid) for pid in
         ({row['pid'] for row in processes}|{row['pid'] for row in cleanup['owned_children']})),
         'S08_BOB_ROUTE_OWNED_PROCESSES_ABSENT')
    files=list(first['context']['retained_files'])+[PRETERMS_CORRECTION,PRETERMS_CONSUMED,BOB_ROUTE_CLEANUP,
        'native/processes.json','captures/s08-snapshot-03/stderr','captures/s08-snapshot-03/wait.json',
        'captures/s08-snapshot-02/wait.json',ALICE_ORIGINAL,'results/state-original-0.json',
        's08-original-owner-0-config.json','s08-original-owner-0-actor.json']
    retained={}
    for name in files:
        path=root/name
        need(path.is_file() and not path.is_symlink() and path.resolve() == path,'S08_BOB_ROUTE_CANONICAL_RETAINED_FILE')
        retained[name]=sha(path)
        advancing=name.endswith('/keyring/current-head') or name.startswith('native/native-signing-guards/') or name.endswith('/cec-continuity.bin')
        if name in first['context']['retained_files'] and not advancing:
            need(retained[name] == first['context']['retained_files'][name],'S08_BOB_ROUTE_ORIGINAL_IDENTITY_AND_POLICY_UNCHANGED')
    return dict(schema='cec-swaps-s08-preloss-bob-routing-context-v1',root=str(root),original_parent=parent,
        retained_files=retained,retained_alice_height=21,missing_owners=[1,2],original_setup_reused=True,
        terms_or_financial_commands_created=False)


def publish_bob_route_correction(roles_path):
    need(not (ROOT/BOB_ROUTE_CORRECTION).exists(),'S08_BOB_ROUTE_CORRECTION_ALREADY_SELECTED')
    plan=policy(ROOT/'reviewed-plan.json');context=bob_route_failure_context(ROOT,plan)
    original=read(ROOT/'artifact-bindings.json');first=read(ROOT/PRETERMS_CORRECTION)
    _,_,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    require_only_wallet_test_changed(original['runtime'],original['workers'],runtime,workers)
    need(roles['wallet_test'] != first['roles']['wallet_test'],'S08_NEW_BOB_ROUTE_FIXTURE_IMAGE')
    need(bob_route_failure_context(ROOT,plan) == context,'S08_BOB_ROUTE_STATE_UNCHANGED_DURING_PUBLICATION')
    exact(ROOT/BOB_ROUTE_CORRECTION,base.encoded(dict(schema='cec-swaps-s08-preloss-bob-routing-correction-v1',
        context=context,runtime_build=runtime_id,worker_build=worker_id,roles=roles,
        original_runtime_sha256=sha(ROOT/'runtime.json'),original_artifact_bindings_sha256=sha(ROOT/'artifact-bindings.json'),
        preceding_consumed_correction_sha256=sha(ROOT/PRETERMS_CORRECTION))))


def bob_route_selection():
    selected=read(ROOT/BOB_ROUTE_CORRECTION)
    need(selected.get('schema') == 'cec-swaps-s08-preloss-bob-routing-correction-v1'
         and selected['original_runtime_sha256'] == sha(ROOT/'runtime.json')
         and selected['original_artifact_bindings_sha256'] == sha(ROOT/'artifact-bindings.json')
         and selected['preceding_consumed_correction_sha256'] == sha(ROOT/PRETERMS_CORRECTION)
         and selected['context'] == bob_route_failure_context(ROOT,policy(ROOT/'reviewed-plan.json')),
         'S08_EXACT_BOB_ROUTE_CORRECTION_SELECTION')
    return selected

CORE_LAUNCH_CORRECTION='prefund-core-socket-correction.json'
CORE_LAUNCH_CONSUMED='prefund-core-socket-continuation-started.json'
CORE_LAUNCH_CLEANUP='cleanup-1794249171433166224.json'


def core_launch_failure_context(root,plan):
    """Only the failed namespace socket startup after the two original approvals."""
    need(root == ROOT and not (root/CORE_LAUNCH_CONSUMED).exists(),'S08_CORE_LAUNCH_CONTINUATION_ONCE')
    preceding=read(root/BOB_ROUTE_CORRECTION);used=read(root/BOB_ROUTE_CONSUMED)
    parent=read(root/'controller-parent.json')
    need(preceding['schema'] == 'cec-swaps-s08-preloss-bob-routing-correction-v1'
         and used['schema'] == 'cec-swaps-s08-preloss-bob-routing-continuation-v1'
         and used['correction_sha256'] == sha(root/BOB_ROUTE_CORRECTION)
         and used['original_parent_sha256'] == sha(root/'controller-parent.json')
         and parent == preceding['context']['original_parent'],'S08_CORE_LAUNCH_ORIGINAL_APPROVED_PARENT')
    retained_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    expected_requests={'terms.json','approve-bob.json','approve-carol.json','approve-bob.retained','approve-carol.retained'}
    expected_results={'state-original-0.json','state-original-1.json','state-original-2.json','approve-bob.json','approve-carol.json'}
    need({p.name for p in (root/'requests').iterdir()} == expected_requests
         and {p.name for p in (root/'results').iterdir()} == expected_results
         and not any(os.path.lexists(root/name) for name in ('original-owner-offline.json','core-preflight-policy.json',
             'monitor-policy.json','monitor-enroll-input.json','package-capture.json','journey-completion.json','journey-result.json')),
         'S08_CORE_LAUNCH_NO_FUND_OR_RECOVERY_EFFECTS')
    need(all((root/name).is_dir() and not list((root/name).iterdir()) for name in ('restored','s08-import','recovery-inputs')),
         'S08_CORE_LAUNCH_ONLY_EMPTY_APPROVED_DESTINATIONS')
    terms=read(root/'requests/terms.json');trade=read(root/'trade.json')
    need(trade['terms']['timing'] == terms['timing'],'S08_CORE_LAUNCH_ORIGINAL_SIGNED_CLOCKS')
    for actor in ('bob','carol'):
        request=root/f'requests/approve-{actor}.json';result=read(root/f'results/approve-{actor}.json')
        need(result['request_sha256'] == sha(request) and result['response']['status'] == 'observed'
             and result['response']['swap']['approved'] is True
             and (root/f'requests/approve-{actor}.retained').read_text() == result['local_request_id'],
             'S08_CORE_LAUNCH_BOTH_EXACT_ORIGINAL_APPROVALS')
    for owner in range(3):
        snapshot=read(root/f's08-original-reopened-owner-{owner}-snapshot.json');audit=read(root/f'results/state-original-{owner}.json')
        need(snapshot['height'] == audit['height'] == 21 and audit['disk_reopened'] is True
             and audit['restored'] is False and audit['trade_ids'] == [],'S08_CORE_LAUNCH_COMPLETE_ORIGINAL_H21_BASELINE')
    cleanup=read(root/CORE_LAUNCH_CLEANUP)
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns']
         and any(row['label'] == 's08-core-private-service' and row['actual_exit'] == 1 for row in cleanup['owned_children']),
         'S08_EXACT_CORE_NAMESPACE_START_FAILURE')
    processes=read(root/'native/processes.json')['processes']
    need(len(processes) == 24 and all(row.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in processes)
         and all(historical_owned_process_absent(pid) for pid in
             ({row['pid'] for row in processes}|{row['pid'] for row in cleanup['owned_children']})),
         'S08_CORE_LAUNCH_ALL_ORIGINAL_SERVICES_STOPPED')
    files=list(preceding['context']['retained_files'])+[BOB_ROUTE_CORRECTION,BOB_ROUTE_CONSUMED,CORE_LAUNCH_CLEANUP,
        'captures/s08-core-private-service/process.json','captures/s08-core-private-service/stdout','captures/s08-core-private-service/stderr',
        'trade.json','original-note-selection.json','w/q/swap-external-selection.json','w/q/swap-external-key',
        'w/r/swap-external-selection.json','w/r/swap-external-key','w/r/swap-secret']
    files += ['requests/'+name for name in sorted(expected_requests)]+['results/'+name for name in sorted(expected_results)]
    files += [f's08-original-reopened-owner-{owner}-snapshot.json' for owner in range(3)]
    retained={}
    for name in files:
        path=root/name
        need(path.is_file() and not path.is_symlink() and path.resolve() == path,'S08_CORE_LAUNCH_CANONICAL_ORIGINAL_INPUT')
        retained[name]=sha(path)
        advancing=name.endswith('/keyring/current-head') or name.startswith('native/native-signing-guards/') or name.endswith('/cec-continuity.bin') or name == 'native/processes.json'
        if name in preceding['context']['retained_files'] and not advancing:
            need(retained[name] == preceding['context']['retained_files'][name],'S08_CORE_LAUNCH_PRESERVED_BASELINE_AND_IDENTITY')
    checked=root.parent/'build/r2-core-launch-check-result.json'
    stopped=root.parent/'build/r2-core-launch-check-cleanup.json'
    check=read(checked);check_cleanup=read(stopped)
    need(check['status'] == check_cleanup['status'] == 'PASS' and check['relative_socket_actual_startup'] is True
         and check['original_datadir_and_descriptor'] is True and check['no_native_services_or_financial_commands'] is True
         and check['unchanged_genesis'] == read(root/'core/setup.json')['genesis']
         and check_cleanup['overrun_seconds'] == 0 and all(row['actual_exit'] == 0 and historical_owned_process_absent(row['pid'])
             for row in check_cleanup['owned_children']),'S08_CORE_LAUNCH_ACTUAL_ISOLATED_CHECK_REQUIRED')
    return dict(schema='cec-swaps-s08-prefund-core-socket-context-v1',root=str(root),original_parent=parent,
        retained_files=retained,retained_baseline_height=21,original_approvals_reused=True,original_signed_clocks_reused=True,
        isolated_core_check={str(checked):sha(checked),str(stopped):sha(stopped)},native_fund_request_created=False)


def require_all_role_objects_unchanged(old_runtime,old_workers,new_runtime,new_workers):
    need(new_runtime['roles'] == old_runtime['roles'] and new_workers['roles'] == old_workers['roles'],
         'S08_CORE_LAUNCH_PYTHON_ONLY_ALL_ROLE_OBJECTS_UNCHANGED')


def publish_core_launch_correction(roles_path):
    need(not (ROOT/CORE_LAUNCH_CORRECTION).exists(),'S08_CORE_LAUNCH_CORRECTION_ALREADY_SELECTED')
    plan=policy(ROOT/'reviewed-plan.json');context=core_launch_failure_context(ROOT,plan)
    preceding=read(ROOT/BOB_ROUTE_CORRECTION)
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    _,old_runtime=base.validated_build_selection(store,preceding['runtime_build'])
    _,old_workers=base.validated_build_selection(store,preceding['worker_build'])
    require_all_role_objects_unchanged(old_runtime,old_workers,runtime,workers)
    need(roles == preceding['roles'],'S08_CORE_LAUNCH_SAME_CURRENT_ROLE_LOCATIONS')
    need(core_launch_failure_context(ROOT,plan) == context,'S08_CORE_LAUNCH_ORIGINAL_STATE_UNCHANGED')
    exact(ROOT/CORE_LAUNCH_CORRECTION,base.encoded(dict(schema='cec-swaps-s08-prefund-core-socket-correction-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,
        original_runtime_sha256=sha(ROOT/'runtime.json'),original_artifact_bindings_sha256=sha(ROOT/'artifact-bindings.json'),
        preceding_consumed_correction_sha256=sha(ROOT/BOB_ROUTE_CORRECTION))))


def core_launch_selection():
    selected=read(ROOT/CORE_LAUNCH_CORRECTION)
    need(selected.get('schema') == 'cec-swaps-s08-prefund-core-socket-correction-v1'
         and selected['original_runtime_sha256'] == sha(ROOT/'runtime.json')
         and selected['original_artifact_bindings_sha256'] == sha(ROOT/'artifact-bindings.json')
         and selected['preceding_consumed_correction_sha256'] == sha(ROOT/BOB_ROUTE_CORRECTION)
         and selected['roles'] == read(ROOT/BOB_ROUTE_CORRECTION)['roles']
         and selected['context'] == core_launch_failure_context(ROOT,policy(ROOT/'reviewed-plan.json')),
         'S08_EXACT_CORE_LAUNCH_SOURCE_ONLY_SELECTION')
    return selected

CORE_EXECUTOR_CORRECTION='prefund-core-executor-correction.json'
CORE_EXECUTOR_CONSUMED='prefund-core-executor-continuation-started.json'
CORE_EXECUTOR_CLEANUP='cleanup-1794249851232359094.json'


def core_executor_failure_context(root,plan):
    need(root == ROOT and not (root/CORE_EXECUTOR_CONSUMED).exists(),'S08_CORE_EXECUTOR_CONTINUATION_ONCE')
    preceding=read(root/CORE_LAUNCH_CORRECTION);used=read(root/CORE_LAUNCH_CONSUMED)
    parent=read(root/'controller-parent.json')
    need(preceding['schema'] == 'cec-swaps-s08-prefund-core-socket-correction-v1'
         and used['schema'] == 'cec-swaps-s08-prefund-core-socket-continuation-v1'
         and used['correction_sha256'] == sha(root/CORE_LAUNCH_CORRECTION)
         and used['original_parent_sha256'] == sha(root/'controller-parent.json')
         and parent == preceding['context']['original_parent'],'S08_CORE_EXECUTOR_SAME_APPROVED_PARENT')
    retained_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    need({p.name for p in (root/'requests').iterdir()} == {'terms.json','approve-bob.json','approve-carol.json','approve-bob.retained','approve-carol.retained'}
         and {p.name for p in (root/'results').iterdir()} == {'state-original-0.json','state-original-1.json','state-original-2.json','approve-bob.json','approve-carol.json'}
         and not any(os.path.lexists(root/name) for name in ('original-owner-offline.json','monitor-policy.json','monitor-enroll-input.json',
             'package-capture.json','journey-completion.json','journey-result.json','core-loss-preflight.json'))
         and all((root/name).is_dir() and not list((root/name).iterdir()) for name in ('restored','s08-import','recovery-inputs')),
         'S08_CORE_EXECUTOR_EXACT_PRE_FUND_STATE')
    need((root/'captures/s08-core-loss-preflight/stderr').read_bytes().startswith(b'SWAPS_S08_PHASE_FAIL class=S08_REAL_CORE_PROC_CONFIG_RPC_PROVENANCE\n')
         and read(root/'captures/s08-core-loss-preflight/wait.json') == dict(actual_exit=101,completed_without_native_ready=False,timed_out=False),
         'S08_EXACT_CORE_PROVENANCE_FAILURE')
    cleanup=read(root/CORE_EXECUTOR_CLEANUP);processes=read(root/'native/processes.json')['processes']
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns'] and len(processes) == 32
         and all(row.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in processes)
         and all(historical_owned_process_absent(pid) for pid in
             ({row['pid'] for row in processes}|{row['pid'] for row in cleanup['owned_children']})),
         'S08_CORE_EXECUTOR_ORIGINAL_SERVICES_STOPPED')
    files=list(preceding['context']['retained_files'])+[CORE_LAUNCH_CORRECTION,CORE_LAUNCH_CONSUMED,CORE_EXECUTOR_CLEANUP,
        'core-preflight-policy.json','captures/s08-core-loss-preflight/stderr','captures/s08-core-loss-preflight/wait.json']
    retained={}
    for name in files:
        path=root/name
        need(path.is_file() and not path.is_symlink() and path.resolve() == path,'S08_CORE_EXECUTOR_CANONICAL_ORIGINAL_INPUT')
        retained[name]=sha(path)
        advancing=name.startswith('native/native-signing-guards/') or name.endswith('/cec-continuity.bin') or name == 'native/processes.json'
        if name in preceding['context']['retained_files'] and not advancing:
            need(retained[name] == preceding['context']['retained_files'][name],'S08_CORE_EXECUTOR_PRESERVED_APPROVALS_CLOCKS_AND_OWNER_STATE')
    checked=root.parent/'build/r2-core-same-namespace-preflight.json';check=read(checked)
    stopped=root.parent/'build/r2-core-executor-postfix-cleanup.json';stopped_check=read(stopped)
    need(check['status'] == 'PASS' and check['real_core_process_and_configuration_verified'] is True
         and check['original_bob_and_carol_private_sources_denied'] is True and check['process_root_aliases_denied'] is True
         and stopped_check['status'] == 'PASS' and stopped_check['overrun_seconds'] == 0
         and all(row['actual_exit'] == 0 and historical_owned_process_absent(row['pid']) for row in stopped_check['owned_children']),
         'S08_CORE_EXECUTOR_ACTUAL_PRODUCTION_PREFLIGHT_REQUIRED')
    return dict(schema='cec-swaps-s08-prefund-core-executor-context-v1',root=str(root),original_parent=parent,retained_files=retained,
        isolated_production_preflight={str(checked):sha(checked),str(stopped):sha(stopped)},original_approvals_and_signed_clocks_reused=True,native_fund_request_created=False)


def publish_core_executor_correction(roles_path):
    need(not (ROOT/CORE_EXECUTOR_CORRECTION).exists(),'S08_CORE_EXECUTOR_CORRECTION_ALREADY_SELECTED')
    plan=policy(ROOT/'reviewed-plan.json');context=core_executor_failure_context(ROOT,plan);preceding=read(ROOT/CORE_LAUNCH_CORRECTION)
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    _,old_runtime=base.validated_build_selection(store,preceding['runtime_build']);_,old_workers=base.validated_build_selection(store,preceding['worker_build'])
    require_all_role_objects_unchanged(old_runtime,old_workers,runtime,workers)
    need(roles == preceding['roles'] and core_executor_failure_context(ROOT,plan) == context,'S08_CORE_EXECUTOR_SOURCE_ONLY_CORRECTION')
    exact(ROOT/CORE_EXECUTOR_CORRECTION,base.encoded(dict(schema='cec-swaps-s08-prefund-core-executor-correction-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,original_runtime_sha256=sha(ROOT/'runtime.json'),
        original_artifact_bindings_sha256=sha(ROOT/'artifact-bindings.json'),preceding_consumed_correction_sha256=sha(ROOT/CORE_LAUNCH_CORRECTION))))


def core_executor_selection():
    selected=read(ROOT/CORE_EXECUTOR_CORRECTION)
    need(selected.get('schema') == 'cec-swaps-s08-prefund-core-executor-correction-v1'
         and selected['original_runtime_sha256'] == sha(ROOT/'runtime.json')
         and selected['original_artifact_bindings_sha256'] == sha(ROOT/'artifact-bindings.json')
         and selected['preceding_consumed_correction_sha256'] == sha(ROOT/CORE_LAUNCH_CORRECTION)
         and selected['roles'] == read(ROOT/CORE_LAUNCH_CORRECTION)['roles']
         and selected['context'] == core_executor_failure_context(ROOT,policy(ROOT/'reviewed-plan.json')),
         'S08_EXACT_CORE_EXECUTOR_SOURCE_ONLY_SELECTION')
    return selected

FUNDED_MONITOR_CORRECTION='funded-monitor-bound-correction.json'
FUNDED_MONITOR_CONSUMED='funded-monitor-bound-continuation-started.json'
FUNDED_MONITOR_CLEANUP='cleanup-1794253057400385341.json'
BOUNDED_MONITOR_POLICY='monitor-policy-bounded.json'


def narrow_unenrolled_policy(original,now):
    bounds=original['bounds'];end=min(bounds['deadline_unix'],bounds['start_unix']+7199)
    need(bounds['start_unix'] <= now < end,'S08_ORIGINAL_UNENROLLED_MONITOR_BOUND_EXPIRED')
    return {**original,'bounds':{**bounds,'deadline_unix':end}}


def funded_tail_forecast(plan):
    # Forecast only, never an operation, authority or service deadline. S07's
    # whole genuine journey took 4117.600s including startup, funding, three
    # native effects, replay and cleanup. Round that UP to 4200s for this
    # already-funded two-effect tail, and separately retain the original new
    # capture/restore allocation and this run's complete cleanup reserve.
    capture=plan['prospective_budget']['capture_import_restore']
    cleanup=plan['cleanup_reserve_seconds']
    return dict(capture_restore_seconds=capture,reused_whole_s07_seconds=4200,cleanup_seconds=cleanup,
        total_seconds=capture+4200+cleanup,basis='S07 whole genuine journey 4117.600s rounded up; current retained tail is a subset',
        scope='forecast only; original phase/global/signed/policy bounds remain hard')


def retained_funded_parent(parent,plan,now,boot):
    need(parent['schema'] == 'cec-swaps-s08-parent-v1' and parent['boot_id'] == boot
         and parent['budget_seconds'] == plan['controller_seconds'] and parent['cleanup_reserve_seconds'] == plan['cleanup_reserve_seconds']
         and parent['deadline_monotonic_ns']-parent['started_monotonic_ns'] == parent['budget_seconds']*10**9,
         'S08_ORIGINAL_FUNDED_PARENT_UNCHANGED')
    work=parent['deadline_monotonic_ns']-parent['cleanup_reserve_seconds']*10**9
    tail=funded_tail_forecast(plan)['total_seconds']
    need(parent['started_monotonic_ns'] <= now < work and parent['deadline_monotonic_ns']-now > tail*10**9,
         'S08_ORIGINAL_FUNDED_COMPLETE_TAIL_EXPIRED')
    return parent['deadline_monotonic_ns'],work


def funded_monitor_failure_context(root,plan):
    need(root == ROOT and not (root/FUNDED_MONITOR_CONSUMED).exists(),'S08_FUNDED_MONITOR_CONTINUATION_ONCE')
    preceding=read(root/CORE_EXECUTOR_CORRECTION);used=read(root/CORE_EXECUTOR_CONSUMED);parent=read(root/'controller-parent.json')
    need(used['correction_sha256'] == sha(root/CORE_EXECUTOR_CORRECTION)
         and used['original_parent_sha256'] == sha(root/'controller-parent.json')
         and parent == preceding['context']['original_parent'],'S08_FUNDED_ORIGINAL_CONSUMED_HISTORY')
    retained_funded_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    need(not any(os.path.lexists(root/name) for name in ('original-owner-offline.json','monitor-idle-metrics.json','package-capture.json',
        'monitor-unenrolled.json','monitor-completion.json','journey-completion.json','journey-result.json',
        'requests/native-claim.json','requests/external-claim-prepare.json','requests/monitor-enroll-bounded.json'))
        and all(not list((root/name).iterdir()) for name in ('restored','s08-import','recovery-inputs')),
        'S08_FUNDED_NO_CAPTURE_LOSS_CLAIM_OR_SECOND_ENROLLMENT')
    rejected=read(root/'results/monitor-enroll.json');draft=read(root/'monitor-policy.json');draft_input=read(root/'monitor-enroll-input.json')
    actor=read(root/'s08-monitor-enroll-actor.json')
    need(rejected['response']['status'] == 'refused' and rejected['response']['error_code'] == 'AUTHORITY_GUARDED'
         and rejected['request_sha256'] == sha(root/'requests/monitor-enroll.json') and actor['outcome'] == 'stopped'
         and actor['proof_jobs_started'] == actor['network_jobs_started'] == actor['worker_failures'] == 0
         and draft['bounds']['deadline_unix']-draft['bounds']['start_unix'] > 7200
         and draft_input['start_unix'] == draft['bounds']['start_unix'] and draft_input['deadline_unix'] == draft['bounds']['deadline_unix'],
         'S08_EXACT_UNENROLLED_POLICY_PARENT_REFUSAL')
    narrowed=narrow_unenrolled_policy(draft,int(time.time()))
    funding=read(root/'results/native-fund.json')['response']['swap']
    need(funding['transaction_id_hex'] == '86f5121ddecf0c9770a631c97e0ecd346e5de57bcb5eb84f677f80fc971aabb4'
         and bytes(draft['trade']).hex() == funding['trade_id_hex'] and draft['fee'] == 1,
         'S08_EXACT_ORIGINAL_NATIVE_FUNDED_TRADE')
    for actor_name in ('bob','carol'):
        observed=read(root/f'results/{actor_name}-abort-both-funded.json')['response']['swap']['abort_observation']
        need(observed['decision'] == 'both_funded_without_locally_known_exposure'
             and observed['native_funding_transaction_id_hex'] == funding['transaction_id_hex']
             and observed['native_consumed_by_transaction_id_hex'] is None and observed['external']['possibly_exposed'] is False,
             'S08_ORIGINAL_BOTH_FUNDED_WITHOUT_KNOWLEDGE')
    external=read(root/'results/external-terminal-external-fund.json')
    need(external['action'] == 'Fund' and external['canonical_charge']['paid'] == 1000
         and external['checked_delivery']['principal_sats'] == 1000000,'S08_ORIGINAL_BTC_PRINCIPAL_AND_FEE')
    cleanup=read(root/FUNDED_MONITOR_CLEANUP);processes=read(root/'native/processes.json')['processes']
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns'] and len(processes) == 40
         and all(row.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in processes)
         and all(historical_owned_process_absent(pid) for pid in
             ({row['pid'] for row in processes}|{row['pid'] for row in cleanup['owned_children']})),
         'S08_FUNDED_ALL_ORIGINAL_SERVICES_STOPPED')
    files=list(preceding['context']['retained_files'])+[CORE_EXECUTOR_CORRECTION,CORE_EXECUTOR_CONSUMED,FUNDED_MONITOR_CLEANUP,
        'monitor-policy.json','monitor-enroll-input.json','s08-monitor-enroll-actor.json','native/processes.json']
    files += [str(p.relative_to(root)) for directory in ('requests','results') for p in (root/directory).iterdir() if p.is_file()]
    trade=funding['trade_id_hex']
    for owner in ('q','r'):
        for path in (root/f'w/{owner}/swap-external/{trade}',root/f'w/{owner}/swap-external/{trade}-keyring'):
            files += [str(p.relative_to(root)) for p in path.rglob('*') if p.is_file()]
    retained={}
    for name in files:
        path=root/name;need(path.is_file() and not path.is_symlink() and path.resolve() == path,'S08_FUNDED_RETAINED_ORIGINAL_FILE')
        retained[name]=sha(path)
    return dict(schema='cec-swaps-s08-funded-monitor-bound-context-v1',root=str(root),original_parent=parent,retained_files=retained,
        native_funding=funding,external_funding=external,narrowed_policy=narrowed,original_policy_start=draft['bounds']['start_unix'],
        original_funding_and_signing_reused=True)


def publish_funded_monitor_correction(roles_path):
    need(not (ROOT/FUNDED_MONITOR_CORRECTION).exists() and not (ROOT/BOUNDED_MONITOR_POLICY).exists(),'S08_FUNDED_CORRECTION_NEW_SELECTION_ONLY')
    plan=policy(ROOT/'reviewed-plan.json');context=funded_monitor_failure_context(ROOT,plan);preceding=read(ROOT/CORE_EXECUTOR_CORRECTION)
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    _,old_runtime=base.validated_build_selection(store,preceding['runtime_build']);_,old_workers=base.validated_build_selection(store,preceding['worker_build'])
    require_only_wallet_test_changed(old_runtime,old_workers,runtime,workers)
    need(funded_monitor_failure_context(ROOT,plan) == context,'S08_FUNDED_STATE_UNCHANGED_DURING_PUBLICATION')
    exact(ROOT/BOUNDED_MONITOR_POLICY,base.encoded(context['narrowed_policy']))
    exact(ROOT/FUNDED_MONITOR_CORRECTION,base.encoded(dict(schema='cec-swaps-s08-funded-monitor-bound-correction-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,original_runtime_sha256=sha(ROOT/'runtime.json'),
        original_artifact_bindings_sha256=sha(ROOT/'artifact-bindings.json'),bounded_policy_sha256=sha(ROOT/BOUNDED_MONITOR_POLICY),
        preceding_consumed_correction_sha256=sha(ROOT/CORE_EXECUTOR_CORRECTION))))


def funded_monitor_selection():
    selected=read(ROOT/FUNDED_MONITOR_CORRECTION)
    need(selected['schema'] == 'cec-swaps-s08-funded-monitor-bound-correction-v1'
         and selected['original_runtime_sha256'] == sha(ROOT/'runtime.json')
         and selected['original_artifact_bindings_sha256'] == sha(ROOT/'artifact-bindings.json')
         and selected['preceding_consumed_correction_sha256'] == sha(ROOT/CORE_EXECUTOR_CORRECTION)
         and selected['bounded_policy_sha256'] == sha(ROOT/BOUNDED_MONITOR_POLICY)
         and selected['context'] == funded_monitor_failure_context(ROOT,policy(ROOT/'reviewed-plan.json')),
         'S08_EXACT_FUNDED_MONITOR_BOUND_SELECTION')
    return selected

FUNDED_PROFILE_CORRECTION='funded-profile-query-correction.json'
FUNDED_PROFILE_CONSUMED='funded-profile-query-continuation-started.json'
FUNDED_PROFILE_CLEANUP='cleanup-1794254013121060704.json'


def funded_profile_failure_context(root,plan):
    need(root == ROOT and not (root/FUNDED_PROFILE_CONSUMED).exists(),'S08_FUNDED_PROFILE_CONTINUATION_ONCE')
    preceding=read(root/FUNDED_MONITOR_CORRECTION);used=read(root/FUNDED_MONITOR_CONSUMED)
    need(preceding['schema'] == 'cec-swaps-s08-funded-monitor-bound-correction-v1'
         and used['schema'] == 'cec-swaps-s08-funded-monitor-bound-continuation-v1'
         and used['correction_sha256'] == sha(root/FUNDED_MONITOR_CORRECTION)
         and used['original_parent_sha256'] == sha(root/'controller-parent.json')
         and preceding['bounded_policy_sha256'] == sha(root/BOUNDED_MONITOR_POLICY),
         'S08_FUNDED_PROFILE_ORIGINAL_CONSUMED_SELECTION')
    context=preceding['context'];parent=read(root/'controller-parent.json')
    need(parent == context['original_parent'],'S08_FUNDED_PROFILE_ORIGINAL_PARENT')
    retained_funded_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    need(read(root/BOUNDED_MONITOR_POLICY) == context['narrowed_policy']
         and int(time.time()) < context['narrowed_policy']['bounds']['deadline_unix']
         and not any(os.path.lexists(root/name) for name in ('monitor-unenrolled.json','monitor-idle-metrics.json','package-capture.json',
             'original-owner-offline.json','monitor-completion.json','requests/monitor-enroll-bounded.json')),
         'S08_FUNDED_PROFILE_NO_NEW_FUNDED_ACTIONS')
    failure=read(root/'captures/s08-native-start-06/lifecycle.json')
    cleanup=read(root/FUNDED_PROFILE_CLEANUP);processes=read(root/'native/processes.json')['processes']
    need(failure['operation'] == 'start' and failure['error_class'] == 'TimeoutExpired' and failure['success'] is False
         and failure['duration_seconds'] >= 30 and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns'] and len(processes) == 40
         and all(row.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in processes),
         'S08_EXACT_PRESTART_PROFILE_QUERY_TIMEOUT')
    files=list(context['retained_files'])+[FUNDED_MONITOR_CORRECTION,FUNDED_MONITOR_CONSUMED,BOUNDED_MONITOR_POLICY,
        FUNDED_PROFILE_CLEANUP,'captures/s08-native-start-06/lifecycle.json']
    retained={}
    for name in files:
        path=root/name;need(path.is_file() and not path.is_symlink() and path.resolve() == path,'S08_FUNDED_PROFILE_RETAINED_FILE')
        retained[name]=sha(path)
        if name in context['retained_files']:need(retained[name] == context['retained_files'][name],'S08_FUNDED_PROFILE_NO_STATE_OR_JOURNAL_CHANGE')
    return {**context,'schema':'cec-swaps-s08-funded-profile-query-context-v1','retained_files':retained,
        'no_new_native_service_or_financial_actions':True,'funded_tail_forecast':funded_tail_forecast(plan)}


def publish_funded_profile_correction(roles_path):
    need(not (ROOT/FUNDED_PROFILE_CORRECTION).exists(),'S08_FUNDED_PROFILE_CORRECTION_NEW_ONLY')
    plan=policy(ROOT/'reviewed-plan.json');context=funded_profile_failure_context(ROOT,plan);preceding=read(ROOT/FUNDED_MONITOR_CORRECTION)
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    _,old_runtime=base.validated_build_selection(store,preceding['runtime_build']);_,old_workers=base.validated_build_selection(store,preceding['worker_build'])
    require_all_role_objects_unchanged(old_runtime,old_workers,runtime,workers)
    need(roles == preceding['roles'] and funded_profile_failure_context(ROOT,plan) == context,'S08_FUNDED_PROFILE_SOURCE_ONLY_CORRECTION')
    exact(ROOT/FUNDED_PROFILE_CORRECTION,base.encoded(dict(schema='cec-swaps-s08-funded-profile-query-correction-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,original_runtime_sha256=sha(ROOT/'runtime.json'),
        original_artifact_bindings_sha256=sha(ROOT/'artifact-bindings.json'),bounded_policy_sha256=sha(ROOT/BOUNDED_MONITOR_POLICY),
        preceding_consumed_correction_sha256=sha(ROOT/FUNDED_MONITOR_CORRECTION))))


def funded_profile_selection():
    selected=read(ROOT/FUNDED_PROFILE_CORRECTION)
    need(selected['schema'] == 'cec-swaps-s08-funded-profile-query-correction-v1'
         and selected['original_runtime_sha256'] == sha(ROOT/'runtime.json')
         and selected['original_artifact_bindings_sha256'] == sha(ROOT/'artifact-bindings.json')
         and selected['bounded_policy_sha256'] == sha(ROOT/BOUNDED_MONITOR_POLICY)
         and selected['preceding_consumed_correction_sha256'] == sha(ROOT/FUNDED_MONITOR_CORRECTION)
         and selected['roles'] == read(ROOT/FUNDED_MONITOR_CORRECTION)['roles']
         and selected['context'] == funded_profile_failure_context(ROOT,policy(ROOT/'reviewed-plan.json')),
         'S08_EXACT_FUNDED_PROFILE_QUERY_SELECTION')
    return selected

POST_IMPORT_CORRECTION='postimport-transport-correction.json'
POST_IMPORT_CONSUMED='postimport-transport-continuation-started.json'
POST_IMPORT_CLEANUP='cleanup-1794256442688989136.json'


def post_import_tail_forecast(plan):
    return dict(total_seconds=4200+plan['cleanup_reserve_seconds'],reused_whole_s07_seconds=4200,
        cleanup_seconds=plan['cleanup_reserve_seconds'],completed_capture_and_import_reserved_again=False,
        scope='remaining-tail forecast only; original hard phase/global/monitor/signed bounds remain')


def retained_post_import_parent(parent,plan,now,boot,monitor_end):
    need(parent['schema'] == 'cec-swaps-s08-parent-v1' and parent['boot_id'] == boot
         and parent['budget_seconds'] == plan['controller_seconds'] and parent['cleanup_reserve_seconds'] == plan['cleanup_reserve_seconds']
         and parent['deadline_monotonic_ns']-parent['started_monotonic_ns'] == parent['budget_seconds']*10**9,
         'S08_POSTIMPORT_ORIGINAL_PARENT_UNCHANGED')
    work=parent['deadline_monotonic_ns']-parent['cleanup_reserve_seconds']*10**9
    need(parent['started_monotonic_ns'] <= now < work and parent['deadline_monotonic_ns']-now > post_import_tail_forecast(plan)['total_seconds']*10**9
         and int(time.time()) < monitor_end,'S08_POSTIMPORT_ORIGINAL_HARD_BOUNDS_EXPIRED')
    return parent['deadline_monotonic_ns'],work


def require_post_import_sdk_changes(old_runtime,old_workers,new_runtime,new_workers):
    need(set(old_runtime['roles']) == set(new_runtime['roles']) == RUNTIME
         and {name for name in RUNTIME if old_runtime['roles'][name] != new_runtime['roles'][name]} <= {'wallet'}
         and set(old_workers['roles']) == set(new_workers['roles']) == WORKERS
         and {name for name in WORKERS if old_workers['roles'][name] != new_workers['roles'][name]} == {'wallet_test'},
         'S08_POSTIMPORT_ONLY_CURRENT_WALLET_APPLICATION_AND_TEST_SDK_MAY_CHANGE')


def post_import_failure_context(root,plan):
    need(root == ROOT and not (root/POST_IMPORT_CONSUMED).exists(),'S08_POSTIMPORT_CONTINUATION_ONCE')
    preceding=read(root/FUNDED_PROFILE_CORRECTION);used=read(root/FUNDED_PROFILE_CONSUMED);parent=read(root/'controller-parent.json')
    need(used['correction_sha256'] == sha(root/FUNDED_PROFILE_CORRECTION)
         and used['original_parent_sha256'] == sha(root/'controller-parent.json')
         and parent == preceding['context']['original_parent'],'S08_POSTIMPORT_RETAINED_ORIGINAL_HISTORY')
    policy=read(root/'recovery-inputs/monitor-policy.json')
    need(policy == read(root/BOUNDED_MONITOR_POLICY),'S08_POSTIMPORT_SAME_INSTALLED_MONITOR_POLICY')
    retained_post_import_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip(),policy['bounds']['deadline_unix'])
    captured=read(root/'package-capture.json');receipt=read(root/'recovery-inputs/latest-receipt.json')
    inactive=read(root/'s08-import/inactive-check-0.json');denial=read(root/'s08-import/source-denial.json')
    offline=read(root/'original-owner-offline.json')
    need(captured['status'] == inactive['status'] == denial['status'] == 'PASS'
         and captured['receipt'] == receipt and inactive['package_preview'] == receipt['preview']
         and inactive['financial_actor_started'] is False and inactive['fence'] is False
         and denial['original_bob_and_carol_private_sources_denied'] is True
         and denial['original_driver_sidecars_denied'] is True
         and offline['original_deadline'] == parent and offline['capture_sha256'] == sha(root/'package-capture.json'),
         'S08_POSTIMPORT_EXACT_CHECKPOINT_AND_LOSS_BOUNDARY')
    destination=root/'restored/bob'
    need({p.name for p in destination.iterdir()} == {'original-inputs','engine-genesis.json'}
         and not any(os.path.lexists(root/name) for name in ('restored/recovery-fence.json','restored/bob/writer-context',
             'restored/bob/restore-complete','package-activation.json','monitor-completion.json','journey-completion.json','journey-result.json',
             'results/native-claim-financial.json','requests/native-onward.json'))
         and not list((root/'q').glob('rebind-*')) and not list((root/'q').glob('fence*')),
         'S08_POSTIMPORT_EXACT_PREHISTORY_NO_FENCE_OR_CLAIM')
    failure=(root/'captures/s08-recovery-restore-to-fence/stderr').read_bytes()
    need(b'PNDR_OWNER_RESTORE stage=COORDINATOR_REBIND class=RECOVERY_NOT_AUTHORIZED_OR_GUARDED' in failure
         and read(root/'captures/s08-recovery-restore-to-fence/wait.json')['actual_exit'] == 101,
         'S08_POSTIMPORT_EXACT_PRE_REBIND_TRANSPORT_FAILURE')
    claim=read(root/'results/external-terminal-external-claim.json')
    need(claim['action'] == 'Claim' and claim['canonical_charge']['paid'] == 1000
         and claim['checked_delivery']['principal_sats'] == 1000000,'S08_POSTIMPORT_ORIGINAL_PUBLIC_CLAIM_DELIVERY')
    cleanup=read(root/POST_IMPORT_CLEANUP);processes=read(root/'native/processes.json')['processes']
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns'] and len(processes) == 48
         and all(row.get('terminal') == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in processes)
         and all(historical_owned_process_absent(pid) for pid in
             ({row['pid'] for row in processes}|{row['pid'] for row in cleanup['owned_children']})),
         'S08_POSTIMPORT_ORIGINAL_SERVICES_STOPPED')
    # Do not consult the vanished original Bob/Carol sources or secret-bearing
    # driver requests. The replacement factors are the authenticated import.
    files=['controller-parent.json','runtime.json','artifact-bindings.json','native/manifest.json','native/engine-genesis.json',
        'native/pndr-local-authorization.json','native/processes.json','reviewed-plan.json','clock-origin.json',
        FUNDED_PROFILE_CORRECTION,FUNDED_PROFILE_CONSUMED,POST_IMPORT_CLEANUP,'original-owner-offline.json',
        BOUNDED_MONITOR_POLICY,'package-capture.json','monitor-idle-metrics.json','s08-import/inactive-check-0.json',
        's08-import/source-denial.json','q/writer-context','captures/s08-recovery-restore-to-fence/stderr',
        'captures/s08-recovery-restore-to-fence/wait.json','results/native-fund.json','results/native-fund-financial.json',
        'results/external-terminal-external-fund.json','results/external-terminal-external-claim.json',
        'results/bob-abort-native-only.json','results/bob-abort-both-funded.json','results/carol-abort-both-funded.json']
    for directory in ('recovery-inputs','s08-import/native','restored/bob'):
        files += [str(p.relative_to(root)) for p in (root/directory).rglob('*') if p.is_file()]
    manifest=read(root/'native/manifest.json');original_wallet=manifest['binaries']['wallet']
    native_wallet='native/'+original_wallet['file']
    need(sha(root/native_wallet) == original_wallet['sha256'] == read(root/'artifact-bindings.json')['runtime']['roles']['wallet']['sha256'],
         'S08_POSTIMPORT_FROZEN_NATIVE_WALLET_ALIAS_UNCHANGED')
    files.append(native_wallet)
    retained={}
    for name in files:
        path=root/name;need(path.is_file() and not path.is_symlink() and path.resolve() == path,'S08_POSTIMPORT_CANONICAL_ORIGINAL_FACTOR')
        retained[name]=sha(path)
    return dict(schema='cec-swaps-s08-postimport-transport-context-v1',root=str(root),original_parent=parent,retained_files=retained,
        native_funding=read(root/'results/native-fund.json')['response']['swap'],original_public_claim=claim,monitor_end=policy['bounds']['deadline_unix'],
        original_imported_checkpoint=receipt,partial_shape=['engine-genesis.json','original-inputs'],remaining_forecast=post_import_tail_forecast(plan),
        required_resume='existing recovery-resume-to-fence with imported factors and fresh signed original head',
        original_native_wallet_alias_retained=True)


def publish_post_import_correction(roles_path):
    need(not (ROOT/POST_IMPORT_CORRECTION).exists(),'S08_POSTIMPORT_CORRECTION_NEW_ONLY')
    plan=policy(ROOT/'reviewed-plan.json');context=post_import_failure_context(ROOT,plan);preceding=read(ROOT/FUNDED_PROFILE_CORRECTION)
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    _,old_runtime=base.validated_build_selection(store,preceding['runtime_build']);_,old_workers=base.validated_build_selection(store,preceding['worker_build'])
    require_post_import_sdk_changes(old_runtime,old_workers,runtime,workers)
    need(post_import_failure_context(ROOT,plan) == context,'S08_POSTIMPORT_STATE_UNCHANGED_DURING_PUBLICATION')
    wallet=runtime['roles']['wallet']
    exact(ROOT/POST_IMPORT_CORRECTION,base.encoded(dict(schema='cec-swaps-s08-postimport-transport-correction-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,current_wallet_application=dict(path=str(store.object(wallet['sha256'])),sha256_hex=wallet['sha256']),
        original_runtime_sha256=sha(ROOT/'runtime.json'),original_artifact_bindings_sha256=sha(ROOT/'artifact-bindings.json'),
        preceding_consumed_correction_sha256=sha(ROOT/FUNDED_PROFILE_CORRECTION))))


def post_import_selection():
    selected=read(ROOT/POST_IMPORT_CORRECTION)
    need(selected['schema'] == 'cec-swaps-s08-postimport-transport-correction-v1'
         and selected['original_runtime_sha256'] == sha(ROOT/'runtime.json')
         and selected['original_artifact_bindings_sha256'] == sha(ROOT/'artifact-bindings.json')
         and selected['preceding_consumed_correction_sha256'] == sha(ROOT/FUNDED_PROFILE_CORRECTION)
         and selected['context'] == post_import_failure_context(ROOT,policy(ROOT/'reviewed-plan.json')),
         'S08_EXACT_POSTIMPORT_TRANSPORT_SELECTION')
    return selected


POST_ACTIVATION_CORRECTION='postactivation-readiness-correction.json'
POST_ACTIVATION_CONSUMED='postactivation-readiness-continuation-started.json'
POST_ACTIVATION_CLEANUP='cleanup-1794259284963951826.json'
POST_ACTIVATION_STARTUP_CORRECTION='postactivation-startup-correction.json'
POST_ACTIVATION_STARTUP_CONSUMED='postactivation-startup-continuation-started.json'
POST_ACTIVATION_STARTUP_CLEANUP='cleanup-1794259776219749450.json'


def require_deferred_original_monitor(response,policy):
    monitor=response['swap']['monitor']
    need(response['status']=='deferred' and response['error_code']=='AUTHORITY_GUARDED'
         and monitor['issued'] is False and monitor['observation']=='unknown' and monitor['ticks']==3
         and monitor['command_id']==bytes(policy['command']).hex()
         and monitor['deadline_unix']==policy['bounds']['deadline_unix']
         and not response['swap'].get('transaction_id_hex'),'S08_EXACT_FIRST_DEFERRED_NO_FINANCIAL_EFFECT')
    return monitor


def checked_dead_owner_sockets(root):
    record=read(root/'monitor-stale-sockets-cleanup.json')
    need(record['status']=='PASS' and record['original_process_cleanup']==POST_ACTIVATION_STARTUP_CLEANUP
         and record['original_native_process_records']==64 and record['unlinked_only_verified_socket_inodes'] is True
         and record['wallet_history_unchanged'] is True and record['parent']==str(root/'core/service-view/root'),
         'S08_EXACT_OWNED_STALE_SOCKET_CLEANUP')
    rows=record['verified_sockets']
    need([(v['name'],v['inode'],v['mode'],v['uid'],v['connect_errno']) for v in rows]
         ==[('owner-1.sock',75832194,'0600',os.getuid(),'ECONNREFUSED'),('owner-1.sock.control',75833643,'0600',os.getuid(),'ECONNREFUSED')]
         and all(not os.path.lexists(root/'core/service-view/root'/v['name']) for v in rows),'S08_STALE_SOCKETS_REMOVED_ONLY_AFTER_REFUSAL')
    return rows


def post_activation_failure_context(root,plan,startup=False):
    consumed=POST_ACTIVATION_STARTUP_CONSUMED if startup else POST_ACTIVATION_CONSUMED
    cleanup_name=POST_ACTIVATION_STARTUP_CLEANUP if startup else POST_ACTIVATION_CLEANUP
    need(root==ROOT and not (root/consumed).exists(),'S08_POSTACTIVATION_ONCE')
    preceding=read(root/POST_IMPORT_CORRECTION);used=read(root/POST_IMPORT_CONSUMED)
    parent=read(root/'controller-parent.json');policy=read(root/'recovery-inputs/monitor-policy.json')
    need(used['correction_sha256']==sha(root/POST_IMPORT_CORRECTION) and parent==preceding['context']['original_parent'],
         'S08_POSTACTIVATION_ORIGINAL_PARENT_AND_IMPORT')
    retained_post_import_parent(parent,plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip(),policy['bounds']['deadline_unix'])
    stopped=read(root/'monitor-deferred-stop.json');receipt=stopped['original_receipt']
    monitor=require_deferred_original_monitor(read(root/receipt)['response'],policy)
    activation=read(root/'package-activation.json');fence=read(root/'restored/recovery-fence.json')
    need(activation['status']=='PASS' and activation['disk_reopened'] is True and activation['production_snapshot_rejoin'] is True
         and fence['writer_generation']==2 and fence['verified_height']==189
         and read(root/'restored/recovery-guard-refusal.json')['status']=='PASS'
         and read(root/'restored/recovery-stale-writer-refusal.json')['status']=='PASS'
         and (root/'restored/bob/restore-complete').is_file(),'S08_POSTACTIVATION_COMPLETED_RECOVERY_RETAINED')
    failure=(root/'captures/s08-monitor-tick/stderr').read_bytes()
    need(b'PNDR_OWNER_SWAP_EXTERNAL class=SWAP_OBSERVATION_INVALID' in failure and stopped['issued'] is False
         and stopped['transaction_present'] is False and stopped['signal']=='SIGTERM', 'S08_POSTACTIVATION_EXACT_READINESS_FAILURE')
    need(not any((root/name).exists() for name in ('monitor-completion.json','journey-completion.json','journey-result.json',
         'results/native-claim-financial.json','requests/native-onward.json')),'S08_POSTACTIVATION_NO_CLAIM_OR_ONWARD')
    cleanup=read(root/cleanup_name);processes=read(root/'native/processes.json')['processes']
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==parent['deadline_monotonic_ns'] and len(processes)==(64 if startup else 56)
         and all(row.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for row in processes)
         and all(historical_owned_process_absent(pid) for pid in ({r['pid'] for r in processes}|{r['pid'] for r in cleanup['owned_children']})),
         'S08_POSTACTIVATION_SERVICES_STOPPED')
    files=['controller-parent.json','runtime.json','artifact-bindings.json','native/manifest.json','native/processes.json',
        POST_IMPORT_CORRECTION,POST_IMPORT_CONSUMED,cleanup_name,'monitor-deferred-stop.json',receipt,
        'package-activation.json','restored/recovery-fence.json','restored/recovery-guard-refusal.json',
        'restored/recovery-stale-writer-refusal.json','captures/s08-monitor-tick/stderr','original-owner-offline.json',
        'recovery-inputs/monitor-policy.json','results/native-fund.json','results/external-terminal-external-claim.json',
        'restored/bob/writer-context','restored/bob/restore-complete']
    # Bind the actual inactive-import factors and active owner history without opening original Bob/Carol sources.
    for directory in ('recovery-inputs','s08-import/native','restored/bob/owner','restored/bob/restored'):
        files += [str(p.relative_to(root)) for p in (root/directory).rglob('*') if p.is_file()]
    sockets=[]
    if startup:
        used_start=read(root/POST_ACTIVATION_CONSUMED)
        need(used_start['correction_sha256']==sha(root/POST_ACTIVATION_CORRECTION)
             and b'NAM_OWNER_ACTOR stage=START class=PNDR_OWNER_ACTOR' in (root/'captures/s08-monitor-tick-02/stderr').read_bytes()
             and read(root/'captures/s08-monitor-tick-02/wait.json')['actual_exit']==101,'S08_EXACT_POSTACTIVATION_STARTUP_FAILURE')
        sockets=checked_dead_owner_sockets(root)
        files += ['monitor-stale-sockets-cleanup.json',POST_ACTIVATION_CORRECTION,POST_ACTIVATION_CONSUMED,'captures/s08-monitor-tick-02/stderr','captures/s08-monitor-tick-02/wait.json']
    retained={name:sha(root/name) for name in files}
    return dict(schema='cec-swaps-s08-postactivation-readiness-context-v1',root=str(root),original_parent=parent,
        retained_files=retained,monitor=monitor,monitor_end=policy['bounds']['deadline_unix'],dead_owner_sockets=sockets,
        native_funding=preceding['context']['native_funding'],original_public_claim=preceding['context']['original_public_claim'],
        remaining_forecast=post_import_tail_forecast(plan),required_resume='active restored owner only; fresh actual Core tip, same installed monitor command')


def publish_post_activation_correction(roles_path,startup=False):
    selection_name=POST_ACTIVATION_STARTUP_CORRECTION if startup else POST_ACTIVATION_CORRECTION
    preceding_name=POST_ACTIVATION_CORRECTION if startup else POST_IMPORT_CORRECTION
    need(not (ROOT/selection_name).exists(),'S08_POSTACTIVATION_NEW_SELECTION')
    context=post_activation_failure_context(ROOT,policy(ROOT/'reviewed-plan.json'),startup);old=read(ROOT/preceding_name)
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    _,old_runtime=base.validated_build_selection(store,old['runtime_build']);_,old_workers=base.validated_build_selection(store,old['worker_build'])
    if startup:need(old_runtime['roles']==runtime['roles'] and old_workers['roles']==workers['roles'],'S08_STARTUP_ALL_ROLE_OBJECTS_UNCHANGED')
    else:require_only_wallet_test_changed(old_runtime,old_workers,runtime,workers)
    need(post_activation_failure_context(ROOT,policy(ROOT/'reviewed-plan.json'),startup)==context,'S08_POSTACTIVATION_UNCHANGED_DURING_PUBLICATION')
    exact(ROOT/selection_name,base.encoded(dict(schema='cec-swaps-s08-postactivation-readiness-correction-v1',
        context=context,runtime_build=runtime_id,worker_build=worker_id,roles=roles,preceding_sha256=sha(ROOT/preceding_name))))


def post_activation_selection():
    startup=(ROOT/POST_ACTIVATION_STARTUP_CORRECTION).exists()
    selected=read(ROOT/(POST_ACTIVATION_STARTUP_CORRECTION if startup else POST_ACTIVATION_CORRECTION))
    need(selected['schema']=='cec-swaps-s08-postactivation-readiness-correction-v1'
         and selected['preceding_sha256']==sha(ROOT/(POST_ACTIVATION_CORRECTION if startup else POST_IMPORT_CORRECTION))
         and selected['context']==post_activation_failure_context(ROOT,policy(ROOT/'reviewed-plan.json'),startup),
         'S08_EXACT_POSTACTIVATION_SELECTION')
    return selected


# C2R is one new prospective owner-authorized recovery of the same marked
# original operation. It never clears dispatch history or renews C1/C2 records.
C2R_SELECTION='s08-c2r-selection.json'
C2R_SUPPLEMENT='s08-c2r-started.json'
C2R_OWNER_DECISION='c2r-owner-decision.json'
C2R_FINAL_STATE='c2-stopped-state.json'
C2R_FINAL_QUERY='c2-final-original-query.json'
C2R_PREFLIGHT='c2r-recovery-preflight.json'


C2R_QUERY_SELECTION='s08-c2r-query-selection.json'


def validate_c2r_query_selection(value):
    need(value['schema']=='cec-swaps-s08-c2r-query-selection-v1' and value['root']==str(ROOT)
         and value['original_selection_sha256']==sha(ROOT/C2R_SELECTION) and value['supplement_sha256']==sha(ROOT/C2R_SUPPLEMENT)
         and value['execution_correction_sha256']==sha(ROOT/C2R_EXECUTION),'S08_C2R_QUERY_EXACT_CURRENT_LINEAGE')
    validate_c2r_supplement(read(ROOT/C2R_SUPPLEMENT));original=read(ROOT/C2R_SELECTION);roles=value['roles']
    changed={name for name in roles if roles[name]!=original['roles'].get(name)}
    need(set(roles)==set(original['roles']) and 'wallet_test' in changed and changed<={'wallet_test','supplemental_verifier'}
         and roles['verifier']==original['roles']['verifier'] and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_C2R_QUERY_ONLY_CURRENT_SOFTWARE')
    return value


def c2r_query_selection():
    value=validate_c2r_query_selection(read(ROOT/C2R_QUERY_SELECTION));context=value['context']
    need(context['failed_actor_file']=='c2r-status-failed-actor.json'
         and context['failed_actor_origin']=='core/service-view/root/s08-c2r-original-continue-attempt-1-actor.json'
         and all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items()),
         'S08_C2R_QUERY_CURRENT_FAILED_ACTOR_AND_CAPTURE_BINDINGS')
    return value


def publish_c2r_query_selection(roles_path):
    need(not os.path.lexists(ROOT/C2R_QUERY_SELECTION),'S08_C2R_QUERY_SELECTION_ONCE')
    c2r_selection();stopped=c2r_stopped(ROOT,initial=False);parent=read(ROOT/C2R_SUPPLEMENT);validate_c2r_supplement(parent)
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],'S08_C2R_QUERY_CURRENT_AUDITOR')
    alias='c2r-status-failed-actor.json';origin='core/service-view/root/s08-c2r-original-continue-attempt-1-actor.json'
    need(sha(ROOT/alias)==sha(ROOT/origin),'S08_C2R_QUERY_EXACT_FAILED_ACTOR_ALIAS')
    actor=read(ROOT/alias)
    need(actor['outcome']=='stopped' and actor['proof_jobs_started']==actor['network_jobs_started']==0,'S08_C2R_QUERY_ZERO_WORKER_ORIGIN')
    files=(stopped['cleanup_file'],C2R_SELECTION,C2R_SUPPLEMENT,C2R_EXECUTION,alias,origin,
        'captures/s08-c2r-recovery-continue-03/stderr','captures/s08-c2r-recovery-continue-03/wait.json','captures/s08-c2r-recovery-continue-03/process.json')
    context=dict(reason='exact-original writer-locked consumption query only; no recovery parameter or financial action',stopped=stopped,
        failed_actor_file=alias,failed_actor_origin=origin,retained_files={name:sha(ROOT/name) for name in files})
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    original=read(ROOT/C2R_SELECTION)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build'])
    _,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest)
    roles['supplemental_verifier']=supplemental
    need(c2r_stopped(ROOT,initial=False)==stopped,'S08_C2R_QUERY_STOPPED_STATE_UNCHANGED')
    validate_c2r_supplement(parent)
    value=dict(schema='cec-swaps-s08-c2r-query-selection-v1',root=str(ROOT),context=context,
        original_selection_sha256=sha(ROOT/C2R_SELECTION),supplement_sha256=sha(ROOT/C2R_SUPPLEMENT),execution_correction_sha256=sha(ROOT/C2R_EXECUTION),
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    validate_c2r_query_selection(value);persist_c1_record(ROOT/C2R_QUERY_SELECTION,value)


def load_c2r_consumption_reconciliation(started_unix_ns):
    paths=[path for path in ROOT.glob('c2r-consumption-reconciliation*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(paths,'S08_C2R_FRESH_QUERY_ONLY_REPORT_REQUIRED')
    path=max(paths,key=lambda value:value.stat().st_mtime_ns);report=read(path)
    need(report['schema']=='cec-swaps-s08-c2r-consumption-reconciliation-v1' and report['source_bound'] is True
         and report['normal_owner_stop'] is True and report['owner_actor_started'] is False
         and report['financial_command_issued'] is False and report['proof_jobs_started']==report['network_jobs_started']==0
         and report['original_command_id']==C1_COMMAND and report['native_command_hex']==C1_NATIVE_COMMAND
         and report['trade_id_hex']==C1_TRADE,'S08_C2R_EXACT_QUERY_ONLY_RESULT')
    # Consumption, outbox and winner are observations, never permission to clear
    # history, issue Continue, create a grant, or reconstruct a proof.
    need('consumed_record' in report and 'consumed_record_sha256' in report
         and 'original_outbox_tx_hex' in report and 'transaction_id_hex' in report and 'escrow_winner_hex' in report,
         'S08_C2R_COMPLETE_CONSUMPTION_OBSERVATION')
    return report


# Prospective startup reissue remains inactive until a new explicit owner
# decision exists. These validation helpers create no selection, clock or grant.
STARTUP_REISSUE_SELECTION='s08-c2r-startup-reissue-selection.json'
STARTUP_REISSUE_SUPPLEMENT='s08-c2r-startup-reissue-started.json'
STARTUP_REISSUE_DECISION='c2r-startup-reissue-owner-decision.json'


STARTUP_REISSUE_EXECUTION='s08-c2r-startup-reissue-execution-correction.json'
STARTUP_REISSUE_EXECUTION_2='s08-c2r-startup-reissue-execution-correction-2.json'


def startup_reissue_execution_path():
    if (ROOT/STARTUP_REISSUE_EXECUTION_2).exists():
        need((ROOT/STARTUP_REISSUE_EXECUTION).exists(),'S08_STARTUP_EXECUTION_PREDECESSOR_REQUIRED')
        return ROOT/STARTUP_REISSUE_EXECUTION_2
    return ROOT/STARTUP_REISSUE_EXECUTION if (ROOT/STARTUP_REISSUE_EXECUTION).exists() else None


def startup_reissue_execution_context(second=False):
    startup_reissue_selection();validate_startup_reissue_supplement(read(ROOT/STARTUP_REISSUE_SUPPLEMENT))
    stopped=startup_reissue_stopped(retry=True)
    capture='captures/s08-startup-reissue-preflight'+('-02' if second else '')
    actor='core/service-view/root/s08-startup-reissue-preflight'+('-attempt-1' if second else '')+'-actor.json'
    need(b'SWAPS_S08_PHASE_FAIL class=S08_C2_ORIGINAL_SWAP_STATUS' in (ROOT/capture/'stderr').read_bytes()
         and read(ROOT/capture/'wait.json')==dict(actual_exit=101,completed_without_native_ready=False,timed_out=False),
         'S08_STARTUP_EXECUTION_EXACT_STATUS_ONLY_REFUSAL')
    report=read(ROOT/actor)
    need(report['outcome']=='stopped' and report['proof_jobs_started']==report['network_jobs_started']==0,
         'S08_STARTUP_EXECUTION_NORMAL_ZERO_WORKER_STOP')
    selected=read(ROOT/STARTUP_REISSUE_SELECTION);query=selected['context']['predecessor_query_file']
    files=(capture+'/stderr',capture+'/wait.json',capture+'/process.json',actor,stopped['cleanup_file'],query)
    timeout={}
    if second:
        startup_reissue_execution_selection(first_only=True)
        need(stopped['cleanup_file']=='cleanup-1794315475014613848.json','S08_STARTUP_EXECUTION_EXACT_SECOND_CLEANUP')
        request='restored/bob/owner/client/12aa3d73b10bcc3340d3150bf4374933.request.json'
        receipt=request.replace('.request.json','.receipt.json')
        raw='core/service-view/root/s08-startup-reissue-preflight-attempt-1-after.json'
        config='core/service-view/root/s08-startup-reissue-preflight-attempt-1-config.json'
        asked=read(ROOT/request);delivered=read(ROOT/receipt);reply=read(ROOT/raw)
        operation=asked['request']['command']['operation']
        waited=(ROOT/raw).stat().st_mtime_ns-(ROOT/request).stat().st_mtime_ns
        need(asked['schema']=='cec-wallet-runtime-client-request-v1'
             and operation['op']=='monitor_recovery_check' and operation['trade_id_hex']==selected['context']['expected']['trade_id_hex']
             and delivered['local_request_id']==asked['local_request_id'] and delivered['request_sha256_hex']==asked['request_sha256_hex']
             and delivered['phase']=='delivery_attempted_unknown' and delivered['response']==reply
             and reply['status']=='unknown' and reply['error_code']=='QUERY_COMMAND' and reply['swap'] is None
             and 299*10**9<=waited<=301*10**9,'S08_STARTUP_EXECUTION_EXACT_300_SECOND_UNKNOWN')
        files+=(request,receipt,raw,config)
        timeout=dict(measured_reply_wait_ns=waited,reply_server_seconds_before=300,reply_server_seconds_after=420,
            reply_client_seconds_after=842,operation='monitor_recovery_check')
    unissued=('c2r-startup-reissue-proof-recovery-grant.json',)
    need(all(not os.path.lexists(ROOT/name) and not os.path.lexists(ROOT/'core/service-view/root'/name) for name in unissued),
         'S08_STARTUP_EXECUTION_NO_EMITTED_CHILD_GRANT_FILE')
    return dict(reason=('bound the measured metadata recovery-check reply to 420 seconds; preserve all financial and allowance bounds' if second else
        'derive the prospective proposal from the authenticated predecessor; keep full fresh recovery check and predecessor join'),**timeout,
        retained_files={name:sha(ROOT/name) for name in files},stopped=stopped,
        unissued_child_files=list(unissued),
        child_absence_evidence_scope='routing/file emission only; actual store no-child join remains mandatory inside corrected native preflight')


def validate_startup_reissue_execution(value):
    need(value['schema']=='cec-swaps-s08-c2r-startup-reissue-execution-correction-v1' and value['root']==str(ROOT)
         and value['original_selection_sha256']==sha(ROOT/STARTUP_REISSUE_SELECTION)
         and value['supplement_sha256']==sha(ROOT/STARTUP_REISSUE_SUPPLEMENT)
         and value['owner_decision_sha256']==sha(ROOT/STARTUP_REISSUE_DECISION),'S08_STARTUP_EXECUTION_EXACT_CURRENT_LINEAGE')
    validate_startup_reissue_supplement(read(ROOT/STARTUP_REISSUE_SUPPLEMENT))
    original=read(ROOT/STARTUP_REISSUE_SELECTION);roles=value['roles'];changed={name for name in roles if roles[name]!=original['roles'].get(name)}
    need(set(roles)==set(original['roles']) and 'wallet_test' in changed and changed<={'wallet_test','supplemental_verifier'}
         and roles['verifier']==original['roles']['verifier'] and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_STARTUP_EXECUTION_ONLY_CURRENT_SOFTWARE')
    if 'correction_number' in value or 'previous_execution_correction_sha256' in value:
        need(value.get('correction_number')==2 and value.get('previous_execution_correction_sha256')==sha(ROOT/STARTUP_REISSUE_EXECUTION),
             'S08_STARTUP_EXECUTION_EXACT_SECOND_CORRECTION')
        prior=read(ROOT/STARTUP_REISSUE_EXECUTION)
        need('correction_number' not in prior and 'previous_execution_correction_sha256' not in prior,'S08_STARTUP_EXECUTION_FINITE_PREDECESSOR')
        validate_startup_reissue_execution(prior)
        need(roles['wallet_test']!=prior['roles']['wallet_test'],'S08_STARTUP_EXECUTION_NEW_SECOND_SDK')
    return value


def startup_reissue_execution_selection(first_only=False):
    first=validate_startup_reissue_execution(read(ROOT/STARTUP_REISSUE_EXECUTION))
    values=[first]
    if not first_only and startup_reissue_execution_path()==ROOT/STARTUP_REISSUE_EXECUTION_2:
        second=read(ROOT/STARTUP_REISSUE_EXECUTION_2)
        need(second.get('correction_number')==2,'S08_STARTUP_EXECUTION_SECOND_RECORD_REQUIRED')
        values.append(validate_startup_reissue_execution(second))
    for value in values:
        need(all(sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),
             'S08_STARTUP_EXECUTION_FAILURE_OR_CLEANUP_CHANGED')
    return values[-1]


def publish_startup_reissue_execution_correction(roles_path):
    need(not os.path.lexists(ROOT/STARTUP_REISSUE_EXECUTION_2),'S08_STARTUP_EXECUTION_CORRECTION_LIMIT')
    second=(ROOT/STARTUP_REISSUE_EXECUTION).exists()
    if second:startup_reissue_execution_selection(first_only=True)
    target=ROOT/(STARTUP_REISSUE_EXECUTION_2 if second else STARTUP_REISSUE_EXECUTION)
    context=startup_reissue_execution_context(second);original=startup_reissue_selection()
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],
         'S08_STARTUP_EXECUTION_CURRENT_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build'])
    _,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest)
    roles['supplemental_verifier']=supplemental
    need(startup_reissue_execution_context(second)==context,'S08_STARTUP_EXECUTION_STOPPED_STATE_UNCHANGED')
    value=dict(schema='cec-swaps-s08-c2r-startup-reissue-execution-correction-v1',root=str(ROOT),
        original_selection_sha256=sha(ROOT/STARTUP_REISSUE_SELECTION),supplement_sha256=sha(ROOT/STARTUP_REISSUE_SUPPLEMENT),
        owner_decision_sha256=sha(ROOT/STARTUP_REISSUE_DECISION),context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    if second:value.update(correction_number=2,previous_execution_correction_sha256=sha(ROOT/STARTUP_REISSUE_EXECUTION))
    validate_startup_reissue_execution(value);persist_c1_record(target,value)


# Unit 2 initially authorizes observation only. Unit 1 remains immutable history.
UNIT2_QUERY_SELECTION='s08-startup-reissue-unit2-query-selection.json'
UNIT2_SUPPLEMENT='s08-startup-reissue-unit2-started.json'
UNIT2_DECISION='startup-reissue-unit2-owner-decision.json'
UNIT2_QUERY_PHASE='startup-reissue-unit2-consumption-reconcile'


def unit2_decision():
    value=read(ROOT/UNIT2_DECISION);prior=read(ROOT/STARTUP_REISSUE_DECISION)
    need(value['schema']=='cec-swaps-s08-unit2-owner-decision-v1' and value['explicit_owner_approval'] is True
         and value['scope']=='S08-UNIT2-QUERY_ONLY' and value['user_authorization_quote']=='I authorize 3 more reissues'
         and prior['user_authorization_quote']==value['user_authorization_quote']
         and prior['authorized_reissue_count']==value['authorized_reissue_count']==3
         and prior['selected_reissue_ordinal']==1 and value['selected_reissue_ordinal']==2
         and value['predecessor_supplement_sha256']==sha(ROOT/STARTUP_REISSUE_SUPPLEMENT)
         and value['budget_seconds']==7200 and value['action_seconds']==6600 and value['cleanup_reserve_seconds']==600,
         'S08_UNIT2_EXPLICIT_QUERY_ONLY_ALLOCATION')
    return value


def unit2_query_context():
    unit2_decision();original=startup_reissue_selection();stopped=startup_reissue_stopped(retry=True)
    need(stopped['cleanup_file']=='cleanup-1794319879508431155.json','S08_UNIT2_UNIT1_FINAL_NORMAL_STOP')
    cleanup=read(ROOT/stopped['cleanup_file']);stale=read(ROOT/'startup-reissue-1-stale-endpoint-cleanup.json')
    need(cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and stale['financial_state_untouched'] is True and stale['all_selected_endpoints_absent'] is True
         and stopped['native_records']>=stale['native_records_stopped'], 'S08_UNIT2_CURRENT_STOPPED_ENDPOINTS')
    prefix='core/service-view/root/s08-c2r-original-continue-attempt-2'
    startup=read(ROOT/(prefix+'-startup.json'));accepted=read(ROOT/(prefix+'-continue.json'))
    need(startup['runtime_start_returned'] is True and startup['financial_command_issued_before_startup'] is False
         and startup['original_command_id']==C1_COMMAND and startup['native_command_hex']==C1_NATIVE_COMMAND
         and accepted['status']=='accepted'
         and read(ROOT/'captures/s08-startup-reissue-continue/wait.json')==dict(actual_exit=143,native_ready_handoff=True,timed_out=False),
         'S08_UNIT2_RETAIN_UNKNOWN_ACCEPTED_ORIGINAL')
    files=set(original['context']['retained_files'])
    files.update((STARTUP_REISSUE_DECISION,STARTUP_REISSUE_SELECTION,STARTUP_REISSUE_SUPPLEMENT,
        STARTUP_REISSUE_EXECUTION,STARTUP_REISSUE_EXECUTION_2,UNIT2_DECISION,stopped['cleanup_file'],
        'startup-reissue-1-stale-endpoint-cleanup.json','startup-reissue-preflight.json',
        prefix+'-startup.json',prefix+'-continue.json',prefix+'-config.json',
        'core/service-view/root/c2r-startup-reissue-proof-recovery-grant.json',
        'captures/s08-startup-reissue-continue/stderr','captures/s08-startup-reissue-continue/wait.json',
        'captures/s08-startup-reissue-continue/process.json'))
    context=dict(original['context']);context.update(scope='QUERY_ONLY',allowance_unit=2,stopped=stopped,
        prior_financial_outcome='UNKNOWN',retained_files={name:sha(ROOT/name) for name in sorted(files)})
    need(context['remaining_forecast']['action_seconds']==2500 and context['remaining_forecast']['cleanup_seconds']==600,
         'S08_UNIT2_UNCHANGED_FINITE_FORECAST')
    return context


def unit2_query_selection(value=None,check_retained=True):
    value=read(ROOT/UNIT2_QUERY_SELECTION) if value is None else value
    unit2_decision();context=value['context']
    need(value['schema']=='cec-swaps-s08-unit2-query-selection-v1' and value['root']==str(ROOT)
         and value['scope']==context['scope']=='QUERY_ONLY' and value['allowance_unit']==context['allowance_unit']==2
         and value['offline_complete'] is True and context['root']==str(ROOT)
         and context['restored_owner']==str(ROOT/'restored/bob')
         and value['original_selection_sha256']==sha(ROOT/STARTUP_REISSUE_SELECTION)
         and value['predecessor_supplement_sha256']==sha(ROOT/STARTUP_REISSUE_SUPPLEMENT)
         and value['execution_correction_sha256']==sha(ROOT/STARTUP_REISSUE_EXECUTION_2)
         and value['owner_decision_sha256']==sha(ROOT/UNIT2_DECISION)
         and context['expected']==read(ROOT/STARTUP_REISSUE_SELECTION)['context']['expected']
         and context['original_ticks']==3 and context['effective_ticks']==4 and context['max_ticks']==64
         and context['maximum_height']==4096 and context['monitor_max_height']==4095
         and context['remaining_forecast']['action_seconds']==2500 and context['remaining_forecast']['cleanup_seconds']==600,'S08_UNIT2_EXACT_QUERY_ONLY_LINEAGE')
    if check_retained:
        need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items())
             and c1_epoch_identity(ROOT/C1_EPOCH)==context['epoch_identity_sha256'],'S08_UNIT2_RETAINED_HOST_SOURCE_LINEAGE')
    original=read(ROOT/STARTUP_REISSUE_EXECUTION_2);roles=value['roles']
    need(set(roles)==set(original['roles']) and roles['wallet_test']!=original['roles']['wallet_test']
         and all(roles[name]==original['roles'][name] for name in roles if name not in ('wallet_test','supplemental_verifier'))
         and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA and roles['supplemental_verifier']==value['supplemental_verifier'],
         'S08_UNIT2_ONLY_CURRENT_QUERY_SOFTWARE')
    return value


def publish_unit2_query_selection(roles_path):
    need(not os.path.lexists(ROOT/UNIT2_QUERY_SELECTION) and not os.path.lexists(ROOT/UNIT2_SUPPLEMENT),'S08_UNIT2_OFFLINE_SELECTION_ONCE')
    context=unit2_query_context();pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],'S08_UNIT2_CURRENT_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    original=read(ROOT/STARTUP_REISSUE_EXECUTION_2)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build'])
    _,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build);digest=auditor['roles']['supplemental_verifier']['sha256']
    supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(unit2_query_context()==context,'S08_UNIT2_OFFLINE_STOPPED_STATE_UNCHANGED')
    value=dict(schema='cec-swaps-s08-unit2-query-selection-v1',root=str(ROOT),scope='QUERY_ONLY',allowance_unit=2,offline_complete=True,
        original_selection_sha256=sha(ROOT/STARTUP_REISSUE_SELECTION),predecessor_supplement_sha256=sha(ROOT/STARTUP_REISSUE_SUPPLEMENT),
        execution_correction_sha256=sha(ROOT/STARTUP_REISSUE_EXECUTION_2),owner_decision_sha256=sha(ROOT/UNIT2_DECISION),context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    unit2_query_selection(value);persist_c1_record(ROOT/UNIT2_QUERY_SELECTION,value)


def validate_unit2_supplement(value,now=None,unix=None,boot=None):
    selected=unit2_query_selection(check_retained=False);now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    need(value['schema']=='cec-swaps-s08-unit2-local-supplement-v1' and value['root']==str(ROOT)
         and value['scope']=='QUERY_ONLY' and value['allowance_unit']==2 and value['boot_id']==boot
         and value['selection_sha256']==sha(ROOT/UNIT2_QUERY_SELECTION) and value['owner_decision_sha256']==sha(ROOT/UNIT2_DECISION)
         and value['predecessor_supplement_sha256']==sha(ROOT/STARTUP_REISSUE_SUPPLEMENT)
         and all(type(value[key]) is int for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix'))
         and value['budget_seconds']==7200 and value['cleanup_reserve_seconds']==600
         and value['deadline_monotonic_ns']==value['started_monotonic_ns']+7200*10**9
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9
         and value['deadline_unix']==value['start_unix']+7200 and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2
         and value['current_stopped_verification']==selected['context']['stopped']
         and value['expected']==selected['context']['expected'] and value['original_ticks']==3 and value['effective_ticks']==4
         and value['max_ticks']==64 and value['maximum_height']==4096 and value['monitor_max_height']==4095,'S08_UNIT2_FINITE_QUERY_ONLY_CLOCK')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_unit2_query(selected):
    need(not os.path.lexists(ROOT/UNIT2_SUPPLEMENT) and selected==unit2_query_selection(),'S08_UNIT2_NEW_ALLOWANCE_ONCE')
    need(startup_reissue_stopped(retry=True)==selected['context']['stopped'],'S08_UNIT2_CURRENT_STOPPED_BEFORE_FIRST_SERVICE')
    started=time.monotonic_ns();unix=int(time.time())
    value=dict(schema='cec-swaps-s08-unit2-local-supplement-v1',root=str(ROOT),scope='QUERY_ONLY',allowance_unit=2,
        selection_sha256=sha(ROOT/UNIT2_QUERY_SELECTION),owner_decision_sha256=sha(ROOT/UNIT2_DECISION),
        predecessor_supplement_sha256=sha(ROOT/STARTUP_REISSUE_SUPPLEMENT),boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        started_monotonic_ns=started,start_unix=unix,deadline_monotonic_ns=started+7200*10**9,action_deadline_monotonic_ns=started+6600*10**9,
        deadline_unix=unix+7200,action_deadline_unix=unix+6600,budget_seconds=7200,cleanup_reserve_seconds=600,
        expected=selected['context']['expected'],current_stopped_verification=selected['context']['stopped'],
        original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095)
    validate_unit2_supplement(value);persist_c1_record(ROOT/UNIT2_SUPPLEMENT,value);return value


def require_unit2_query_env(env,profile=False):
    need(env.get('CEC_SWAPS_S08_UNIT2_QUERY_SELECTION')==str(ROOT/UNIT2_QUERY_SELECTION)
         and env.get('CEC_SWAPS_S08_PHASE') in (('validate-profile',UNIT2_QUERY_PHASE) if profile else (UNIT2_QUERY_PHASE,))
         and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_','CEC_SWAPS_S08_STARTUP_REISSUE_','CEC_NAM_NATIVE_READY_')) for key in env),
         'S08_UNIT2_QUERY_ONLY_PHASE_AND_AUTHORITY')
    unit2_query_selection(check_retained=False)
    if (ROOT/UNIT2_SUPPLEMENT).exists():
        need(env.get('CEC_SWAPS_S08_UNIT2_SUPPLEMENT')==str(ROOT/UNIT2_SUPPLEMENT),'S08_UNIT2_EXPLICIT_CURRENT_CLOCK')
        _,action=validate_unit2_supplement(read(ROOT/UNIT2_SUPPLEMENT))
        need(int(env['CEC_NAM_PHASE_DEADLINE_NS'])<=action,'S08_UNIT2_PHASE_SUBORDINATE')
    else:need(profile and env['CEC_SWAPS_S08_PHASE']=='validate-profile','S08_UNIT2_START_BEFORE_SERVICES')


def load_unit2_reconciliation(started_unix_ns):
    paths=[path for path in ROOT.glob('unit2-consumption-reconciliation*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(paths,'S08_UNIT2_FRESH_QUERY_ONLY_REPORT_REQUIRED');report=read(max(paths,key=lambda path:path.stat().st_mtime_ns))
    need(report['schema']=='cec-swaps-s08-unit2-consumption-reconciliation-v1' and report['source_bound'] is True
         and report['normal_owner_stop'] is True and report['owner_actor_started'] is False and report['financial_command_issued'] is False
         and report['proof_jobs_started']==report['network_jobs_started']==0
         and report['selection_sha256']==sha(ROOT/UNIT2_QUERY_SELECTION) and report['supplement_sha256']==sha(ROOT/UNIT2_SUPPLEMENT)
         and report['original_command_id']==C1_COMMAND and report['native_command_hex']==C1_NATIVE_COMMAND and report['trade_id_hex']==C1_TRADE,
         'S08_UNIT2_EXACT_QUERY_ONLY_RESULT')
    need(all(key in report for key in ('consumed_record','consumed_record_sha256','consumed_grant_digest_hex','active_child','active_child_sha256',
         'predecessor_original_consumption_sha256','private_preparation_matches_consumed','native_ticket_state',
         'original_outbox_tx_hex','transaction_id_hex','escrow_winner_hex','original_fee_spent_by_hex')),'S08_UNIT2_COMPLETE_UNKNOWN_OUTCOME_OBSERVATION')
    return report


# The final reserved window reconstructs only the amended exact-original Claim.
UNIT3_SELECTION='s08-startup-reissue-unit3-selection.json'
UNIT3_DECISION='startup-reissue-unit3-owner-decision.json'
UNIT3_SUPPLEMENT='s08-startup-reissue-unit3-started.json'
UNIT3_EXECUTION='s08-startup-reissue-unit3-execution-correction.json'
UNIT3_QUERY='unit2-consumption-reconciliation.json'
UNIT3_STOPPED='unit2-query-stopped-state.json'
UNIT3_SCOPE='EXACT_ORIGINAL_UNKNOWN_RECONSTRUCTION'
UNIT3_UNKNOWN_EVIDENCE='unit3-retained-unknown-evidence.json'


def unit3_decision():
    value=read(ROOT/UNIT3_DECISION);query=read(ROOT/UNIT3_QUERY)
    need(value['schema']=='cec-swaps-s08-unit3-owner-decision-v1' and value['explicit_owner_approval'] is True
         and value['scope']=='EXACT_ORIGINAL_AMENDMENT' and value['allowance_unit']==3
         and value['authorized_reissue_count']==3 and value['selected_reissue_ordinal']==3 and value['final_reserved_allowance'] is True
         and value['prior_financial_outcome']=='UNKNOWN' and value['exact_original_only'] is True
         and value['user_authorization_quote']=='Authorize this exact-original amendment'
         and isinstance(value['authorization_context_question'],str) and value['authorization_context_question'].strip()
         and value['budget_seconds']==7200 and value['action_seconds']==6600 and value['cleanup_reserve_seconds']==600
         and value['query_report_sha256']==sha(ROOT/UNIT3_QUERY) and value['stopped_state_sha256']==sha(ROOT/UNIT3_STOPPED)
         and all(value[key]==query[key] for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex')),
         'S08_UNIT3_EXPLICIT_FINAL_UNKNOWN_AMENDMENT')
    return value


def publish_unit3_unknown_evidence():
    unit3_decision();prefix='core/service-view/root/s08-c2r-original-continue-attempt-2'
    accepted=prefix+'-continue.json';started=prefix+'-startup.json';wait='captures/s08-startup-reissue-continue/wait.json'
    stderr='captures/s08-startup-reissue-continue/stderr';cleanup='cleanup-1794319879508431155.json';actor=prefix+'-actor.json'
    startup=read(ROOT/started);stop=read(ROOT/cleanup)
    need(read(ROOT/accepted)['status']=='accepted' and startup['runtime_start_returned'] is True
         and startup['financial_command_issued_before_startup'] is False and startup['original_command_id']==C1_COMMAND
         and startup['native_command_hex']==C1_NATIVE_COMMAND
         and read(ROOT/wait)==dict(actual_exit=143,native_ready_handoff=True,timed_out=False)
         and stop['native_stop_complete'] is True and stop['cleanup_overrun_seconds']==0
         and stop['original_parent_deadline_ns']==read(ROOT/STARTUP_REISSUE_SUPPLEMENT)['deadline_monotonic_ns']
         and not os.path.lexists(ROOT/actor) and not os.path.lexists(ROOT/Path(actor).name),'S08_UNIT3_ACTUAL_UNKNOWN_NOT_ZERO_EVIDENCE')
    value=dict(schema='cec-swaps-s08-unit3-retained-unknown-evidence-v1',prior_financial_outcome='UNKNOWN',
        accepted_continue_file=accepted,accepted_continue_sha256=sha(ROOT/accepted),started_receipt_file=started,started_receipt_sha256=sha(ROOT/started),
        phase_wait_file=wait,phase_wait_sha256=sha(ROOT/wait),phase_stderr_file=stderr,phase_stderr_sha256=sha(ROOT/stderr),
        old_unit1_supplement_sha256=sha(ROOT/STARTUP_REISSUE_SUPPLEMENT),cleanup_file=cleanup,cleanup_sha256=sha(ROOT/cleanup),
        terminal_actor_report_file=actor,terminal_actor_report_status='MISSING_UNKNOWN_NOT_ZERO',
        query_report_sha256=sha(ROOT/UNIT3_QUERY),owner_decision_sha256=sha(ROOT/UNIT3_DECISION))
    if (ROOT/UNIT3_UNKNOWN_EVIDENCE).exists():need(read(ROOT/UNIT3_UNKNOWN_EVIDENCE)==value,'S08_UNIT3_UNKNOWN_EVIDENCE_IMMUTABLE')
    else:persist_c1_record(ROOT/UNIT3_UNKNOWN_EVIDENCE,value)
    return value


def unit3_stopped(retry=False):
    result=startup_reissue_stopped(retry=True);inventory=read(ROOT/UNIT3_STOPPED)
    scopes=('S08-UNIT2-QUERY_ONLY','S08-UNIT3-AMENDMENT');candidates=[];pids=set(result['absent_pids'])|set(inventory['all_recorded_owned_pids_absent'])
    for path in ROOT.glob('cleanup-*.json'):
        row=read(path)
        if row.get('scope') in scopes:
            pids.update(child['pid'] for child in row['owned_children'])
            if row['scope']==('S08-UNIT3-AMENDMENT' if retry else 'S08-UNIT2-QUERY_ONLY'):candidates.append((row['cleanup_finished_monotonic_ns'],path,row))
    need(candidates and inventory['status']=='PASS' and inventory['retained_files_unchanged'] is True
         and inventory['owner_endpoints_absent'] is True and result['native_records']>=inventory['native_records']
         and all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids),'S08_UNIT3_CURRENT_ALL_OWNED_PROCESSES_STOPPED')
    _,path,cleanup=max(candidates,key=lambda item:item[0]);parent=read(ROOT/(UNIT3_SUPPLEMENT if retry else UNIT2_SUPPLEMENT))
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==parent['deadline_monotonic_ns'],'S08_UNIT3_NORMAL_STOP_SAME_SELECTED_PARENT')
    if not retry:need(path.name==inventory['cleanup_file'] and sha(path)==inventory['cleanup_sha256'],'S08_UNIT3_FINAL_UNIT2_STOP_BINDING')
    result.update(absent_pids=sorted(pids),cleanup_file=path.name,cleanup_sha256=sha(path));return result


def unit3_context():
    unit3_decision();prior=unit2_query_selection();query=read(ROOT/UNIT3_QUERY)
    need(query['status']=='PASS' and query['schema']=='cec-swaps-s08-unit2-consumption-reconciliation-v1'
         and query['source_bound'] is True and query['normal_owner_stop'] is True and query['financial_command_issued'] is False
         and query['owner_actor_started'] is False and query['proof_jobs_started']==query['network_jobs_started']==0
         and query['original_command_id']==C1_COMMAND and query['native_command_hex']==C1_NATIVE_COMMAND and query['trade_id_hex']==C1_TRADE
         and query['prior_financial_outcome']=='UNKNOWN' and query['proof_dispatched'] is True and query['possibly_exposed'] is True
         and all(query[key] is None for key in ('original_outbox_tx_hex','transaction_id_hex','escrow_winner_hex','original_fee_spent_by_hex'))
         and query['private_preparation_matches_consumed'] is True and query['original_fee_lock_valid'] is True
         and query['accepted_root_and_input_witnesses_valid'] is True and query['original_reservations_valid'] is True
         and query['saved_policy_lifetimes']['valid'] is True,'S08_UNIT3_AUTHENTICATED_UNKNOWN_ORIGINAL_INPUTS')
    files=set(prior['context']['retained_files']);files.update((UNIT2_QUERY_SELECTION,UNIT2_SUPPLEMENT,UNIT2_DECISION,UNIT3_DECISION,UNIT3_QUERY,UNIT3_STOPPED,UNIT3_UNKNOWN_EVIDENCE))
    stopped=unit3_stopped();files.add(stopped['cleanup_file'])
    context=dict(prior['context']);context.update(scope=UNIT3_SCOPE,allowance_unit=3,unit3_amendment=True,stopped=stopped,
        predecessor_query_file=UNIT3_QUERY,query_report_sha256=sha(ROOT/UNIT3_QUERY),owner_decision_sha256=sha(ROOT/UNIT3_DECISION),unknown_evidence_sha256=sha(ROOT/UNIT3_UNKNOWN_EVIDENCE),
        **{key:query[key] for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex')},
        retained_files={name:sha(ROOT/name) for name in sorted(files)})
    return context


def unit3_selection(value=None,check_retained=True):
    value=read(ROOT/UNIT3_SELECTION) if value is None else value;unit3_decision();context=value['context']
    names=dict(original_selection_sha256=STARTUP_REISSUE_SELECTION,predecessor_supplement_sha256=STARTUP_REISSUE_SUPPLEMENT,
        unit2_selection_sha256=UNIT2_QUERY_SELECTION,unit2_supplement_sha256=UNIT2_SUPPLEMENT,query_report_sha256=UNIT3_QUERY,
        stopped_state_sha256=UNIT3_STOPPED,owner_decision_sha256=UNIT3_DECISION,unknown_evidence_sha256=UNIT3_UNKNOWN_EVIDENCE)
    need(value['schema']=='cec-swaps-s08-unit3-selection-v1' and value['root']==context['root']==str(ROOT)
         and value['scope']==context['scope']==UNIT3_SCOPE and value['allowance_unit']==context['allowance_unit']==3
         and context['unit3_amendment'] is True and value['offline_complete'] is True and context['restored_owner']==str(ROOT/'restored/bob')
         and all(value[key]==sha(ROOT/name) for key,name in names.items()) and context['predecessor_query_file']==UNIT3_QUERY
         and context['unknown_evidence_sha256']==value['unknown_evidence_sha256']
         and context['query_report_sha256']==value['query_report_sha256'] and context['owner_decision_sha256']==value['owner_decision_sha256']
         and context['expected']==read(ROOT/UNIT2_QUERY_SELECTION)['context']['expected']
         and all(context[key]==read(ROOT/UNIT3_QUERY)[key] for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex'))
         and context['original_ticks']==3 and context['effective_ticks']==4 and context['max_ticks']==64
         and context['maximum_height']==4096 and context['monitor_max_height']==4095
         and context['remaining_forecast']['action_seconds']==2500 and context['remaining_forecast']['cleanup_seconds']==600,
         'S08_UNIT3_EXACT_ORIGINAL_FINAL_SELECTION')
    evidence=read(ROOT/UNIT3_UNKNOWN_EVIDENCE)
    need(evidence['schema']=='cec-swaps-s08-unit3-retained-unknown-evidence-v1' and evidence['prior_financial_outcome']=='UNKNOWN'
         and evidence['terminal_actor_report_status']=='MISSING_UNKNOWN_NOT_ZERO'
         and evidence['query_report_sha256']==value['query_report_sha256'] and evidence['owner_decision_sha256']==value['owner_decision_sha256']
         and evidence['old_unit1_supplement_sha256']==value['predecessor_supplement_sha256']
         and all(context['retained_files'].get(evidence[name+'_file'])==evidence[name+'_sha256'] for name in
                 ('accepted_continue','started_receipt','phase_wait','phase_stderr','cleanup')),'S08_UNIT3_UNKNOWN_EVIDENCE_SOURCE_JOINS')
    if check_retained:need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items())
         and c1_epoch_identity(ROOT/C1_EPOCH)==context['epoch_identity_sha256'],'S08_UNIT3_RETAINED_HOST_SOURCE_LINEAGE')
    roles=value['roles'];prior=read(ROOT/UNIT2_QUERY_SELECTION)['roles']
    need(set(roles)==set(prior) and roles['wallet_test']!=prior['wallet_test']
         and all(roles[name]==prior[name] for name in roles if name not in ('wallet_test','supplemental_verifier'))
         and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_UNIT3_ONLY_CURRENT_SOFTWARE')
    return value


def publish_unit3_selection(roles_path,correction=False):
    target=ROOT/(UNIT3_EXECUTION if correction else UNIT3_SELECTION)
    need(not os.path.lexists(target),'S08_UNIT3_SELECTION_ONCE')
    if correction:
        unit3_selection();validate_unit3_supplement(read(ROOT/UNIT3_SUPPLEMENT));stopped=unit3_stopped(retry=True)
        files=(UNIT3_SELECTION,UNIT3_SUPPLEMENT,stopped['cleanup_file'])
        context=dict(stopped=stopped,retained_files={name:sha(ROOT/name) for name in files});prior=read(ROOT/UNIT3_SELECTION)
    else:
        need(not os.path.lexists(ROOT/UNIT3_SUPPLEMENT),'S08_UNIT3_NOT_STARTED');publish_unit3_unknown_evidence();context=unit3_context();prior=read(ROOT/UNIT2_QUERY_SELECTION)
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],'S08_UNIT3_CURRENT_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,prior['runtime_build']);_,old_workers=base.validated_build_selection(store,prior['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build);digest=auditor['roles']['supplemental_verifier']['sha256']
    supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    value=dict(schema='cec-swaps-s08-unit3-execution-correction-v1' if correction else 'cec-swaps-s08-unit3-selection-v1',
        root=str(ROOT),context=context,runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    if correction:
        need(unit3_stopped(retry=True)==stopped,'S08_UNIT3_CORRECTION_STOP_UNCHANGED')
        value.update(original_selection_sha256=sha(ROOT/UNIT3_SELECTION),supplement_sha256=sha(ROOT/UNIT3_SUPPLEMENT));unit3_execution(value)
    else:
        need(unit3_context()==context,'S08_UNIT3_OFFLINE_CONTEXT_UNCHANGED')
        value.update(scope=UNIT3_SCOPE,allowance_unit=3,offline_complete=True,
            **{key:sha(ROOT/name) for key,name in dict(original_selection_sha256=STARTUP_REISSUE_SELECTION,predecessor_supplement_sha256=STARTUP_REISSUE_SUPPLEMENT,
                unit2_selection_sha256=UNIT2_QUERY_SELECTION,unit2_supplement_sha256=UNIT2_SUPPLEMENT,query_report_sha256=UNIT3_QUERY,
                stopped_state_sha256=UNIT3_STOPPED,owner_decision_sha256=UNIT3_DECISION,unknown_evidence_sha256=UNIT3_UNKNOWN_EVIDENCE).items()});unit3_selection(value)
    persist_c1_record(target,value)


def unit3_execution(value=None):
    if value is None and not (ROOT/UNIT3_EXECUTION).exists():return None
    value=read(ROOT/UNIT3_EXECUTION) if value is None else value;original=unit3_selection(check_retained=False);roles=value['roles']
    need(value['schema']=='cec-swaps-s08-unit3-execution-correction-v1' and value['root']==str(ROOT)
         and value['original_selection_sha256']==sha(ROOT/UNIT3_SELECTION) and value['supplement_sha256']==sha(ROOT/UNIT3_SUPPLEMENT)
         and set(roles)==set(original['roles']) and roles['wallet_test']!=original['roles']['wallet_test']
         and all(roles[name]==original['roles'][name] for name in roles if name not in ('wallet_test','supplemental_verifier'))
         and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_UNIT3_SAME_CLOCK_SOFTWARE_CORRECTION')
    validate_unit3_supplement(read(ROOT/UNIT3_SUPPLEMENT));return value


def validate_unit3_supplement(value,now=None,unix=None,boot=None):
    selected=unit3_selection(check_retained=False);now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    need(value['schema']=='cec-swaps-s08-unit3-local-supplement-v1' and value['root']==str(ROOT) and value['scope']==UNIT3_SCOPE
         and value['allowance_unit']==3 and value['unit3_amendment'] is True and value['restored_owner']==str(ROOT/'restored/bob')
         and value['boot_id']==boot and value['selection_sha256']==sha(ROOT/UNIT3_SELECTION)
         and value['owner_decision_sha256']==sha(ROOT/UNIT3_DECISION) and value['predecessor_supplement_sha256']==sha(ROOT/STARTUP_REISSUE_SUPPLEMENT)
         and all(value[key]==selected[key] for key in ('original_selection_sha256','unit2_selection_sha256','unit2_supplement_sha256','query_report_sha256','stopped_state_sha256','unknown_evidence_sha256'))
         and all(type(value[key]) is int for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix'))
         and value['budget_seconds']==7200 and value['cleanup_reserve_seconds']==600
         and value['deadline_monotonic_ns']==value['started_monotonic_ns']+7200*10**9 and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9
         and value['deadline_unix']==value['start_unix']+7200 and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2
         and value['expected']==selected['context']['expected'] and value['current_stopped_verification']==selected['context']['stopped']
         and value['original_ticks']==3 and value['effective_ticks']==4 and value['max_ticks']==64
         and value['maximum_height']==4096 and value['monitor_max_height']==4095,'S08_UNIT3_FINITE_FINAL_CLOCK')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_unit3(selected):
    need(not os.path.lexists(ROOT/UNIT3_SUPPLEMENT) and selected==unit3_selection(),'S08_UNIT3_FINAL_ALLOWANCE_ONCE')
    need(unit3_stopped()==selected['context']['stopped'],'S08_UNIT3_CURRENT_STOPPED_BEFORE_SERVICES')
    started=time.monotonic_ns();unix=int(time.time())
    value=dict(schema='cec-swaps-s08-unit3-local-supplement-v1',root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),unit3_amendment=True,scope=UNIT3_SCOPE,allowance_unit=3,
        selection_sha256=sha(ROOT/UNIT3_SELECTION),owner_decision_sha256=sha(ROOT/UNIT3_DECISION),predecessor_supplement_sha256=sha(ROOT/STARTUP_REISSUE_SUPPLEMENT),
        **{key:selected[key] for key in ('original_selection_sha256','unit2_selection_sha256','unit2_supplement_sha256','query_report_sha256','stopped_state_sha256','unknown_evidence_sha256')},
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=started,start_unix=unix,
        deadline_monotonic_ns=started+7200*10**9,action_deadline_monotonic_ns=started+6600*10**9,deadline_unix=unix+7200,action_deadline_unix=unix+6600,
        budget_seconds=7200,cleanup_reserve_seconds=600,expected=selected['context']['expected'],current_stopped_verification=selected['context']['stopped'],
        original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095)
    validate_unit3_supplement(value);persist_c1_record(ROOT/UNIT3_SUPPLEMENT,value);return value


def retry_unit3(selected):
    need(selected==unit3_selection() and unit3_execution() is not None,'S08_UNIT3_RETRY_REQUIRES_CORRECTION')
    value=read(ROOT/UNIT3_SUPPLEMENT);validate_unit3_supplement(value);stopped=unit3_stopped(retry=True)
    correction=unit3_execution();need(all(sha(ROOT/name)==digest for name,digest in correction['context']['retained_files'].items()),'S08_UNIT3_CORRECTION_RETAINED_STOP')
    need(correction['context']['stopped']==stopped,'S08_UNIT3_RETRY_CORRECTED_NORMAL_STOP')
    persist_c1_record(ROOT/('s08-unit3-retry-'+stopped['cleanup_sha256']+'.json'),dict(schema='cec-swaps-s08-unit3-retry-v1',
        selection_sha256=sha(ROOT/UNIT3_SELECTION),supplement_sha256=sha(ROOT/UNIT3_SUPPLEMENT),execution_correction_sha256=sha(ROOT/UNIT3_EXECUTION),
        stopped=stopped,**{key:value[key] for key in ('started_monotonic_ns','action_deadline_monotonic_ns','deadline_monotonic_ns')}));return value


def require_unit3_env(env,profile=False):
    need(env.get('CEC_SWAPS_S08_UNIT3_SELECTION')==str(ROOT/UNIT3_SELECTION)
         and env['CEC_SWAPS_S08_PHASE'] in (('validate-profile','unit3-recovery-preflight','unit3-recovery-continue','snapshot','command','transfer') if profile else ('unit3-recovery-preflight','unit3-recovery-continue','snapshot','command','transfer'))
         and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_','CEC_SWAPS_S08_STARTUP_REISSUE_','CEC_SWAPS_S08_UNIT2_')) for key in env), 'S08_UNIT3_EXACT_CURRENT_AUTHORITY')
    unit3_selection(check_retained=False)
    if (ROOT/UNIT3_SUPPLEMENT).exists():
        need(env.get('CEC_SWAPS_S08_UNIT3_SUPPLEMENT')==str(ROOT/UNIT3_SUPPLEMENT),'S08_UNIT3_EXPLICIT_CLOCK')
        _,action=validate_unit3_supplement(read(ROOT/UNIT3_SUPPLEMENT));need(int(env['CEC_NAM_PHASE_DEADLINE_NS'])<=action,'S08_UNIT3_PHASE_SUBORDINATE')
    else:need(profile and env['CEC_SWAPS_S08_PHASE']=='validate-profile','S08_UNIT3_START_BEFORE_SERVICES')
    if unit3_execution() is not None:need(env.get('CEC_SWAPS_S08_UNIT3_EXECUTION_CORRECTION')==str(ROOT/UNIT3_EXECUTION),'S08_UNIT3_EXPLICIT_CORRECTION')
    else:need('CEC_SWAPS_S08_UNIT3_EXECUTION_CORRECTION' not in env,'S08_UNIT3_UNSELECTED_CORRECTION')


def checked_unit3_authorization(report,parent,selected):
    checked_c2r_authorization(report,parent,selected,supplement_file=UNIT3_SUPPLEMENT,report_schema='cec-swaps-s08-unit3-recovery-preflight-v1')
    context=selected['context']
    need(report['prior_financial_outcome']=='UNKNOWN' and report['proof_recovery_consumed'] is False
         and report['proof_jobs_started']==report['network_jobs_started']==0
         and all(report[key]==context[key] for key in ('query_report_sha256','owner_decision_sha256','active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex')),
         'S08_UNIT3_EXACT_UNKNOWN_AMENDMENT_UNUSED_CHILD')
    return report['monitor']['public_preimage_eligibility']


def load_unit3_preflight(started_unix_ns,selected):
    paths=[path for path in ROOT.glob('unit3-recovery-preflight*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(paths,'S08_UNIT3_FRESH_PREFLIGHT_REQUIRED');path=max(paths,key=lambda path:path.stat().st_mtime_ns);report=read(path)
    checked_unit3_authorization(report,read(ROOT/UNIT3_SUPPLEMENT),selected);report['_retained_report_sha256']=sha(path);return report


# One separately approved continuation of the actual consumed Unit3 child.
UNIT4_SELECTION='s08-exact-original-unit4-selection.json'
UNIT4_SUPPLEMENT='s08-exact-original-unit4-started.json'
UNIT4_DECISION='unit4-exact-original-owner-decision.json'
UNIT4_UNKNOWN='unit4-retained-unknown-evidence.json'
UNIT4_STOPPED='unit3-final-stopped-state.json'
UNIT4_SCOPE='EXACT_ORIGINAL_UNKNOWN_CONTINUATION'
UNIT4_LINEAGE=dict(predecessor_selection_sha256=UNIT3_SELECTION,predecessor_supplement_sha256=UNIT3_SUPPLEMENT,
    stopped_state_sha256=UNIT4_STOPPED,owner_decision_sha256=UNIT4_DECISION,unknown_evidence_sha256=UNIT4_UNKNOWN)


def unit4_decision(check_retained=True):
    value=read(ROOT/UNIT4_DECISION)
    need(value['schema']=='cec-swaps-s08-unit4-owner-decision-v1' and value['explicit_owner_approval'] is True
         and value['scope']=='EXACT_ORIGINAL_CONTINUATION' and value['allowance_unit']==4
         and value['additional_allowances_authorized']==value['additional_reissues_authorized']==1
         and value['prior_financial_outcome']=='UNKNOWN' and value['exact_original_only'] is True
         and value['user_authorization_quote']=='Authorize one additional exact-original continuation'
         and isinstance(value['authorization_context_question'],str) and value['authorization_context_question'].strip()
         and value['budget_seconds']==7200 and value['action_seconds']==6600 and value['cleanup_reserve_seconds']==600
         and value['predecessor_selection_sha256']==sha(ROOT/UNIT3_SELECTION) and value['predecessor_supplement_sha256']==sha(ROOT/UNIT3_SUPPLEMENT)
         and value['stopped_state_sha256']==sha(ROOT/UNIT4_STOPPED)
         and value['predecessor_grant_file']=='core/service-view/root/unit3-proof-recovery-grant.json'
         and (not check_retained or value['predecessor_grant_file_sha256']==sha(ROOT/value['predecessor_grant_file']))
         and re.fullmatch('[0-9a-f]{64}',value['predecessor_grant_digest_hex']) is not None,'S08_UNIT4_EXPLICIT_ADDITIONAL_ORIGINAL')
    return value


def publish_unit4_unknown():
    decision=unit4_decision();prefix='core/service-view/root/s08-c2r-original-continue-attempt-3'
    files=dict(accepted_continue=prefix+'-continue.json',started_receipt=prefix+'-startup.json',phase_wait='captures/s08-unit3-recovery-continue/wait.json',
        phase_stderr='captures/s08-unit3-recovery-continue/stderr',cleanup=read(ROOT/UNIT4_STOPPED)['stopped']['cleanup_file'])
    startup=read(ROOT/files['started_receipt']);stop=read(ROOT/files['cleanup']);actor=prefix+'-actor.json'
    need(read(ROOT/files['accepted_continue'])['status']=='accepted' and startup['runtime_start_returned'] is True
         and startup['financial_command_issued_before_startup'] is False and startup['original_command_id']==C1_COMMAND
         and startup['native_command_hex']==C1_NATIVE_COMMAND and startup['grant_digest_hex']==decision['predecessor_grant_digest_hex']
         and read(ROOT/files['phase_wait'])==dict(actual_exit=143,native_ready_handoff=True,timed_out=False)
         and stop['native_stop_complete'] is True and stop['cleanup_overrun_seconds']==0
         and stop['original_parent_deadline_ns']==read(ROOT/UNIT3_SUPPLEMENT)['deadline_monotonic_ns']
         and not os.path.lexists(ROOT/actor) and not os.path.lexists(ROOT/Path(actor).name),'S08_UNIT4_UNKNOWN_IS_NOT_ZERO')
    value=dict(schema='cec-swaps-s08-unit4-retained-unknown-evidence-v1',prior_financial_outcome='UNKNOWN',terminal_actor_report_status='MISSING_UNKNOWN_NOT_ZERO',
        predecessor_supplement_sha256=sha(ROOT/UNIT3_SUPPLEMENT),owner_decision_sha256=sha(ROOT/UNIT4_DECISION),stopped_state_sha256=sha(ROOT/UNIT4_STOPPED),
        predecessor_grant_file_sha256=decision['predecessor_grant_file_sha256'],predecessor_grant_digest_hex=decision['predecessor_grant_digest_hex'])
    for key,name in files.items():value[key+'_file']=name;value[key+'_sha256']=sha(ROOT/name)
    if (ROOT/UNIT4_UNKNOWN).exists():need(read(ROOT/UNIT4_UNKNOWN)==value,'S08_UNIT4_UNKNOWN_IMMUTABLE')
    else:persist_c1_record(ROOT/UNIT4_UNKNOWN,value)
    return value


def unit4_stopped():
    result=unit3_stopped(retry=True);final=read(ROOT/UNIT4_STOPPED)
    need(final['status']=='PASS' and final['financial_outcome']=='UNKNOWN' and final['terminal_actor_report']=='MISSING_UNKNOWN_NOT_ZERO'
         and final['retained_files_unchanged'] is True and result==final['stopped'],'S08_UNIT4_EXACT_FINAL_STOPPED_INVENTORY')
    return result


def unit4_selection(value=None,check_retained=True):
    value=read(ROOT/UNIT4_SELECTION) if value is None else value;decision=unit4_decision(check_retained=check_retained);context=value['context'];evidence=read(ROOT/UNIT4_UNKNOWN)
    need(value['schema']=='cec-swaps-s08-unit4-selection-v1' and value['root']==context['root']==str(ROOT)
         and value['scope']==context['scope']==UNIT4_SCOPE and value['allowance_unit']==context['allowance_unit']==4
         and value['offline_complete'] is True and context['unit4_continuation'] is True
         and context['expected']==read(ROOT/UNIT3_SELECTION)['context']['expected'] and context['restored_owner']==str(ROOT/'restored/bob')
         and all(value[key]==sha(ROOT/name) for key,name in UNIT4_LINEAGE.items())
         and value['predecessor_grant_file_sha256']==decision['predecessor_grant_file_sha256']
         and context['retained_files'].get(decision['predecessor_grant_file'])==decision['predecessor_grant_file_sha256']
         and value['predecessor_grant_digest_hex']==context['predecessor_grant_digest_hex']==decision['predecessor_grant_digest_hex']
         and context['original_ticks']==3 and context['effective_ticks']==4 and context['max_ticks']==64
         and context['maximum_height']==4096 and context['monitor_max_height']==4095
         and context['remaining_forecast']['action_seconds']==2500 and context['remaining_forecast']['cleanup_seconds']==600
         and evidence['schema']=='cec-swaps-s08-unit4-retained-unknown-evidence-v1' and evidence['terminal_actor_report_status']=='MISSING_UNKNOWN_NOT_ZERO'
         and evidence['prior_financial_outcome']=='UNKNOWN' and evidence['owner_decision_sha256']==value['owner_decision_sha256']
         and evidence['predecessor_supplement_sha256']==value['predecessor_supplement_sha256']
         and all(context['retained_files'].get(evidence[key+'_file'])==evidence[key+'_sha256'] for key in ('accepted_continue','started_receipt','phase_wait','phase_stderr','cleanup')),
         'S08_UNIT4_EXACT_INDEPENDENT_CONTINUATION')
    prior=read(ROOT/UNIT3_EXECUTION) if (ROOT/UNIT3_EXECUTION).exists() else read(ROOT/UNIT3_SELECTION);roles=value['roles']
    need(set(roles)==set(prior['roles']) and roles['wallet_test']!=prior['roles']['wallet_test']
         and all(roles[key]==prior['roles'][key] for key in roles if key not in ('wallet_test','supplemental_verifier'))
         and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_UNIT4_ONLY_CURRENT_SOFTWARE')
    if check_retained:need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items())
        and c1_epoch_identity(ROOT/C1_EPOCH)==context['epoch_identity_sha256'],'S08_UNIT4_RETAINED_HOST_LINEAGE')
    return value


def publish_unit4_selection(roles_path):
    need(not os.path.lexists(ROOT/UNIT4_SELECTION) and not os.path.lexists(ROOT/UNIT4_SUPPLEMENT),'S08_UNIT4_SELECT_ONCE')
    decision=unit4_decision();evidence=publish_unit4_unknown();prior=unit3_selection();stopped=unit4_stopped()
    files=set(prior['context']['retained_files'])|set(UNIT4_LINEAGE.values())|{UNIT3_EXECUTION,decision['predecessor_grant_file']}
    files.update(evidence[key+'_file'] for key in ('accepted_continue','started_receipt','phase_wait','phase_stderr','cleanup'))
    context=dict(prior['context']);context.update(scope=UNIT4_SCOPE,allowance_unit=4,unit4_continuation=True,stopped=stopped,
        predecessor_grant_digest_hex=decision['predecessor_grant_digest_hex'],unknown_evidence_sha256=sha(ROOT/UNIT4_UNKNOWN),owner_decision_sha256=sha(ROOT/UNIT4_DECISION),
        retained_files={name:sha(ROOT/name) for name in sorted(files)})
    for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex','query_report_sha256','predecessor_query_file'):context.pop(key,None)
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],'S08_UNIT4_CURRENT_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    baseline=read(ROOT/UNIT3_EXECUTION) if (ROOT/UNIT3_EXECUTION).exists() else prior
    _,old_runtime=base.validated_build_selection(store,baseline['runtime_build']);_,old_workers=base.validated_build_selection(store,baseline['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance']);_,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(unit4_stopped()==stopped,'S08_UNIT4_OFFLINE_STOP_UNCHANGED')
    value=dict(schema='cec-swaps-s08-unit4-selection-v1',root=str(ROOT),scope=UNIT4_SCOPE,allowance_unit=4,offline_complete=True,context=context,
        **{key:sha(ROOT/name) for key,name in UNIT4_LINEAGE.items()},predecessor_grant_file_sha256=decision['predecessor_grant_file_sha256'],
        predecessor_grant_digest_hex=decision['predecessor_grant_digest_hex'],runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    unit4_selection(value);persist_c1_record(ROOT/UNIT4_SELECTION,value)


def validate_unit4_supplement(value,now=None,unix=None,boot=None):
    selected=unit4_selection(check_retained=False);now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    need(value['schema']=='cec-swaps-s08-unit4-local-supplement-v1' and value['root']==str(ROOT) and value['restored_owner']==str(ROOT/'restored/bob')
         and value['scope']==UNIT4_SCOPE and value['allowance_unit']==4 and value['unit4_continuation'] is True and value['boot_id']==boot
         and value['selection_sha256']==sha(ROOT/UNIT4_SELECTION) and all(value[key]==selected[key] for key in UNIT4_LINEAGE)
         and value['predecessor_grant_digest_hex']==selected['predecessor_grant_digest_hex']
         and all(type(value[key]) is int for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix'))
         and value['budget_seconds']==7200 and value['cleanup_reserve_seconds']==600
         and value['deadline_monotonic_ns']==value['started_monotonic_ns']+7200*10**9 and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9
         and value['deadline_unix']==value['start_unix']+7200 and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2
         and value['expected']==selected['context']['expected'] and value['current_stopped_verification']==selected['context']['stopped']
         and value['original_ticks']==3 and value['effective_ticks']==4 and value['max_ticks']==64 and value['maximum_height']==4096 and value['monitor_max_height']==4095,'S08_UNIT4_FINITE_CURRENT_CLOCK')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_unit4(selected):
    need(not os.path.lexists(ROOT/UNIT4_SUPPLEMENT) and selected==unit4_selection() and unit4_stopped()==selected['context']['stopped'],'S08_UNIT4_START_ONCE_AFTER_OFFLINE_STOP')
    started=time.monotonic_ns();unix=int(time.time())
    value=dict(schema='cec-swaps-s08-unit4-local-supplement-v1',root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),scope=UNIT4_SCOPE,allowance_unit=4,unit4_continuation=True,
        selection_sha256=sha(ROOT/UNIT4_SELECTION),**{key:selected[key] for key in UNIT4_LINEAGE},predecessor_grant_digest_hex=selected['predecessor_grant_digest_hex'],
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=started,start_unix=unix,deadline_monotonic_ns=started+7200*10**9,
        action_deadline_monotonic_ns=started+6600*10**9,deadline_unix=unix+7200,action_deadline_unix=unix+6600,budget_seconds=7200,cleanup_reserve_seconds=600,
        expected=selected['context']['expected'],current_stopped_verification=selected['context']['stopped'],original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095)
    validate_unit4_supplement(value);persist_c1_record(ROOT/UNIT4_SUPPLEMENT,value);return value


def require_unit4_env(env,profile=False):
    if (ROOT/UNIT4_COMPLETION_SELECTION).exists():
        require_unit4_completion_env(env,profile=profile);return
    need(env.get('CEC_SWAPS_S08_UNIT4_SELECTION')==str(ROOT/UNIT4_SELECTION)
         and env['CEC_SWAPS_S08_PHASE'] in (('validate-profile','unit4-recovery-preflight','unit4-recovery-continue','snapshot','command','transfer') if profile else ('unit4-recovery-preflight','unit4-recovery-continue','snapshot','command','transfer'))
         and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_','CEC_SWAPS_S08_STARTUP_REISSUE_','CEC_SWAPS_S08_UNIT2_','CEC_SWAPS_S08_UNIT3_')) for key in env),'S08_UNIT4_CURRENT_AUTHORITY_ONLY')
    unit4_selection(check_retained=False)
    if (ROOT/UNIT4_SUPPLEMENT).exists():
        need(env.get('CEC_SWAPS_S08_UNIT4_SUPPLEMENT')==str(ROOT/UNIT4_SUPPLEMENT),'S08_UNIT4_EXPLICIT_CLOCK')
        _,action=validate_unit4_supplement(read(ROOT/UNIT4_SUPPLEMENT));need(int(env['CEC_NAM_PHASE_DEADLINE_NS'])<=action,'S08_UNIT4_SUBORDINATE_PHASE')
    else:need(profile and env['CEC_SWAPS_S08_PHASE']=='validate-profile','S08_UNIT4_START_BEFORE_SERVICES')
    if unit4_execution(check_retained=False) is not None:need(env.get('CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION')==str(ROOT/UNIT4_EXECUTION),'S08_UNIT4_EXPLICIT_CORRECTION')
    else:need('CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION' not in env,'S08_UNIT4_UNSELECTED_CORRECTION')


def checked_unit4_authorization(report,parent,selected):
    checked_c2r_authorization(report,parent,selected,supplement_file=current_unit4_supplement_file(),report_schema='cec-swaps-s08-unit4-recovery-preflight-v1')
    name=report['query_report_file'];need(Path(name).name==name and re.fullmatch(r'unit4-consumption-reconciliation[a-z0-9.-]*\.json',name),'S08_UNIT4_SAFE_FRESH_QUERY')
    query=read(ROOT/name)
    need(sha(ROOT/name)==report['query_report_sha256'] and query['schema']=='cec-swaps-s08-unit4-consumption-reconciliation-v1'
         and query['selection_sha256']==parent['selection_sha256'] and query['supplement_sha256']==sha(ROOT/current_unit4_supplement_file())
         and query['source_bound'] is True and query['owner_actor_started'] is False and query['financial_command_issued'] is False
         and query['normal_owner_stop'] is True and query['proof_jobs_started']==query['network_jobs_started']==0
         and query['original_command_id']==C1_COMMAND and query['native_command_hex']==C1_NATIVE_COMMAND and query['trade_id_hex']==C1_TRADE
         and query['original_reservations_valid'] is True and query['accepted_root_and_input_witnesses_valid'] is True and query['saved_policy_lifetimes']['valid'] is True
         and query['consumed_grant_digest_hex']==selected['predecessor_grant_digest_hex']
         and all(query[key] is None for key in ('original_outbox_tx_hex','escrow_winner_hex','original_fee_spent_by_hex'))
         and query['private_preparation_matches_consumed'] is True and query['original_fee_lock_valid'] is True
         and report['prior_financial_outcome']=='UNKNOWN' and report['proof_recovery_consumed'] is False
         and report['proof_jobs_started']==report['network_jobs_started']==0 and report['unknown_evidence_sha256']==selected['unknown_evidence_sha256']
         and all(report[key]==query[key] for key in ('active_child_sha256','consumed_record_sha256','consumed_grant_digest_hex')),'S08_UNIT4_FRESH_ACTUAL_PREDECESSOR_BEFORE_CAPABILITY')
    if (ROOT/UNIT4_COMPLETION_SELECTION).exists():
        need(report['time_owner_decision_sha256']==query['time_owner_decision_sha256']==parent['time_owner_decision_sha256']==selected['time_owner_decision_sha256'],'S08_UNIT4_COMPLETION_PREFLIGHT_TIME_AUTHORITY')
    return report['monitor']['public_preimage_eligibility']


def load_unit4_preflight(started_unix_ns,selected):
    paths=[path for path in ROOT.glob('unit4-recovery-preflight*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(paths,'S08_UNIT4_FRESH_PREFLIGHT_REQUIRED');path=max(paths,key=lambda path:path.stat().st_mtime_ns);report=read(path)
    checked_unit4_authorization(report,read(ROOT/current_unit4_supplement_file()),selected);report['_retained_report_sha256']=sha(path);return report


UNIT4_EXECUTION='s08-exact-original-unit4-execution-correction.json'
UNIT4_FIRST_STOPPED='unit4-first-preflight-stopped.json'


def unit4_retry_stopped():
    result=unit3_stopped(retry=True);parent=read(ROOT/UNIT4_SUPPLEMENT);validate_unit4_supplement(parent)
    pids=set(result['absent_pids'])|set(read(ROOT/UNIT4_FIRST_STOPPED)['absent_owned_pids']);candidates=[]
    for path in ROOT.glob('cleanup-*.json'):
        row=read(path)
        if row.get('scope')=='S08-UNIT4-CONTINUATION':
            candidates.append((row['cleanup_finished_monotonic_ns'],path,row));pids.update(child['pid'] for child in row['owned_children'])
    need(candidates and all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids),'S08_UNIT4_RETRY_ALL_CURRENT_PROCESSES_STOPPED')
    _,path,cleanup=max(candidates,key=lambda item:item[0])
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==parent['deadline_monotonic_ns'],'S08_UNIT4_RETRY_NORMAL_STOP_SAME_CLOCK')
    result.update(absent_pids=sorted(pids),cleanup_file=path.name,cleanup_sha256=sha(path));return result


def unit4_execution_context():
    unit4_selection();parent=read(ROOT/UNIT4_SUPPLEMENT);validate_unit4_supplement(parent);stopped=unit4_retry_stopped()
    receipt=read(ROOT/UNIT4_FIRST_STOPPED);capture='captures/s08-unit4-recovery-preflight';prefix='core/service-view/root/s08-unit4-recovery-preflight'
    request='restored/bob/owner/client/e0515b49a804c5874085b6553c55eec6.request.json';delivery=request.replace('.request.json','.receipt.json')
    asked=read(ROOT/request);delivered=read(ROOT/delivery);reply=read(ROOT/(prefix+'-after.json'));actor=read(ROOT/(prefix+'-actor.json'))
    wait=read(ROOT/capture/'wait.json');query='core/service-view/root/unit4-consumption-reconciliation.json';observed=read(ROOT/query)
    need(receipt['schema']=='cec-swaps-s08-unit4-first-preflight-stopped-v1' and receipt['status']=='PASS'
         and receipt['selection_sha256']==sha(ROOT/UNIT4_SELECTION) and receipt['supplement_sha256']==sha(ROOT/UNIT4_SUPPLEMENT)
         and receipt['retained_files_unchanged'] is True and receipt['financial_outcome']=='UNKNOWN_PRIOR_UNIT3'
         and receipt['unit4_financial_command_issued'] is False and receipt['unit4_reissue_consumption']=='NOT_REACHED_PREFLIGHT_FAILED'
         and receipt['native_records']==stopped['native_records'] and sorted(receipt['absent_owned_pids'])==stopped['absent_pids']
         and receipt['closed_ports']==stopped['closed_ports'] and receipt['owner_endpoints_absent'] is True
         and receipt['cleanup_file']==stopped['cleanup_file'] and receipt['cleanup_sha256']==stopped['cleanup_sha256'],
         'S08_UNIT4_CORRECTION_EXACT_FIRST_STOP')
    waited=(ROOT/(prefix+'-after.json')).stat().st_mtime_ns-(ROOT/request).stat().st_mtime_ns
    need(wait==dict(actual_exit=101,completed_without_native_ready=False,timed_out=False)
         and actor['outcome']=='stopped' and actor['proof_jobs_started']==actor['network_jobs_started']==0
         and sha(ROOT/(prefix+'-actor.json'))==receipt['metadata_actor_sha256']
         and asked['request']['command']['operation']['op']=='monitor_recovery_check'
         and asked['request']['command']['operation']['trade_id_hex']==C1_TRADE
         and delivered['local_request_id']==asked['local_request_id'] and delivered['request_sha256_hex']==asked['request_sha256_hex']
         and delivered['phase']=='delivery_attempted_unknown' and delivered['response']==reply
         and reply['status']=='unknown' and reply['error_code']=='QUERY_COMMAND' and reply['swap'] is None
         and 419*10**9<=waited<=422*10**9,'S08_UNIT4_CORRECTION_METADATA_420_SECOND_UNKNOWN_ONLY')
    need(observed['selection_sha256']==sha(ROOT/UNIT4_SELECTION) and observed['supplement_sha256']==sha(ROOT/UNIT4_SUPPLEMENT)
         and observed['source_bound'] is True and observed['owner_actor_started'] is False and observed['financial_command_issued'] is False
         and observed['consumed_grant_digest_hex']==read(ROOT/UNIT4_SELECTION)['predecessor_grant_digest_hex']
         and all(observed[key] is None for key in ('original_outbox_tx_hex','escrow_winner_hex','original_fee_spent_by_hex')),
         'S08_UNIT4_CORRECTION_RETAIN_ACTUAL_FAILED_QUERY')
    need(all(not os.path.lexists(root/'unit4-proof-recovery-grant.json') for root in (ROOT,ROOT/'core/service-view/root'))
         and not list((ROOT/'captures').glob('s08-unit4-recovery-continue*')),'S08_UNIT4_CORRECTION_NO_EMITTED_GRANT_OR_CONTINUE')
    observer=C/'.local/CEC-SWAPS/S08/build/c2r/run-unit4-continuation-01-result.json'
    need(observer.is_file() and not observer.is_symlink() and observer.resolve()==observer,'S08_UNIT4_CORRECTION_ORIGINAL_OBSERVER_TERMINAL')
    files=(UNIT4_SELECTION,UNIT4_SUPPLEMENT,UNIT4_DECISION,UNIT4_FIRST_STOPPED,query,request,delivery,prefix+'-after.json',prefix+'-actor.json',prefix+'-config.json',
        capture+'/stderr',capture+'/stdout',capture+'/wait.json',capture+'/process.json',stopped['cleanup_file'],str(observer))
    return dict(reason='fresh scoped DATA projections/audits/binding; retain420-second metadata reply limit',stopped=stopped,
        retained_files={name:sha(ROOT/name) for name in files},measured_reply_wait_ns=waited,metadata_reply_limit_seconds=420,prior_financial_outcome='UNKNOWN',
        failure_scope='metadata-only new actor; prior Unit3 outcome remains UNKNOWN',
        grant_file_absence_scope='routing only; actual fixed Unit4 getter remains mandatory before capability selection')


def unit4_execution(value=None,check_retained=True):
    if value is None and not (ROOT/UNIT4_EXECUTION).exists():return None
    value=read(ROOT/UNIT4_EXECUTION) if value is None else value;original=unit4_selection(check_retained=False);roles=value['roles']
    need(value['schema']=='cec-swaps-s08-unit4-execution-correction-v1' and value['root']==str(ROOT)
         and value['original_selection_sha256']==sha(ROOT/UNIT4_SELECTION) and value['supplement_sha256']==sha(ROOT/UNIT4_SUPPLEMENT)
         and value['owner_decision_sha256']==sha(ROOT/UNIT4_DECISION)
         and set(roles)==set(original['roles']) and roles['wallet_test']!=original['roles']['wallet_test']
         and roles['supplemental_verifier']!=original['roles']['supplemental_verifier']
         and all(roles[name]==original['roles'][name] for name in roles if name not in ('wallet_test','supplemental_verifier'))
         and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_UNIT4_CORRECTION_ONLY_SAME_CLOCK_SOFTWARE')
    validate_unit4_supplement(read(ROOT/UNIT4_SUPPLEMENT))
    if check_retained:need(all(sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),'S08_UNIT4_CORRECTION_RETAINED_FAILURE_CHANGED')
    return value


def publish_unit4_execution(roles_path):
    need(not os.path.lexists(ROOT/UNIT4_EXECUTION),'S08_UNIT4_ONE_SOFTWARE_CORRECTION')
    context=unit4_execution_context();original=unit4_selection();pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],'S08_UNIT4_CORRECTION_CURRENT_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build']);_,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance']);_,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(unit4_execution_context()==context,'S08_UNIT4_CORRECTION_STOP_UNCHANGED')
    value=dict(schema='cec-swaps-s08-unit4-execution-correction-v1',root=str(ROOT),original_selection_sha256=sha(ROOT/UNIT4_SELECTION),
        supplement_sha256=sha(ROOT/UNIT4_SUPPLEMENT),owner_decision_sha256=sha(ROOT/UNIT4_DECISION),context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    unit4_execution(value);persist_c1_record(ROOT/UNIT4_EXECUTION,value)


def retry_unit4(selected):
    need(selected==unit4_selection(),'S08_UNIT4_RETRY_EXACT_SELECTION');correction=unit4_execution()
    need(correction is not None,'S08_UNIT4_RETRY_REQUIRES_CORRECTION');parent=read(ROOT/UNIT4_SUPPLEMENT);validate_unit4_supplement(parent)
    stopped=unit4_retry_stopped();need(stopped==correction['context']['stopped'],'S08_UNIT4_RETRY_CORRECTED_NORMAL_STOP')
    persist_c1_record(ROOT/('s08-unit4-retry-'+stopped['cleanup_sha256']+'.json'),dict(schema='cec-swaps-s08-unit4-retry-v1',selection_sha256=sha(ROOT/UNIT4_SELECTION),
        supplement_sha256=sha(ROOT/UNIT4_SUPPLEMENT),execution_correction_sha256=sha(ROOT/UNIT4_EXECUTION),stopped=stopped,
        **{key:parent[key] for key in ('started_monotonic_ns','action_deadline_monotonic_ns','deadline_monotonic_ns')}));return parent


# A distinct time-only window for the existing, still-unused financial slot 4.
UNIT4_COMPLETION_SELECTION='s08-unit4-completion-allowance-selection.json'
UNIT4_COMPLETION_SUPPLEMENT='s08-unit4-completion-allowance-started.json'
UNIT4_COMPLETION_DECISION='unit4-completion-allowance-owner-decision.json'
UNIT4_COMPLETION_STOPPED='unit4-retry-stopped-state.json'
UNIT4_COMPLETION_REPLAY='unit4-stopped-replay-reconciliation.json'
UNIT4_COMPLETION_SCOPE='TIME_ONLY_UNIT4_COMPLETION'
UNIT4_COMPLETION_LINEAGE=dict(unit4_selection_sha256=UNIT4_SELECTION,prior_supplement_sha256=UNIT4_SUPPLEMENT,
    unit4_execution_sha256=UNIT4_EXECUTION,time_owner_decision_sha256=UNIT4_COMPLETION_DECISION,
    time_stopped_state_sha256=UNIT4_COMPLETION_STOPPED,replay_reconciliation_sha256=UNIT4_COMPLETION_REPLAY)


def unit4_completion_decision():
    value=read(ROOT/UNIT4_COMPLETION_DECISION)
    need(value['schema']=='cec-swaps-s08-unit4-completion-allowance-owner-decision-v1' and value['explicit_owner_approval'] is True
         and value['scope']==UNIT4_COMPLETION_SCOPE and value['financial_slot']==4 and value['existing_unit4_slot_only'] is True
         and value['new_financial_children_authorized']==0 and value['user_authorization_quote']=='I authorize a new allowance'
         and value['completion_authorization_quote']=='And I authorize whatever you need to complete the task'
         and isinstance(value['authorization_context_question'],str) and value['authorization_context_question'].strip()
         and value['budget_seconds']==7200 and value['action_seconds']==6600 and value['cleanup_reserve_seconds']==600
         and value['unit4_selection_sha256']==sha(ROOT/UNIT4_SELECTION) and value['prior_supplement_sha256']==sha(ROOT/UNIT4_SUPPLEMENT)
         and value['unit4_execution_sha256']==sha(ROOT/UNIT4_EXECUTION) and value['financial_owner_decision_sha256']==sha(ROOT/UNIT4_DECISION)
         and value['stopped_state_sha256']==sha(ROOT/UNIT4_COMPLETION_STOPPED) and value['replay_reconciliation_sha256']==sha(ROOT/UNIT4_COMPLETION_REPLAY)
         and value['predecessor_grant_digest_hex']==read(ROOT/UNIT4_SELECTION)['predecessor_grant_digest_hex'],'S08_UNIT4_COMPLETION_TIME_ONLY_AUTHORITY')
    return value


def unit4_completion_stopped():
    result=unit3_stopped(retry=True);record=read(ROOT/UNIT4_COMPLETION_STOPPED);pids=set(result['absent_pids'])|set(record['absent_owned_pids'])
    cleanup=read(ROOT/record['cleanup_file']);old=read(ROOT/UNIT4_SUPPLEMENT)
    need(record['schema']=='cec-swaps-s08-unit4-retry-stopped-v1' and record['status']=='PASS' and record['retained_files_unchanged'] is True
         and record['unit4_grant_consumption']=='NOT_REACHED_QUERY_SAVE_FAILED' and record['unit4_metadata_actor']=='NOT_STARTED_NO_REPORT_INVENTED'
         and record['owner_endpoints_absent'] is True and record['native_records']==result['native_records'] and record['closed_ports']==result['closed_ports']
         and all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==old['deadline_monotonic_ns'] and sha(ROOT/record['cleanup_file'])==record['cleanup_sha256'],
         'S08_UNIT4_COMPLETION_CURRENT_STOPPED_NO_CLOCK_RENEWAL')
    result.update(absent_pids=sorted(pids),cleanup_file=record['cleanup_file'],cleanup_sha256=record['cleanup_sha256']);return result


def unit4_completion_selection(value=None,check_retained=True):
    value=read(ROOT/UNIT4_COMPLETION_SELECTION) if value is None else value;decision=unit4_completion_decision();original=unit4_selection(check_retained=check_retained)
    context=value['context'];prior=read(ROOT/UNIT4_EXECUTION);roles=value['roles']
    need(value['schema']=='cec-swaps-s08-unit4-completion-allowance-selection-v1' and value['root']==str(ROOT)
         and value['scope']==context['scope']==UNIT4_COMPLETION_SCOPE and value['financial_slot']==4 and value['existing_unit4_slot_only'] is True
         and context['unit4_completion_allowance'] is True and value['offline_complete'] is True
         and all(value[key]==sha(ROOT/name) for key,name in UNIT4_COMPLETION_LINEAGE.items())
         and value['financial_owner_decision_sha256']==value['owner_decision_sha256']==decision['financial_owner_decision_sha256']
         and all(value[key]==original[key] for key in (*UNIT4_LINEAGE,'predecessor_grant_digest_hex','predecessor_grant_file_sha256'))
         and context['expected']==original['context']['expected'] and context['root']==str(ROOT) and context['restored_owner']==str(ROOT/'restored/bob')
         and context['original_ticks']==3 and context['effective_ticks']==4 and context['max_ticks']==64 and context['maximum_height']==4096 and context['monitor_max_height']==4095
         and context['remaining_forecast']['action_seconds']==2500 and context['remaining_forecast']['cleanup_seconds']==600
         and prior['original_selection_sha256']==value['unit4_selection_sha256'] and prior['supplement_sha256']==value['prior_supplement_sha256']
         and prior['owner_decision_sha256']==value['financial_owner_decision_sha256']
         and set(roles)==set(prior['roles']) and roles['wallet_test']!=prior['roles']['wallet_test']
         and roles['supplemental_verifier']!=prior['roles']['supplemental_verifier']
         and all(roles[key]==prior['roles'][key] for key in roles if key not in ('wallet_test','supplemental_verifier'))
         and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_UNIT4_COMPLETION_SAME_FINANCIAL_SLOT_AND_CURRENT_SOFTWARE')
    if check_retained:need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items())
        and c1_epoch_identity(ROOT/C1_EPOCH)==context['epoch_identity_sha256'],'S08_UNIT4_COMPLETION_RETAINED_HOST_LINEAGE')
    return value


def publish_unit4_completion_selection(roles_path):
    need(not os.path.lexists(ROOT/UNIT4_COMPLETION_SELECTION) and not os.path.lexists(ROOT/UNIT4_COMPLETION_SUPPLEMENT),'S08_UNIT4_COMPLETION_SELECT_ONCE')
    decision=unit4_completion_decision();original=unit4_selection();prior=read(ROOT/UNIT4_EXECUTION);stopped=unit4_completion_stopped();replay=read(ROOT/UNIT4_COMPLETION_REPLAY)
    need(replay['status']=='VERIFIED_SIGNED_FULL_REPLAY' and replay['height']==1704 and replay['signed_follow_on_height']==1705
         and replay['original_C_present'] is True and replay['original_N_spent'] is False and replay['original_Bob_fee_spent'] is False
         and replay['prior_worker_execution']=='UNKNOWN_UNCHANGED' and replay['services_started'] is False
         and sha(Path(replay['replay_output_file']))==replay['replay_output_sha256'],'S08_UNIT4_COMPLETION_SIGNED_ORIGINAL_UNSPENT_CUT')
    files=dict(original['context']['retained_files']);files.update(prior['context']['retained_files'])
    for name in (*UNIT4_COMPLETION_LINEAGE.values(),stopped['cleanup_file'],replay['replay_output_file'],
                 'captures/s08-unit4-recovery-preflight-02/stderr','captures/s08-unit4-recovery-preflight-02/stdout',
                 'captures/s08-unit4-recovery-preflight-02/wait.json','captures/s08-unit4-recovery-preflight-02/process.json'):
        files[name]=sha(ROOT/name)
    context=dict(original['context']);context.update(scope=UNIT4_COMPLETION_SCOPE,unit4_completion_allowance=True,stopped=stopped,
        latest_metadata_actor='NOT_STARTED_NO_REPORT_INVENTED',retained_files=files)
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path']);need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],'S08_UNIT4_COMPLETION_CURRENT_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,prior['runtime_build']);_,old_workers=base.validated_build_selection(store,prior['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance']);_,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(unit4_completion_stopped()==stopped,'S08_UNIT4_COMPLETION_OFFLINE_STOP_UNCHANGED')
    value=dict(original);value.update(schema='cec-swaps-s08-unit4-completion-allowance-selection-v1',scope=UNIT4_COMPLETION_SCOPE,financial_slot=4,existing_unit4_slot_only=True,
        **{key:sha(ROOT/name) for key,name in UNIT4_COMPLETION_LINEAGE.items()},financial_owner_decision_sha256=decision['financial_owner_decision_sha256'],
        context=context,runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    unit4_completion_selection(value);persist_c1_record(ROOT/UNIT4_COMPLETION_SELECTION,value)


def validate_unit4_completion_supplement(value,now=None,unix=None,boot=None):
    selected=unit4_completion_selection(check_retained=False);now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    need(value['schema']=='cec-swaps-s08-unit4-completion-allowance-local-supplement-v1' and value['root']==str(ROOT) and value['restored_owner']==str(ROOT/'restored/bob')
         and value['scope']==UNIT4_COMPLETION_SCOPE and value['financial_slot']==4 and value['existing_unit4_slot_only'] is True
         and value['selection_sha256']==sha(ROOT/UNIT4_COMPLETION_SELECTION) and all(value[key]==selected[key] for key in (*UNIT4_COMPLETION_LINEAGE,*UNIT4_LINEAGE,'financial_owner_decision_sha256','predecessor_grant_digest_hex'))
         and value['boot_id']==boot and all(type(value[key]) is int for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix'))
         and value['budget_seconds']==7200 and value['cleanup_reserve_seconds']==600 and value['deadline_monotonic_ns']==value['started_monotonic_ns']+7200*10**9
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9 and value['deadline_unix']==value['start_unix']+7200 and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2 and value['expected']==selected['context']['expected']
         and value['current_stopped_verification']==selected['context']['stopped'] and value['original_ticks']==3 and value['effective_ticks']==4
         and value['max_ticks']==64 and value['maximum_height']==4096 and value['monitor_max_height']==4095,'S08_UNIT4_COMPLETION_FINITE_CURRENT_TIME_ONLY_CLOCK')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_unit4_completion(selected):
    need(not os.path.lexists(ROOT/UNIT4_COMPLETION_SUPPLEMENT) and selected==unit4_completion_selection()
         and unit4_completion_stopped()==selected['context']['stopped'],'S08_UNIT4_COMPLETION_START_ONCE_AFTER_OFFLINE')
    started=time.monotonic_ns();unix=int(time.time())
    value=dict(schema='cec-swaps-s08-unit4-completion-allowance-local-supplement-v1',root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),scope=UNIT4_COMPLETION_SCOPE,
        financial_slot=4,allowance_unit=4,existing_unit4_slot_only=True,unit4_continuation=True,selection_sha256=sha(ROOT/UNIT4_COMPLETION_SELECTION),
        **{key:selected[key] for key in set(UNIT4_COMPLETION_LINEAGE)|set(UNIT4_LINEAGE)|{'financial_owner_decision_sha256','predecessor_grant_digest_hex'}},
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=started,start_unix=unix,deadline_monotonic_ns=started+7200*10**9,
        action_deadline_monotonic_ns=started+6600*10**9,deadline_unix=unix+7200,action_deadline_unix=unix+6600,budget_seconds=7200,cleanup_reserve_seconds=600,
        expected=selected['context']['expected'],current_stopped_verification=selected['context']['stopped'],original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095)
    validate_unit4_completion_supplement(value);persist_c1_record(ROOT/UNIT4_COMPLETION_SUPPLEMENT,value);return value


def current_unit4_selection():
    return unit4_completion_selection() if (ROOT/UNIT4_COMPLETION_SELECTION).exists() else unit4_selection()


def current_unit4_supplement_file():
    return UNIT4_COMPLETION_SUPPLEMENT if (ROOT/UNIT4_COMPLETION_SELECTION).exists() else UNIT4_SUPPLEMENT


def validate_current_unit4_supplement(value):
    return validate_unit4_completion_supplement(value) if (ROOT/UNIT4_COMPLETION_SELECTION).exists() else validate_unit4_supplement(value)


def require_unit4_completion_env(env,profile=False):
    if (ROOT/RETAINED_COMPLETION_SELECTION).exists():
        require_retained_completion_env(env,profile=profile);return
    postproof=(ROOT/UNIT4_POSTPROOF_SELECTION).exists()
    phases=('retained-completion-continue','snapshot','command','transfer') if postproof else ('unit4-recovery-preflight','unit4-recovery-continue','snapshot','command','transfer')
    need(env.get('CEC_SWAPS_S08_UNIT4_COMPLETION_SELECTION')==str(ROOT/UNIT4_COMPLETION_SELECTION)
         and env['CEC_SWAPS_S08_PHASE'] in (('validate-profile',*phases) if profile else phases)
         and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_','CEC_SWAPS_S08_STARTUP_REISSUE_','CEC_SWAPS_S08_UNIT2_','CEC_SWAPS_S08_UNIT3_'))
                     or key in ('CEC_SWAPS_S08_UNIT4_SELECTION','CEC_SWAPS_S08_UNIT4_SUPPLEMENT','CEC_SWAPS_S08_UNIT4_EXECUTION_CORRECTION') for key in env), 'S08_UNIT4_COMPLETION_EXPLICIT_TIME_ONLY_AUTHORITY')
    unit4_completion_selection(check_retained=False)
    if (ROOT/UNIT4_COMPLETION_SUPPLEMENT).exists():
        need(env.get('CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT')==str(ROOT/UNIT4_COMPLETION_SUPPLEMENT),'S08_UNIT4_COMPLETION_EXPLICIT_CURRENT_CLOCK')
        _,action=validate_unit4_completion_supplement(read(ROOT/UNIT4_COMPLETION_SUPPLEMENT));need(int(env['CEC_NAM_PHASE_DEADLINE_NS'])<=action,'S08_UNIT4_COMPLETION_SUBORDINATE_PHASE')
    else:need(profile and env['CEC_SWAPS_S08_PHASE']=='validate-profile','S08_UNIT4_COMPLETION_START_BEFORE_SERVICES')

    if postproof:
        need(env.get('CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION')==str(ROOT/UNIT4_POSTPROOF_SELECTION),'S08_POSTPROOF_EXPLICIT_SOFTWARE_SELECTION')
        unit4_postproof_selection(check_retained=False)
    else:need('CEC_SWAPS_S08_UNIT4_POSTPROOF_SELECTION' not in env,'S08_POSTPROOF_UNSELECTED_ENV')

# Resume only an already proved exact original outbox, under the existing clock.
UNIT4_POSTPROOF_SELECTION='s08-unit4-postproof-execution-selection.json'
UNIT4_POSTPROOF_STARTED='s08-unit4-postproof-execution-started.json'
UNIT4_POSTPROOF_STOPPED='unit4-completion-allowance-stopped-state.json'
UNIT4_POSTPROOF_MODE='ORDINARY_RETAINED_OUTBOX_ONLY'


RETAINED_COMPLETION_SELECTION='s08-retained-completion-selection.json'
RETAINED_COMPLETION_SUPPLEMENT='s08-retained-completion-started.json'
RETAINED_COMPLETION_DECISION='retained-completion-owner-decision.json'
RETAINED_COMPLETION_SCOPE='RETAINED_PROVED_ORIGINAL_TIME_ONLY'
RETAINED_COMPLETION_JOINS=('original_selection_sha256','prior_supplement_sha256','financial_owner_decision_sha256',
    'prior_time_owner_decision_sha256','owner_decision_sha256','time_owner_decision_sha256','expected_consumed_grant_digest_hex','stopped_state_sha256')


RETAINED_EXECUTION='s08-retained-completion-execution-correction.json'
RETAINED_EXECUTION_STARTED='s08-retained-completion-execution-started.json'
RETAINED_EXECUTION_STOPPED='retained-completion-first-stopped-state.json'
RETAINED_EXECUTION_PREFIX='core/service-view/root/s08-retained-original-continue'
RETAINED_EXECUTION_REQUEST='restored/bob/owner/client/4a957adc629ac7c46c8a96062794e77f.request.json'


def retained_execution_stopped():
    result=unit3_stopped(retry=True);record=read(ROOT/RETAINED_EXECUTION_STOPPED);parent=read(ROOT/RETAINED_COMPLETION_SUPPLEMENT)
    pids=set(result['absent_pids'])|set(record['absent_owned_pids']);cleanup=read(ROOT/record['cleanup_file'])
    need(record['schema']=='cec-swaps-s08-retained-completion-first-stopped-v1' and record['status']=='PASS' and record['scope']=='STOPPED_INVENTORY_ONLY'
         and record['selection_sha256']==sha(ROOT/RETAINED_COMPLETION_SELECTION) and record['supplement_sha256']==sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT)
         and record['retained_files_unchanged'] is True and record['owner_endpoints_absent'] is True
         and record['native_records']==result['native_records'] and record['closed_ports']==result['closed_ports']
         and all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==parent['deadline_monotonic_ns'] and sha(ROOT/record['cleanup_file'])==record['cleanup_sha256'],
         'S08_RETAINED_EXECUTION_CURRENT_NORMAL_STOP')
    result.update(absent_pids=sorted(pids),cleanup_file=record['cleanup_file'],cleanup_sha256=record['cleanup_sha256']);return result


def retained_execution_failure():
    original=retained_completion_selection();record=read(ROOT/RETAINED_EXECUTION_STOPPED);stopped=retained_execution_stopped()
    prefix=RETAINED_EXECUTION_PREFIX;request=RETAINED_EXECUTION_REQUEST;receipt=request.replace('.request.json','.receipt.json')
    reply=read(ROOT/(prefix+'-continue.json'));actor=read(ROOT/(prefix+'-actor.json'));asked=read(ROOT/request);delivered=read(ROOT/receipt)
    query=read(ROOT/'retained-candidate-reconciliation.json');preflight=read(ROOT/'retained-completion-preflight.json')
    need(record['actor_file']==prefix+'-actor.json' and record['actor_sha256']==sha(ROOT/record['actor_file'])
         and actor['outcome']=='stopped' and actor['proof_jobs_started']==actor['network_jobs_started']==actor['worker_failures']==0
         and record['original_continue_outcome']=='UNKNOWN_QUERY_COMMAND' and record['new_proof_jobs']==record['new_network_jobs']==0
         and record['continue_result_file']==prefix+'-continue.json' and record['continue_result_sha256']==sha(ROOT/record['continue_result_file'])
         and reply['status']=='unknown' and reply['error_code']=='QUERY_COMMAND' and reply['command_id']==C1_COMMAND
         and asked['request']['command']==dict(command='swap',operation=dict(op='continue',command_id=C1_COMMAND))
         and delivered['request_sha256_hex']==asked['request_sha256_hex'] and delivered['phase']=='delivery_attempted_unknown'
         and delivered['response']==reply and read(ROOT/'captures/s08-retained-completion-continue/wait.json')==dict(actual_exit=101,native_ready_handoff=True,timed_out=False)
         and preflight['status']=='PASS' and preflight['query_file']=='retained-candidate-reconciliation.json' and preflight['query_sha256']==sha(ROOT/'retained-candidate-reconciliation.json')
         and all(row['source_bound'] is True and row['retained_time_installed'] is True and row['outbox_present'] is True
             and row['selection_sha256']==sha(ROOT/RETAINED_COMPLETION_SELECTION) and row['supplement_sha256']==sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT)
             and row['consumed_grant_digest_hex']==original['expected_consumed_grant_digest_hex'] for row in (query,preflight)),
         'S08_RETAINED_EXECUTION_EXACT_UNKNOWN_REPLY_AND_NORMAL_ZERO_JOB_STOP')
    phase='captures/s08-retained-completion-continue/process.json';saved=prefix+'-config.json';checked='core/service-view/root/retained-completion-preflight.json'
    timestamps={name:(ROOT/name).stat().st_mtime_ns for name in (RETAINED_COMPLETION_SUPPLEMENT,phase,checked,saved,request)}
    startup=(timestamps[phase]-timestamps[RETAINED_COMPLETION_SUPPLEMENT])/10**9
    query_actor=(timestamps[request]-timestamps[phase])/10**9
    need(0<startup<350 and 450<query_actor<900 and timestamps[phase]<timestamps[checked]<=timestamps[saved]<timestamps[request],
         'S08_RETAINED_EXECUTION_MEASURED_PRE_EFFECT_FORECAST')
    forecast=dict(service_startup_seconds=350,pre_effect_query_and_actor_seconds=900,financial_tail_seconds=2500,cleanup_seconds=600,
        required_pre_start_seconds=3750,measured_service_startup_seconds=startup,measured_query_and_actor_seconds=query_actor,observed_mtime_ns=timestamps)
    files=dict(original['context']['retained_files'])
    for name in (RETAINED_COMPLETION_SELECTION,RETAINED_COMPLETION_SUPPLEMENT,RETAINED_EXECUTION_STOPPED,stopped['cleanup_file'],
                 'retained-candidate-reconciliation.json','retained-completion-preflight.json',checked,saved,request,receipt,prefix+'-actor.json',prefix+'-continue.json',
                 phase,'captures/s08-retained-completion-continue/stderr','captures/s08-retained-completion-continue/stdout','captures/s08-retained-completion-continue/wait.json'):
        files[name]=sha(ROOT/name)
    return dict(reason='lost exact-original Continue reply requires query-first reconciliation; SDK fixture correction only',stopped=stopped,pre_effect_forecast=forecast,retained_files=files)


def retained_execution_selection(value=None,check_retained=True):
    value=read(ROOT/RETAINED_EXECUTION) if value is None else value;original=retained_completion_selection(check_retained=check_retained);roles=value['roles']
    need(value['schema']=='cec-swaps-s08-retained-completion-execution-correction-v1' and value['root']==str(ROOT)
         and value['original_selection_sha256']==sha(ROOT/RETAINED_COMPLETION_SELECTION) and value['supplement_sha256']==sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT)
         and value['owner_decision_sha256']==original['owner_decision_sha256'] and set(roles)==set(original['roles'])
         and {name for name in roles if roles[name]!=original['roles'][name]}=={'wallet_test'}
         and value['supplemental_verifier']==original['supplemental_verifier']==roles['supplemental_verifier']
         and value['context']['pre_effect_forecast']['required_pre_start_seconds']==3750
         and value['context']['pre_effect_forecast']['financial_tail_seconds']==2500
         and value['context']['pre_effect_forecast']['pre_effect_query_and_actor_seconds']==900,'S08_RETAINED_EXECUTION_SAME_CLOCK_ONLY_NEW_SDK')
    validate_retained_completion_supplement(read(ROOT/RETAINED_COMPLETION_SUPPLEMENT))
    need(all(value['context']['retained_files'].get(name)==sha(ROOT/name) for name in
        (RETAINED_EXECUTION_STOPPED,'retained-candidate-reconciliation.json','retained-completion-preflight.json')),'S08_RETAINED_EXECUTION_EXACT_GUEST_METADATA')
    if check_retained:need(all(sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),'S08_RETAINED_EXECUTION_FAILURE_SOURCE_UNCHANGED')
    return value


def publish_retained_execution(roles_path):
    need(not os.path.lexists(ROOT/RETAINED_EXECUTION) and not os.path.lexists(ROOT/RETAINED_EXECUTION_STARTED),'S08_RETAINED_EXECUTION_ONE_FIXED_CORRECTION')
    original=retained_completion_selection();validate_retained_completion_supplement(read(ROOT/RETAINED_COMPLETION_SUPPLEMENT));context=retained_execution_failure()
    pin=original['supplemental_verifier'];need(read(roles_path)['supplemental_verifier']==pin,'S08_RETAINED_EXECUTION_AUDITOR_UNCHANGED')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build']);_,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_only_wallet_test_changed(old_runtime,old_workers,runtime,workers)
    digest=runtime['roles']['wallet']['sha256'];roles.update(wallet=dict(path=str(store.object(digest)),sha256_hex=digest),supplemental_verifier=pin)
    supplemental_build=store.publish_build({'supplemental_verifier':Path(pin['path'])},runtime['provenance'])
    need(retained_execution_stopped()==context['stopped'],'S08_RETAINED_EXECUTION_CURRENT_STOP_UNCHANGED')
    value=dict(schema='cec-swaps-s08-retained-completion-execution-correction-v1',root=str(ROOT),original_selection_sha256=sha(ROOT/RETAINED_COMPLETION_SELECTION),
        supplement_sha256=sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT),owner_decision_sha256=original['owner_decision_sha256'],context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=pin)
    retained_execution_selection(value);persist_c1_record(ROOT/RETAINED_EXECUTION,value)


def retained_completion_decision():
    value=read(ROOT/RETAINED_COMPLETION_DECISION);previous=read(ROOT/UNIT4_COMPLETION_DECISION)
    name=value['headroom_refusal_file'];need(Path(name).name==name and name=='retained-completion-headroom-refusal.json','S08_RETAINED_TIME_SAFE_HEADROOM_RECEIPT')
    receipt=read(ROOT/name)
    need(value['schema']=='cec-swaps-s08-retained-completion-owner-decision-v1' and value['explicit_owner_approval'] is True
         and value['authorization_basis']=='CONTINUING_COMPLETION_AUTHORITY' and value['new_independent_user_reply'] is False
         and value['scope']==RETAINED_COMPLETION_SCOPE and value['financial_slot']==4 and value['existing_unit4_slot_only'] is True
         and value['new_financial_children_authorized']==value['new_proofs_authorized']==0
         and value['user_authorization_quote']=='I authorize a new allowance'
         and value['completion_quote']=='And I authorize whatever you need to complete the task'
         and value['authorization_context_question']==previous['authorization_context_question']
         and value['budget_seconds']==7200 and value['action_seconds']==6600 and value['cleanup_reserve_seconds']==600
         and value['original_selection_sha256']==sha(ROOT/UNIT4_COMPLETION_SELECTION) and value['prior_supplement_sha256']==sha(ROOT/UNIT4_COMPLETION_SUPPLEMENT)
         and value['financial_owner_decision_sha256']==sha(ROOT/UNIT4_DECISION) and value['prior_time_owner_decision_sha256']==sha(ROOT/UNIT4_COMPLETION_DECISION)
         and value['stopped_state_sha256']==sha(ROOT/UNIT4_POSTPROOF_STOPPED) and value['headroom_refusal_sha256']==sha(ROOT/name)
         and receipt['required_pre_start_seconds']==3300 and 0<receipt['remaining_action_seconds']<3300
         and receipt['native_services_started'] is False and receipt['owner_actor_started'] is False and receipt['financial_command_issued'] is False and receipt['new_clock_started'] is False,'S08_RETAINED_TIME_EXPLICIT_CONTINUING_AUTHORITY')
    return value


def retained_selection_file():
    return RETAINED_COMPLETION_SELECTION if (ROOT/RETAINED_COMPLETION_SELECTION).exists() else UNIT4_POSTPROOF_SELECTION


def retained_supplement_file():
    return RETAINED_COMPLETION_SUPPLEMENT if (ROOT/RETAINED_COMPLETION_SELECTION).exists() else UNIT4_COMPLETION_SUPPLEMENT


def retained_completion_selection(value=None,check_retained=True):
    return unit4_postproof_selection(value,check_retained,prospective=True)


def validate_retained_completion_supplement(value,now=None,unix=None,boot=None):
    selected=retained_completion_selection(check_retained=False)
    return validate_bounded_retained_clock(value, selected, RETAINED_COMPLETION_SELECTION, 'cec-swaps-s08-retained-completion-local-supplement-v1', RETAINED_COMPLETION_JOINS, now, unix, boot)


def bounded_retained_clock_seconds(selected, schema):
    # Only the fixed UNUSED Handover time amendment has a larger outer clock.
    # The native typed Claim grant retains its independent <=6600s interval.
    amendment = schema == 'cec-swaps-s08-protected-claim-clock-v1' and selected.get('handover_time_amendment',False) is True
    return (9000,8400) if amendment else (7200,6600)


def validate_bounded_retained_clock(value, selected, selection_file, schema, joins, now, unix, boot):
    now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    budget,actions=bounded_retained_clock_seconds(selected,schema)
    need(value['schema']==schema and value['root']==str(ROOT)
         and value['restored_owner']==str(ROOT/'restored/bob') and value['scope']==selected['scope'] and value['mode']==selected['mode']
         and value['financial_slot']==4 and value['existing_unit4_slot_only'] is True and value['new_proofs_authorized']==value['new_financial_children_authorized']==0
         and value['selection_sha256']==sha(ROOT/selection_file) and all(value[key]==selected[key] for key in joins)
         and value['boot_id']==boot and all(type(value[key]) is int for key in ('started_monotonic_ns','action_deadline_monotonic_ns','deadline_monotonic_ns','start_unix','action_deadline_unix','deadline_unix'))
         and value['budget_seconds']==budget and value['cleanup_reserve_seconds']==600
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+actions*10**9 and value['deadline_monotonic_ns']==value['started_monotonic_ns']+budget*10**9
         and value['action_deadline_unix']==value['start_unix']+actions and value['deadline_unix']==value['start_unix']+budget
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2
         and value['expected']==selected['context']['expected'] and value['current_stopped_verification']==selected['context']['stopped']
         and value['original_ticks']==3 and value['effective_ticks']==4 and value['max_ticks']==64 and value['maximum_height']==4096 and value['monitor_max_height']==4095,
         'S08_RETAINED_TIME_FINITE_PROSPECTIVE_CLOCK')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def validate_retained_clock(value):
    return validate_retained_completion_supplement(value) if (ROOT/RETAINED_COMPLETION_SELECTION).exists() else validate_unit4_completion_supplement(value)


def start_retained_completion(selected):
    need(not os.path.lexists(ROOT/RETAINED_COMPLETION_SUPPLEMENT) and selected==retained_completion_selection()
         and unit4_postproof_stopped()==selected['context']['stopped'],'S08_RETAINED_TIME_ONCE_AFTER_OFFLINE_AND_STOPPED')
    value=new_bounded_retained_clock(selected, RETAINED_COMPLETION_SELECTION, 'cec-swaps-s08-retained-completion-local-supplement-v1', RETAINED_COMPLETION_JOINS)
    validate_retained_completion_supplement(value);persist_c1_record(ROOT/RETAINED_COMPLETION_SUPPLEMENT,value);return value


def new_bounded_retained_clock(selected, selection_file, schema, joins):
    budget,actions=bounded_retained_clock_seconds(selected,schema)
    started=time.monotonic_ns();unix=int(time.time())
    return dict(schema=schema,root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),scope=selected['scope'],mode=selected['mode'],
        financial_slot=4,existing_unit4_slot_only=True,new_proofs_authorized=0,new_financial_children_authorized=0,selection_sha256=sha(ROOT/selection_file),
        **{key:selected[key] for key in joins},boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=started,start_unix=unix,
        action_deadline_monotonic_ns=started+actions*10**9,deadline_monotonic_ns=started+budget*10**9,action_deadline_unix=unix+actions,deadline_unix=unix+budget,budget_seconds=budget,cleanup_reserve_seconds=600,
        expected=selected['context']['expected'],current_stopped_verification=selected['context']['stopped'],original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095)


PROTECTED_SELECTION = 's08-protected-claim-selection.json'
PROTECTED_CLOCK = 's08-protected-claim-started.json'
PROTECTED_DECISION = 'protected-claim-owner-decision.json'
PROTECTED_STOPPED = 'retained-completion-terminal-stopped-state.json'
PROTECTED_RECONCILIATION = 'protected-claim-stopped-reconciliation.json'
PROTECTED_QUERY = 's08-protected-claim-query.json'
PROTECTED_SCOPE = 'PROTECTED_ORIGINAL_CLAIM_ONLY'
PROTECTED_MODE = 'PROTECTED_RETAINED_CANDIDATE_ONLY'
PROTECTED_LINEAGE = {
    'original_selection_sha256': RETAINED_COMPLETION_SELECTION,
    'previous_clock_sha256': RETAINED_COMPLETION_SUPPLEMENT,
    'previous_execution_sha256': RETAINED_EXECUTION,
    'financial_owner_decision_sha256': UNIT4_DECISION,
    'prior_time_owner_decision_sha256': RETAINED_COMPLETION_DECISION,
    'stopped_state_sha256': PROTECTED_STOPPED,
    'stopped_reconciliation_sha256': PROTECTED_RECONCILIATION,
}
PROTECTED_JOINS = (*PROTECTED_LINEAGE, 'expected_consumed_grant_digest_hex', 'time_owner_decision_sha256')
PROTECTED_CANDIDATE = ('transaction_id_hex', 'candidate_sha256', 'proof_sha256')


PROTECTED_READINESS_SELECTION = 's08-protected-claim-readiness-selection.json'
PROTECTED_READINESS_CLOCK = 's08-protected-claim-readiness-started.json'
PROTECTED_READINESS_DECISION = 'protected-claim-readiness-owner-decision.json'
PROTECTED_READINESS_STOPPED = 'protected-claim-readiness-stopped-state.json'
PROTECTED_READINESS_RECONCILIATION = 'protected-claim-readiness-stopped-reconciliation.json'
PROTECTED_READINESS_QUERY = 's08-protected-claim-readiness-query.json'
PREVIOUS_PROTECTED_PIN = 'restored/bob/swap-s08-protected-claim-continuation.json'
PREVIOUS_PROTECTED_USED = 'restored/bob/swap-s08-protected-claim-continuation.used'
PROTECTED_READINESS_LINEAGE = dict(
    PROTECTED_LINEAGE,
    stopped_state_sha256=PROTECTED_READINESS_STOPPED,
    stopped_reconciliation_sha256=PROTECTED_READINESS_RECONCILIATION,
    previous_protected_selection_sha256=PROTECTED_SELECTION,
    previous_protected_clock_sha256=PROTECTED_CLOCK,
    previous_protected_owner_decision_sha256=PROTECTED_DECISION,
    previous_protected_query_sha256=PROTECTED_QUERY,
    previous_protected_pin_sha256=PREVIOUS_PROTECTED_PIN,
    previous_protected_used_sha256=PREVIOUS_PROTECTED_USED,
)
PROTECTED_READINESS_JOINS = (*PROTECTED_READINESS_LINEAGE, 'expected_consumed_grant_digest_hex', 'time_owner_decision_sha256')


READINESS_STARTUP_STOPPED = 'protected-readiness-startup-stopped-state.json'
READINESS_STARTUP_CORRECTION = 's08-protected-readiness-startup-correction.json'
READINESS_PREOPEN_SECONDS = 450
READINESS_STARTUP_RESERVE_SECONDS = 700


def protected_readiness_startup_stopped(selected):
    receipt = read(ROOT/READINESS_STARTUP_STOPPED)
    clock = read(ROOT/PROTECTED_READINESS_CLOCK)
    need(receipt['schema'] == 'cec-swaps-s08-protected-readiness-startup-stopped-state-v1'
         and receipt['status'] == 'PASS' and receipt['scope'] == 'STOPPED_BEFORE_CLAIM_PHASE'
         and receipt['selection_sha256'] == sha(ROOT/PROTECTED_READINESS_SELECTION)
         and receipt['clock_sha256'] == sha(ROOT/PROTECTED_READINESS_CLOCK)
         and receipt['original_signed_tip_height'] == 2671
         and receipt['unchanged_stopped_signed_export_sha256'] == read(ROOT/PROTECTED_READINESS_RECONCILIATION)['signed_stopped_export_sha256']
         and receipt['retained_files_unchanged'] is True and receipt['owner_endpoints_absent'] is True
         and receipt['retained_files_checked'] == len(selected['context']['retained_files'])
         and receipt['engines_started'] == receipt['providers_started'] == 0
         and all(receipt[key] is False for key in ('claim_phase_started','core_private_started','financial_command_issued',
             'owner_actor_started','readiness_marker_present','readiness_pin_present','readiness_query_present')),
         'S08_READINESS_STARTUP_EXACT_STOPPED_SCOPE')
    for name in (PROTECTED_READINESS_QUERY, 'core/service-view/root/'+PROTECTED_READINESS_QUERY,
                 'restored/bob/swap-s08-protected-claim-readiness.json', 'restored/bob/swap-s08-protected-claim-readiness.used'):
        need(not os.path.lexists(ROOT/name), 'S08_READINESS_STARTUP_NO_CLAIM_SIDE_EFFECTS')
    need(receipt['failure_file'] == 'captures/s08-retained-completion-native-start-04/lifecycle.json'
         and receipt['stop_file'] == 'captures/s08-native-stop-37/lifecycle.json'
         and all(sha(ROOT/receipt[key+'_file']) == receipt[key+'_sha256'] for key in ('failure','stop','cleanup')),
         'S08_READINESS_STARTUP_FAILURE_AND_CLEANUP_PINS')
    failure = read(ROOT/receipt['failure_file'])
    stop = read(ROOT/receipt['stop_file'])
    cleanup = read(ROOT/receipt['cleanup_file'])
    need(failure['operation'] == 'start' and failure['error_class'] == 'LabError'
         and failure['error_code'] == 'ABCI_STARTUP_TIMEOUT' and failure['success'] is False
         and failure['same_validated_run'] is True and 300 <= failure['duration_seconds'] < 350
         and stop['operation'] == 'stop' and stop['success'] is True and stop['same_validated_run'] is True
         and stop['result']['status'] == 'STOPPED' and stop['result']['history_preserved'] is True
         and stop['result']['process_records'] == receipt['native_records']
         and cleanup['scope'] == 'S08-PROTECTED-CLAIM' and cleanup['success'] is False
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == clock['deadline_monotonic_ns'],
         'S08_READINESS_STARTUP_ONLY_ABCI_TIMEOUT')
    live_check = unit3_stopped(retry=True)
    processes = read(ROOT/'native/processes.json')['processes']
    failed_nodes = processes[-4:]
    pids = set(receipt['absent_owned_pids'])
    need(receipt['native_records'] == live_check['native_records'] == len(processes) == 284
         and receipt['process_records_sha256'] == sha(ROOT/'native/processes.json')
         and receipt['closed_ports'] == live_check['closed_ports']
         and set(live_check['absent_pids']) <= pids
         and all(type(pid) is int and pid > 1 and historical_owned_process_absent(pid) for pid in pids)
         and sorted(row['pid'] for row in failed_nodes) == sorted(receipt['startup_node_pids'])
         and all(row['kind'] == 'node' and row['terminal'] == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in failed_nodes)
         and sorted(row['operator'] for row in failed_nodes) == ['v000','v001','v002','v003'],
         'S08_READINESS_STARTUP_CURRENT_ALL_OWNED_PROCESSES_STOPPED')
    return receipt


def operational_tail_reserve_is_selected(seconds):
    if not OPERATIONAL_TAIL_ONLY:return False
    if OPERATIONAL_RUN_ORDINAL in (11,12,13,14):return seconds==3600
    if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24):
        forecast=intake_only_successor_authority(return_record=True)['remaining_intake_forecast']
        if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24):
            ns8_completed_owner_evidence(intake_only_successor_authority(return_record=True))
        return seconds==forecast['total_seconds']-forecast['startup_seconds']-(forecast.get('corpus_export_seconds',0) if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24) else 0)
    return False


def protected_handover_preopen_deadlines(action_deadline_ns, now=None, tail_seconds=6300):
    now=time.monotonic_ns() if now is None else now
    need(type(action_deadline_ns) is int and type(now) is int, 'S08_HANDOVER_PREOPEN_ABSOLUTE_CLOCK')
    need(tail_seconds==6300 or operational_tail_reserve_is_selected(tail_seconds),
         'S08_HANDOVER_PREOPEN_SELECTED_TAIL_RESERVE')
    adoption_deadline=action_deadline_ns-tail_seconds*10**9
    preopen_deadline=min(now+1800*10**9,adoption_deadline-300*10**9)
    need(now < preopen_deadline, 'S08_HANDOVER_PREOPEN_FULL_PHASE_AND_POST_NODE_RESERVE')
    return preopen_deadline,adoption_deadline


def preopen_protected_readiness_nodes(run, stopped, action_deadline_ns, preopen_seconds=READINESS_PREOPEN_SECONDS, preopen_deadline_ns=None, engine_records=None, operational=None, tail_seconds=6300):
    """Reopen owned nodes; the amendment starts each ready node's engine."""
    if preopen_deadline_ns is None:
        need(preopen_seconds in (450,600,850), 'S08_PROTECTED_FIXED_PREOPEN_BUDGET')
        deadline = min(action_deadline_ns,time.monotonic_ns()+preopen_seconds*10**9)
    else:
        need(tail_seconds==6300 or (operational is not None and operational_tail_reserve_is_selected(tail_seconds)),
             'S08_HANDOVER_PREOPEN_SELECTED_TAIL_RESERVE')
        need(((operational is not None and operational_extension_height_bounds(operational)==operational_selected_bounds())
              or (not operational_selected() and protected_handover_time_selected())) and preopen_seconds == READINESS_PREOPEN_SECONDS
             and type(preopen_deadline_ns) is int and time.monotonic_ns() < preopen_deadline_ns
             and preopen_deadline_ns <= action_deadline_ns-(tail_seconds+300)*10**9
             and preopen_deadline_ns <= time.monotonic_ns()+1800*10**9,
             'S08_HANDOVER_PREOPEN_DERIVED_ABSOLUTE_RESERVE')
        deadline=preopen_deadline_ns
    need(engine_records is None or (preopen_deadline_ns is not None and isinstance(engine_records,list) and not engine_records),
         'S08_HANDOVER_STARTUP_ENGINE_RECORDS')
    with run.lock():
        need(time.monotonic_ns() < deadline, 'S08_READINESS_STARTUP_PREOPEN_DEADLINE')
        run.require_reference_signing()
        run.enforce_workload_envelope()
        operators = run.manifest['validators']
        addresses = [operator['abci_address'].rsplit(':',1) for operator in operators]
        need(run.path == ROOT/'native' and getattr(run,'_context',None) is None
             and [operator['operator_id'] for operator in operators] == ['v000','v001','v002','v003']
             and len({tuple(address) for address in addresses}) == 4
             and all(host == '127.0.0.1' and 0 < int(port) <= 65535 for host,port in addresses),
             'S08_READINESS_STARTUP_ORIGINAL_FOUR_ABCI_ENDPOINTS')
        records = run.processes()
        need(len(records) == stopped['native_records'] and not any(run.check_process(row) for row in records)
             and sha(run.path/'processes.json') == stopped['process_records_sha256'],
             'S08_READINESS_STARTUP_SAME_STOPPED_PROCESS_CENSUS')
        for operator in operators:
            run.native_preflight(operator)
        nodes = []
        for operator in operators:
            need(time.monotonic_ns() < deadline, 'S08_READINESS_STARTUP_PREOPEN_DEADLINE')
            nodes.append(run.spawn(operator,'node',records))
        pending = list(zip(nodes, addresses))
        while pending:
            for node, address in pending[:]:
                remaining = (deadline-time.monotonic_ns())/10**9
                need(remaining > 0, 'S08_READINESS_STARTUP_PREOPEN_DEADLINE')
                need(run.check_process(node), 'S08_READINESS_STARTUP_PREOPENED_NODE_EXITED')
                host, port = address
                try:
                    with socket.create_connection((host,int(port)),timeout=min(.2,remaining)):
                        pass
                except OSError:
                    continue
                if engine_records is not None:
                    need(time.monotonic_ns() < deadline and run.check_process(node), 'S08_HANDOVER_READY_NODE_ENGINE_DEADLINE')
                    operator=next(value for value in operators if value['operator_id'] == node['operator'])
                    # The frozen spawn(engine) repeats reference-signing and
                    # native preflight and retains the before-launch guard.
                    engine=run.spawn(operator,'engine',records)
                    need(engine['operator'] == node['operator'] and engine['kind'] == 'engine'
                         and run.check_process(engine), 'S08_HANDOVER_OWN_READY_ENGINE')
                    engine_records.append(engine)
                pending.remove((node,address))
            if pending:
                time.sleep(min(.1,max(0,(deadline-time.monotonic_ns())/10**9)))
        need(time.monotonic_ns() < deadline and all(run.check_process(node) for node in nodes)
             and all(run.check_process(engine) for engine in (engine_records or [])),
             'S08_READINESS_STARTUP_EXACT_PREOPENED_NODES_READY')
    return nodes


def require_protected_readiness_adoption(run, stopped, nodes, expected_engines=None):
    current = run.processes()[stopped['native_records']:]
    current_nodes = [record for record in current if record['kind'] == 'node']
    engines = [record for record in current if record['kind'] == 'engine']
    identity = lambda rows: {(row['operator'],row['pid'],row['start_ticks'],row.get('boot_id')) for row in rows}
    operators = ['v000','v001','v002','v003']
    need(len(current) == 8 and len(nodes) == len(current_nodes) == len(engines) == 4
         and sorted(row['operator'] for row in nodes) == sorted(row['operator'] for row in engines) == operators
         and identity(current_nodes) == identity(nodes)
         and (expected_engines is None or (len(expected_engines) == 4 and identity(engines) == identity(expected_engines)))
         and all(run.check_process(record) for record in current), 'S08_READINESS_STARTUP_EXACT_NODE_ADOPTION')


PROTECTED_RELEASE_SELECTION = 's08-protected-claim-release-selection.json'
PROTECTED_RELEASE_CLOCK = 's08-protected-claim-release-started.json'
PROTECTED_RELEASE_DECISION = 'protected-claim-release-owner-decision.json'
PROTECTED_RELEASE_STOPPED = 'protected-claim-release-stopped-state.json'
PROTECTED_RELEASE_RECONCILIATION = 'protected-claim-release-stopped-reconciliation.json'
PROTECTED_RELEASE_QUERY = 's08-protected-claim-release-query.json'
PREVIOUS_READINESS_PIN = 'restored/bob/swap-s08-protected-claim-readiness.json'
PREVIOUS_READINESS_USED = 'restored/bob/swap-s08-protected-claim-readiness.used'
PROTECTED_RELEASE_LINEAGE = dict(
    PROTECTED_READINESS_LINEAGE,
    stopped_state_sha256=PROTECTED_RELEASE_STOPPED,
    stopped_reconciliation_sha256=PROTECTED_RELEASE_RECONCILIATION,
    previous_protected_selection_sha256=PROTECTED_READINESS_SELECTION,
    previous_protected_clock_sha256=PROTECTED_READINESS_CLOCK,
    previous_protected_owner_decision_sha256=PROTECTED_READINESS_DECISION,
    previous_protected_query_sha256=PROTECTED_READINESS_QUERY,
    previous_protected_pin_sha256=PREVIOUS_READINESS_PIN,
    previous_protected_used_sha256=PREVIOUS_READINESS_USED,
)
PROTECTED_RELEASE_JOINS = (*PROTECTED_RELEASE_LINEAGE, 'expected_consumed_grant_digest_hex', 'time_owner_decision_sha256')


PROTECTED_RELEASE_EXECUTION_SELECTION = 's08-protected-claim-release-execution-selection.json'
PROTECTED_RELEASE_EXECUTION_CLOCK = 's08-protected-claim-release-execution-started.json'
PROTECTED_RELEASE_EXECUTION_DECISION = 'protected-claim-release-execution-owner-decision.json'
PROTECTED_RELEASE_EXECUTION_STOPPED = 'protected-claim-release-startup-stopped-state.json'
PROTECTED_RELEASE_EXECUTION_COMPARISON = 'protected-claim-release-startup-signed-tip-comparison.json'
PROTECTED_RELEASE_EXECUTION_LINEAGE = dict(
    PROTECTED_RELEASE_LINEAGE,
    stopped_state_sha256=PROTECTED_RELEASE_EXECUTION_STOPPED,
    stopped_reconciliation_sha256=PROTECTED_RELEASE_EXECUTION_COMPARISON,
    previous_release_selection_sha256=PROTECTED_RELEASE_SELECTION,
    previous_release_clock_sha256=PROTECTED_RELEASE_CLOCK,
    previous_release_owner_decision_sha256=PROTECTED_RELEASE_DECISION,
)
PROTECTED_RELEASE_EXECUTION_JOINS = (*PROTECTED_RELEASE_EXECUTION_LINEAGE, 'expected_consumed_grant_digest_hex', 'time_owner_decision_sha256')

PROTECTED_HANDOVER_SELECTION = 's08-protected-claim-handover-selection.json'
PROTECTED_HANDOVER_CLOCK = 's08-protected-claim-handover-started.json'
PROTECTED_HANDOVER_DECISION = 'protected-claim-handover-owner-decision.json'
PROTECTED_HANDOVER_STOPPED = 'protected-claim-handover-stopped-state.json'
PROTECTED_HANDOVER_RECONCILIATION = 'protected-claim-handover-stopped-reconciliation.json'
PROTECTED_HANDOVER_QUERY = 's08-protected-claim-handover-query.json'
PREVIOUS_RELEASE_PIN = 'restored/bob/swap-s08-protected-claim-release.json'
PREVIOUS_RELEASE_USED = 'restored/bob/swap-s08-protected-claim-release.used'
PROTECTED_HANDOVER_LINEAGE = dict(PROTECTED_RELEASE_EXECUTION_LINEAGE,
    stopped_state_sha256=PROTECTED_HANDOVER_STOPPED,
    stopped_reconciliation_sha256=PROTECTED_HANDOVER_RECONCILIATION,
    previous_release_selection_sha256=PROTECTED_RELEASE_EXECUTION_SELECTION,
    previous_release_clock_sha256=PROTECTED_RELEASE_EXECUTION_CLOCK,
    previous_release_owner_decision_sha256=PROTECTED_RELEASE_EXECUTION_DECISION,
    previous_release_query_sha256=PROTECTED_RELEASE_QUERY,
    previous_release_pin_sha256=PREVIOUS_RELEASE_PIN,
    previous_release_used_sha256=PREVIOUS_RELEASE_USED)
PROTECTED_HANDOVER_JOINS = (*PROTECTED_HANDOVER_LINEAGE, 'expected_consumed_grant_digest_hex', 'time_owner_decision_sha256')
PROTECTED_HANDOVER_TIME_SELECTION = 's08-protected-claim-handover-time-selection.json'
PROTECTED_HANDOVER_TIME_CLOCK = 's08-protected-claim-handover-time-started.json'
PROTECTED_HANDOVER_TIME_DECISION = 'protected-claim-handover-time-owner-decision.json'
PROTECTED_HANDOVER_TIME_QUERY = 's08-protected-claim-handover-time-query.json'
PROTECTED_HANDOVER_TIME_STOPPED = 'protected-claim-handover-headroom-stopped-state.json'
PREVIOUS_HANDOVER_PIN = 'restored/bob/swap-s08-protected-claim-handover.json'
PREVIOUS_HANDOVER_USED = 'restored/bob/swap-s08-protected-claim-handover.used'
PROTECTED_HANDOVER_TIME_PIN = 'restored/bob/swap-s08-protected-claim-handover-time.json'
PROTECTED_HANDOVER_TIME_LINEAGE = dict(PROTECTED_HANDOVER_LINEAGE,
    stopped_state_sha256=PROTECTED_HANDOVER_TIME_STOPPED,
    previous_handover_selection_sha256=PROTECTED_HANDOVER_SELECTION,
    previous_handover_clock_sha256=PROTECTED_HANDOVER_CLOCK,
    previous_handover_owner_decision_sha256=PROTECTED_HANDOVER_DECISION,
    previous_handover_query_sha256=PROTECTED_HANDOVER_QUERY,
    previous_handover_pin_sha256=PREVIOUS_HANDOVER_PIN)
PROTECTED_HANDOVER_TIME_JOINS = (*PROTECTED_HANDOVER_TIME_LINEAGE, 'expected_consumed_grant_digest_hex', 'time_owner_decision_sha256')
PROTECTED_HANDOVER_TIME_STARTUP_SELECTION = 's08-protected-claim-handover-time-startup-selection.json'
PROTECTED_HANDOVER_TIME_STARTUP_CLOCK = 's08-protected-claim-handover-time-startup-started.json'
PROTECTED_HANDOVER_TIME_STARTUP_DECISION = 'protected-claim-handover-time-startup-owner-decision.json'
PROTECTED_HANDOVER_TIME_STARTUP_STOPPED = 'protected-claim-handover-time-startup-stopped-state.json'
PROTECTED_HANDOVER_TIME_STARTUP_LINEAGE = dict(PROTECTED_HANDOVER_TIME_LINEAGE,
    stopped_state_sha256=PROTECTED_HANDOVER_TIME_STARTUP_STOPPED,
    previous_time_selection_sha256=PROTECTED_HANDOVER_TIME_SELECTION,
    previous_time_clock_sha256=PROTECTED_HANDOVER_TIME_CLOCK,
    previous_time_owner_decision_sha256=PROTECTED_HANDOVER_TIME_DECISION)
PROTECTED_HANDOVER_TIME_STARTUP_JOINS = (*PROTECTED_HANDOVER_TIME_STARTUP_LINEAGE, 'expected_consumed_grant_digest_hex', 'time_owner_decision_sha256')


def protected_handover_time_startup_selected():
    return (ROOT/PROTECTED_HANDOVER_TIME_STARTUP_SELECTION).exists()


def protected_handover_time_selected():
    return protected_handover_time_startup_selected() or (ROOT/PROTECTED_HANDOVER_TIME_SELECTION).exists()


def protected_handover_selected():
    return protected_handover_time_selected() or (ROOT/PROTECTED_HANDOVER_SELECTION).exists()


def protected_release_execution_selected():
    return not protected_handover_selected() and (ROOT/PROTECTED_RELEASE_EXECUTION_SELECTION).exists()


def protected_release_startup_stopped(previous):
    stopped = read(ROOT/PROTECTED_RELEASE_EXECUTION_STOPPED)
    comparison = read(ROOT/PROTECTED_RELEASE_EXECUTION_COMPARISON)
    prior_replay = read(ROOT/PROTECTED_RELEASE_RECONCILIATION)
    clock = read(ROOT/PROTECTED_RELEASE_CLOCK)
    need(stopped['schema'] == 'cec-swaps-s08-protected-claim-release-startup-stopped-state-v1'
         and stopped['status'] == 'PASS' and stopped['scope'] == 'STOPPED_BEFORE_CLAIM_PHASE'
         and stopped['selection_sha256'] == sha(ROOT/PROTECTED_RELEASE_SELECTION)
         and stopped['clock_sha256'] == sha(ROOT/PROTECTED_RELEASE_CLOCK)
         and stopped['failure_stage'] == 'S08_READINESS_STARTUP_PREOPEN_DEADLINE'
         and stopped['retained_files_unchanged'] is True and stopped['owner_endpoints_absent'] is True
         and stopped['retained_files_checked'] == len(previous['context']['retained_files'])
         and stopped['engines_started'] == stopped['providers_started'] == 0
         and all(stopped[key] is False for key in ('claim_phase_started','core_private_started','financial_command_issued',
             'owner_actor_started','release_marker_present','release_pin_present','release_query_present')),
         'S08_RELEASE_EXECUTION_STARTUP_ONLY_STOP')
    need(comparison['schema'] == 'cec-swaps-s08-protected-release-startup-signed-tip-comparison-v1'
         and comparison['status'] == 'PASS' and comparison['scope'] == 'STOPPED_SIGNED_TIPS_UNCHANGED'
         and comparison['existing_full_replay_reused'] is True and comparison['native_services_started'] is False
         and comparison['stopped_state_sha256'] == sha(ROOT/PROTECTED_RELEASE_EXECUTION_STOPPED)
         and comparison['previous_reconciliation_sha256'] == sha(ROOT/PROTECTED_RELEASE_RECONCILIATION)
         and comparison['previous_replay_sha256'] == prior_replay['full_replay_sha256']
         and comparison['export_sha256'] == comparison['previous_export_sha256'] == prior_replay['signed_stopped_export_sha256']
         and all(comparison[key] == prior_replay[key] for key in ('checked_height','signed_successor','terminal_native_heights')),
         'S08_RELEASE_EXECUTION_UNCHANGED_SIGNED_TIPS')
    for kind in ('observer_result','observer_stderr'):
        path = C/stopped[kind+'_file']
        need(path.is_file() and not path.is_symlink() and path.resolve() == path
             and path.is_relative_to(C/'.local/CEC-SWAPS/S08/build/c2r')
             and sha(path) == stopped[kind+'_sha256'], 'S08_RELEASE_EXECUTION_ORIGINAL_OBSERVER_PINS')
    observer = read(C/stopped['observer_result_file'])
    need(observer['actual_exit'] == 1 and observer['state'] == 'TERMINAL'
         and observer['selection_sha256'] == stopped['selection_sha256'] and observer['supplement_sha256'] == stopped['clock_sha256']
         and 450 <= observer['observer_elapsed_seconds'] < 500
         and stopped['failure_stage'].encode() in (C/stopped['observer_stderr_file']).read_bytes(),
         'S08_RELEASE_EXECUTION_OBSERVED_450_SECOND_CUTOFF')
    for name in (PROTECTED_RELEASE_QUERY,'core/service-view/root/'+PROTECTED_RELEASE_QUERY,
                 'restored/bob/swap-s08-protected-claim-release.json','restored/bob/swap-s08-protected-claim-release.used'):
        need(not os.path.lexists(ROOT/name), 'S08_RELEASE_EXECUTION_UNUSED_RELEASE_CAPABILITY')
    cleanup = read(ROOT/stopped['cleanup_file'])
    stop = read(ROOT/stopped['stop_file'])
    current = unit3_stopped(retry=True)
    processes = read(ROOT/'native/processes.json')['processes']
    pids = set(current['absent_pids']) | set(stopped['absent_owned_pids'])
    nodes = processes[-4:]
    need(sha(ROOT/stopped['cleanup_file']) == stopped['cleanup_sha256'] and sha(ROOT/stopped['stop_file']) == stopped['stop_sha256']
         and stop['operation'] == 'stop' and stop['success'] is True and stop['result']['history_preserved'] is True
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == clock['deadline_monotonic_ns']
         and current['native_records'] == stopped['native_records'] == len(processes)
         and stopped['native_records'] == previous['context']['stopped']['native_records']+4
         and stopped['process_records_sha256'] == sha(ROOT/'native/processes.json')
         and stopped['closed_ports'] == current['closed_ports']
         and all(type(pid) is int and pid > 1 and historical_owned_process_absent(pid) for pid in pids)
         and sorted(row['pid'] for row in nodes) == sorted(stopped['startup_node_pids'])
         and all(row['kind'] == 'node' and row['terminal'] == 'STOPPED_PIDFD_EXIT_OBSERVED' for row in nodes)
         and sorted(row['operator'] for row in nodes) == ['v000','v001','v002','v003'], 'S08_RELEASE_EXECUTION_CURRENT_NODE_ONLY_STOP')
    return dict(stopped, absent_pids=sorted(pids))


def protected_handover_time_startup_stopped():
    previous=read(ROOT/PROTECTED_HANDOVER_TIME_SELECTION)
    receipt=read(ROOT/PROTECTED_HANDOVER_TIME_STARTUP_STOPPED)
    clock=read(ROOT/PROTECTED_HANDOVER_TIME_CLOCK)
    current=unit3_stopped(retry=True)
    rows=read(ROOT/'native/processes.json')['processes']
    pids=set(current['absent_pids']) | set(receipt['absent_owned_pids'])
    need(receipt['schema'] == 'cec-swaps-s08-protected-handover-time-startup-stopped-state-v1'
         and receipt['status'] == 'PASS' and receipt['scope'] == 'STOPPED_BEFORE_CLAIM_PHASE'
         and receipt['selection_sha256'] == sha(ROOT/PROTECTED_HANDOVER_TIME_SELECTION)
         and receipt['clock_sha256'] == sha(ROOT/PROTECTED_HANDOVER_TIME_CLOCK)
         and receipt['owner_decision_sha256'] == sha(ROOT/PROTECTED_HANDOVER_TIME_DECISION)
         and receipt['retained_files_unchanged'] is True and receipt['retained_files_checked'] == len(previous['context']['retained_files'])
         and receipt['owner_endpoints_absent'] is True and receipt['engines_started'] == receipt['providers_started'] == 0
         and all(receipt[key] is False for key in ('claim_phase_started','core_private_started','financial_command_issued','owner_actor_started',
             'time_query_present','time_pin_present','original_used_present','time_used_present'))
         and receipt['native_records'] == current['native_records'] == len(rows) == previous['context']['stopped']['native_records']+4
         and receipt['process_records_sha256'] == sha(ROOT/'native/processes.json')
         and receipt['closed_ports'] == current['closed_ports']
         and sorted(row['pid'] for row in rows[-4:]) == sorted(receipt['startup_node_pids'])
         and sorted(row['operator'] for row in rows[-4:]) == ['v000','v001','v002','v003']
         and all(row['kind'] == 'node' and row.get('terminal') for row in rows[-4:])
         and all(type(pid) is int and pid > 1 and historical_owned_process_absent(pid) for pid in pids),
         'S08_HANDOVER_TIME_STARTUP_NODE_ONLY_STOP')
    cleanup=read(ROOT/receipt['cleanup_file']);stop=read(ROOT/receipt['stop_file'])
    need(sha(ROOT/receipt['cleanup_file']) == receipt['cleanup_sha256'] and sha(ROOT/receipt['stop_file']) == receipt['stop_sha256']
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == clock['deadline_monotonic_ns']
         and stop['operation'] == 'stop' and stop['success'] is True and stop['result']['history_preserved'] is True,
         'S08_HANDOVER_TIME_STARTUP_NORMAL_CLEANUP')
    failed=ROOT/receipt['failed_node_log_file']
    need(receipt['failed_node_log_file'] == 'native/logs/v001-node-e01956573c124c679c3d60f1a9345715.log'
         and failed.is_file() and not failed.is_symlink() and sha(failed) == receipt['failed_node_log_sha256']
         and b'NOT_READY\n' in failed.read_bytes(), 'S08_HANDOVER_TIME_STARTUP_ENGINE_WAIT_DIAGNOSIS')
    for kind in ('observer_result','observer_stderr'):
        path=C/receipt[kind+'_file']
        need(path.is_file() and not path.is_symlink() and path.resolve() == path
             and path.is_relative_to(C/'.local/CEC-SWAPS/S08/build/c2r')
             and sha(path) == receipt[kind+'_sha256'], 'S08_HANDOVER_TIME_STARTUP_OBSERVER_PINS')
    observer=read(C/receipt['observer_result_file'])
    need(observer['state'] == 'TERMINAL' and observer['actual_exit'] == 1
         and observer['selection_sha256'] == receipt['selection_sha256'] and observer['supplement_sha256'] == receipt['clock_sha256']
         and b'S08_READINESS_STARTUP_EXACT_PREOPENED_NODES_READY' in (C/receipt['observer_stderr_file']).read_bytes(),
         'S08_HANDOVER_TIME_STARTUP_FAILURE_SCOPE')
    comparison_path=C/receipt['signed_tip_comparison_file']
    need(comparison_path.is_file() and not comparison_path.is_symlink() and comparison_path.resolve() == comparison_path
         and comparison_path.is_relative_to(C/'.local/CEC-SWAPS/S08/build/c2r')
         and sha(comparison_path) == receipt['signed_tip_comparison_sha256'], 'S08_HANDOVER_TIME_STARTUP_SIGNED_COMPARISON_PIN')
    comparison=read(comparison_path)
    need(comparison['schema'] == 'cec-swaps-s08-handover-time-startup-stopped-signed-tip-v1'
         and comparison['status'] == 'PASS' and comparison['scope'] == 'STOPPED_SIGNED_HISTORY_COMPARISON_ONLY'
         and (comparison['checked_height'],comparison['signed_successor']) == (3489,3490)
         and sorted(tip['node'] for tip in comparison['tips']) == [0,1,2,3]
         and all(tip['height'] == 3490 and tip['tail_transactions'] == 0 for tip in comparison['tips'])
         and len({tip['last_block_hash'] for tip in comparison['tips']}) == 1
         and comparison['current_export_stdout_sha256'] == comparison['prior_export_stdout_sha256']
         and comparison['all_signed_export_files_byte_identical'] is True and comparison['prior_full_replay_reused'] is True
         and comparison['native_services_started'] is False and comparison['original_wallet_opened'] is False
         and comparison['prior_transport_outcome'] == 'UNKNOWN',
         'S08_HANDOVER_TIME_STARTUP_UNCHANGED_SIGNED_TIPS')
    for name in (PROTECTED_HANDOVER_TIME_QUERY,'core/service-view/root/'+PROTECTED_HANDOVER_TIME_QUERY,
                 PROTECTED_HANDOVER_TIME_PIN,PREVIOUS_HANDOVER_USED,'restored/bob/swap-s08-protected-claim-handover-time.used'):
        need(not os.path.lexists(ROOT/name), 'S08_HANDOVER_TIME_STARTUP_UNUSED_FILES_BEFORE_PHASE')
    return dict(current,absent_pids=sorted(pids),cleanup_file=receipt['cleanup_file'],cleanup_sha256=receipt['cleanup_sha256'],
                stop_file=receipt['stop_file'],stop_sha256=receipt['stop_sha256'],process_records_sha256=receipt['process_records_sha256'])


def protected_claim_handover_time_startup_context():
    previous=protected_claim_selection(handover=True,handover_time=True)
    stopped=protected_handover_time_startup_stopped()
    receipt=read(ROOT/PROTECTED_HANDOVER_TIME_STARTUP_STOPPED)
    files=dict(previous['context']['retained_files'])
    for name in (*PROTECTED_HANDOVER_TIME_STARTUP_LINEAGE.values(),PROTECTED_HANDOVER_TIME_STARTUP_DECISION,
                 stopped['cleanup_file'],stopped['stop_file'],receipt['failed_node_log_file'],str(C/receipt['signed_tip_comparison_file'])):
        files[name]=sha(ROOT/name)
    forecast=dict(previous['context']['remaining_forecast'],startup_order='preserved clock before first engine; own engine immediately after own ABCI readiness')
    return dict(previous['context'],handover_time_startup_execution=True,stopped=stopped,
                stopped_state_file=PROTECTED_HANDOVER_TIME_STARTUP_STOPPED,remaining_forecast=forecast,retained_files=files)


def protected_handover_time_stopped():
    previous = read(ROOT/PROTECTED_HANDOVER_SELECTION)
    stopped = read(ROOT/PROTECTED_HANDOVER_TIME_STOPPED)
    current = unit3_stopped(retry=True)
    cleanup = read(ROOT/stopped['cleanup_file'])
    stop = read(ROOT/stopped['stop_file'])
    clock = read(ROOT/PROTECTED_HANDOVER_CLOCK)
    pids = set(current['absent_pids']) | set(stopped['absent_owned_pids'])
    need(stopped['schema'] == 'cec-swaps-s08-protected-handover-headroom-stopped-state-v1'
         and stopped['status'] == 'PASS' and stopped['scope'] == 'STOPPED_INVENTORY_ONLY'
         and stopped['selection_sha256'] == sha(ROOT/PROTECTED_HANDOVER_SELECTION)
         and stopped['clock_sha256'] == sha(ROOT/PROTECTED_HANDOVER_CLOCK)
         and stopped['query_sha256'] == sha(ROOT/PROTECTED_HANDOVER_QUERY)
         and stopped['pin_sha256'] == sha(ROOT/PREVIOUS_HANDOVER_PIN) and stopped['used_present'] is False
         and stopped['retained_files_unchanged'] is True and stopped['retained_files_checked'] == len(previous['context']['retained_files'])
         and stopped['process_records_sha256'] == sha(ROOT/'native/processes.json')
         and stopped['native_records'] == current['native_records'] and stopped['closed_ports'] == current['closed_ports']
         and all(type(pid) is int and pid > 1 and historical_owned_process_absent(pid) for pid in pids)
         and sha(ROOT/stopped['cleanup_file']) == stopped['cleanup_sha256'] and sha(ROOT/stopped['stop_file']) == stopped['stop_sha256']
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == clock['deadline_monotonic_ns']
         and stop['operation'] == 'stop' and stop['success'] is True and stop['result']['history_preserved'] is True,
         'S08_HANDOVER_TIME_EXACT_UNUSED_STOP')
    prefix = 'core/service-view/root/s08-protected-original-continue-attempt-3'
    capture = 'captures/s08-protected-claim-continue-04'
    actor = read(ROOT/(prefix+'-actor.json'))
    observed = read(ROOT/(prefix+'-operation-reconciled.json'))
    operation = observed['contact_payment']['operation']
    need(actor['outcome'] == 'stopped' and (actor['proof_jobs_started'],actor['network_jobs_started'],actor['worker_failures']) == (0,0,0)
         and observed['schema'] == 'cec-wallet-runtime-ipc-v1' and observed['status'] == 'observed' and observed['error_code'] is None
         and observed['command_id'] == operation['command_id'] == C1_COMMAND
         and operation['transaction_id_hex'] == previous['context']['candidate_identity']['transaction_id_hex']
         and operation['financial'] == 'outcome_uncertain' and operation['initial_protection'] == 'established'
         and operation['protection'] == 'protected' and operation['freshness'] == 'cached'
         and read(ROOT/(capture+'/wait.json')) == dict(actual_exit=101,native_ready_handoff=True,timed_out=False)
         and b'S08_RETAINED_FULL_TAIL_HEADROOM' in (ROOT/(capture+'/stderr')).read_bytes()
         and not any(os.path.lexists(ROOT/(prefix+'-'+suffix+'.json')) for suffix in ('continue','continue-uncertainty','after-unknown-query')),
         'S08_HANDOVER_TIME_HEADROOM_REFUSED_BEFORE_CONTINUE')
    for name in (PREVIOUS_HANDOVER_USED,PROTECTED_HANDOVER_TIME_QUERY,'core/service-view/root/'+PROTECTED_HANDOVER_TIME_QUERY,
                 PROTECTED_HANDOVER_TIME_PIN,'restored/bob/swap-s08-protected-claim-handover-time.used'):
        need(not os.path.lexists(ROOT/name), 'S08_HANDOVER_TIME_ONE_UNUSED_ORIGINAL_MARKER')
    need(read(ROOT/PREVIOUS_HANDOVER_PIN) == dict(schema='cec-swaps-s08-protected-claim-pin-v1',
             clock=dict(path=str(ROOT/PROTECTED_HANDOVER_CLOCK),sha256_hex=sha(ROOT/PROTECTED_HANDOVER_CLOCK)),
             query=dict(path=str(ROOT/PROTECTED_HANDOVER_QUERY),sha256_hex=sha(ROOT/PROTECTED_HANDOVER_QUERY))),
         'S08_HANDOVER_TIME_PRESERVED_ORIGINAL_PIN')
    return dict(current,absent_pids=sorted(pids),cleanup_file=stopped['cleanup_file'],cleanup_sha256=stopped['cleanup_sha256'],
                stop_file=stopped['stop_file'],stop_sha256=stopped['stop_sha256'],process_records_sha256=stopped['process_records_sha256'])


def protected_handover_time_forecast(previous, startup_seconds, query_seconds, actor_open_seconds):
    named_reserves = dict(recovered_dual_audit_seconds=300,history_reserve_seconds=120,
                          signed_replay_seconds=300,contingency_seconds=123.84)
    residual = previous['modeled_after_query_first_success_with_post_claim_seconds']+sum(named_reserves.values())
    first_success = query_seconds+actor_open_seconds+residual
    need(previous['estimate_basis'] == 'FIRST_SUCCESSFUL_WRITE_PATH_NOT_UPPER_BOUND'
         and previous['optimization_savings_credited_seconds'] == 0
         and 0 < startup_seconds < 1300 and query_seconds > 0 and actor_open_seconds > 0
         and 0 < first_success < 6300 and 0 < residual < 4700
         and query_seconds+actor_open_seconds+4700 < 6300,
         'S08_HANDOVER_TIME_ALL_STAGE_COSTS_FIT_WITHOUT_PROJECTED_SAVINGS')
    return dict(previous,action_seconds=6300,cleanup_seconds=600,service_startup_seconds=1300,
                preopen_max_seconds=1800,post_node_startup_reserve_seconds=300,
                before_continue_action_seconds=4700,named_remaining_reserves=named_reserves,measured_startup_seconds=startup_seconds,
                measured_query_seconds=query_seconds,measured_actor_open_seconds=actor_open_seconds,
                modeled_first_success_with_post_claim_seconds=first_success,
                modeled_after_query_first_success_with_post_claim_seconds=residual,
                audit_history_replay_margin_seconds=6300-first_success,after_query_margin_seconds=4700-residual,
                optimization_savings_credited_seconds=0,finite_data_optimization_credit_seconds=0,
                startup_includes='all postclock profile/preopen/adoption/history/provider/Core work before phase',
                startup_growth_uncertainty='authenticated journal reopen367s@H2671,526.9s@H2987,811.66s@H3347; stoppedH3490',
                startup_performance_credit_seconds=0)


def protected_claim_handover_time_context():
    previous = protected_claim_selection(handover=True)
    stopped = protected_handover_time_stopped()
    # This immutable installed query supplies identity and old authority DATA;
    # the amendment installer and ordinary Continue own fresh current checks.
    load_protected_claim_query(0,previous)
    capture = 'captures/s08-protected-claim-continue-04'
    prefix = 'core/service-view/root/s08-protected-original-continue-attempt-3'
    phase_start = (ROOT/(capture+'/process.json')).stat().st_mtime_ns
    clock = read(ROOT/PROTECTED_HANDOVER_CLOCK)
    startup_seconds = phase_start/10**9-clock['start_unix']
    query_seconds = ((ROOT/'core/service-view/root'/PROTECTED_HANDOVER_QUERY).stat().st_mtime_ns-phase_start)/10**9
    actor_open_seconds = ((ROOT/(prefix+'-operation-reconciled.json')).stat().st_mtime_ns-(ROOT/(prefix+'-config.json')).stat().st_mtime_ns)/10**9
    forecast = protected_handover_time_forecast(previous['context']['remaining_forecast'],startup_seconds,query_seconds,actor_open_seconds)
    files = dict(previous['context']['retained_files'])
    for name in (*PROTECTED_HANDOVER_TIME_LINEAGE.values(),PROTECTED_HANDOVER_TIME_DECISION,stopped['cleanup_file'],stopped['stop_file'],
                 'core/service-view/root/'+PROTECTED_HANDOVER_QUERY,
                 *(prefix+'-'+suffix+'.json' for suffix in ('actor','operation-before','operation-reconciled','config')),
                 *(capture+'/'+name for name in ('process.json','wait.json','stderr','stdout','native-ready-parent.json'))):
        files[name] = sha(ROOT/name)
    return dict(previous['context'],handover_time_amendment=True,stopped=stopped,
                stopped_state_file=PROTECTED_HANDOVER_TIME_STOPPED,remaining_forecast=forecast,retained_files=files)


def protected_handover_stopped():
    previous = read(ROOT/PROTECTED_RELEASE_EXECUTION_SELECTION)
    stopped = read(ROOT/PROTECTED_HANDOVER_STOPPED)
    current = unit3_stopped(retry=True)
    cleanup = read(ROOT/stopped['cleanup_file'])
    stop = read(ROOT/stopped['stop_file'])
    clock = read(ROOT/PROTECTED_RELEASE_EXECUTION_CLOCK)
    pids = set(current['absent_pids']) | set(stopped['absent_owned_pids'])
    need(stopped['schema'] == 'cec-swaps-s08-protected-claim-handover-stopped-state-v1'
         and stopped['status'] == 'PASS' and stopped['scope'] == 'STOPPED_INVENTORY_ONLY'
         and stopped['selection_sha256'] == sha(ROOT/PROTECTED_RELEASE_EXECUTION_SELECTION)
         and stopped['clock_sha256'] == sha(ROOT/PROTECTED_RELEASE_EXECUTION_CLOCK)
         and stopped['pin_sha256'] == sha(ROOT/PREVIOUS_RELEASE_PIN) and stopped['used_sha256'] == sha(ROOT/PREVIOUS_RELEASE_USED)
         and stopped['retained_files_unchanged'] is True and stopped['owner_endpoints_absent'] is True
         and stopped['retained_files_checked'] == len(previous['context']['retained_files'])
         and stopped['process_records_sha256'] == sha(ROOT/'native/processes.json')
         and stopped['native_records'] == current['native_records'] and stopped['closed_ports'] == current['closed_ports']
         and all(type(pid) is int and pid > 1 and historical_owned_process_absent(pid) for pid in pids)
         and sha(ROOT/stopped['cleanup_file']) == stopped['cleanup_sha256'] and sha(ROOT/stopped['stop_file']) == stopped['stop_sha256']
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == clock['deadline_monotonic_ns']
         and stop['operation'] == 'stop' and stop['success'] is True and stop['result']['history_preserved'] is True,
         'S08_HANDOVER_CURRENT_STOPPED_AND_USED_RELEASE_LINEAGE')
    for name in (PROTECTED_HANDOVER_QUERY,'core/service-view/root/'+PROTECTED_HANDOVER_QUERY,
                 'restored/bob/swap-s08-protected-claim-handover.json','restored/bob/swap-s08-protected-claim-handover.used'):
        need(not os.path.lexists(ROOT/name), 'S08_HANDOVER_NEW_PIN_UNTOUCHED')
    return dict(current,absent_pids=sorted(pids),cleanup_file=stopped['cleanup_file'],cleanup_sha256=stopped['cleanup_sha256'],
                stop_file=stopped['stop_file'],stop_sha256=stopped['stop_sha256'],process_records_sha256=stopped['process_records_sha256'])


def protected_handover_forecast(phase_seconds,query_seconds,actor_open_seconds,trace):
    responses = re.findall(rb'PNDR_SUBMIT stage=NATIVE_RESPONSE attempt=([123]) api_code=([0-9]+)',trace)
    need(responses == [(b'1',b'20'),(b'2',b'20'),(b'3',b'20')], 'S08_HANDOVER_EXACT_THREE_PREQUEUE_REFUSALS')
    repeated_ms = 0
    for attempt in (2,3):
        before = trace.split(b'PNDR_SUBMIT stage=NATIVE_RESPONSE attempt='+str(attempt-1).encode()+b' api_code=20',1)[1]
        part = before.split(b'PNDR_SUBMIT stage=NATIVE_RESPONSE attempt='+str(attempt).encode()+b' api_code=20',1)[0]
        for pattern in (rb'NATIVE_READY_HANDOFF begin initial_guard_elapsed_ms=(\d+)',
                        rb'NATIVE_READY_HANDOFF returned elapsed_ms=(\d+)',
                        rb'POST_READY_WRITE_AUTH returned auth_elapsed_ms=(\d+)'):
            elapsed = re.findall(pattern,part)
            need(len(elapsed) == 1, 'S08_HANDOVER_SEPARATE_FAILED_RECHECK_TIMINGS')
            repeated_ms += int(elapsed[0])
    repeated_seconds = repeated_ms/1000
    residual = phase_seconds-query_seconds-actor_open_seconds
    first_success = phase_seconds-repeated_seconds+1160.78
    remaining = residual-repeated_seconds+1160.78
    need(phase_seconds > query_seconds > 0 and actor_open_seconds > 0 and 0 < repeated_seconds < residual
         and 0 < first_success < 5300 and 0 < remaining < 4200, 'S08_HANDOVER_MEASURED_FIRST_SUCCESS_PATH_FITS')
    return dict(action_seconds=5300,cleanup_seconds=600,service_startup_seconds=1150,preopen_seconds=850,
                before_continue_action_seconds=4200,estimate_basis='FIRST_SUCCESSFUL_WRITE_PATH_NOT_UPPER_BOUND',
                measured_previous_phase_seconds=phase_seconds,measured_query_seconds=query_seconds,
                measured_actor_open_seconds=actor_open_seconds,measured_after_query_phase_seconds=residual,
                measured_extra_failed_rechecks_seconds=repeated_seconds,measured_unopened_post_claim_seconds=1160.78,
                modeled_first_success_with_post_claim_seconds=first_success,
                modeled_after_query_first_success_with_post_claim_seconds=remaining,
                audit_history_replay_margin_seconds=5300-first_success,after_query_margin_seconds=4200-remaining,
                optimization_savings_credited_seconds=0,absolute_clock_bounds_retries=True)


def protected_claim_handover_context():
    previous = protected_claim_selection(release=True,execution=True)
    stopped = protected_handover_stopped()
    replay = read(ROOT/PROTECTED_HANDOVER_RECONCILIATION)
    candidate = previous['context']['candidate_identity']
    query = load_protected_claim_query(0,previous)
    need(read(ROOT/PREVIOUS_RELEASE_PIN) == dict(schema='cec-swaps-s08-protected-claim-pin-v1',
             clock=dict(path=str(ROOT/PROTECTED_RELEASE_EXECUTION_CLOCK),sha256_hex=sha(ROOT/PROTECTED_RELEASE_EXECUTION_CLOCK)),
             query=dict(path=str(ROOT/PROTECTED_RELEASE_QUERY),sha256_hex=sha(ROOT/PROTECTED_RELEASE_QUERY)))
         and (ROOT/PREVIOUS_RELEASE_USED).read_bytes() == sha(ROOT/PREVIOUS_RELEASE_PIN).encode('ascii')
         and query['selected_candidate_matches'] is True, 'S08_HANDOVER_ACTUAL_USED_RELEASE_PIN')
    fund = previous['context']['native_funding']['transaction_id_hex']
    need(replay['schema'] == 'cec-swaps-s08-protected-claim-handover-stopped-reconciliation-v1'
         and replay['status'] == 'PASS' and replay['scope'] == 'STOPPED_SIGNED_HISTORY_ONLY'
         and type(replay['checked_height']) is int and replay['checked_height'] > 2986
         and replay['signed_successor'] == replay['checked_height']+1
         and replay['terminal_native_heights'] == [replay['signed_successor']]*4 and replay['tip_transactions'] == 0
         and replay['native_transactions'] == [fund] and replay['original_fund_transaction_id_hex'] == fund
         and replay['original_claim_transaction_id_hex'] == candidate['transaction_id_hex']
         and replay['prior_transport_outcome'] == 'UNKNOWN' and replay['retained_previous_unknown'] is True
         and replay['final_write_guard_count'] == replay['not_ready_response_count'] == 3
         and all(replay[key] is False for key in ('original_claim_included','original_fee_spent','original_escrow_consumed','new_services'))
         and replay['stopped_state_sha256'] == sha(ROOT/PROTECTED_HANDOVER_STOPPED), 'S08_HANDOVER_STOPPED_SIGNED_ORIGINAL_UNSPENT')
    prefix = 'core/service-view/root/s08-protected-original-continue-attempt-2'
    capture = 'captures/s08-protected-claim-continue-03'
    trace_file = 'core/service-view/root/executor-stderr/protected-claim-continue-df32cf47e56a9dd2e70e782479de0363.stderr'
    trace = (ROOT/trace_file).read_bytes()
    actor = read(ROOT/(prefix+'-actor.json'))
    uncertain = read(ROOT/(prefix+'-continue-uncertainty.json'))
    need(actor['outcome'] == 'failed' and actor['terminal_stage'] == 'capacity_funding_or_protection'
         and (actor['proof_jobs_started'],actor['network_jobs_started'],actor['worker_failures']) == (0,2,0)
         and uncertain['outcome'] == 'UNKNOWN' and uncertain['original_command_id'] == C1_COMMAND
         and uncertain['transaction_id_hex'] == candidate['transaction_id_hex']
         and read(ROOT/(prefix+'-refusal.json'))['error_code'] == 'ACTOR_UNAVAILABLE'
         and read(ROOT/(capture+'/wait.json')) == dict(actual_exit=101,completed_without_native_ready=False,timed_out=False)
         and replay['transport_trace_sha256'] == sha(ROOT/trace_file), 'S08_HANDOVER_ACTUAL_NORMAL_FAILURE_AND_UNKNOWN')
    phase_start = (ROOT/(capture+'/process.json')).stat().st_mtime_ns
    phase_seconds = ((ROOT/(prefix+'-actor.json')).stat().st_mtime_ns-phase_start)/10**9
    query_seconds = ((ROOT/'core/service-view/root'/PROTECTED_RELEASE_QUERY).stat().st_mtime_ns-phase_start)/10**9
    actor_open_seconds = ((ROOT/(prefix+'-operation-reconciled.json')).stat().st_mtime_ns-(ROOT/(prefix+'-config.json')).stat().st_mtime_ns)/10**9
    forecast = protected_handover_forecast(phase_seconds,query_seconds,actor_open_seconds,trace)
    files = dict(previous['context']['retained_files'])
    for name in (*PROTECTED_HANDOVER_LINEAGE.values(),PROTECTED_HANDOVER_DECISION,stopped['cleanup_file'],stopped['stop_file'],trace_file,
                 'core/service-view/root/'+PROTECTED_RELEASE_QUERY,
                 *(prefix+'-'+suffix+'.json' for suffix in ('actor','refusal','continue-uncertainty','operation-reconciled','after-unknown-query','config')),
                 *(capture+'/'+name for name in ('process.json','wait.json','stderr','stdout','native-ready-parent.json'))):
        files[name] = sha(ROOT/name)
    return dict(previous['context'],handover_successor=True,release_successor=False,release_execution_successor=False,readiness_correction=False,
                stopped=stopped,stopped_state_file=PROTECTED_HANDOVER_STOPPED,remaining_forecast=forecast,retained_files=files)


def protected_claim_release_execution_context():
    previous = protected_claim_selection(release=True)
    stopped = protected_release_startup_stopped(previous)
    files = dict(previous['context']['retained_files'])
    for name in (*PROTECTED_RELEASE_EXECUTION_LINEAGE.values(),PROTECTED_RELEASE_EXECUTION_DECISION,stopped['cleanup_file'],stopped['stop_file']):
        files[name] = sha(ROOT/name)
    forecast = dict(previous['context']['remaining_forecast'],service_startup_seconds=850,preopen_seconds=600,
                    startup_basis='450s cutoff during full authenticated native guard replay before ABCI bind; bounded 600s preopen plus prior 208s other startup')
    return dict(previous['context'],release_execution_successor=True,stopped=stopped,
                stopped_state_file=PROTECTED_RELEASE_EXECUTION_STOPPED,remaining_forecast=forecast,retained_files=files)


def protected_release_selected():
    return not protected_handover_selected() and (protected_release_execution_selected() or (ROOT/PROTECTED_RELEASE_SELECTION).exists())


def protected_claim_release_context():
    previous = protected_claim_selection(readiness=True)
    stopped = protected_claim_stopped(release=True)
    replay = read(ROOT/PROTECTED_RELEASE_RECONCILIATION)
    candidate = previous['context']['candidate_identity']
    query = load_protected_claim_query(0,previous)
    pin = read(ROOT/PREVIOUS_READINESS_PIN)
    need(pin == dict(schema='cec-swaps-s08-protected-claim-pin-v1',
                     clock=dict(path=str(ROOT/PROTECTED_READINESS_CLOCK),sha256_hex=sha(ROOT/PROTECTED_READINESS_CLOCK)),
                     query=dict(path=str(ROOT/PROTECTED_READINESS_QUERY),sha256_hex=sha(ROOT/PROTECTED_READINESS_QUERY)))
         and (ROOT/PREVIOUS_READINESS_USED).read_bytes() == sha(ROOT/PREVIOUS_READINESS_PIN).encode('ascii')
         and query['selected_candidate_matches'] is True, 'S08_PROTECTED_RELEASE_PREVIOUS_USED_READINESS_PIN')
    fund = previous['context']['native_funding']['transaction_id_hex']
    need(replay['schema'] == 'cec-swaps-s08-protected-claim-release-stopped-reconciliation-v1'
         and replay['status'] == 'PASS' and replay['scope'] == 'STOPPED_SIGNED_HISTORY_ONLY'
         and type(replay['checked_height']) is int and replay['checked_height'] > 2670
         and replay['signed_successor'] == replay['checked_height']+1
         and replay['terminal_native_heights'] == [replay['signed_successor']]*4
         and replay['native_transactions'] == [fund] and replay['original_fund_transaction_id_hex'] == fund
         and replay['original_claim_transaction_id_hex'] == candidate['transaction_id_hex']
         and replay['tip_transactions'] == 0 and replay['prior_transport_outcome'] == 'UNKNOWN'
         and replay['final_write_guard_count'] == 3 and replay['not_ready_response_count'] == 3
         and all(replay[key] is False for key in ('original_claim_included','original_fee_spent','original_escrow_consumed','new_services'))
         and replay['stopped_state_sha256'] == sha(ROOT/PROTECTED_RELEASE_STOPPED), 'S08_PROTECTED_RELEASE_STOPPED_SIGNED_ORIGINAL_UNSPENT')
    prefix = 'core/service-view/root/s08-protected-original-continue-attempt-1'
    capture = 'captures/s08-protected-claim-continue-02'
    trace = 'core/service-view/root/executor-stderr/protected-claim-continue-03d489ff684b08444ab4aecf6c41f638.stderr'
    actor = read(ROOT/(prefix+'-actor.json'))
    uncertainty = read(ROOT/(prefix+'-continue-uncertainty.json'))
    refusal = read(ROOT/(prefix+'-refusal.json'))
    need(actor['outcome'] == 'failed' and actor['terminal_stage'] == 'capacity_funding_or_protection'
         and (actor['proof_jobs_started'],actor['network_jobs_started'],actor['worker_failures']) == (0,2,0)
         and uncertainty['outcome'] == 'UNKNOWN' and uncertainty['original_command_id'] == C1_COMMAND
         and uncertainty['transaction_id_hex'] == candidate['transaction_id_hex']
         and refusal['status'] == 'refused' and refusal['error_code'] == 'ACTOR_UNAVAILABLE'
         and read(ROOT/(capture+'/wait.json')) == dict(actual_exit=101,completed_without_native_ready=False,timed_out=False)
         and re.findall(rb'PNDR_SUBMIT stage=NATIVE_RESPONSE attempt=([123]) api_code=([0-9]+)',(ROOT/trace).read_bytes())
             == [(b'1',b'20'),(b'2',b'20'),(b'3',b'20')], 'S08_PROTECTED_RELEASE_PRIOR_NOT_READY_AND_UNKNOWN_RETAINED')
    phase_start = (ROOT/(capture+'/process.json')).stat().st_mtime_ns
    phase_seconds = ((ROOT/(prefix+'-actor.json')).stat().st_mtime_ns-phase_start)/10**9
    query_seconds = ((ROOT/'core/service-view/root'/PROTECTED_READINESS_QUERY).stat().st_mtime_ns-phase_start)/10**9
    actor_open_seconds = ((ROOT/(prefix+'-operation-reconciled.json')).stat().st_mtime_ns-(ROOT/(prefix+'-config.json')).stat().st_mtime_ns)/10**9
    residual_seconds = phase_seconds-query_seconds-actor_open_seconds
    need(0 < phase_seconds+1160.78 < 5300 and query_seconds > 0 and actor_open_seconds > 0
         and 0 < residual_seconds+1160.78 < 4200, 'S08_PROTECTED_RELEASE_MEASURED_PHASE_AND_UNOPENED_TAIL')
    files = dict(previous['context']['retained_files'])
    for name in (*PROTECTED_RELEASE_LINEAGE.values(),PROTECTED_RELEASE_DECISION,READINESS_STARTUP_CORRECTION,
                 stopped['cleanup_file'],stopped['stop_file'],trace,'core/service-view/root/'+PROTECTED_READINESS_QUERY,
                 *(prefix+'-'+suffix+'.json' for suffix in ('actor','refusal','continue-uncertainty','operation-reconciled','after-unknown-query','config')),
                 *(capture+'/'+name for name in ('process.json','wait.json','stderr','stdout','native-ready-parent.json'))):
        files[name] = sha(ROOT/name)
    forecast = dict(action_seconds=5300,cleanup_seconds=600,service_startup_seconds=700,
                    measured_previous_phase_seconds=phase_seconds,measured_unopened_post_claim_seconds=1160.78,
                    measured_query_seconds=query_seconds,measured_actor_open_seconds=actor_open_seconds,
                    measured_after_query_phase_seconds=residual_seconds,before_continue_action_seconds=4200,
                    after_query_margin_seconds=4200-residual_seconds-1160.78,
                    audit_history_replay_margin_seconds=5300-phase_seconds-1160.78,
                    optimization_savings_credited_seconds=0)
    return dict(previous['context'],readiness_correction=False,release_successor=True,stopped=stopped,
                stopped_state_file=PROTECTED_RELEASE_STOPPED,remaining_forecast=forecast,retained_files=files)


def protected_readiness_selected():
    return not protected_handover_selected() and not protected_release_selected() and (ROOT/PROTECTED_READINESS_SELECTION).exists()


def active_protected_selection_file():
    return PROTECTED_HANDOVER_TIME_STARTUP_SELECTION if protected_handover_time_startup_selected() else PROTECTED_HANDOVER_TIME_SELECTION if protected_handover_time_selected() else PROTECTED_HANDOVER_SELECTION if protected_handover_selected() else PROTECTED_RELEASE_EXECUTION_SELECTION if protected_release_execution_selected() else PROTECTED_RELEASE_SELECTION if protected_release_selected() else PROTECTED_READINESS_SELECTION if protected_readiness_selected() else PROTECTED_SELECTION


def active_protected_clock_file():
    return PROTECTED_HANDOVER_TIME_STARTUP_CLOCK if protected_handover_time_startup_selected() else PROTECTED_HANDOVER_TIME_CLOCK if protected_handover_time_selected() else PROTECTED_HANDOVER_CLOCK if protected_handover_selected() else PROTECTED_RELEASE_EXECUTION_CLOCK if protected_release_execution_selected() else PROTECTED_RELEASE_CLOCK if protected_release_selected() else PROTECTED_READINESS_CLOCK if protected_readiness_selected() else PROTECTED_CLOCK


def active_protected_query_file():
    return PROTECTED_HANDOVER_TIME_QUERY if protected_handover_time_selected() else PROTECTED_HANDOVER_QUERY if protected_handover_selected() else PROTECTED_RELEASE_QUERY if protected_release_selected() else PROTECTED_READINESS_QUERY if protected_readiness_selected() else PROTECTED_QUERY


def protected_claim_readiness_context():
    previous = protected_claim_selection()
    stopped = protected_claim_stopped(readiness=True)
    replay = read(ROOT/PROTECTED_READINESS_RECONCILIATION)
    candidate = previous['context']['candidate_identity']
    fund = previous['context']['native_funding']['transaction_id_hex']
    query = load_protected_claim_query(0, previous)
    pin = read(ROOT/PREVIOUS_PROTECTED_PIN)
    pin_sha = sha(ROOT/PREVIOUS_PROTECTED_PIN)
    need(pin == dict(schema='cec-swaps-s08-protected-claim-pin-v1',
                     clock=dict(path=str(ROOT/PROTECTED_CLOCK),sha256_hex=sha(ROOT/PROTECTED_CLOCK)),
                     query=dict(path=str(ROOT/PROTECTED_QUERY),sha256_hex=sha(ROOT/PROTECTED_QUERY)))
         and (ROOT/PREVIOUS_PROTECTED_USED).read_bytes() == pin_sha.encode('ascii')
         and query['selected_candidate_matches'] is True, 'S08_PROTECTED_READINESS_PREVIOUS_INSTALLED_AND_USED_PIN')
    need(replay['schema'] == 'cec-swaps-s08-protected-claim-readiness-stopped-reconciliation-v1'
         and replay['status'] == 'PASS' and replay['scope'] == 'STOPPED_SIGNED_HISTORY_ONLY'
         and (replay['checked_height'], replay['signed_successor']) == (2670, 2671)
         and replay['native_transactions'] == [fund] and replay['original_fund_transaction_id_hex'] == fund
         and replay['original_claim_transaction_id_hex'] == candidate['transaction_id_hex']
         and replay['tip_transactions'] == 0 and replay['prior_transport_outcome'] == 'UNKNOWN'
         and replay['final_write_guard_count'] == 0 and replay['terminal_native_heights'] == [2671]*4
         and all(replay[key] is False for key in ('original_claim_included','original_fee_spent','original_escrow_consumed','new_services'))
         and replay['stopped_state_sha256'] == sha(ROOT/PROTECTED_READINESS_STOPPED), 'S08_PROTECTED_READINESS_STOPPED_SIGNED_ORIGINAL_UNSPENT')
    prefix = 'core/service-view/root/s08-protected-original-continue'
    capture = 'captures/s08-protected-claim-continue'
    guard_path = 'core/service-view/root/executor-stderr/protected-claim-continue-ee1b50b3f65a22b5e97dcf13008a8f00.stderr'
    busy_path = 'fee-control-v001-status-26.json'
    failure_path = 'fee-s06-readiness-failure-0.json'
    guard = (ROOT/guard_path).read_bytes()
    handoffs = [line for line in guard.splitlines() if line.startswith(b'API_LOCAL_GUARDED_HTTP stage=NATIVE_READY_HANDOFF api_code=')]
    actor = read(ROOT/(prefix+'-actor.json'))
    refusal = read(ROOT/(prefix+'-refusal.json'))
    uncertainty = read(ROOT/(prefix+'-continue-uncertainty.json'))
    need(read(ROOT/busy_path) == dict(ok=False,code='BUSY',data=None)
         and replay['busy_status_sha256'] == sha(ROOT/busy_path) and replay['transport_trace_sha256'] == sha(ROOT/guard_path)
         and read(ROOT/failure_path)['failure'] == 'FEE_CURRENT_CONTROL_REFUSED'
         and len(handoffs) == 1 and b'api_code=19 ' in handoffs[0]
         and b'initial_guard_count=1 write_guard_count=0 ' in handoffs[0]
         and not re.search(rb'write_guard_count=[1-9][0-9]*',guard)
         and actor['outcome'] == 'failed' and actor['terminal_stage'] == 'capacity_funding_or_protection'
         and (actor['proof_jobs_started'], actor['network_jobs_started'], actor['worker_failures']) == (0, 2, 0)
         and refusal['status'] == 'refused' and refusal['error_code'] == 'ACTOR_UNAVAILABLE'
         and uncertainty['outcome'] == 'UNKNOWN' and uncertainty['original_command_id'] == C1_COMMAND
         and uncertainty['transaction_id_hex'] == candidate['transaction_id_hex']
         and read(ROOT/(capture+'/wait.json')) == dict(actual_exit=143,native_ready_handoff=True,timed_out=False),
         'S08_PROTECTED_READINESS_OBSERVED_BUSY_AND_NO_FINAL_WRITE_GUARD')
    files = dict(previous['context']['retained_files'])
    for name in (*PROTECTED_READINESS_LINEAGE.values(), PROTECTED_READINESS_DECISION, stopped['cleanup_file'],
                 guard_path, busy_path, failure_path,
                 *(prefix+'-'+suffix+'.json' for suffix in ('actor','refusal','continue-uncertainty','operation-reconciled','after-unknown-query')),
                 *(capture+'/'+name for name in ('process.json','wait.json','stderr','stdout','native-ready-parent.json'))):
        files[name] = sha(ROOT/name)
    return dict(previous['context'], readiness_correction=True, stopped=stopped, stopped_state_file=PROTECTED_READINESS_STOPPED, retained_files=files)


def protected_claim_decision(readiness=False,release=False,execution=False,handover=False,handover_time=False,handover_time_startup=False):
    decision = read(ROOT/(PROTECTED_HANDOVER_TIME_STARTUP_DECISION if handover_time_startup else PROTECTED_HANDOVER_TIME_DECISION if handover_time else PROTECTED_HANDOVER_DECISION if handover else PROTECTED_RELEASE_EXECUTION_DECISION if execution else PROTECTED_RELEASE_DECISION if release else PROTECTED_READINESS_DECISION if readiness else PROTECTED_DECISION))
    prior = read(ROOT/(PROTECTED_HANDOVER_TIME_DECISION if handover_time_startup else PROTECTED_HANDOVER_DECISION if handover_time else PROTECTED_RELEASE_EXECUTION_DECISION if handover else PROTECTED_RELEASE_DECISION if execution else PROTECTED_READINESS_DECISION if release else PROTECTED_DECISION if readiness else RETAINED_COMPLETION_DECISION))
    lineage = PROTECTED_HANDOVER_TIME_STARTUP_LINEAGE if handover_time_startup else PROTECTED_HANDOVER_TIME_LINEAGE if handover_time else PROTECTED_HANDOVER_LINEAGE if handover else PROTECTED_RELEASE_EXECUTION_LINEAGE if execution else PROTECTED_RELEASE_LINEAGE if release else PROTECTED_READINESS_LINEAGE if readiness else PROTECTED_LINEAGE
    schema = 'cec-swaps-s08-protected-claim-handover-time-startup-owner-decision-v1' if handover_time_startup else 'cec-swaps-s08-protected-claim-handover-time-owner-decision-v1' if handover_time else 'cec-swaps-s08-protected-claim-handover-owner-decision-v1' if handover else 'cec-swaps-s08-protected-claim-release-execution-owner-decision-v1' if execution else 'cec-swaps-s08-protected-claim-release-owner-decision-v1' if release else 'cec-swaps-s08-protected-claim-readiness-owner-decision-v1' if readiness else 'cec-swaps-s08-protected-claim-owner-decision-v1'
    original = read(ROOT/RETAINED_COMPLETION_SELECTION)
    need(decision['schema'] == schema and decision.get('readiness_correction', False) is readiness and decision.get('release_successor', False) is release and decision.get('release_execution_successor', False) is execution and decision.get('handover_successor', False) is handover and decision.get('handover_time_amendment', False) is handover_time and decision.get('handover_time_startup_execution',False) is handover_time_startup
         and decision['scope'] == PROTECTED_SCOPE and decision['mode'] == PROTECTED_MODE
         and decision['explicit_owner_approval'] is True
         and decision['authorization_basis'] == 'CONTINUING_COMPLETION_AUTHORITY'
         and decision['new_independent_user_reply'] is (handover_time and not handover_time_startup)
         and (not handover_time_startup or (decision.get('continuation_authorization_quote') == prior['allowance_approval_quote']
              and all(decision.get(key) == prior[key] for key in ('allowance_approval_quote','allowance_approval_question'))))
         and (not handover_time or (decision.get('explicit_allowance_approval') is True
              and all(isinstance(decision.get(key),str) and decision[key].strip() for key in ('allowance_approval_quote','allowance_approval_question'))))
         and all(decision[key] == prior[key] for key in ('user_authorization_quote', 'completion_quote', 'authorization_context_question'))
         and decision['financial_slot'] == 4 and decision['existing_unit4_slot_only'] is True
         and decision['new_proofs_authorized'] == decision['new_financial_children_authorized'] == 0
         and (decision['budget_seconds'], decision['action_seconds'], decision['cleanup_reserve_seconds']) == ((9000,8400,600) if handover_time else (7200,6600,600))
         and all(decision[key] == sha(ROOT/name) for key, name in lineage.items())
         and decision['expected_consumed_grant_digest_hex'] == original['expected_consumed_grant_digest_hex'],
         'S08_PROTECTED_EXACT_CONTINUING_OWNER_AUTHORITY')
    return decision


def protected_claim_stopped(readiness=False,release=False,execution=False,handover=False,handover_time=False,handover_time_startup=False):
    if handover_time_startup:
        return protected_handover_time_startup_stopped()
    if handover_time:
        return protected_handover_time_stopped()
    if handover:
        return protected_handover_stopped()
    if execution:
        return protected_release_startup_stopped(protected_claim_selection(release=True))
    result = unit3_stopped(retry=True)
    stopped = read(ROOT/(PROTECTED_RELEASE_STOPPED if release else PROTECTED_READINESS_STOPPED if readiness else PROTECTED_STOPPED))
    cleanup = read(ROOT/stopped['cleanup_file'])
    clock_file = PROTECTED_READINESS_CLOCK if release else PROTECTED_CLOCK if readiness else RETAINED_COMPLETION_SUPPLEMENT
    parent = read(ROOT/clock_file)
    schema = 'cec-swaps-s08-protected-claim-release-stopped-state-v1' if release else 'cec-swaps-s08-protected-claim-readiness-stopped-state-v1' if readiness else 'cec-swaps-s08-retained-completion-terminal-stopped-v1'
    if readiness or release:
        previous_selection = PROTECTED_READINESS_SELECTION if release else PROTECTED_SELECTION
        previous_pin = PREVIOUS_READINESS_PIN if release else PREVIOUS_PROTECTED_PIN
        previous_used = PREVIOUS_READINESS_USED if release else PREVIOUS_PROTECTED_USED
        need(stopped['selection_sha256'] == sha(ROOT/previous_selection)
             and stopped['pin_sha256'] == sha(ROOT/previous_pin) and stopped['used_sha256'] == sha(ROOT/previous_used)
             and stopped['retained_files_checked'] == len(read(ROOT/previous_selection)['context']['retained_files']),
             'S08_PROTECTED_READINESS_EXACT_PREVIOUS_STOPPED_LINEAGE')
    else:
        need(stopped['execution_correction_sha256'] == sha(ROOT/RETAINED_EXECUTION), 'S08_PROTECTED_EXACT_EXECUTION_STOP')
    pids = set(result['absent_pids']) | set(stopped['absent_owned_pids'])
    need(stopped['schema'] == schema
         and stopped['status'] == 'PASS' and stopped['scope'] == 'STOPPED_INVENTORY_ONLY'
         and stopped['retained_files_unchanged'] is True and stopped['owner_endpoints_absent'] is True
         and stopped['clock_sha256'] == sha(ROOT/clock_file)
         and stopped['process_records_sha256'] == sha(ROOT/'native/processes.json')
         and stopped['native_records'] == result['native_records'] and stopped['closed_ports'] == result['closed_ports']
         and all(type(pid) is int and pid > 1 and historical_owned_process_absent(pid) for pid in pids)
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds'] == 0
         and cleanup['original_parent_deadline_ns'] == parent['deadline_monotonic_ns']
         and stopped['cleanup_sha256'] == sha(ROOT/stopped['cleanup_file']), 'S08_PROTECTED_CURRENT_STOPPED_INVENTORY')
    result = dict(result, absent_pids=sorted(pids), cleanup_file=stopped['cleanup_file'], cleanup_sha256=stopped['cleanup_sha256'])
    if release:
        stop = read(ROOT/stopped['stop_file'])
        need(sha(ROOT/stopped['stop_file']) == stopped['stop_sha256'] and stop['operation'] == 'stop'
             and stop['success'] is True and stop['result']['history_preserved'] is True,
             'S08_PROTECTED_RELEASE_NORMAL_STOP')
        result.update(stop_file=stopped['stop_file'],stop_sha256=stopped['stop_sha256'],
                      process_records_sha256=stopped['process_records_sha256'])
    return result


def protected_claim_context():
    original = retained_completion_selection()
    prior = read(ROOT/RETAINED_EXECUTION)
    stopped = protected_claim_stopped()
    replay = read(ROOT/PROTECTED_RECONCILIATION)
    preflight = read(ROOT/'retained-completion-preflight-attempt-1.json')
    prefix = 'core/service-view/root/s08-retained-original-continue-attempt-1'
    capture = 'captures/s08-retained-completion-continue-02'
    actor = read(ROOT/(prefix+'-actor.json'))
    refusal = read(ROOT/(prefix+'-refusal.json'))
    uncertainty = read(ROOT/(prefix+'-continue-uncertainty.json'))
    candidate = {key: preflight[key] for key in PROTECTED_CANDIDATE}
    fund = original['context']['native_funding']['transaction_id_hex']
    need(replay['schema'] == 'cec-swaps-s08-protected-claim-stopped-reconciliation-v1'
         and replay['status'] == 'PASS' and replay['scope'] == 'STOPPED_SIGNED_HISTORY_ONLY'
         and (replay['checked_height'], replay['signed_successor']) == (2311, 2312)
         and replay['native_transactions'] == [fund] and replay['original_fund_transaction_id_hex'] == fund
         and replay['original_claim_transaction_id_hex'] == candidate['transaction_id_hex']
         and replay['tip_transactions'] == 0 and replay['prior_transport_outcome'] == 'UNKNOWN'
         and all(replay[key] is False for key in ('original_claim_included','original_fee_spent','original_escrow_consumed','new_services'))
         and replay['stopped_state_sha256'] == sha(ROOT/PROTECTED_STOPPED), 'S08_PROTECTED_STOPPED_SIGNED_ORIGINAL_UNSPENT')
    need(preflight['status'] == 'PASS' and preflight['selection_sha256'] == sha(ROOT/RETAINED_COMPLETION_SELECTION)
         and preflight['supplement_sha256'] == sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT)
         and preflight['consumed_grant_digest_hex'] == original['expected_consumed_grant_digest_hex']
         and uncertainty['outcome'] == 'UNKNOWN' and uncertainty['original_command_id'] == C1_COMMAND
         and uncertainty['transaction_id_hex'] == candidate['transaction_id_hex']
         and actor['outcome'] == 'failed' and actor['terminal_stage'] == 'capacity_funding_or_protection'
         and (actor['proof_jobs_started'], actor['network_jobs_started'], actor['worker_failures']) == (0, 3, 0)
         and refusal['status'] == 'refused' and refusal['error_code'] == 'ACTOR_UNAVAILABLE'
         and read(ROOT/(capture+'/wait.json')) == dict(actual_exit=101, completed_without_native_ready=False, timed_out=False),
         'S08_PROTECTED_PRIOR_UNCERTAINTY_AND_NETWORK_WORK_RETAINED')
    files = dict(original['context']['retained_files'])
    files.update(prior['context']['retained_files'])
    for name in (*PROTECTED_LINEAGE.values(), PROTECTED_DECISION, RETAINED_EXECUTION_STARTED, stopped['cleanup_file'],
                 'retained-completion-preflight-attempt-1.json','retained-candidate-reconciliation-attempt-1.json',
                 *(prefix+'-'+suffix+'.json' for suffix in ('actor','refusal','continue-uncertainty','operation-reconciled','after-unknown-query')),
                 *(capture+'/'+name for name in ('process.json','wait.json','stderr','stdout','native-ready-parent.json'))):
        files[name] = sha(ROOT/name)
    forecast = dict(action_seconds=3400, cleanup_seconds=600, service_startup_seconds=350,
                    protected_completion_seconds=1200, measured_post_claim_seconds=1160.78, audit_history_replay_margin_seconds=1039.22)
    return dict(original['context'], scope=PROTECTED_SCOPE, protected_claim=True, stopped=stopped,
                stopped_state_file=PROTECTED_STOPPED, candidate_identity=candidate, remaining_forecast=forecast, retained_files=files)


def protected_claim_selection(value=None, check_retained=True, readiness=False,release=False,execution=False,handover=False,handover_time=False,handover_time_startup=False):
    selection_file = PROTECTED_HANDOVER_TIME_STARTUP_SELECTION if handover_time_startup else PROTECTED_HANDOVER_TIME_SELECTION if handover_time else PROTECTED_HANDOVER_SELECTION if handover else PROTECTED_RELEASE_EXECUTION_SELECTION if execution else PROTECTED_RELEASE_SELECTION if release else PROTECTED_READINESS_SELECTION if readiness else PROTECTED_SELECTION
    decision_file = PROTECTED_HANDOVER_TIME_STARTUP_DECISION if handover_time_startup else PROTECTED_HANDOVER_TIME_DECISION if handover_time else PROTECTED_HANDOVER_DECISION if handover else PROTECTED_RELEASE_EXECUTION_DECISION if execution else PROTECTED_RELEASE_DECISION if release else PROTECTED_READINESS_DECISION if readiness else PROTECTED_DECISION
    stopped_file = PROTECTED_HANDOVER_TIME_STARTUP_STOPPED if handover_time_startup else PROTECTED_HANDOVER_TIME_STOPPED if handover_time else PROTECTED_HANDOVER_STOPPED if handover else PROTECTED_RELEASE_EXECUTION_STOPPED if execution else PROTECTED_RELEASE_STOPPED if release else PROTECTED_READINESS_STOPPED if readiness else PROTECTED_STOPPED
    joins = PROTECTED_HANDOVER_TIME_STARTUP_JOINS if handover_time_startup else PROTECTED_HANDOVER_TIME_JOINS if handover_time else PROTECTED_HANDOVER_JOINS if handover else PROTECTED_RELEASE_EXECUTION_JOINS if execution else PROTECTED_RELEASE_JOINS if release else PROTECTED_READINESS_JOINS if readiness else PROTECTED_JOINS
    selected = read(ROOT/selection_file) if value is None else value
    decision = protected_claim_decision(readiness=readiness,release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup)
    if handover_time_startup:
        prior = original = protected_claim_selection(check_retained=check_retained,handover=True,handover_time=True)
    elif handover_time:
        prior = original = protected_claim_selection(check_retained=check_retained,handover=True)
    elif handover:
        prior = original = protected_claim_selection(check_retained=check_retained,release=True,execution=True)
    elif execution:
        prior = original = protected_claim_selection(check_retained=check_retained,release=True)
    elif release:
        prior = original = protected_claim_selection(check_retained=check_retained,readiness=True)
    elif readiness:
        prior = original = protected_claim_selection(check_retained=check_retained)
    else:
        prior = read(ROOT/RETAINED_EXECUTION)
        original = retained_completion_selection(check_retained=check_retained)
    context, roles = selected['context'], selected['roles']
    mutable_roles = {'wallet_test','wallet','supplemental_verifier'}
    changed_context = {'scope','protected_claim','stopped','stopped_state_file','remaining_forecast','retained_files'}
    changed_context.add('readiness_correction' if readiness or release or handover else 'candidate_identity')
    if handover_time_startup:
        changed_context.add('handover_time_startup_execution')
        need(all(context['retained_files'].get(name) == sha(ROOT/name) for name in
                 (*PROTECTED_HANDOVER_TIME_STARTUP_LINEAGE.values(),PROTECTED_HANDOVER_TIME_STARTUP_DECISION)), 'S08_HANDOVER_TIME_STARTUP_PINNED_UNUSED_SELECTION')
    elif handover_time:
        changed_context.add('handover_time_amendment')
        need(all(context['retained_files'].get(name) == sha(ROOT/name) for name in
                 (*PROTECTED_HANDOVER_TIME_LINEAGE.values(),PROTECTED_HANDOVER_TIME_DECISION)), 'S08_HANDOVER_TIME_PINNED_UNUSED_PREDECESSOR')
    elif handover:
        changed_context.update(('handover_successor','release_successor','release_execution_successor'))
        need(all(context['retained_files'].get(name) == sha(ROOT/name) for name in
                 (*PROTECTED_HANDOVER_LINEAGE.values(),PROTECTED_HANDOVER_DECISION)), 'S08_HANDOVER_PINNED_PREVIOUS_RELEASE')
    elif execution:
        changed_context.add('release_execution_successor')
        need(all(context['retained_files'].get(name) == sha(ROOT/name) for name in
                 (*PROTECTED_RELEASE_EXECUTION_LINEAGE.values(),PROTECTED_RELEASE_EXECUTION_DECISION)), 'S08_RELEASE_EXECUTION_PINNED_PREVIOUS_RECORDS')
    elif release:
        changed_context.add('release_successor')
        need(all(context['retained_files'].get(name) == sha(ROOT/name) for name in
                 (*PROTECTED_RELEASE_LINEAGE.values(),PROTECTED_RELEASE_DECISION)), 'S08_PROTECTED_RELEASE_PINNED_PREVIOUS_RECORDS')
    if readiness:
        changed_context.remove('remaining_forecast')
        need(all(context['retained_files'].get(name) == sha(ROOT/name) for name in
                 (*PROTECTED_READINESS_LINEAGE.values(), PROTECTED_READINESS_DECISION)),
             'S08_PROTECTED_READINESS_PINNED_PREVIOUS_RECORDS')
    need(selected['schema'] == 'cec-swaps-s08-protected-claim-selection-v1' and selected['root'] == str(ROOT)
         and selected['scope'] == context['scope'] == PROTECTED_SCOPE and selected['mode'] == PROTECTED_MODE
         and context['protected_claim'] is True and selected['offline_complete'] is True
         and selected.get('readiness_correction', False) is readiness and context.get('readiness_correction', False) is readiness
         and selected.get('release_successor', False) is release and context.get('release_successor', False) is release
         and selected.get('release_execution_successor', False) is execution and context.get('release_execution_successor', False) is execution
         and selected.get('handover_successor', False) is handover and context.get('handover_successor', False) is handover
         and selected.get('handover_time_amendment', False) is handover_time and context.get('handover_time_amendment', False) is handover_time
         and selected.get('handover_time_startup_execution',False) is handover_time_startup and context.get('handover_time_startup_execution',False) is handover_time_startup
         and all(selected[key] == decision[key] for key in joins if key != 'time_owner_decision_sha256')
         and selected['time_owner_decision_sha256'] == sha(ROOT/decision_file)
         and {key: item for key, item in context.items() if key not in changed_context}
             == {key: item for key, item in original['context'].items() if key not in changed_context}
         and context['stopped_state_file'] == stopped_file
         and all(context['retained_files'].get(name) == digest for name, digest in prior['context']['retained_files'].items())
         and context['remaining_forecast']['action_seconds'] == (6300 if handover_time else 5300 if release or handover else 3400) and context['remaining_forecast']['cleanup_seconds'] == 600
         and all(re.fullmatch('[0-9a-f]{64}', context['candidate_identity'][key]) for key in PROTECTED_CANDIDATE)
         and set(roles) == set(prior['roles']) and roles['wallet_test'] != prior['roles']['wallet_test']
         and all(roles[name] == prior['roles'][name] for name in roles if name not in mutable_roles)
         and roles['verifier']['sha256_hex'] == C1_PRIMARY_SHA and roles['supplemental_verifier'] == selected['supplemental_verifier'],
         'S08_PROTECTED_EXACT_ORIGINAL_AND_FROZEN_SOFTWARE')
    if check_retained:
        need(all(sha(ROOT/name) == digest for name, digest in context['retained_files'].items()), 'S08_PROTECTED_RETAINED_FILE_CHANGED')
    return selected


def publish_protected_claim(roles_path, readiness=False,release=False,execution=False,handover=False,handover_time=False,handover_time_startup=False):
    selection_file = PROTECTED_HANDOVER_TIME_STARTUP_SELECTION if handover_time_startup else PROTECTED_HANDOVER_TIME_SELECTION if handover_time else PROTECTED_HANDOVER_SELECTION if handover else PROTECTED_RELEASE_EXECUTION_SELECTION if execution else PROTECTED_RELEASE_SELECTION if release else PROTECTED_READINESS_SELECTION if readiness else PROTECTED_SELECTION
    clock_file = PROTECTED_HANDOVER_TIME_STARTUP_CLOCK if handover_time_startup else PROTECTED_HANDOVER_TIME_CLOCK if handover_time else PROTECTED_HANDOVER_CLOCK if handover else PROTECTED_RELEASE_EXECUTION_CLOCK if execution else PROTECTED_RELEASE_CLOCK if release else PROTECTED_READINESS_CLOCK if readiness else PROTECTED_CLOCK
    decision_file = PROTECTED_HANDOVER_TIME_STARTUP_DECISION if handover_time_startup else PROTECTED_HANDOVER_TIME_DECISION if handover_time else PROTECTED_HANDOVER_DECISION if handover else PROTECTED_RELEASE_EXECUTION_DECISION if execution else PROTECTED_RELEASE_DECISION if release else PROTECTED_READINESS_DECISION if readiness else PROTECTED_DECISION
    joins = PROTECTED_HANDOVER_TIME_STARTUP_JOINS if handover_time_startup else PROTECTED_HANDOVER_TIME_JOINS if handover_time else PROTECTED_HANDOVER_JOINS if handover else PROTECTED_RELEASE_EXECUTION_JOINS if execution else PROTECTED_RELEASE_JOINS if release else PROTECTED_READINESS_JOINS if readiness else PROTECTED_JOINS
    need(not os.path.lexists(ROOT/selection_file) and not os.path.lexists(ROOT/clock_file), 'S08_PROTECTED_SELECTION_ONCE')
    decision = protected_claim_decision(readiness=readiness,release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup)
    context = protected_claim_handover_time_startup_context() if handover_time_startup else protected_claim_handover_time_context() if handover_time else protected_claim_handover_context() if handover else protected_claim_release_execution_context() if execution else protected_claim_release_context() if release else protected_claim_readiness_context() if readiness else protected_claim_context()
    prior = read(ROOT/(PROTECTED_HANDOVER_TIME_SELECTION if handover_time_startup else PROTECTED_HANDOVER_SELECTION if handover_time else PROTECTED_RELEASE_EXECUTION_SELECTION if handover else PROTECTED_RELEASE_SELECTION if execution else PROTECTED_READINESS_SELECTION if release else PROTECTED_SELECTION if readiness else RETAINED_EXECUTION))
    pin = read(roles_path)['supplemental_verifier']
    image = Path(pin['path'])
    need(image.is_absolute() and image.resolve() == image and sha(image) == pin['sha256_hex'], 'S08_PROTECTED_CURRENT_AUDITOR')
    _, store, runtime_id, worker_id, runtime, workers, roles = publish_selection(roles_path, context, extra_role=pin)
    _, old_runtime = base.validated_build_selection(store, prior['runtime_build'])
    _, old_workers = base.validated_build_selection(store, prior['worker_build'])
    require_c2r_execution_roles(old_runtime, old_workers, runtime, workers)
    supplemental_build = store.publish_build({'supplemental_verifier': image}, runtime['provenance'])
    _, auditor = base.validated_build_selection(store, supplemental_build)
    supplemental_digest = auditor['roles']['supplemental_verifier']['sha256']
    wallet_digest = runtime['roles']['wallet']['sha256']
    supplemental = dict(path=str(store.object(supplemental_digest)), sha256_hex=supplemental_digest)
    roles.update(wallet=dict(path=str(store.object(wallet_digest)), sha256_hex=wallet_digest), supplemental_verifier=supplemental)
    need(protected_claim_stopped(readiness=readiness,release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup) == context['stopped'], 'S08_PROTECTED_STOPPED_INVENTORY_UNCHANGED')
    selected = dict(schema='cec-swaps-s08-protected-claim-selection-v1', root=str(ROOT), scope=PROTECTED_SCOPE, mode=PROTECTED_MODE, offline_complete=True,
                    **{key: decision[key] for key in joins if key != 'time_owner_decision_sha256'}, time_owner_decision_sha256=sha(ROOT/decision_file),
                    context=context, runtime_build=runtime_id, worker_build=worker_id, supplemental_build=supplemental_build, roles=roles, supplemental_verifier=supplemental)
    if handover_time_startup:
        selected['handover_time_startup_execution'] = True
    if handover_time:
        selected['handover_time_amendment'] = True
    if handover:
        selected.update(handover_successor=True,release_successor=False,release_execution_successor=False,readiness_correction=False)
    if execution:
        selected['release_execution_successor'] = True
    if release:
        selected.update(release_successor=True,readiness_correction=False)
    elif readiness:
        selected['readiness_correction'] = True
    protected_claim_selection(selected, readiness=readiness,release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup)
    persist_c1_record(ROOT/selection_file, selected)


def validate_protected_claim_clock(value, now=None, unix=None, boot=None):
    handover_time_startup = protected_handover_time_startup_selected()
    handover_time = protected_handover_time_selected()
    handover = protected_handover_selected()
    execution = protected_release_execution_selected()
    release = protected_release_selected()
    readiness = protected_readiness_selected()
    selected = protected_claim_selection(check_retained=False, readiness=readiness,release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup)
    joins = PROTECTED_HANDOVER_TIME_STARTUP_JOINS if handover_time_startup else PROTECTED_HANDOVER_TIME_JOINS if handover_time else PROTECTED_HANDOVER_JOINS if handover else PROTECTED_RELEASE_EXECUTION_JOINS if execution else PROTECTED_RELEASE_JOINS if release else PROTECTED_READINESS_JOINS if readiness else PROTECTED_JOINS
    need(value.get('readiness_correction', False) is readiness and value.get('release_successor', False) is release and value.get('release_execution_successor', False) is execution and value.get('handover_successor', False) is handover and value.get('handover_time_amendment', False) is handover_time and value.get('handover_time_startup_execution',False) is handover_time_startup, 'S08_PROTECTED_EXACT_CLOCK_SCOPE')
    return validate_bounded_retained_clock(value, selected, active_protected_selection_file(), 'cec-swaps-s08-protected-claim-clock-v1', joins, now, unix, boot)


def start_protected_claim(selected):
    handover_time_startup = selected.get('handover_time_startup_execution',False)
    handover_time = selected.get('handover_time_amendment', False)
    handover = selected.get('handover_successor', False)
    execution = selected.get('release_execution_successor', False)
    release = selected.get('release_successor', False)
    readiness = selected.get('readiness_correction', False)
    clock_file = active_protected_clock_file()
    need(handover_time_startup is protected_handover_time_startup_selected() and handover_time is protected_handover_time_selected() and handover is protected_handover_selected() and execution is protected_release_execution_selected() and release is protected_release_selected() and readiness is protected_readiness_selected() and not os.path.lexists(ROOT/clock_file)
         and selected == protected_claim_selection(readiness=readiness,release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup)
         and protected_claim_stopped(readiness=readiness,release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup) == selected['context']['stopped'], 'S08_PROTECTED_CLOCK_ONCE_AFTER_OFFLINE_AND_STOPPED')
    joins = PROTECTED_HANDOVER_TIME_STARTUP_JOINS if handover_time_startup else PROTECTED_HANDOVER_TIME_JOINS if handover_time else PROTECTED_HANDOVER_JOINS if handover else PROTECTED_RELEASE_EXECUTION_JOINS if execution else PROTECTED_RELEASE_JOINS if release else PROTECTED_READINESS_JOINS if readiness else PROTECTED_JOINS
    if handover_time:
        forecast = selected['context']['remaining_forecast']
        _,actions=bounded_retained_clock_seconds(selected,'cec-swaps-s08-protected-claim-clock-v1')
        need(forecast['action_seconds']+forecast['service_startup_seconds'] < actions,
             'S08_HANDOVER_TIME_FORECAST_EXCEEDS_PROSPECTIVE_ACTION_BUDGET')
    value = new_bounded_retained_clock(selected, active_protected_selection_file(), 'cec-swaps-s08-protected-claim-clock-v1', joins)
    if handover_time_startup:
        value['handover_time_startup_execution'] = True
    if handover_time:
        value['handover_time_amendment'] = True
    if handover:
        value.update(handover_successor=True,release_successor=False,release_execution_successor=False,readiness_correction=False)
    if execution:
        value['release_execution_successor'] = True
    if release:
        value.update(release_successor=True,readiness_correction=False)
    elif readiness:
        value['readiness_correction'] = True
    validate_protected_claim_clock(value)
    persist_c1_record(ROOT/clock_file, value)
    return value


def require_protected_claim_env(env, profile=False):
    phases = ('protected-claim-continue', 'snapshot', 'command', 'transfer')
    need(env.get('CEC_SWAPS_S08_PROTECTED_CLAIM_SELECTION') == str(ROOT/active_protected_selection_file())
         and env['CEC_SWAPS_S08_PHASE'] in (('validate-profile', *phases) if profile else phases)
         and not any(key.startswith(('CEC_SWAPS_S08_C1_', 'CEC_SWAPS_S08_C2_', 'CEC_SWAPS_S08_C2R_', 'CEC_SWAPS_S08_STARTUP_REISSUE_', 'CEC_SWAPS_S08_UNIT', 'CEC_SWAPS_S08_RETAINED_COMPLETION_')) for key in env),
         'S08_PROTECTED_ONLY_CURRENT_PHASE_AND_CLOCK')
    name = env['CEC_SWAPS_S08_PHASE']
    if name == 'protected-claim-continue':
        need(env.get('CEC_SWAPS_S08_TRADE') == C1_TRADE, 'S08_PROTECTED_EXACT_TRADE')
    if name == 'snapshot':
        need((env.get('CEC_SWAPS_S08_OWNER'), env.get('CEC_SWAPS_S08_LABEL')) in
             (('1','native-payout'), ('1','native-onward-received'), ('0','native-onward-received'), ('2','final-carol')),
             'S08_PROTECTED_EXACT_TAIL_SNAPSHOT')
    if name in ('command', 'transfer'):
        expected_file = 'final-external-bob.json' if name == 'command' else 'native-onward.json'
        path = ROOT/'requests'/expected_file
        need(env.get('CEC_SWAPS_S08_REQUEST') == str(path), 'S08_PROTECTED_EXACT_TAIL_REQUEST_PATH')
        require_protected_tail_request(name, read(path))
    protected_claim_selection(check_retained=False, readiness=protected_readiness_selected(),release=protected_release_selected(),execution=protected_release_execution_selected(),handover=protected_handover_selected(),handover_time=protected_handover_time_selected(),handover_time_startup=protected_handover_time_startup_selected())
    if (ROOT/active_protected_clock_file()).exists():
        need(env.get('CEC_SWAPS_S08_PROTECTED_CLAIM_CLOCK') == str(ROOT/active_protected_clock_file()), 'S08_PROTECTED_EXPLICIT_CURRENT_CLOCK')
        _, action = validate_protected_claim_clock(read(ROOT/active_protected_clock_file()))
        need(int(env['CEC_NAM_PHASE_DEADLINE_NS']) <= action, 'S08_PROTECTED_SUBORDINATE_PHASE')
    else:
        need(profile and env['CEC_SWAPS_S08_PHASE'] == 'validate-profile', 'S08_PROTECTED_START_BEFORE_SERVICES')


def load_protected_claim_query(started_unix_ns, selected):
    handover_time_startup = selected.get('handover_time_startup_execution',False)
    handover_time = selected.get('handover_time_amendment', False)
    handover = selected.get('handover_successor', False)
    execution = selected.get('release_execution_successor', False)
    release = selected.get('release_successor', False)
    readiness = selected.get('readiness_correction', False)
    path = ROOT/(PROTECTED_HANDOVER_TIME_QUERY if handover_time else PROTECTED_HANDOVER_QUERY if handover else PROTECTED_RELEASE_QUERY if release else PROTECTED_READINESS_QUERY if readiness else PROTECTED_QUERY)
    selection_file = PROTECTED_HANDOVER_TIME_STARTUP_SELECTION if handover_time_startup else PROTECTED_HANDOVER_TIME_SELECTION if handover_time else PROTECTED_HANDOVER_SELECTION if handover else PROTECTED_RELEASE_EXECUTION_SELECTION if execution else PROTECTED_RELEASE_SELECTION if release else PROTECTED_READINESS_SELECTION if readiness else PROTECTED_SELECTION
    clock_file = PROTECTED_HANDOVER_TIME_STARTUP_CLOCK if handover_time_startup else PROTECTED_HANDOVER_TIME_CLOCK if handover_time else PROTECTED_HANDOVER_CLOCK if handover else PROTECTED_RELEASE_EXECUTION_CLOCK if execution else PROTECTED_RELEASE_CLOCK if release else PROTECTED_READINESS_CLOCK if readiness else PROTECTED_CLOCK
    need(path.is_file() and not path.is_symlink() and path.stat().st_mtime_ns >= started_unix_ns, 'S08_PROTECTED_FRESH_EXACT_QUERY')
    query = read(path)
    need(query['schema'] == 'cec-swaps-s08-protected-claim-query-v1' and query['status'] == 'PASS'
         and query.get('readiness_correction', False) is readiness and query.get('release_successor', False) is release and query.get('release_execution_successor', False) is execution and query.get('handover_successor', False) is handover and query.get('handover_time_amendment', False) is handover_time and query.get('handover_time_startup_execution',False) is handover_time_startup
         and query['source_bound'] is True and query['signed_stage_verified'] is True
         and query['initial_protection'] is True and query['protected_time_installed'] is True and query['retained_time_installed'] is True
         and query['financial_command_issued'] is False and query['owner_actor_started'] is False
         and query['proof_jobs_started'] == query['network_jobs_started'] == 0
         and query['selection_sha256'] == sha(ROOT/selection_file) and query['supplement_sha256'] == sha(ROOT/clock_file)
         and query['time_owner_decision_sha256'] == selected['time_owner_decision_sha256']
         and query['consumed_grant_digest_hex'] == selected['expected_consumed_grant_digest_hex']
         and query['original_command_id'] == C1_COMMAND and query['native_command_hex'] == C1_NATIVE_COMMAND and query['trade_id_hex'] == C1_TRADE
         and all(query[key] == selected['context']['candidate_identity'][key] for key in PROTECTED_CANDIDATE),
         'S08_PROTECTED_EXACT_ORIGINAL_CANDIDATE_AND_CURRENT_CLOCK')
    if handover_time:
        require_protected_inner_clock(query['completion_authority'],read(ROOT/clock_file),sha(ROOT/clock_file))
    return query


def require_protected_inner_clock(grant,clock,digest):
    bounds=grant['bounds']
    keys=('started_monotonic_ns','action_deadline_monotonic_ns')
    need(grant['boot_id'] == clock['boot_id'] and bytes(grant['supplement']).hex() == digest
         and all(type(grant[key]) is int for key in keys)
         and all(type(bounds[key]) is int for key in ('start_unix','deadline_unix'))
         and clock['started_monotonic_ns'] <= grant['started_monotonic_ns'] < grant['action_deadline_monotonic_ns'] <= clock['action_deadline_monotonic_ns']
         and grant['action_deadline_monotonic_ns']-grant['started_monotonic_ns'] <= 6600*10**9
         and clock['start_unix'] <= bounds['start_unix'] < bounds['deadline_unix'] <= clock['action_deadline_unix']
         and bounds['deadline_unix']-bounds['start_unix'] <= 6600
         and abs((grant['started_monotonic_ns']-clock['started_monotonic_ns'])//10**9-(bounds['start_unix']-clock['start_unix'])) <= 2
         and abs((grant['action_deadline_monotonic_ns']-clock['started_monotonic_ns'])//10**9-(bounds['deadline_unix']-clock['start_unix'])) <= 2,
         'S08_HANDOVER_TIME_TYPED_INNER_GRANT_SUBORDINATE_TO_OUTER_CLOCK')


def require_retained_completion_env(env,profile=False):
    phases=('retained-completion-continue','snapshot','command','transfer')
    need(env.get('CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION')==str(ROOT/RETAINED_COMPLETION_SELECTION)
         and env['CEC_SWAPS_S08_PHASE'] in (('validate-profile',*phases) if profile else phases)
         and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_','CEC_SWAPS_S08_STARTUP_REISSUE_','CEC_SWAPS_S08_UNIT')) for key in env),
         'S08_RETAINED_TIME_ONLY_CURRENT_ENV')
    retained_completion_selection(check_retained=False)
    if (ROOT/RETAINED_COMPLETION_SUPPLEMENT).exists():
        need(env.get('CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT')==str(ROOT/RETAINED_COMPLETION_SUPPLEMENT),'S08_RETAINED_TIME_EXPLICIT_CLOCK')
        _,action=validate_retained_completion_supplement(read(ROOT/RETAINED_COMPLETION_SUPPLEMENT))
        need(int(env['CEC_NAM_PHASE_DEADLINE_NS'])<=action,'S08_RETAINED_TIME_SUBORDINATE_PHASE')
    else:need(profile and env['CEC_SWAPS_S08_PHASE']=='validate-profile','S08_RETAINED_TIME_START_BEFORE_SERVICES')

    if (ROOT/RETAINED_EXECUTION).exists():
        need(env.get('CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION')==str(ROOT/RETAINED_EXECUTION),'S08_RETAINED_EXECUTION_EXPLICIT_SOFTWARE')
        retained_execution_selection(check_retained=False)
    else:need('CEC_SWAPS_S08_RETAINED_COMPLETION_EXECUTION_CORRECTION' not in env,'S08_RETAINED_EXECUTION_UNSELECTED_ENV')

def unit4_postproof_stopped():
    result=unit3_stopped(retry=True);record=read(ROOT/UNIT4_POSTPROOF_STOPPED);pids=set(result['absent_pids'])|set(record['absent_owned_pids'])
    cleanup=read(ROOT/record['cleanup_file']);parent=read(ROOT/UNIT4_COMPLETION_SUPPLEMENT)
    need(record['schema']=='cec-swaps-s08-unit4-completion-allowance-stopped-v1' and record['status']=='PASS'
         and record['retained_files_unchanged'] is True and record['owner_endpoints_absent'] is True
         and record['native_records']==result['native_records'] and record['closed_ports']==result['closed_ports']
         and record['selection_sha256']==sha(ROOT/UNIT4_COMPLETION_SELECTION) and record['supplement_sha256']==sha(ROOT/UNIT4_COMPLETION_SUPPLEMENT)
         and all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==parent['deadline_monotonic_ns'] and sha(ROOT/record['cleanup_file'])==record['cleanup_sha256'],
         'S08_POSTPROOF_ALL_CURRENT_OWNED_PROCESSES_STOPPED')
    result.update(absent_pids=sorted(pids),cleanup_file=record['cleanup_file'],cleanup_sha256=record['cleanup_sha256']);return result


def unit4_postproof_selection(value=None,check_retained=True,prospective=False):
    decision=retained_completion_decision() if prospective else None
    target=RETAINED_COMPLETION_SELECTION if prospective else UNIT4_POSTPROOF_SELECTION
    value=read(ROOT/target) if value is None else value;original=unit4_completion_selection(check_retained=check_retained);context=value['context'];roles=value['roles']
    ignored={'stopped','stopped_state_file','retained_files'}|({'scope','retained_completion'} if prospective else set())
    mutable_roles={'wallet_test','supplemental_verifier'}|({'wallet'} if prospective else set())
    need(value['schema']==('cec-swaps-s08-retained-completion-selection-v1' if prospective else 'cec-swaps-s08-unit4-postproof-execution-selection-v1') and value['root']==str(ROOT)
         and value['mode']==UNIT4_POSTPROOF_MODE and value['offline_complete'] is True
         and value['original_selection_sha256']==sha(ROOT/UNIT4_COMPLETION_SELECTION) and value['prior_supplement_sha256' if prospective else 'supplement_sha256']==sha(ROOT/UNIT4_COMPLETION_SUPPLEMENT)
         and value['financial_owner_decision_sha256']==original['financial_owner_decision_sha256']
         and value['time_owner_decision_sha256']==(sha(ROOT/RETAINED_COMPLETION_DECISION) if prospective else original['time_owner_decision_sha256']) and value['stopped_state_sha256']==sha(ROOT/UNIT4_POSTPROOF_STOPPED)
         and context['root']==str(ROOT) and context['restored_owner']==str(ROOT/'restored/bob')
         and {key:item for key,item in context.items() if key not in ignored}
             =={key:item for key,item in original['context'].items() if key not in ignored}
         and all(context['retained_files'].get(name)==digest for name,digest in original['context']['retained_files'].items())
         and re.fullmatch('[0-9a-f]{64}',value['expected_consumed_grant_digest_hex']) is not None
         and context['remaining_forecast']['action_seconds']==2500 and context['remaining_forecast']['cleanup_seconds']==600
         and set(roles)==(set(original['roles'])|({'wallet'} if prospective else set())) and roles['wallet_test']!=original['roles']['wallet_test']
         and all(roles[name]==original['roles'][name] for name in roles if name not in mutable_roles)
         and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA and roles['supplemental_verifier']==value['supplemental_verifier'],
         'S08_POSTPROOF_EXACT_CURRENT_CLOCK_AND_SOFTWARE')
    if prospective:
        need(value['scope']==context['scope']==RETAINED_COMPLETION_SCOPE and context['retained_completion'] is True
             and value['owner_decision_sha256']==value['time_owner_decision_sha256'] and value['prior_time_owner_decision_sha256']==original['time_owner_decision_sha256']
             and value['expected_consumed_grant_digest_hex']==decision['consumed_grant_digest_hex'] and value['stopped_state_file']==context['stopped_state_file']==UNIT4_POSTPROOF_STOPPED,'S08_RETAINED_TIME_SAME_CONSUMED_ORIGINAL')
    else:validate_unit4_completion_supplement(read(ROOT/UNIT4_COMPLETION_SUPPLEMENT))
    if check_retained:need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items()),'S08_POSTPROOF_RETAINED_SOURCE_CHANGED')
    return value


def publish_unit4_postproof(roles_path,prospective=False):
    decision=retained_completion_decision() if prospective else None
    target=RETAINED_COMPLETION_SELECTION if prospective else UNIT4_POSTPROOF_SELECTION
    need(not os.path.lexists(ROOT/target) and (not prospective or not os.path.lexists(ROOT/RETAINED_COMPLETION_SUPPLEMENT)),'S08_POSTPROOF_SOFTWARE_SELECTION_ONCE')
    original=unit4_completion_selection();stopped=unit4_postproof_stopped();record=read(ROOT/UNIT4_POSTPROOF_STOPPED);actor=read(ROOT/record['actor_file'])
    prefix='core/service-view/root/s08-c2r-original-continue-attempt-4';startup=read(ROOT/(prefix+'-startup.json'))
    need(sha(ROOT/record['actor_file'])==record['actor_sha256'] and actor['outcome']=='stopped' and actor['proof_jobs_started']==1
         and actor['network_jobs_started']==1 and actor['worker_failures']==0 and startup['runtime_start_returned'] is True
         and startup['original_command_id']==C1_COMMAND and startup['native_command_hex']==C1_NATIVE_COMMAND
         and read(ROOT/(prefix+'-continue.json'))['status']=='accepted','S08_POSTPROOF_ACTUAL_PROOF_PASS_NOT_ZERO_WORKER_HISTORY')
    files=dict(original['context']['retained_files'])
    for name in (UNIT4_COMPLETION_SELECTION,UNIT4_COMPLETION_SUPPLEMENT,UNIT4_POSTPROOF_STOPPED,record['actor_file'],stopped['cleanup_file'],
                 prefix+'-startup.json',prefix+'-continue.json','core/service-view/root/unit4-proof-recovery-grant.json',
                 'captures/s08-unit4-recovery-continue/stderr','captures/s08-unit4-recovery-continue/stdout',
                 'captures/s08-unit4-recovery-continue/wait.json','captures/s08-unit4-recovery-continue/process.json'):
        files[name]=sha(ROOT/name)
    if prospective:
        files.update({name:sha(ROOT/name) for name in (RETAINED_COMPLETION_DECISION,decision['headroom_refusal_file'])})
    context=dict(original['context']);context.update(stopped=stopped,stopped_state_file=UNIT4_POSTPROOF_STOPPED,retained_files=files)
    if prospective:context.update(scope=RETAINED_COMPLETION_SCOPE,retained_completion=True)
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path']);need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],'S08_POSTPROOF_CURRENT_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build']);_,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance']);_,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(unit4_postproof_stopped()==stopped,'S08_POSTPROOF_STOP_UNCHANGED')
    value=dict(schema='cec-swaps-s08-unit4-postproof-execution-selection-v1',root=str(ROOT),mode=UNIT4_POSTPROOF_MODE,offline_complete=True,
        original_selection_sha256=sha(ROOT/UNIT4_COMPLETION_SELECTION),supplement_sha256=sha(ROOT/UNIT4_COMPLETION_SUPPLEMENT),stopped_state_sha256=sha(ROOT/UNIT4_POSTPROOF_STOPPED),
        financial_owner_decision_sha256=original['financial_owner_decision_sha256'],time_owner_decision_sha256=original['time_owner_decision_sha256'],
        expected_consumed_grant_digest_hex=startup['grant_digest_hex'],context=context,runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    if prospective:
        wallet_digest=runtime['roles']['wallet']['sha256'];roles['wallet']=dict(path=str(store.object(wallet_digest)),sha256_hex=wallet_digest)
        value.pop('supplement_sha256');value.update(schema='cec-swaps-s08-retained-completion-selection-v1',scope=RETAINED_COMPLETION_SCOPE,
            prior_supplement_sha256=sha(ROOT/UNIT4_COMPLETION_SUPPLEMENT),prior_time_owner_decision_sha256=original['time_owner_decision_sha256'],
            owner_decision_sha256=sha(ROOT/RETAINED_COMPLETION_DECISION),time_owner_decision_sha256=sha(ROOT/RETAINED_COMPLETION_DECISION),stopped_state_file=UNIT4_POSTPROOF_STOPPED)
    unit4_postproof_selection(value,prospective=prospective);persist_c1_record(ROOT/target,value)


def load_retained_completion_preflight(started_unix_ns,selected):
    paths=[path for path in ROOT.glob('retained-completion-preflight*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(paths,'S08_POSTPROOF_FRESH_RETAINED_QUERY_REQUIRED');path=max(paths,key=lambda path:path.stat().st_mtime_ns);report=read(path)
    need(report['schema']=='cec-swaps-s08-retained-completion-preflight-v1' and report['status']=='PASS' and report['source_bound'] is True
         and report['selection_sha256']==sha(ROOT/retained_selection_file()) and report['original_selection_sha256']==selected['original_selection_sha256']
         and report['supplement_sha256']==(sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT) if (ROOT/RETAINED_COMPLETION_SELECTION).exists() else selected['supplement_sha256']) and report['financial_owner_decision_sha256']==selected['financial_owner_decision_sha256']
         and report['time_owner_decision_sha256']==selected['time_owner_decision_sha256'] and report['consumed_grant_digest_hex']==selected['expected_consumed_grant_digest_hex']
         and report['normal_owner_stop'] is True and report['financial_command_issued'] is False and report['owner_actor_started'] is False
         and report['proof_jobs_started']==report['network_jobs_started']==0
         and report['original_command_id']==C1_COMMAND and report['native_command_hex']==C1_NATIVE_COMMAND and report['trade_id_hex']==C1_TRADE
         and report['outbox_present'] is True and report['intent_is_proved'] is True and report['candidate_identity_verified'] is True
         and report['signed_stage_verified'] is True and report['initial_protection'] is False
         and report['escrow_winner_hex'] is None and report['original_fee_spent_by_hex'] is None
         and all(isinstance(report[key],str) and re.fullmatch('[0-9a-f]{64}',report[key]) and report[key]!='00'*32 for key in ('transaction_id_hex','candidate_sha256','proof_sha256')),
         'S08_POSTPROOF_ONLY_THE_ACTUAL_RETAINED_SIGNED_CANDIDATE')
    name=report['query_file'];need(Path(name).name==name and re.fullmatch(r'retained-candidate-reconciliation[a-z0-9.-]*\.json',name)
        and sha(ROOT/name)==report['query_sha256'],'S08_POSTPROOF_EXACT_SAVED_QUERY_RECEIPT')
    report['_retained_report_sha256']=sha(path);return report


def checked_startup_reissue_decision(root,query_report):
    value=read(root/STARTUP_REISSUE_DECISION)
    need(value['schema']=='cec-swaps-s08-c2r-startup-reissue-owner-decision-v1'
         and value['explicit_owner_approval'] is True and value['scope']=='S08-C2R-STARTUP-REISSUE'
         and value['budget_seconds']==7200 and value['action_seconds']==6600 and value['cleanup_reserve_seconds']==600
         and isinstance(value['user_authorization_quote'],str) and value['user_authorization_quote'].strip()
         and value['predecessor_supplement_sha256']==sha(root/C2R_SUPPLEMENT)
         and value['predecessor_consumption_sha256']==query_report['consumed_record_sha256']
         and query_report['consumed_record'] is not None
         and isinstance(query_report['consumed_record_sha256'],str) and len(query_report['consumed_record_sha256'])==64
         and query_report['consumed_record_sha256']!='00'*32 and all(c in '0123456789abcdef' for c in query_report['consumed_record_sha256']),
         'S08_STARTUP_REISSUE_NEW_EXPLICIT_OWNER_DECISION_REQUIRED')
    return value


def startup_reissue_prospective_bindings(root,query_path):
    report=read(query_path);decision=checked_startup_reissue_decision(root,report)
    need(report['schema']=='cec-swaps-s08-c2r-consumption-reconciliation-v1' and report['source_bound'] is True
         and report['normal_owner_stop'] is True and report['owner_actor_started'] is False
         and report['financial_command_issued'] is False and report['proof_jobs_started']==report['network_jobs_started']==0
         and report['original_command_id']==C1_COMMAND and report['native_command_hex']==C1_NATIVE_COMMAND
         and report['trade_id_hex']==C1_TRADE and isinstance(report['consumed_grant_digest_hex'],str)
         and len(report['consumed_grant_digest_hex'])==64 and report['consumed_grant_digest_hex']!='00'*32
         and all(c in '0123456789abcdef' for c in report['consumed_grant_digest_hex']),
         'S08_STARTUP_REISSUE_CHECKED_PREDECESSOR_QUERY')
    return dict(previous_selection_sha256=sha(root/C2R_SELECTION),previous_execution_sha256=sha(root/C2R_EXECUTION),
        previous_supplement_sha256=sha(root/C2R_SUPPLEMENT),owner_decision_sha256=sha(root/STARTUP_REISSUE_DECISION),
        predecessor_consumption_sha256=decision['predecessor_consumption_sha256'],predecessor_grant_digest_hex=report['consumed_grant_digest_hex'],
        query_report_sha256=sha(query_path))


# One explicitly approved child of an already consumed startup recovery record.
# Nothing is selected or started merely because the predecessor was consumed.
def startup_reissue_context():
    decision=read(ROOT/STARTUP_REISSUE_DECISION)
    candidates=[]
    for path in ROOT.glob('c2r-consumption-reconciliation*.json'):
        report=read(path)
        if report.get('consumed_record_sha256')==decision.get('predecessor_consumption_sha256'):candidates.append(path)
    need(candidates,'S08_STARTUP_REISSUE_MATCHING_PREDECESSOR_QUERY_REQUIRED')
    query_path=max(candidates,key=lambda path:path.stat().st_mtime_ns)
    bindings=startup_reissue_prospective_bindings(ROOT,query_path);report=read(query_path)
    need(not os.path.lexists(ROOT/STARTUP_REISSUE_SUPPLEMENT)
         and report['proof_dispatched'] is True and report['original_outbox_tx_hex'] is None
         and report['transaction_id_hex'] is None and report['escrow_winner_hex'] is None
         and report['original_fee_spent_by_hex'] is None and report['original_fee_lock_valid'] is True
         and report['accepted_root_and_input_witnesses_valid'] is True and report['unsigned_preparation_checked'] is True,
         'S08_STARTUP_REISSUE_EXACT_UNUSED_FINANCIAL_PREDECESSOR')
    context=dict(read(ROOT/C2R_SELECTION)['context'])
    files=set(context['retained_files'])
    files.update(str(path.relative_to(ROOT)) for pattern in ('s08-c2r-*.json','c2r-*.json') for path in ROOT.glob(pattern) if path.is_file())
    files.update((C2R_SELECTION,C2R_EXECUTION,C2R_SUPPLEMENT,C2R_QUERY_SELECTION,STARTUP_REISSUE_DECISION,query_path.name))
    context.update(startup_reissue=True,predecessor_query_file=query_path.name,
        predecessor_consumption_sha256=bindings['predecessor_consumption_sha256'],query_report_sha256=bindings['query_report_sha256'],
        owner_decision_sha256=bindings['owner_decision_sha256'],predecessor_grant_digest_hex=report['consumed_grant_digest_hex'],
        stopped=startup_reissue_stopped(),retained_files={name:sha(ROOT/name) for name in sorted(files)})
    need(context['remaining_forecast']['action_seconds']==2500 and context['remaining_forecast']['cleanup_seconds']==600,
         'S08_STARTUP_REISSUE_UNCHANGED_COMPLETE_TAIL_FORECAST')
    return context,bindings


def startup_reissue_stopped(retry=False):
    # This also verifies all predecessor native records, process identities,
    # original listeners and sockets. No ancestor clock is interpreted here.
    result=c2r_stopped(ROOT,initial=False)
    children=set(result['absent_pids']);future=[]
    for path in ROOT.glob('cleanup-*.json'):
        value=read(path)
        if value.get('scope')=='S08-C2R-STARTUP-REISSUE':
            future.append((value['cleanup_finished_monotonic_ns'],path,value))
            children.update(row['pid'] for row in value['owned_children'])
    need(all(historical_owned_process_absent(pid) for pid in children),'S08_STARTUP_REISSUE_CURRENT_CHILDREN_STOPPED')
    if retry:
        need(future,'S08_STARTUP_REISSUE_RETRY_NORMAL_STOP_REQUIRED')
        _,path,value=max(future,key=lambda row:row[0])
        need(value['native_stop_complete'] is True and value['success'] is False and value['cleanup_overrun_seconds']==0
             and value['original_parent_deadline_ns']==read(ROOT/STARTUP_REISSUE_SUPPLEMENT)['deadline_monotonic_ns'],
             'S08_STARTUP_REISSUE_RETRY_SAME_PARENT')
        result.update(cleanup_file=path.name,cleanup_sha256=sha(path))
    result['absent_pids']=sorted(children)
    return result


def startup_reissue_selection():
    value=read(ROOT/STARTUP_REISSUE_SELECTION);context=value['context'];name=context['predecessor_query_file']
    need(value['schema']=='cec-swaps-s08-c2r-startup-reissue-selection-v1' and value['root']==str(ROOT)
         and context['root']==str(ROOT) and context['restored_owner']==str(ROOT/'restored/bob')
         and Path(name).name==name and name.startswith('c2r-consumption-reconciliation') and name.endswith('.json'),
         'S08_STARTUP_REISSUE_EXACT_SELECTION')
    bindings=startup_reissue_prospective_bindings(ROOT,ROOT/name)
    need(all(value[key]==expected for key,expected in bindings.items())
         and all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items())
         and c1_epoch_identity(ROOT/C1_EPOCH)==context['epoch_identity_sha256'],
         'S08_STARTUP_REISSUE_IMMUTABLE_DECISION_AND_LINEAGE')
    return value


def publish_startup_reissue_selection(roles_path):
    need(not os.path.lexists(ROOT/STARTUP_REISSUE_SELECTION),'S08_STARTUP_REISSUE_SELECTION_ONCE')
    # Decision and stopped ownership are checked before any publication. There
    # is no inferred permission, inherited timer, or automatic child issuance.
    context,bindings=startup_reissue_context()
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],
         'S08_STARTUP_REISSUE_CURRENT_AUDITOR_PIN')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    previous=read(ROOT/C2R_EXECUTION)
    _,old_runtime=base.validated_build_selection(store,previous['runtime_build'])
    _,old_workers=base.validated_build_selection(store,previous['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest)
    roles['supplemental_verifier']=supplemental
    need(startup_reissue_context()==(context,bindings),'S08_STARTUP_REISSUE_OFFLINE_STATE_UNCHANGED')
    persist_c1_record(ROOT/STARTUP_REISSUE_SELECTION,dict(schema='cec-swaps-s08-c2r-startup-reissue-selection-v1',root=str(ROOT),
        context=context,**bindings,runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,
        roles=roles,supplemental_verifier=supplemental,offline_complete=True))


def validate_startup_reissue_supplement(value,root=None,now=None,unix=None,boot=None):
    root=ROOT if root is None else root
    now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    selected=read(root/STARTUP_REISSUE_SELECTION)
    name=selected['context']['predecessor_query_file']
    need(Path(name).name==name and name.startswith('c2r-consumption-reconciliation') and name.endswith('.json'),
         'S08_STARTUP_REISSUE_SAFE_PREDECESSOR_QUERY')
    report=read(root/name);checked_startup_reissue_decision(root,report)
    fields=('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix')
    need(value['schema']=='cec-swaps-s08-c2r-startup-reissue-local-supplement-v1' and value['root']==str(root)
         and value['restored_owner']==str(root/'restored/bob') and value['boot_id']==boot and all(type(value[key]) is int for key in fields)
         and value['budget_seconds']==7200 and value['cleanup_reserve_seconds']==600
         and value['deadline_monotonic_ns']==value['started_monotonic_ns']+7200*10**9
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9
         and value['deadline_unix']==value['start_unix']+7200 and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2,'S08_STARTUP_REISSUE_FINITE_NEW_BOOT_CLOCK')
    lineage=startup_reissue_prospective_bindings(root,root/selected['context']['predecessor_query_file'])
    need(value['selection_sha256']==sha(root/STARTUP_REISSUE_SELECTION) and all(value[key]==expected for key,expected in lineage.items())
         and value['expected']==selected['context']['expected'] and value['original_parent_sha256']==sha(root/'controller-parent.json')
         and value['captured_policy_sha256']==sha(root/'recovery-inputs/monitor-policy.json')
         and value['original_ticks']==3 and value['effective_ticks']==4 and value['max_ticks']==64
         and value['maximum_height']==4096 and value['monitor_max_height']==4095,'S08_STARTUP_REISSUE_EXACT_NEW_DECISION_CLOCK_LINEAGE')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_startup_reissue(selected):
    need(not os.path.lexists(ROOT/STARTUP_REISSUE_SUPPLEMENT) and selected==startup_reissue_selection(),
         'S08_STARTUP_REISSUE_NEW_ALLOWANCE_ONE_USE')
    need(selected['offline_complete'] is True and startup_reissue_stopped()==selected['context']['stopped'],
         'S08_STARTUP_REISSUE_OFFLINE_AND_CURRENT_STOPPED')
    started=time.monotonic_ns();unix=int(time.time())
    lineage=startup_reissue_prospective_bindings(ROOT,ROOT/selected['context']['predecessor_query_file'])
    value=dict(schema='cec-swaps-s08-c2r-startup-reissue-local-supplement-v1',root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),
        **lineage,selection_sha256=sha(ROOT/STARTUP_REISSUE_SELECTION),boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        started_monotonic_ns=started,start_unix=unix,deadline_monotonic_ns=started+7200*10**9,action_deadline_monotonic_ns=started+6600*10**9,
        deadline_unix=unix+7200,action_deadline_unix=unix+6600,budget_seconds=7200,cleanup_reserve_seconds=600,
        original_parent_sha256=sha(ROOT/'controller-parent.json'),captured_policy_sha256=sha(ROOT/'recovery-inputs/monitor-policy.json'),
        expected=selected['context']['expected'],original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095,
        current_stopped_verification=selected['context']['stopped'])
    validate_startup_reissue_supplement(value);persist_c1_record(ROOT/STARTUP_REISSUE_SUPPLEMENT,value);return value


def retry_startup_reissue(selected):
    need(selected==startup_reissue_selection(),'S08_STARTUP_REISSUE_RETRY_SAME_SELECTION')
    value=read(ROOT/STARTUP_REISSUE_SUPPLEMENT);validate_startup_reissue_supplement(value)
    stopped=startup_reissue_stopped(retry=True);path=ROOT/('s08-startup-reissue-retry-'+stopped['cleanup_sha256']+'.json')
    need(not os.path.lexists(path),'S08_STARTUP_REISSUE_RETRY_STOP_ALREADY_CONSUMED')
    if startup_reissue_execution_path() is not None:startup_reissue_execution_selection()
    persist_c1_record(path,dict(schema='cec-swaps-s08-c2r-startup-reissue-retry-v1',selection_sha256=sha(ROOT/STARTUP_REISSUE_SELECTION),
        execution_correction_sha256=sha(startup_reissue_execution_path()) if startup_reissue_execution_path() is not None else None,
        supplement_sha256=sha(ROOT/STARTUP_REISSUE_SUPPLEMENT),stopped=stopped,
        **{key:value[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns')}))
    return value


def checked_startup_reissue_authorization(report,parent,selected):
    context=selected['context']
    checked_c2r_authorization(report,parent,selected,supplement_file=STARTUP_REISSUE_SUPPLEMENT,
        report_schema='cec-swaps-s08-c2r-startup-reissue-preflight-v1')
    need(report['predecessor_consumption_sha256']==context['predecessor_consumption_sha256']
         and report['query_report_sha256']==context['query_report_sha256'] and report['owner_decision_sha256']==context['owner_decision_sha256']
         and report['predecessor_grant_digest_hex']==context['predecessor_grant_digest_hex']
         and report['proof_recovery_consumed'] is False,'S08_STARTUP_REISSUE_EXACT_ONE_UNUSED_CHILD')
    return report['monitor']['public_preimage_eligibility']


def load_startup_reissue_preflight(started_unix_ns,selected):
    paths=[path for path in ROOT.glob('startup-reissue-preflight*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(paths,'S08_STARTUP_REISSUE_FRESH_CHECKED_PREFLIGHT_REQUIRED')
    path=max(paths,key=lambda value:value.stat().st_mtime_ns);report=read(path)
    checked_startup_reissue_authorization(report,read(ROOT/STARTUP_REISSUE_SUPPLEMENT),selected)
    report['_retained_report_sha256']=sha(path);return report


C2R_EXECUTION='s08-c2r-execution-correction.json'


def c2r_execution_context():
    c2r_selection();validate_c2r_supplement(read(ROOT/C2R_SUPPLEMENT))
    stopped=c2r_stopped(ROOT,initial=False)
    failure=ROOT/'captures/s08-c2r-recovery-continue'
    need(b'NAM_OWNER_ACTOR stage=START class=PNDR_OWNER_WALLET_OPEN' in (failure/'stderr').read_bytes()
         and read(failure/'wait.json')==dict(actual_exit=101,native_ready_handoff=True,timed_out=False),
         'S08_C2R_EXECUTION_EXACT_WALLET_OPEN_FAILURE')
    preflight=read(ROOT/'c2r-recovery-preflight.json');actor=read(ROOT/'c2r-failed-actor.json')
    need(preflight['status']=='PASS' and preflight['normal_owner_stop'] is True and preflight['financial_command_issued'] is False
         and preflight['proof_recovery_consumed'] is False and actor['outcome']=='stopped'
         and actor['proof_jobs_started']==actor['network_jobs_started']==0,'S08_C2R_EXECUTION_UNUSED_RECOVERY_PREFLIGHT')
    need(sha(ROOT/'c2r-proof-recovery-grant.json')==sha(ROOT/'core/service-view/root/c2r-proof-recovery-grant.json'),
         'S08_C2R_EXECUTION_ACTUAL_UNUSED_GRANT_MATCH')
    files=['captures/s08-c2r-recovery-continue/stderr','captures/s08-c2r-recovery-continue/wait.json',
        'c2r-recovery-preflight.json','c2r-failed-actor.json','c2r-proof-recovery-grant.json','core/service-view/root/c2r-proof-recovery-grant.json',stopped['cleanup_file']]
    return dict(reason='catch up genuine history before taking the fresh original recovery binding; preserve unused prior grant',
        retained_files={name:sha(ROOT/name) for name in files},stopped=stopped)


def require_c2r_execution_roles(prior_runtime,prior_workers,runtime,workers):
    need(set(runtime['roles'])==set(prior_runtime['roles'])==RUNTIME
         and {name for name in RUNTIME if runtime['roles'][name]!=prior_runtime['roles'][name]}<={'wallet'}
         and set(workers['roles'])==set(prior_workers['roles'])==WORKERS
         and {name for name in WORKERS if workers['roles'][name]!=prior_workers['roles'][name]}=={'wallet_test'}
         and workers['roles']['verifier']['sha256']==C1_PRIMARY_SHA,'S08_C2R_EXECUTION_ONLY_CURRENT_WALLET_SDK_AND_AUDITOR')


def validate_c2r_execution(value):
    need(value['schema']=='cec-swaps-s08-c2r-execution-correction-v1' and value['root']==str(ROOT)
         and value['original_selection_sha256']==sha(ROOT/C2R_SELECTION)
         and value['supplement_sha256']==sha(ROOT/C2R_SUPPLEMENT),'S08_C2R_EXECUTION_ORIGINAL_SELECTION_AND_CLOCK')
    validate_c2r_supplement(read(ROOT/C2R_SUPPLEMENT));original=read(ROOT/C2R_SELECTION);roles=value['roles']
    changed={name for name in roles if roles[name]!=original['roles'].get(name)}
    need(set(roles)==set(original['roles']) and 'wallet_test' in changed and changed<={'wallet_test','supplemental_verifier'}
         and roles['verifier']==original['roles']['verifier'] and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and roles['supplemental_verifier']==value['supplemental_verifier'],'S08_C2R_EXECUTION_EXACT_ROLE_SCOPE')
    return value


def c2r_execution_selection():
    value=validate_c2r_execution(read(ROOT/C2R_EXECUTION))
    need(all(sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),
         'S08_C2R_EXECUTION_PRIOR_FAILURE_OR_UNUSED_GRANT_CHANGED')
    return value


def publish_c2r_execution_correction(roles_path):
    need(not os.path.lexists(ROOT/C2R_EXECUTION),'S08_C2R_EXECUTION_CORRECTION_ONCE')
    context=c2r_execution_context();original=c2r_selection()
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex'],
         'S08_C2R_EXECUTION_CURRENT_SUPPLEMENTAL_PIN')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build'])
    _,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_c2r_execution_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest)
    roles['supplemental_verifier']=supplemental
    need(c2r_execution_context()==context,'S08_C2R_EXECUTION_STATE_UNCHANGED_DURING_PREPARATION')
    value=dict(schema='cec-swaps-s08-c2r-execution-correction-v1',root=str(ROOT),
        original_selection_sha256=sha(ROOT/C2R_SELECTION),supplement_sha256=sha(ROOT/C2R_SUPPLEMENT),context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    validate_c2r_execution(value);persist_c1_record(ROOT/C2R_EXECUTION,value)


def c2r_stopped(root,initial=True):
    final=read(root/C2R_FINAL_STATE)
    if initial:
        cleanup_path=root/final['stopped']['cleanup_file']
        need(sha(cleanup_path)==final['stopped']['cleanup_sha256'],'S08_C2R_FINAL_C2_CLEANUP_BINDING')
    else:
        candidates=[(read(path).get('cleanup_finished_monotonic_ns',0),path,read(path)) for path in root.glob('cleanup-*.json')]
        candidates=[row for row in candidates if row[2].get('scope')=='S08-C2R']
        need(candidates,'S08_C2R_RETRY_NORMAL_STOP_REQUIRED')
        _,cleanup_path,_=max(candidates,key=lambda row:row[0])
    cleanup=read(cleanup_path);rows=read(root/'native/processes.json')['processes']
    baseline=final['stopped']['native_records']
    need(baseline==152 and (len(rows)==baseline if initial else len(rows)>=baseline)
         and all(row.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for row in rows[:baseline])
         and all(row.get('terminal') in ('STOPPED_PIDFD_EXIT_OBSERVED','NOT_RUNNING_EXIT_UNOBSERVED') for row in rows[baseline:])
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and cleanup['success'] is False,'S08_C2R_ACTUAL_STOPPED_INVENTORY')
    if not initial:
        need(cleanup['original_parent_deadline_ns']==read(root/C2R_SUPPLEMENT)['deadline_monotonic_ns'],'S08_C2R_RETRY_SAME_CLOCK')
    pids=set(final['all_recorded_owned_pids_absent'])|{row['pid'] for row in rows}|{row['pid'] for row in cleanup['owned_children']}
    for path in root.glob('cleanup-*.json'):
        record=read(path)
        if record.get('scope')=='S08-C2R':pids.update(row['pid'] for row in record['owned_children'])
    need(all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and all(not os.path.lexists(root/'core/service-view/root'/name) for name in ('owner-1.sock','owner-1.sock.control')),
         'S08_C2R_CURRENT_PROCESS_SOCKET_OWNERSHIP')
    ports=final['stopped']['closed_ports']
    for port in ports:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
            probe.settimeout(.25);need(probe.connect_ex(('127.0.0.1',port))==111,'S08_C2R_OWNED_LISTENER_NOT_STOPPED')
    return dict(native_records=len(rows),absent_pids=sorted(pids),closed_ports=ports,cleanup_file=cleanup_path.name,
        cleanup_sha256=sha(cleanup_path),process_records_sha256=sha(root/'native/processes.json'))


def c2r_context(root):
    need(root==ROOT and not os.path.lexists(root/C2R_SUPPLEMENT),'S08_C2R_NOT_STARTED')
    previous=read(root/C2_SELECTION);final=read(root/C2R_FINAL_STATE);query=read(root/C2R_FINAL_QUERY)
    state=query['original_status'];monitor=state['monitor'];decision=read(root/C2R_OWNER_DECISION)
    need(final['schema']=='cec-swaps-s08-c2-stopped-state-v1' and final['normal_owner_stop'] is True
         and sha(root/C2R_FINAL_QUERY)==final['original_query_sha256'] and query['normal_owner_stop'] is True
         and query['financial_command_issued'] is False and state['proof_dispatched'] is True
         and state['transaction_id_hex'] is None and monitor['original_outbox_tx_hex'] is None and monitor['escrow_winner_hex'] is None
         and monitor['command_id']==C1_COMMAND and monitor['native_command_hex']==C1_NATIVE_COMMAND
         and monitor['ticks']==4 and monitor['original_ticks']==3 and monitor['original_request_exists'] is True
         and monitor['original_workflow_exists'] is True and final['proof_workers_started']==final['network_workers_started']==0,
         'S08_C2R_EXACT_MARKED_ORIGINAL_NO_WORKER_STATE')
    need(decision['schema']=='cec-swaps-s08-c2r-owner-decision-v1','S08_C2R_SEPARATE_OWNER_AUTHORIZATION')
    replay=read(root/'c2-stopped-signed-replay-full.json')
    need(replay['status']=='VERIFIED_SIGNED_FULL_REPLAY' and replay['height']==574
         and replay['signed_state_checkpoint']['signed_follow_on_height']==575
         and len(replay['applied_transactions'])==len(replay['monetary_records'])==1
         and replay['monetary_records'][0]['transaction']==previous['context']['native_funding']['transaction_id_hex']
         and replay['monetary_records'][0]['fee']==1,'S08_C2R_H574_H575_FUND_ONLY_CUT')
    files=set(previous['context']['retained_files'])
    files.update(str(path.relative_to(root)) for pattern in ('s08-c2-*.json','c2-*.json') for path in root.glob(pattern) if path.is_file())
    files.update((C2R_OWNER_DECISION,C2R_FINAL_STATE,C2R_FINAL_QUERY,'c2-stopped-signed-replay-full.json',final['stopped']['cleanup_file'],
        C2_SELECTION,C2_EXECUTION,C2_SUPPLEMENT,'runtime.json','native/manifest.json','artifact-bindings.json'))
    failed_actor='core/service-view/root/s08-c2-original-continue-actor.json'
    failed=read(root/failed_actor)
    need(failed['outcome']=='stopped' and failed['proof_jobs_started']==failed['network_jobs_started']==0,
         'S08_C2R_ACTUAL_FAILED_ACTOR_ZERO_WORKERS')
    files.update((failed_actor,'captures/s08-completion-continue/stderr','captures/s08-completion-continue/stdout'))
    need(sha(root/'c2r-failed-actor.json')==sha(root/failed_actor),'S08_C2R_DECLARED_FAILED_ACTOR_IDENTITY')
    files.add('c2r-failed-actor.json')
    forecast=dict(previous['context']['remaining_forecast'])
    need(forecast['action_seconds']==2500 and forecast['cleanup_seconds']==600,'S08_C2R_RETAINED_COMPLETE_TAIL_FORECAST')
    return dict(schema='cec-swaps-s08-c2r-context-v1',root=str(root),restored_owner=str(root/'restored/bob'),
        retained_files={name:sha(root/name) for name in sorted(files)},stopped=c2r_stopped(root),
        expected=previous['context']['expected'],native_funding=previous['context']['native_funding'],remaining_forecast=forecast,
        owner_decision_sha256=sha(root/C2R_OWNER_DECISION),final_query_sha256=sha(root/C2R_FINAL_QUERY),
        epoch_identity_sha256=c1_epoch_identity(root/C1_EPOCH),original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095,
        request_digest_hex=monitor['request_digest_hex'],intent_digest_hex=monitor['intent_digest_hex'],
        public_fact_digest_hex=monitor['public_preimage_eligibility']['fact_digest_hex'],
        signed_first_reveal_before_unix=monitor['first_reveal_before_unix'],
        fresh_checks_required=['exact marked original and zero-worker recovery basis','owner one-use proof recovery capability',
            'original request/input/fee reservations','saved policies and service credit','public fact and C/N','current epoch/native height'])


def c2r_selection():
    value=read(ROOT/C2R_SELECTION);context=value['context']
    need(value['schema']=='cec-swaps-s08-c2r-selection-v1' and context['root']==str(ROOT)
         and context['restored_owner']==str(ROOT/'restored/bob') and context['stopped']['native_records']==152
         and context['original_ticks']==3 and context['effective_ticks']==4 and context['max_ticks']==64
         and context['maximum_height']==4096 and context['monitor_max_height']==4095
         and value['previous_selection_sha256']==sha(ROOT/C2_SELECTION) and value['previous_execution_sha256']==sha(ROOT/C2_EXECUTION)
         and value['previous_supplement_sha256']==sha(ROOT/C2_SUPPLEMENT)
         and value['owner_decision_sha256']==sha(ROOT/C2R_OWNER_DECISION)
         and c1_epoch_identity(ROOT/C1_EPOCH)==context['epoch_identity_sha256'],'S08_C2R_EXACT_LINEAGE_AND_EPOCH')
    need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items()),'S08_C2R_IMMUTABLE_PRIOR_HISTORY_CHANGED')
    return value


def publish_c2r_selection(roles_path):
    need(not os.path.lexists(ROOT/C2R_SELECTION),'S08_C2R_OFFLINE_SELECTION_ONCE')
    context=c2r_context(ROOT);previous=read(ROOT/C2_EXECUTION)
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex']
         and pin['sha256_hex']!=previous['supplemental_verifier']['sha256_hex'],'S08_C2R_CURRENT_SUPPLEMENTAL_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,previous['runtime_build'])
    _,old_workers=base.validated_build_selection(store,previous['worker_build'])
    require_c1_authority_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest)
    roles['supplemental_verifier']=supplemental
    need(c2r_context(ROOT)==context,'S08_C2R_RETAINED_STATE_UNCHANGED_DURING_SELECTION')
    persist_c1_record(ROOT/C2R_SELECTION,dict(schema='cec-swaps-s08-c2r-selection-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental,
        previous_selection_sha256=sha(ROOT/C2_SELECTION),previous_execution_sha256=sha(ROOT/C2_EXECUTION),
        previous_supplement_sha256=sha(ROOT/C2_SUPPLEMENT),owner_decision_sha256=sha(ROOT/C2R_OWNER_DECISION),offline_complete=True))


def validate_c2r_supplement(value,root=None,now=None,unix=None,boot=None):
    root=ROOT if root is None else root
    now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    fields=('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix')
    need(value['schema']=='cec-swaps-s08-c2r-local-supplement-v1' and value['root']==str(root)
         and value['restored_owner']==str(root/'restored/bob') and value['boot_id']==boot and all(type(value[key]) is int for key in fields)
         and value['budget_seconds']==7200 and value['cleanup_reserve_seconds']==600
         and value['deadline_monotonic_ns']==value['started_monotonic_ns']+7200*10**9
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9
         and value['deadline_unix']==value['start_unix']+7200 and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns'] and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2,'S08_C2R_FINITE_BOOT_CLOCK_BOUND')
    need(value['selection_sha256']==sha(root/C2R_SELECTION)
         and value['previous_selection_sha256']==sha(root/C2_SELECTION) and value['previous_execution_sha256']==sha(root/C2_EXECUTION)
         and value['previous_supplement_sha256']==sha(root/C2_SUPPLEMENT) and value['owner_decision_sha256']==sha(root/C2R_OWNER_DECISION)
         and value['original_parent_sha256']==sha(root/'controller-parent.json')
         and value['captured_policy_sha256']==sha(root/'recovery-inputs/monitor-policy.json')
         and value['expected']==read(root/C2R_SELECTION)['context']['expected']
         and value['original_ticks']==3 and value['effective_ticks']==4 and value['max_ticks']==64
         and value['maximum_height']==4096 and value['monitor_max_height']==4095,'S08_C2R_BOUND_PRIOR_HISTORY')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_c2r(selected):
    need(not os.path.lexists(ROOT/C2R_SUPPLEMENT) and selected==c2r_selection(),'S08_C2R_ALLOWANCE_ONE_USE')
    need(selected['offline_complete'] is True and c2r_stopped(ROOT)==selected['context']['stopped'],'S08_C2R_CURRENT_STOPPED_STATE')
    started=time.monotonic_ns();unix=int(time.time())
    value=dict(schema='cec-swaps-s08-c2r-local-supplement-v1',root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=started,start_unix=unix,
        deadline_monotonic_ns=started+7200*10**9,action_deadline_monotonic_ns=started+6600*10**9,
        deadline_unix=unix+7200,action_deadline_unix=unix+6600,budget_seconds=7200,cleanup_reserve_seconds=600,
        selection_sha256=sha(ROOT/C2R_SELECTION),previous_selection_sha256=sha(ROOT/C2_SELECTION),previous_execution_sha256=sha(ROOT/C2_EXECUTION),
        previous_supplement_sha256=sha(ROOT/C2_SUPPLEMENT),owner_decision_sha256=sha(ROOT/C2R_OWNER_DECISION),
        original_parent_sha256=sha(ROOT/'controller-parent.json'),captured_policy_sha256=sha(ROOT/'recovery-inputs/monitor-policy.json'),
        expected=selected['context']['expected'],original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095,
        current_stopped_verification=selected['context']['stopped'])
    validate_c2r_supplement(value);persist_c1_record(ROOT/C2R_SUPPLEMENT,value);return value


def retry_c2r(selected):
    need(selected==c2r_selection(),'S08_C2R_RETRY_SAME_SELECTION')
    value=read(ROOT/C2R_SUPPLEMENT);validate_c2r_supplement(value)
    stopped=c2r_stopped(ROOT,initial=False);marker=ROOT/('s08-c2r-retry-'+stopped['cleanup_sha256']+'.json')
    need(not os.path.lexists(marker),'S08_C2R_RETRY_STOP_ALREADY_CONSUMED')
    if (ROOT/C2R_EXECUTION).exists():c2r_execution_selection()
    persist_c1_record(marker,dict(schema='cec-swaps-s08-c2r-retry-v1',selection_sha256=sha(ROOT/C2R_SELECTION),
        execution_correction_sha256=sha(ROOT/C2R_EXECUTION) if (ROOT/C2R_EXECUTION).exists() else None,
        supplement_sha256=sha(ROOT/C2R_SUPPLEMENT),stopped=stopped,
        **{key:value[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns')}))
    return value


def checked_c2r_authorization(report,parent,selected,*,supplement_file=C2R_SUPPLEMENT,report_schema='cec-swaps-s08-c2r-recovery-preflight-v1'):
    context=selected['context'];expected=context['expected'];monitor=report['monitor']
    need(report['schema']==report_schema and report['status']=='PASS'
         and report['source_bound'] is True and report['normal_owner_stop'] is True and report['financial_command_issued'] is False
         and report['selection_sha256']==parent['selection_sha256'] and report['supplement_sha256']==sha(ROOT/supplement_file)
         and report['checked_status']['status']=='observed' and monitor==report['checked_status']['swap']['monitor'],
         'S08_C2R_CHECKED_OWNER_PREFLIGHT')
    old=read(ROOT/C2R_FINAL_QUERY)['original_status']['monitor']
    need(monitor['completion']==old['completion'] and monitor['proof_dispatched'] is True
         and monitor['original_outbox_tx_hex'] is None and monitor['escrow_winner_hex'] is None
         and report['checked_status']['swap'].get('transaction_id_hex') is None
         and monitor['command_id']==expected['command_id_hex'] and monitor['native_command_hex']==expected['native_command_hex']
         and monitor['original_request_exists'] is True and monitor['original_workflow_exists'] is True
         and monitor['ticks']==4 and monitor['original_ticks']==3
         and monitor['request_digest_hex']==context['request_digest_hex'] and monitor['intent_digest_hex']==context['intent_digest_hex'],
         'S08_C2R_SAME_MARKED_ORIGINAL_REQUEST')
    eligibility=monitor['public_preimage_eligibility']
    need(eligibility['classification']=='verified_public' and eligibility['new_disclosure'] is False
         and eligibility['reveal_boundary_permits'] is True and eligibility['proof_dispatched'] is True
         and eligibility['trade_id_hex']==expected['trade_id_hex'] and eligibility['native_command_hex']==expected['native_command_hex']
         and eligibility['condition_hex']==expected['condition_hex'] and eligibility['escrow_hex']==expected['escrow_hex']
         and eligibility['consumption_hex']==expected['consumption_hex'] and eligibility['fact_digest_hex']==context['public_fact_digest_hex']
         and eligibility['first_reveal_before_unix']==context['signed_first_reveal_before_unix'],'S08_C2R_SAME_AUTHENTICATED_PUBLIC_FACT')
    grant=report['completion_authority'];binding=report['recovery_binding']
    need(grant==monitor['recovery_completion'] and report['prior_completion_digest_hex']==monitor['prior_completion_digest_hex']
         and isinstance(report['prior_completion_digest_hex'],str) and len(report['prior_completion_digest_hex'])==64
         and report['prior_completion_digest_hex']!='00'*32 and all(c in '0123456789abcdef' for c in report['prior_completion_digest_hex'])
         and binding==monitor['proof_recovery_binding'] and report['recovery_reservations_valid']==monitor['recovery_reservations_valid'] is True,
         'S08_C2R_OWNER_RECOVERY_AUTHORITY_AND_RESERVATIONS')
    need(isinstance(binding['command'],list) and len(binding['command'])==16
         and all(type(value) is int and 0<=value<=255 for value in binding['command'])
         and bytes(binding['command']).hex()==C1_COMMAND and c2_digest(binding['native_command'])==C1_NATIVE_COMMAND
         and c2_digest(binding['source_head'])!='00'*32 and c2_digest(binding['preparation'])!='00'*32,
         'S08_C2R_EXACT_OPAQUE_RECOVERY_BINDING')
    need(c2_digest(grant['supplement'])==sha(ROOT/supplement_file) and grant['boot_id']==parent['boot_id']
         and grant['started_monotonic_ns']==parent['started_monotonic_ns']
         and time.monotonic_ns()<grant['action_deadline_monotonic_ns']<=parent['action_deadline_monotonic_ns']
         and int(time.time())<grant['bounds']['deadline_unix']<=parent['action_deadline_unix']
         and grant['bounds']['max_height']==4095 and grant['bounds']['max_ticks']==64
         and grant['authority']==old['completion']['authority']
         and c2_digest(grant['c1_progress_digest'])==monitor['c1_progress_digest_hex']
         and c2_digest(grant['c1_grant_digest'])==monitor['c1_grant_digest_hex']
         and c2_digest(grant['request_digest'])==context['request_digest_hex']
         and c2_digest(grant['intent_digest'])==context['intent_digest_hex']
         and c2_digest(grant['public_preimage_digest'])==context['public_fact_digest_hex'],
         'S08_C2R_PROSPECTIVE_RECOVERY_COMPLETION_BOUNDS')
    need(report['saved_policy_lifetimes']==monitor['saved_policy_lifetimes'] and report['saved_policy_lifetimes']['valid'] is True
         and report['service_authority']==monitor['service_authority']
         and report['service_authority']['service_credit_authorization_verified'] is True
         and report['service_horizon_unix']==report['service_authority']['required_until_unix'],
         'S08_C2R_INDEPENDENT_POLICY_AND_SERVICE_AUTHORITY')
    return eligibility


def load_c2r_preflight(started_unix_ns,selected):
    paths=[path for path in ROOT.glob('c2r-recovery-preflight*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(paths,'S08_C2R_FRESH_OWNER_PREFLIGHT_REQUIRED')
    path=max(paths,key=lambda value:value.stat().st_mtime_ns);report=read(path)
    checked_c2r_authorization(report,read(ROOT/C2R_SUPPLEMENT),selected)
    report['_retained_report_sha256']=sha(path);return report


# C2 completes the already admitted C1 operation. Its separate clock never
# changes, replays, or renews the original enrollment or any C1 record.
C2_SELECTION='s08-c2-selection.json'
C2_SUPPLEMENT='s08-c2-started.json'
C2_FINAL_C1='c1-stopped-reconciliation.json'
C2_AUTHORIZATION='c2-completion-authorization.json'
C2_INVENTORY='c2-stopped-inventory.json'


C2_EXECUTION='s08-c2-execution-correction.json'


def c2_execution_context():
    c2_selection();validate_c2_supplement(read(ROOT/C2_SUPPLEMENT))
    stopped=c2_stopped(ROOT,initial=False)
    files=[]
    for label in ('s08-completion-authorize','s08-completion-authorize-02'):
        folder=ROOT/'captures'/label
        need(b'SWAPS_S08_PHASE_FAIL class=S08_C2_ORIGINAL_SWAP_STATUS' in (folder/'stderr').read_bytes()
             and read(folder/'wait.json')==dict(actual_exit=101,completed_without_native_ready=False,timed_out=False),
             'S08_C2_EXECUTION_EXACT_METADATA_WAIT_FAILURE')
        files.extend(str((folder/name).relative_to(ROOT)) for name in ('stderr','wait.json'))
    for label in ('s08-c2-completion-authorize','s08-c2-completion-authorize-attempt-1'):
        name='core/service-view/root/'+label+'-actor.json';actor=read(ROOT/name)
        need(actor['outcome']=='stopped' and actor['proof_jobs_started']==actor['network_jobs_started']==0,
             'S08_C2_EXECUTION_NORMAL_ZERO_PROOF_STOP')
        files.append(name)
    files.append(stopped['cleanup_file'])
    return dict(reason='metadata-only MonitorComplete exceeded the old wait; reuse installed exact grant and checked public fact',
        retained_files={name:sha(ROOT/name) for name in files},stopped=stopped)


def validate_c2_execution(value):
    need(value['schema']=='cec-swaps-s08-c2-execution-correction-v1' and value['root']==str(ROOT)
         and value['original_selection_sha256']==sha(ROOT/C2_SELECTION) and value['supplement_sha256']==sha(ROOT/C2_SUPPLEMENT),
         'S08_C2_EXECUTION_ORIGINAL_SELECTION_AND_CLOCK')
    validate_c2_supplement(read(ROOT/C2_SUPPLEMENT))
    original=read(ROOT/C2_SELECTION);roles=value['roles']
    need(set(roles)==set(original['roles'])
         and {name for name in roles if roles[name]!=original['roles'][name]}=={'wallet_test','supplemental_verifier'}
         and roles['verifier']==original['roles']['verifier'] and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and roles['supplemental_verifier']==value['supplemental_verifier'],
         'S08_C2_EXECUTION_ONLY_CURRENT_SDK_AND_SUPPLEMENTAL')
    return value


def c2_execution_selection():
    value=validate_c2_execution(read(ROOT/C2_EXECUTION))
    need(all(sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),
         'S08_C2_EXECUTION_RETAINED_FAILURE_CHANGED')
    return value


def publish_c2_execution_correction(roles_path):
    need(not os.path.lexists(ROOT/C2_EXECUTION),'S08_C2_EXECUTION_CORRECTION_ONCE')
    context=c2_execution_context();original=c2_selection()
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex']
         and pin['sha256_hex']!=original['supplemental_verifier']['sha256_hex'],'S08_C2_EXECUTION_CURRENT_AUDITOR_PIN')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,original['runtime_build'])
    _,old_workers=base.validated_build_selection(store,original['worker_build'])
    require_c1_authority_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256'];supplemental=dict(path=str(store.object(digest)),sha256_hex=digest)
    roles['supplemental_verifier']=supplemental
    need(c2_execution_context()==context,'S08_C2_EXECUTION_STATE_UNCHANGED_DURING_PREPARATION')
    value=dict(schema='cec-swaps-s08-c2-execution-correction-v1',root=str(ROOT),
        original_selection_sha256=sha(ROOT/C2_SELECTION),supplement_sha256=sha(ROOT/C2_SUPPLEMENT),context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    validate_c2_execution(value);persist_c1_record(ROOT/C2_EXECUTION,value)


def c2_stopped(root,initial=True):
    final=read(root/C2_FINAL_C1)
    if initial:
        cleanup_path=root/final['cleanup_file']
        need(sha(cleanup_path)==final['cleanup_sha256'],'S08_C2_FINAL_C1_CLEANUP_BINDING')
    else:
        candidates=[(read(path).get('cleanup_finished_monotonic_ns',0),path,read(path)) for path in root.glob('cleanup-*.json')]
        candidates=[row for row in candidates if row[2].get('scope')=='S08-C2']
        need(candidates,'S08_C2_RETRY_NORMAL_STOP_REQUIRED')
        _,cleanup_path,_=max(candidates,key=lambda row:row[0])
    cleanup=read(cleanup_path);rows=read(root/'native/processes.json')['processes']
    need((len(rows)==104 if initial else len(rows)>=104)
         and all(row.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for row in rows)
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0
         and cleanup['success'] is False,'S08_C2_FINAL_STOPPED_INVENTORY')
    if not initial:
        need(cleanup['original_parent_deadline_ns']==read(root/C2_SUPPLEMENT)['deadline_monotonic_ns'],
             'S08_C2_RETRY_SAME_PARENT')
    pids=sorted({row['pid'] for row in rows}|{row['pid'] for row in cleanup['owned_children']})
    need(all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and all(not os.path.lexists(root/'core/service-view/root'/name) for name in ('owner-1.sock','owner-1.sock.control')),
         'S08_C2_CURRENT_PROCESS_SOCKET_OWNERSHIP')
    # Independently probe every exact previously owned listener before startup.
    ports=[row['port'] for row in final['closed_listener_checks']]
    for port in ports:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
            probe.settimeout(.25)
            need(probe.connect_ex(('127.0.0.1',port))==111,'S08_C2_OWNED_LISTENER_NOT_STOPPED')
    return dict(native_records=len(rows),absent_pids=pids,closed_ports=ports,
        cleanup_file=cleanup_path.name,cleanup_sha256=sha(cleanup_path),process_records_sha256=sha(root/'native/processes.json'))


def c2_context(root):
    need(root==ROOT and not os.path.lexists(root/C2_SUPPLEMENT),'S08_C2_NOT_STARTED')
    original=c1_selection();final=read(root/C2_FINAL_C1)
    inventory=read(root/C2_INVENTORY)
    need(inventory['schema']=='cec-swaps-s08-c2-stopped-inventory-v1','S08_C2_COMPLETE_STOPPED_LIMITS_INVENTORY')
    report_path=root/final['reconciliation_file']
    need(sha(report_path)==final['reconciliation_sha256'],'S08_C2_FINAL_C1_RECONCILIATION_BINDING')
    report=read(report_path);monitor=report['monitor'];state=report['original_status']['swap']
    activation=read(root/'c1-monitor-activation.json')
    need(final['schema']=='cec-swaps-s08-c1-stopped-reconciliation-v1' and final['status']=='BLOCKED_HEADROOM'
         and final['retained_original_request_and_reservations'] is True and final['same_activated_grant'] is True
         and report['status']=='PASS' and report['normal_owner_stop'] is True and report['financial_command_issued'] is False
         and monitor['successor']==activation['grant'] and monitor['ticks']==4 and monitor['original_ticks']==3
         and monitor['issued'] is True and monitor['original_workflow_exists'] is True and monitor['original_request_exists'] is True
         and monitor['original_outbox_tx_hex'] is None and monitor['escrow_winner_hex'] is None
         and state['proof_dispatched'] is False and state['transaction_id_hex'] is None
         and monitor['command_id']==C1_COMMAND and monitor['native_command_hex']==C1_NATIVE_COMMAND,
         'S08_C2_EXACT_ADMITTED_ORIGINAL_C1_STATE')
    cut=final['partial_signed_cut']
    need(cut['height']==405 and cut['successor']==406 and cut['monetary_effects']==1 and cut['fees']==1
         and sha(root/'c1-stopped-signed-replay-full.json')==cut['replay_sha256'],'S08_C2_H405_H406_FUND_ONLY_CUT')
    # C1 public evidence/configuration remains immutable. Hashes bind it without
    # mounting private actors or copying a preimage into controller inputs.
    files=set(original['context']['retained_files'])
    files.update(str(path.relative_to(root)) for pattern in ('s08-c1-*.json','c1-*.json') for path in root.glob(pattern) if path.is_file())
    files.update((C2_INVENTORY,C2_FINAL_C1,final['reconciliation_file'],final['cleanup_file'],'runtime.json','artifact-bindings.json',
        'native/manifest.json','native/engine-genesis.json','c1-monitor-activation.json'))
    forecast=dict(read(root/C1_PREPROOF)['context']['remaining_forecast'])
    need(forecast['action_seconds']==2500 and forecast['cleanup_seconds']==600,'S08_C2_RETAINED_COMPLETE_TAIL_ESTIMATE')
    expected=dict(original['context']['expected'],condition_hex=bytes(read(root/'trade.json')['terms']['hashlock']).hex())
    files.add('trade.json')
    return dict(schema='cec-swaps-s08-c2-context-v1',root=str(root),restored_owner=str(root/'restored/bob'),
        retained_files={name:sha(root/name) for name in sorted(files)},stopped=c2_stopped(root),
        expected=expected,native_funding=original['context']['native_funding'],
        original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095,
        prior_activation_sha256=sha(root/'c1-monitor-activation.json'),
        epoch_identity_sha256=c1_epoch_identity(root/C1_EPOCH),remaining_forecast=forecast,
        signed_first_reveal_before_unix=monitor['first_reveal_before_unix'],
        fresh_checks_required=['saved sender/recipient policies','current owner and publication authority','original request and reservations',
            'proof dispatch/outbox/C/N','checked public-preimage eligibility','real Core provenance/freshness','service horizon/native height'])


def c2_selection():
    value=read(ROOT/C2_SELECTION);context=value['context']
    need(value['schema']=='cec-swaps-s08-c2-selection-v1' and context['root']==str(ROOT)
         and context['restored_owner']==str(ROOT/'restored/bob') and context['stopped']['native_records']==104
         and context['original_ticks']==3 and context['effective_ticks']==4 and context['max_ticks']==64
         and context['maximum_height']==4096 and context['monitor_max_height']==4095
         and value['original_selection_sha256']==sha(ROOT/C1_SELECTION)
         and value['previous_supplement_sha256']==sha(ROOT/C1_SUPPLEMENT)
         and value['prior_activation_sha256']==sha(ROOT/'c1-monitor-activation.json')
         and c1_epoch_identity(ROOT/C1_EPOCH)==context['epoch_identity_sha256'],'S08_C2_EXACT_LINEAGE_AND_EPOCH')
    need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items()),'S08_C2_IMMUTABLE_C1_HISTORY_CHANGED')
    return value


def publish_c2_selection(roles_path):
    need(not os.path.lexists(ROOT/C2_SELECTION),'S08_C2_OFFLINE_SELECTION_ONCE')
    context=c2_context(ROOT);previous=read(ROOT/C1_PREPROOF)
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink() and sha(image)==pin['sha256_hex']
         and pin['sha256_hex']!=previous['supplemental_verifier']['sha256_hex'],'S08_C2_CURRENT_SUPPLEMENTAL_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,previous['runtime_build'])
    _,old_workers=base.validated_build_selection(store,previous['worker_build'])
    require_c1_authority_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256']
    supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(c2_context(ROOT)==context,'S08_C2_RETAINED_STATE_UNCHANGED_DURING_OFFLINE_SELECTION')
    persist_c1_record(ROOT/C2_SELECTION,dict(schema='cec-swaps-s08-c2-selection-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental,
        original_selection_sha256=sha(ROOT/C1_SELECTION),previous_supplement_sha256=sha(ROOT/C1_SUPPLEMENT),
        prior_activation_sha256=sha(ROOT/'c1-monitor-activation.json'),offline_complete=True))


def validate_c2_supplement(value,root=None,now=None,unix=None,boot=None):
    root=ROOT if root is None else root
    now=time.monotonic_ns() if now is None else now;unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    fields=('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix')
    need(value['schema']=='cec-swaps-s08-c2-local-supplement-v1' and value['root']==str(root)
         and value['restored_owner']==str(root/'restored/bob') and value['boot_id']==boot
         and all(type(value[key]) is int for key in fields)
         and value['budget_seconds']==7200 and value['cleanup_reserve_seconds']==600
         and value['deadline_monotonic_ns']==value['started_monotonic_ns']+7200*10**9
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9
         and value['deadline_unix']==value['start_unix']+7200 and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns']
         and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2,'S08_C2_FINITE_BOOT_CLOCK_BOUND')
    need(value['selection_sha256']==sha(root/C2_SELECTION) and value['original_selection_sha256']==sha(root/C1_SELECTION)
         and value['previous_supplement_sha256']==sha(root/C1_SUPPLEMENT)
         and value['original_parent_sha256']==sha(root/'controller-parent.json')
         and value['captured_policy_sha256']==sha(root/'recovery-inputs/monitor-policy.json')
         and value['prior_activation_sha256']==sha(root/'c1-monitor-activation.json')
         and value['expected']==read(root/C2_SELECTION)['context']['expected']
         and value['original_ticks']==3 and value['effective_ticks']==4 and value['max_ticks']==64
         and value['maximum_height']==4096 and value['monitor_max_height']==4095,'S08_C2_BOUND_ORIGINAL_LINEAGE')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def start_c2(selected):
    need(not os.path.lexists(ROOT/C2_SUPPLEMENT) and selected==c2_selection(),'S08_C2_ALLOWANCE_ONE_USE')
    need(selected['offline_complete'] is True and c2_stopped(ROOT)==selected['context']['stopped'],'S08_C2_CURRENT_FINAL_104_STOPPED_STATE')
    started=time.monotonic_ns();unix=int(time.time())
    value=dict(schema='cec-swaps-s08-c2-local-supplement-v1',root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=started,start_unix=unix,
        deadline_monotonic_ns=started+7200*10**9,action_deadline_monotonic_ns=started+6600*10**9,
        deadline_unix=unix+7200,action_deadline_unix=unix+6600,budget_seconds=7200,cleanup_reserve_seconds=600,
        selection_sha256=sha(ROOT/C2_SELECTION),original_selection_sha256=sha(ROOT/C1_SELECTION),previous_supplement_sha256=sha(ROOT/C1_SUPPLEMENT),
        original_parent_sha256=sha(ROOT/'controller-parent.json'),captured_policy_sha256=sha(ROOT/'recovery-inputs/monitor-policy.json'),
        prior_activation_sha256=sha(ROOT/'c1-monitor-activation.json'),expected=selected['context']['expected'],
        original_ticks=3,effective_ticks=4,max_ticks=64,maximum_height=4096,monitor_max_height=4095,
        current_stopped_verification=selected['context']['stopped'])
    validate_c2_supplement(value);persist_c1_record(ROOT/C2_SUPPLEMENT,value)
    return value


def retry_c2(selected):
    need(selected==c2_selection(),'S08_C2_RETRY_SAME_SELECTION')
    value=read(ROOT/C2_SUPPLEMENT);validate_c2_supplement(value)
    stopped=c2_stopped(ROOT,initial=False)
    marker=ROOT/('s08-c2-retry-'+stopped['cleanup_sha256']+'.json')
    need(not os.path.lexists(marker),'S08_C2_RETRY_STOP_ALREADY_CONSUMED')
    if (ROOT/C2_EXECUTION).exists():c2_execution_selection()
    persist_c1_record(marker,dict(schema='cec-swaps-s08-c2-retry-v1',selection_sha256=sha(ROOT/C2_SELECTION),
        execution_correction_sha256=sha(ROOT/C2_EXECUTION) if (ROOT/C2_EXECUTION).exists() else None,
        supplement_sha256=sha(ROOT/C2_SUPPLEMENT),stopped=stopped,
        **{key:value[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns')}))
    return value


def c2_digest(value):
    need(isinstance(value,list) and len(value)==32 and all(type(v) is int and 0<=v<=255 for v in value),'S08_C2_TYPED_DIGEST')
    return bytes(value).hex()


def checked_c2_eligibility(report,parent,expected):
    monitor=report['monitor'];checked=report['checked_status']['swap']['monitor']
    need(report['schema']=='cec-swaps-s08-c2-completion-authorization-v1' and report['status']=='PASS'
         and report['normal_owner_stop'] is True and report['financial_command_issued'] is False
         and report['selection_sha256']==parent['selection_sha256'] and report['supplement_sha256']==sha(ROOT/C2_SUPPLEMENT)
         and monitor==checked and report['checked_status']['status']=='observed'
         and report['saved_policy_lifetimes']==monitor['saved_policy_lifetimes']
         and report['saved_policy_lifetimes']['valid'] is True
         and report['reservations_valid']==monitor['reservations_valid'] is True
         and report['service_authority']==monitor['service_authority'] and report['service_authority']['service_credit_authorization_verified'] is True
         and report['service_horizon_unix']==report['service_authority']['required_until_unix'],
         'S08_C2_FRESH_NATIVE_AUTHORIZATION_REPORT')
    eligibility=monitor['public_preimage_eligibility'];completion=monitor['completion']
    need(eligibility['trade_id_hex']==expected['trade_id_hex'] and eligibility['native_command_hex']==expected['native_command_hex']
         and eligibility['condition_hex']==expected['condition_hex'] and eligibility['escrow_hex']==expected['escrow_hex']
         and eligibility['consumption_hex']==expected['consumption_hex']
         and monitor['command_id']==expected['command_id_hex'] and monitor['native_command_hex']==expected['native_command_hex']
         and monitor['ticks']==4 and monitor['original_ticks']==3 and monitor['issued'] is True
         and monitor['successor']==read(ROOT/'c1-monitor-activation.json')['grant']
         and type(eligibility['first_reveal_before_unix']) is int
         and eligibility['first_reveal_before_unix']==read(ROOT/C2_SELECTION)['context']['signed_first_reveal_before_unix'],
         'S08_C2_EXACT_PUBLIC_KNOWLEDGE_CONTEXT')
    need(c2_digest(completion['supplement'])==sha(ROOT/C2_SUPPLEMENT) and completion['boot_id']==parent['boot_id']
         and completion['started_monotonic_ns']==parent['started_monotonic_ns']
         and time.monotonic_ns()<completion['action_deadline_monotonic_ns']<=parent['action_deadline_monotonic_ns']
         and int(time.time())<completion['bounds']['deadline_unix']<=parent['action_deadline_unix']
         and completion['bounds']['max_height']==4095 and completion['bounds']['max_ticks']==64
         and completion['authority']==monitor['successor']['authority']
         and c2_digest(completion['c1_progress_digest'])==monitor['c1_progress_digest_hex']
         and c2_digest(completion['c1_grant_digest'])==monitor['c1_grant_digest_hex']
         and c2_digest(completion['request_digest'])==monitor['request_digest_hex']
         and c2_digest(completion['intent_digest'])==monitor['intent_digest_hex'],
         'S08_C2_EXACT_COMPLETION_AUTHORITY')
    kind=eligibility['classification'];fact=eligibility['fact_digest_hex']
    if kind=='verified_public':
        need(eligibility['new_disclosure'] is False and isinstance(fact,str) and len(fact)==64 and fact!='00'*32
             and all(c in '0123456789abcdef' for c in fact) and c2_digest(completion['public_preimage_digest'])==fact
             and eligibility['reveal_boundary_permits'] is True,
             'S08_C2_VERIFIED_PUBLIC_FACT_ASSOCIATION')
    else:
        need(kind=='new_disclosure' and eligibility['new_disclosure'] is True and fact is None,
             'S08_C2_UNKNOWN_OR_CONTRADICTORY_DISCLOSURE_CLASSIFICATION')
        need(int(time.time())<eligibility['first_reveal_before_unix'],'S08_C2_NEW_DISCLOSURE_SIGNED_CUTOFF')
    return eligibility


def load_c2_authorization(started_unix_ns):
    reports=[path for path in ROOT.glob('c2-completion-authorization*.json') if path.stat().st_mtime_ns>=started_unix_ns]
    need(reports,'S08_C2_FRESH_AUTHORIZATION_RECEIPT_REQUIRED')
    path=max(reports,key=lambda value:value.stat().st_mtime_ns)
    report=read(path);parent=read(ROOT/C2_SUPPLEMENT)
    checked_c2_eligibility(report,parent,read(ROOT/C2_SELECTION)['context']['expected'])
    report['_retained_report_sha256']=sha(path)
    return report


# S08-C1 is separate prospective authority, never a rewrite of an old parent.
C1_SELECTION='s08-c1-selection.json'
C1_SUPPLEMENT='s08-c1-started.json'
C1_CLEANUP='cleanup-1794260273371769156.json'
C1_TRADE='ce89a486c7d35d60eac64a6d58022b333b443ed35a63939fda1205177789dd24'
C1_COMMAND='629d90668817ea2307fa1ed66ed5cc7f'
C1_NATIVE_COMMAND='e14a6bb9d98e0e9d4af56a6dfbf274f58b0ad4fc0cca55f7b4e6337c4e6942de'


C1_EXECUTION='s08-c1-execution-correction.json'
C1_EXECUTION_CONSUMED='s08-c1-execution-correction-started.json'
C1_EXECUTION_CLEANUP='cleanup-1794265200182573443.json'
C1_EPOCH='restored/bob/restored/keyring/pndr-publication-v1'
C1_EPOCH_SHA='98f51613f1234589a6f2c755c19e5642e00cce04f4e513e171a3a28b33845f18'
C1_PRIMARY_SHA='6b2a74acd9f84ba782a5982d902701e5907b1ac1fcc52dfb75c0303f9d5f1287'
C1_AUDITOR_SHA='4329a64aa800b42fe439812269ebd709ae8f358f6c208f20ae9a55cfae75f8b6'


C1_AUTHORITY='s08-c1-authority-correction.json'
C1_AUTHORITY_CONSUMED='s08-c1-authority-correction-started.json'
C1_AUTHORITY_CLEANUP='cleanup-1794266707406059454.json'


C1_PREPROOF='s08-c1-preproof-correction.json'
C1_PREPROOF_CONSUMED='s08-c1-preproof-correction-started.json'
C1_PREPROOF_CLEANUP='cleanup-1794268187449935981.json'
C1_PREPROOF_RECEIPT='restored/bob/owner/client/0dc73cf0031abbbe28ea3cb0475d4af8.receipt.json'


def c1_preproof_stopped(root):
    rows=read(root/'native/processes.json')['processes'];cleanup=read(root/C1_PREPROOF_CLEANUP)
    need(len(rows)==96 and all(row.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for row in rows)
         and cleanup['scope']=='S08-C1' and cleanup['success'] is False and cleanup['native_stop_complete'] is True
         and cleanup['cleanup_overrun_seconds']==0 and cleanup['original_parent_deadline_ns']==read(root/C1_SUPPLEMENT)['deadline_monotonic_ns'],
         'S08_C1_PREPROOF_STOPPED_96')
    pids=sorted({row['pid'] for row in rows}|{row['pid'] for row in cleanup['owned_children']})
    need(all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and all(not os.path.lexists(root/'core/service-view/root'/name) for name in ('owner-1.sock','owner-1.sock.control')),
         'S08_C1_PREPROOF_CURRENT_STOPPED')
    return dict(native_records=96,absent_pids=pids,cleanup_sha256=sha(root/C1_PREPROOF_CLEANUP),
        process_records_sha256=sha(root/'native/processes.json'))


def c1_preproof_context(root):
    c1_authority_selection();validate_c1_authority(read(root/C1_AUTHORITY),require_consumed=True)
    actor='core/service-view/root/s08-restored-monitor-attempt-3-actor.json'
    report=read(root/actor);first=read(root/C1_PREPROOF_RECEIPT)['response']['swap'];activation=read(root/'c1-monitor-activation.json')
    need(report['outcome']=='failed' and report['terminal_stage']=='capacity_funding_preproof'
         and report['terminal_wallet_error']=='recovery_guarded' and report['proof_jobs_started']==report['network_jobs_started']==0
         and first['proof_dispatched'] is False and first['transaction_id_hex'] is None and first['possibly_exposed'] is False
         and first['monitor']['issued'] is True and first['monitor']['ticks']==4
         and first['monitor']['original_workflow_exists'] is True and first['monitor']['original_outbox_tx_hex'] is None
         and first['monitor']['successor']==activation['grant'] and activation['status']=='PASS'
         and activation['normal_owner_stop'] is True and activation['financial_command_issued'] is False,
         'S08_C1_PREPROOF_EXACT_ACTIVATED_NO_DISPATCH_FAILURE')
    files=['captures/s08-monitor-tick-04/stderr','captures/s08-monitor-tick-04/stdout','captures/s08-monitor-tick-04/wait.json',
        actor,C1_PREPROOF_RECEIPT,'c1-monitor-activation.json',C1_PREPROOF_CLEANUP,C1_AUTHORITY,C1_AUTHORITY_CONSUMED]
    matches=re.findall(rb'finished in ([0-9]+\.[0-9]+)s',(root/'captures/s08-monitor-tick-04/stdout').read_bytes())
    need(len(matches)==1,'S08_C1_PREPROOF_RETAINED_ATTEMPT_TIMING')
    forecast=dict(read(root/C1_AUTHORITY)['context']['remaining_forecast'])
    # The original full Claim phase remains in the comparator. The automatic
    # admission/observation and 106-second grant activation are already retained;
    # the corrected path only reconciles and continues that exact operation.
    forecast.update(total_seconds=3100,action_seconds=2500,contingency_seconds=123.84,
        completed_automatic_observation_admission=True,completed_grant_activation_seconds=activation['elapsed_seconds'],
        retained_no_proof_attempt_seconds=float(matches[0]),stage='after fresh reconciliation, before exact-original preproof continuation')
    return dict(schema='cec-swaps-s08-c1-preproof-context-v1',retained_files={name:sha(root/name) for name in files},
        epoch_record_path=C1_EPOCH,epoch_identity_sha256=c1_epoch_identity(root/C1_EPOCH),
        stopped=c1_preproof_stopped(root),remaining_forecast=forecast)


def require_c1_preproof_reconciliation(started_unix_ns):
    reports=[path for pattern in ('c1-monitor-reconciliation*.json','c1-s08-c1-monitor-reconcile*.json')
             for path in ROOT.glob(pattern) if path.stat().st_mtime_ns>=started_unix_ns]
    need(reports,'S08_C1_PREPROOF_FRESH_RECONCILIATION_REQUIRED')
    report=read(max(reports,key=lambda path:path.stat().st_mtime_ns));activation=read(ROOT/'c1-monitor-activation.json')
    state=report['original_status']['swap']
    need(report['status']=='PASS' and report['normal_owner_stop'] is True and report['financial_command_issued'] is False
         and report['grant_active_same_original'] is True and report['monitor']['successor']==activation['grant']
         and state['proof_dispatched'] is False and state['transaction_id_hex'] is None
         and report['monitor']['original_outbox_tx_hex'] is None,'S08_C1_PREPROOF_EXACT_ORIGINAL_NOT_DISPATCHED')
    return report


def validate_c1_preproof(value,root=None,require_consumed=False):
    root=ROOT if root is None else root
    need(value['schema']=='cec-swaps-s08-c1-preproof-correction-v1' and value['root']==str(root)
         and value['original_selection_sha256']==sha(root/C1_SELECTION) and value['supplement_sha256']==sha(root/C1_SUPPLEMENT)
         and value['original_runtime_sha256']==sha(root/'runtime.json') and value['native_manifest_sha256']==sha(root/'native/manifest.json')
         and value['authority_correction_sha256']==sha(root/C1_AUTHORITY)
         and value['authority_consumed_sha256']==sha(root/C1_AUTHORITY_CONSUMED)
         and value['execution_correction_sha256']==sha(root/C1_EXECUTION)
         and value['execution_consumed_sha256']==sha(root/C1_EXECUTION_CONSUMED),'S08_C1_PREPROOF_CHAIN_BINDINGS')
    validate_c1_authority(read(root/C1_AUTHORITY),root=root,require_consumed=True)
    previous=read(root/C1_AUTHORITY);roles=value['roles']
    need(set(roles)==set(previous['roles']) and roles['verifier']==previous['roles']['verifier']
         and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and {name for name in roles if roles[name]!=previous['roles'][name]}=={'wallet_test','supplemental_verifier'}
         and roles['supplemental_verifier']==value['supplemental_verifier']
         and c1_epoch_identity(root/C1_EPOCH)==value['context']['epoch_identity_sha256'],
         'S08_C1_PREPROOF_EXACT_ROLES_AND_EPOCH')
    if require_consumed:
        used=read(root/C1_PREPROOF_CONSUMED);parent=read(root/C1_SUPPLEMENT)
        need(used['schema']=='cec-swaps-s08-c1-preproof-started-v1' and used['correction_sha256']==sha(root/C1_PREPROOF)
             and all(used[key]==value[key] for key in ('original_selection_sha256','supplement_sha256','authority_correction_sha256','authority_consumed_sha256','execution_correction_sha256','execution_consumed_sha256'))
             and all(used[key]==parent[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns'))
             and used['current_stopped_verification']['native_records']==96,'S08_C1_PREPROOF_CONSUMED_BINDING')
    return value


def c1_preproof_selection():
    value=validate_c1_preproof(read(ROOT/C1_PREPROOF))
    need(all(sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),'S08_C1_PREPROOF_RETAINED_HISTORY_CHANGED')
    forecast=value['context']['remaining_forecast'];captures=Path(forecast['captures_root'])
    need(captures==C/'.local/CEC-SWAPS/S07/r1/captures'
         and all(sha(captures/name)==digest for name,digest in forecast['retained_files'].items()),'S08_C1_PREPROOF_RETAINED_TIMINGS_CHANGED')
    return value


def publish_c1_preproof_correction(roles_path):
    need(not os.path.lexists(ROOT/C1_PREPROOF),'S08_C1_PREPROOF_SELECTION_ONCE')
    context=c1_preproof_context(ROOT);prior=c1_authority_selection()
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink()
         and sha(image)==pin['sha256_hex'] and pin['sha256_hex']!=prior['supplemental_verifier']['sha256_hex'],
         'S08_C1_PREPROOF_FRESH_SUPPLEMENTAL_PIN')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,prior['runtime_build'])
    _,old_workers=base.validated_build_selection(store,prior['worker_build'])
    require_c1_authority_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256']
    supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(c1_preproof_context(ROOT)==context,'S08_C1_PREPROOF_STATE_UNCHANGED_DURING_PREPARATION')
    value=dict(schema='cec-swaps-s08-c1-preproof-correction-v1',root=str(ROOT),context=context,
        original_selection_sha256=sha(ROOT/C1_SELECTION),supplement_sha256=sha(ROOT/C1_SUPPLEMENT),
        original_runtime_sha256=sha(ROOT/'runtime.json'),native_manifest_sha256=sha(ROOT/'native/manifest.json'),
        authority_correction_sha256=sha(ROOT/C1_AUTHORITY),authority_consumed_sha256=sha(ROOT/C1_AUTHORITY_CONSUMED),
        execution_correction_sha256=sha(ROOT/C1_EXECUTION),execution_consumed_sha256=sha(ROOT/C1_EXECUTION_CONSUMED),
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    validate_c1_preproof(value);persist_c1_record(ROOT/C1_PREPROOF,value)


def consume_c1_preproof(value):
    need(not os.path.lexists(ROOT/C1_PREPROOF_CONSUMED),'S08_C1_PREPROOF_ALREADY_CONSUMED')
    need(value==c1_preproof_selection() and c1_preproof_stopped(ROOT)==value['context']['stopped'],'S08_C1_PREPROOF_STOPPED_RECHECK')
    parent=read(ROOT/C1_SUPPLEMENT)
    persist_c1_record(ROOT/C1_PREPROOF_CONSUMED,dict(schema='cec-swaps-s08-c1-preproof-started-v1',correction_sha256=sha(ROOT/C1_PREPROOF),
        **{key:value[key] for key in ('original_selection_sha256','supplement_sha256','authority_correction_sha256','authority_consumed_sha256','execution_correction_sha256','execution_consumed_sha256')},
        **{key:parent[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns')},
        current_stopped_verification=value['context']['stopped'],consumed_monotonic_ns=time.monotonic_ns()))


def c1_authority_stopped(root):
    rows=read(root/'native/processes.json')['processes'];cleanup=read(root/C1_AUTHORITY_CLEANUP)
    parent=read(root/C1_SUPPLEMENT)
    need(len(rows)==88 and all(row.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for row in rows)
         and cleanup['scope']=='S08-C1' and cleanup['success'] is False and cleanup['native_stop_complete'] is True
         and cleanup['cleanup_overrun_seconds']==0 and cleanup['original_parent_deadline_ns']==parent['deadline_monotonic_ns'],
         'S08_C1_AUTHORITY_STOPPED_88')
    pids=sorted({row['pid'] for row in rows}|{row['pid'] for row in cleanup['owned_children']})
    need(all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids)
         and all(not os.path.lexists(root/'core/service-view/root'/name) for name in ('owner-1.sock','owner-1.sock.control')),
         'S08_C1_AUTHORITY_CURRENT_STOPPED')
    return dict(native_records=88,absent_pids=pids,cleanup_sha256=sha(root/C1_AUTHORITY_CLEANUP),
        process_records_sha256=sha(root/'native/processes.json'))


def c1_authority_forecast(captures=None):
    captures=C/'.local/CEC-SWAPS/S07/r1/captures' if captures is None else Path(captures)
    phases=('s07-command-native-claim','s07-snapshot-06','s07-transfer-native-onward',
        's07-snapshot-07','s07-snapshot-08','s07-snapshot-09','s07-command-final-external-bob','s07-command-final-external-carol')
    durations={};files={}
    for name in phases:
        folder=captures/name;stdout=(folder/'stdout').read_bytes()
        need(len(stdout)<=4*1024*1024 and read(folder/'wait.json')==dict(actual_exit=0,completed_without_native_ready=False,timed_out=False),
             'S08_C1_AUTHORITY_RETAINED_S07_PHASE_PASS')
        matches=re.findall(rb'test result: ok\..*?finished in ([0-9]+\.[0-9]+)s',stdout)
        need(len(matches)==1,'S08_C1_AUTHORITY_RETAINED_S07_TIMING')
        durations[name]=float(matches[0])
        for filename in ('stdout','wait.json','process.json'):
            files[str((folder/filename).relative_to(captures))]=sha(folder/filename)
    # C1 does not reopen Carol's external owner. Her checked Claim receipt and
    # current Core verification replace that completed command entirely.
    selected=sum(seconds for name,seconds in durations.items() if name!='s07-command-final-external-carol')
    need(0<selected<2100,'S08_C1_AUTHORITY_RELEVANT_TAIL_TIMING_BOUND')
    return dict(total_seconds=3600,cleanup_seconds=600,action_seconds=3000,
        basis='actual retained S07 current-NAM same-pair outer phase timings, not proof-generation times',
        captures_root=str(captures),retained_phase_seconds=durations,retained_files=files,
        selected_remaining_phase_seconds=round(selected,2),excluded_completed_carol_seconds=durations['s07-command-final-external-carol'],
        signed_replay_reserve_seconds=60,recovered_dual_audit_overhead_seconds=300,
        history_observation_reserve_seconds=120,contingency_seconds=round(3000-selected-60-300-120,2),
        stage='after current startup/reconciliation/activation, before monitor issuance',
        completed_startup_reconcile_activation_excluded=True)


def c1_authority_context(root):
    c1_selection();c1_execution_selection();validate_c1_execution(read(root/C1_EXECUTION),require_consumed=True)
    failure=root/'captures/s08-monitor-successor-activate-02/stderr'
    need(b'SWAPS_S08_PHASE_FAIL class=S08_C1_ORIGINAL_THIRTY_FEE_NOTE' in failure.read_bytes()
         and b'proof_jobs=0 network_jobs=0' in failure.read_bytes()
         and read(root/'captures/s08-monitor-successor-activate-02/wait.json')==dict(actual_exit=101,completed_without_native_ready=False,timed_out=False),
         'S08_C1_AUTHORITY_EXACT_NO_EFFECT_FAILURE')
    reconciled=read(root/'c1-monitor-reconciliation.json');monitor=reconciled['monitor']
    need(reconciled['status']=='PASS' and reconciled['normal_owner_stop'] is True
         and reconciled['financial_command_issued'] is False and reconciled['supplement_sha256']==sha(root/C1_SUPPLEMENT)
         and monitor['command_id']==C1_COMMAND and monitor['native_command_hex']==C1_NATIVE_COMMAND
         and monitor['issued'] is False and monitor['ticks']==3 and monitor['successor'] is None
         and monitor['original_request_exists'] is False and monitor['original_workflow_exists'] is False
         and monitor['original_outbox_tx_hex'] is None and monitor['escrow_winner_hex'] is None,
         'S08_C1_AUTHORITY_HEALTHY_ORIGINAL_RECONCILIATION')
    files=['captures/s08-monitor-successor-activate-02/stderr','captures/s08-monitor-successor-activate-02/wait.json',
        'c1-monitor-reconciliation.json',C1_AUTHORITY_CLEANUP,C1_EXECUTION,C1_EXECUTION_CONSUMED]
    return dict(schema='cec-swaps-s08-c1-authority-context-v1',retained_files={name:sha(root/name) for name in files},
        epoch_record_path=C1_EPOCH,epoch_identity_sha256=c1_epoch_identity(root/C1_EPOCH),stopped=c1_authority_stopped(root),
        remaining_forecast=c1_authority_forecast())


def require_c1_authority_roles(prior_runtime,prior_workers,runtime,workers):
    need(set(runtime['roles'])==set(prior_runtime['roles'])==RUNTIME
         and {name for name in RUNTIME if runtime['roles'][name]!=prior_runtime['roles'][name]}=={'wallet'}
         and set(workers['roles'])==set(prior_workers['roles'])==WORKERS
         and {name for name in WORKERS if workers['roles'][name]!=prior_workers['roles'][name]}=={'wallet_test'}
         and workers['roles']['verifier']['sha256']==C1_PRIMARY_SHA,'S08_C1_AUTHORITY_ONLY_WALLET_SDK_AND_SUPPLEMENTAL')


def validate_c1_authority(value,root=None,require_consumed=False):
    root=ROOT if root is None else root
    need(value['schema']=='cec-swaps-s08-c1-authority-correction-v1' and value['root']==str(root)
         and value['original_selection_sha256']==sha(root/C1_SELECTION) and value['supplement_sha256']==sha(root/C1_SUPPLEMENT)
         and value['original_runtime_sha256']==sha(root/'runtime.json') and value['native_manifest_sha256']==sha(root/'native/manifest.json')
         and value['execution_correction_sha256']==sha(root/C1_EXECUTION)
         and value['execution_consumed_sha256']==sha(root/C1_EXECUTION_CONSUMED),'S08_C1_AUTHORITY_CHAIN_BINDINGS')
    validate_c1_execution(read(root/C1_EXECUTION),root=root,require_consumed=True)
    previous=read(root/C1_EXECUTION);roles=value['roles']
    need(set(roles)==set(previous['roles']) and roles['verifier']==previous['roles']['verifier']
         and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and {name for name in roles if roles[name]!=previous['roles'][name]}=={'wallet_test','supplemental_verifier'}
         and roles['supplemental_verifier']==value['supplemental_verifier']
         and c1_epoch_identity(root/C1_EPOCH)==value['context']['epoch_identity_sha256'],
         'S08_C1_AUTHORITY_EXACT_ROLES_AND_EPOCH')
    if require_consumed:
        used=read(root/C1_AUTHORITY_CONSUMED);parent=read(root/C1_SUPPLEMENT)
        need(used['schema']=='cec-swaps-s08-c1-authority-started-v1' and used['correction_sha256']==sha(root/C1_AUTHORITY)
             and all(used[key]==value[key] for key in ('original_selection_sha256','supplement_sha256','execution_correction_sha256','execution_consumed_sha256'))
             and all(used[key]==parent[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns'))
             and used['current_stopped_verification']['native_records']==88,'S08_C1_AUTHORITY_CONSUMED_BINDING')
    return value


def c1_authority_selection():
    value=validate_c1_authority(read(ROOT/C1_AUTHORITY))
    need(all(sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),'S08_C1_AUTHORITY_RETAINED_HISTORY_CHANGED')
    forecast=value['context']['remaining_forecast'];captures=Path(forecast['captures_root'])
    need(captures==C/'.local/CEC-SWAPS/S07/r1/captures'
         and all(sha(captures/name)==digest for name,digest in forecast['retained_files'].items()),'S08_C1_AUTHORITY_RETAINED_TIMINGS_CHANGED')
    return value


def publish_c1_authority_correction(roles_path):
    need(not os.path.lexists(ROOT/C1_AUTHORITY),'S08_C1_AUTHORITY_SELECTION_ONCE')
    context=c1_authority_context(ROOT);prior=c1_execution_selection()
    pin=read(roles_path)['supplemental_verifier'];image=Path(pin['path'])
    need(image.is_absolute() and image.resolve()==image and not image.is_symlink()
         and sha(image)==pin['sha256_hex'] and pin['sha256_hex']!=prior['supplemental_verifier']['sha256_hex'],
         'S08_C1_AUTHORITY_FRESH_SUPPLEMENTAL_PIN')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,old_runtime=base.validated_build_selection(store,prior['runtime_build'])
    _,old_workers=base.validated_build_selection(store,prior['worker_build'])
    require_c1_authority_roles(old_runtime,old_workers,runtime,workers)
    supplemental_build=store.publish_build({'supplemental_verifier':image},runtime['provenance'])
    _,auditor=base.validated_build_selection(store,supplemental_build)
    digest=auditor['roles']['supplemental_verifier']['sha256']
    supplemental=dict(path=str(store.object(digest)),sha256_hex=digest);roles['supplemental_verifier']=supplemental
    need(c1_authority_context(ROOT)==context,'S08_C1_AUTHORITY_STATE_UNCHANGED_DURING_PREPARATION')
    value=dict(schema='cec-swaps-s08-c1-authority-correction-v1',root=str(ROOT),context=context,
        original_selection_sha256=sha(ROOT/C1_SELECTION),supplement_sha256=sha(ROOT/C1_SUPPLEMENT),
        original_runtime_sha256=sha(ROOT/'runtime.json'),native_manifest_sha256=sha(ROOT/'native/manifest.json'),
        execution_correction_sha256=sha(ROOT/C1_EXECUTION),execution_consumed_sha256=sha(ROOT/C1_EXECUTION_CONSUMED),
        runtime_build=runtime_id,worker_build=worker_id,supplemental_build=supplemental_build,roles=roles,supplemental_verifier=supplemental)
    validate_c1_authority(value);persist_c1_record(ROOT/C1_AUTHORITY,value)


def consume_c1_authority(value):
    need(not os.path.lexists(ROOT/C1_AUTHORITY_CONSUMED),'S08_C1_AUTHORITY_ALREADY_CONSUMED')
    need(value==c1_authority_selection() and c1_authority_stopped(ROOT)==value['context']['stopped'],'S08_C1_AUTHORITY_STOPPED_RECHECK')
    parent=read(ROOT/C1_SUPPLEMENT)
    persist_c1_record(ROOT/C1_AUTHORITY_CONSUMED,dict(schema='cec-swaps-s08-c1-authority-started-v1',correction_sha256=sha(ROOT/C1_AUTHORITY),
        **{key:value[key] for key in ('original_selection_sha256','supplement_sha256','execution_correction_sha256','execution_consumed_sha256')},
        **{key:parent[key] for key in ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns')},
        current_stopped_verification=value['context']['stopped'],consumed_monotonic_ns=time.monotonic_ns()))


def c1_execution_stopped(root):
    cleanup=read(root/C1_EXECUTION_CLEANUP);rows=read(root/'native/processes.json')['processes']
    supplement=read(root/C1_SUPPLEMENT)
    need(cleanup['scope']=='S08-C1' and cleanup['success'] is False and cleanup['native_stop_complete'] is True
         and cleanup['cleanup_overrun_seconds']==0 and cleanup['original_parent_deadline_ns']==supplement['deadline_monotonic_ns']
         and len(rows)==80 and all(row.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for row in rows),
         'S08_C1_EXECUTION_FINAL_80_PROCESS_CLEANUP')
    pids=sorted({row['pid'] for row in rows}|{row['pid'] for row in cleanup['owned_children']})
    need(all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids),
         'S08_C1_EXECUTION_CURRENT_STOPPED')
    sockets=[]
    for name in ('owner-1.sock','owner-1.sock.control'):
        path=root/'core/service-view/root'/name
        # A stale socket must be removed separately under the existing exact
        # ownership/inode/refused-connect procedure; preparation never unlinks.
        need(not os.path.lexists(path),'S08_C1_EXECUTION_OWNER_SOCKET_STILL_PRESENT')
        sockets.append(str(path.relative_to(root)))
    return dict(native_records=80,absent_pids=pids,absent_owner_sockets=sockets,
        process_records_sha256=sha(root/'native/processes.json'),cleanup_sha256=sha(root/C1_EXECUTION_CLEANUP))


def c1_execution_context(root):
    need(root==ROOT and not (root/C1_EXECUTION_CONSUMED).exists(),'S08_C1_EXECUTION_CORRECTION_ONCE')
    c1_selection();validate_c1_supplement(read(root/C1_SUPPLEMENT))
    failure=root/'captures/s08-monitor-successor-activate/stderr'
    need(b'PNDR_OWNER_STARTUP stage=REOPEN_PUBLISHED class=RECOVERY_NOT_AUTHORIZED_OR_GUARDED' in failure.read_bytes()
         and read(root/'captures/s08-monitor-successor-activate/wait.json')==dict(actual_exit=101,completed_without_native_ready=False,timed_out=False),
         'S08_C1_EXECUTION_EXACT_PRE_OWNER_FAILURE')
    config=read(root/'core/service-view/root/s08-c1-monitor-activate-config.json')
    need(config['owner_root']==str(root/'restored/bob') and config['open_mode']=='published'
         and config['services']['archive_verifier']['sha256_hex']==C1_AUDITOR_SHA
         and sha(root/C1_EPOCH)==C1_EPOCH_SHA,'S08_C1_EXECUTION_ORIGINAL_PRIMARY_EPOCH')
    need(not any((root/name).exists() for name in ('c1-monitor-activation.json','monitor-completion.json','journey-completion.json')),
         'S08_C1_EXECUTION_NO_GRANT_OR_FINANCIAL_SUCCESS')
    files=['captures/s08-monitor-successor-activate/stderr','captures/s08-monitor-successor-activate/wait.json',
        'core/service-view/root/s08-c1-monitor-activate-config.json',C1_EXECUTION_CLEANUP,C1_EPOCH]
    return dict(schema='cec-swaps-s08-c1-execution-context-v1',retained_files={name:sha(root/name) for name in files},
        epoch_record_path=C1_EPOCH,epoch_record_sha256=C1_EPOCH_SHA,
        epoch_identity_sha256=c1_epoch_identity(root/C1_EPOCH),stopped=c1_execution_stopped(root))


def c1_epoch_identity(path):
    # This exact retained C1 marker uses encode_marker's original form:
    # pair/generation/session, two mutable 40-byte floors, then verifier.
    # The native owner still decodes/authenticates every field and enforces
    # floor monotonicity. This comparison pins only its immutable epoch.
    raw=Path(path).read_bytes();prefix=b'PNDR-NATIVE-ENROLLED-v1\n'
    need(raw.startswith(prefix) and len(raw)==len(prefix)+184,'S08_C1_EXACT_RETAINED_EPOCH_FORMAT')
    return base.hashlib.sha256(raw[:len(prefix)+72]+raw[len(prefix)+152:]).hexdigest()


def require_c1_execution_roles(original,prior_runtime,prior_workers,runtime,workers,supplemental):
    need(runtime['roles']==prior_runtime['roles'] and set(workers['roles'])==WORKERS
         and workers['roles']['verifier']==original['workers']['roles']['verifier']
         and workers['roles']['verifier']['sha256']==C1_PRIMARY_SHA
         and prior_workers['roles']['verifier']['sha256']==C1_AUDITOR_SHA
         and {name for name in WORKERS if prior_workers['roles'][name]!=workers['roles'][name]}=={'wallet_test','verifier'}
         and supplemental.get('sha256_hex')==C1_AUDITOR_SHA
         and Path(supplemental['path']).is_absolute() and Path(supplemental['path']).name==C1_AUDITOR_SHA,
         'S08_C1_EXECUTION_ONLY_SDK_PRIMARY_AND_SUPPLEMENTAL')


def validate_c1_execution(value,root=None,require_consumed=False):
    root=ROOT if root is None else root
    need(value['schema']=='cec-swaps-s08-c1-execution-correction-v1' and value['root']==str(root)
         and value['original_selection_sha256']==sha(root/C1_SELECTION) and value['supplement_sha256']==sha(root/C1_SUPPLEMENT)
         and value['original_runtime_sha256']==sha(root/'runtime.json')
         and value['native_manifest_sha256']==sha(root/'native/manifest.json'),
         'S08_C1_EXECUTION_ORIGINAL_BINDINGS')
    validate_c1_supplement(read(root/C1_SUPPLEMENT),root=root)
    selected=read(root/C1_SELECTION);roles=value['roles']
    need(set(roles)==set(selected['roles'])|{'supplemental_verifier'}
         and roles['supplemental_verifier']==value['supplemental_verifier']==selected['roles']['verifier']
         and roles['supplemental_verifier']['sha256_hex']==C1_AUDITOR_SHA
         and roles['verifier']['sha256_hex']==C1_PRIMARY_SHA
         and {name for name in selected['roles'] if selected['roles'][name]!=roles[name]}=={'wallet_test','verifier'}
         and value['context']['epoch_record_path']==C1_EPOCH and value['context']['epoch_record_sha256']==C1_EPOCH_SHA
         and c1_epoch_identity(root/C1_EPOCH)==value['context']['epoch_identity_sha256']
         and ((root/C1_EXECUTION_CONSUMED).exists() or sha(root/C1_EPOCH)==C1_EPOCH_SHA),
         'S08_C1_EXECUTION_EXACT_EPOCH_ROLES')
    if require_consumed:
        used=read(root/C1_EXECUTION_CONSUMED)
        need(used['schema']=='cec-swaps-s08-c1-execution-started-v1' and used['correction_sha256']==sha(root/C1_EXECUTION)
             and used['original_selection_sha256']==value['original_selection_sha256']
             and used['supplement_sha256']==value['supplement_sha256']
             and all(used[key]==read(root/C1_SUPPLEMENT)[key] for key in
                 ('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns'))
             and used['current_stopped_verification']['native_records']==80,'S08_C1_EXECUTION_CONSUMED_BINDING')
    return value


def c1_execution_selection():
    value=validate_c1_execution(read(ROOT/C1_EXECUTION))
    consumed=(ROOT/C1_EXECUTION_CONSUMED).exists()
    need(all((name==C1_EPOCH and consumed) or sha(ROOT/name)==digest for name,digest in value['context']['retained_files'].items()),
         'S08_C1_EXECUTION_RETAINED_FAILURE_OR_EPOCH_CHANGED')
    return value


def publish_c1_execution_correction(roles_path):
    need(not (ROOT/C1_EXECUTION).exists(),'S08_C1_EXECUTION_SELECTION_ONCE')
    context=c1_execution_context(ROOT);selected=c1_selection()
    supplied=read(roles_path)['supplemental_verifier']
    pin=selected['roles']['verifier']
    need(supplied==pin and sha(Path(pin['path']))==C1_AUDITOR_SHA,'S08_C1_EXECUTION_PINNED_SUPPLEMENTAL_AUDITOR')
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context,extra_role=pin)
    _,prior_runtime=base.validated_build_selection(store,selected['runtime_build'])
    _,prior_workers=base.validated_build_selection(store,selected['worker_build'])
    # Build manifests carry immutable object locations as `path`; exact role
    # comparisons preserve every unaffected runtime and service worker.
    require_c1_execution_roles(read(ROOT/'artifact-bindings.json'),prior_runtime,prior_workers,runtime,workers,pin)
    need(c1_execution_context(ROOT)==context,'S08_C1_EXECUTION_STATE_UNCHANGED_DURING_PREPARATION')
    roles['supplemental_verifier']=pin
    value=dict(schema='cec-swaps-s08-c1-execution-correction-v1',root=str(ROOT),context=context,
        original_selection_sha256=sha(ROOT/C1_SELECTION),supplement_sha256=sha(ROOT/C1_SUPPLEMENT),
        original_runtime_sha256=sha(ROOT/'runtime.json'),native_manifest_sha256=sha(ROOT/'native/manifest.json'),
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,supplemental_verifier=pin)
    validate_c1_execution(value)
    persist_c1_record(ROOT/C1_EXECUTION,value)


def consume_c1_execution(value):
    need(not os.path.lexists(ROOT/C1_EXECUTION_CONSUMED),'S08_C1_EXECUTION_ALREADY_CONSUMED')
    need(value==c1_execution_selection() and c1_execution_stopped(ROOT)==value['context']['stopped'],
         'S08_C1_EXECUTION_CURRENT_STOPPED_RECHECK')
    supplement=read(ROOT/C1_SUPPLEMENT)
    persist_c1_record(ROOT/C1_EXECUTION_CONSUMED,dict(schema='cec-swaps-s08-c1-execution-started-v1',
        correction_sha256=sha(ROOT/C1_EXECUTION),original_selection_sha256=value['original_selection_sha256'],
        supplement_sha256=value['supplement_sha256'],started_monotonic_ns=supplement['started_monotonic_ns'],
        deadline_monotonic_ns=supplement['deadline_monotonic_ns'],action_deadline_monotonic_ns=supplement['action_deadline_monotonic_ns'],
        current_stopped_verification=value['context']['stopped'],consumed_monotonic_ns=time.monotonic_ns()))


def c1_stopped(root):
    rows=read(root/'native/processes.json')['processes'];cleanup=read(root/C1_CLEANUP)
    need(len(rows)==72 and all(r.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for r in rows)
         and cleanup['native_stop_complete'] is True and cleanup['cleanup_overrun_seconds']==0,
         'S08_C1_FINAL_72_PROCESS_CLEANUP')
    pids=sorted({r['pid'] for r in rows}|{r['pid'] for r in cleanup['owned_children']})
    need(all(type(pid) is int and pid>1 and historical_owned_process_absent(pid) for pid in pids),
         'S08_C1_CURRENT_STOPPED_PROCESS_CHECK')
    sockets=read(root/'monitor-final-stale-sockets-cleanup.json')
    need(sockets['status']=='PASS' and sockets['process_cleanup']==C1_CLEANUP
         and sockets['unlinked_only_dead_owned_sockets'] is True and sockets['wallet_history_unchanged'] is True
         and all(not os.path.lexists(root/'core/service-view/root'/r['name']) for r in sockets['verified_removed_socket_inodes']),
         'S08_C1_FINAL_SOCKET_CLEANUP')
    return dict(native_records=72,absent_pids=pids,processes_sha256=sha(root/'native/processes.json'),
        final_cleanup_sha256=sha(root/C1_CLEANUP),socket_cleanup_sha256=sha(root/'monitor-final-stale-sockets-cleanup.json'))


def c1_context(root):
    need(root==ROOT and not (root/C1_SUPPLEMENT).exists(),'S08_C1_NOT_STARTED')
    captured=read(root/'recovery-inputs/monitor-policy.json');expired=read(root/'monitor-expired-stop.json')
    need(bytes(captured['trade']).hex()==C1_TRADE and bytes(captured['command']).hex()==C1_COMMAND
         and captured['fee']==1 and captured['bounds']['deadline_unix']==1794260169
         and captured['bounds']['max_height']==4095 and captured['bounds']['max_ticks']==64,
         'S08_C1_ACTUAL_CAPTURED_POLICY')
    need(expired['status']=='BLOCKED_POLICY' and expired['issued'] is False and expired['transaction_present'] is False
         and expired['ticks']==3 and expired['monitor_deadline_unix']==captured['bounds']['deadline_unix'],
         'S08_C1_EXPIRED_ORIGINAL_HISTORY')
    activation=read(root/'package-activation.json');blocked=read(root/'blocked-native-reconciliation.json')
    need(activation['status']=='PASS' and activation['disk_reopened'] is True and activation['genuine_successor_fence'] is True
         and activation['production_snapshot_rejoin'] is True and activation['source_wallet_used'] is False
         and activation['restored_owner']==str(root/'restored/bob') and (root/'restored/bob/restore-complete').is_file(),
         'S08_C1_EXISTING_ACTIVATED_BOB')
    need(blocked['status']=='PASS_PARTIAL_FUNDED_STATE_ONLY' and blocked['checked_height']==319
         and blocked['signed_successor']==320 and blocked['monetary_effects']==1 and blocked['native_fees']==1
         and blocked['no_native_claim_or_onward_at_cut'] is True,'S08_C1_ORIGINAL_BLOCKED_REPLAY')
    receipt=expired['original_receipt']
    need(Path(receipt).is_relative_to('restored/bob/owner/client') and '..' not in Path(receipt).parts,'S08_C1_ORIGINAL_RECEIPT_PATH')
    files=['controller-parent.json','runtime.json','artifact-bindings.json','native/manifest.json','native/engine-genesis.json',
        'native/pndr-local-authorization.json','reviewed-plan.json','clock-origin.json','package-capture.json','package-activation.json',
        'recovery-inputs/monitor-policy.json','monitor-expired-stop.json','blocked-native-reconciliation.json',
        'blocked-core-reconciliation.json',C1_CLEANUP,'monitor-final-stale-sockets-cleanup.json',receipt,
        'original-owner-offline.json','restored/recovery-fence.json','restored/recovery-guard-refusal.json',
        'restored/recovery-stale-writer-refusal.json','results/native-fund.json','results/external-terminal-external-claim.json',
        'original-note-selection.json','results/bob-abort-both-funded.json',
        'results/external-claim-delivery.json','results/external-claim-query-0.json']
    # All historical correction and one-use records remain bound, including the
    # consumed 56/64-record attempts. Their stopped assumptions are never reused.
    files += [p.name for p in root.glob('*correction.json')]
    files += [p.name for p in root.glob('*continuation-started.json')]
    for name in files:need((root/name).is_file() and not (root/name).is_symlink(),'S08_C1_RETAINED_FILE')
    backing=read(root/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
    public=dict(original_policy_digest_hex='b23a52d6c9bf46c556bc726c0430c7009b38834d7679e6b9489ca5f30d5c5647',
        trade_id_hex=C1_TRADE,command_id_hex=C1_COMMAND,native_command_hex=C1_NATIVE_COMMAND,
        original_bob_fee_nullifier_hex=read(root/'original-note-selection.json')['bob_fee'],
        escrow_hex=backing['native_escrow_commitment_hex'],consumption_hex=backing['native_consumption_hex'],
        native_funding_transaction_id_hex=backing['native_funding_transaction_id_hex'],
        approval_id_hex=bytes(captured['approval']).hex(),owner_hex=bytes(captured['owner']).hex())
    need(all(isinstance(v,str) and len(v)==(32 if k=='command_id_hex' else 64)
             and all(c in '0123456789abcdef' for c in v) for k,v in public.items()),'S08_C1_PUBLIC_IDENTITY_METADATA')
    return dict(schema='cec-swaps-s08-c1-context-v1',root=str(root),restored_owner=str(root/'restored/bob'),
        retained_files={name:sha(root/name) for name in sorted(set(files))},stopped=c1_stopped(root),
        expected=public,trade_id=C1_TRADE,command_id=C1_COMMAND,native_command_id=C1_NATIVE_COMMAND,prior_ticks=3,
        maximum_height=4096,monitor_max_height=4095,max_ticks=64,
        native_funding=read(root/'results/native-fund.json')['response']['swap'])


def require_c1_roles(old_runtime,old_workers,runtime,workers):
    # The archive verifier imports WalletStore and runs audit_swap_owner. Its
    # old parser cannot audit the newly retained successor monitor records.
    need(set(old_runtime['roles']) == set(runtime['roles']) == RUNTIME
         and {n for n in RUNTIME if old_runtime['roles'][n] != runtime['roles'][n]} <= {'wallet'}
         and set(old_workers['roles']) == set(workers['roles']) == WORKERS
         and {n for n in WORKERS if old_workers['roles'][n] != workers['roles'][n]} == {'wallet_test','verifier'},
         'S08_C1_ONLY_SUCCESSOR_WALLET_SDK_AND_ARCHIVE_AUDITOR_MAY_CHANGE')


def require_corrected_fixture_roles(original,selected,c1=False):
    need(set(original)==set(selected)
         and {name for name in selected if original[name]!=selected[name]}
             == ({'wallet_test','verifier'} if c1 else {'wallet_test'}),
         'S08_EXACT_CORRECTED_FIXTURE_ROLE')


def publish_c1_selection(roles_path):
    need(not (ROOT/C1_SELECTION).exists(),'S08_C1_SELECTION_ONCE')
    context=c1_context(ROOT)
    _,store,runtime_id,worker_id,runtime,workers,roles=publish_selection(roles_path,context)
    old=read(ROOT/'artifact-bindings.json')
    require_c1_roles(old['runtime'],old['workers'],runtime,workers)
    need(c1_context(ROOT)==context,'S08_C1_RETAINED_STATE_UNCHANGED')
    exact(ROOT/C1_SELECTION,base.encoded(dict(schema='cec-swaps-s08-c1-selection-v1',context=context,
        runtime_build=runtime_id,worker_build=worker_id,roles=roles,
        changed_runtime_roles=sorted(n for n in RUNTIME if old['runtime']['roles'][n]!=runtime['roles'][n]),
        changed_worker_roles=sorted(n for n in WORKERS if old['workers']['roles'][n]!=workers['roles'][n]),
        offline_complete=True,budget_seconds=7200,cleanup_reserve_seconds=600)))


def c1_selection():
    selected=read(ROOT/C1_SELECTION);context=selected['context']
    need(selected['schema']=='cec-swaps-s08-c1-selection-v1' and selected['offline_complete'] is True
         and selected['budget_seconds']==7200 and selected['cleanup_reserve_seconds']==600
         and context['schema']=='cec-swaps-s08-c1-context-v1' and context['root']==str(ROOT)
         and context['restored_owner']==str(ROOT/'restored/bob') and context['trade_id']==C1_TRADE
         and context['command_id']==C1_COMMAND and context['native_command_id']==C1_NATIVE_COMMAND
         and context['stopped']['native_records']==72 and context['prior_ticks']==3
         and context['maximum_height']==4096 and context['monitor_max_height']==4095 and context['max_ticks']==64,
         'S08_C1_EXACT_SELECTION')
    need(all(sha(ROOT/name)==digest for name,digest in context['retained_files'].items()),'S08_C1_ORIGINAL_HISTORY_CHANGED')
    return selected


def validate_c1_supplement(value,now=None,unix=None,boot=None,root=None):
    root=ROOT if root is None else root
    now=time.monotonic_ns() if now is None else now
    unix=int(time.time()) if unix is None else unix
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot is None else boot
    need(value['schema']=='cec-swaps-s08-c1-local-supplement-v1' and value['root']==str(root)
         and value['restored_owner']==str(root/'restored/bob') and value['boot_id']==boot
         and value['original_parent_sha256']==sha(root/'controller-parent.json')
         and value['captured_policy_sha256']==sha(root/'recovery-inputs/monitor-policy.json')
         and value['selection_sha256']==sha(root/C1_SELECTION),'S08_C1_BOUND_PARENT_SELECTION')
    fields=('started_monotonic_ns','deadline_monotonic_ns','action_deadline_monotonic_ns','start_unix','deadline_unix','action_deadline_unix')
    need(all(type(value[k]) is int for k in fields) and value['budget_seconds']==7200
         and value['cleanup_reserve_seconds']==600 and value['deadline_monotonic_ns']-value['started_monotonic_ns']==7200*10**9
         and value['action_deadline_monotonic_ns']==value['started_monotonic_ns']+6600*10**9
         and value['deadline_unix']==value['start_unix']+7200
         and value['action_deadline_unix']==value['start_unix']+6600
         and value['started_monotonic_ns']<=now<value['action_deadline_monotonic_ns']
         and value['start_unix']<=unix<value['action_deadline_unix']
         and abs((now-value['started_monotonic_ns'])//10**9-(unix-value['start_unix']))<=2,
         'S08_C1_FINITE_BOOT_CLOCK_BOUND')
    selected=read(root/C1_SELECTION)
    need(value['expected']==selected['context']['expected'],'S08_C1_EXPECTED_ORIGINALS_CHANGED')
    need(value['maximum_height']==4096 and value['monitor_max_height']==4095 and value['max_ticks']==64
         and value['prior_ticks']==3 and value['trade_id']==C1_TRADE and value['command_id']==C1_COMMAND
         and value['native_command_id']==C1_NATIVE_COMMAND,'S08_C1_ORIGINAL_FINANCIAL_IDENTITIES')
    return value['deadline_monotonic_ns'],value['action_deadline_monotonic_ns']


def persist_c1_record(path,value):
    base.save(path,value)
    descriptor=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(descriptor)
    finally:os.close(descriptor)


def start_c1(selected):
    need(not os.path.lexists(ROOT/C1_SUPPLEMENT),'S08_C1_ALLOWANCE_ALREADY_CONSUMED')
    need(selected==c1_selection() and c1_stopped(ROOT)==selected['context']['stopped'],'S08_C1_CURRENT_FINAL_STOPPED_STATE')
    started=time.monotonic_ns();unix=int(time.time())
    value=dict(schema='cec-swaps-s08-c1-local-supplement-v1',root=str(ROOT),restored_owner=str(ROOT/'restored/bob'),
        selection_sha256=sha(ROOT/C1_SELECTION),original_parent_sha256=sha(ROOT/'controller-parent.json'),
        captured_policy_sha256=sha(ROOT/'recovery-inputs/monitor-policy.json'),
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),started_monotonic_ns=started,
        deadline_monotonic_ns=started+7200*10**9,action_deadline_monotonic_ns=started+6600*10**9,
        start_unix=unix,deadline_unix=unix+7200,action_deadline_unix=unix+6600,
        budget_seconds=7200,cleanup_reserve_seconds=600,trade_id=C1_TRADE,command_id=C1_COMMAND,
        native_command_id=C1_NATIVE_COMMAND,maximum_height=4096,monitor_max_height=4095,max_ticks=64,prior_ticks=3,
        current_stopped_verification=selected['context']['stopped'],expected=selected['context']['expected'])
    validate_c1_supplement(value)
    # A partial marker fails closed; no dependent service starts before file
    # and directory durability. O_EXCL forbids replaying or renewing this grant.
    persist_c1_record(ROOT/C1_SUPPLEMENT,value)
    return value


def retry_c1(selected):
    need(selected==c1_selection(),'S08_C1_RETRY_SAME_SELECTION')
    value=read(ROOT/C1_SUPPLEMENT)
    validate_c1_supplement(value)
    cleanups=[]
    for path in ROOT.glob('cleanup-*.json'):
        record=read(path)
        if record.get('scope')=='S08-C1':cleanups.append((record['cleanup_finished_monotonic_ns'],path,record))
    need(cleanups,'S08_C1_RETRY_NORMAL_STOP_REQUIRED')
    _,path,cleanup=max(cleanups,key=lambda row:row[0])
    rows=read(ROOT/'native/processes.json')['processes']
    need(cleanup['native_stop_complete'] is True and cleanup['success'] is False and cleanup['cleanup_overrun_seconds']==0
         and cleanup['original_parent_deadline_ns']==value['deadline_monotonic_ns']
         and len(rows)>=72 and all(r.get('terminal')=='STOPPED_PIDFD_EXIT_OBSERVED' for r in rows)
         and all(historical_owned_process_absent(pid) for pid in ({r['pid'] for r in rows}|{r['pid'] for r in cleanup['owned_children']})),
         'S08_C1_RETRY_CURRENT_STOPPED_STATE')
    # One explicit retry per completed stop. Reconciliation is a fresh read-only
    # owner phase before activation/tick; the same marker and grant are reused.
    retry_path=ROOT/('s08-c1-retry-'+sha(path)+'.json')
    need(not os.path.lexists(retry_path),'S08_C1_RETRY_STOP_ALREADY_CONSUMED')
    persist_c1_record(retry_path,dict(schema='cec-swaps-s08-c1-retry-v1',
        supplement_sha256=sha(ROOT/C1_SUPPLEMENT),cleanup_file=path.name,cleanup_sha256=sha(path),
        original_started_monotonic_ns=value['started_monotonic_ns'],deadline_monotonic_ns=value['deadline_monotonic_ns'],
        action_deadline_monotonic_ns=value['action_deadline_monotonic_ns'],checked_monotonic_ns=time.monotonic_ns()))
    return value


def selected_service_parent():
    if operational_selected():
        value=read(ROOT/OPERATIONAL_CLOCK);validate_operational_clock(value);return value
    if (ROOT/active_protected_selection_file()).exists():
        value=read(ROOT/active_protected_clock_file());validate_protected_claim_clock(value);return value
    if (ROOT/RETAINED_COMPLETION_SELECTION).exists():
        value=read(ROOT/RETAINED_COMPLETION_SUPPLEMENT);validate_retained_completion_supplement(value);return value
    if (ROOT/UNIT4_COMPLETION_SELECTION).exists():
        value=read(ROOT/UNIT4_COMPLETION_SUPPLEMENT);validate_unit4_completion_supplement(value);return value
    if (ROOT/UNIT4_SELECTION).exists():
        value=read(ROOT/UNIT4_SUPPLEMENT);validate_unit4_supplement(value);return value
    if (ROOT/UNIT3_SELECTION).exists():
        value=read(ROOT/UNIT3_SUPPLEMENT);validate_unit3_supplement(value);return value
    if (ROOT/UNIT2_QUERY_SELECTION).exists():
        value=read(ROOT/UNIT2_SUPPLEMENT);validate_unit2_supplement(value);return value
    if (ROOT/STARTUP_REISSUE_SELECTION).exists():
        value=read(ROOT/STARTUP_REISSUE_SUPPLEMENT);validate_startup_reissue_supplement(value);return value
    if (ROOT/C2R_SELECTION).exists():
        value=read(ROOT/C2R_SUPPLEMENT);validate_c2r_supplement(value);return value
    if (ROOT/C2_SELECTION).exists():
        value=read(ROOT/C2_SUPPLEMENT);validate_c2_supplement(value);return value
    if (ROOT/C1_SELECTION).exists():
        value=read(ROOT/C1_SUPPLEMENT)
        validate_c1_supplement(value)
        return value
    return read(ROOT/'controller-parent.json')


def require_c1_env(env):
    if operational_selected():
        require_operational_env(env);return
    if (ROOT/active_protected_selection_file()).exists():
        require_protected_claim_env(env);return
    if (ROOT/RETAINED_COMPLETION_SELECTION).exists():
        require_retained_completion_env(env);return
    if (ROOT/UNIT4_COMPLETION_SELECTION).exists():
        require_unit4_completion_env(env);return
    if (ROOT/UNIT4_SELECTION).exists():
        require_unit4_env(env);return
    if (ROOT/UNIT3_SELECTION).exists():
        require_unit3_env(env);return
    if (ROOT/UNIT2_QUERY_SELECTION).exists():
        require_unit2_query_env(env);return
    if (ROOT/STARTUP_REISSUE_SELECTION).exists():
        need(env.get('CEC_SWAPS_S08_STARTUP_REISSUE_SELECTION')==str(ROOT/STARTUP_REISSUE_SELECTION)
             and env.get('CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT')==str(ROOT/STARTUP_REISSUE_SUPPLEMENT)
             and env.get('CEC_SWAPS_S08_C2R_SELECTION')==str(ROOT/C2R_SELECTION)
             and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_','CEC_SWAPS_S08_C2R_'))
                         and key!='CEC_SWAPS_S08_C2R_SELECTION' for key in env),
             'S08_STARTUP_REISSUE_EXPLICIT_CURRENT_AUTHORITY')
        need(env['CEC_SWAPS_S08_PHASE'] in ('startup-reissue-preflight','startup-reissue-continue','snapshot','command','transfer'),
             'S08_STARTUP_REISSUE_EXACT_PHASES_ONLY')
        validate_startup_reissue_supplement(read(ROOT/STARTUP_REISSUE_SUPPLEMENT))
        if startup_reissue_execution_path() is not None:
            need(env.get('CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION')==str(startup_reissue_execution_path()),'S08_STARTUP_EXPLICIT_EXECUTION_CORRECTION')
            validate_startup_reissue_execution(read(startup_reissue_execution_path()))
        else:need('CEC_SWAPS_S08_STARTUP_REISSUE_EXECUTION_CORRECTION' not in env,'S08_STARTUP_UNSELECTED_EXECUTION_CORRECTION')
        return
    if (ROOT/C2R_SELECTION).exists():
        need(env.get('CEC_SWAPS_S08_C2R_SELECTION')==str(ROOT/C2R_SELECTION)
             and env.get('CEC_SWAPS_S08_C2R_SUPPLEMENT')==str(ROOT/C2R_SUPPLEMENT)
             and not any(key.startswith(('CEC_SWAPS_S08_C1_','CEC_SWAPS_S08_C2_')) for key in env),'S08_C2R_EXPLICIT_SERVICE_AUTHORITY')
        need(env['CEC_SWAPS_S08_PHASE'] in ('c2r-recovery-preflight','c2r-recovery-continue','c2r-consumption-reconcile','snapshot','command','transfer'),
             'S08_C2R_EXACT_RECOVERY_PHASES_ONLY')
        validate_c2r_supplement(read(ROOT/C2R_SUPPLEMENT))
        if 'CEC_SWAPS_S08_C2R_QUERY_SELECTION' in env:
            need(env['CEC_SWAPS_S08_C2R_QUERY_SELECTION']==str(ROOT/C2R_QUERY_SELECTION)
                 and env['CEC_SWAPS_S08_PHASE']=='c2r-consumption-reconcile','S08_C2R_QUERY_ENV_NO_FINANCIAL_PHASE')
            validate_c2r_query_selection(read(ROOT/C2R_QUERY_SELECTION))
        if (ROOT/C2R_EXECUTION).exists():
            need(env.get('CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION')==str(ROOT/C2R_EXECUTION),'S08_C2R_EXPLICIT_EXECUTION_CORRECTION')
            validate_c2r_execution(read(ROOT/C2R_EXECUTION))
        else:need('CEC_SWAPS_S08_C2R_EXECUTION_CORRECTION' not in env,'S08_C2R_UNSELECTED_EXECUTION_CORRECTION')
        return
    if (ROOT/C2_SELECTION).exists():
        need(env.get('CEC_SWAPS_S08_C2_SELECTION')==str(ROOT/C2_SELECTION)
             and env.get('CEC_SWAPS_S08_C2_SUPPLEMENT')==str(ROOT/C2_SUPPLEMENT)
             and not any(key.startswith('CEC_SWAPS_S08_C1_') for key in env),'S08_C2_EXPLICIT_SERVICE_AUTHORITY')
        need(env['CEC_SWAPS_S08_PHASE'] in ('completion-authorize','completion-continue','snapshot','command','transfer'),
             'S08_C2_EXISTING_COMPLETION_PHASES_ONLY')
        validate_c2_supplement(read(ROOT/C2_SUPPLEMENT))
        if (ROOT/C2_EXECUTION).exists():
            need(env.get('CEC_SWAPS_S08_C2_EXECUTION_CORRECTION')==str(ROOT/C2_EXECUTION),'S08_C2_EXPLICIT_EXECUTION_CORRECTION')
            validate_c2_execution(read(ROOT/C2_EXECUTION))
        else:need('CEC_SWAPS_S08_C2_EXECUTION_CORRECTION' not in env,'S08_C2_UNSELECTED_EXECUTION_CORRECTION')
        return
    if (ROOT/C1_SELECTION).exists():
        need(env.get('CEC_SWAPS_S08_C1_SUPPLEMENT')==str(ROOT/C1_SUPPLEMENT),
             'S08_C1_EXPLICIT_SERVICE_SUPPLEMENT')
        validate_c1_supplement(read(ROOT/C1_SUPPLEMENT))
    else:need('CEC_SWAPS_S08_C1_SUPPLEMENT' not in env,'S08_C1_UNSELECTED_SERVICE_SUPPLEMENT')
    if (ROOT/C1_EXECUTION).exists():
        need(env.get('CEC_SWAPS_S08_C1_EXECUTION_CORRECTION')==str(ROOT/C1_EXECUTION),'S08_C1_EXPLICIT_EXECUTION_CORRECTION')
        validate_c1_execution(read(ROOT/C1_EXECUTION),require_consumed=True)
    else:need('CEC_SWAPS_S08_C1_EXECUTION_CORRECTION' not in env,'S08_C1_UNSELECTED_EXECUTION_CORRECTION')
    if (ROOT/C1_AUTHORITY).exists():
        need(env.get('CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION')==str(ROOT/C1_AUTHORITY),'S08_C1_EXPLICIT_AUTHORITY_CORRECTION')
        validate_c1_authority(read(ROOT/C1_AUTHORITY),require_consumed=True)
    else:need('CEC_SWAPS_S08_C1_AUTHORITY_CORRECTION' not in env,'S08_C1_UNSELECTED_AUTHORITY_CORRECTION')
    if (ROOT/C1_PREPROOF).exists():
        need(env.get('CEC_SWAPS_S08_C1_PREPROOF_CORRECTION')==str(ROOT/C1_PREPROOF),'S08_C1_EXPLICIT_PREPROOF_CORRECTION')
        validate_c1_preproof(read(ROOT/C1_PREPROOF),require_consumed=True)
    else:need('CEC_SWAPS_S08_C1_PREPROOF_CORRECTION' not in env,'S08_C1_UNSELECTED_PREPROOF_CORRECTION')


def require_c1_request(name,request):
    if name=='transfer':
        need(request['label']=='native-onward' and request['owner']==1 and request['recipient']==0
             and request['asset_hex']==CEC and request['amount']==39 and request['fee']==1,
             'S08_C1_EXACT_ONWARD_REQUEST')
    else:
        op=request['operation']
        need(request['owner']==1 and op['op']=='external' and op['trade_id_hex']==C1_TRADE
             and op['operation']=={'operation':'abort'},'S08_C1_OBSERVATION_ONLY_COMMAND')


def require_protected_tail_request(name, request, query_file=None):
    require_c1_request(name, request)
    if name == 'command':
        need(request['label'] == 'final-external-bob', 'S08_PROTECTED_FINAL_BOB_OBSERVATION_ONLY')
        return
    query = read(ROOT/(active_protected_query_file() if query_file is None else query_file))
    snapshot = read(ROOT/'s08-native-payout-reopened-owner-1-snapshot.json')
    payout = [note for note in snapshot['notes'] if note['origin'] == query['transaction_id_hex']
              and note['asset'] == CEC and int(note['amount']) == 40 and note['index'] == 0]
    need(len(payout) == 1 and payout[0]['eligible'] and not payout[0]['spent']
         and request['required_input'] == payout[0]['nullifier'], 'S08_PROTECTED_EXACT_CLAIM_PAYOUT_ONLY')


def require_service_selection(selection):
    if 'operational_run_ordinal' in selection:select_further_operational_run(selection['operational_run_ordinal'])
    if selection.get('operational_store_correction') is True:select_operational_store_correction()
    if OPERATIONAL_RUN_ORDINAL==14:
        need(selection.get('ns3_prestart_correction')==dict(path=str(ROOT/OPERATIONAL_NS3_PRESTART_CORRECTION),
             sha256_hex=OPERATIONAL_NS3_PRESTART_CORRECTION_SHA),'S08_NS3_CORE_PRESTART_CORRECTION_PIN')
        ns3_prestart_artifact_correction()
    if OPERATIONAL_RUN_ORDINAL==15:
        need(selection.get('ns4_prestart_correction')==dict(path=str(ROOT/OPERATIONAL_NS4_PRESTART_CORRECTION),
             sha256_hex=OPERATIONAL_NS4_PRESTART_CORRECTION_SHA),'S08_NS4_CORE_PRESTART_CORRECTION_PIN')
        ns4_prestart_artifact_correction()
    if selection.get('operational_tail_only') is True:select_operational_tail();completed_operational_claim()
    if OPERATIONAL_STORE_CORRECTED:operational_store_correction(require_used=True)
    if selection.get('timing_host_correction') is not None:timing_host_correction(selection['timing_host_correction'],require_used=True)
    sdk=selection.get('tail_sdk_correction')
    if sdk is not None:tail_sdk_correction(sdk,require_used=True)
    pin=selection.get('operational_probe_correction')
    if pin is not None:operational_probe_correction(pin,require_used=True)
    need(OPERATIONAL_RUN_ORDINAL>=6 or pin is not None or not os.path.lexists(ROOT/OPERATIONAL_PROBE_CORRECTION),
         'S08_PROBE_CORE_REQUIRES_CORRECTION_PIN')
    if operational_selected():
        selected=operational_selection();_,action=validate_operational_clock(read(ROOT/OPERATIONAL_CLOCK))
        need(not selection.get('query_only',False) and selection['operational_selection_sha256']==sha(ROOT/OPERATIONAL_SELECTION)
             and selection['operational_permit_sha256']==selected['permit']['sha256_hex']
             and selection['parent_sha256']==sha(ROOT/OPERATIONAL_CLOCK) and selection['deadline_monotonic_ns']==action,
             'S08_OPERATIONAL_EXACT_CORE_PARENT');return
    if (ROOT/active_protected_selection_file()).exists():
        _,action=validate_protected_claim_clock(read(ROOT/active_protected_clock_file()))
        need(not selection.get('query_only',False) and selection['protected_claim_selection_sha256']==sha(ROOT/active_protected_selection_file())
             and selection['parent_sha256']==sha(ROOT/active_protected_clock_file()) and selection['deadline_monotonic_ns']==action,'S08_PROTECTED_EXACT_CORE_PARENT')
        return
    if (ROOT/RETAINED_COMPLETION_SELECTION).exists():
        _,action=validate_retained_completion_supplement(read(ROOT/RETAINED_COMPLETION_SUPPLEMENT))
        need(not selection.get('query_only',False) and selection['retained_completion_selection_sha256']==sha(ROOT/RETAINED_COMPLETION_SELECTION)
             and selection['parent_sha256']==sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT) and selection['deadline_monotonic_ns']==action,'S08_RETAINED_TIME_EXACT_CORE_PARENT')
        if (ROOT/RETAINED_EXECUTION).exists():
            retained_execution_selection(check_retained=False)
            need(selection['retained_execution_sha256']==sha(ROOT/RETAINED_EXECUTION),'S08_RETAINED_EXECUTION_EXACT_CORE_SOFTWARE')
        return
    if (ROOT/UNIT4_COMPLETION_SELECTION).exists():
        _,action=validate_unit4_completion_supplement(read(ROOT/UNIT4_COMPLETION_SUPPLEMENT))
        need(not selection.get('query_only',False) and selection['unit4_completion_selection_sha256']==sha(ROOT/UNIT4_COMPLETION_SELECTION)
             and selection['parent_sha256']==sha(ROOT/UNIT4_COMPLETION_SUPPLEMENT) and selection['deadline_monotonic_ns']==action,'S08_UNIT4_COMPLETION_EXACT_SERVICE_PARENT')
        if (ROOT/UNIT4_POSTPROOF_SELECTION).exists():
            unit4_postproof_selection(check_retained=False)
            need(selection['unit4_postproof_selection_sha256']==sha(ROOT/UNIT4_POSTPROOF_SELECTION),'S08_POSTPROOF_EXACT_SERVICE_SOFTWARE')
        return
    if (ROOT/UNIT4_SELECTION).exists():
        _,action=validate_unit4_supplement(read(ROOT/UNIT4_SUPPLEMENT))
        need(not selection.get('query_only',False) and selection['unit4_selection_sha256']==sha(ROOT/UNIT4_SELECTION)
             and selection['parent_sha256']==sha(ROOT/UNIT4_SUPPLEMENT) and selection['deadline_monotonic_ns']==action,'S08_UNIT4_EXACT_SERVICE_PARENT')
        if unit4_execution(check_retained=False) is not None:need(selection['unit4_execution_sha256']==sha(ROOT/UNIT4_EXECUTION),'S08_UNIT4_EXACT_SERVICE_CORRECTION')
        return
    if (ROOT/UNIT3_SELECTION).exists():
        _,action=validate_unit3_supplement(read(ROOT/UNIT3_SUPPLEMENT))
        need(not selection.get('query_only',False) and selection['unit3_selection_sha256']==sha(ROOT/UNIT3_SELECTION)
             and selection['parent_sha256']==sha(ROOT/UNIT3_SUPPLEMENT) and selection['deadline_monotonic_ns']==action,'S08_UNIT3_EXACT_SERVICE_PARENT')
        if unit3_execution() is not None:need(selection['unit3_execution_sha256']==sha(ROOT/UNIT3_EXECUTION),'S08_UNIT3_EXACT_SERVICE_CORRECTION')
        return
    if (ROOT/UNIT2_QUERY_SELECTION).exists():
        _,action=validate_unit2_supplement(read(ROOT/UNIT2_SUPPLEMENT))
        need(selection.get('query_only') is True and selection['unit2_query_selection_sha256']==sha(ROOT/UNIT2_QUERY_SELECTION)
             and selection['parent_sha256']==sha(ROOT/UNIT2_SUPPLEMENT) and selection['deadline_monotonic_ns']==action,
             'S08_UNIT2_QUERY_ONLY_SERVICE_SELECTION');return
    if (ROOT/STARTUP_REISSUE_SELECTION).exists():
        value=read(ROOT/STARTUP_REISSUE_SUPPLEMENT);_,action=validate_startup_reissue_supplement(value)
        need(selection['deadline_monotonic_ns']==action and selection['parent_sha256']==sha(ROOT/STARTUP_REISSUE_SUPPLEMENT)
             and selection['startup_reissue_selection_sha256']==sha(ROOT/STARTUP_REISSUE_SELECTION),'S08_STARTUP_REISSUE_EXACT_SERVICE_PARENT')
        if startup_reissue_execution_path() is not None:
            validate_startup_reissue_execution(read(startup_reissue_execution_path()))
            need(selection['startup_reissue_execution_sha256']==sha(startup_reissue_execution_path()),'S08_STARTUP_EXACT_SERVICE_EXECUTION_CORRECTION')
        return
    if (ROOT/C2R_SELECTION).exists():
        value=read(ROOT/C2R_SUPPLEMENT);_,action=validate_c2r_supplement(value)
        need(selection['deadline_monotonic_ns']==action and selection['parent_sha256']==sha(ROOT/C2R_SUPPLEMENT)
             and selection['c2r_selection_sha256']==sha(ROOT/C2R_SELECTION),'S08_C2R_EXACT_SERVICE_DEADLINE')
        if selection.get('query_only'):
            validate_c2r_query_selection(read(ROOT/C2R_QUERY_SELECTION))
            need(selection['query_selection_sha256']==sha(ROOT/C2R_QUERY_SELECTION),'S08_C2R_QUERY_SERVICE_SELECTION_PIN')
        if (ROOT/C2R_EXECUTION).exists():
            validate_c2r_execution(read(ROOT/C2R_EXECUTION))
            need(selection['c2r_execution_correction_sha256']==sha(ROOT/C2R_EXECUTION),'S08_C2R_EXACT_SERVICE_EXECUTION_CORRECTION')
        return
    if (ROOT/C2_SELECTION).exists():
        value=read(ROOT/C2_SUPPLEMENT);_,action=validate_c2_supplement(value)
        need(selection['deadline_monotonic_ns']==action and selection['parent_sha256']==sha(ROOT/C2_SUPPLEMENT)
             and selection['c2_selection_sha256']==sha(ROOT/C2_SELECTION),'S08_C2_EXACT_SERVICE_DEADLINE')
        if (ROOT/C2_EXECUTION).exists():
            validate_c2_execution(read(ROOT/C2_EXECUTION))
            need(selection['execution_correction_sha256']==sha(ROOT/C2_EXECUTION),'S08_C2_EXACT_EXECUTION_CORRECTION')
        return
    parent=selected_service_parent()
    deadline=parent.get('action_deadline_monotonic_ns',parent['deadline_monotonic_ns'])
    name=C1_SUPPLEMENT if (ROOT/C1_SELECTION).exists() else 'controller-parent.json'
    need(selection['deadline_monotonic_ns']==deadline and selection['parent_sha256']==sha(ROOT/name),
         'S08_EXACT_SERVICE_PARENT_PROPAGATION')
    if (ROOT/C1_EXECUTION).exists():
        validate_c1_execution(read(ROOT/C1_EXECUTION),require_consumed=True)
        need(selection['execution_correction_sha256']==sha(ROOT/C1_EXECUTION),'S08_C1_SERVICE_EXECUTION_CORRECTION_PIN')
    if (ROOT/C1_AUTHORITY).exists():
        validate_c1_authority(read(ROOT/C1_AUTHORITY),require_consumed=True)
        need(selection['authority_correction_sha256']==sha(ROOT/C1_AUTHORITY),'S08_C1_SERVICE_AUTHORITY_CORRECTION_PIN')
    if (ROOT/C1_PREPROOF).exists():
        validate_c1_preproof(read(ROOT/C1_PREPROOF),require_consumed=True)
        need(selection['preproof_correction_sha256']==sha(ROOT/C1_PREPROOF),'S08_C1_SERVICE_PREPROOF_CORRECTION_PIN')



class Journey(native.Journey):
    def __init__(self,query_only=False,unit2_query=False,unit3=False,unit4=False,unit4_completion=False,postproof=False,protected=False,readiness=False,startup_controller_sha256=None,release=False,release_execution=False,handover=False,handover_time=False,handover_time_startup=False,operational=False):
        need(operational is operational_selected(),'S08_OPERATIONAL_EXPLICIT_ACTION')
        if operational:
            need(not any((query_only,unit2_query,unit3,unit4,unit4_completion,postproof,protected,readiness,release,release_execution,handover,handover_time,handover_time_startup)),'S08_OPERATIONAL_ONLY_ENTRY')
            self._init_operational();return
        need(handover_time_startup is protected_handover_time_startup_selected() and (not handover_time_startup or handover_time), 'S08_HANDOVER_TIME_STARTUP_EXPLICIT_ACTION')
        need(handover_time is protected_handover_time_selected() and (not handover_time or handover), 'S08_HANDOVER_TIME_EXPLICIT_ACTION')
        need(handover is protected_handover_selected() and (not handover or protected), 'S08_HANDOVER_EXPLICIT_ACTION')
        need(release_execution is protected_release_execution_selected() and (not release_execution or release), 'S08_RELEASE_EXECUTION_EXPLICIT_ACTION')
        need(release is protected_release_selected() and (not release or protected), 'S08_PROTECTED_RELEASE_EXPLICIT_ACTION')
        need(readiness is protected_readiness_selected() and (not readiness or protected), 'S08_PROTECTED_READINESS_EXPLICIT_ACTION')
        need(not (ROOT/active_protected_selection_file()).exists() or protected,'S08_PROTECTED_EXPLICIT_ACTION')
        need(not protected or (postproof and unit4_completion),'S08_PROTECTED_EXACT_ORIGINAL_ENTRY')
        self.protected_claim=protected_claim_selection(readiness=readiness,release=release,execution=release_execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup) if protected else None
        self.readiness_startup_correction = None
        if startup_controller_sha256 is not None:
            need(readiness and not release and re.fullmatch('[0-9a-f]{64}',startup_controller_sha256)
                 and startup_controller_sha256 == sha(C/'scripts/swaps-s08.py')
                 and not os.path.lexists(ROOT/READINESS_STARTUP_CORRECTION), 'S08_READINESS_STARTUP_EXACT_REVIEWED_CONTROLLER_ONCE')
            validate_protected_claim_clock(read(ROOT/PROTECTED_READINESS_CLOCK))
            self.readiness_startup_correction = dict(controller_sha256=startup_controller_sha256,
                stopped=protected_readiness_startup_stopped(self.protected_claim))
        need(not (ROOT/RETAINED_COMPLETION_SELECTION).exists() or postproof,'S08_RETAINED_TIME_EXPLICIT_ACTION')
        need(not (ROOT/UNIT4_POSTPROOF_SELECTION).exists() or postproof,'S08_POSTPROOF_EXPLICIT_ACTION')
        need(not postproof or unit4_completion,'S08_POSTPROOF_CURRENT_COMPLETION_CLOCK_ONLY')
        self.postproof=(self.protected_claim or (retained_completion_selection() if (ROOT/RETAINED_COMPLETION_SELECTION).exists() else unit4_postproof_selection())) if postproof else None
        self.postproof_correction=retained_execution_selection() if postproof and not protected and (ROOT/RETAINED_EXECUTION).exists() else None
        need(not (ROOT/UNIT4_COMPLETION_SELECTION).exists() or unit4_completion,'S08_UNIT4_COMPLETION_EXPLICIT_TIME_ACTION')
        self.unit4_completion=unit4_completion
        need(not (ROOT/UNIT4_SELECTION).exists() or unit4 or unit4_completion,'S08_UNIT4_EXPLICIT_NEW_ACTION')
        self.unit4=unit4 or unit4_completion
        need(sum((query_only,unit2_query,unit3,unit4,unit4_completion))<=1 and (not (ROOT/UNIT3_SELECTION).exists() or unit3 or unit4 or unit4_completion),'S08_UNIT3_REQUIRES_EXPLICIT_AMENDMENT_ACTION')
        need(not (query_only and unit2_query) and (not (ROOT/UNIT2_QUERY_SELECTION).exists() or unit2_query or unit3 or unit4 or unit4_completion),'S08_UNIT2_REQUIRES_EXPLICIT_QUERY_ACTION')
        self.unit3=unit4_completion_selection() if unit4_completion else unit4_selection() if unit4 else unit3_selection() if unit3 else None
        self.unit3_correction=unit4_execution() if unit4 else unit3_execution() if unit3 else None
        self.unit2_query=unit2_query_selection() if unit2_query else None
        self.plan = policy(ROOT/'reviewed-plan.json')
        runtime = read(ROOT/'runtime.json')
        need(runtime.get('schema') == 'cec-swaps-s08-runtime-v1','S08_RUNTIME')
        artifacts = module('swaps_s08_running_artifacts',C/'scripts/cec_artifacts.py')
        store = artifacts.Store(create=False)
        self.startup_reissue=startup_reissue_selection() if (ROOT/STARTUP_REISSUE_SELECTION).exists() else None
        self.startup_execution=startup_reissue_execution_selection() if self.unit2_query is None and self.unit3 is None and startup_reissue_execution_path() is not None else None
        need(not (query_only and self.startup_reissue is not None),'S08_STARTUP_REISSUE_CANNOT_BORROW_QUERY_CLOCK')
        self.query_only=query_only or unit2_query
        self.query_selection=c2r_query_selection() if query_only else None
        self.c2r=(read(ROOT/C2R_SELECTION) if self.startup_reissue is not None else c2r_selection()) if (ROOT/C2R_SELECTION).exists() else None
        self.c2r_execution=c2r_execution_selection() if self.startup_reissue is None and (ROOT/C2R_EXECUTION).exists() else None
        self.c2=(read(ROOT/C2_SELECTION) if self.c2r is not None else c2_selection()) if (ROOT/C2_SELECTION).exists() else None
        self.c2_execution=c2_execution_selection() if self.c2r is None and (ROOT/C2_EXECUTION).exists() else None
        self.c1=(ROOT/C1_SELECTION).exists()
        self.c1_execution=c1_execution_selection() if self.c2 is None and (ROOT/C1_EXECUTION).exists() else None
        self.c1_authority=c1_authority_selection() if self.c2 is None and (ROOT/C1_AUTHORITY).exists() else None
        self.c1_preproof=c1_preproof_selection() if self.c2 is None and (ROOT/C1_PREPROOF).exists() else None
        self.startup_correction=(ROOT/POST_ACTIVATION_STARTUP_CORRECTION).exists()
        self.post_activation_correction=(ROOT/POST_ACTIVATION_CORRECTION).exists()
        self.post_import_correction=(ROOT/POST_IMPORT_CORRECTION).exists() and not self.post_activation_correction
        self.funded_profile_correction=(ROOT/FUNDED_PROFILE_CORRECTION).exists() and not self.post_import_correction and not self.post_activation_correction
        self.funded_monitor_correction=(ROOT/FUNDED_MONITOR_CORRECTION).exists() and not self.funded_profile_correction and not self.post_import_correction and not self.post_activation_correction
        self.core_executor_correction=(ROOT/CORE_EXECUTOR_CORRECTION).exists() and not self.funded_monitor_correction and not self.funded_profile_correction and not self.post_import_correction and not self.post_activation_correction
        self.core_launch_correction=(ROOT/CORE_LAUNCH_CORRECTION).exists() and not self.core_executor_correction and not self.funded_monitor_correction and not self.funded_profile_correction and not self.post_import_correction and not self.post_activation_correction
        self.bob_route_correction=(ROOT/BOB_ROUTE_CORRECTION).exists() and not self.core_launch_correction and not self.core_executor_correction and not self.funded_monitor_correction and not self.funded_profile_correction and not self.post_import_correction and not self.post_activation_correction
        correction=self.c2 if self.c2 is not None else c1_selection() if self.c1 else post_activation_selection() if self.post_activation_correction else post_import_selection() if self.post_import_correction else funded_profile_selection() if self.funded_profile_correction else funded_monitor_selection() if self.funded_monitor_correction else (core_executor_selection() if self.core_executor_correction else (core_launch_selection() if self.core_launch_correction else (bob_route_selection() if self.bob_route_correction else (preterms_selection() if (ROOT/PRETERMS_CORRECTION).exists() else None))))
        if self.c2r is not None:correction=self.c2r
        if self.c2r_execution is not None:correction=self.c2r_execution
        if self.query_selection is not None:correction=self.query_selection
        if self.startup_reissue is not None:correction=self.startup_reissue
        if self.startup_execution is not None:correction=self.startup_execution
        if self.c2_execution is not None:correction=self.c2_execution
        if self.c1_execution is not None:correction=self.c1_execution
        if self.c1_authority is not None:correction=self.c1_authority
        if self.c1_preproof is not None:correction=self.c1_preproof
        if self.unit2_query is not None:correction=self.unit2_query
        if self.unit3 is not None:correction=self.postproof_correction or self.postproof or self.unit3_correction or self.unit3
        self.preterms_correction=correction
        selected_runtime=runtime['runtime_build'] if correction is None else correction['runtime_build']
        selected_workers=runtime['worker_build'] if correction is None else correction['worker_build']
        _,build = base.validated_build_selection(store,selected_runtime)
        _,workers = base.validated_build_selection(store,selected_workers)
        if correction is not None:
            original=read(ROOT/'artifact-bindings.json')
            if self.c2 is not None:
                previous=read(ROOT/(PROTECTED_HANDOVER_TIME_SELECTION if handover_time_startup else PROTECTED_HANDOVER_SELECTION if handover_time else PROTECTED_RELEASE_EXECUTION_SELECTION if handover else PROTECTED_RELEASE_SELECTION if release_execution else PROTECTED_READINESS_SELECTION if release else PROTECTED_SELECTION if readiness else RETAINED_EXECUTION)) if self.protected_claim else self.postproof if self.postproof_correction else self.unit3 if self.postproof else read(ROOT/UNIT4_EXECUTION) if self.unit4_completion else (self.unit3 if self.unit3_correction is not None else read(ROOT/UNIT3_EXECUTION) if (ROOT/UNIT3_EXECUTION).exists() else read(ROOT/UNIT3_SELECTION)) if self.unit4 else (self.unit3 if self.unit3_correction is not None else read(ROOT/UNIT2_QUERY_SELECTION)) if self.unit3 is not None else read(ROOT/STARTUP_REISSUE_EXECUTION_2) if self.unit2_query is not None else self.startup_reissue if self.startup_execution is not None else read(ROOT/C2R_EXECUTION) if self.startup_reissue is not None else self.c2r if self.query_selection is not None or self.c2r_execution is not None else read(ROOT/C2_EXECUTION) if self.c2r is not None else self.c2 if self.c2_execution is not None else read(ROOT/C1_PREPROOF)
                current=self.postproof_correction or self.postproof or self.unit3_correction or self.unit3 or self.unit2_query or self.startup_execution or self.startup_reissue or self.query_selection or self.c2r_execution or self.c2r or self.c2_execution or self.c2
                _,old_runtime=base.validated_build_selection(store,previous['runtime_build'])
                _,old_workers=base.validated_build_selection(store,previous['worker_build'])
                if self.postproof_correction is not None:require_only_wallet_test_changed(old_runtime,old_workers,build,workers)
                elif self.protected_claim is not None or self.startup_reissue is not None or self.query_selection is not None or self.c2r_execution is not None:require_c2r_execution_roles(old_runtime,old_workers,build,workers)
                else:require_c1_authority_roles(old_runtime,old_workers,build,workers)
                _,auditor=base.validated_build_selection(store,current['supplemental_build'])
                need(auditor['provenance']==build['provenance'] and auditor['roles']['supplemental_verifier']['sha256']==current['supplemental_verifier']['sha256_hex'],
                     'S08_C2_SOURCE_BOUND_SUPPLEMENTAL')
            elif self.c1_authority is not None:
                previous=self.c1_authority if self.c1_preproof is not None else self.c1_execution
                current=self.c1_preproof or self.c1_authority
                _,prior_runtime=base.validated_build_selection(store,previous['runtime_build'])
                _,prior_workers=base.validated_build_selection(store,previous['worker_build'])
                require_c1_authority_roles(prior_runtime,prior_workers,build,workers)
                _,auditor=base.validated_build_selection(store,current['supplemental_build'])
                need(auditor['provenance']==build['provenance'] and auditor['roles']['supplemental_verifier']['sha256']==current['supplemental_verifier']['sha256_hex'],
                     'S08_C1_AUTHORITY_SOURCE_BOUND_SUPPLEMENTAL')
            elif self.c1_execution is not None:
                prior=c1_selection()
                _,prior_runtime=base.validated_build_selection(store,prior['runtime_build'])
                _,prior_workers=base.validated_build_selection(store,prior['worker_build'])
                require_c1_execution_roles(original,prior_runtime,prior_workers,build,workers,self.c1_execution['supplemental_verifier'])
            elif self.c1:require_c1_roles(original['runtime'],original['workers'],build,workers)
            elif self.post_import_correction or self.post_activation_correction:require_post_import_sdk_changes(original['runtime'],original['workers'],build,workers)
            else:require_only_wallet_test_changed(original['runtime'],original['workers'],build,workers)
        need(set(build['roles']) == RUNTIME and set(workers['roles']) == WORKERS
             and build['provenance'] == workers['provenance'],'S08_MATCHING_ROLE_PROVENANCE')
        source_files = build['provenance']['source_files']
        if self.readiness_startup_correction is not None:
            self.readiness_startup_correction['previous_controller_sha256'] = source_files['scripts/swaps-s08.py']['sha256']
            need(self.readiness_startup_correction['previous_controller_sha256'] != startup_controller_sha256,
                 'S08_READINESS_STARTUP_NEW_REVIEWED_CONTROLLER')
        for name,row in source_files.items():
            expected_sha = startup_controller_sha256 if name == 'scripts/swaps-s08.py' and self.readiness_startup_correction is not None else row['sha256']
            need(sha(C/name) == expected_sha,'S08_FROZEN_SOURCE')
        for name,digest in build['provenance']['cargo_locks'].items():
            need(sha(C/name) == digest,'S08_FROZEN_CARGO_LOCK')
        expected = {n:dict(path=str(store.object(v['sha256'])),sha256_hex=v['sha256']) for n,v in workers['roles'].items()}
        expected['helper'] = dict(path=str(store.object(build['roles']['helper']['sha256'])),sha256_hex=build['roles']['helper']['sha256'])
        if (ROOT/RETAINED_COMPLETION_SELECTION).exists():expected['wallet']=dict(path=str(store.object(build['roles']['wallet']['sha256'])),sha256_hex=build['roles']['wallet']['sha256'])
        if self.c2 is not None:expected['supplemental_verifier']=(self.postproof_correction or self.postproof or self.unit3_correction or self.unit3 or self.unit2_query or self.startup_execution or self.startup_reissue or self.query_selection or self.c2r_execution or self.c2r or self.c2_execution or self.c2)['supplemental_verifier']
        elif self.c1_execution is not None:
            expected['supplemental_verifier']=(self.c1_preproof or self.c1_authority or self.c1_execution)['supplemental_verifier']
        if correction is None:
            need(runtime['roles'] == expected,'S08_FROZEN_ROLE_BINDING')
        else:
            need(correction['roles'] == expected,'S08_EXACT_CORRECTION_SELECTED_ROLES')
            if self.c2 is None and self.c1_execution is None:require_corrected_fixture_roles(runtime['roles'],expected,self.c1)
        need(runtime['escrow_worker'] == expected['escrow'],'S08_FROZEN_ESCROW_ROLE')
        base.Journey.__init__(self)
        if correction is not None:self.roles=expected
        self.active_indices = [0,1,2,3]
        self.sandbox = None
        self.total_deadline_ns = None
        self.capture.deadline_ns = time.monotonic_ns()+1800*10**9

    def _init_operational(self):
        self.operational_selection=operational_selection(check_builds=True)
        self.plan=policy(ROOT/'reviewed-plan.json')
        # The original managed run supplies unchanged service paths and private
        # ownership. Only the explicitly pinned current workers are overlaid.
        base.Journey.__init__(self)
        self.roles=operational_roles(read(ROOT/OPERATIONAL_ROLES));self.coordinator=self.roles['provider']
        with operational_environment_scope():
            self.operational_extension=VerifiedOperationalExtension.from_run(self.run)
        self.operational_context=read(ROOT/PROTECTED_HANDOVER_TIME_STARTUP_SELECTION)['context']
        self.active_indices=[0,1,2,3];self.sandbox=None;self.total_deadline_ns=None
        self.capture.deadline_ns=time.monotonic_ns()+1800*10**9
        self.c1=True;self.unit4_completion=False;self.unit4=False
        self.post_activation_correction=False;self.protected_claim=None;self.postproof=None
        self.postproof_correction=None;self.startup_reissue=None;self.c2r=None;self.c2=None
        self.unit3=None;self.query_only=False;self.unit2_query=None

    def enroll_parent(self):
        # A second `run` cannot reset an old allowance or repeat a financial
        # command. Any uncertain failure needs explicit separate owner work.
        parent = ROOT/'controller-parent.json'
        need(not os.path.lexists(parent),'S08_FRESH_CONTROLLER_ONCE')
        started = time.monotonic_ns()
        self.total_deadline_ns = started+self.plan['controller_seconds']*10**9
        exact(parent,base.encoded(dict(schema='cec-swaps-s08-parent-v1',
            boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            started_monotonic_ns=started,deadline_monotonic_ns=self.total_deadline_ns,
            budget_seconds=self.plan['controller_seconds'],cleanup_reserve_seconds=self.plan['cleanup_reserve_seconds'])))
        self.capture.deadline_ns = self.total_deadline_ns-self.plan['cleanup_reserve_seconds']*10**9
        self.recovery_deadline_ns = self.capture.deadline_ns

    def native_height_bounds(self):
        selected=getattr(self,'operational_extension',None)
        return (4096,4095) if selected is None else operational_extension_height_bounds(selected)

    # Reuse the measured catch-up-first and fresh-authority-window ordering.
    financial_ready = previous.Journey.financial_ready

    def step(self,name,height=None,release=False,completed_without_ready=False,**extra):
        target = max(1,self.height()-1) if height is None else height
        need(0 < target < self.native_height_bounds()[1],'S08_FINITE_CUT')
        self.until(self.height,lambda h:h>target,'S08_SIGNED_SUCCESSOR',seconds=240)
        if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and name=='command':
            self.start_obs2_public_source()
        else:
            self.history(target+1); self.start_recovery_history(target+1)
        def ready(deadline):
            need(all(self.api(i,'get_health')['height'] >= target for i in self.active_indices),'S08_ORIGINAL_FOUR')
            self.financial_ready(deadline)
        if self.sandbox is not None and 'CEC_SWAPS_S08_REQUEST' in extra and read(extra['CEC_SWAPS_S08_REQUEST'])['owner'] == 1:
            self.sandbox.sync_input(Path(extra['CEC_SWAPS_S08_REQUEST']).relative_to(ROOT))
        try:
            phase(self.capture,self.roles,name,target,native_ready=ready if release else None,completed_without_ready=completed_without_ready,**extra)
        except BaseException as primary:
            if self.sandbox is not None:self.sandbox.collect_after_phase(primary)
            raise
        else:
            if self.sandbox is not None:self.sandbox.collect_after_phase()

    def snapshot(self,name,owners=(0,1,2),height=None):
        paths = [ROOT/f's08-{name}-reopened-owner-{n}-snapshot.json' for n in owners]
        audits = [ROOT/'results'/f'state-{name}-{n}.json' for n in owners]
        present = [p.exists() for p in (*paths,*audits)]
        if any(present) and not all(present) and OPERATIONAL_TAIL_ONLY:
            need(all(not audit.exists() or path.exists() for path,audit in zip(paths,audits)),
                 'S08_TAIL_AUDIT_WITHOUT_ORIGINAL_SNAPSHOT')
            retained=[read(path) for path in paths if path.exists()]
            need(retained and len({(row['height'],row['state_hash']) for row in retained})==1,
                 'S08_TAIL_PARTIAL_SHARED_ORIGINAL_CUT')
            target=retained[0]['height']
            need(height is None or height==target,'S08_TAIL_PARTIAL_EXPLICIT_CUT')
            for owner,audit in zip(owners,audits):
                if not audit.exists():self.step('snapshot',target,CEC_SWAPS_S08_OWNER=str(owner),CEC_SWAPS_S08_LABEL=name)
        else:need(not any(present) or all(present),'S08_PARTIAL_OBSERVATION_RETAIN_ORIGINAL')
        if not any(present):
            target = max(1,self.height()-1) if height is None else height
            for n in owners: self.step('snapshot',target,CEC_SWAPS_S08_OWNER=str(n),CEC_SWAPS_S08_LABEL=name)
        rows = [read(p) for p in paths]
        checks = [read(p) for p in audits]
        need(len({(r['height'],r['state_hash']) for r in rows}) == 1
             and all(c['height'] == r['height'] and c['disk_reopened'] and c['trade_closure_audited'] for r,c in zip(rows,checks))
             and len({base.encoded(c['native_context']) for c in checks}) == 1,'S08_EXACT_REOPENED_SHARED_CUT')
        need(height is None or rows[0]['height'] == height,'S08_SELECTED_CUT')
        return rows

    def command_id(self,label):
        return base.hashlib.sha256(b'CEC-SWAPS-S08-command-v1\0'+str(ROOT).encode()+b'\0'+label.encode()).digest()[:16].hex()

    def command(self,label,owner,operation):
        request = ROOT/'requests'/f'{label}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s08-command-v1',label=label,owner=owner,
            operation=operation,drop_native_ack=False)))
        result = (observation_result_path() if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and label=='final-external-bob'
                  else ROOT/'results'/f'{label}.json')
        need(not os.path.lexists(result),'S08_COMMAND_IS_SINGLE_USE')
        self.step('command',release=operation['op'] in ('fund','claim','protective_claim','refund','continue'),
            CEC_SWAPS_S08_REQUEST=str(request))
        if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and label=='final-external-bob':selected_observation_result()
        value = read(result)
        if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and label=='final-external-bob' and value['response']['status']!='observed':
            cause=observation_source_failure()
            if cause is not None:raise cause
        need(value['request_sha256'] == sha(request)
             and value['response']['status'] not in ('refused','deferred','stopped','unknown'),
             'S08_ACTUAL_COMMAND_COMPLETION')
        return value['response']['swap']

    def require_tail_budget(self,timing,disclosure=False,already_funded=False):
        budget = self.plan['prospective_budget']
        # These existing prospective stage allowances include observation,
        # wallet opening and protection, rather than proof time alone.
        remaining = (self.total_deadline_ns-time.monotonic_ns())/10**9
        tail = sum(budget[n] for n in ('claim_reconciliation_payout','onward_and_intakes',
                                      'final_cut_accounting_replay','terms_approvals_external','capture_import_restore','cleanup'))
        if already_funded:tail = funded_tail_forecast(self.plan)['total_seconds']
        if not disclosure:
            tail += budget['fund_and_intakes']
            funding = budget['fund_and_intakes']+budget['terms_approvals_external']
            need(min(timing['quote_expiry'],timing['last_new_exposure'])-time.time() > funding,
                 'S08_QUOTE_HAS_FUND_INTAKES_IMPORT_AND_BTC_FUND_BUDGET')
        need(remaining > tail,'S08_REMAINING_COMPLETE_TAIL_AND_CLEANUP_BUDGET')


    def transfer(self,required):
        label = 'native-onward'
        request = ROOT/'requests'/f'{label}.json'
        exact(request,base.encoded(dict(schema='cec-swaps-s08-transfer-v1',label=label,owner=1,recipient=0,
            asset_hex=CEC,amount=39,fee=1,required_input=required)))
        result_path=ROOT/'results'/f'{label}.json';inputs_path=ROOT/'results'/f'{label}-inputs.json'
        if not (OPERATIONAL_TAIL_ONLY and result_path.exists() and inputs_path.exists()):
            self.step('transfer',release=True,
                completed_without_ready=OPERATIONAL_TAIL_ONLY and (ROOT/'requests/native-onward-approval.json').exists(),
                CEC_SWAPS_S08_REQUEST=str(request))
        result = read(result_path)
        inputs = read(ROOT/'results'/f'{label}-inputs.json')
        need(result['asset_hex'] == CEC and result['amount'] == 39 and result['fee'] == 1
             and inputs['transaction'] == result['transaction'] and inputs['inputs'] == [required],
             'S08_ORIGINAL_FORTY_PAYOUT_IS_SOLE_INPUT')
        self.included(result['transaction'])
        rows = self.snapshot('native-onward-received',(1,0))
        spent = [n for n in rows[0]['notes'] if n['nullifier'] == required]
        received = [n for n in rows[1]['notes'] if n['origin'] == result['transaction'] and n['asset'] == CEC and int(n['amount']) == 39]
        need(len(spent) == len(received) == 1 and spent[0]['spent'] and not spent[0]['eligible']
             and received[0]['eligible'],'S08_AUTHENTICATED_PAYOUT_SPEND_AND_ALICE_DELIVERY')
        return result['transaction'],rows

    def transact_bitcoin(self,label,owner,trade,action,secret=None):
        prepared = self.external(label+'-prepare',owner,trade,dict(operation='prepare_bitcoin',action=action))
        attempt = prepared['attempt_id_hex']
        signed = self.external(label+'-sign',owner,trade,dict(operation='sign_bitcoin',attempt_id_hex=attempt,preimage_hex=secret))
        submitted = self.external(label+'-submit',owner,trade,dict(operation='submit',attempt_id_hex=attempt))
        need(submitted['transaction_id_hex'] == signed['transaction_id_hex'],'S08_ORIGINAL_SIGNED_BITCOIN_TRANSACTION')
        # One original dispatch. Queries may observe the retained outcome; no
        # absence authorizes another candidate, input selection or signature.
        original_parent = self.capture.deadline_ns
        deadline = min(original_parent,time.monotonic_ns()+600*10**9)
        index = 0
        try:
            self.capture.deadline_ns = deadline
            while True:
                queried = self.external(label+f'-query-{index}',owner,trade,dict(operation='query',attempt_id_hex=attempt))
                charge = queried['canonical_charge']
                if charge is not None: break
                need(time.monotonic_ns() < deadline,'S08_ORIGINAL_BITCOIN_OUTCOME_UNKNOWN')
                self.core.mine(2)
                index += 1
        finally: self.capture.deadline_ns = original_parent
        delivered = self.external(label+'-delivery',owner,trade,dict(operation='verify_delivery',
            transaction_id_hex=submitted['transaction_id_hex'],action=action['kind']))
        exact(ROOT/'results'/f'external-terminal-{label}.json',base.encoded(dict(owner=owner,action=action['kind'],
            attempt_id_hex=attempt,transaction_id_hex=submitted['transaction_id_hex'],canonical_charge=charge,
            checked_delivery=delivered['checked_delivery'])))
        return submitted,queried

    def external(self,label,owner,trade,operation):
        # Advance only the owned regtest chain, using actual wall time. Holding
        # this tip stable during the owner call makes its fresh-edge checks
        # meaningful even while full ancestry is being authenticated.
        self.core.refresh()
        return self.command(label,owner,dict(op='external',trade_id_hex=trade,operation=operation))

    def retained_c1_carol_claim(self,trade):
        # Carol completed this original Claim while Bob was offline. Reuse her
        # checked public receipt; never open her external owner in Bob's guest.
        names=('results/external-claim-delivery.json','results/external-claim-query-0.json')
        retained=c1_selection()['context']['retained_files']
        need(all(retained.get(name)==sha(ROOT/name) for name in names),'S08_C1_RETAINED_CAROL_RECEIPTS')
        delivery,query=(read(ROOT/name)['response'] for name in names)
        need(all(row['status']=='observed' and row.get('error_code') is None for row in (delivery,query)),
             'S08_C1_COMPLETED_CAROL_CLAIM_RESPONSES')
        delivery,query=delivery['swap'],query['swap']
        terminal=read(ROOT/'results/external-terminal-external-claim.json')
        charge=query['canonical_charge'];checked=delivery['checked_delivery']
        need(delivery['trade_id_hex']==query['trade_id_hex']==trade==C1_TRADE
             and delivery['backend']==query['backend']=='bitcoin'
             and delivery['accounting']==query['accounting']
             and [row['canonical_paid'] for row in delivery['accounting']]==[0,1000,0]
             and all(row['unresolved_reserved']==0 for row in delivery['accounting'])
             and delivery['attempt_ids_hex']==query['attempt_ids_hex']==[terminal['attempt_id_hex']]
             and terminal['owner']==2 and terminal['action']=='Claim'
             and charge==terminal['canonical_charge'] and checked==terminal['checked_delivery']
             and bytes(charge['transaction']).hex()==terminal['transaction_id_hex']==bytes(checked['transaction']).hex()
             and charge['wtxid']==checked['wtxid'] and charge['block']==checked['block']
             and charge['paid']==checked['paid']==1000 and checked['principal_sats']==1000000
             and checked['path']=='Claim' and charge['principal_vout']==0
             and checked['outpoint']==bytes.fromhex(terminal['transaction_id_hex'])[::-1].hex()+':0',
             'S08_C1_EXACT_COMPLETED_CAROL_CLAIM')
        return dict(delivery,perspective=dict(
            scope='retained completed Carol Claim; current Core transaction/fees/reserve reverified',
            delivery_receipt_sha256=retained[names[0]],query_receipt_sha256=retained[names[1]],
            canonical_charge=charge))

    def completed_intake_authority(self):
        return intake_only_successor_authority(return_record=True)

    def retained_final_bob_result(self):
        return selected_observation_result()

    def intake_execution_path(self):
        return ROOT/f's08-intake-only-execution-r{OPERATIONAL_RUN_ORDINAL+3}.json'

    def intake_execution_extra(self):
        return {}

    def record_intake_timing(self,*arguments,**fields):
        record_successor_timing(*arguments,**fields)

    def intake_result_path(self,name):
        need(name in ('external-accounting.json','journey-completion.json','journey-result.json',
                      'final-replay.json','replay-cleanup.json'),'S08_FINITE_ACCOUNTING_RESULT')
        return ROOT/name

    def core_accounting_scope(self):
        self.require_native_stop_receipt();self.require_operational_headroom()
        return dict(clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
            action_deadline_monotonic_ns=read(ROOT/OPERATIONAL_CLOCK)['action_deadline_monotonic_ns'],
            parent_deadline_monotonic_ns=self.total_deadline_ns,
            service_wall_horizon=read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds'])

    def require_core_accounting_services(self):
        need(self.clock_error is None and self.provider.poll() is None
             and not self.provider_unexpected_exit and self.sandbox.process.poll() is None,
             'S08_OBS5_CORE_ACCOUNTING_PARENT_AND_SERVICES')

    def check_external_accounting(self,setup,external):
        core_only=OPERATIONAL_RUN_ORDINAL in (23,24)
        if core_only:
            accounting_scope=self.core_accounting_scope()
            accounting_started=time.monotonic_ns();rpc_started=None;rpc_finished=None;rpc_count=0
            action_deadline=accounting_scope['action_deadline_monotonic_ns']
            service_horizon=accounting_scope['service_wall_horizon']
        def rpc(method,arguments=()):
            nonlocal rpc_started,rpc_finished,rpc_count
            if not core_only:return self.core.rpc(method,arguments)
            self.require_core_accounting_services()
            need(time.monotonic_ns()<action_deadline and time.time()<service_horizon,
                 'S08_OBS5_CORE_ACCOUNTING_PARENT_AND_SERVICES')
            if rpc_started is None:rpc_started=time.monotonic_ns()
            service_deadline=time.monotonic_ns()+max(0,int((service_horizon-time.time())*10**9))
            value=self.core.rpc(method,arguments,deadline_ns=min(action_deadline,service_deadline))
            rpc_finished=time.monotonic_ns();rpc_count+=1
            need(rpc_finished<action_deadline and time.time()<service_horizon,
                 'S08_OBS5_CORE_ACCOUNTING_PARENT_AND_SERVICES')
            return value
        rpc_started=rpc_finished=None;rpc_count=0
        source_tip_before=(freshness_header(rpc('getblockheader',[head:=rpc('getbestblockhash'),'true']),head)
            if core_only else None)
        receipts = [read(ROOT/'results'/f'external-terminal-{name}.json') for name in ('external-fund','external-claim')]
        need(len({r['transaction_id_hex'] for r in receipts}) == 2,'S08_TWO_EXTERNAL_ORIGINALS')
        transactions = {};checked_transactions={}
        def transaction_at(txid):
            if txid not in checked_transactions:
                row=rpc('getrawtransaction',[txid,'true'])
                need(row['txid']==txid and row['confirmations']>=2,'S08_EXTERNAL_PARENT_IDENTITY')
                checked_transactions[txid]=row
            return checked_transactions[txid]
        originals={row['kind']:row for row in setup['setup_transactions']}
        need(set(originals)=={'bob_funding','bob_refund_fee','carol_claim_fee'},'S08_EXACT_SETUP_OUTPOINTS')
        for kind,coin in setup['coins'].items():
            fixture=originals[kind];parent=transaction_at(fixture['transaction'])
            actor='carol' if kind=='carol_claim_fee' else 'bob'
            output=parent['vout'][fixture['vout']]
            need(coin==dict(parent=fixture['parent_hex'],vout=fixture['vout'])
                 and parent['hex']==fixture['parent_hex'] and output['n']==fixture['vout']
                 and self.btc.sats(output['value'])==fixture['satoshis']
                 and output['scriptPubKey']['hex']==setup['actors'][actor]['script'],
                 'S08_ORIGINAL_OWNED_FIXTURE_PARENT_AND_VALUE')
        need(setup['policy']['claim_fee_reserve']==originals['carol_claim_fee']['transaction']+':'+str(originals['carol_claim_fee']['vout'])
             and setup['policy']['refund_fee_reserve']==originals['bob_refund_fee']['transaction']+':'+str(originals['bob_refund_fee']['vout']),
             'S08_EXACT_ORIGINAL_FEE_RESERVES')
        fund_receipt=receipts[0]
        need([(row['action'],row['owner']) for row in receipts]==[('Fund',1),('Claim',2)],'S08_EXACT_ORIGINAL_EXTERNAL_ACTORS')
        for row in receipts:
            display_txid = bytes.fromhex(row['transaction_id_hex'])[::-1].hex()
            transaction = transaction_at(display_txid)
            charge=row['canonical_charge'];delivery=row['checked_delivery']
            need(transaction['confirmations'] >= 2 and transaction['txid'] == display_txid
                 and rpc('getblockhash',[str(charge['block']['height'])]) == transaction['blockhash']==charge['block']['hash']
                 and charge['transaction']==delivery['transaction']==list(bytes.fromhex(row['transaction_id_hex']))
                 and charge['wtxid']==delivery['wtxid'] and transaction['hash']==bytes(charge['wtxid'])[::-1].hex()
                 and charge['block']==delivery['block'] and charge['paid']==delivery['paid']
                 and charge['principal_vout']==0 and delivery['principal_sats']==1000000
                 and delivery['outpoint']==display_txid+':0'
                 and delivery['path']==('Claim' if row['action']=='Claim' else None),
                 'S08_ACTUAL_CANONICAL_BITCOIN_TRANSACTION')
            if self.c1 and row['action']=='Claim':
                need(transaction['hash']==bytes(row['canonical_charge']['wtxid'])[::-1].hex()
                     and external['carol']['perspective']['canonical_charge']==row['canonical_charge'],
                     'S08_C1_CURRENT_ORIGINAL_CAROL_CLAIM')
            inputs = transaction['vin']
            input_total = 0
            for coin in inputs:
                parent = transaction_at(coin['txid'])
                input_total += self.btc.sats(parent['vout'][coin['vout']]['value'])
            outputs = transaction['vout']
            actual_fee = input_total-sum(self.btc.sats(o['value']) for o in outputs)
            need(actual_fee == row['canonical_charge']['paid'] == setup['fee_satoshis'][row['action']]
                 and actual_fee <= int(self.plan['external_fee_ceiling'])
                 and actual_fee >= transaction['vsize']*setup['policy']['minimum_sat_vbyte'],
                 'S08_ACTUAL_VSIZE_BASED_FEES')
            need(self.btc.sats(outputs[0]['value']) == int(self.plan['external_atoms']),
                 'S08_FULL_PRINCIPAL_OUTPUT_ZERO')
            points=[coin['txid']+':'+str(coin['vout']) for coin in inputs]
            if row['action']=='Fund':
                original=originals['bob_funding']
                need(points==[original['transaction']+':'+str(original['vout'])] and len(outputs)==2
                     and outputs[1]['scriptPubKey']['hex']==setup['actors']['bob']['script']
                     and self.btc.sats(outputs[1]['value'])==original['satoshis']-1000000-actual_fee,
                     'S08_ORIGINAL_FUND_INPUT_AND_OWNED_CHANGE')
            if row['action'] == 'Claim':
                need(len(points)==2 and set(points)=={bytes.fromhex(fund_receipt['transaction_id_hex'])[::-1].hex()+':0',
                     setup['policy']['claim_fee_reserve']},'S08_ORIGINAL_CLAIM_PRINCIPAL_AND_OWNED_FEE_INPUT')
                need(len(inputs) == 2 and len(outputs) == 2
                     and outputs[0]['scriptPubKey']['hex'] == setup['actors']['carol']['script']
                     and outputs[1]['scriptPubKey']['hex'] == setup['actors']['carol']['script']
                     and self.btc.sats(outputs[1]['value']) == self.plan['branch_fee_coin_satoshis']-actual_fee,
                     'S08_EXACT_PAYOUT_AND_SEPARATE_SAME_SCRIPT_FEE_CHANGE')
            transactions[row['action']] = dict(transaction_id=row['transaction_id_hex'],wtxid=transaction['hash'],
                principal_vout=0,principal_satoshis=self.btc.sats(outputs[0]['value']),actual_fee_satoshis=actual_fee,
                blockhash=transaction['blockhash'],confirmations=transaction['confirmations'],vsize=transaction['vsize'],
                inputs=points,change_script=outputs[1]['scriptPubKey']['hex'],change_satoshis=self.btc.sats(outputs[1]['value']),
                canonical_charge=charge,checked_delivery=delivery)
        refund = setup['policy']['refund_fee_reserve'].rsplit(':',1)
        reserve = rpc('gettxout',[refund[0],refund[1],'true'])
        need(reserve is not None and reserve['confirmations'] >= 2
             and self.btc.sats(reserve['value']) == self.plan['branch_fee_coin_satoshis']
             and reserve['scriptPubKey']['hex'] == setup['actors']['bob']['script'],
             'S08_UNTOUCHED_EXTERNAL_CONTRIBUTOR_REFUND_RESERVE')
        setup_rows = []
        for row in setup['setup_transactions']:
            raw = transaction_at(row['transaction'])
            inputs = sum(self.btc.sats(transaction_at(coin['txid'])['vout'][coin['vout']]['value'])
                for coin in raw['vin'])
            paid = inputs-sum(self.btc.sats(output['value']) for output in raw['vout'])
            need(paid > 0,'S08_SETUP_FEE_ACCOUNTED_SEPARATELY')
            setup_rows.append(dict(kind=row['kind'],transaction=row['transaction'],vout=row['vout'],
                fixture_satoshis=row['satoshis'],actual_fee_satoshis=paid))
        charges = {2:transactions['Claim']['actual_fee_satoshis'],1:transactions['Fund']['actual_fee_satoshis']}
        for actor,owner in [('carol',2),('bob',1)]:
            rows = external[actor]['accounting']
            need(sum(int(row['canonical_paid']) for row in rows) == charges[owner]
                 and all(row['unresolved_reserved'] == 0 for row in rows),'S08_CANONICAL_OWNER_CHARGED_ONCE')
        source_tip_after=None
        if core_only:
            source_tip_after=freshness_header(rpc('getblockheader',[head:=rpc('getbestblockhash'),'true']),head)
            need(rpc('getblockhash',[str(source_tip_before['height'])])==source_tip_before['hash'],
                 'S08_OBS5_ACCOUNTING_SOURCE_TIP_REORG')
            for transaction in transactions.values():
                charge=transaction['canonical_charge']
                need(rpc('getblockhash',[str(charge['block']['height'])])==transaction['blockhash'],
                     'S08_OBS5_ACCOUNTING_CANONICAL_CHARGE_REORG')
            self.require_operational_headroom()
        save(self.intake_result_path('external-accounting.json'),dict(status='PASS',scope='original Fund and exact-principal Claim',
            transactions=transactions,refund_reserve_satoshis=self.btc.sats(reserve['value']),
            setup_transactions=setup_rows,setup_fees_satoshis=sum(r['actual_fee_satoshis'] for r in setup_rows),
            external=external,mocktime_used=False,
            **(dict(core_only_parent=dict(accounting_scope,native_stop=self.native_stop_receipt),
                source_tip_before=source_tip_before,source_tip_after=source_tip_after,
                source_tip_transaction_associations={kind:dict(source_tip=source_tip_after['hash'],
                    transaction_id=row['transaction_id'],wtxid=row['wtxid'],blockhash=row['blockhash'],
                    block_height=row['canonical_charge']['block']['height']) for kind,row in transactions.items()},
                accounting_started_monotonic_ns=accounting_started,accounting_finished_monotonic_ns=time.monotonic_ns(),
                core_rpc_started_monotonic_ns=rpc_started,core_rpc_finished_monotonic_ns=rpc_finished,
                core_rpc_calls=rpc_count) if core_only else {})))

    def abort_check(self,label,owner,trade,fund_tx,decision,backing=None,consumed_by=None):
        retained=ROOT/'results'/f'{label}.json'
        if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and label=='final-external-bob':
            retained=self.retained_final_bob_result()
        if OPERATIONAL_TAIL_ONLY and retained.exists():
            request=ROOT/'requests'/f'{label}.json';saved=read(retained)
            need(label=='final-external-bob' and saved['request_sha256']==sha(request)
                 and saved['response']['status'] not in ('unknown','refused','deferred','stopped'),
                 'S08_TAIL_EXACT_RETAINED_FINAL_OBSERVATION')
            require_c1_request('command',read(request))
            value=saved['response']['swap']
        else:value = self.external(label,owner,trade,dict(operation='abort'))
        observed = value.get('abort_observation')
        need(isinstance(observed,dict) and observed.get('decision') == decision
             and observed.get('financial_effects') is False
             and value.get('trade_id_hex') == trade
             and observed.get('native_funding_transaction_id_hex') == fund_tx
             and observed.get('native_consumed_by_transaction_id_hex') == consumed_by
             and type(observed.get('native_verified_height')) is int
             and observed['native_verified_height'] > 0
             and type(observed.get('native_consensus_time')) is int
             and observed['native_consensus_time'] > 0,'S08_AUTHENTICATED_OWNER_ABORT_DECISION')
        if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and label=='final-external-bob':
            obs2_observation_provenance(value)
        current = {field:observed.get(field) for field in
            ('native_funding_transaction_id_hex','native_escrow_commitment_hex','native_consumption_hex')}
        need(all(isinstance(v,str) and len(v) == 64 and v != '00'*32
                 and all(c in '0123456789abcdef' for c in v) for v in current.values()),
             'S08_ABORT_NONEMPTY_ORIGINAL_NATIVE_BACKING')
        need(backing is None or current == backing,'S08_ABORT_STABLE_ORIGINAL_NATIVE_BACKING')
        return value,current

    def complete_after_fund(self,setup,trade,fund_tx):
        timing = read(ROOT/'trade.json')['terms']['timing']
        approval = read(ROOT/'results/approve-bob.json')['response']['swap']['approval_id_hex']
        self.snapshot('native-funded',(2,1))
        imported = self.command('native-import',1,dict(op='import_escrow',approval_id_hex=approval,
            funder_root_hex=self.root_id(2),funding_tx_hex=fund_tx,frame_b64=''))
        need(imported['trade_id_hex'] == trade,'S08_ORIGINAL_IMPORTED_TRADE')
        native_only,backing = self.abort_check('bob-abort-native-only',1,trade,fund_tx,'native_only_funded')
        external_fund,_ = self.transact_bitcoin('external-fund',1,trade,dict(kind='Fund',
            inputs=[setup['coins']['bob_funding']],change_script=setup['actors']['bob']['script'],fee_sats=setup['fee_satoshis']['Fund']))
        self.external('carol-track-original-funding',2,trade,dict(operation='track_funding',transaction_id_hex=external_fund['transaction_id_hex']))
        both = {}
        for owner,actor in ((1,'bob'),(2,'carol')):
            both[actor],_ = self.abort_check(actor+'-abort-both-funded',owner,trade,fund_tx,
                'both_funded_without_locally_known_exposure',backing)
        return self.complete_funded_tail(setup,trade,fund_tx,native_only,backing,both)

    def complete_funded_tail(self,setup,trade,fund_tx,native_only,backing,both,monitor_policy=None):
        timing=read(ROOT/'trade.json')['terms']['timing']
        self.require_tail_budget(timing,disclosure=True,already_funded=True)
        if monitor_policy is None:
            started = int(time.time())
            available = (self.capture.deadline_ns-time.monotonic_ns())//10**9
            exact(ROOT/'monitor-enroll-input.json',base.encoded(dict(trade=trade,command=self.command_id('native-claim'),
                start_unix=started,deadline_unix=started+min(7199,int(available)-1))))
            self.step('monitor-policy')
            self.command('monitor-enroll',1,dict(op='monitor_enroll',policy=read(ROOT/'monitor-policy.json')))
        else:
            self.step('monitor-unenrolled',CEC_SWAPS_S08_TRADE=trade)
            self.command('monitor-enroll-bounded',1,dict(op='monitor_enroll',policy=monitor_policy))
        self.step('monitor-idle',CEC_SWAPS_S08_TRADE=trade)
        idle = read(ROOT/'monitor-idle-metrics.json')
        need(idle['status'] == 'PASS' and idle['new_financial_effects'] == 0,'S08_NO_NATIVE_CLAIM_BEFORE_CAPTURE')
        self.step('package-capture',CEC_SWAPS_S08_TRADE=trade)
        captured = read(ROOT/'package-capture.json')
        need(captured['status'] == 'PASS' and captured['native_claim_present'] is False,'S08_CURRENT_CAPTURE_CHECKED')
        # Every command phase stops its sole owner and children before return.
        # The original process exit records and observer prove quiescence; the
        # replacement receives no original owner/socket/descriptors.
        marker = dict(schema='cec-swaps-s08-device-loss-v1',source='restored/bob/original-inputs',
            original_owner_processes_stopped=True,original_private_sources_excluded=True,
            original_deadline=read(ROOT/'controller-parent.json'),capture_sha256=sha(ROOT/'package-capture.json'))
        exact(ROOT/'original-owner-offline.json',base.encoded(marker))
        self.sandbox.sync_input('original-owner-offline.json')
        # Bob remains offline. Carol alone supplies her own secret to her
        # existing owner; no secret is placed in the replacement inputs.
        self.require_tail_budget(timing,disclosure=True,already_funded=True)
        secret = (ROOT/'w/r/swap-secret').read_bytes().hex()
        self.transact_bitcoin('external-claim',2,trade,dict(kind='Claim',fee_coin=setup['coins']['carol_claim_fee'],
            fee_sats=setup['fee_satoshis']['Claim']),secret)
        del secret
        private_dir(ROOT/'s08-import/native')
        self.step('package-import')
        return self.finish_imported_recovery(setup,trade,fund_tx,native_only,backing,both,idle,captured)

    def finish_imported_recovery(self,setup,trade,fund_tx,native_only,backing,both,idle,captured,resume=False):
        restore_started = time.monotonic_ns()
        self.step('recovery-resume-to-fence' if resume else 'recovery-restore-to-fence')
        need((ROOT/'restored/bob/writer-context').is_file(),'S08_GENUINE_SUCCESSOR_FENCE')
        self.step('recovery-guard-refusal')
        self.step('package-activate')
        self.step('recovery-stale-writer-check')
        # Reload only declared provider service inputs from the genuine imported
        # originals. Core keeps its original datadir, descriptor and chain.
        self.services.close()
        self.capture.stop_one(self.provider);self.provider = None
        self.start_providers()
        self.sandbox = self.services.enter_context(CoreService(self));self.core = self.sandbox
        return self.finish_activated_monitor_tail(setup,trade,fund_tx,native_only,backing,both,idle,captured,restore_started)

    def finish_activated_monitor_tail(self,setup,trade,fund_tx,native_only,backing,both,idle,captured,restore_started):
        # A real regtest tip ages during genuine restore/opening. Mine six real
        # blocks under the existing clock; retain every signed timing bound.
        if getattr(self,'operational_extension',None) is not None:self.require_operational_headroom()
        elif getattr(self,'postproof',None) is not None:self.require_postproof_headroom()
        elif getattr(self,'startup_reissue',None) is not None:self.require_startup_reissue_tail_headroom()
        elif getattr(self,'c2r',None) is not None:self.require_c2r_tail_headroom()
        elif getattr(self,'c2',None) is not None:self.require_c2_tail_headroom()
        elif self.c1:self.require_c1_tail_headroom()
        self.core.refresh()
        self.postproof_phase_started=time.time_ns()
        self.step('operational-extension-continue' if getattr(self,'operational_extension',None) is not None else 'protected-claim-continue' if getattr(self,'protected_claim',None) is not None else 'retained-completion-continue' if getattr(self,'postproof',None) is not None else 'unit4-recovery-continue' if getattr(self,'unit4',False) else 'unit3-recovery-continue' if getattr(self,'unit3',None) is not None else 'startup-reissue-continue' if getattr(self,'startup_reissue',None) is not None else 'c2r-recovery-continue' if getattr(self,'c2r',None) is not None else 'completion-continue' if getattr(self,'c2',None) is not None else 'monitor-tick',release=True,CEC_SWAPS_S08_TRADE=trade)
        monitor = read(ROOT/'monitor-completion.json')
        if getattr(self,'operational_extension',None) is not None:
            report=load_operational_query(self.postproof_phase_started,self.operational_extension)
            need(monitor['status']=='PASS' and monitor['operational_original_continue'] is True and monitor['same_original_continue'] is True
                 and monitor['no_new_proof_recovery'] is True and monitor['controller_injected_preimage'] is False
                 and monitor['initial_monitor_admission_repeated'] is False and monitor['original_command_id']==C1_COMMAND
                 and monitor['transaction_id_hex']==report['transaction_id_hex'],'S08_OPERATIONAL_EXACT_ORIGINAL_CHECKPOINT')
        elif getattr(self,'protected_claim',None) is not None:
            report=load_protected_claim_query(self.postproof_phase_started,self.protected_claim)
            need(monitor['status']=='PASS' and monitor['same_original_continue'] is True and monitor['protected_original_continue'] is True
                 and monitor['initial_monitor_admission_repeated'] is False and monitor['controller_injected_preimage'] is False
                 and monitor['no_new_proof_recovery'] is True and monitor['original_command_id']==C1_COMMAND
                 and monitor['transaction_id_hex']==report['transaction_id_hex'],'S08_PROTECTED_EXACT_ORIGINAL_CHECKPOINT')
        elif getattr(self,'postproof',None) is not None:
            report=load_retained_completion_preflight(self.postproof_phase_started,self.postproof)
            need(monitor['status']=='PASS' and monitor['same_original_continue'] is True
                 and monitor['initial_monitor_admission_repeated'] is False and monitor['controller_injected_preimage'] is False
                 and monitor['ordinary_retained_outbox_continue'] is True and monitor['no_new_proof_recovery'] is True
                 and monitor['transaction_id_hex']==report['transaction_id_hex'],'S08_POSTPROOF_EXACT_CANDIDATE_COMPLETED_WITHOUT_NEW_PROOF')
        elif getattr(self,'c2',None) is not None:
            need(monitor['status']=='PASS' and monitor['same_original_continue'] is True
                 and monitor['initial_monitor_admission_repeated'] is False and monitor['controller_injected_preimage'] is False
                 and (getattr(self,'c2r',None) is None or monitor['recovered_marked_original'] is True)
                 and (monitor['unit4_reissued_original'] is True if getattr(self,'unit4',False) else monitor['unknown_reissued_original'] is True if getattr(self,'unit3',None) is not None else getattr(self,'startup_reissue',None) is None or monitor['startup_reissued_original'] is True),
                 'S08_C2_EXACT_RETAINED_CONTINUE_COMPLETED')
        else:
            need(monitor['status'] == 'PASS' and monitor['duplicate_tick_same_original']
                 and monitor['controller_injected_preimage'] is False,'S08_REAL_LATER_PREIMAGE_AND_ONE_ORIGINAL_CLAIM')
        if getattr(self,'unit4_completion',False):need(monitor['time_owner_decision_sha256']==(self.postproof or self.unit3)['time_owner_decision_sha256'],'S08_UNIT4_COMPLETION_SAME_TIME_AUTHORITY_AT_CHECKPOINT')
        claimed = dict(transaction_id_hex=monitor['transaction_id_hex'])
        save(ROOT/'recovery-metrics.json',dict(status='PASS',
            idle_ticks=idle,
            restore_through_monitor_seconds=(time.monotonic_ns()-restore_started)/10**9,
            capture_elapsed_seconds=captured['elapsed_seconds'],monitor=monitor,
            restore_interval_scope='current continuation monitor interval' if self.c1 or self.post_activation_correction else 'restore through monitor'))
        return self.finish_payout_onward_tail(setup,trade,fund_tx,native_only,backing,both,claimed['transaction_id_hex'])

    def resume_completed_claim_tail(self,setup):
        _,monitor,_=completed_operational_claim(import_approval=True)
        context=self.operational_context;funding=context['native_funding'];trade=funding['trade_id_hex']
        original=read(ROOT/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
        backing={field:original[field] for field in ('native_funding_transaction_id_hex','native_escrow_commitment_hex','native_consumption_hex')}
        both={actor:read(ROOT/f'results/{actor}-abort-both-funded.json')['response']['swap'] for actor in ('bob','carol')}
        return self.finish_payout_onward_tail(setup,trade,funding['transaction_id_hex'],
            read(ROOT/'results/bob-abort-native-only.json')['response']['swap'],backing,both,monitor['transaction_id_hex'])

    def finish_payout_onward_tail(self,setup,trade,fund_tx,native_only,backing,both,claim_tx):
        self.included(claim_tx)
        payout = self.payout('native-payout',1,claim_tx,CEC,40)
        transfer_started=time.monotonic();transfer_status='PARTIAL'
        try:
            onward,rows = self.transfer(payout);transfer_status='PASS'
        finally:
            record_successor_timing('original_onward_workflow',transfer_started,transfer_status,
                scope='includes required owner audit, original-command reconciliation, proof/protection/publication and intake; use worker logs for pure proof')
        carol = self.snapshot('final-carol',(2,),height=rows[0]['height'])[0]
        final = [rows[1],rows[0],carol]
        need([int(r['balances'].get(CEC,0)) for r in final] == [1039,29,29],'S08_FINAL_PRINCIPAL_AND_THREE_FEES')
        external = {'carol':self.retained_c1_carol_claim(trade)} if self.c1 else {}
        for owner,actor in (((1,'bob'),) if self.c1 else ((2,'carol'),(1,'bob'))):
            external[actor],_=self.abort_check('final-external-'+actor,owner,trade,fund_tx,
                'native_resolved',backing,consumed_by=claim_tx)
        if self.c1:
            external['bob']['perspective']=dict(scope='current restored Bob native_resolved observation',
                original_native_backing=backing,consumed_by_transaction_id_hex=claim_tx)
        self.check_external_accounting(setup,external)
        cut = final[0]['height']; self.history(cut+1)
        save(self.intake_result_path('journey-completion.json'),dict(status='COMPLETE_PENDING_REPLAY',scope=('S08 operational original Claim and exact payout completion' if getattr(self,'operational_extension',None) is not None else 'S08 protected original Claim and exact payout completion' if getattr(self,'protected_claim',None) is not None else 'S08 exact-original additional unit4 continuation' if getattr(self,'unit4',False) else 'S08 exact-original UNKNOWN amendment final unit3 completion' if getattr(self,'unit3',None) is not None else 'S08 C1 automatic admission and exact-original one-child startup reissue completion' if getattr(self,'startup_reissue',None) is not None else 'S08 C1 automatic admission and C2R exact-original owner-authorized proof recovery' if getattr(self,'c2r',None) is not None else 'S08 C1 automatic admission and C2 exact-original completion' if getattr(self,'c2',None) is not None else 'S08 selected funded Bob recovery and monitor CEC/Bitcoin implementation'),asset_hex=CEC,
            checked_height=cut,signed_successor=cut+1,native_transactions=[fund_tx,claim_tx,onward],native_fees=3,
            original_payout=payout,external=external,abort_observations=dict(native_only=native_only,both_funded=both),final_snapshots=['s08-native-onward-received-reopened-owner-0-snapshot.json',
            's08-native-onward-received-reopened-owner-1-snapshot.json','s08-final-carol-reopened-owner-2-snapshot.json']))

    def resume_original_funded_monitor(self,setup,selected):
        context=selected['context'];funding=context['native_funding'];external=context['external_funding']
        trade,fund_tx=funding['trade_id_hex'],funding['transaction_id_hex']
        self.included(fund_tx)
        queried=self.external('resume-original-btc-fund-query',1,trade,dict(operation='query',attempt_id_hex=external['attempt_id_hex']))
        need(queried['canonical_charge'] == external['canonical_charge'],'S08_SAME_ORIGINAL_BTC_ATTEMPT_CANONICAL_CHARGE')
        delivered=self.external('resume-original-btc-fund-delivery',1,trade,dict(operation='verify_delivery',
            transaction_id_hex=external['transaction_id_hex'],action='Fund'))
        need(delivered['checked_delivery'] == external['checked_delivery'],'S08_SAME_EXACT_ORIGINAL_BTC_PRINCIPAL_DELIVERY')
        old=read(ROOT/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
        backing={field:old[field] for field in ('native_funding_transaction_id_hex','native_escrow_commitment_hex','native_consumption_hex')}
        both={}
        for owner,actor in ((1,'bob'),(2,'carol')):
            both[actor],_=self.abort_check('resume-original-both-funded-'+actor,owner,trade,fund_tx,'both_funded_without_locally_known_exposure',backing)
        native_only=read(ROOT/'results/bob-abort-native-only.json')['response']['swap']
        return self.complete_funded_tail(setup,trade,fund_tx,native_only,backing,both,read(ROOT/BOUNDED_MONITOR_POLICY))

    def resume_imported_public_claim(self,setup,selected):
        context=self.operational_context if getattr(self,'operational_extension',None) is not None else selected['context'];funding=context['native_funding'];trade=funding['trade_id_hex'];fund_tx=funding['transaction_id_hex']
        claim=context['original_public_claim'];display=bytes.fromhex(claim['transaction_id_hex'])[::-1].hex()
        raw=self.core.rpc('getrawtransaction',[display,'true'])
        need(raw['confirmations'] >= 2 and raw['txid'] == display
             and self.core.rpc('getblockhash',[str(claim['canonical_charge']['block']['height'])]) == raw['blockhash'],
             'S08_POSTIMPORT_SAME_PUBLIC_CLAIM_STILL_CANONICAL')
        original=read(ROOT/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
        backing={field:original[field] for field in ('native_funding_transaction_id_hex','native_escrow_commitment_hex','native_consumption_hex')}
        both={actor:read(ROOT/f'results/{actor}-abort-both-funded.json')['response']['swap'] for actor in ('bob','carol')}
        native_only=read(ROOT/'results/bob-abort-native-only.json')['response']['swap']
        # The existing engine revalidates the imported original kit, performs
        # exact op36 factor rebind and authenticates fresh signed head/FENCE
        # history before obtaining successor authority. No cached head is used.
        return self.finish_imported_recovery(setup,trade,fund_tx,native_only,backing,both,
            read(ROOT/'monitor-idle-metrics.json'),read(ROOT/'package-capture.json'),resume=True)

    def resume_activated_monitor(self,setup,selected):
        context=self.operational_context if getattr(self,'operational_extension',None) is not None else selected['context']
        funding=context['native_funding'];trade=funding['trade_id_hex']
        # The fresh production tick authenticates native consumption and queries
        # the same stable native command before any release. The retained first
        # receipt and current stopped owner bytes were checked again at entry.
        original=read(ROOT/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
        backing={field:original[field] for field in ('native_funding_transaction_id_hex','native_escrow_commitment_hex','native_consumption_hex')}
        both={actor:read(ROOT/f'results/{actor}-abort-both-funded.json')['response']['swap'] for actor in ('bob','carol')}
        return self.finish_activated_monitor_tail(setup,trade,funding['transaction_id_hex'],
            read(ROOT/'results/bob-abort-native-only.json')['response']['swap'],backing,both,
            read(ROOT/'monitor-idle-metrics.json'),read(ROOT/'package-capture.json'),time.monotonic_ns())

    def require_c1_tail_headroom(self):
        supplement=read(ROOT/C1_SUPPLEMENT)
        _,action=validate_c1_supplement(supplement)
        # Reuse the retained measured whole-S07 forecast. Completed capture and
        # recovery are not budgeted a second time; reserve final replay/cleanup.
        after_authority=getattr(self,'c1_authority',None) is not None
        forecast=(getattr(self,'c1_preproof',None) or self.c1_authority)['context']['remaining_forecast'] if after_authority else dict(total_seconds=5100,cleanup_seconds=600,
            basis='retained S06 outer Claim+payout 1581s/onward+intakes 2102s; startup/audit/observation/replay+headroom',
            stage='before activation',completed_capture_fence_activation_reused=True)
        seconds=forecast['total_seconds']-forecast['cleanup_seconds']
        now=time.time();height=self.height()
        reveal=None
        if getattr(self,'c1_preproof',None) is not None:
            reveal=self.preproof_reconciliation['monitor']['first_reveal_before_unix']
            claim=forecast['retained_phase_seconds']['s07-command-native-claim']
            need(type(reveal) is int and now+claim+180<reveal,'S08_C1_SIGNED_FIRST_REVEAL_PROOF_AND_AUDIT_HEADROOM')
        horizon=read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds']
        need((action-time.monotonic_ns())/10**9>seconds
             and self.total_deadline_ns-action>=600*10**9,'S08_C1_REMAINING_FULL_TAIL_AND_CLEANUP')
        need(now+seconds<horizon and height+(seconds+11)//12<self.native_height_bounds()[1],'S08_C1_UNCHANGED_SERVICE_HEIGHT_HEADROOM')
        exact(ROOT/('s08-c1-headroom-'+str(time.time_ns())+'.json'),base.encoded(dict(
            status='PASS',checked_unix=now,current_height=height,remaining_tail_seconds=seconds,
            action_deadline_monotonic_ns=action,cleanup_reserve_seconds=600,service_horizon_unix=horizon,
            authenticated_first_reveal_before_unix=reveal,forecast=forecast)))

    def reconcile_unit2_query(self):
        need(self.unit2_query is not None and self.query_only,'S08_UNIT2_EXPLICIT_QUERY_ONLY_ACTION')
        phase(self.capture,self.roles,'validate-profile')
        offline=read(ROOT/'offline-validation.json')
        need(offline['status']=='PASS' and offline['clocks_started'] is False and offline['native_services_started'] is False
             and offline['actual_epoch_blocks']==5,'S08_UNIT2_OFFLINE_PROFILE_BEFORE_CLOCK')
        parent=start_unit2_query(self.unit2_query)
        self.total_deadline_ns,self.capture.deadline_ns=validate_unit2_supplement(parent)
        self.recovery_deadline_ns=self.capture.deadline_ns;self.btc=core_module()
        try:
            with contextlib.ExitStack() as services:
                with self.btc.LocalCore(ROOT) as original_core:original_core.validate()
                self.clock(resume=True)
                profile=fresh_s08_profile_handoff(self.run,self.lab)
                exact(ROOT/('s08-unit2-query-profile-'+str(time.time_ns())+'.json'),base.encoded(profile))
                self.lifecycle('s08-unit2-query-native-start','start',deadline_ns=self.capture.deadline_ns)
                started_height=self.height()
                self.until(self.height,lambda height:height>started_height+1,'S08_UNIT2_FRESH_COMMITTED_HISTORY',seconds=180)
                cut=max(2,self.height()-1);self.history(cut+1);self.start_recovery_history(cut+1)
                self.start_providers();self.services=services
                self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                started=time.time_ns();self.core.refresh()
                self.step(UNIT2_QUERY_PHASE,CEC_SWAPS_S08_TRADE=C1_TRADE)
                load_unit2_reconciliation(started)
        finally:
            self.capture.deadline_ns=self.total_deadline_ns
            self.shutdown(False,'S08-UNIT2-QUERY_ONLY')

    def reconcile_c2r(self):
        need(self.query_only and self.query_selection is not None and self.c2r is not None,'S08_C2R_QUERY_ONLY_SELECTION_REQUIRED')
        parent=read(ROOT/C2R_SUPPLEMENT)
        self.total_deadline_ns,self.capture.deadline_ns=validate_c2r_supplement(parent)
        c2r_stopped(ROOT,initial=False)
        self.recovery_deadline_ns=self.capture.deadline_ns;self.btc=core_module()
        try:
            with contextlib.ExitStack() as services:
                with self.btc.LocalCore(ROOT) as original_core:original_core.validate()
                self.clock(resume=True)
                profile=fresh_s08_profile_handoff(self.run,self.lab)
                exact(ROOT/('s08-c2r-query-profile-'+str(time.time_ns())+'.json'),base.encoded(profile))
                self.lifecycle('s08-c2r-query-native-start','start',deadline_ns=self.capture.deadline_ns)
                started_height=self.height()
                self.until(self.height,lambda height:height>started_height+1,'S08_C2R_QUERY_FRESH_HISTORY',seconds=180)
                cut=max(2,self.height()-1);self.history(cut+1);self.start_recovery_history(cut+1)
                self.start_providers();self.services=services
                self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                started=time.time_ns();self.core.refresh()
                self.step('c2r-consumption-reconcile',CEC_SWAPS_S08_TRADE=C1_TRADE,
                    CEC_SWAPS_S08_C2R_QUERY_SELECTION=str(ROOT/C2R_QUERY_SELECTION))
                load_c2r_consumption_reconciliation(started)
        finally:
            self.capture.deadline_ns=self.total_deadline_ns
            # This is observation only, so no financial-completion success flag
            # or final-settlement replay is produced by the query controller.
            self.shutdown(False,'S08-C2R')

    def require_postproof_headroom(self,startup=False):
        protected=getattr(self,'protected_claim',None) is not None
        if protected:_,action=validate_protected_claim_clock(read(ROOT/active_protected_clock_file()))
        else:_,action=validate_retained_clock(read(ROOT/retained_supplement_file()))
        seconds=self.postproof['context']['remaining_forecast']['action_seconds']
        correction=getattr(self,'postproof_correction',None)
        before_effect=0 if protected else correction['context']['pre_effect_forecast']['pre_effect_query_and_actor_seconds'] if correction else 450
        # The retry retains actual 705.134s query/actor evidence plus margin.
        handover_time_startup = bool(protected and self.protected_claim.get('handover_time_startup_execution',False))
        handover_time = bool(protected and self.protected_claim.get('handover_time_amendment',False))
        handover = bool(protected and self.protected_claim.get('handover_successor',False))
        release = bool(protected and self.protected_claim.get('release_successor',False))
        execution = bool(release and self.protected_claim.get('release_execution_successor',False))
        startup_reserve = 1300 if handover_time else 1150 if handover else 850 if execution else READINESS_STARTUP_RESERVE_SECONDS if release or getattr(self,'readiness_startup_correction',None) else 350
        need(seconds==(6300 if handover_time else 5300 if release or handover else 3400 if protected else 2500) and before_effect in (0,450,900) and (action-time.monotonic_ns())/10**9>seconds+before_effect+(startup_reserve if startup else 0)
             and self.total_deadline_ns-action==600*10**9,'S08_POSTPROOF_COMPLETE_TAIL_AND_CLEANUP_HEADROOM')
        if not startup:
            now=time.time();height=self.height()
            horizon=read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds']
            need(now+seconds<horizon and height+(seconds+11)//12<self.native_height_bounds()[1],'S08_POSTPROOF_UNCHANGED_SERVICE_AND_HEIGHT_HEADROOM')

    def history_manifest_extension(self):
        selected=getattr(self,'operational_extension',None)
        if selected is None:return {}
        operational_extension_height_bounds(selected)
        need(sha(ROOT/OPERATIONAL_PERMIT)==OPERATIONAL_PERMIT_SHA,'S08_OPERATIONAL_HISTORY_CHECKED_PERMIT')
        return dict(operational_extension_hex=(ROOT/OPERATIONAL_PERMIT).read_bytes().hex())

    def operational_tail_seconds(self,startup=False):
        if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24):
            forecast=intake_only_successor_authority(return_record=True)['remaining_intake_forecast']
            seconds=forecast['total_seconds'] if startup else forecast['total_seconds']-forecast['startup_seconds']
            if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24):
                seconds-=sum(forecast.get(key,0) for key in getattr(self,'intake_completed_stages',set()))
            return seconds
        if (self.intake_result_path('journey-completion.json')).exists():return self.plan['prospective_budget']['final_cut_accounting_replay']
        budget=self.plan['prospective_budget'];seconds=budget['final_cut_accounting_replay']
        if not all((ROOT/name).exists() for owner in (1,0) for name in (
            f's08-native-onward-received-reopened-owner-{owner}-snapshot.json',f'results/state-native-onward-received-{owner}.json')):
            seconds+=budget['onward_and_intakes']
        if not all((ROOT/name).exists() for name in ('s08-native-payout-reopened-owner-1-snapshot.json','results/state-native-payout-1.json')):
            seconds+=budget['claim_reconciliation_payout']
        # The two complete r13 startup paths reached SDK entry within 356s
        # and 301s. Reserve 500s for this fixed metadata repair; the 3000s
        # onward/intake, 600s final accounting and cleanup budgets remain.
        startup_seconds=(timing_retry_startup_forecast() if _TIMING_HOST_PIN is not None
                         else 500 if OPERATIONAL_RUN_ORDINAL in (13,14) or (_TAIL_SDK_PIN is not None and _TAIL_SDK_REVISION==2) else 1300)
        return seconds+(startup_seconds if startup else 0)

    def operational_native_seconds(self,startup=False):
        seconds=self.operational_tail_seconds(startup)
        if OPERATIONAL_RUN_ORDINAL not in (23,24):return seconds
        if getattr(self,'native_phase_stopped',False):return 0
        forecast=self.intake_authority['remaining_intake_forecast']
        return seconds-(0 if 'accounting_seconds' in self.intake_completed_stages else forecast['accounting_seconds'])

    def require_operational_headroom(self,startup=False):
        need(isinstance(self.operational_extension,VerifiedOperationalExtension),'S08_OPERATIONAL_STATIC_PERMIT_REQUIRED')
        _,action=validate_operational_clock(read(ROOT/OPERATIONAL_CLOCK))
        seconds=self.operational_tail_seconds(startup) if OPERATIONAL_TAIL_ONLY else 6300+(1300 if startup else 0)
        need((action-time.monotonic_ns())/10**9>seconds and self.total_deadline_ns-action==600*10**9,
             'S08_OPERATIONAL_FULL_TAIL_AND_CLEANUP_HEADROOM')
        if not startup or OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24):
            horizon=read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds']
            bounded_seconds=seconds+(600 if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24) else 0)
            if OPERATIONAL_RUN_ORDINAL in (23,24) and getattr(self,'native_phase_stopped',False):
                stop=self.require_native_stop_receipt()
                height=stop['checkpoint']['checkpoint_height'];height_seconds=0
            else:
                height=operational_checkpoint()['checkpoint_height'] if startup else self.observation_native_height() if OPERATIONAL_RUN_ORDINAL==24 else self.height()
                height_seconds=(self.operational_native_seconds(startup)+600 if OPERATIONAL_RUN_ORDINAL in (23,24) else bounded_seconds)
            need(time.time()+bounded_seconds<horizon and height+(height_seconds+11)//12<self.native_height_bounds()[1],
                 'S08_OPERATIONAL_CURRENT_SERVICE_AND_HEIGHT_HEADROOM')

    def require_operational_node_activation(self):
        native_height,monitor_height=self.native_height_bounds()
        expected=dict(permit_digest_hex=self.operational_extension._permit_digest_hex,max_handovers=14,max_native_height=native_height,monitor_max_height=monitor_height)
        rows=[self.api(index,'get_health') for index in range(4)]
        manifest=self.run.manifest
        need(len(rows)==4 and all(row['consensus_ready'] is True and row['signing_halted'] is False
             and row['config_hash_hex']==manifest['config_hash_hex'] and row['profile_id_hex']==manifest['profile_id_hex']
             and all(row['financial']['operational_extension'].get(key)==value for key,value in expected.items()) for row in rows),
             'S08_OPERATIONAL_ALL_FOUR_ACTUAL_ACTIVATIONS')
        # Run startup validated the selected clock before appending activation;
        # health above comes from each retained writer, not environment flags.
        need(self.run.s08_operational_environment()=={key:value for key,value in operational_environment().items() if key in OPERATIONAL_ENVS},'S08_OPERATIONAL_NODE_EXECUTION_CONTEXT')
        clock=read(ROOT/OPERATIONAL_CLOCK);validate_operational_clock(clock)
        lease=dict(clock_sha256_hex=sha(ROOT/OPERATIONAL_CLOCK),selection_sha256_hex=operational_clock_selection_sha(),
            run_ordinal=OPERATIONAL_RUN_ORDINAL,master_authorization_sha256=OPERATIONAL_MASTER_SHA,predecessor_clock_sha256=operational_installed_clock_sha(),
            **operational_checkpoint())
        need(all(row['height']>=clock['checkpoint_height']
             and row['financial']['operational_extension']['effect_lease']==lease for row in rows),
             'S08_OPERATIONAL_ALL_FOUR_CURRENT_JOURNAL_CLOCK_LEASES')
        if OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24):
            capacity=[dict(validator=index,height=row['height'],**{
                key:row['financial'][key] for key in ('ready','completed_handovers','remaining_handovers',
                    'reserved_journal_bytes','max_journal_bytes')}) for index,row in enumerate(rows)]
            need(all(type(row['completed_handovers']) is int and 0<=row['completed_handovers']<=14
                 and type(row['remaining_handovers']) is int and 0<=row['remaining_handovers']<=14
                 and 0<=row['reserved_journal_bytes']<=row['max_journal_bytes'] for row in capacity),
                 'S08_TRANSFER_CURRENT_NATIVE_CAPACITY')
            report=dict(
                schema='cec-swaps-s08-original-transfer-native-capacity-v1',clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
                maximum_handovers=14,maximum_native_height=6144,monitor_maximum_height=6143,validators=capacity,
                scope='CURRENT_WRITER_STATUS_BEFORE_PROVIDERS_AND_ORIGINAL_COMMAND',financial_authority=False)
            try:
                persist_c1_record(operational_capacity_path(),report)
            except Exception as error:
                # The current capacity checks above remain mandatory. This
                # diagnostic projection grants no authority and must not stop
                # an otherwise valid original financial operation.
                print(json.dumps(dict(event='S08_CAPACITY_RECORD_FAILED',error=str(error))),file=sys.stderr,flush=True)

    def execute_operational(self,retry_probe=False,retry_sdk=False,resume_transfer_startup=False,store_correction=False,timing_retry=False):
        need(getattr(self,'operational_extension',None) is not None
             and sum((retry_sdk,retry_probe,resume_transfer_startup,store_correction,timing_retry))<=1
             and ((timing_retry and _TIMING_HOST_PIN is not None and not os.path.lexists(ROOT/TIMING_HOST_USED))
                  or (store_correction and OPERATIONAL_STORE_CORRECTED and not os.path.lexists(ROOT/OPERATIONAL_STORE_CORRECTION_USED))
                  or (resume_transfer_startup and _TRANSFER_STARTUP_PIN is not None and not os.path.lexists(ROOT/TRANSFER_STARTUP_USED))
                  or (retry_sdk and _TAIL_SDK_PIN is not None and not os.path.lexists(ROOT/TAIL_SDK_USED))
                  or (retry_probe is True if _OPERATIONAL_PROBE_PIN is not None else not retry_probe and not retry_sdk and not os.path.lexists(ROOT/OPERATIONAL_CLOCK))),
             'S08_OPERATIONAL_ONE_EXPLICIT_EXECUTION')
        if timing_retry:
            timing_host_correction(require_unused=True);operational_store_correction(require_used=True)
        if store_correction:operational_store_correction(require_unused=True)
        if resume_transfer_startup:original_transfer_startup_correction(_TRANSFER_STARTUP_PIN)
        receipt_name=TIMING_HOST_STOPPED if timing_retry else TAIL_SDK_STOPPED if retry_sdk else (OPERATIONAL_PROBE_STOPPED if retry_probe else OPERATIONAL_STOPPED)
        stopped=operational_stopped(receipt_name)
        # Static permit DATA supplies prospective height room before any clock
        # or writer activation. Current clock/activation checks still own effects.
        seconds=self.operational_tail_seconds(True) if OPERATIONAL_TAIL_ONLY else 1300+6300
        horizon=read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds']
        height_seconds=self.operational_native_seconds(True)+600 if OPERATIONAL_RUN_ORDINAL in (23,24) else seconds+600 if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24) else (self.operational_tail_seconds(False) if OPERATIONAL_TAIL_ONLY else 6300)
        need(read(ROOT/receipt_name)['checkpoint_height']+(height_seconds+11)//12<self.native_height_bounds()[1]
             and time.time()+(seconds+600 if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24) else seconds)<horizon,
             'S08_OPERATIONAL_PROSPECTIVE_SERVICE_AND_HEIGHT_HEADROOM')
        profile_started=time.monotonic()
        if not retry_probe and not retry_sdk and not resume_transfer_startup and not timing_retry:phase(self.capture,self.roles,'validate-profile')
        profile_seconds=time.monotonic()-profile_started
        prepared_profile=None
        prepared_profile_seconds=0
        if resume_transfer_startup:
            prepared_profile=read(ROOT/'s08-original-transfer-offline-profile-r14.json')
        elif timing_retry:
            prepared_profile=read(ROOT/'s08-original-transfer-offline-profile-r15-store-corrected.json')
        elif OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24):
            # Profile preparation is offline. Finish it before the single new
            # clock starts immediately ahead of the first live clock service.
            handoff_started=time.monotonic()
            with operational_environment_scope():
                prepared_profile=fresh_s08_profile_handoff(self.run,self.lab)
            prepared_profile_seconds=time.monotonic()-handoff_started
            exact(ROOT/f's08-original-transfer-offline-profile-r{OPERATIONAL_RUN_ORDINAL+3}{"-store-corrected" if OPERATIONAL_STORE_CORRECTED else ""}.json',base.encoded(prepared_profile))
        offline=read(ROOT/'offline-validation.json')
        need(offline['status']=='PASS' and offline['clocks_started'] is False and offline['native_services_started'] is False
             and offline['actual_epoch_blocks']==5,'S08_OPERATIONAL_OFFLINE_PROFILE_BEFORE_CLOCK')
        if OPERATIONAL_RUN_ORDINAL in (22,23,24):
            preflight_started=time.monotonic()
            result=preflight_late_abort_namespace(self.roles)
            record_successor_timing('namespace_static_preflight',preflight_started,'PASS',**{key:value for key,value in result.items() if key!='status'})
        clock=read(ROOT/OPERATIONAL_CLOCK) if retry_probe or retry_sdk or resume_transfer_startup or store_correction or timing_retry else start_operational_clock(self.operational_selection)
        self.total_deadline_ns,self.capture.deadline_ns=validate_operational_clock(clock)
        self.recovery_deadline_ns=self.capture.deadline_ns
        self.require_operational_headroom(startup=True)
        if timing_retry:
            persist_c1_record(ROOT/TIMING_HOST_USED,dict(schema='cec-swaps-s08-r15-timing-host-correction-used-v1',
                correction_sha256=_TIMING_HOST_PIN['sha256_hex'],clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
                selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),action_deadline_monotonic_ns=clock['action_deadline_monotonic_ns'],
                deadline_monotonic_ns=clock['deadline_monotonic_ns']))
        if store_correction:
            persist_c1_record(ROOT/OPERATIONAL_STORE_CORRECTION_USED,dict(
                schema='cec-swaps-s08-r15-store-artifact-correction-used-v1',authority_sha256=OPERATIONAL_STORE_CORRECTION_SHA,
                clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),original_selection_sha256=OPERATIONAL_STORE_ORIGINAL_SELECTION_SHA,
                corrected_selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),action_deadline_monotonic_ns=clock['action_deadline_monotonic_ns'],
                deadline_monotonic_ns=clock['deadline_monotonic_ns']))
        if resume_transfer_startup:
            persist_c1_record(ROOT/TRANSFER_STARTUP_USED,dict(schema='cec-swaps-s08-original-transfer-startup-correction-used-v1',
                correction_sha256=_TRANSFER_STARTUP_PIN['sha256_hex'],clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
                selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),used_monotonic_ns=time.monotonic_ns(),
                action_deadline_monotonic_ns=clock['action_deadline_monotonic_ns'],deadline_monotonic_ns=clock['deadline_monotonic_ns']))
        if OPERATIONAL_RUN_ORDINAL not in (15,16,17,18,19,20,21,22,23,24) and OPERATIONAL_TAIL_ONLY and (self.intake_result_path('journey-completion.json')).exists():
            with operational_environment_scope():self.verify_final()
            return
        if retry_probe:
            correction=operational_probe_correction(_OPERATIONAL_PROBE_PIN)
            need(not os.path.lexists(ROOT/OPERATIONAL_PROBE_USED),'S08_PROBE_CORRECTION_ONE_RETRY')
            persist_c1_record(ROOT/OPERATIONAL_PROBE_USED,dict(schema='cec-swaps-s08-probe-correction-used-v1',
                correction_sha256=_OPERATIONAL_PROBE_PIN['sha256_hex'],clock_sha256=correction['clock_sha256']))
        if retry_sdk:
            correction=tail_sdk_correction(check_build=True)
            if _TAIL_SDK_REVISION==2:
                offline=read(ROOT/'s08-tail-sdk-correction-offline-r13-02.json')
                folder=ROOT/'captures/s08-tail-sdk-offline-r13-02'
                need(offline['status']=='PASS' and offline['correction_sha256']==_TAIL_SDK_PIN['sha256_hex']
                     and offline['sdk']==correction['sdk'] and offline['services_started'] is False
                     and read(folder/'wait.json')['actual_exit']==0 and sha(folder/'stdout')==offline['stdout_sha256']
                     and b'SWAPS_S08_PHASE_PASS' in (folder/'stdout').read_bytes(),
                     'S08_TAIL_SDK_ACTUAL_OFFLINE_PATH_REQUIRED')
            parent=read(Path(correction['phase_parent']['path']))
            need(time.monotonic_ns()+self.operational_tail_seconds(True)*10**9<parent['deadline_monotonic_ns'],
                 'S08_TAIL_SDK_ORIGINAL_PHASE_HEADROOM')
            persist_c1_record(ROOT/TAIL_SDK_USED,dict(schema='cec-swaps-s08-tail-sdk-correction-used-v1',root=str(ROOT),
                correction_sha256=_TAIL_SDK_PIN['sha256_hex'],clock_sha256=correction['original_clock']['sha256_hex'],
                used_monotonic_ns=time.monotonic_ns(),action_deadline_monotonic_ns=clock['action_deadline_monotonic_ns'],
                deadline_monotonic_ns=clock['deadline_monotonic_ns']))
        self.btc=core_module();success=False
        with operational_environment_scope():
            try:
                with contextlib.ExitStack() as services:
                    handoff_started=time.monotonic()
                    profile=prepared_profile if prepared_profile is not None else fresh_s08_profile_handoff(self.run,self.lab)
                    exact(ROOT/('s08-operational-profile-'+str(time.time_ns())+'.json'),base.encoded(profile))
                    self.clock(resume=True)
                    handoff_seconds=prepared_profile_seconds if prepared_profile is not None else time.monotonic()-handoff_started
                    cold_started=time.monotonic()
                    tail_seconds=self.operational_tail_seconds(False) if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24) else 3600 if OPERATIONAL_RUN_ORDINAL in (11,12,13,14) else 6300
                    if OPERATIONAL_RUN_ORDINAL in (11,12,13,14,15,16,17,18,19,20,21,22,23,24):
                        need(self.operational_tail_seconds(False)==tail_seconds,'S08_TRANSFER_ORIGINAL_REMAINING_TAIL_RESERVE')
                    preopen_deadline,adoption_deadline=protected_handover_preopen_deadlines(self.capture.deadline_ns,tail_seconds=tail_seconds)
                    engines=[]
                    try:
                        nodes=preopen_protected_readiness_nodes(self.run,stopped,self.capture.deadline_ns,
                            preopen_deadline_ns=preopen_deadline,engine_records=engines,operational=self.operational_extension,tail_seconds=tail_seconds)
                        self.lifecycle('s08-operational-startup-adopt','start',deadline_ns=adoption_deadline)
                        require_protected_readiness_adoption(self.run,stopped,nodes,expected_engines=engines)
                        cold_seconds=time.monotonic()-cold_started
                    except Exception as failure:
                        record_successor_timing('native_startup',cold_started,'FAILED_BEFORE_READY',error=str(failure))
                        persist_c1_record(operational_performance_path(),dict(
                            schema='cec-swaps-s08-operational-performance-v1',status='FAIL',run_ordinal=OPERATIONAL_RUN_ORDINAL,error=str(failure),
                            native_preopen_and_adoption_seconds=time.monotonic()-cold_started,
                            fresh_profile_handoff_seconds=handoff_seconds,offline_sdk_profile_seconds=profile_seconds,
                            artifact_setup_seconds=self.operational_artifact_setup_seconds,claim_phase_started=False))
                        raise
                    record_successor_timing('native_startup',cold_started,'PASS')
                    timings=dict(cold_start_target_seconds=60,cold_start_target_met=cold_seconds<60,native_preopen_and_adoption_seconds=cold_seconds,fresh_profile_handoff_seconds=handoff_seconds,
                        offline_sdk_profile_seconds=profile_seconds,offline_sdk_profile_reused=retry_probe or retry_sdk or resume_transfer_startup,
                        artifact_setup_seconds=self.operational_artifact_setup_seconds)
                    self.require_operational_node_activation()
                    probe=OperationalPerformanceProbe(self,nodes+engines,timings)
                    if OPERATIONAL_RUN_ORDINAL>=6:
                        reused=reuse_completed_operational_smoke()
                        persist_c1_record(operational_performance_path(),dict(
                            schema='cec-swaps-s08-operational-startup-v1',status='PASS',
                            scope='CURRENT_NATIVE_ACTIVATION_WITH_REUSED_BLOCK_EPOCH_GATES',
                            run_ordinal=OPERATIONAL_RUN_ORDINAL,reused_smoke=reused,**timings,
                            cold_process_metrics_since_spawn=probe._process_sample()))
                        print(json.dumps(dict(event='S08_REUSED_BLOCK_EPOCH_GATES',evidence=reused)),flush=True)
                    else:probe.run()
                    if OPERATIONAL_RUN_ORDINAL not in (19,20,21,22,23,24):
                        with self.btc.LocalCore(ROOT) as original_core:setup=original_core.validate()
                    # Providers and Core readiness do not consume history.
                    # The first wallet step exports once at its actual cut.
                    provider_started=time.monotonic() if OPERATIONAL_RUN_ORDINAL in (12,13,14,15,16,17,18,19,20,21,22,23,24) else None;provider_status='PARTIAL'
                    try:
                        self.start_providers();provider_status='PASS'
                    finally:record_successor_timing('provider_initialization',provider_started,provider_status)
                    self.services=services
                    self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                    if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24):setup=self.core.validate()
                    self.require_operational_headroom()
                    if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24):self.finish_intake_only(setup)
                    elif OPERATIONAL_TAIL_ONLY:self.resume_completed_claim_tail(setup)
                    else:self.resume_activated_monitor(setup,self.operational_selection)
                    success=True
            finally:
                self.capture.deadline_ns=self.total_deadline_ns
                primary=sys.exception()
                try:self.shutdown(success,'S08-OPERATIONAL-EXTENSION')
                except BaseException as cleanup_error:
                    if primary is None:raise
                    primary.add_note('S08_FINAL_CLEANUP_SECONDARY: '+str(cleanup_error))
            if success:self.verify_final()

    def execute_postproof(self,retry=False):
        need(self.postproof is not None and self.unit4_completion,'S08_POSTPROOF_EXPLICIT_RETAINED_ACTION')
        prospective=(ROOT/RETAINED_COMPLETION_SELECTION).exists()
        protected=getattr(self,'protected_claim',None) is not None
        startup_correction = getattr(self,'readiness_startup_correction',None)
        handover_time_startup = bool(protected and self.protected_claim.get('handover_time_startup_execution',False))
        handover_time = bool(protected and self.protected_claim.get('handover_time_amendment',False))
        handover = bool(protected and self.protected_claim.get('handover_successor',False))
        release = bool(protected and self.protected_claim.get('release_successor',False))
        execution = bool(release and self.protected_claim.get('release_execution_successor',False))
        preopen = handover or release or startup_correction is not None
        if startup_correction is not None:
            need(protected and not retry and protected_readiness_selected(), 'S08_READINESS_STARTUP_CURRENT_PROTECTED_SCOPE')
            parent = read(ROOT/PROTECTED_READINESS_CLOCK)
            self.total_deadline_ns,self.capture.deadline_ns = validate_protected_claim_clock(parent)
        elif protected:
            need(not retry and not os.path.lexists(ROOT/active_protected_clock_file())
                 and not os.path.lexists(ROOT/active_protected_query_file()),'S08_PROTECTED_ONE_EXPLICIT_START')
            if handover or release or protected_readiness_selected():
                names = ('swap-s08-protected-claim-handover-time.json','swap-s08-protected-claim-handover.used') if handover_time else ('swap-s08-protected-claim-handover.json','swap-s08-protected-claim-handover.used') if handover else ('swap-s08-protected-claim-release.json','swap-s08-protected-claim-release.used') if release else ('swap-s08-protected-claim-readiness.json','swap-s08-protected-claim-readiness.used')
                need(not any(os.path.lexists(ROOT/'restored/bob'/name) for name in names),
                    'S08_PROTECTED_READINESS_NEW_PIN_UNTOUCHED')
        elif retry:
            need(prospective and self.postproof_correction is not None and not os.path.lexists(ROOT/RETAINED_EXECUTION_STARTED),'S08_RETAINED_EXECUTION_ONE_EXPLICIT_CORRECTED_RETRY')
            parent=read(ROOT/RETAINED_COMPLETION_SUPPLEMENT)
            self.total_deadline_ns,self.capture.deadline_ns=validate_retained_completion_supplement(parent)
        elif prospective:
            need(not os.path.lexists(ROOT/RETAINED_COMPLETION_SUPPLEMENT),'S08_RETAINED_TIME_ONCE_NO_AUTOMATIC_RENEWAL')
        else:
            parent=read(ROOT/UNIT4_COMPLETION_SUPPLEMENT)
            self.total_deadline_ns,self.capture.deadline_ns=validate_unit4_completion_supplement(parent)
            need(not os.path.lexists(ROOT/UNIT4_POSTPROOF_STARTED),'S08_POSTPROOF_EXECUTION_ONCE')
        phase(self.capture,self.roles,'validate-profile')
        offline=read(ROOT/'offline-validation.json')
        need(offline['status']=='PASS' and offline['clocks_started'] is False
             and offline['native_services_started'] is False and offline['actual_epoch_blocks']==5,'S08_POSTPROOF_OFFLINE_PROFILE_BEFORE_RESTART')
        if protected and startup_correction is None:
            parent=start_protected_claim(self.protected_claim)
            self.total_deadline_ns,self.capture.deadline_ns=validate_protected_claim_clock(parent)
        elif not protected and prospective and not retry:
            parent=start_retained_completion(self.postproof)
            self.total_deadline_ns,self.capture.deadline_ns=validate_retained_completion_supplement(parent)
        self.recovery_deadline_ns=self.capture.deadline_ns
        self.require_postproof_headroom(startup=True)
        if startup_correction is not None:
            stopped = protected_readiness_startup_stopped(self.protected_claim)
            need(stopped == startup_correction['stopped'], 'S08_READINESS_STARTUP_STOPPED_EVIDENCE_UNCHANGED')
        else:
            stopped=protected_claim_stopped(readiness=protected_readiness_selected(),release=release,execution=execution,handover=handover,handover_time=handover_time,handover_time_startup=handover_time_startup) if protected else retained_execution_stopped() if retry else unit4_postproof_stopped()
            need(stopped==(self.postproof_correction if retry else self.postproof)['context']['stopped'],'S08_POSTPROOF_SELECTED_CURRENT_STOPPED_STATE')
        if retry:
            persist_c1_record(ROOT/RETAINED_EXECUTION_STARTED,dict(schema='cec-swaps-s08-retained-completion-execution-started-v1',
                correction_sha256=sha(ROOT/RETAINED_EXECUTION),original_selection_sha256=sha(ROOT/RETAINED_COMPLETION_SELECTION),supplement_sha256=sha(ROOT/RETAINED_COMPLETION_SUPPLEMENT),
                **{key:parent[key] for key in ('started_monotonic_ns','action_deadline_monotonic_ns','deadline_monotonic_ns')},checked_monotonic_ns=time.monotonic_ns(),current_stopped_verification=stopped))
        elif not prospective and not protected:
            # An execution audit selects software only; the old clock is copied.
            persist_c1_record(ROOT/UNIT4_POSTPROOF_STARTED,dict(schema='cec-swaps-s08-unit4-postproof-execution-started-v1',
                mode=UNIT4_POSTPROOF_MODE,selection_sha256=sha(ROOT/UNIT4_POSTPROOF_SELECTION),supplement_sha256=sha(ROOT/UNIT4_COMPLETION_SUPPLEMENT),
                started_monotonic_ns=parent['started_monotonic_ns'],action_deadline_monotonic_ns=parent['action_deadline_monotonic_ns'],
                deadline_monotonic_ns=parent['deadline_monotonic_ns'],checked_monotonic_ns=time.monotonic_ns(),
                no_new_proof_recovery=True,current_stopped_verification=stopped))
        self.btc=core_module();success=False
        try:
            with contextlib.ExitStack() as services:
                if not preopen:
                    if OPERATIONAL_RUN_ORDINAL not in (19,20,21,22,23,24):
                        with self.btc.LocalCore(ROOT) as original_core:setup=original_core.validate()
                    self.clock(resume=True)
                profile=fresh_s08_profile_handoff(self.run,self.lab)
                exact(ROOT/('s08-retained-completion-profile-'+str(time.time_ns())+'.json'),base.encoded(profile))
                if not preopen:
                    self.lifecycle('s08-retained-completion-native-start','start',deadline_ns=self.capture.deadline_ns)
                else:
                    self.require_postproof_headroom(startup=True)
                    if startup_correction is not None:
                        need(sha(C/'scripts/swaps-s08.py') == startup_correction['controller_sha256']
                             and protected_readiness_startup_stopped(self.protected_claim) == stopped,
                             'S08_READINESS_STARTUP_REVIEWED_SOURCE_AND_STOPPED_EVIDENCE')
                        persist_c1_record(ROOT/READINESS_STARTUP_CORRECTION, dict(
                            schema='cec-swaps-s08-protected-readiness-startup-correction-v1',
                            selection_sha256=sha(ROOT/PROTECTED_READINESS_SELECTION), clock_sha256=sha(ROOT/PROTECTED_READINESS_CLOCK),
                            time_owner_decision_sha256=parent['time_owner_decision_sha256'],
                            stopped_state_sha256=sha(ROOT/READINESS_STARTUP_STOPPED), failure_sha256=stopped['failure_sha256'],
                            controller_sha256=startup_correction['controller_sha256'], previous_controller_sha256=startup_correction['previous_controller_sha256'],
                            driver_sha256=self.run.binary_sha256('driver'),
                            **{key:parent[key] for key in ('started_monotonic_ns','action_deadline_monotonic_ns','deadline_monotonic_ns')},
                            preopen_seconds=READINESS_PREOPEN_SECONDS, startup_reserve_seconds=READINESS_STARTUP_RESERVE_SECONDS,
                            financial_tail_seconds=3400, cleanup_reserve_seconds=600, checked_monotonic_ns=time.monotonic_ns()))
                    engines=None
                    if handover_time:
                        # An opened frozen node waits only90s for its own
                        # engine. Start the preserved signing clock first.
                        self.clock(resume=True)
                        preopen_deadline,adoption_deadline=protected_handover_preopen_deadlines(self.capture.deadline_ns)
                        engines=[]
                        nodes=preopen_protected_readiness_nodes(self.run,stopped,self.capture.deadline_ns,preopen_deadline_ns=preopen_deadline,engine_records=engines)
                    else:
                        adoption_deadline=min(self.capture.deadline_ns,time.monotonic_ns()+(1000 if handover else 750 if execution else 600)*10**9)
                        nodes=preopen_protected_readiness_nodes(self.run,stopped,adoption_deadline,preopen_seconds=850 if handover else 600 if execution else 450)
                    if not handover_time:self.clock(resume=True)
                    self.lifecycle('s08-protected-readiness-startup-adopt','start',deadline_ns=adoption_deadline)
                    require_protected_readiness_adoption(self.run,stopped,nodes,expected_engines=engines)
                    if OPERATIONAL_RUN_ORDINAL not in (19,20,21,22,23,24):
                        with self.btc.LocalCore(ROOT) as original_core:setup=original_core.validate()
                started_height=self.height()
                self.until(self.height,lambda height:height>started_height+1,'S08_POSTPROOF_FRESH_COMMITTED_NATIVE_HISTORY',seconds=180)
                cut=max(2,self.height()-1);self.history(cut+1);self.start_recovery_history(cut+1)
                self.start_providers();self.services=services
                self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                # The single phase writes a fresh writer-locked query receipt
                # before ordinary Continue; native code owns its current gate.
                self.resume_activated_monitor(setup,self.postproof)
                success=True
        finally:
            self.capture.deadline_ns=self.total_deadline_ns
            self.shutdown(success,'S08-PROTECTED-CLAIM' if protected else 'S08-UNIT4-RETAINED-CANDIDATE')
        if success:self.verify_final()

    def execute_startup_reissue(self,retry=False):
        final_unit=getattr(self,'unit3',None) is not None
        need(self.startup_reissue is not None,'S08_STARTUP_REISSUE_EXPLICIT_SELECTED_ACTION')
        selected=current_unit4_selection() if getattr(self,'unit4',False) else unit3_selection() if final_unit else startup_reissue_selection()
        if retry:
            need(not getattr(self,'unit4_completion',False),'S08_UNIT4_COMPLETION_NO_AUTOMATIC_TIME_RENEWAL')
            supplement=retry_unit4(selected) if getattr(self,'unit4',False) else retry_unit3(selected) if final_unit else retry_startup_reissue(selected)
        else:
            phase(self.capture,self.roles,'validate-profile')
            offline=read(ROOT/'offline-validation.json')
            need(offline['status']=='PASS' and offline['clocks_started'] is False
                 and offline['native_services_started'] is False and offline['actual_epoch_blocks']==5,'S08_STARTUP_REISSUE_OFFLINE_GATE')
            supplement=start_unit4_completion(selected) if getattr(self,'unit4_completion',False) else start_unit4(selected) if getattr(self,'unit4',False) else start_unit3(selected) if final_unit else start_startup_reissue(selected)
        self.total_deadline_ns,self.capture.deadline_ns=(validate_current_unit4_supplement(supplement) if getattr(self,'unit4',False) else validate_unit3_supplement(supplement) if final_unit else validate_startup_reissue_supplement(supplement))
        self.recovery_deadline_ns=self.capture.deadline_ns;self.btc=core_module();success=False
        try:
            with contextlib.ExitStack() as services:
                with self.btc.LocalCore(ROOT) as original_core:setup=original_core.validate()
                self.clock(resume=True)
                profile=fresh_s08_profile_handoff(self.run,self.lab)
                exact(ROOT/('s08-startup-reissue-profile-query-'+str(time.time_ns())+'.json'),base.encoded(profile))
                self.lifecycle('s08-startup-reissue-native-start','start',deadline_ns=self.capture.deadline_ns)
                started_height=self.height()
                self.until(self.height,lambda height:height>started_height+1,'S08_STARTUP_REISSUE_FRESH_COMMITTED_NATIVE_HISTORY',seconds=180)
                cut=max(2,self.height()-1);self.history(cut+1);self.start_recovery_history(cut+1)
                self.start_providers();self.services=services
                self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                preflight_started=time.time_ns();self.core.refresh()
                self.step('unit4-recovery-preflight' if getattr(self,'unit4',False) else 'unit3-recovery-preflight' if final_unit else 'startup-reissue-preflight',CEC_SWAPS_S08_TRADE=C1_TRADE)
                self.startup_reissue_authorization=(load_unit4_preflight(preflight_started,selected) if getattr(self,'unit4',False) else load_unit3_preflight(preflight_started,selected) if final_unit else load_startup_reissue_preflight(preflight_started,selected))
                # The owner retains and consumes its opaque proof-recovery
                # permit. The controller supplies only the original command.
                self.resume_activated_monitor(setup,selected)
                success=True
        finally:
            self.capture.deadline_ns=self.total_deadline_ns
            self.shutdown(success,'S08-UNIT4-CONTINUATION' if getattr(self,'unit4',False) else 'S08-UNIT3-AMENDMENT' if final_unit else 'S08-C2R-STARTUP-REISSUE')
        if success:self.verify_final()

    def require_startup_reissue_tail_headroom(self):
        final_unit=getattr(self,'unit3',None) is not None;selected=self.unit3 if final_unit else self.startup_reissue
        parent=read(ROOT/(current_unit4_supplement_file() if getattr(self,'unit4',False) else UNIT3_SUPPLEMENT if final_unit else STARTUP_REISSUE_SUPPLEMENT))
        _,action=validate_current_unit4_supplement(parent) if getattr(self,'unit4',False) else validate_unit3_supplement(parent) if final_unit else validate_startup_reissue_supplement(parent)
        now=time.time();height=self.height();report=self.startup_reissue_authorization
        seconds=selected['context']['remaining_forecast']['action_seconds']
        need(seconds==2500 and (action-time.monotonic_ns())/10**9>seconds
             and self.total_deadline_ns-action==600*10**9,'S08_STARTUP_REISSUE_COMPLETE_TAIL_AND_CLEANUP_HEADROOM')
        decision=checked_unit4_authorization(report,parent,selected) if getattr(self,'unit4',False) else checked_unit3_authorization(report,parent,selected) if final_unit else checked_startup_reissue_authorization(report,parent,selected)
        policies=report['saved_policy_lifetimes'];service=report['service_authority']
        need(type(policies['verified_at_unix']) is int and 0<=now-policies['verified_at_unix']<=300
             and type(service['verified_at_unix']) is int and 0<=now-service['verified_at_unix']<=300
             and isinstance(policies['recipient_until_unix'],list) and policies['recipient_until_unix'],
             'S08_STARTUP_REISSUE_FRESH_POLICY_AND_SERVICE_CHECKS')
        claim=selected['context']['remaining_forecast']['retained_phase_seconds']['s07-command-native-claim']
        horizons=[policies['sender_until_unix'],*policies['recipient_until_unix']]
        need(all(type(value) is int and value>now+claim+180 for value in horizons)
             and type(report['service_horizon_unix']) is int and report['service_horizon_unix']>now+seconds
             and height+(seconds+11)//12<self.native_height_bounds()[1],'S08_STARTUP_REISSUE_SAVED_POLICIES_SERVICE_AND_HEIGHT')
        exact(ROOT/('s08-startup-reissue-headroom-'+str(time.time_ns())+'.json'),base.encoded(dict(status='PASS',current_height=height,
            checked_unix=now,remaining_tail_seconds=seconds,cleanup_reserve_seconds=600,action_deadline_monotonic_ns=action,
            signed_first_reveal_before_unix=decision['first_reveal_before_unix'],public_fact_digest_hex=decision['fact_digest_hex'],
            authorization_sha256=report['_retained_report_sha256'],recovery_reservations_valid=True,
            opaque_permit_consumption='owner-only one-use; no controller reconstruction or reset')))

    def execute_c2r(self,retry=False):
        need(self.c2r is not None,'S08_C2R_EXPLICIT_SELECTED_ACTION')
        selected=c2r_selection()
        if retry:supplement=retry_c2r(selected)
        else:
            phase(self.capture,self.roles,'validate-profile')
            offline=read(ROOT/'offline-validation.json')
            need(offline['status']=='PASS' and offline['clocks_started'] is False
                 and offline['native_services_started'] is False and offline['actual_epoch_blocks']==5,'S08_C2R_OFFLINE_GATE')
            supplement=start_c2r(selected)
        self.total_deadline_ns,self.capture.deadline_ns=validate_c2r_supplement(supplement)
        self.recovery_deadline_ns=self.capture.deadline_ns;self.btc=core_module();success=False
        try:
            with contextlib.ExitStack() as services:
                with self.btc.LocalCore(ROOT) as original_core:setup=original_core.validate()
                self.clock(resume=True)
                profile=fresh_s08_profile_handoff(self.run,self.lab)
                exact(ROOT/('s08-c2r-profile-query-'+str(time.time_ns())+'.json'),base.encoded(profile))
                self.lifecycle('s08-c2r-native-start','start',deadline_ns=self.capture.deadline_ns)
                started_height=self.height()
                self.until(self.height,lambda height:height>started_height+1,'S08_C2R_FRESH_COMMITTED_NATIVE_HISTORY',seconds=180)
                cut=max(2,self.height()-1);self.history(cut+1);self.start_recovery_history(cut+1)
                self.start_providers();self.services=services
                self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                preflight_started=time.time_ns();self.core.refresh()
                self.step('c2r-recovery-preflight',CEC_SWAPS_S08_TRADE=C1_TRADE)
                self.c2r_authorization=load_c2r_preflight(preflight_started,selected)
                # The owner retains and consumes its opaque proof-recovery
                # permit. The controller supplies only the original command.
                self.resume_activated_monitor(setup,selected)
                success=True
        finally:
            self.capture.deadline_ns=self.total_deadline_ns
            self.shutdown(success,'S08-C2R')
        if success:self.verify_final()

    def require_c2r_tail_headroom(self):
        parent=read(ROOT/C2R_SUPPLEMENT);_,action=validate_c2r_supplement(parent)
        now=time.time();height=self.height();report=self.c2r_authorization
        seconds=self.c2r['context']['remaining_forecast']['action_seconds']
        need(seconds==2500 and (action-time.monotonic_ns())/10**9>seconds
             and self.total_deadline_ns-action==600*10**9,'S08_C2R_COMPLETE_TAIL_AND_CLEANUP_HEADROOM')
        decision=checked_c2r_authorization(report,parent,self.c2r)
        policies=report['saved_policy_lifetimes'];service=report['service_authority']
        need(type(policies['verified_at_unix']) is int and 0<=now-policies['verified_at_unix']<=300
             and type(service['verified_at_unix']) is int and 0<=now-service['verified_at_unix']<=300
             and isinstance(policies['recipient_until_unix'],list) and policies['recipient_until_unix'],
             'S08_C2R_FRESH_POLICY_AND_SERVICE_CHECKS')
        claim=self.c2r['context']['remaining_forecast']['retained_phase_seconds']['s07-command-native-claim']
        horizons=[policies['sender_until_unix'],*policies['recipient_until_unix']]
        need(all(type(value) is int and value>now+claim+180 for value in horizons)
             and type(report['service_horizon_unix']) is int and report['service_horizon_unix']>now+seconds
             and height+(seconds+11)//12<self.native_height_bounds()[1],'S08_C2R_SAVED_POLICIES_SERVICE_AND_HEIGHT')
        exact(ROOT/('s08-c2r-headroom-'+str(time.time_ns())+'.json'),base.encoded(dict(status='PASS',current_height=height,
            checked_unix=now,remaining_tail_seconds=seconds,cleanup_reserve_seconds=600,action_deadline_monotonic_ns=action,
            signed_first_reveal_before_unix=decision['first_reveal_before_unix'],public_fact_digest_hex=decision['fact_digest_hex'],
            authorization_sha256=report['_retained_report_sha256'],recovery_reservations_valid=True,
            opaque_permit_consumption='owner-only one-use; no controller reconstruction or reset')))

    def execute_c2(self,retry=False):
        need(self.c2 is not None,'S08_C2_EXPLICIT_SELECTED_ACTION')
        selected=c2_selection()
        if retry:
            supplement=retry_c2(selected)
        else:
            phase(self.capture,self.roles,'validate-profile')
            offline=read(ROOT/'offline-validation.json')
            need(offline['status']=='PASS' and offline['clocks_started'] is False
                 and offline['native_services_started'] is False and offline['actual_epoch_blocks']==5,'S08_C2_OFFLINE_GATE')
            supplement=start_c2(selected)
        self.total_deadline_ns,self.capture.deadline_ns=validate_c2_supplement(supplement)
        self.recovery_deadline_ns=self.capture.deadline_ns;self.btc=core_module();success=False
        try:
            with contextlib.ExitStack() as services:
                with self.btc.LocalCore(ROOT) as original_core:setup=original_core.validate()
                self.clock(resume=True)
                profile=fresh_s08_profile_handoff(self.run,self.lab)
                exact(ROOT/('s08-c2-profile-query-'+str(time.time_ns())+'.json'),base.encoded(profile))
                self.lifecycle('s08-c2-native-start','start',deadline_ns=self.capture.deadline_ns)
                started_height=self.height()
                self.until(self.height,lambda height:height>started_height+1,'S08_C2_FRESH_COMMITTED_NATIVE_HISTORY',seconds=180)
                cut=max(2,self.height()-1);self.history(cut+1);self.start_recovery_history(cut+1)
                self.start_providers();self.services=services
                self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                authorization_started=time.time_ns()
                self.core.refresh()
                self.step('completion-authorize',CEC_SWAPS_S08_TRADE=C1_TRADE)
                self.c2_authorization=load_c2_authorization(authorization_started)
                self.resume_activated_monitor(setup,selected)
                success=True
        finally:
            self.capture.deadline_ns=self.total_deadline_ns
            self.shutdown(success,'S08-C2')
        if success:self.verify_final()

    def require_c2_tail_headroom(self):
        parent=read(ROOT/C2_SUPPLEMENT);_,action=validate_c2_supplement(parent)
        now=time.time();height=self.height();report=self.c2_authorization
        seconds=self.c2['context']['remaining_forecast']['action_seconds']
        need(seconds==2500 and (action-time.monotonic_ns())/10**9>seconds
             and self.total_deadline_ns-action==600*10**9,'S08_C2_COMPLETE_TAIL_AND_CLEANUP_HEADROOM')
        decision=checked_c2_eligibility(report,parent,self.c2['context']['expected'])
        need(decision['classification']=='verified_public' and decision['new_disclosure'] is False,
             'S08_C2_COMPLETION_REQUIRES_AUTHENTICATED_PUBLIC_KNOWLEDGE')
        policies=report['saved_policy_lifetimes']
        need(type(policies['verified_at_unix']) is int and 0<=now-policies['verified_at_unix']<=300
             and isinstance(policies['recipient_until_unix'],list) and policies['recipient_until_unix'],
             'S08_C2_FRESH_SAVED_POLICY_VALIDATION')
        service=report['service_authority']
        need(type(service['verified_at_unix']) is int and 0<=now-service['verified_at_unix']<=300,
             'S08_C2_FRESH_SERVICE_AUTHORIZATION')
        horizons=[policies['sender_until_unix'],*policies['recipient_until_unix']]
        claim=self.c2['context']['remaining_forecast']['retained_phase_seconds']['s07-command-native-claim']
        need(horizons and all(type(value) is int and value>now+claim+180 for value in horizons)
             and type(report['service_horizon_unix']) is int and report['service_horizon_unix']>now+seconds
             and report['reservations_valid'] is True and height+(seconds+11)//12<self.native_height_bounds()[1],
             'S08_C2_SAVED_POLICIES_SERVICE_RESERVATIONS_AND_HEIGHT')
        exact(ROOT/('s08-c2-headroom-'+str(time.time_ns())+'.json'),base.encoded(dict(status='PASS',
            current_height=height,checked_unix=now,remaining_tail_seconds=seconds,cleanup_reserve_seconds=600,
            action_deadline_monotonic_ns=action,signed_first_reveal_before_unix=decision['first_reveal_before_unix'],
            disclosure_classification=decision['classification'],fact_digest_hex=decision['fact_digest_hex'],
            independent_policy_horizons=horizons,authorization_sha256=report['_retained_report_sha256'])))

    def execute_c1(self,retry=False):
        need(self.c1,'S08_C1_EXPLICIT_SELECTED_ACTION')
        selected=c1_selection()
        phase(self.capture,self.roles,'validate-profile')
        offline=read(ROOT/'offline-validation.json')
        need(offline['status']=='PASS' and offline['clocks_started'] is False
             and offline['native_services_started'] is False and offline['actual_epoch_blocks']==5,'S08_C1_OFFLINE_GATE')
        if self.c1_execution is not None:
            need(retry,'S08_C1_EXECUTION_REQUIRES_SAME_GRANT_RETRY')
            if (ROOT/C1_EXECUTION_CONSUMED).exists():
                validate_c1_execution(self.c1_execution,require_consumed=True)
            else:consume_c1_execution(self.c1_execution)
        if self.c1_authority is not None:
            need(retry,'S08_C1_AUTHORITY_REQUIRES_SAME_GRANT_RETRY')
            if (ROOT/C1_AUTHORITY_CONSUMED).exists():validate_c1_authority(self.c1_authority,require_consumed=True)
            else:consume_c1_authority(self.c1_authority)
        if self.c1_preproof is not None:
            need(retry,'S08_C1_PREPROOF_REQUIRES_SAME_GRANT_RETRY')
            if (ROOT/C1_PREPROOF_CONSUMED).exists():validate_c1_preproof(self.c1_preproof,require_consumed=True)
            else:consume_c1_preproof(self.c1_preproof)
        supplement=retry_c1(selected) if retry else start_c1(selected)
        self.total_deadline_ns,self.capture.deadline_ns=validate_c1_supplement(supplement)
        self.recovery_deadline_ns=self.capture.deadline_ns
        self.btc=core_module();success=False
        try:
            with contextlib.ExitStack() as services:
                with self.btc.LocalCore(ROOT) as original_core:
                    setup=original_core.validate()
                self.clock(resume=True)
                fresh_profile=fresh_s08_profile_handoff(self.run,self.lab)
                exact(ROOT/('s08-c1-profile-query-'+str(time.time_ns())+'.json'),base.encoded(fresh_profile))
                self.lifecycle('s08-c1-native-start','start',deadline_ns=self.capture.deadline_ns)
                started_height=self.height()
                self.until(self.height,lambda h:h>started_height+1,'S08_C1_FRESH_COMMITTED_NATIVE_HISTORY',seconds=180)
                cut=max(2,self.height()-1)
                self.history(cut+1);self.start_recovery_history(cut+1)
                self.start_providers();self.services=services
                self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                # The Rust phase freshly audits/reconciles the original operation,
                # C/N, fee reservation and recovered authority before granting.
                if self.c1_authority is None:self.require_c1_tail_headroom()
                reconciled_started=time.time_ns()
                if retry:self.step('monitor-successor-reconcile',CEC_SWAPS_S08_TRADE=C1_TRADE)
                if self.c1_preproof is not None:
                    self.preproof_reconciliation=require_c1_preproof_reconciliation(reconciled_started)
                else:self.step('monitor-successor-activate',CEC_SWAPS_S08_TRADE=C1_TRADE)
                self.resume_activated_monitor(setup,selected)
                success=True
        finally:
            self.capture.deadline_ns=self.total_deadline_ns
            self.shutdown(success,'S08-C1')
        if success:self.verify_final()

    def execute(self,resume_preterms=False,resume_bob_route=False,resume_core_launch=False,resume_core_executor=False,resume_funded_monitor=False,resume_funded_profile=False,resume_post_import=False,resume_post_activation=False):
        phase(self.capture,self.roles,'validate-profile')
        offline = read(ROOT/'offline-validation.json')
        need(offline['status'] == 'PASS' and offline['clocks_started'] is False
             and offline['native_services_started'] is False and offline['actual_epoch_blocks'] == 5,'S08_OFFLINE_GATE')
        funded_resume=resume_funded_monitor or resume_funded_profile
        resuming=resume_post_activation or resume_post_import or resume_funded_profile or resume_preterms or resume_bob_route or resume_core_launch or resume_core_executor or resume_funded_monitor
        need(sum((resume_preterms,resume_bob_route,resume_core_launch,resume_core_executor,resume_funded_monitor,resume_funded_profile,resume_post_import,resume_post_activation)) <= 1,'S08_ONE_EXPLICIT_CORRECTION_ACTION')
        if resuming:
            need(self.preterms_correction is not None and self.bob_route_correction == resume_bob_route
                 and self.core_launch_correction == resume_core_launch and self.core_executor_correction == resume_core_executor and self.funded_monitor_correction == resume_funded_monitor and self.funded_profile_correction == resume_funded_profile and self.post_import_correction == resume_post_import and self.post_activation_correction == resume_post_activation,'S08_EXPLICIT_MATCHING_CORRECTION_REQUIRED')
            selected=post_activation_selection() if resume_post_activation else post_import_selection() if resume_post_import else funded_profile_selection() if resume_funded_profile else funded_monitor_selection() if resume_funded_monitor else (core_executor_selection() if resume_core_executor else (core_launch_selection() if resume_core_launch else (bob_route_selection() if resume_bob_route else preterms_selection())))
            parent=selected['context']['original_parent']
            if resume_post_import or resume_post_activation:
                self.total_deadline_ns,self.capture.deadline_ns=retained_post_import_parent(parent,self.plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip(),selected['context']['monitor_end'])
            else:
                self.total_deadline_ns,self.capture.deadline_ns=(retained_funded_parent if funded_resume else retained_parent)(parent,self.plan,time.monotonic_ns(),Path('/proc/sys/kernel/random/boot_id').read_text().strip())
            self.recovery_deadline_ns=self.capture.deadline_ns
            selected_name=(POST_ACTIVATION_STARTUP_CORRECTION if self.startup_correction else POST_ACTIVATION_CORRECTION) if resume_post_activation else POST_IMPORT_CORRECTION if resume_post_import else FUNDED_PROFILE_CORRECTION if resume_funded_profile else FUNDED_MONITOR_CORRECTION if resume_funded_monitor else CORE_EXECUTOR_CORRECTION if resume_core_executor else (CORE_LAUNCH_CORRECTION if resume_core_launch else (BOB_ROUTE_CORRECTION if resume_bob_route else PRETERMS_CORRECTION))
            consumed_name=(POST_ACTIVATION_STARTUP_CONSUMED if self.startup_correction else POST_ACTIVATION_CONSUMED) if resume_post_activation else POST_IMPORT_CONSUMED if resume_post_import else FUNDED_PROFILE_CONSUMED if resume_funded_profile else FUNDED_MONITOR_CONSUMED if resume_funded_monitor else CORE_EXECUTOR_CONSUMED if resume_core_executor else (CORE_LAUNCH_CONSUMED if resume_core_launch else (BOB_ROUTE_CONSUMED if resume_bob_route else PRETERMS_CONSUMED))
            consumed_schema='cec-swaps-s08-postactivation-readiness-continuation-v1' if resume_post_activation else 'cec-swaps-s08-postimport-transport-continuation-v1' if resume_post_import else 'cec-swaps-s08-funded-profile-query-continuation-v1' if resume_funded_profile else 'cec-swaps-s08-funded-monitor-bound-continuation-v1' if resume_funded_monitor else 'cec-swaps-s08-prefund-core-executor-continuation-v1' if resume_core_executor else ('cec-swaps-s08-prefund-core-socket-continuation-v1' if resume_core_launch else ('cec-swaps-s08-preloss-bob-routing-continuation-v1' if resume_bob_route else 'cec-swaps-s08-preterms-owner-routing-continuation-v1'))
            exact(ROOT/consumed_name,base.encoded(dict(schema=consumed_schema,
                correction_sha256=sha(ROOT/selected_name),original_parent_sha256=sha(ROOT/'controller-parent.json'),
                deadline_monotonic_ns=self.total_deadline_ns,started_monotonic_ns=time.monotonic_ns(),
                reused_create_protect_contacts_kit=True)))
        else:
            need(self.preterms_correction is None,'S08_CORRECTION_REQUIRES_EXPLICIT_RESUME_ACTION')
            self.enroll_parent()
        if resume_post_activation and self.startup_correction:
            checked_dead_owner_sockets(ROOT)
        self.btc = core_module()
        success = False
        try:
            with contextlib.ExitStack() as services:
                self.core = services.enter_context(self.btc.LocalCore(ROOT))
                setup = self.core.validate(); self.core.refresh()
                need(time.monotonic_ns() < self.capture.deadline_ns,'S08_PARENT_EXPIRED_BEFORE_NATIVE_START')
                self.clock(resume=resuming)
                fresh_profile=fresh_s08_profile_handoff(self.run,self.lab)
                save(ROOT/'captures'/('s08-fresh-profile-query-'+str(time.time_ns())+'.json'),fresh_profile)
                self.lifecycle('s08-native-start','start',deadline_ns=self.capture.deadline_ns)
                self.until(self.height,lambda h:h>=2,'S08_INITIAL_NATIVE_HISTORY',seconds=900)
                self.history(2); self.start_recovery_history(2)
                if resuming:
                    self.start_providers()
                else:
                    self.step('create',1); self.start_providers(); self.step('protect',1); self.step('contacts',1)
                    self.step('recovery-authority-preflight',1)
                    self.step('recovery-save-stale-header',1)
                    self.step('recovery-kit-check',1)
                if resume_post_activation:
                    services.close();self.services=services
                    self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                    self.resume_activated_monitor(setup,selected)
                elif resume_post_import:
                    services.close();self.services=services
                    self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                    self.resume_imported_public_claim(setup,selected)
                elif funded_resume:
                    services.close();self.services=services
                    self.sandbox=services.enter_context(CoreService(self));self.core=self.sandbox
                    self.resume_original_funded_monitor(setup,selected)
                else:
                    if resume_core_launch or resume_core_executor:
                        self.snapshot('original',height=21)
                        timing=read(ROOT/'trade.json')['terms']['timing']
                        approvals={actor:read(ROOT/f'results/approve-{actor}.json')['response']['swap']['approval_id_hex'] for actor in ('bob','carol')}
                    else:
                        if resume_bob_route:
                            # Keep Alice's authenticated H21 pair and collect only the
                            # missing original owners at that exact same signed cut.
                            for owner in (1,2):self.step('snapshot',21,CEC_SWAPS_S08_OWNER=str(owner),CEC_SWAPS_S08_LABEL='original')
                            initial=self.snapshot('original',height=21)
                        else:
                            initial = self.snapshot('original')
                        need([int(r['balances'].get(CEC,0)) for r in initial] == [1000,30,70]
                             and [int(r['balances'].get(TOKEN,0)) for r in initial] == [700,0,0],'S08_ACTUAL_GENESIS_ALLOCATIONS')
                        carol = [n for n in initial[2]['notes'] if n['asset'] == CEC and n['eligible'] and not n['spent']]
                        principal = [n for n in carol if int(n['amount']) == 40]
                        fee = [n for n in carol if int(n['amount']) == 30]
                        bob = [n for n in initial[1]['notes'] if n['asset'] == CEC and int(n['amount']) == 30 and n['eligible'] and not n['spent']]
                        need(len(principal) == len(fee) == len(bob) == 1 and principal[0]['nullifier'] != fee[0]['nullifier'],
                             'S08_DISTINCT_ORIGINAL_PRINCIPAL_AND_FEE_NOTES')
                        save(ROOT/'original-note-selection.json',dict(carol_principal=principal[0]['nullifier'],carol_fee=fee[0]['nullifier'],bob_fee=bob[0]['nullifier']))
                        now = int(time.time())
                        timing = dict(quote_expiry=now+14400,last_new_exposure=now+14700,native_refund=now+28800,external_refund=now+21600,
                            native_clock_lag=300,external_clock_lag=300,clock_uncertainty=2,max_observation_age=300,
                            external_resolution=60,secret_observation=120,native_claim=1800,native_recovery=3600,external_claim=300,safety_margin=300)
                        exact(ROOT/'requests/terms.json',base.encoded(dict(asset_hex=CEC,principal_atoms=40,fee=1,
                            external_atoms=self.plan['external_atoms'],external_fee_ceiling=self.plan['external_fee_ceiling'],timing=timing)))
                        self.step('trade-requests')
                        approvals = {}
                        for owner,actor in ((2,'carol'),(1,'bob')):
                            request = read(ROOT/'requests'/f'approve-{actor}.json')
                            approvals[actor] = self.command(request['label'],owner,request['operation'])['approval_id_hex']
                    # Restart the original retained Core service in its loss-safe
                    # namespace before the first native or trade BTC Fund.
                    services.close()
                    self.services = services
                    self.sandbox = services.enter_context(CoreService(self));self.core = self.sandbox
                    exact(ROOT/'core-preflight-policy.json',base.encoded(read(ROOT/'w/q/swap-external-selection.json')['policy']))
                    self.sandbox.sync_input('core-preflight-policy.json')
                    self.step('core-loss-preflight')
                    need(read(ROOT/'core-loss-preflight.json')['status'] == 'PASS','S08_CORE_LOSS_BOUNDARY_BEFORE_FUNDING')
                    self.require_tail_budget(timing)
                    funding = self.command('native-fund',2,dict(op='fund',command_id=self.command_id('native-fund'),
                        approval_id_hex=approvals['carol'],claimant_root_hex=self.root_id(1),fee=1))
                    trade,fund_tx = funding['trade_id_hex'],funding['transaction_id_hex']
                    self.included(fund_tx)
                    self.complete_after_fund(setup,trade,fund_tx)
                success = True
        finally:
            self.capture.deadline_ns = self.total_deadline_ns
            self.shutdown(success,'s08-pair')
        if success: self.verify_final()

    def shutdown(self,success,scope):
        if getattr(self,'shutdown_finished',False):return
        errors=[];stopped=[];complete=False
        self.stop_clock.set()
        if self.clock_thread:self.clock_thread.join(timeout=2)
        try:stopped=self.capture.stop()
        except BaseException as error:errors.append(error)
        try:
            # Safe cleanup survives parent expiry and failures in other actors.
            if OPERATIONAL_RUN_ORDINAL in (23,24) and getattr(self,'native_phase_stopped',False):
                self.require_native_stop_receipt()
            elif OPERATIONAL_RUN_ORDINAL in (23,24) and getattr(self,'native_safe_stop_completed',False):
                need(self.native_safe_process_records_sha256==sha(self.run.path/'processes.json'),
                     'S08_OBS5_SAFE_STOP_PROCESS_RECORDS_CHANGED')
            else:self.lifecycle('s08-native-stop','stop')
            complete=True
        except BaseException as error:errors.append(error)
        cleanup_path=ROOT/f'cleanup-{time.time_ns()}.json'
        try:
            save(cleanup_path,dict(success=success and complete and not errors,scope=scope,owned_children=stopped,
                native_stop_complete=complete,early_native_stop=getattr(self,'native_stop_receipt',None),
                original_parent_deadline_ns=self.total_deadline_ns,
                cleanup_finished_monotonic_ns=time.monotonic_ns(),
                cleanup_overrun_seconds=max(0,(time.monotonic_ns()-self.total_deadline_ns)/10**9),
                **(dict(cleanup_errors=[dict(type=type(error).__name__,error=str(error)) for error in errors]) if errors else {})))
            if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24):self.ns8_cleanup_pin=dict(path=str(cleanup_path),sha256_hex=sha(cleanup_path))
        except BaseException as error:errors.append(error)
        self.shutdown_finished=complete and not errors
        if errors:
            for error in errors[1:]:errors[0].add_note('S08_CLEANUP_SECONDARY: '+str(error))
            raise errors[0]

    def verify_final(self):
        journey = read(self.intake_result_path('journey-completion.json'))
        cut = journey['checked_height']
        capture = base.Capture(ROOT/'captures')
        capture.deadline_ns = self.total_deadline_ns
        replay_started=time.monotonic();replay_status='PARTIAL'
        try:
            if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24):
                # NS4 explicitly authorizes immutable historical DATA replay.
                # Reuse the pinned independent full H/H+1 replay; unchanged
                # signed corpus does not need a second execution for formatting.
                authority=self.completed_intake_authority()
                replay_path=_operational_pin(authority['shared_cut']['signed_replay'],check_bytes=False)
                folder=replay_path.parent;replay=ns4_signed_replay(authority['shared_cut']['signed_replay'])
            else:
                folder = capture.call('s08-final-signed-replay',[self.run.binary('generator'),'__replay',ROOT/'native',ROOT/'history',str(cut)],
                    {**os.environ,'RAYON_NUM_THREADS':'2'},timeout=min(1800,max(1,(self.total_deadline_ns-time.monotonic_ns())/10**9)))
                replay = read(folder/'stdout')
            records = replay['monetary_records']; applied = replay['applied_transactions']
            expected = journey['native_transactions']
            need(replay['status'] == 'VERIFIED_SIGNED_FULL_REPLAY' and replay['height'] == cut
                 and replay['signed_state_checkpoint']['signed_follow_on_height'] == cut+1,'S08_ACTUAL_SIGNED_FINAL_CUT')
            need(len(records) == len(applied) == len(expected) == len(set(expected)) == 3
                 and {r['transaction'] for r in records} == {r['transaction'] for r in applied} == set(expected),'S08_COMPLETE_MONETARY_AND_APPLIED_SETS')
            need(all(r['fee'] == 1 for r in records) and int(replay['staking']['funded_fee_atoms']) == 3
                 and int(replay['collected_fees_atomic']) == int(replay['outstanding_fee_holdings_atomic']) == 0,'S08_THREE_EXPLICIT_NATIVE_FEES')
            nullifiers = [n for r in records for n in r['nullifiers']]
            need(len(nullifiers) == len(set(nullifiers)) and nullifiers.count(journey['original_payout']) == 1,'S08_NO_DUPLICATE_CONSUMPTION')
            by_tx = {r['transaction']:r for r in records}
            need(by_tx[expected[2]]['nullifiers'] == [journey['original_payout']],'S08_EXACT_ONWARD_INPUT_IN_SIGNED_HISTORY')
            original_inputs = read(ROOT/'original-note-selection.json')
            claim_capture = read(ROOT/'results/native-claim-financial.json')
            need(set(by_tx[expected[0]]['nullifiers']) == {original_inputs['carol_principal'],original_inputs['carol_fee']}
                 and claim_capture['transaction'] == expected[1]
                 and claim_capture['inputs'] == [original_inputs['bob_fee']]
                 and len(by_tx[expected[1]]['nullifiers']) == 2
                 and original_inputs['bob_fee'] in by_tx[expected[1]]['nullifiers'],
                 'S08_ORIGINAL_DISTINCT_FUND_AND_CLAIM_FEE_INPUTS')
            final = [read(ROOT/p) for p in journey['final_snapshots']]
            need(all(r['height'] == cut and r['state_hash'] == replay['state_hash_hex'] for r in final),'S08_REOPENED_WALLETS_MATCH_SIGNED_REPLAY')
            funding_c = by_tx[expected[0]]['outputs'][0]
            need(all(n.get('commitment') != funding_c for r in final for n in r['notes']),'S08_PROTECTED_ESCROW_NOT_ORDINARY_BALANCE')
            original = [read(ROOT/f's08-original-reopened-owner-{n}-snapshot.json') for n in range(3)]
            need(sum(int(r['balances'].get(CEC,0)) for r in original)
                 == sum(int(r['balances'].get(CEC,0)) for r in final)+3 == 1100,'S08_FULL_STOCK_CEC_ACCOUNTING')
            for before,after in zip(original,final):
                need(all(before['balances'].get(asset,0) == after['balances'].get(asset,0) for asset in ('01'*32,'02'*32)),'S08_UNRELATED_TOKEN_BALANCE')
                need(before['supplies']['tokens'] == after['supplies']['tokens'] and after['supplies']['records_sha256'] == replay['registry_records_sha256_hex'],'S08_REGISTRY_UNCHANGED_AND_AUTHENTICATED')
                need({k:str(v) for k,v in after['supplies']['native'].items()} == {k:str(v) for k,v in replay['native_supply'].items()},'S08_SUBSIDY_SUPPLY_ACCOUNTED_SEPARATELY')
            if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24):
                recipient=[note for note in final[0]['notes'] if note['origin']==NS4_TRANSFER and note['index']==0]
                need(len(recipient)==1 and recipient[0]['commitment']==by_tx[NS4_TRANSFER]['outputs'][0]
                     and len(by_tx[NS4_TRANSFER]['outputs'])==1
                     and recipient[0]['asset']==CEC and int(recipient[0]['amount'])==39
                     and recipient[0]['eligible'] is True and recipient[0]['spent'] is False
                     and recipient[0]['locked'] is False,'S08_NS4_EXACT_REPLAY_RECIPIENT_OUTPUT')
            if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24):self.require_ns8_final_terminal(journey)
            summary = dict(status='PASS',checked_height=cut,signed_successor=cut+1,signed_checkpoint=replay['signed_state_checkpoint'],
                monetary_records=records,applied_transactions=applied,explicit_cec_fees=3,native_supply=replay['native_supply'],
                registry_digest_hex=replay['registry_digest_hex'],registry_records_sha256_hex=replay['registry_records_sha256_hex'],
                replay_capture=str(folder.relative_to(ROOT)) if folder.is_relative_to(ROOT) else str(folder),full_replay_sha256=(authority['shared_cut']['signed_replay']['sha256_hex'] if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24) else sha(folder/'stdout')))
            save(self.intake_result_path('final-replay.json'),summary)
            journey['status'] = 'PASS'; journey['final_replay_sha256'] = sha(self.intake_result_path('final-replay.json'))
            save(self.intake_result_path('journey-result.json'),journey);replay_status='PASS'
        finally:
            self.record_intake_timing('final_accounting_against_reused_signed_replay' if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24) else 'final_independent_signed_replay',
                replay_started,replay_status,checked_height=cut,signed_successor=cut+1,
                scope='accounting against pinned prior NS4 offline replay; original execution timing retained separately' if OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24)
                else 'replay call and final accounting verification; prior history export excluded')
            save(self.intake_result_path('replay-cleanup.json'),capture.stop())


def intake_lifecycle_label():
    return 'obs6' if OPERATIONAL_RUN_ORDINAL==24 else 'obs5' if OPERATIONAL_RUN_ORDINAL==23 else 'obs3' if OPERATIONAL_RUN_ORDINAL==22 else 'obs2' if OPERATIONAL_RUN_ORDINAL==21 else 'ns8-r1' if OPERATIONAL_RUN_ORDINAL==20 else f'ns{OPERATIONAL_RUN_ORDINAL-11}'


class IntakeOnlyJourney(Journey):
    """One closed reuse of observations below the completed financial workflow."""
    def __init__(self,**options):
        need(OPERATIONAL_RUN_ORDINAL in (15,16,17,18,19,20,21,22,23,24) and OPERATIONAL_TAIL_ONLY,'S08_NS4_EXPLICIT_INTAKE_ENTRY')
        checked_started=time.monotonic()
        self.intake_authority=intake_only_successor_authority(return_record=True)
        self.completed_ns7_validation_seconds=time.monotonic()-checked_started
        self.intake_phases=[];self.intake_actor_reports=[]
        self.intake_completed_stages={'corpus_export_seconds'} if OPERATIONAL_RUN_ORDINAL in (19,20) else set()
        super().__init__(**options)

    def require_native_running(self):
        need(not getattr(self,'native_shutdown_started',False),'S08_OBS5_NATIVE_PHASE_TERMINAL')

    def api(self,*arguments,**options):
        self.require_native_running()
        return super().api(*arguments,**options)

    def height(self):
        self.require_native_running()
        return super().height()

    def history(self,*arguments,**options):
        self.require_native_running()
        return super().history(*arguments,**options)

    def lifecycle(self,label,operation,**options):
        if operation!='stop':self.require_native_running()
        return super().lifecycle(label,operation,**options)

    def read_native_stopped_checkpoint(self):
        # Existing bounded reader verifies all four signed Comet commits and
        # retained public post-state metadata, without rereading private journals.
        need(sha(OBS5_CHECKPOINT_READER)==OBS5_CHECKPOINT_READER_SHA,'S08_OBS5_STOPPED_CHECKPOINT_READER_PIN')
        folder=self.capture.call('s08-obs5-stopped-checkpoint',
            ['bwrap','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
             OBS5_CHECKPOINT_READER,self.run.path],dict(PATH='/usr/bin:/bin'),timeout=30)
        checkpoint=read(folder/'stdout')
        need(checkpoint['schema']=='cec-swaps-s08-stopped-comet-checkpoint-v1' and checkpoint['status']=='PASS'
             and len(checkpoint['validators'])==4 and all(row['signed_header_verified'] is True
                 and row['database_read_only'] is True for row in checkpoint['validators'])
             and checkpoint['journal_content_bytes_read']==0 and checkpoint['financial_database_opened'] is False,
             'S08_OBS5_ACTUAL_SIGNED_STOPPED_CHECKPOINT')
        return dict(path=str(folder/'stdout'),sha256_hex=sha(folder/'stdout'))

    def require_native_stop_receipt(self):
        need(getattr(self,'native_phase_stopped',False),'S08_OBS5_NATIVE_STOP_REQUIRED')
        receipt=read(_operational_pin(self.native_stop_receipt))
        need(receipt['schema']=='cec-swaps-s08-native-stopped-for-accounting-v1'
             and receipt['native_stop_complete'] is True and receipt['whole_journey_pass'] is False
             and receipt['clock_sha256']==sha(ROOT/OPERATIONAL_CLOCK)
             and receipt['selection_sha256']==sha(ROOT/OPERATIONAL_SELECTION)
             and receipt['parent_deadline_monotonic_ns']==self.total_deadline_ns
             and receipt['process_records_sha256']==sha(self.run.path/'processes.json'),
             'S08_OBS5_IMMUTABLE_NATIVE_STOP_BINDING')
        _operational_pin(receipt['signed_checkpoint'])
        return receipt

    def stop_native_for_accounting(self,external_bob):
        need(OPERATIONAL_RUN_ORDINAL in (23,24),'S08_OBS5_EXACT_TRANSITION_SLOT')
        if getattr(self,'native_phase_stopped',False):return self.require_native_stop_receipt()
        self.require_native_running()
        self.require_operational_headroom()
        self.sandbox.collect_after_phase()
        result=selected_observation_result();saved=read(result)
        binding=read(result.with_suffix('.binding.json'))
        need(saved['response']['status']=='observed' and saved['response']['swap']=={key:value for key,value in external_bob.items() if key!='perspective'}
             and binding['status']=='observed' and binding['result_sha256']==sha(result),
             'S08_OBS5_COLLECTED_SUCCESS_REQUIRED')
        observed=external_bob['abort_observation'];provenance=obs2_observation_provenance(external_bob)
        context=self.operational_context['native_funding'];claim=read(ROOT/'monitor-completion.json')['transaction_id_hex']
        original=read(ROOT/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
        need(external_bob['trade_id_hex']==context['trade_id_hex']==C1_TRADE
             and observed['decision']=='native_resolved' and observed['financial_effects'] is False
             and observed['external']['state']=='Claimed'
             and observed['native_consumed_by_transaction_id_hex']==claim
             and all(observed[key]==original[key] for key in ('native_funding_transaction_id_hex',
                 'native_escrow_commitment_hex','native_consumption_hex')),
             'S08_OBS5_EXACT_COMPLETED_ABORT')
        self.reuse_ns8_bob_terminal()
        need(getattr(self,'observation_guard_error',None) is None,'S08_OBS6_SAFE_STOP_REFUSES_PROMOTION')
        need(not self.provider_unexpected_exit and self.provider.poll() is None
             and self.sandbox.process.poll() is None,'S08_OBS5_CONTINUING_DEPENDENCIES_REQUIRED')
        cause=observation_source_failure()
        if cause is not None:raise cause
        source=self.history_server
        need(source is not None and source.poll() is None,'S08_OBS5_LIVE_SOURCE_BEFORE_STOP')
        before_records=self.run.processes()
        current_identities={(row['pid'],row['start_ticks']) for row in before_records if self.run.check_process(row)}
        need(len(current_identities)==8,'S08_OBS5_CURRENT_FOUR_NODE_ENGINE_PAIRS')
        started=time.monotonic_ns()
        # A terminal boundary even if Stop/collection fails; no native retry can
        # reopen observation authority. Final cleanup can finish safe Stop only.
        self.native_shutdown_started=True
        self.capture.stop_one(source)
        need(source.poll() is not None,'S08_OBS5_PUBLIC_SOURCE_STOP_CONFIRMED')
        self.history_server=None
        result_stop=self.lifecycle('s08-obs5-native-stop','stop')
        need(result_stop['status']=='STOPPED' and result_stop['history_preserved'] is True,
             'S08_OBS5_SAFE_NATIVE_STOP_RESULT')
        records=self.run.processes()
        need(records and not any(self.run.check_process(row) for row in records),
             'S08_OBS5_ALL_NATIVE_INCARNATIONS_EXITED')
        clock=read(ROOT/OPERATIONAL_CLOCK)
        current=[row for row in records if (row['pid'],row['start_ticks']) in current_identities]
        need(len(current)==8 and all(row['terminal']=='STOPPED_PIDFD_EXIT_OBSERVED' for row in current),
             'S08_OBS5_NATIVE_EXIT_OBSERVED_NOT_MISSING_PID')
        ports=sorted({int(operator[key].rsplit(':',1)[1]) for operator in self.run.manifest['validators']
            for key in ('api_address','abci_address','engine_rpc')}|{19457})
        for port in ports:
            with socket.socket() as probe:
                probe.settimeout(.25)
                need(probe.connect_ex(('127.0.0.1',port))==errno.ECONNREFUSED,'S08_OBS5_NATIVE_LISTENER_STILL_OPEN')
        self.native_safe_stop_completed=True
        self.native_safe_process_records_sha256=sha(self.run.path/'processes.json')
        source_rows=[read(path) for path in (observation_attempt_root()/'public-source').glob('[0-9]*.json')]
        need(source_rows,'S08_OBS5_DURABLE_PUBLIC_SOURCE_CAPTURES_REQUIRED')
        checkpoint_pin=self.read_native_stopped_checkpoint();checkpoint=read(_operational_pin(checkpoint_pin))
        need(provenance['signed_successor_height']<=checkpoint['checkpoint_height']<self.native_height_bounds()[1],
             'S08_OBS5_STOPPED_HEIGHT_BOUND')
        path=ROOT/observation_record_name('native-stopped-for-accounting')
        persist_freshness_record(path,dict(schema='cec-swaps-s08-native-stopped-for-accounting-v1',
            native_stop_complete=True,whole_journey_pass=False,started_monotonic_ns=started,
            stopped_monotonic_ns=time.monotonic_ns(),stopped_unix_ns=time.time_ns(),
            parent_deadline_monotonic_ns=self.total_deadline_ns,clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
            selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),result=dict(path=str(result),sha256_hex=sha(result)),
            result_binding_sha256=sha(result.with_suffix('.binding.json')),
            phase_evidence_sha256=sha(ROOT/f's08-intake-only-phase-evidence-r{OPERATIONAL_RUN_ORDINAL+3}.json'),
            observation=provenance,signed_checkpoint=checkpoint_pin,checkpoint=checkpoint,
            process_records_sha256=sha(self.run.path/'processes.json'),native_processes=current,closed_ports=ports,
            source_actual_exit=source.poll(),native_stop_result=result_stop,
            continuing_services=['Core','executor','provider','shared wall clock'],
            remaining_wall_action_seconds=self.operational_tail_seconds(False),
            action_deadline_monotonic_ns=clock['action_deadline_monotonic_ns'],cleanup_reserve_seconds=600,
            service_wall_horizon=read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds'],
            native_residency_seconds=(time.monotonic_ns()-clock['started_monotonic_ns'])/10**9,
            last_public_source_request_started_monotonic_ns=max(row['request_started_monotonic_ns'] for row in source_rows),
            last_public_source_response_captured_monotonic_ns=max(row['response_captured_monotonic_ns'] for row in source_rows)))
        self.native_stop_receipt=dict(path=str(path),sha256_hex=sha(path));self.native_phase_stopped=True
        self.intake_lifecycle('NATIVE_STOPPED_CORE_ACCOUNTING',receipt=self.native_stop_receipt,
            checkpoint_height=checkpoint['checkpoint_height'])
        self.require_operational_headroom()
        return self.require_native_stop_receipt()

    def intake_lifecycle(self,event,**fields):
        if OPERATIONAL_RUN_ORDINAL not in (18,19,20,21,22,23,24):return
        persist_c1_record(ROOT/f's08-{intake_lifecycle_label()}-lifecycle-{time.monotonic_ns()}-{event}.json',dict(
            schema='cec-swaps-s08-intake-lifecycle-v1',event=event,
            monotonic_ns=time.monotonic_ns(),**fields))

    def start_providers(self):
        self.intake_lifecycle('PROVIDER_START')
        try:super().start_providers()
        except BaseException:
            self.intake_lifecycle('PROVIDER_START_FAILED',actual_exit=None if self.provider is None else self.provider.poll())
            raise
        if OPERATIONAL_RUN_ORDINAL not in (18,19,20,21,22,23,24):return
        self.intake_lifecycle('PROVIDER_READY',pid=self.provider.pid,actual_exit=self.provider.poll())
        self.provider_unexpected_exit=False
        self.provider_watch_stop=threading.Event()
        self.observation_guard_error=None
        def watch():
            cancelled=set();next_height_check=0
            while not self.provider_watch_stop.wait(.1):
                status=self.provider.poll()
                if OPERATIONAL_RUN_ORDINAL==24 and not getattr(self,'native_shutdown_started',False):
                    plan=getattr(self,'observation_safe_stop_plan',None)
                    if plan is not None and time.monotonic()>=next_height_check:
                        next_height_check=time.monotonic()+5
                        try:
                            self.check_observation_safe_stop(plan)
                        except BaseException as error:
                            if not getattr(self,'native_shutdown_started',False) and self.observation_guard_error is None:
                                self.observation_guard_error=str(error)
                                self.intake_lifecycle('OBSERVATION_SAFE_STOP_REQUIRED',error=str(error))
                if status is None and self.observation_guard_error is None:continue
                if status is not None and not self.provider_unexpected_exit:
                    self.provider_unexpected_exit=True
                    self.intake_lifecycle('PROVIDER_UNEXPECTED_EXIT',actual_exit=status)
                # Wait for the exact wrapper incarnation to install its buffered
                # handler before requesting authenticated active-owner Stop.
                for process,folder,record in tuple(self.capture.children):
                    if not record['label'].startswith(('s08-snapshot','s08-command')) or process.pid in cancelled or process.poll() is not None:continue
                    ready=ROOT/f's08-{intake_lifecycle_label()}-stop-ready-{process.pid}.json'
                    if not ready.exists():continue
                    try:value=read(ready)
                    except (FileNotFoundError,json.JSONDecodeError):continue
                    if value != dict(pid=process.pid,start_ticks=record['start_ticks']):continue
                    try:process.send_signal(signal.SIGTERM)
                    except ProcessLookupError:pass
                    cancelled.add(process.pid)
        self.provider_watch=threading.Thread(target=watch,name='s08-ns7-provider-watch')
        self.provider_watch.start()

    def intake_provider_teardown(self):
        if getattr(self,'provider_teardown_started',False):return
        self.provider_teardown_started=True
        status=None if self.provider is None else self.provider.poll()
        self.intake_lifecycle('DEPENDENCY_TEARDOWN_BEGIN',provider_actual_exit=status,
            unexpected_exit=getattr(self,'provider_unexpected_exit',False))
        stop=getattr(self,'provider_watch_stop',None)
        if stop is not None:
            stop.set();self.provider_watch.join(timeout=2)
            need(not self.provider_watch.is_alive(),'S08_NS7_PROVIDER_WATCH_STOPPED')

    def shutdown(self,success,scope):
        if getattr(self,'shutdown_finished',False):return
        provider=self.provider;errors=[]
        if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24):
            try:self.intake_provider_teardown()
            except BaseException as error:errors.append(error)
        # A watcher/diagnostic failure cannot strand Core, providers or signers.
        try:result=super().shutdown(success and not errors,scope)
        except BaseException as error:errors.append(error)
        finally:
            if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24):
                self.ns8_provider_actual_exit=None if provider is None else provider.poll()
                try:self.intake_lifecycle('DEPENDENCIES_STOPPED',provider_actual_exit=self.ns8_provider_actual_exit)
                except BaseException as error:errors.append(error)
        if errors:
            for error in errors[1:]:errors[0].add_note('S08_DEPENDENCY_CLEANUP_SECONDARY: '+str(error))
            raise errors[0]
        return result

    def step(self,name,height=None,release=False,completed_without_ready=False,**extra):
        self.require_native_running()
        require_intake_only_phase(name,extra,native_ready=True if release else None)
        need(not completed_without_ready,'S08_NS4_NO_RECOVERY_COMPLETION_ROUTE')
        if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24):
            need(not getattr(self,'provider_unexpected_exit',False) and self.provider.poll() is None,
                 'S08_NS7_PROVIDER_UNEXPECTED_TERMINAL')
            self.intake_lifecycle('OWNER_STAGE_BEGIN',phase=name,owner=extra.get('CEC_SWAPS_S08_OWNER','1'))
        report_prefix=('s08-'+extra['CEC_SWAPS_S08_LABEL']+'-owner-'+extra['CEC_SWAPS_S08_OWNER']
                       if name=='snapshot' else 's08-final-external-bob')
        report_pattern=report_prefix+'*-actor.json'
        produced=(observation_attempt_root()/'produced' if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) else ROOT)
        before=set(produced.glob(report_pattern))
        guest_tree=observation_service_view()/'root'
        before.update(produced/path.relative_to(guest_tree) for path in guest_tree.glob(report_pattern))
        completed=False;reports=[]
        try:
            result=super().step(name,height,release=False,**extra)
            completed=True
        finally:
            # Terminal DATA belongs to the actor even if its phase refused.
            # Preserve every discovered report before judging successful Stop;
            # missing terminal counters remain UNKNOWN.
            paths=set(produced.glob(report_pattern))-before
            for guest in guest_tree.glob(report_pattern):
                if produced/guest.relative_to(guest_tree) not in before:
                    host=produced/guest.relative_to(guest_tree)
                    paths.add(host if host.exists() else guest)
            for path in sorted(paths):
                report=read(path)
                reports.append(dict(path=str(path),sha256_hex=sha(path),
                    terminal_fields_complete=all(key in report for key in ('outcome','terminal_error','proof_jobs_started',
                        'network_jobs_started','unfinished_workers','worker_failures')),
                    **{key:report.get(key) for key in ('outcome','terminal_error','proof_jobs_started',
                        'network_jobs_started','unfinished_workers','worker_failures')}))
            if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24):
                self.intake_lifecycle('OWNER_STAGE_END',phase=name,owner=extra.get('CEC_SWAPS_S08_OWNER','1'),
                    phase_completed=completed,provider_actual_exit=self.provider.poll(),terminal_reports=len(reports))
            self.intake_actor_reports.extend(reports)
            terminal_ok=bool(reports) and all(row['terminal_fields_complete'] and row['outcome']=='stopped' and row['terminal_error'] is None
                and row['proof_jobs_started']==row['unfinished_workers']==row['worker_failures']==0 for row in reports)
            self.intake_phases.append(dict(phase=name,owner=extra.get('CEC_SWAPS_S08_OWNER','1'),
                label=extra.get('CEC_SWAPS_S08_LABEL','final-external-bob'),actor_reports=reports,
                phase_status='PASS' if completed and terminal_ok else 'FAILED_OR_REFUSED',
                terminal_report_status='PASS' if terminal_ok else 'UNKNOWN' if not reports else 'FAIL'))
            replace_view(ROOT/f's08-intake-only-phase-evidence-r{OPERATIONAL_RUN_ORDINAL+3}.json',base.encoded(dict(
                schema='cec-swaps-s08-intake-only-phase-evidence-v1',run_ordinal=OPERATIONAL_RUN_ORDINAL,
                phases=self.intake_phases,actor_reports=self.intake_actor_reports)))
        need(terminal_ok,'S08_NS4_ACTUAL_TERMINAL_AND_ZERO_NEW_MONETARY_PROOFS')
        if OPERATIONAL_RUN_ORDINAL in (18,19,20,21,22,23,24):
            need(not self.provider_unexpected_exit and self.provider.poll() is None,'S08_NS7_PROVIDER_UNEXPECTED_TERMINAL')
        return result

    def reuse_ns8_bob_terminal(self):
        # Reconciliation may reuse a completed original observation, never
        # manufacture terminal counters or issue a second command to obtain them.
        evidence=read(ROOT/f's08-intake-only-phase-evidence-r{OPERATIONAL_RUN_ORDINAL+3}.json')
        need(evidence['schema']=='cec-swaps-s08-intake-only-phase-evidence-v1' and evidence['run_ordinal']==OPERATIONAL_RUN_ORDINAL
             and evidence['phases'] and evidence['actor_reports'],'S08_NS8_RETAINED_BOB_TERMINAL_REQUIRED')
        for phase in evidence['phases']:
            need(phase['phase']=='command' and phase['owner']=='1' and phase['label']=='final-external-bob'
                 and phase['phase_status']==phase['terminal_report_status']=='PASS'
                 and phase['actor_reports'],'S08_NS8_RETAINED_BOB_PHASE')
            need(all(row in evidence['actor_reports'] for row in phase['actor_reports']),'S08_NS8_RETAINED_BOB_REPORT_JOIN')
        for row in evidence['actor_reports']:
            path=Path(row['path'])
            produced=(observation_attempt_root()/'produced' if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) else ROOT)
            need(path.parent==produced and path.name.startswith('s08-final-external-bob') and path.name.endswith('-actor.json'),
                 'S08_NS8_RETAINED_BOB_REPORT_PATH')
            terminal=read(_operational_pin({key:row[key] for key in ('path','sha256_hex')}))
            need(row['terminal_fields_complete'] is True and terminal['outcome']=='stopped'
                 and terminal['terminal_error'] is None
                 and terminal['proof_jobs_started']==terminal['unfinished_workers']==terminal['worker_failures']==0,
                 'S08_NS8_RETAINED_BOB_HEALTHY_STOP')
        self.intake_reused_bob_phases=evidence['phases'];self.intake_reused_bob_reports=evidence['actor_reports']

    def require_ns8_final_terminal(self,journey):
        ns8_completed_owner_evidence(self.intake_authority)
        cleanup=read(_operational_pin(self.ns8_cleanup_pin))
        clock=read(ROOT/OPERATIONAL_CLOCK)
        need(cleanup['success'] is True and cleanup['native_stop_complete'] is True
             and cleanup['cleanup_overrun_seconds']==0 and cleanup['original_parent_deadline_ns']==self.total_deadline_ns
             and cleanup['cleanup_finished_monotonic_ns']>clock['started_monotonic_ns']
             and self.ns8_provider_actual_exit==0 and not self.provider_unexpected_exit,
             'S08_NS8_ACTUAL_CLEANUP_AND_PROVIDER_TERMINAL')
        phases=self.intake_phases or getattr(self,'intake_reused_bob_phases',[])
        reports=self.intake_actor_reports or getattr(self,'intake_reused_bob_reports',[])
        need(phases and all(row['phase']=='command' and row['owner']=='1'
             and row['label']=='final-external-bob' and row['phase_status']==row['terminal_report_status']=='PASS'
             for row in phases) and reports,
             'S08_NS8_ACTUAL_BOB_HEALTHY_TERMINAL_REQUIRED')
        for row in reports:
            terminal=read(_operational_pin({key:row[key] for key in ('path','sha256_hex')}))
            need(terminal['outcome']=='stopped' and terminal['terminal_error'] is None
                 and terminal['proof_jobs_started']==terminal['unfinished_workers']==terminal['worker_failures']==0
                 and type(terminal['network_jobs_started']) is int and terminal['network_jobs_started']>=0,
                 'S08_NS8_ACTUAL_BOB_ZERO_PROOFS_HEALTHY_STOP')
        external=read(self.intake_result_path('external-accounting.json'))
        need(external['status']=='PASS' and external['external']==journey['external']
             and journey['native_transactions'][-1]==NS4_TRANSFER,'S08_NS8_REQUIRED_EXTERNAL_JOIN')

    def transfer(self,*arguments,**options):
        raise RuntimeError('S08_NS4_TRANSFER_DISPATCH_FORBIDDEN')

    def observation_native_height(self):
        self.require_native_running()
        heights=[self.api(index,'get_health')['height'] for index in range(4)]
        need(all(type(height) is int and height>0 for height in heights),'S08_OBS6_CURRENT_NATIVE_HEIGHT')
        return max(heights)

    def check_observation_safe_stop(self,plan):
        need(self.observation_native_height()<plan['native_safe_stop_height']
             and time.monotonic_ns()<plan['deadline_monotonic_ns'],
             'S08_OBS6_OBSERVATION_SAFE_STOP_BOUNDARY')

    def start_obs2_public_source(self):
        self.require_native_running()
        need(OPERATIONAL_RUN_ORDINAL in (21,22,23,24) and self.history_server is None,
             'S08_OBS2_ONE_PUBLIC_SOURCE_START')
        native_config=ROOT/'native'/self.run.manifest['validators'][0]['node_config']
        need(sha(native_config)==self.run.manifest['immutable_files_sha256'][str(native_config.relative_to(ROOT/'native'))],
             'S08_OBS2_PUBLIC_SOURCE_NATIVE_CONFIG_PIN')
        clock=read(ROOT/OPERATIONAL_CLOCK)
        deadline=min(self.capture.deadline_ns-120*10**9,clock['action_deadline_monotonic_ns'])
        if OPERATIONAL_RUN_ORDINAL==24:
            horizon=read(ROOT/'clock-origin.json')['unix_seconds']+read(ROOT/'limits.json')['funded_seconds']
            self.observation_safe_stop_plan=observation_parent_plan(clock,self.observation_native_height(),horizon,self.capture.deadline_ns)
            deadline=self.observation_safe_stop_plan['deadline_monotonic_ns']
            persist_freshness_record(ROOT/observation_record_name('safe-stop-plan'),self.observation_safe_stop_plan)
        def pin(path):return dict(path=str(path),sha256_hex=sha(path))
        path=ROOT/observation_record_name('public-source')
        persist_freshness_record(path,dict(schema='cec-swaps-s08-obs2-public-source-v1',
            run_ordinal=OPERATIONAL_RUN_ORDINAL,capture_root=str(observation_attempt_root()/'public-source'),
            source_address=self.runtime['history_address'],native_address=self.run.manifest['validators'][0]['api_address'],
            history_trust=pin(ROOT/'restored/bob/original-inputs/history-trust'),native_config=pin(native_config),
            clock=pin(ROOT/OPERATIONAL_CLOCK),selection=pin(ROOT/OPERATIONAL_SELECTION),deadline_monotonic_ns=deadline))
        self.history_server,_=self.capture.spawn('obs2-public-history-source',
            [sys.executable,'-B',C/'scripts/swaps-s08.py','_obs2-history-source',path],
            {**os.environ,**operational_environment()})
        def bound():
            need(self.history_server.poll() is None,'S08_OBS2_PUBLIC_SOURCE_TERMINAL')
            with socket.socket() as connection:
                connection.settimeout(.1)
                return connection.connect_ex(('127.0.0.1',19457))==0
        self.until(bound,bool,'S08_OBS2_PUBLIC_SOURCE_READY',seconds=10)

    def command(self,label,owner,operation):
        self.require_native_running()
        need(label=='final-external-bob' and owner==1
             and operation==dict(op='external',trade_id_hex=C1_TRADE,operation=dict(operation='abort')),
             'S08_NS4_OUTGOING_COMMAND_FORBIDDEN')
        return super().command(label,owner,operation)

    def external(self,label,owner,trade,operation):
        self.require_native_running()
        need(label=='final-external-bob' and owner==1 and trade==C1_TRADE
             and operation==dict(operation='abort'),'S08_INTAKE_EXACT_EXTERNAL_OBSERVATION')
        request=ROOT/'requests/final-external-bob.json'
        if OPERATIONAL_RUN_ORDINAL in (16,17,18,19,20,21,22,23,24):
            exact(request,base.encoded(dict(schema='cec-swaps-s08-command-v1',label=label,owner=owner,
                operation=dict(op='external',trade_id_hex=trade,operation=operation),drop_native_ack=False)))
            require_intake_only_phase('command',dict(CEC_SWAPS_S08_REQUEST=str(request)))
            output=(observation_result_path() if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) else ROOT/'results/final-external-bob.json')
            need(not os.path.lexists(output),'S08_COMMAND_IS_SINGLE_USE')
        if OPERATIONAL_RUN_ORDINAL in (16,17,18,19,20):
            started=time.monotonic()
            used=ROOT/f's08-intake-core-freshness-r{OPERATIONAL_RUN_ORDINAL+3}.used'
            outcome=used.with_suffix('.json')
            # Existing or incomplete evidence is uncertainty, even if today's tip
            # is fresh. A new clock never authorizes replay of an earlier call.
            need(not os.path.lexists(used) and not os.path.lexists(outcome),'S08_INTAKE_FRESHNESS_ALREADY_CONSUMED_OR_UNCERTAIN')
            setup=self.core.validate();policy=setup['policy']
            timing=read(ROOT/'requests/terms.json')['timing']
            need(timing==read(ROOT/'trade.json')['terms']['timing'],'S08_NS5_ORIGINAL_SIGNED_TERMS')
            need(all(type(value) is int and value>=0 for value in
                (policy['maximum_tip_age'],timing['external_clock_lag'],timing['clock_uncertainty'])),
                'S08_INTAKE_FRESHNESS_EXACT_POLICY_BOUNDS')
            if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24):
                ns8_completed_owner_evidence(self.intake_authority)
                need(not any(os.path.lexists(ROOT/f's08-intake-core-freshness-r{revision}.{suffix}')
                     for revision in (19,20,21) for suffix in ('used','json')),
                     'S08_NS8_PRIOR_FRESHNESS_UNCERTAINTY')
                if OPERATIONAL_RUN_ORDINAL==20:ns8_prior_freshness(self.intake_authority,setup=setup,core=self.core)
                need(setup==read(ROOT/'core/setup.json'),'S08_NS8_SELECTED_ORIGINAL_CORE')
            before=freshness_header(self.core.rpc('getblockheader',[head:=self.core.rpc('getbestblockhash'),'true']),head)
            def fresh(header):
                now=int(time.time())
                return now-header['time']<=policy['maximum_tip_age'] and now-header['mediantime']<=timing['external_clock_lag']+timing['clock_uncertainty']
            stale=not fresh(before)
            record_successor_timing('header_request_freshness_decision',started,'PASS',refresh_required=stale,
                scope='validated exact original request, original Core context and projected real tip')
            if stale:
                started=time.monotonic()
                self.require_operational_headroom() if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24) else None
                binding=dict(request_sha256=sha(request),core_context_sha256=base.hashlib.sha256(base.encoded(setup)).hexdigest(),
                    before=before,fixture_blocks=6)
                if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24):
                    binding.update(run_ordinal=OPERATIONAL_RUN_ORDINAL,selected_clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),
                        selection_sha256=sha(ROOT/OPERATIONAL_SELECTION),prior_closeout_sha256=self.intake_authority['prior_closeout']['sha256_hex'])
                consume=dict(schema='cec-swaps-s08-intake-core-freshness-used-v2',**binding)
                # Pre-encode the mandatory BEFORE schema before any effect. The
                # AFTER header uses the very same bounded projection.
                base.encoded(consume)
                persist_freshness_record(used,consume)
                record_successor_timing('durable_one_use_freshness_record',started,'PASS',scope='exclusive file fsync/directory fsync/exact readback before refresh')
                started=time.monotonic();status='PARTIAL'
                try:
                    self.core.refresh()
                    after=freshness_header(self.core.rpc('getblockheader',[head:=self.core.rpc('getbestblockhash'),'true']),head)
                    need(after['height']==before['height']+6 and after['hash']!=before['hash'],
                         'S08_NS5_BOUNDED_FRESHNESS_BLOCKS')
                    need(self.core.rpc('getblockhash',[str(before['height'])])==before['hash'],
                         'S08_INTAKE_REFRESH_PRESERVES_ORIGINAL_ANCESTRY')
                    need(fresh(after),'S08_INTAKE_REFRESH_FRESH_TIP_AND_MEDIAN_TIME')
                    persist_freshness_record(outcome,dict(schema='cec-swaps-s08-intake-core-freshness-v2',
                        scope='ORIGINAL_TRADE_READ_ONLY_ABORT_DEPENDENCY',**binding,after=after,
                        consumed_record_sha256=sha(used),seconds=time.monotonic()-started,
                        transaction_signing=False,transaction_broadcast=False,mocktime=False))
                    status='PASS'
                finally:record_successor_timing('conditional_real_six_block_refresh',started,status,
                    scope='one invocation; failure/missing AFTER remains consumed')
        started=time.monotonic();status='PARTIAL'
        try:
            value=self.command(label,owner,dict(op='external',trade_id_hex=trade,operation=operation));status='PASS'
            return value
        finally:
            if OPERATIONAL_RUN_ORDINAL in (21,22,23,24):observation_prior_evidence(self.intake_authority)
            record_successor_timing('bob_original_read_only_abort',started,status,
                scope='normal restored CHANGE-route owner; nested opening/audits retained separately')

    def finish_intake_only(self,setup):
        authority=self.completed_intake_authority()
        result,inputs,bob,audit=ns4_original_outcome(authority)
        required=result['required_input'];cut=bob['height']
        reused=ns8_completed_owner_evidence(authority) if OPERATIONAL_RUN_ORDINAL in (19,20,21,22,23,24) else None
        if reused is None:self.included(NS4_TRANSFER)
        started=time.monotonic();status='PARTIAL'
        try:
            if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24):self.require_operational_headroom()
            rows=[bob,reused['alice_snapshot']] if reused is not None else self.snapshot('native-onward-received',(1,0),height=cut)
            status='PASS'
        finally:
            if reused is None:self.record_intake_timing('alice_intake_and_durable_reopen',started,status,checked_height=cut,
                scope='missing Alice only; completed Bob snapshot and matching audit reused')
        spent=[note for note in rows[0]['notes'] if note['nullifier']==required]
        received=[note for note in rows[1]['notes'] if note['origin']==NS4_TRANSFER and note['asset']==CEC
                  and int(note['amount'])==39 and note['index']==0]
        need(len(spent)==len(received)==1 and spent[0]['spent'] is True and spent[0]['eligible'] is False
             and received[0]['eligible'] is True and received[0]['spent'] is False and received[0]['locked'] is False
             and rows[1]['owner']=='p','S08_NS4_EXACT_PAYOUT_SPEND_AND_ALICE_ELIGIBILITY')
        started=time.monotonic();status='PARTIAL'
        try:
            if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24):
                if reused is None:self.intake_completed_stages.add('alice_intake_reopen_seconds')
                self.require_operational_headroom()
            carol=reused['carol_snapshot'] if reused is not None else self.snapshot('final-carol',(2,),height=cut)[0];status='PASS'
        finally:
            if reused is None:self.record_intake_timing('carol_shared_cut_observation',started,status,checked_height=cut)
        final=[rows[1],rows[0],carol]
        need([int(row['balances'].get(CEC,0)) for row in final]==[1039,29,29], 'S08_NS4_FINAL_PRINCIPAL_AND_THREE_FEES')
        # Exact original joins below are observations; no Claim/payout/Transfer
        # producer is invoked, including when a receipt or audit is missing.
        context=self.operational_context;funding=context['native_funding']
        trade=funding['trade_id_hex'];claim_tx=read(ROOT/'monitor-completion.json')['transaction_id_hex']
        original=read(ROOT/'results/bob-abort-both-funded.json')['response']['swap']['abort_observation']
        backing={field:original[field] for field in ('native_funding_transaction_id_hex','native_escrow_commitment_hex','native_consumption_hex')}
        external={'carol':self.retained_c1_carol_claim(trade)}
        started=time.monotonic();status='PARTIAL'
        try:
            if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24):
                if reused is None:self.intake_completed_stages.add('carol_observation_seconds')
                self.require_operational_headroom()
            bob_path=(self.retained_final_bob_result() if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) else ROOT/'results/final-external-bob.json')
            bob_observation_retained=bob_path.exists()
            if bob_observation_retained:
                need(read(bob_path)['response']['status']=='observed','S08_TAIL_EXACT_RETAINED_FINAL_OBSERVATION')
            if reused is not None and bob_observation_retained:self.reuse_ns8_bob_terminal()
            external['bob'],_=self.abort_check('final-external-bob',1,trade,funding['transaction_id_hex'],
                'native_resolved',backing,consumed_by=claim_tx)
            external['bob']['perspective']=dict(scope=('retained restored Bob native_resolved observation at its original cut'
                if bob_observation_retained else 'current restored Bob native_resolved observation'),
                original_native_backing=backing,consumed_by_transaction_id_hex=claim_tx)
            if OPERATIONAL_RUN_ORDINAL in (21,22,23,24):
                self.intake_completed_stages.update(('bob_open_seconds','target1_seconds','target2_seconds'))
                if OPERATIONAL_RUN_ORDINAL in (22,23,24):self.intake_completed_stages.add('command_overhead_seconds')
            if OPERATIONAL_RUN_ORDINAL in (23,24):self.stop_native_for_accounting(external['bob'])
            accounting_started=time.monotonic()
            self.check_external_accounting(setup,external)
            self.record_intake_timing('original_bitcoin_accounting',accounting_started,'PASS',scope='canonical original Fund/Claim, fees, owned input/change, untouched refund and separate fixture')
            status='PASS'
        finally:self.record_intake_timing('final_original_outcome_accounting',started,status)
        started=time.monotonic();status='PARTIAL'
        try:
            if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24):
                self.intake_completed_stages.add('accounting_seconds')
                self.require_operational_headroom()
            if reused is None:self.history(cut+1)
            else:ns4_signed_replay(authority['shared_cut']['signed_replay'])
            status='PASS'
        finally:self.record_intake_timing('signed_corpus_reused_binding' if reused is not None else 'signed_corpus_export',
            started,status,through_height=cut+1,scope='REUSED_NS4_PASS; full replay/corpus unchanged' if reused is not None else 'new export')
        if OPERATIONAL_RUN_ORDINAL in (17,18,19,20,21,22,23,24):
            self.intake_completed_stages.add('final_joins_seconds' if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) else 'corpus_export_seconds')
            self.require_operational_headroom()
        need(reused is not None or any(phase['phase']=='snapshot' and phase['owner']=='0' and phase['actor_reports']
                 for phase in self.intake_phases),'S08_NS4_NEW_ALICE_ORDERLY_STOP_REPORT_REQUIRED')
        if reused is not None:
            need(all(phase['phase']=='command' and phase['owner']=='1' and phase['label']=='final-external-bob'
                 for phase in self.intake_phases),'S08_NS8_EXACT_EXTERNAL_ONLY_PHASES')
        persist_c1_record(self.intake_execution_path(),dict(
            schema='cec-swaps-s08-intake-only-execution-v1',run_ordinal=OPERATIONAL_RUN_ORDINAL,confirmed_transfer_sha256=NS4_TRANSFER,
            selected_clock_sha256=sha(ROOT/OPERATIONAL_CLOCK),phases=self.intake_phases,
            completed_owners=('REUSED_NS7' if reused is not None else 'CURRENT_INTAKE'),
            reused_ns7=(authority['reused_ns7'] if reused is not None else None),
            actor_reports=self.intake_actor_reports,
            reused_bob_terminal_reports=getattr(self,'intake_reused_bob_reports',[]),new_payment_dispatches=0,
            new_monetary_proof_jobs=sum(row['proof_jobs_started'] for row in self.intake_actor_reports),
            financial_dispatch_interval='NOT_APPLICABLE_COMPLETED_IN_NS3',
            scope='actual closed controller phases plus actual new terminal actor counters',**self.intake_execution_extra()))
        save(self.intake_result_path('journey-completion.json'),dict(status='COMPLETE_PENDING_REPLAY',scope='S08 NS4 intake accounting and replay only',
            asset_hex=CEC,checked_height=cut,signed_successor=cut+1,
            native_transactions=[funding['transaction_id_hex'],claim_tx,NS4_TRANSFER],native_fees=3,
            original_payout=required,external=external,
            observation_context=(dict(financial_cut_height=cut,financial_signed_successor=cut+1,
                current_observation=obs2_observation_provenance(external['bob']),
                original_unknown_identity=authority['prior_original_abort_identity'],
                admission=(dict(path=str(ROOT/observation_record_name('original-abort-admitted')),
                    sha256_hex=sha(ROOT/observation_record_name('original-abort-admitted')))
                    if (ROOT/observation_record_name('original-abort-admitted')).exists() else None))
                if OPERATIONAL_RUN_ORDINAL in (21,22,23,24) else None),
            abort_observations=dict(native_only=read(ROOT/'results/bob-abort-native-only.json')['response']['swap'],
                both_funded={actor:read(ROOT/f'results/{actor}-abort-both-funded.json')['response']['swap'] for actor in ('bob','carol')}),
            final_snapshots=['s08-native-onward-received-reopened-owner-0-snapshot.json',
                's08-native-onward-received-reopened-owner-1-snapshot.json','s08-final-carol-reopened-owner-2-snapshot.json']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('prepare-intake-only-successor','resume-intake-only-successor','retry-original-transfer-timing','prepare-original-transfer-store-correction','resume-original-transfer-store-correction','prepare-original-transfer-successor','resume-original-transfer-successor','retry-original-transfer-preopen','retry-operational-tail','prepare-operational-tail','resume-operational-tail','prepare-further-operational-extension','resume-further-operational-extension','retry-operational-probe','prepare-operational-extension','resume-operational-extension','prepare-protected-claim-handover-time-startup','resume-protected-claim-handover-time-startup','prepare-protected-claim-handover-time','resume-protected-claim-handover-time','prepare-protected-claim-handover','resume-protected-claim-handover','prepare-protected-claim-release-execution','resume-protected-claim-release-execution','prepare-protected-claim-release','resume-protected-claim-release','retry-protected-readiness-startup','prepare-protected-claim-readiness','resume-protected-claim-readiness','prepare-protected-claim','resume-protected-claim','prepare-retained-completion-execution-correction','retry-retained-completion','prepare-retained-completion','resume-retained-completion','prepare-unit4-postproof','resume-unit4-postproof','prepare-unit4-completion-allowance','resume-unit4-completion-allowance','prepare-unit4-execution-correction','retry-unit4-continuation','prepare-unit4-continuation','resume-unit4-continuation','prepare-unit3-amendment','correct-unit3-amendment','resume-unit3-amendment','retry-unit3-amendment','prepare-unit2-query','reconcile-unit2-query','prepare-startup-reissue-execution-correction','prepare-startup-reissue','resume-startup-reissue','retry-startup-reissue','prepare-c2r-query','reconcile-c2r','prepare-c2r-execution-correction','prepare-c2r','resume-c2r','retry-c2r','prepare-c2-execution-correction','prepare-c2','resume-c2','retry-c2','prepare-c1-preproof-correction','prepare-c1-authority-correction','prepare-c1-execution-correction','prepare-c1','resume-c1','retry-c1','plan','core-preflight','prepare','correct-preterms','resume-preterms','correct-bob-route','resume-bob-route','correct-core-launch','resume-core-launch','correct-core-executor','resume-core-executor','correct-funded-monitor','resume-funded-monitor','correct-funded-profile','resume-funded-profile','correct-postimport','resume-postimport','correct-postactivation','resume-postactivation','correct-postactivation-startup','resume-postactivation-startup','run'))
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--roles',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--engine-guard-candidate',type=Path)
    parser.add_argument('--controller-sha256')
    parser.add_argument('--probe-correction-sha256')
    parser.add_argument('--startup-correction-sha256')
    parser.add_argument('--timing-correction-sha256')
    parser.add_argument('--sdk-correction-sha256')
    parser.add_argument('--sdk-correction-revision',type=int,choices=(1,2),default=1)
    parser.add_argument('--run-ordinal',type=int)
    args = parser.parse_args()
    need((args.controller_sha256 is not None) == (args.action == 'retry-protected-readiness-startup'), 'S08_READINESS_STARTUP_EXPLICIT_CONTROLLER_SHA')
    need(args.root == ROOT and not ROOT.is_symlink(),'S08_EXACT_ROOT')
    base.ROOT = ROOT
    need((args.run_ordinal is not None)==(args.action in ('prepare-intake-only-successor','resume-intake-only-successor','retry-original-transfer-timing','prepare-original-transfer-store-correction','resume-original-transfer-store-correction','prepare-original-transfer-successor','resume-original-transfer-successor','retry-original-transfer-preopen','retry-operational-tail','prepare-operational-tail','resume-operational-tail','prepare-further-operational-extension','resume-further-operational-extension')),'S08_FURTHER_EXPLICIT_SLOT_ARGUMENT')
    intake_action=args.action in ('prepare-intake-only-successor','resume-intake-only-successor')
    need((args.run_ordinal in (15,16,17,18,19,20,21,22,23,24))==intake_action,'S08_NS4_CLOSED_CLI_ROUTE')
    if args.run_ordinal is not None:select_further_operational_run(args.run_ordinal)
    if intake_action:select_operational_tail()
    if args.action in ('retry-original-transfer-timing','prepare-original-transfer-store-correction','resume-original-transfer-store-correction'):select_operational_store_correction()
    if args.action in ('retry-original-transfer-timing','prepare-original-transfer-store-correction','resume-original-transfer-store-correction','prepare-original-transfer-successor','resume-original-transfer-successor','retry-original-transfer-preopen','retry-operational-tail','prepare-operational-tail','resume-operational-tail'):select_operational_tail()
    successor_action=args.action in ('prepare-original-transfer-successor','resume-original-transfer-successor')
    correction_action=args.action in ('retry-original-transfer-timing','prepare-original-transfer-store-correction','resume-original-transfer-store-correction')
    need((args.run_ordinal in (12,13,14))==(successor_action or correction_action)
         and (not correction_action or args.run_ordinal==12),'S08_TRANSFER_SUCCESSOR_CLOSED_CLI_ROUTE')
    need((args.timing_correction_sha256 is not None)==(args.action=='retry-original-transfer-timing'),'S08_TIMING_HOST_EXPLICIT_PIN')
    if args.action=='retry-original-transfer-timing':timing_host_correction(dict(path=str(ROOT/TIMING_HOST_CORRECTION),sha256_hex=args.timing_correction_sha256),require_unused=True)
    need((args.startup_correction_sha256 is not None)==(args.action=='retry-original-transfer-preopen'),'S08_TRANSFER_STARTUP_EXPLICIT_CORRECTION_PIN')
    if args.action=='retry-original-transfer-preopen':
        original_transfer_startup_correction(dict(path=str(ROOT/TRANSFER_STARTUP_CORRECTION),sha256_hex=args.startup_correction_sha256))
    need((args.sdk_correction_sha256 is not None)==(args.action=='retry-operational-tail'),'S08_TAIL_SDK_EXPLICIT_CORRECTION_PIN')
    if args.action=='retry-operational-tail':
        select_tail_sdk_revision(args.sdk_correction_revision)
        tail_sdk_correction(dict(path=str(ROOT/TAIL_SDK_CORRECTION),sha256_hex=args.sdk_correction_sha256),check_build=True)
    need((args.probe_correction_sha256 is not None)==(args.action=='retry-operational-probe'),'S08_PROBE_EXPLICIT_CORRECTION_PIN')
    if args.action=='retry-operational-probe':
        operational_probe_correction(dict(path=str(ROOT/OPERATIONAL_PROBE_CORRECTION),sha256_hex=args.probe_correction_sha256))
        need(not os.path.lexists(ROOT/OPERATIONAL_PROBE_USED),'S08_PROBE_CORRECTION_ONE_RETRY')
    if args.action == 'plan':
        need(args.plan is not None and not os.path.lexists(args.plan),'S08_NEW_PLAN_DESTINATION')
        private_dir(args.plan.parent)
        exact(args.plan,base.encoded(default_plan()))
        policy(args.plan)
    elif args.action == 'core-preflight':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_CORE_PREFLIGHT_EXACT_SCOPE')
        core_preflight()
    elif args.action == 'prepare':
        need(all(path is not None and path.is_file() and not path.is_symlink()
                 for path in (args.roles,args.plan,args.engine_guard_candidate)),'S08_REQUIRED_PREPARE_INPUTS')
        prepare(args)
    elif args.action in ('prepare-intake-only-successor','prepare-original-transfer-store-correction','prepare-original-transfer-successor','prepare-operational-tail','prepare-operational-extension','prepare-further-operational-extension'):
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_OPERATIONAL_OFFLINE_INPUTS')
        prepare_operational_extension(args.roles)
    elif args.action in ('resume-intake-only-successor','retry-original-transfer-timing','resume-original-transfer-store-correction','resume-original-transfer-successor','retry-original-transfer-preopen','retry-operational-tail','resume-operational-tail','resume-operational-extension','resume-further-operational-extension','retry-operational-probe'):
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_OPERATIONAL_FROZEN_EXECUTION')
        setup_started=time.monotonic();value=(IntakeOnlyJourney if intake_action else Journey)(operational=True)
        value.operational_artifact_setup_seconds=time.monotonic()-setup_started
        value.execute_operational(timing_retry=args.action=='retry-original-transfer-timing',store_correction=args.action=='resume-original-transfer-store-correction',retry_probe=args.action=='retry-operational-probe',retry_sdk=args.action=='retry-operational-tail',resume_transfer_startup=args.action=='retry-original-transfer-preopen')
    elif args.action == 'prepare-protected-claim-handover-time-startup':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_HANDOVER_TIME_STARTUP_OFFLINE_ROLES')
        publish_protected_claim(args.roles,handover=True,handover_time=True,handover_time_startup=True)
    elif args.action == 'resume-protected-claim-handover-time-startup':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_HANDOVER_TIME_STARTUP_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True,handover=True,handover_time=True,handover_time_startup=True).execute_postproof()
    elif args.action == 'prepare-protected-claim-handover-time':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_HANDOVER_TIME_OFFLINE_ROLES')
        publish_protected_claim(args.roles,handover=True,handover_time=True)
    elif args.action == 'resume-protected-claim-handover-time':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_HANDOVER_TIME_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True,handover=True,handover_time=True).execute_postproof()
    elif args.action == 'prepare-protected-claim-handover':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_HANDOVER_OFFLINE_ROLES')
        publish_protected_claim(args.roles,handover=True)
    elif args.action == 'resume-protected-claim-handover':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_HANDOVER_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True,handover=True).execute_postproof()
    elif args.action == 'prepare-protected-claim-release-execution':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_RELEASE_EXECUTION_OFFLINE_ROLES')
        publish_protected_claim(args.roles,release=True,execution=True)
    elif args.action == 'resume-protected-claim-release-execution':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_RELEASE_EXECUTION_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True,release=True,release_execution=True).execute_postproof()
    elif args.action == 'prepare-protected-claim-release':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_PROTECTED_RELEASE_OFFLINE_ROLES')
        publish_protected_claim(args.roles,release=True)
    elif args.action == 'resume-protected-claim-release':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_PROTECTED_RELEASE_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True,release=True).execute_postproof()
    elif args.action == 'retry-protected-readiness-startup':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_READINESS_STARTUP_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True,readiness=True,startup_controller_sha256=args.controller_sha256).execute_postproof()
    elif args.action == 'prepare-protected-claim-readiness':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_PROTECTED_READINESS_OFFLINE_ROLES')
        publish_protected_claim(args.roles, readiness=True)
    elif args.action == 'resume-protected-claim-readiness':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_PROTECTED_READINESS_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True,readiness=True).execute_postproof()
    elif args.action == 'prepare-protected-claim':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_PROTECTED_OFFLINE_ROLES')
        publish_protected_claim(args.roles)
    elif args.action == 'resume-protected-claim':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_PROTECTED_FROZEN_ACTION')
        Journey(unit4_completion=True,postproof=True,protected=True).execute_postproof()
    elif args.action == 'prepare-retained-completion-execution-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_RETAINED_EXECUTION_OFFLINE_ROLES')
        publish_retained_execution(args.roles)
    elif args.action == 'retry-retained-completion':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_RETAINED_EXECUTION_FROZEN_RETRY')
        Journey(unit4_completion=True,postproof=True).execute_postproof(retry=True)
    elif args.action == 'prepare-retained-completion':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_RETAINED_TIME_OFFLINE_ROLES')
        publish_unit4_postproof(args.roles,prospective=True)
    elif args.action == 'resume-retained-completion':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None and (ROOT/RETAINED_COMPLETION_SELECTION).exists(),'S08_RETAINED_TIME_SELECTED_ACTION')
        Journey(unit4_completion=True,postproof=True).execute_postproof()
    elif args.action == 'prepare-unit4-postproof':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_POSTPROOF_OFFLINE_ROLES')
        publish_unit4_postproof(args.roles)
    elif args.action == 'resume-unit4-postproof':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_POSTPROOF_FROZEN_SELECTION')
        Journey(unit4_completion=True,postproof=True).execute_postproof()
    elif args.action == 'prepare-unit4-completion-allowance':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT4_COMPLETION_OFFLINE_ROLES')
        publish_unit4_completion_selection(args.roles)
    elif args.action == 'resume-unit4-completion-allowance':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT4_COMPLETION_FROZEN_SELECTION')
        Journey(unit4_completion=True).execute_startup_reissue()
    elif args.action == 'prepare-unit4-execution-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT4_CORRECTION_OFFLINE_ROLES')
        publish_unit4_execution(args.roles)
    elif args.action == 'prepare-unit4-continuation':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT4_OFFLINE_ROLES')
        publish_unit4_selection(args.roles)
    elif args.action in ('resume-unit4-continuation','retry-unit4-continuation'):
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT4_FROZEN_SELECTION')
        Journey(unit4=True).execute_startup_reissue(retry=args.action=='retry-unit4-continuation')
    elif args.action in ('prepare-unit3-amendment','correct-unit3-amendment'):
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT3_OFFLINE_ROLES')
        publish_unit3_selection(args.roles,correction=args.action=='correct-unit3-amendment')
    elif args.action in ('resume-unit3-amendment','retry-unit3-amendment'):
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT3_FROZEN_SELECTION')
        Journey(unit3=True).execute_startup_reissue(retry=args.action=='retry-unit3-amendment')
    elif args.action == 'prepare-unit2-query':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT2_OFFLINE_QUERY_ROLES')
        publish_unit2_query_selection(args.roles)
    elif args.action == 'reconcile-unit2-query':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_UNIT2_FROZEN_QUERY_SELECTION')
        Journey(unit2_query=True).reconcile_unit2_query()
    elif args.action == 'prepare-startup-reissue-execution-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_STARTUP_EXECUTION_OFFLINE_ROLES')
        publish_startup_reissue_execution_correction(args.roles)
    elif args.action == 'prepare-startup-reissue':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_STARTUP_REISSUE_OFFLINE_ROLES')
        publish_startup_reissue_selection(args.roles)
    elif args.action in ('resume-startup-reissue','retry-startup-reissue'):
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_STARTUP_REISSUE_FROZEN_SELECTION')
        Journey().execute_startup_reissue(retry=args.action=='retry-startup-reissue')
    elif args.action == 'prepare-c2r-query':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C2R_QUERY_OFFLINE_ROLES')
        publish_c2r_query_selection(args.roles)
    elif args.action == 'reconcile-c2r':
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_C2R_QUERY_FROZEN_SELECTION')
        Journey(query_only=True).reconcile_c2r()
    elif args.action == 'prepare-c2r-execution-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C2R_EXECUTION_OFFLINE_ROLES')
        publish_c2r_execution_correction(args.roles)
    elif args.action == 'prepare-c2r':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C2R_OFFLINE_ROLES')
        publish_c2r_selection(args.roles)
    elif args.action in ('resume-c2r','retry-c2r'):
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_C2R_FROZEN_SELECTION')
        Journey().execute_c2r(retry=args.action=='retry-c2r')
    elif args.action == 'prepare-c2-execution-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C2_EXECUTION_OFFLINE_ROLES')
        publish_c2_execution_correction(args.roles)
    elif args.action == 'prepare-c2':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C2_OFFLINE_ROLES')
        publish_c2_selection(args.roles)
    elif args.action in ('resume-c2','retry-c2'):
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_C2_FROZEN_SELECTION')
        Journey().execute_c2(retry=args.action=='retry-c2')
    elif args.action == 'prepare-c1-preproof-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C1_PREPROOF_OFFLINE_ROLES')
        publish_c1_preproof_correction(args.roles)
    elif args.action == 'prepare-c1-authority-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C1_AUTHORITY_OFFLINE_ROLES')
        publish_c1_authority_correction(args.roles)
    elif args.action == 'prepare-c1-execution-correction':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C1_EXECUTION_OFFLINE_ROLES')
        publish_c1_execution_correction(args.roles)
    elif args.action == 'prepare-c1':
        need(args.roles is not None and args.roles.is_file() and args.plan is None and args.engine_guard_candidate is None,'S08_C1_OFFLINE_ROLES')
        publish_c1_selection(args.roles)
    elif args.action in ('resume-c1','retry-c1'):
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_C1_FROZEN_SELECTION')
        Journey().execute_c1(retry=args.action=='retry-c1')
    elif args.action in ('correct-preterms','correct-bob-route','correct-core-launch','correct-core-executor','correct-funded-monitor','correct-funded-profile','correct-postimport','correct-postactivation','correct-postactivation-startup'):
        need(args.roles is not None and args.roles.is_file() and not args.roles.is_symlink()
             and args.plan is None and args.engine_guard_candidate is None,'S08_EXPLICIT_PRETERMS_ROLES')
        if args.action == 'correct-postactivation-startup':publish_post_activation_correction(args.roles,startup=True)
        elif args.action == 'correct-postactivation':publish_post_activation_correction(args.roles)
        elif args.action == 'correct-postimport':publish_post_import_correction(args.roles)
        elif args.action == 'correct-funded-profile':publish_funded_profile_correction(args.roles)
        elif args.action == 'correct-funded-monitor':publish_funded_monitor_correction(args.roles)
        elif args.action == 'correct-core-executor':publish_core_executor_correction(args.roles)
        elif args.action == 'correct-core-launch':publish_core_launch_correction(args.roles)
        elif args.action == 'correct-bob-route':publish_bob_route_correction(args.roles)
        else:publish_preterms_correction(args.roles)
    else:
        need(args.roles is None and args.plan is None and args.engine_guard_candidate is None,'S08_RUN_USES_FROZEN_SELECTION')
        Journey().execute(resume_preterms=args.action == 'resume-preterms',resume_bob_route=args.action == 'resume-bob-route',resume_core_launch=args.action == 'resume-core-launch',resume_core_executor=args.action == 'resume-core-executor',resume_funded_monitor=args.action == 'resume-funded-monitor',resume_funded_profile=args.action == 'resume-funded-profile',resume_post_import=args.action == 'resume-postimport',resume_post_activation=args.action in ('resume-postactivation','resume-postactivation-startup'))


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda s,f:(_ for _ in ()).throw(SystemExit(128+s)))
    if len(sys.argv)==2 and sys.argv[1]=='_late-static-outer':
        result=subprocess.run(core_executor_restrictions()+[sys.executable,'-B',str(C/'scripts/swaps-s08.py'),'_late-static-inner'],
            env=dict(os.environ),stdin=subprocess.DEVNULL,timeout=45)
        raise SystemExit(result.returncode)
    if len(sys.argv)==2 and sys.argv[1]=='_late-static-inner':
        late_abort_static_inputs()
        print('S08_LATE_ABORT_STATIC_INPUTS_PASS')
        raise SystemExit(0)
    if len(sys.argv) == 2 and sys.argv[1] == '_core-supervisor':
        try:supervisor()
        except BaseException as error:
            import traceback
            report=dict(schema='cec-swaps-s08-supervisor-failure-v1',exception_type=type(error).__name__,errno=getattr(error,'errno',None),
                code=str(error)[:1024],frames=[dict(file=frame.filename,line=frame.lineno,function=frame.name) for frame in traceback.extract_tb(error.__traceback__)])
            exact(ROOT/'core/control'/('supervisor-failure-'+str(time.time_ns())+'.json'),base.encoded(report))
            raise
    elif len(sys.argv) == 3 and sys.argv[1] == '_obs2-history-source': obs2_history_source(Path(sys.argv[2]))
    elif len(sys.argv) == 2 and sys.argv[1] == '_core-inner': core_executor()
    elif len(sys.argv) == 2 and sys.argv[1] == '_core-exec': supervised_exec()
    else: main()
