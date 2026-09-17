"""Public synthetic telemetry only: no wallet, DB, HTTP, process or native work."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('cec_storage_metrics_component', ROOT / 'scripts/cec-storage-metrics.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
BOOT = '01234567-89ab-cdef-0123-456789abcdef'
CANARY = 'PUBLIC_SYNTHETIC_UNKNOWN_FIELD_CANARY'


def context(index=0, mode='cec'):
    return {'run_id': 'a' * 32, 'mode': mode, 'network_id_hex': 'b' * 64,
        'config_hash_hex': 'c' * 64, 'profile_id_hex': 'd' * 64,
        'transport_peer_id': '12D3KooW' + 'ABCD'[index] * 44,
        'native_engine_node_id': f'{index + 1:040x}'}


def owner(index=0):
    return {'pid': str(200 + index), 'start_ticks': str(1000 + index), 'boot_id': BOOT}


def clock():
    return {'process': {'pid': '700', 'start_ticks': '900', 'boot_id': BOOT}, 'origin_monotonic_ns': '100000'}


def available(value):
    return {'value': str(value), 'unavailable_reason': None}


def missing(reason):
    return {'value': None, 'unavailable_reason': reason}


def storage(index=0, value=10, native=1000):
    return {**M.FIXED, 'context': context(index), 'db_open_epoch_hex': 'e' * 32,
        'sample_started_ns': str(native), 'sample_finished_ns': str(native + 1),
        'statistics_available': True, 'counter_units': dict(M.COUNTER_UNITS),
        'counters': {name: available(value) for name in M.COUNTER_UNITS},
        'db_gauges': {name: available(0) for name in M.GAUGES},
        'column_family_gauge_units': dict(M.CF_UNITS),
        'column_families': [{'name': name, **{key: available(0) for key in M.CF_UNITS}} for name in M.CF_NAMES]}


def endpoint(index=0, final=False):
    at = (100 if final else 10) + index
    return {'schema': 'cec-storage-endpoint-v1', 'clock': clock(),
        'request_started_ns': str(at), 'request_finished_ns': str(at + 2),
        'process_before': owner(index), 'process_after': owner(index),
        'storage': storage(index, 25 if final else 10, 2000 if final else 1000), 'unavailable_reason': None}


def members():
    return [{'validator_index': str(index), 'validator_id': f'v{index:03}',
        'expected_context': context(index), 'expected_process': owner(index),
        'before': endpoint(index), 'after': endpoint(index, True)} for index in range(4)]


class StorageMetrics(unittest.TestCase):
    def reject(self, code, function, *args):
        with self.assertRaises(M.Invalid) as failure:
            function(*args)
        self.assertEqual(str(failure.exception), code)
        self.assertNotIn(CANARY, str(failure.exception))

    def interval(self, before=None, after=None):
        return M.interval(endpoint() if before is None else before,
            endpoint(final=True) if after is None else after, context(), owner(), clock())

    def test_exact_schema_roundtrip_and_no_input_aliases(self):
        value = storage()
        result = M.decode_storage(json.dumps(value).encode(), context())
        self.assertEqual(result, value)
        result['counters']['flush_file_write_bytes']['value'] = '999'
        result['column_families'][0]['background_errors']['value'] = '999'
        self.assertEqual(value['counters']['flush_file_write_bytes']['value'], '10')
        self.assertEqual(value['column_families'][0]['background_errors']['value'], '0')

    def test_fixed_scope_and_unit_literals_are_not_arbitrary_strings(self):
        for field in M.FIXED:
            value = storage(); value[field] = CANARY
            self.reject('STORAGE_SCHEMA_OR_SCOPE', M.project_storage, value, context())
        for field, key in [('counter_units', 'compact_file_read_bytes'),
                           ('column_family_gauge_units', 'immutable_memtables')]:
            value = storage(); value[field][key] = CANARY
            self.reject('METRIC_UNITS', M.project_storage, value, context())

    def test_unknown_fields_at_each_storage_mapping_are_rejected(self):
        paths = [(), ('context',), ('counter_units',), ('counters',),
            ('counters', 'compact_file_read_bytes'), ('db_gauges',),
            ('db_gauges', 'running_flushes'), ('column_family_gauge_units',),
            ('column_families', 0), ('column_families', 0, 'background_errors')]
        for path in paths:
            value = storage(); target = value
            for part in path:
                target = target[part]
            target['unexpected'] = CANARY
            self.reject('EXACT_FIELDS_REQUIRED', M.project_storage, value, context())

    def test_all_u64_inputs_are_canonical_decimal_strings(self):
        for invalid in [True, False, 0, 1.0, '', '+1', '-1', '00', '01', '1.0', '1e3', ' 1', '1 ', '\n1', '١', '１']:
            value = storage(); value['counters']['compact_file_read_bytes']['value'] = invalid
            self.reject('CANONICAL_U64_REQUIRED', M.project_storage, value, context())
        for invalid in [str(1 << 64), '9' * 20]:
            value = storage(); value['counters']['compact_file_read_bytes']['value'] = invalid
            self.reject('U64_RANGE', M.project_storage, value, context())
        self.reject('CANONICAL_U64_REQUIRED', M.u64, '1' * 21)

    def test_u64_max_roundtrips_without_float_or_saturation(self):
        value = storage(value=M.U64_MAX, native=M.U64_MAX - 1)
        result = M.decode_storage(json.dumps(value).encode(), context())
        self.assertEqual(result['counters']['compact_file_read_bytes']['value'], str(M.U64_MAX))
        self.assertEqual(result['sample_finished_ns'], str(M.U64_MAX))

    def test_flag_domain_is_zero_or_one(self):
        value = storage(); value['column_families'][0]['compaction_pending'] = available(1)
        self.assertEqual(M.project_storage(value, context())['column_families'][0]['compaction_pending']['value'], '1')
        for name in ('compaction_pending', 'mem_table_flush_pending'):
            value = storage(); value['column_families'][0][name] = available(2)
            self.reject('PROPERTY_VALUE_RANGE', M.project_storage, value, context())

    def test_disabled_statistics_preserve_unavailable_while_gauges_can_be_zero(self):
        value = storage(); value['statistics_available'] = False
        value['counters'] = {name: missing('STATISTICS_DISABLED') for name in M.COUNTER_UNITS}
        result = M.project_storage(value, context())
        self.assertTrue(all(row['value'] is None for row in result['counters'].values()))
        self.assertEqual(result['db_gauges']['running_compactions'], available(0))

    def test_statistics_capability_cannot_claim_zero_for_disabled_counters(self):
        value = storage(); value['statistics_available'] = False
        self.reject('STATISTICS_AVAILABILITY_MISMATCH', M.project_storage, value, context())
        value = storage(); value['counters']['compact_file_read_bytes'] = missing('STATISTICS_DISABLED')
        self.reject('STATISTICS_AVAILABILITY_MISMATCH', M.project_storage, value, context())
        value = storage(); value['statistics_available'] = 1
        self.reject('BOOLEAN_REQUIRED', M.project_storage, value, context())

    def test_scoped_property_reasons_and_missing_cf_rows_survive(self):
        value = storage()
        value['db_gauges']['running_flushes'] = missing('UNSUPPORTED_PROPERTY')
        value['column_families'][0]['compaction_pending'] = missing('INVALID_PROPERTY_VALUE')
        for field in M.CF_UNITS:
            value['column_families'][1][field] = missing('MISSING_COLUMN_FAMILY')
        value['column_families'][2]['background_errors'] = missing('PROPERTY_READ_FAILED')
        result = M.project_storage(value, context())
        self.assertEqual(len(result['column_families']), 17)
        self.assertEqual(result['column_families'][2]['background_errors']['unavailable_reason'], 'PROPERTY_READ_FAILED')

    def test_unavailability_never_permits_arbitrary_native_error_text(self):
        value = storage(); value['db_gauges']['running_flushes'] = missing(CANARY)
        self.reject('METRIC_UNAVAILABLE_REASON', M.project_storage, value, context())
        value = storage(); value['db_gauges']['running_flushes'] = missing('MISSING_COLUMN_FAMILY')
        self.reject('METRIC_UNAVAILABLE_REASON', M.project_storage, value, context())
        value = storage(); value['column_families'][0]['background_errors'] = missing('INVALID_PROPERTY_VALUE')
        self.reject('METRIC_UNAVAILABLE_REASON', M.project_storage, value, context())
        value = storage(); value['db_gauges']['running_flushes']['unavailable_reason'] = 'UNSUPPORTED_PROPERTY'
        self.reject('METRIC_VALUE_REASON_CONFLICT', M.project_storage, value, context())

    def test_exact_seventeen_cf_names_and_order(self):
        for operation in ('remove', 'duplicate', 'swap', 'rename'):
            value = storage()
            if operation == 'remove':
                value['column_families'].pop()
            elif operation == 'duplicate':
                value['column_families'][1] = copy.deepcopy(value['column_families'][0])
            elif operation == 'swap':
                value['column_families'][0], value['column_families'][1] = value['column_families'][1], value['column_families'][0]
            else:
                value['column_families'][0]['name'] = CANARY
            self.reject('COLUMN_FAMILY_COUNT' if operation == 'remove' else 'COLUMN_FAMILY_ORDER',
                        M.project_storage, value, context())

    def test_every_supplied_context_field_is_bound(self):
        for field in M.CONTEXT_FIELDS:
            value = storage()
            replacements = {'mode': 'bft-control', 'transport_peer_id': context(1)['transport_peer_id']}
            value['context'][field] = replacements.get(field, 'f' * len(value['context'][field]))
            self.reject('STORAGE_CONTEXT_MISMATCH', M.project_storage, value, context())

    def test_context_identifiers_have_fixed_public_shapes(self):
        for field in M.CONTEXT_FIELDS:
            value = context(); value[field] = CANARY
            self.reject('MODE' if field == 'mode' else 'IDENTIFIER_FORMAT', M.context, value)
        value = context(); value['memo'] = CANARY
        self.reject('EXACT_FIELDS_REQUIRED', M.context, value)

    def test_json_limits_duplicate_fields_numbers_and_encoding(self):
        self.reject('STORAGE_JSON_BOUND', M.decode_storage, b' ' * (M.MAX_STORAGE_JSON + 1), context())
        self.reject('DUPLICATE_JSON_FIELD', M.decode_storage, b'{"schema_version":"x","schema_version":"y"}', context())
        self.reject('DUPLICATE_JSON_FIELD', M.decode_storage, b'{"nested":{"x":"0","x":"1"}}', context())
        for number in [b'NaN', b'1', b'1.5', b'1e500', b'9' * 5000]:
            self.reject('JSON_NUMBER', M.decode_storage, b'{"x":' + number + b'}', context())
        # A valid nested array may parse on the pinned interpreter, but is never
        # a storage object. Do not assume an implementation recursion limit.
        self.reject('EXACT_FIELDS_REQUIRED', M.decode_storage, b'[' * 1100 + b']' * 1100, context())
        for raw in [b'\xff', b'{', json.dumps(storage()).encode('utf-16')]:
            self.reject('STORAGE_JSON_ENCODING', M.decode_storage, raw, context())

    def test_endpoint_retains_caller_request_and_native_brackets(self):
        result = M.project_endpoint(endpoint(), context(), owner(), clock())
        self.assertEqual(result['status'], 'OBSERVED')
        self.assertEqual((result['request_started_ns'], result['request_finished_ns']), ('10', '12'))
        self.assertEqual((result['storage']['sample_started_ns'], result['storage']['sample_finished_ns']), ('1000', '1001'))
        self.assertEqual(result['process_before'], owner())
        self.assertEqual(result['process_after'], owner())

    def test_unknown_endpoint_process_and_clock_fields_are_rejected(self):
        for path in [(), ('clock',), ('clock', 'process'), ('process_before',), ('process_after',)]:
            value = endpoint(); target = value
            for part in path:
                target = target[part]
            target['secret'] = CANARY
            self.reject('EXACT_FIELDS_REQUIRED', M.project_endpoint, value, context(), owner(), clock())

    def test_process_replacement_at_either_bracket_cannot_supply_delta(self):
        for side in ('process_before', 'process_after'):
            value = endpoint(final=True); value[side]['start_ticks'] = '9999'
            result = self.interval(after=value)
            self.assertEqual(result['after']['unavailable_reason'], 'PROCESS_CHANGED')
            self.assertEqual(result['interval_unavailable_reason'], 'AFTER_ENDPOINT_UNAVAILABLE')
            self.assertTrue(all(row['value'] is None for row in result['counters'].values()))
            self.assertIsNotNone(result['after']['storage'])
            self.assertIsNone(result['terminal_gauges'])

    def test_missing_process_observation_is_not_an_owned_zero(self):
        value = endpoint(); value['process_after'] = None
        result = self.interval(before=value)
        self.assertEqual(result['before']['unavailable_reason'], 'PROCESS_UNOBSERVED')
        self.assertEqual(result['status'], 'UNAVAILABLE')

    def test_request_failures_remain_explicit_and_fixed(self):
        for reason in M.REQUEST_REASONS:
            value = endpoint(final=True); value['storage'] = None; value['unavailable_reason'] = reason
            result = self.interval(after=value)
            self.assertEqual(result['after']['request_unavailable_reason'], reason)
            self.assertEqual(result['after']['unavailable_reason'], reason)
            self.assertEqual(result['status'], 'UNAVAILABLE')
        value['unavailable_reason'] = CANARY
        self.reject('ENDPOINT_UNAVAILABLE_REASON', self.interval, endpoint(), value)
        value = endpoint(); value['unavailable_reason'] = 'API_BUSY'
        self.reject('ENDPOINT_VALUE_REASON_CONFLICT', self.interval, value, endpoint(final=True))

    def test_caller_clock_and_process_boot_are_bound(self):
        for path in [('origin_monotonic_ns',), ('process', 'pid'), ('process', 'start_ticks')]:
            value = endpoint(); target = value['clock']
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = '99999'
            self.reject('CLOCK_IDENTITY_MISMATCH', self.interval, value, endpoint(final=True))
        other = owner(); other['boot_id'] = 'f' * 8 + BOOT[8:]
        self.reject('CLOCK_BOOT_MISMATCH', M.interval, None, None, context(), other, clock())

    def test_malformed_request_or_native_brackets_are_rejected(self):
        value = endpoint(); value['request_finished_ns'] = '9'
        self.reject('REQUEST_CLOCK_ORDER', self.interval, value, endpoint(final=True))
        value = endpoint(); value['storage']['sample_finished_ns'] = '999'
        self.reject('NATIVE_CLOCK_ORDER', self.interval, value, endpoint(final=True))

    def test_overlapping_endpoint_requests_have_null_interval(self):
        value = endpoint(final=True); value['request_started_ns'] = '11'
        result = self.interval(after=value)
        self.assertEqual(result['interval_unavailable_reason'], 'REQUEST_BRACKETS_OVERLAP')
        self.assertTrue(all(row == missing('REQUEST_BRACKETS_OVERLAP') for row in result['counters'].values()))

    def test_native_clock_regression_has_null_interval_without_cross_clock_math(self):
        value = endpoint(final=True); value['storage']['sample_started_ns'] = '1000'
        result = self.interval(after=value)
        self.assertEqual(result['interval_unavailable_reason'], 'NATIVE_CLOCK_REGRESSION')
        self.assertEqual(result['request_brackets']['after']['started_ns'], '100')

    def test_reopen_keeps_final_epoch_gauges_but_never_subtracts_reset_counters(self):
        value = endpoint(final=True); value['storage'] = storage(value=0, native=0)
        value['storage']['db_open_epoch_hex'] = 'f' * 32
        value['storage']['db_gauges']['running_compactions'] = available(1)
        result = self.interval(after=value)
        self.assertEqual(result['interval_unavailable_reason'], 'DB_REOPENED')
        self.assertEqual(result['terminal_gauges']['db_open_epoch_hex'], 'f' * 32)
        self.assertEqual(result['terminal_gauges']['db_gauges']['running_compactions'], available(1))
        self.assertTrue(all(row['value'] is None for row in result['counters'].values()))

    def test_missing_endpoints_preserve_missing_coverage(self):
        for left, right, reason in [(None, endpoint(final=True), 'MISSING_BEFORE_ENDPOINT'),
            (endpoint(), None, 'MISSING_AFTER_ENDPOINT'), (None, None, 'MISSING_BEFORE_ENDPOINT')]:
            result = M.interval(left, right, context(), owner(), clock())
            self.assertEqual(result['interval_unavailable_reason'], reason)
            self.assertEqual(result['available_counter_count'], '0')

    def test_counter_decrease_is_scoped_and_does_not_clamp_to_zero(self):
        value = endpoint(final=True); value['storage']['counters']['compact_file_read_bytes'] = available(9)
        result = self.interval(after=value)
        self.assertEqual(result['status'], 'PARTIAL')
        self.assertEqual(result['available_counter_count'], '7')
        self.assertEqual(result['counters']['compact_file_read_bytes'], missing('COUNTER_DECREASE'))
        self.assertEqual(result['counters']['compact_file_write_bytes'], available(15))

    def test_disabled_endpoint_has_null_deltas_and_zero_gauges(self):
        value = endpoint(); value['storage']['statistics_available'] = False
        value['storage']['counters'] = {name: missing('STATISTICS_DISABLED') for name in M.COUNTER_UNITS}
        result = self.interval(before=value)
        self.assertEqual(result['status'], 'UNAVAILABLE')
        self.assertTrue(all(row == missing('COUNTER_UNAVAILABLE') for row in result['counters'].values()))
        self.assertEqual(result['terminal_gauges']['db_gauges']['running_compactions'], available(0))

    def test_terminal_gauges_are_preserved_not_subtracted_or_summed(self):
        before, after = endpoint(), endpoint(final=True)
        before['storage']['db_gauges']['running_compactions'] = available(8)
        before['storage']['column_families'][0]['background_errors'] = available(9)
        after['storage']['db_gauges']['running_compactions'] = available(2)
        result = self.interval(before, after)
        self.assertEqual(result['status'], 'COMPLETE')
        self.assertEqual(result['terminal_gauges']['db_gauges']['running_compactions'], available(2))
        self.assertEqual(result['terminal_gauges']['column_families'][0]['background_errors'], available(0))
        self.assertEqual(set(result['counters']), set(M.COUNTER_UNITS))

    def test_complete_four_member_aggregate_preserves_request_envelopes(self):
        result = M.aggregate_four(members(), clock())
        self.assertTrue(result['all_counter_totals_available'])
        self.assertEqual(result['before_request_envelope'], {'started_ns': '10', 'finished_ns': '15'})
        self.assertEqual(result['after_request_envelope'], {'started_ns': '100', 'finished_ns': '105'})
        for metric in result['counters'].values():
            self.assertEqual(metric['whole_network_total'], available(60))
            self.assertEqual(metric['observed_subtotal'], available(60))
            self.assertEqual(metric['observed_member_count'], '4')
            self.assertEqual(metric['contributor_indices'], ['0', '1', '2', '3'])
            self.assertEqual(metric['contributor_request_envelope'], {'started_ns': '10', 'finished_ns': '105'})
        self.assertNotIn('db_gauges', result)
        self.assertNotIn('column_families', result)

    def test_missing_fourth_zero_member_prevents_whole_network_zero(self):
        values = members()
        for member in values:
            member['after']['storage']['counters'] = copy.deepcopy(member['before']['storage']['counters'])
        values[3]['after'] = None
        result = M.aggregate_four(values, clock())
        self.assertFalse(result['all_counter_totals_available'])
        for metric in result['counters'].values():
            self.assertEqual(metric['whole_network_total'], missing('INCOMPLETE_MEMBER_COVERAGE'))
            self.assertEqual(metric['observed_subtotal'], available(0))
            self.assertEqual(metric['observed_member_count'], '3')
            self.assertEqual(metric['missing_contributions'], [{'validator_index': '3', 'unavailable_reason': 'MISSING_AFTER_ENDPOINT'}])

    def test_no_observed_members_has_null_subtotal_not_zero(self):
        values = members()
        for member in values:
            member['before'] = None; member['after'] = None
        result = M.aggregate_four(values, clock())
        self.assertIsNone(result['before_request_envelope'])
        self.assertIsNone(result['after_request_envelope'])
        for metric in result['counters'].values():
            self.assertEqual(metric['observed_subtotal'], missing('NO_OBSERVED_CONTRIBUTORS'))
            self.assertEqual(metric['observed_member_count'], '0')

    def test_per_counter_coverage_is_not_promoted_by_other_available_metrics(self):
        values = members()
        values[2]['after']['storage']['counters']['compact_file_read_bytes'] = available(9)
        result = M.aggregate_four(values, clock())
        self.assertEqual(result['counters']['compact_file_read_bytes']['observed_member_count'], '3')
        self.assertEqual(result['counters']['compact_file_read_bytes']['whole_network_total']['value'], None)
        self.assertEqual(result['counters']['compact_file_write_bytes']['whole_network_total'], available(60))

    def test_aggregate_overflow_is_unavailable_even_with_four_observed_members(self):
        values = members()
        for member in values:
            member['before']['storage']['counters'] = {name: available(0) for name in M.COUNTER_UNITS}
            member['after']['storage']['counters'] = {name: available(M.U64_MAX) for name in M.COUNTER_UNITS}
        result = M.aggregate_four(values, clock())
        for metric in result['counters'].values():
            self.assertEqual(metric['whole_network_total'], missing('U64_SUM_OVERFLOW'))
            self.assertEqual(metric['observed_subtotal'], missing('U64_SUM_OVERFLOW'))
            self.assertEqual(metric['observed_member_count'], '4')

    def test_aggregate_exact_cardinality_index_and_no_precomputed_delta_acceptance(self):
        self.reject('FOUR_DECLARED_MEMBERS_REQUIRED', M.aggregate_four, members()[:3], clock())
        values = members(); values[1]['validator_index'] = '0'
        self.reject('VALIDATOR_INDEX_ORDER', M.aggregate_four, values, clock())
        values = members(); values[1]['validator_index'] = 1
        self.reject('CANONICAL_U64_REQUIRED', M.aggregate_four, values, clock())
        values = members(); values[1]['delta'] = {'compaction': CANARY}
        self.reject('EXACT_FIELDS_REQUIRED', M.aggregate_four, values, clock())

    def test_duplicate_validator_process_transport_or_native_identity_is_refused(self):
        for field in ('validator_id', 'expected_process', 'transport_peer_id', 'native_engine_node_id'):
            values = members()
            if field in ('validator_id', 'expected_process'):
                values[1][field] = copy.deepcopy(values[0][field])
            else:
                values[1]['expected_context'][field] = values[0]['expected_context'][field]
            self.reject('DUPLICATE_MEMBER_IDENTITY', M.aggregate_four, values, clock())

    def test_mixed_run_context_is_refused_and_control_mode_is_supported(self):
        values = members(); values[1]['expected_context']['config_hash_hex'] = 'f' * 64
        self.reject('MEMBER_RUN_CONTEXT_MISMATCH', M.aggregate_four, values, clock())
        values = members()
        for member in values:
            member['expected_context']['mode'] = 'bft-control'
            for side in ('before', 'after'):
                member[side]['storage']['context']['mode'] = 'bft-control'
        self.assertTrue(M.aggregate_four(values, clock())['all_counter_totals_available'])

    def test_independent_store_origins_are_never_compared_between_validators(self):
        values = members()
        for index, member in enumerate(values):
            offset = index * 100000
            member['before']['storage']['sample_started_ns'] = str(offset + 100)
            member['before']['storage']['sample_finished_ns'] = str(offset + 101)
            member['after']['storage']['sample_started_ns'] = str(offset + 200)
            member['after']['storage']['sample_finished_ns'] = str(offset + 201)
            member['before']['storage']['db_open_epoch_hex'] = f'{index:032x}'
            member['after']['storage']['db_open_epoch_hex'] = f'{index:032x}'
        result = M.aggregate_four(values, clock())
        self.assertTrue(result['all_counter_totals_available'])
        self.assertEqual(result['counters']['compact_file_read_bytes']['whole_network_total'], available(60))

    def test_process_identifiers_and_clock_fields_are_not_inferred_or_defaulted(self):
        for field in ('pid', 'start_ticks', 'boot_id'):
            value = owner(); del value[field]
            self.reject('EXACT_FIELDS_REQUIRED', M.interval, None, None, context(), value, clock())
        value = owner(); value['pid'] = '0'
        self.reject('PROCESS_IDENTITY_RANGE', M.interval, None, None, context(), value, clock())
        value = clock(); del value['origin_monotonic_ns']
        self.reject('EXACT_FIELDS_REQUIRED', M.interval, None, None, context(), owner(), value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
