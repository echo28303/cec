import unittest

from wallet_gui_s23 import join_cold_services


class ColdCleanupTests(unittest.TestCase):
    def test_provider_and_alias_errors_do_not_skip_native_stop(self):
        calls = []
        provider_error = OSError("provider shut down with an error")
        alias_error = PermissionError("socket alias could not be retired")

        def stop_provider():
            calls.append("provider")
            raise provider_error

        def retire_aliases():
            calls.append("aliases")
            raise alias_error

        def stop_native():
            calls.append("native")

        code, failures = join_cold_services(stop_provider, retire_aliases, stop_native)

        self.assertEqual(calls, ["provider", "aliases", "native"])
        self.assertIsNone(code)
        self.assertEqual(failures, [("provider", provider_error), ("provider_aliases", alias_error)])


if __name__ == "__main__":
    unittest.main()
