"""Offline tests: no network, no Keychain, no YubiKey."""
import contextlib
import datetime as dt
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
loader = importlib.machinery.SourceFileLoader("cfsso", os.path.join(ROOT, "bin", "cfsso"))
spec = importlib.util.spec_from_loader("cfsso", loader)
cfsso = importlib.util.module_from_spec(spec)
loader.exec_module(cfsso)

# Tests must never reach the real Keychain or desktop keyring: replace both with memory.
_memory = {}
for _name in ("keychain", "secret-tool"):
    cfsso.STORES[_name] = (
        lambda role, token, n=_name: _memory.__setitem__((n, role), token) or True,
        lambda role, n=_name: _memory.get((n, role)),
        lambda role, n=_name: _memory.pop((n, role), None),
    )

GROUPS = [
    {"id": "a1", "name": "Workers Scripts Write", "scopes": ["com.cloudflare.api.account"]},
    {"id": "z1", "name": "Zone Read", "scopes": ["com.cloudflare.api.account.zone"]},
    {"id": "u1", "name": "User Details Read", "scopes": ["com.cloudflare.api.user"]},
    {"id": "acc-a", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account"]},
    {"id": "acc-z", "name": "Access: Apps and Policies Write", "scopes": ["com.cloudflare.api.account.zone"]},
]


class Policies(unittest.TestCase):
    def test_one_policy_per_scope_with_matching_resources(self):
        role = {"account": ["Workers Scripts Write"], "zone": ["Zone Read"], "user": ["User Details Read"]}
        account, zone, user = cfsso.build_policies(role, GROUPS, "ACCT", "USER")
        self.assertEqual(account["resources"], {"com.cloudflare.api.account.ACCT": "*"})
        self.assertEqual(account["permission_groups"], [{"id": "a1"}])
        self.assertEqual(zone["resources"],
                         {"com.cloudflare.api.account.ACCT": {"com.cloudflare.api.account.zone.*": "*"}})
        self.assertEqual(zone["permission_groups"], [{"id": "z1"}])
        self.assertEqual(user["resources"], {"com.cloudflare.api.user.USER": "*"})

    def test_same_name_in_two_scopes_resolves_by_scope(self):
        role = {"account": ["Access: Apps and Policies Write"]}
        (policy,) = cfsso.build_policies(role, GROUPS, "A", "U")
        self.assertEqual(policy["permission_groups"], [{"id": "acc-a"}])

    def test_account_name_is_not_accepted_as_zone_permission(self):
        with self.assertRaises(cfsso.Fail) as caught:
            cfsso.build_policies({"zone": ["Workers Scripts Write"]}, GROUPS, "A", "U")
        self.assertIn("zone: Workers Scripts Write", str(caught.exception))

    def test_empty_role_is_refused(self):
        with self.assertRaises(cfsso.Fail):
            cfsso.build_policies({"ttl_hours": 1}, GROUPS, "A", "U")


class ValidationAndConfig(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.saved_config_dir = cfsso.CONFIG_DIR
        self.saved_config_file = cfsso.CONFIG_FILE
        cfsso.CONFIG_DIR = self.dir.name
        cfsso.CONFIG_FILE = os.path.join(self.dir.name, "config.json")
        self.addCleanup(lambda: setattr(cfsso, "CONFIG_DIR", self.saved_config_dir))
        self.addCleanup(lambda: setattr(cfsso, "CONFIG_FILE", self.saved_config_file))

    def test_invalid_role_names_are_rejected(self):
        for bad in ("", "../escape", "my role", "bad\"quote", "-leading", "a/b"):
            with self.assertRaises(cfsso.Fail, msg=bad):
                cfsso.validate_role_name(bad)
        for good in ("deploy", "admin", "read-only_2"):
            self.assertEqual(cfsso.validate_role_name(good), good)

    def test_malformed_json_raises_fail(self):
        with open(cfsso.CONFIG_FILE, "w") as handle:
            handle.write("{not json")
        with self.assertRaises(cfsso.Fail) as caught:
            cfsso.load_config()
        self.assertIn("not valid JSON", str(caught.exception))

    def test_config_rejects_string_identities(self):
        with open(cfsso.CONFIG_FILE, "w") as handle:
            json.dump({"account_id": "a", "user_id": "u", "identities": "/tmp/id.txt"}, handle)
        with self.assertRaises(cfsso.Fail):
            cfsso.load_config()

    def test_user_roles_override_takes_precedence(self):
        override = os.path.join(self.dir.name, "roles.json")
        with open(override, "w") as handle:
            json.dump({"readonly": {"ttl_hours": 2, "zone": ["Zone Read"]}}, handle)
        self.assertEqual(cfsso.role_names(), ["readonly"])

    def test_roles_file_with_bad_role_name_raises_fail(self):
        override = os.path.join(self.dir.name, "roles.json")
        with open(override, "w") as handle:
            json.dump({"../oops": {"ttl_hours": 1}}, handle)
        with self.assertRaises(cfsso.Fail):
            cfsso.load_roles()


class Sessions(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.saved = cfsso.STATE_DIR
        cfsso.STATE_DIR = self.dir.name
        self.addCleanup(lambda: setattr(cfsso, "STATE_DIR", self.saved))
        self.now = dt.datetime(2026, 11, 18, 12, 0, tzinfo=dt.timezone.utc)

    def session(self, role, expires):
        cfsso.write_state(role, {"token_id": "t", "expires_on": expires})

    def test_live_session_reports_time_left(self):
        self.session("deploy", "2026-11-18T18:30:00Z")
        self.assertEqual(cfsso.describe(cfsso.time_left("deploy", self.now)), "6h 30m")

    def test_expired_or_nearly_expired_session_is_unusable(self):
        self.session("deploy", "2026-11-18T11:59:00Z")
        self.assertIsNone(cfsso.time_left("deploy", self.now))
        self.session("deploy", "2026-11-18T12:00:30Z")
        self.assertIsNone(cfsso.time_left("deploy", self.now))

    def test_no_session_file(self):
        self.assertIsNone(cfsso.time_left("deploy", self.now))

    def test_corrupted_state_file_raises_fail(self):
        with open(cfsso.state_path("deploy"), "w") as handle:
            handle.write("{corrupt")
        with self.assertRaises(cfsso.Fail):
            cfsso.read_state("deploy")

    def test_state_file_is_private(self):
        self.session("deploy", "2026-11-18T18:00:00Z")
        self.assertEqual(os.stat(cfsso.state_path("deploy")).st_mode & 0o777, 0o600)

    def test_role_choice_prefers_deploy_then_falls_back_to_a_live_role(self):
        future = cfsso.format_time(cfsso.utcnow() + dt.timedelta(hours=1))
        self.assertEqual(cfsso.pick_role("admin"), "admin")
        self.assertEqual(cfsso.pick_role(None), "deploy")
        self.session("admin", future)
        self.assertEqual(cfsso.pick_role(None), "deploy", "a session without a stored token is not live")
        _memory[("keychain", "admin")] = "tok-admin"
        self.addCleanup(_memory.clear)
        self.assertEqual(cfsso.pick_role(None), "admin")
        self.session("deploy", future)
        _memory[("keychain", "deploy")] = "tok-deploy"
        self.assertEqual(cfsso.pick_role(None), "deploy")


class FindReal(unittest.TestCase):
    def test_skips_own_wrapper_even_through_a_symlink(self):
        with tempfile.TemporaryDirectory() as links, tempfile.TemporaryDirectory() as real:
            os.symlink(os.path.join(ROOT, "bin", "cf"), os.path.join(links, "cf"))
            target = os.path.join(real, "cf")
            with open(target, "w") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(target, 0o755)
            saved = os.environ["PATH"]
            os.environ["PATH"] = os.pathsep.join([os.path.join(ROOT, "bin"), links, real])
            try:
                self.assertEqual(cfsso.find_real("cf"), target)
                self.assertIsNone(cfsso.find_real("no-such-program-xyz"))
            finally:
                os.environ["PATH"] = saved

    def test_skips_directories_with_same_name(self):
        with tempfile.TemporaryDirectory() as fake, tempfile.TemporaryDirectory() as real:
            os.mkdir(os.path.join(fake, "cf"))
            target = os.path.join(real, "cf")
            with open(target, "w") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(target, 0o755)
            saved = os.environ["PATH"]
            os.environ["PATH"] = os.pathsep.join([fake, real])
            try:
                self.assertEqual(cfsso.find_real("cf"), target)
            finally:
                os.environ["PATH"] = saved


class Stores(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.TemporaryDirectory()
        self.runtime = tempfile.TemporaryDirectory()
        self.addCleanup(self.state.cleanup)
        self.addCleanup(self.runtime.cleanup)
        saved_dir, saved_env, saved_platform = cfsso.STATE_DIR, dict(os.environ), cfsso.sys.platform
        cfsso.STATE_DIR = self.state.name

        def restore():
            cfsso.STATE_DIR = saved_dir
            cfsso.sys.platform = saved_platform
            os.environ.clear()
            os.environ.update(saved_env)
        self.addCleanup(restore)
        os.environ["XDG_RUNTIME_DIR"] = self.runtime.name
        os.environ.pop("CFSSO_STORE", None)

    def test_macos_uses_the_keychain(self):
        cfsso.sys.platform = "darwin"
        self.assertEqual(cfsso.default_store(), "keychain")

    def test_linux_without_a_session_bus_uses_the_runtime_file(self):
        cfsso.sys.platform = "linux"
        os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
        self.assertEqual(cfsso.default_store(), "runtime-file")

    def test_override_is_honoured_and_validated(self):
        os.environ["CFSSO_STORE"] = "runtime-file"
        self.assertEqual(cfsso.default_store(), "runtime-file")
        os.environ["CFSSO_STORE"] = "nonsense"
        with self.assertRaises(cfsso.Fail):
            cfsso.default_store()

    def test_runtime_file_round_trip_is_private_and_recorded_in_state(self):
        os.environ["CFSSO_STORE"] = "runtime-file"
        store = cfsso.session_store("deploy", "tok_123")
        cfsso.write_state("deploy", {"token_id": "t", "expires_on": "2099-01-01T00:00:00Z", "store": store})
        path = os.path.join(self.runtime.name, "cfsso", "deploy.token")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(path)).st_mode & 0o777, 0o700)
        # Reading follows the store recorded at login, not the current default.
        os.environ.pop("CFSSO_STORE")
        cfsso.sys.platform = "darwin"
        self.assertEqual(cfsso.session_read("deploy"), "tok_123")
        cfsso.clear_local("deploy")
        self.assertFalse(os.path.exists(path))
        self.assertIsNone(cfsso.session_read("deploy"))

    def test_runtime_file_needs_xdg_runtime_dir(self):
        os.environ["CFSSO_STORE"] = "runtime-file"
        os.environ.pop("XDG_RUNTIME_DIR")
        with self.assertRaises(cfsso.Fail):
            cfsso.session_store("deploy", "tok")

    def test_runtime_file_rejects_world_accessible_dir_and_symlinks(self):
        os.chmod(self.runtime.name, 0o755)
        with self.assertRaises(cfsso.Fail):
            cfsso.runtime_file("deploy")
        os.chmod(self.runtime.name, 0o700)
        link = os.path.join(self.state.name, "link")
        os.symlink(self.runtime.name, link)
        os.environ["XDG_RUNTIME_DIR"] = link
        with self.assertRaises(cfsso.Fail):
            cfsso.runtime_file("deploy")

    def test_keychain_store_uses_hex_and_system_security(self):
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.object(cfsso, "run", side_effect=fake_run):
            ok = cfsso.keychain_store("deploy", "-tok\"special")
        self.assertTrue(ok)
        args, kwargs = calls[0]
        self.assertEqual(args, [cfsso.SECURITY, "-i"])
        expected_hex = "-tok\"special".encode().hex()
        self.assertIn(f"-X {expected_hex}\n", kwargs["input"])
        self.assertNotIn("-w ", kwargs["input"])


class ApiAndYubiKey(unittest.TestCase):
    def test_api_list_paginates_all_pages(self):
        pages = [
            {"success": True, "result": [{"id": "1"}], "result_info": {"page": 1, "total_pages": 2}},
            {"success": True, "result": [{"id": "2"}], "result_info": {"page": 2, "total_pages": 2}},
        ]
        seen = []

        def fake_req(method, path, token, body=None):
            seen.append(path)
            return pages[len(seen) - 1]

        with mock.patch.object(cfsso, "api_request", side_effect=fake_req):
            items = cfsso.api_list("/user/tokens", "seed")
        self.assertEqual(items, [{"id": "1"}, {"id": "2"}])
        self.assertEqual(seen, ["/user/tokens?per_page=50&page=1", "/user/tokens?per_page=50&page=2"])

    def test_api_handles_http_error_and_timeout(self):
        err_body = io.BytesIO(json.dumps({"errors": [{"code": 1000, "message": "bad token"}]}).encode())
        http_err = urllib.error.HTTPError("https://api.cloudflare.com/x", 403, "Forbidden", {}, err_body)
        with mock.patch.object(cfsso.urllib.request, "urlopen", side_effect=http_err):
            with self.assertRaises(cfsso.Fail) as caught:
                cfsso.api("GET", "/x", "tok")
        self.assertIn("HTTP 403 [1000] bad token", str(caught.exception))

        with mock.patch.object(cfsso.urllib.request, "urlopen", side_effect=TimeoutError("timed out")):
            with self.assertRaises(cfsso.Fail) as caught:
                cfsso.api("GET", "/x", "tok")
        self.assertIn("could not reach Cloudflare", str(caught.exception))

    def test_plugged_serials_surfaces_stderr_on_failure(self):
        failed = subprocess.CompletedProcess(["age-plugin-yubikey"], 1, "", "pcscd not running\n")
        with mock.patch.object(cfsso, "run", return_value=failed):
            with self.assertRaises(cfsso.Fail) as caught:
                cfsso.plugged_serials()
        self.assertIn("pcscd not running", str(caught.exception))


class Commands(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.saved = (cfsso.CONFIG_DIR, cfsso.CONFIG_FILE, cfsso.SEED_FILE, cfsso.STATE_DIR,
                      dict(os.environ), cfsso.sys.platform)
        cfsso.CONFIG_DIR = os.path.join(self.dir.name, "config")
        cfsso.CONFIG_FILE = os.path.join(cfsso.CONFIG_DIR, "config.json")
        cfsso.SEED_FILE = os.path.join(cfsso.CONFIG_DIR, "seed.age")
        cfsso.STATE_DIR = os.path.join(self.dir.name, "state")
        os.makedirs(cfsso.CONFIG_DIR, mode=0o700)
        os.environ.pop("CFSSO_STORE", None)
        os.environ.pop("CFSSO_ROLE", None)
        os.environ.pop("CFSSO_STRICT", None)
        cfsso.sys.platform = "darwin"
        _memory.clear()
        self.addCleanup(self._restore)

        id_path = os.path.join(cfsso.CONFIG_DIR, "yk1.txt")
        with open(id_path, "w") as handle:
            handle.write("# Serial: 123456\n# Recipient: age1yubikey1qtestrecipient\nAGE-PLUGIN-YUBIKEY-1TEST\n")
        with open(cfsso.CONFIG_FILE, "w") as handle:
            json.dump({"account_id": "acct1", "user_id": "user1", "identities": [id_path]}, handle)

    def _restore(self):
        (cfsso.CONFIG_DIR, cfsso.CONFIG_FILE, cfsso.SEED_FILE, cfsso.STATE_DIR,
         saved_env, cfsso.sys.platform) = self.saved
        os.environ.clear()
        os.environ.update(saved_env)
        _memory.clear()

    def test_recipient_formats_and_legacy_comments(self):
        cfg = cfsso.load_config()
        for prefix in ("age1yubikey1", "age1tag1", "age1tagpq1"):
            key = prefix + "q" * 2048
            with open(cfg["identities"][0], "w") as handle:
                handle.write(f"#    Recipient: {key}\n# Legacy recipient: age1yubikey1qold\n")
            self.assertEqual(cfsso.recipients(cfg), [key])

    def test_seed_rejects_mixed_or_ambiguous_recipients(self):
        cfg = cfsso.load_config()
        path = os.path.join(cfsso.CONFIG_DIR, "second.txt")
        with open(path, "w") as handle:
            handle.write("#    Recipient: age1tagpq1qnew\n")
        cfg["identities"].append(path)
        with self.assertRaisesRegex(cfsso.Fail, "cannot mix"):
            cfsso.recipients(cfg)
        with open(path, "a") as handle:
            handle.write("#    Recipient: age1tagpq1qother\n")
        with self.assertRaisesRegex(cfsso.Fail, "expected one"):
            cfsso.recipients(cfg)

    def test_login_creates_new_token_before_revoking_old_ones(self):
        events = []

        def fake_api_list(path, seed, per_page=50):
            events.append(("list", path))
            if path == "/user/tokens/permission_groups":
                return [
                    {"id": "p1", "name": "Workers Scripts Write", "scopes": ["com.cloudflare.api.account"]},
                    {"id": "p2", "name": "Workers KV Storage Write", "scopes": ["com.cloudflare.api.account"]},
                    {"id": "p3", "name": "Workers R2 Storage Write", "scopes": ["com.cloudflare.api.account"]},
                    {"id": "p4", "name": "Workers Tail Read", "scopes": ["com.cloudflare.api.account"]},
                    {"id": "p5", "name": "Workers Observability Read", "scopes": ["com.cloudflare.api.account"]},
                    {"id": "p6", "name": "Account Settings Read", "scopes": ["com.cloudflare.api.account"]},
                    {"id": "z1", "name": "Workers Routes Write", "scopes": ["com.cloudflare.api.account.zone"]},
                    {"id": "z2", "name": "Zone Read", "scopes": ["com.cloudflare.api.account.zone"]},
                    {"id": "u1", "name": "User Details Read", "scopes": ["com.cloudflare.api.user"]},
                    {"id": "u2", "name": "Memberships Read", "scopes": ["com.cloudflare.api.user"]},
                ]
            return [
                {"id": "old-1", "name": "cfsso-deploy-20261101-000000"},
                {"id": "new-1", "name": "cfsso-deploy-20261118-120000"},
                {"id": "other", "name": "cfsso-admin-20261118-120000"},
            ]

        def fake_api(method, path, seed, body=None):
            events.append((method, path))
            if method == "POST":
                return {"id": "new-1", "value": "tok-new"}
            return {}

        with mock.patch.object(cfsso, "decrypt_seed", return_value="seed-tok"), \
             mock.patch.object(cfsso, "api_list", side_effect=fake_api_list), \
             mock.patch.object(cfsso, "api", side_effect=fake_api), \
             contextlib.redirect_stdout(io.StringIO()):
            cfsso.cmd_login(["deploy"])

        self.assertEqual(events, [
            ("list", "/user/tokens/permission_groups"),
            ("POST", "/user/tokens"),
            ("list", "/user/tokens"),
            ("DELETE", "/user/tokens/old-1"),
        ])
        self.assertEqual(_memory[("keychain", "deploy")], "tok-new")
        self.assertEqual(cfsso.read_state("deploy")["token_id"], "new-1")

    def test_logout_rejects_unknown_option(self):
        with self.assertRaises(cfsso.Fail) as caught:
            cfsso.cmd_logout(["--revok"])
        self.assertIn("unknown option", str(caught.exception))

    def test_logout_revoke_failure_does_not_claim_revoked_and_keeps_state(self):
        cfsso.write_state("deploy", {"token_id": "tok-id-1", "expires_on": "2099-01-01T00:00:00Z",
                                     "store": "keychain"})
        _memory[("keychain", "deploy")] = "secret-val"
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cfsso, "decrypt_seed", return_value="seed-tok"), \
             mock.patch.object(cfsso, "api", side_effect=cfsso.Fail("HTTP 500")), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(cfsso.Fail):
                cfsso.cmd_logout(["deploy", "--revoke"])
        self.assertNotIn("and revoked", out.getvalue())
        self.assertIn("NOT revoked", out.getvalue())
        self.assertNotIn(("keychain", "deploy"), _memory)
        self.assertEqual(cfsso.read_state("deploy")["token_id"], "tok-id-1")

    def test_seed_preserves_existing_file_when_age_fails(self):
        with open(cfsso.SEED_FILE, "wb") as handle:
            handle.write(b"previous-ciphertext")
        failed = subprocess.CompletedProcess(["age"], 1)
        with mock.patch.object(cfsso.getpass, "getpass", return_value="seed-tok"), \
             mock.patch.object(cfsso, "api", return_value={"status": "active"}), \
             mock.patch.object(cfsso, "run", return_value=failed), \
             contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(cfsso.Fail):
                cfsso.cmd_seed([])
        with open(cfsso.SEED_FILE, "rb") as handle:
            self.assertEqual(handle.read(), b"previous-ciphertext")

    def test_strict_wrappers_block_native_credentials(self):
        os.environ["CFSSO_STRICT"] = "1"
        os.environ["CLOUDFLARE_API_TOKEN"] = "native"
        for command in ("cf", "wrangler"):
            with self.subTest(command=command), mock.patch.object(cfsso, "find_real") as find:
                with self.assertRaisesRegex(cfsso.Fail, "cfsso login deploy"):
                    cfsso.cmd_exec(["--if-session", "--", command])
                find.assert_not_called()

    def test_strict_requires_explicit_admin_after_deploy_expiry(self):
        now = cfsso.utcnow()
        for role, hours in (("deploy", -1), ("admin", 1)):
            store = cfsso.session_store(role, role + "-token")
            expiry = cfsso.format_time(now + dt.timedelta(hours=hours))
            cfsso.write_state(role, {"store": store, "expires_on": expiry})
        with mock.patch.object(cfsso, "find_real", return_value="/fake/cf"), \
             mock.patch.object(os, "execve") as launch:
            for flags in (["--strict"], ["--strict", "--if-session"], ["--if-session", "--strict"]):
                with self.assertRaisesRegex(cfsso.Fail, "cfsso login deploy"):
                    cfsso.cmd_exec(flags + ["--", "cf"])
            launch.assert_not_called()
            cfsso.cmd_exec(["--", "cf"])  # Existing non-strict behavior.
            self.assertEqual(launch.call_args.args[2]["CLOUDFLARE_API_TOKEN"], "admin-token")
            os.environ["CFSSO_STRICT"] = "1"
            with self.assertRaisesRegex(cfsso.Fail, "cfsso login deploy"):
                cfsso.cmd_exec(["--if-session", "--", "cf"])
            os.environ["CFSSO_ROLE"] = "admin"
            cfsso.cmd_exec(["--if-session", "--", "cf"])
            self.assertEqual(launch.call_count, 2)
            self.assertEqual(launch.call_args.args[2]["CLOUDFLARE_API_TOKEN"], "admin-token")
            with self.assertRaisesRegex(cfsso.Fail, "cfsso login deploy"):
                cfsso.cmd_exec(["--role", "deploy", "--", "cf"])

    def test_invalid_strict_setting_fails_closed(self):
        os.environ["CFSSO_STRICT"] = "typo"
        with self.assertRaisesRegex(cfsso.Fail, "CFSSO_STRICT"):
            cfsso.cmd_exec(["--if-session", "--", "cf"])

    def test_parse_exec_args_supports_equals_and_any_flag_order(self):
        self.assertEqual(cfsso.parse_exec_args(["--role=admin", "--", "cf", "who"]),
                         ("admin", False, ["cf", "who"]))
        self.assertEqual(cfsso.parse_exec_args(["--if-session", "--role", "deploy", "--", "cf"]),
                         ("deploy", True, ["cf"]))
        with self.assertRaises(cfsso.Fail):
            cfsso.parse_exec_args(["--unknown", "--", "cf"])


class RolesFile(unittest.TestCase):
    def test_every_role_has_a_lifetime_within_cloudflare_practice(self):
        with open(os.path.join(ROOT, "roles.json")) as handle:
            roles = json.load(handle)
        self.assertIn("deploy", roles)
        for name, role in roles.items():
            self.assertTrue(0 < role["ttl_hours"] <= 24, name)


if __name__ == "__main__":
    unittest.main()
