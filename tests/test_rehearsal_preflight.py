import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from rehearsal_preflight import UnsafeConfig, check, check_tested_image, check_unused


class RehearsalPreflightTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "backup"
        self.source.mkdir()
        self.storage = self.root / "storage"
        self.storage.mkdir()
        self.project = "sr-rehearsal-a"
        self.config = {
            "name": self.project,
            "services": {"node": {
                "user": "10001:10001", "read_only": True, "command": None,
                "entrypoint": ["sh", "/app/host.sh"], "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"], "tmpfs": ["/tmp"],
                "environment": {"BACKUP_INTERVAL": "0", "SPAREROOM_SETUP_CODE": "fixture-private"},
                "networks": {"default": None},
                "volumes": [
                    {"type": "volume", "source": "state", "target": "/state"},
                    self.bind("/backup", self.source, True),
                    self.bind("/storage", self.storage, False),
                ],
                "ports": [
                    {"target": 8000, "host_ip": "127.0.0.1", "published": "18000"},
                    {"target": 8443, "host_ip": "10.33.0.11", "published": "18443"},
                ],
            }},
            "volumes": {"state": {"name": self.project + "_state"}},
            "networks": {"default": {"name": self.project + "_default"}},
        }

    @staticmethod
    def bind(target, path, read_only):
        return {"type": "bind", "source": str(path), "target": target,
                "read_only": read_only, "bind": {}}

    def test_accepts_deliberate_bind_or_managed_storage(self):
        check(self.config, self.project, self.root)
        node = self.config["services"]["node"]
        node["volumes"][2] = {"type": "volume", "source": "worker-data", "target": "/storage"}
        self.config["volumes"]["worker-data"] = {"name": self.project + "_worker-data"}
        node["ports"].append({"target": 8001, "host_ip": "::1", "published": "18001"})
        node["environment"]["RECOVERY_ORIGIN"] = "https://restore.example.org"
        check(self.config, self.project, self.root)

    def test_rejects_production_name_and_external_or_driver_bound_volume(self):
        with self.assertRaises(UnsafeConfig):
            check(self.config, "spareroom-host", self.root)
        for update in ({"external": True}, {"name": "old-state"},
                       {"driver_opts": {"type": "none", "device": "/mnt/other"}}):
            config = copy.deepcopy(self.config)
            config["volumes"]["state"].update(update)
            with self.subTest(update=update), self.assertRaises(UnsafeConfig):
                check(config, self.project, self.root)

    def test_rejects_missing_linked_writable_or_overlapping_source(self):
        alias = self.root / "alias"
        alias.symlink_to(self.storage, target_is_directory=True)
        for target, path, read_only in [
            ("/backup", self.root / "missing", True), ("/backup", alias, True),
            ("/backup", self.source, False), ("/storage", self.source, False),
            ("/storage", self.root.parent, False),
        ]:
            config = copy.deepcopy(self.config)
            config["services"]["node"]["volumes"][1 if target == "/backup" else 2] = self.bind(
                target, path, read_only
            )
            with self.subTest(target=target, path=path), self.assertRaises(UnsafeConfig):
                check(config, self.project, self.root)

    def test_rejects_docker_auto_creating_a_bind_path(self):
        self.config["services"]["node"]["volumes"][1]["bind"]["create_host_path"] = True
        with self.assertRaises(UnsafeConfig):
            check(self.config, self.project, self.root)

    def test_rejects_exposed_admin_and_implicit_peer_bindings(self):
        for index, host in [(0, "10.33.0.11"), (1, "0.0.0.0"), (1, "")]:
            config = copy.deepcopy(self.config)
            config["services"]["node"]["ports"][index]["host_ip"] = host
            with self.subTest(index=index, host=host), self.assertRaises(UnsafeConfig):
                check(config, self.project, self.root)

    def test_rejects_overrides_that_weaken_container_isolation(self):
        for field, value in (
            ("privileged", True), ("network_mode", "host"), ("pid", "host"),
            ("ipc", "host"), ("cap_add", ["SYS_ADMIN"]), ("devices", ["/dev/kvm"]),
            ("post_start", [{"command": "true"}]), ("command", ["sh"]), ("command", []),
            ("user", "root"), ("read_only", False), ("cap_drop", []),
            ("security_opt", ["no-new-privileges:true", "seccomp:unconfined"]),
            ("entrypoint", ["sh"]), ("tmpfs", ["/tmp", "/storage"]),
        ):
            config = copy.deepcopy(self.config)
            config["services"]["node"][field] = value
            with self.subTest(field=field), self.assertRaises(UnsafeConfig):
                check(config, self.project, self.root)
        node = self.config["services"]["node"]
        node["security_opt"] = ["no-new-privileges=true"]
        check(self.config, self.project, self.root)

    def test_checks_stock_build_context_and_private_binds(self):
        node = self.config["services"]["node"]
        node["build"] = {"context": str(Path(__file__).resolve().parents[1]), "dockerfile": "Dockerfile"}
        check(self.config, self.project, self.root)
        node["build"]["privileged"] = True
        with self.assertRaises(UnsafeConfig):
            check(self.config, self.project, self.root)
        del node["build"]["privileged"]
        node["build"]["dockerfile"] = "Dockerfile.other"
        with self.assertRaises(UnsafeConfig):
            check(self.config, self.project, self.root)
        del node["build"]
        node["volumes"][1]["bind"]["propagation"] = "rshared"
        with self.assertRaises(UnsafeConfig):
            check(self.config, self.project, self.root)

    def test_refuses_external_network(self):
        self.config["networks"]["default"]["external"] = True
        with self.assertRaises(UnsafeConfig):
            check(self.config, self.project, self.root)

    def test_unused_rejects_labeled_resources_and_unlabeled_exact_names(self):
        def query_with(collision):
            def query(*args):
                if args[0] == "context":
                    return "unix:///var/run/docker.sock"
                if args[0] == collision and "--quiet" in args:
                    return "some-id"
                if args[0] == "volume" and "--format" in args:
                    return self.project + ("_state" if collision == "exact" else "_state-old")
                return ""
            return query

        check_unused(self.config, self.project, query_with(None), {})
        for collision in ("ps", "volume", "network", "exact"):
            with self.subTest(collision=collision), self.assertRaises(UnsafeConfig):
                check_unused(self.config, self.project, query_with(collision), {})

    def test_refuses_remote_engine_before_listing_resources(self):
        def should_not_query(*args):
            self.fail("must not query a remote daemon")
        with self.assertRaises(UnsafeConfig):
            check_unused(self.config, self.project, should_not_query, {"DOCKER_HOST": "ssh://test"})

    def test_tested_image_matches_exact_tag_id_and_platform(self):
        commit, image_id = "a" * 40, "sha256:" + "b" * 64
        tag = f"spareroom:{commit}"
        node = self.config["services"]["node"]
        node["image"] = tag

        def installed(*args):
            self.assertEqual(args,
                             ("image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}", tag))
            return f"{image_id} linux/amd64"

        check_tested_image(self.config, commit, image_id, installed)
        for value in (f"{image_id} linux/arm64", "sha256:" + "c" * 64 + " linux/amd64"):
            with self.subTest(value=value), self.assertRaises(UnsafeConfig):
                check_tested_image(self.config, commit, image_id, lambda *_: value)
        node["image"] = "spareroom:host"
        with self.assertRaises(UnsafeConfig):
            check_tested_image(self.config, commit, image_id, lambda *_: self.fail("wrong tag was queried"))
        with self.assertRaises(UnsafeConfig):
            check_tested_image(self.config, commit[:7], image_id, lambda *_: self.fail("short commit was queried"))

    def test_cli_does_not_echo_untrusted_config(self):
        node = self.config["services"]["node"]
        node["ports"][0]["host_ip"] = node["environment"]["SPAREROOM_SETUP_CODE"]
        result = subprocess.run(
            [sys.executable, Path(__file__).with_name("rehearsal_preflight.py"), self.project, self.root],
            input=json.dumps(self.config), capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("fixture-private", result.stdout + result.stderr)
