"""Check a rendered rehearsal Compose model without starting Docker services."""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path


class UnsafeConfig(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise UnsafeConfig(message)


def check_isolation(node):
    # This rehearses the shipped node, not arbitrary Compose overrides.
    supported = {
        "build", "cap_drop", "command", "dns_opt", "entrypoint", "environment", "image",
        "networks", "ports", "read_only", "restart", "security_opt", "tmpfs",
        "user", "volumes",
    }
    require(set(node) <= supported, "Use only the shipped node settings and documented rehearsal overrides.")
    # Compose v2.38.2 materializes the inherited image command as null.
    require(node.get("command") is None, "Do not override the shipped container command.")
    require(node.get("user") == "10001:10001" and node.get("read_only") is True
            and node.get("entrypoint") == ["sh", "/app/host.sh"],
            "Keep the normal entry point, non-root user and read-only container filesystem.")
    if "build" in node:
        build = node["build"]
        require(set(build) <= {"context", "dockerfile"}
                and Path(build["context"]).resolve(strict=True) == Path(__file__).resolve().parents[1]
                and build.get("dockerfile", "Dockerfile") == "Dockerfile",
                "Local builds must use this checkout and its unmodified build settings.")
    require(node.get("cap_drop") == ["ALL"]
            and node.get("security_opt") in (["no-new-privileges:true"], ["no-new-privileges=true"])
            and node.get("tmpfs") == ["/tmp"],
            "Keep all capabilities dropped, no-new-privileges enabled and only /tmp in tmpfs.")


def check(config, project, root):
    require(re.fullmatch(r"sr-rehearsal-[a-z0-9][a-z0-9-]*", project) and config.get("name") == project,
            "Compose project must match the explicit sr-rehearsal-* name.")
    require(root.is_absolute() and root != Path("/") and root.is_dir()
            and root.resolve(strict=True) == root, "Use a dedicated, existing canonical rehearsal path.")
    services = config["services"]
    require(set(services) == {"node"}, "Expected only the SpareRoom host service.")
    node = services["node"]
    check_isolation(node)
    networks = config["networks"]
    require(set(networks) == {"default"} and set(node["networks"]) == {"default"},
            "Use only the rehearsal project's default network.")
    network = networks["default"]
    require(network.get("name") == f"{project}_default" and not network.get("external")
            and network.get("driver") in (None, "bridge") and not network.get("driver_opts"),
            "The default network must be project-scoped and have no driver overrides.")
    mounts = {mount["target"]: mount for mount in node["volumes"]}
    require(len(node["volumes"]) == 3 and set(mounts) == {"/backup", "/state", "/storage"},
            "Expected only the backup, state, and contributed storage mounts.")
    volume_defs = config["volumes"]

    def volume(target, name):
        m = mounts[target]
        require(m["type"] == "volume" and m.get("source") == name and not m.get("read_only"),
                "State and managed storage must be separate writable named volumes.")
        definition = volume_defs[name]
        require(definition.get("name") == f"{project}_{name}" and not definition.get("external")
                and definition.get("driver") in (None, "local") and not definition.get("driver_opts"),
                "Named volumes must be project-scoped local volumes without driver overrides.")

    def bind(target, read_only):
        mount = mounts[target]
        options = mount.get("bind", {})
        require(mount["type"] == "bind" and mount.get("read_only", False) is read_only
                and options.get("create_host_path", False) is False
                and options.get("propagation", "rprivate") in ("private", "rprivate"),
                "Bind mounts need the expected access mode, private propagation and existing paths.")
        path = Path(mount["source"])
        require(path.is_absolute() and path.is_dir() and path.resolve(strict=True) == path
                and root in path.parents, "Bind paths must be existing canonical directories inside the rehearsal root.")
        return path

    source = bind("/backup", True)
    volume("/state", "state")
    if mounts["/storage"]["type"] == "bind":
        storage = bind("/storage", False)
        require(source != storage and source not in storage.parents and storage not in source.parents,
                "Source and contributed storage paths must not overlap.")
        require(set(volume_defs) == {"state"}, "Unexpected volume definition.")
    else:
        volume("/storage", "worker-data")
        require(set(volume_defs) == {"state", "worker-data"}, "Unexpected volume definition.")

    ports = {port["target"]: port for port in node["ports"]}
    require(len(ports) == len(node["ports"]) and set(ports) in ({8000, 8443}, {8000, 8001, 8443}),
            "Only private administration, peers and optional proxied recovery ports are expected.")
    for target, port in ports.items():
        try:
            address = ipaddress.ip_address(port.get("host_ip", ""))
        except ValueError:
            raise UnsafeConfig("Every published port needs an explicit host IP.") from None
        require(not address.is_unspecified and not address.is_multicast and port.get("protocol", "tcp") == "tcp",
                "Every published port needs an explicit single-interface TCP binding.")
        if target != 8443:
            require(address.is_loopback, "Administration and recovery upstream ports must bind to loopback.")

    environ = node.get("environment", {})
    require(str(environ.get("BACKUP_INTERVAL")) == "0", "Set the rehearsal backup interval to zero (startup and manual only).")
    if 8001 in ports:
        require(str(environ.get("RECOVERY_ORIGIN", "")).startswith("https://"),
                "The optional recovery listener needs a trusted HTTPS origin.")


def docker_output(*args):
    try:
        return subprocess.run(("docker", *args), check=True, capture_output=True,
                              text=True, timeout=12).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise UnsafeConfig("Could not query Docker. Confirm the local Linux engine is reachable.") from None


def check_unused(config, project, query=docker_output, environ=os.environ):
    # Bind paths were validated on this machine, not on an SSH/TCP daemon.
    endpoint = None if environ.get("DOCKER_CONTEXT") else environ.get("DOCKER_HOST")
    if not endpoint:
        endpoint = query("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    require(endpoint.startswith("unix:///") and "\n" not in endpoint,
            "Run this check on the Linux host using its local Docker socket.")
    label = f"label=com.docker.compose.project={project}"
    message = "Existing Docker resources use the rehearsal project. Choose a new project name."
    require(not query("ps", "--all", "--quiet", "--filter", label), message)
    for resource, expected in (
        ("volume", {v["name"] for v in config["volumes"].values()}),
        ("network", {config["networks"]["default"]["name"]}),
    ):
        require(not query(resource, "ls", "--quiet", "--filter", label), message)
        # Also catch leftovers or manually created resources with no Compose label.
        candidates = query(resource, "ls", "--filter", f"name={project}_", "--format", "{{.Name}}")
        require(expected.isdisjoint(candidates.splitlines()), message)


def check_tested_image(config, commit, image_id, query=docker_output):
    require(re.fullmatch(r"[0-9a-f]{40}", commit)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", image_id),
            "Use the full tested commit and verified Docker image ID.")
    tag = f"spareroom:{commit}"
    require(config["services"]["node"].get("image") == tag,
            "Rendered node image does not use the tested commit tag.")
    installed = query("image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}", tag)
    require(installed == f"{image_id} linux/amd64",
            "The local image does not match the verified Linux x86-64 archive.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project")
    parser.add_argument("root", type=Path)
    parser.add_argument("--require-unused", action="store_true",
                        help="also check the local Docker engine before first startup")
    parser.add_argument("--tested-image", nargs=2, metavar=("COMMIT", "IMAGE_ID"),
                        help="also match the local image to the verified CI archive")
    args = parser.parse_args()
    if args.tested_image and not args.require_unused:
        parser.error("--tested-image requires --require-unused")
    try:
        config = json.load(sys.stdin)
        check(config, args.project, args.root)
        if args.require_unused:
            check_unused(config, args.project)
        if args.tested_image:
            check_tested_image(config, *args.tested_image)
    except UnsafeConfig as error:
        print(error, file=sys.stderr)
        return 1
    except (KeyError, TypeError, AttributeError, ValueError, OSError):
        # Do not echo untrusted Compose data, which can contain setup codes.
        print("Could not validate the rendered rehearsal configuration.", file=sys.stderr)
        return 1
    if args.tested_image:
        print("Rendered image tag and local image ID match the checked archive.")
    if args.require_unused:
        print("Rehearsal checks passed. No matching Docker resources found. Confirm the disks are dedicated.")
    else:
        print("Rehearsal configuration checks passed. Confirm the project and disks are unused before startup.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
