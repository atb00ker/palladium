"""A real SSH administration session and timed rollback in private guest namespaces."""

import json
import os
import select
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PORT = 19022
SERVER = "192.168.142.1"
CLIENT = "192.168.142.2"
PYTHON = sys.executable


def api(connection, operation, **fields):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(4)
        stream.connect(str(connection))
        stream.sendall(
            json.dumps({"version": 2, "op": operation, **fields}).encode() + b"\n"
        )
        reply = json.load(stream.makefile())
    assert reply["ok"], reply
    return reply["result"]


def trial(path):
    connection = path / "firewall.sock"
    print("READY", flush=True)
    assert sys.stdin.readline().strip() == "TRIAL"
    assert os.environ.get("SSH_CONNECTION")
    status = api(connection, "status")
    backup = api(connection, "export")
    backup["policy"]["version"] = 2
    session = api(connection, "open_session")["session"]
    result = api(
        connection,
        "replace",
        session=session,
        expected_revision=status["rules_revision"],
        backup=backup,
    )
    assert result["pending"]
    (path / "started").write_text(str(time.monotonic()))


def run(*arguments):
    subprocess.run(arguments, check=True)


def ready_file(path, process):
    for _ in range(100):
        if path.exists():
            return
        assert process.poll() is None
        time.sleep(0.1)
    raise RuntimeError(f"Fixture did not start: {path.name}")


def test(path, driver):
    processes = []
    group = (
        Path("/sys/fs/cgroup")
        / path.name
        / "user@0.service/app.slice/app-sshfixture-1.scope"
    )
    group.mkdir(parents=True)

    def start(args, **options):
        process = subprocess.Popen(args, **options)
        processes.append(process)
        return process

    try:
        peer = start(["unshare", "--net", "sleep", "180"])
        command = ["nsenter", "--net", f"--target={peer.pid}"]
        own = os.readlink("/proc/self/ns/net")
        for _ in range(100):
            if os.readlink(f"/proc/{peer.pid}/ns/net") != own:
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("The peer still shares the administration namespace")
        run("ip", "link", "add", "pdssh", "type", "veth", "peer", "name", "pdpeer")
        run("ip", "link", "set", "pdpeer", "netns", str(peer.pid))
        for commands, name, address in (
            ([], "pdssh", SERVER),
            (command, "pdpeer", CLIENT),
        ):
            run(*commands, "ip", "addr", "add", address + "/24", "dev", name)
            run(*commands, "ip", "link", "set", name, "up")
            run(*commands, "ip", "link", "set", "lo", "up")
        for key in ("host", "client"):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path / key)
        config = path / "sshd_config"
        config.write_text(f"""Port {PORT}
ListenAddress {SERVER}
HostKey {path / "host"}
PidFile {path / "sshd.pid"}
AuthorizedKeysFile {path / "client.pub"}
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
""")
        run("install", "-d", "-m0755", "/run/sshd")
        server_log = (path / "server.log").open("w+")
        sshd = start(
            ["/usr/sbin/sshd", "-D", "-e", "-f", config],
            stderr=server_log,
            preexec_fn=lambda: (group / "cgroup.procs").write_text(str(os.getpid())),
        )
        policy = path / "rules.json"
        policy.write_text(
            json.dumps(
                {
                    "rules": {
                        "apps": [
                            {"app": "sshfixture", "mode": "block"},
                            {"app": "/usr/sbin/sshd", "mode": "block"},
                            {"app": "/usr/lib/openssh/sshd-session", "mode": "block"},
                        ]
                    },
                    "on": True,
                }
            )
        )
        connection = path / "firewall.sock"
        daemon_log = (path / "daemon.log").open("w+")
        daemon = start(
            [
                driver,
                "daemon",
                "--rules",
                policy,
                "--state",
                path / "state",
                "--socket",
                connection,
                "--grants",
                path / "grants.json",
                "--host-control",
                path / "host-control.json",
            ],
            stdout=daemon_log,
            stderr=daemon_log,
        )
        ready_file(connection, daemon)
        before = api(connection, "status")
        assert before["on"] and before["enforcing"] and before["policy_version"] == 1
        known_hosts = path / "known_hosts"
        known_hosts.write_text(f"[{SERVER}]:{PORT} {(path / 'host.pub').read_text()}")
        ssh = [
            *command,
            "ssh",
            "-T",
            "-F",
            "/dev/null",
            "-p",
            str(PORT),
            "-i",
            path / "client",
            "-o",
            "BatchMode=yes",
            "-o",
            "ServerAliveInterval=1",
            "-o",
            "ServerAliveCountMax=2",
            "-o",
            "ConnectTimeout=3",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={known_hosts}",
            f"root@{SERVER}",
        ]
        trial_command = shlex.join(
            [PYTHON, str(Path(__file__).resolve()), "trial", str(path)]
        )
        remote = start(
            [*ssh, trial_command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        readable, _, _ = select.select([remote.stdout], [], [], 10)
        assert readable and remote.stdout.readline().strip() == "READY"
        assert sshd.poll() is None
        remote.stdin.write("TRIAL\n")
        remote.stdin.flush()
        ready_file(path / "started", daemon)
        started = float((path / "started").read_text())
        during = api(connection, "status")
        assert during["policy_version"] == 2 and during["saved_policy_version"] == 1
        assert remote.wait(timeout=10) == 255, (
            "Expected the original SSH connection to fail"
        )
        assert subprocess.run([*ssh, "true"], check=False, timeout=8).returncode == 255
        print(
            "PASS pending trial disconnected real SSH and blocked a new handshake",
            flush=True,
        )
        while api(connection, "status")["policy_version"] != 1:
            assert time.monotonic() - started < 70
            time.sleep(0.25)
        elapsed = time.monotonic() - started
        assert 50 < elapsed < 70, elapsed
        subprocess.run([*ssh, "true"], check=True, timeout=8)
        print(
            f"PASS the same authenticated SSH endpoint reconnected after rollback at {elapsed:.1f} seconds"
        )
    except BaseException:
        for name in ("server.log", "daemon.log"):
            if (path / name).exists():
                print(name, (path / name).read_text()[-2400:], file=sys.stderr)
        raise
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.kill()
            process.wait()
        (group / "cgroup.kill").write_text("1")
        for _ in range(50):
            if "populated 0" in (group / "cgroup.events").read_text().splitlines():
                break
            time.sleep(0.1)
        for item in (group, *list(group.parents)[:3]):
            item.rmdir()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run this fixture without Python optimization")
    mode, *arguments = sys.argv[1:]
    if mode == "trial":
        (directory,) = arguments
        trial(Path(directory))
    elif mode == "--disposable-guest":
        assert os.geteuid() == 0
        assert (
            subprocess.check_output(["systemd-detect-virt", "--vm"], text=True).strip()
            == "qemu"
        )
        (driver,) = arguments
        namespace = os.readlink("/proc/self/ns/net")
        os.execvp(
            "unshare",
            [
                "unshare",
                "--net",
                "--pid",
                "--fork",
                "--mount-proc",
                PYTHON,
                str(Path(__file__).resolve()),
                "isolated",
                namespace,
                driver,
            ],
        )
    elif mode == "isolated":
        parent_namespace, driver = arguments
        assert parent_namespace != os.readlink("/proc/self/ns/net")
        assert os.getpid() == 1
        run(
            "mount",
            "-t",
            "tmpfs",
            "-o",
            "mode=0755,nosuid,nodev,noexec",
            "tmpfs",
            "/run",
        )
        with tempfile.TemporaryDirectory(
            prefix="palladium-ssh-proof-", dir="/var/lib"
        ) as directory:
            test(Path(directory), driver)
    else:
        raise SystemExit(
            "Pass --disposable-guest and the installed palladium-firewalld path"
        )
