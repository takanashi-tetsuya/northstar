#!/usr/bin/env python3
"""Small phase/admission regressions; no Northstar, database, or network load."""

from contextlib import contextmanager, ExitStack, redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent


def load_module(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


phases = load_module("listener_stress_phases", ROOT / "listener-stress-phases.py")
readiness = load_module("listener_http_readiness", ROOT / "wait-test-readiness.py")


class PhaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="northstar-stress-phase-test-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name) / "round"
        self.nonce = "a" * 64
        phases.initialize(self.directory, self.nonce, 1, 2, os.getpid())
        self.config = phases.configuration(self.directory, self.nonce, 1)

    def spawn_worker(self, pair, phase="prepared"):
        # In production the outer worker survives preparation and starts its
        # servers. Keep this tiny publisher alive until all same-batch permits
        # exist too, so a fast pair cannot look like a dead production leader.
        program = r'''
import json, pathlib, runpy, sys, time
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
if sys.argv[5] == "prepared":
    directory = pathlib.Path(sys.argv[2])
    pairs = json.loads((directory / "round.json").read_text())["pairs"]
    deadline = time.monotonic() + 3
    while not all((directory / f"prepared-start-{pair}.json").exists() for pair in range(1, pairs + 1)):
        if time.monotonic() >= deadline:
            raise TimeoutError("other prepared test workers were not admitted")
        time.sleep(0.01)
'''
        process = subprocess.Popen([
            sys.executable, "-c", program, str(ROOT / "listener-stress-phases.py"), "worker",
            str(self.directory), self.nonce, "1", phase, str(pair), "5",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def cleanup():
            if process.poll() is None:
                process.terminate()
            process.communicate(timeout=5)

        self.addCleanup(cleanup)
        deadline = time.monotonic() + 5
        while not (self.directory / f"{phase}-{pair}.json").exists():
            self.assertIsNone(process.poll(), "fixture exited while waiting for its barrier")
            if time.monotonic() >= deadline:
                self.fail("fixture did not publish its small local preparation record")
            time.sleep(0.01)
        return process

    def test_all_pairs_must_prepare_before_concurrent_release(self):
        first = self.spawn_worker(1)
        self.assertFalse(phases.all_prepared(self.directory, self.config, "prepared"))
        self.assertIsNone(first.poll())
        self.assertFalse((self.directory / "prepared-release.json").exists())
        second = self.spawn_worker(2)
        self.assertTrue(phases.all_prepared(self.directory, self.config, "prepared"))
        phases.release(self.directory, self.nonce, 1, "prepared", 2, [first.pid, second.pid])
        for process in (first, second):
            _, error = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0, error)

    def test_stale_round_and_nonce_fail_closed(self):
        for nonce, round_number in (("b" * 64, 1), (self.nonce, 2)):
            with self.assertRaisesRegex(ValueError, "round identity"):
                phases.configuration(self.directory, nonce, round_number)

    def test_wrong_pair_record_cannot_release_another_pair(self):
        record = phases.ready_record(self.config, "prepared", 2, os.getpid())
        phases.publish(self.directory / "prepared-1.json", record)
        with self.assertRaisesRegex(ValueError, "readiness identity"):
            phases.all_prepared(self.directory, self.config, "prepared")

    def test_duplicate_leaders_and_dead_workers_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "distinct worker leader"):
            phases.release(self.directory, self.nonce, 1, "prepared", 1, [os.getpid()] * 2)
        with patch.object(phases, "process_alive", side_effect=lambda pid: pid == os.getpid()):
            with self.assertRaisesRegex(ValueError, "worker leader exited"):
                phases.release(self.directory, self.nonce, 1, "prepared", 1, [os.getpid(), 123456789])

    def test_symlink_and_duplicate_records_are_rejected(self):
        file = self.directory / "prepared-1.json"
        file.symlink_to(self.directory / "round.json")
        with self.assertRaisesRegex(ValueError, "private regular file"):
            phases.read_record(file)
        with self.assertRaisesRegex(ValueError, "only be published once"):
            phases.publish(self.directory / "round.json", {})

    def mark_live_release(self):
        for phase in ("prepared", "live"):
            phases.publish(self.directory / f"{phase}-release.json", {
                **self.config, "phase": phase, "released": True,
            })

    def test_transport_rejects_out_of_order_and_wrong_release_identity(self):
        for phase in ("live", "transport", "accounts"):
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "previous fixture phase"):
                phases.worker(self.directory, self.nonce, 1, phase, 1, 1)
            self.assertFalse((self.directory / f"{phase}-1.json").exists())
        with self.assertRaisesRegex(ValueError, "previous fixture phase"):
            phases.release(self.directory, self.nonce, 1, "transport", 1, [os.getpid(), os.getppid()])
        phases.publish(self.directory / "live-release.json", {
            **self.config, "nonce": "b" * 64, "phase": "live", "released": True,
        })
        with self.assertRaisesRegex(ValueError, "release identity"):
            phases.worker(self.directory, self.nonce, 1, "transport", 1, 1)
        self.assertFalse((self.directory / "transport-1.json").exists())

    def test_transport_rejects_swapped_workers_and_dead_leader(self):
        self.mark_live_release()
        first = self.spawn_worker(1, "transport")
        second = self.spawn_worker(2, "transport")
        with self.assertRaisesRegex(ValueError, "assigned worker"):
            phases.release(self.directory, self.nonce, 1, "transport", 1, [second.pid, first.pid])
        self.assertFalse((self.directory / "transport-release.json").exists())
        second.terminate()
        second.communicate(timeout=3)
        with self.assertRaisesRegex(ValueError, "worker leader exited"):
            phases.release(self.directory, self.nonce, 1, "transport", 1, [first.pid, second.pid])
        self.assertFalse((self.directory / "transport-release.json").exists())

    def test_dead_nested_publisher_identifies_its_pair_without_releasing_transport(self):
        self.mark_live_release()
        publisher = self.spawn_worker(2, "transport")
        publisher.terminate()
        publisher.communicate(timeout=3)
        # The assigned outer worker (this process) survives its publisher.
        result = subprocess.run([
            sys.executable, str(ROOT / "listener-stress-phases.py"), "release",
            str(self.directory), self.nonce, "1", "transport", "1",
            str(os.getppid()), str(os.getpid()),
        ], capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("listener_stress_failed_pair=2\n", result.stderr)
        self.assertFalse((self.directory / "transport-release.json").exists())

    def test_python_phase_environment_is_all_or_none(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(phases, "worker") as wait:
            phases.wait_for_fixture_phase("transport")
            wait.assert_not_called()
        environment = {"NORTHSTAR_LISTENER_STRESS_PHASE_DIR": str(self.directory)}
        with patch.dict(os.environ, environment, clear=True), self.assertRaisesRegex(ValueError, "set together"):
            phases.wait_for_fixture_phase("transport")
        environment.update({
            "NORTHSTAR_LISTENER_STRESS_PHASE_NONCE": self.nonce,
            "NORTHSTAR_LISTENER_STRESS_PHASE_ROUND": "1",
            "NORTHSTAR_LISTENER_STRESS_PHASE_PAIR": "2",
        })
        with patch.dict(os.environ, environment, clear=True), patch.object(phases, "worker") as wait:
            phases.wait_for_fixture_phase("transport")
            wait.assert_called_once_with(self.directory, self.nonce, 1, "transport", 2, 900, ())

    def test_faster_transport_pair_cannot_register_before_slower_probes_finish(self):
        phases.publish(self.directory / "prepared-release.json", {
            **self.config, "phase": "prepared", "released": True,
        })
        for pair in (1, 2):
            phases.publish(self.directory / f"prepared-start-{pair}.json", phases.startup_permission(self.config, pair))
        slow_probe_release = Path(self.temporary.name) / "finish-slow-probe"
        probe_names = [
            "verify_starttls_failure_boundary", "verify_c2s_transport_boundaries",
            "verify_s2s_transport_boundaries", "verify_s2s_authentication_boundaries",
            "verify_s2s_stream_management",
        ]
        program = r'''
import importlib.util, os, pathlib, subprocess, sys, time
root, trace_path, slow_release = map(pathlib.Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location("federation_transport_regression", root / "federation-wsl.py")
federation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(federation)
def trace(message):
    with trace_path.open("a") as output:
        output.write(message + "\n")
def probe(name):
    def run_probe():
        trace(name)
        if name == "verify_s2s_stream_management" and os.environ["NORTHSTAR_LISTENER_STRESS_PHASE_PAIR"] == "2":
            deadline = time.monotonic() + 5
            while not slow_release.exists():
                if time.monotonic() >= deadline:
                    raise AssertionError("slow probe was never released")
                time.sleep(0.01)
    return run_probe
for name in ("verify_starttls_failure_boundary", "verify_c2s_transport_boundaries", "verify_s2s_transport_boundaries", "verify_s2s_authentication_boundaries", "verify_s2s_stream_management"):
    setattr(federation, name, probe(name))
def premature_authentication():
    raise AssertionError("authentication started before transport release")
federation.stress_admission.fixture_phase_auth_admission = premature_authentication
federation.stress_admission.authentication_attempt = premature_authentication
federation.endpoint = lambda *_: None
federation.required_test_port = lambda _: 40123
federation.fixture.wait_ready = lambda: None
def register(_username):
    trace("register")
    raise SystemExit(0)
federation.register = register
servers = [subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"]) for _ in range(2)]
try:
    federation.run(tuple(server.pid for server in servers))
finally:
    for server in servers:
        server.terminate()
        server.wait(timeout=3)
'''
        workers = []
        traces = []
        try:
            for pair in (1, 2):
                trace = Path(self.temporary.name) / f"pair-{pair}.trace"
                traces.append(trace)
                environment = {**os.environ,
                    "NORTHSTAR_LISTENER_STRESS_PHASE_DIR": str(self.directory),
                    "NORTHSTAR_LISTENER_STRESS_PHASE_NONCE": self.nonce,
                    "NORTHSTAR_LISTENER_STRESS_PHASE_ROUND": "1",
                    "NORTHSTAR_LISTENER_STRESS_PHASE_PAIR": str(pair),
                    "NORTHSTAR_CI_COMMAND_TIMEOUT_SECONDS": "5",
                }
                # Keep a real outer worker alive around the Python publisher,
                # mirroring the nested CI supervisor's ancestry relationship.
                workers.append(subprocess.Popen([
                    "bash", "-c", '"$@" & wait "$!"', "fixture-worker",
                    sys.executable, "-c", program, str(ROOT), str(trace), str(slow_probe_release),
                ], env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, start_new_session=True))
            deadline = time.monotonic() + 5
            leaders = [worker.pid for worker in workers]
            while not phases.all_prepared(self.directory, self.config, "live", leaders):
                self.assertTrue(all(worker.poll() is None for worker in workers))
                if time.monotonic() >= deadline:
                    self.fail("initialized clients did not reach the live barrier")
                time.sleep(0.01)
            self.assertFalse(any(trace.exists() for trace in traces), "transport started before all-live release")
            phases.release(self.directory, self.nonce, 1, "live", 5, leaders)
            deadline = time.monotonic() + 5
            while not (self.directory / "transport-1.json").exists():
                if workers[0].poll() is not None:
                    _, error = workers[0].communicate(timeout=5)
                    self.fail(f"faster fixture exited before transport barrier: {error}")
                if time.monotonic() >= deadline:
                    self.fail("faster fixture did not reach transport barrier")
                time.sleep(0.01)
            self.assertEqual(traces[0].read_text().splitlines(), probe_names)
            self.assertFalse((self.directory / "transport-2.json").exists())
            self.assertFalse(phases.all_prepared(self.directory, self.config, "transport", [worker.pid for worker in workers]))
            self.assertIsNone(workers[0].poll())
            slow_probe_release.touch()
            phases.release(self.directory, self.nonce, 1, "transport", 5, [worker.pid for worker in workers])
            for worker, trace in zip(workers, traces):
                _, error = worker.communicate(timeout=5)
                self.assertEqual(worker.returncode, 0, error)
                self.assertEqual(trace.read_text().splitlines(), [*probe_names, "register"])
        finally:
            for worker in workers:
                try:
                    os.killpg(worker.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            for worker in workers:
                worker.communicate(timeout=5)

    def test_fixture_preparation_precedes_server_startup(self):
        for name in ("federation-wsl.sh", "mix-federation-runtime-wsl.sh"):
            source = (ROOT / name).read_text()
            gate = source.index('fixture_stress_phase_barrier "$project_dir" prepared')
            self.assertLess(source.rindex("openssl req"), gate, name)
            self.assertEqual(source.count('fixture_stress_phase_barrier "$project_dir" prepared'), 1, name)
            self.assertEqual(source.count('fixture_start_tcp_relay "$project_dir"'), 4, name)
            self.assertLess(source.rindex('fixture_start_tcp_relay "$project_dir"'), gate, name)
            self.assertLess(source.index('[[ -x "$binary" ]]'), gate, name)
            self.assertLess(source.rindex('"$binary" migrate'), gate, name)
            self.assertLess(gate, source.index("\nstart_a\n"), name)
            # Hundreds of fixture processes must not share the maintainer's
            # default repository log file (or its cross-filesystem writer).
            for side in ("a", "b"):
                self.assertIn(f'LOG_DIR="$runtime_dir/logs-{side}"', source, name)
            self.assertEqual(source.count('startup_deadline="$(fixture_startup_deadline "$project_dir")"'), 2, name)
            self.assertEqual(source.count('fixture_wait_for_http_readiness "$project_dir"'), 2, name)
        federation = (ROOT / "federation-wsl.sh").read_text()
        self.assertLess(federation.index("\nstart_b\n"), federation.index("python3 scripts/federation-wsl.py"))
        self.assertNotIn('fixture_stress_phase_barrier "$project_dir" live', federation)
        client = (ROOT / "federation-wsl.py").read_text().split("def run(", 1)[1]
        self.assertLess(client.index('wait_for_fixture_phase("live", server_pids)'), client.index('verify_starttls_failure_boundary()'))
        driver = (ROOT / "listener-readiness-stress-wsl.sh").read_text()
        self.assertIn('regular) [[ -n "$rounds" ]] || rounds=2', driver)
        self.assertIn('pairs="50"', driver)
        self.assertLess(driver.index('"fixture-preparation-release-r$round"'), driver.index('"all-pair-live-release-r$round"'))
        self.assertLess(driver.index('"all-pair-live-release-r$round"'), driver.index('"federation-transport-release-r$round"'))
        self.assertLess(driver.index('"federation-transport-release-r$round"'), driver.index('"federation-accounts-release-r$round"'))
        self.assertLess(driver.index('"federation-accounts-release-r$round"'), driver.index('if ! await_mix_federation_setup_barrier'))

    def test_all_pair_relays_prepare_without_server_targets(self):
        relays = []
        try:
            for pair in (1, 2):
                for index in range(4):
                    record = Path(self.temporary.name) / f"relay-{pair}-{index}.json"
                    target = Path(self.temporary.name) / f"server-{pair}-{index}.target"
                    relay = subprocess.Popen([
                        sys.executable, str(ROOT / "test-listener-relay.py"),
                        "--readiness-file", str(record), "--nonce", self.nonce,
                        "--purpose", f"relay-{pair}-{index}", "--target-file", str(target),
                    ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                    relays.append(relay)
                    listeners = readiness.wait_for_record(record, self.nonce, relay.pid, 5)
                    self.assertIn(f"relay-{pair}-{index}", listeners)
                    self.assertFalse(target.exists(), "relay readiness must precede its server target")
            workers = [self.spawn_worker(pair) for pair in (1, 2)]
            phases.release(self.directory, self.nonce, 1, "prepared", 2, [worker.pid for worker in workers])
            for worker in workers:
                _, error = worker.communicate(timeout=3)
                self.assertEqual(worker.returncode, 0, error)
            self.assertTrue(all(relay.poll() is None for relay in relays))
        finally:
            for relay in relays:
                if relay.poll() is None:
                    relay.terminate()
            for relay in relays:
                relay.communicate(timeout=5)

    def test_cpu_budget_observes_process_affinity(self):
        allowed = sorted(os.sched_getaffinity(0))
        if len(allowed) < 2:
            self.skipTest("affinity regression needs two available processors")
        selected = set(allowed[:2])
        source = (ROOT / "listener-readiness-stress-wsl.sh").read_text()
        function = "effective_cpu_count() {" + source.split("effective_cpu_count() {", 1)[1].split("\n}", 1)[0] + "\n}"
        observed = subprocess.check_output(
            ["bash", "-c", function + "\neffective_cpu_count"], text=True,
            preexec_fn=lambda: os.sched_setaffinity(0, selected),
            env={**os.environ, "OMP_NUM_THREADS": "99", "OMP_THREAD_LIMIT": "99"},
        )
        self.assertGreaterEqual(int(observed), 1)
        self.assertLessEqual(int(observed), len(selected))

    def test_private_log_check_drains_large_child_environment(self):
        source = (ROOT / "mix-federation-runtime-wsl.sh").read_text()
        function = "fixture_assert_private_log_dir() {" + source.split(
            "fixture_assert_private_log_dir() {", 1
        )[1].split("\n}", 1)[0] + "\n}"
        runtime = Path(self.temporary.name) / "runtime"
        log_directory = runtime / "logs-a"
        log_directory.mkdir(parents=True)
        (log_directory / "server.log.test").write_text("fixture startup\n")
        # GitHub's environment can exceed a pipe buffer. Put the exact match
        # before a large tail so an early-exit consumer exposes SIGPIPE under
        # pipefail, without importing or printing any real CI credentials.
        padding = {f"FIXTURE_PADDING_{index}": "x" * 32000 for index in range(20)}
        for configured, expected_status in ((str(log_directory), 0), (str(log_directory) + "-wrong", 1)):
            with self.subTest(correct_directory=expected_status == 0):
                child = subprocess.Popen(["sleep", "30"], env={"LOG_DIR": configured, **padding})
                try:
                    result = subprocess.run([
                        "bash", "-c", "set -euo pipefail\n" + function
                        + '\nruntime_dir="$1"\nfixture_assert_private_log_dir a "$2"',
                        "fixture-log-check", str(runtime), str(child.pid),
                    ], capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, expected_status, result.stderr)
                    self.assertEqual(result.stdout, "")
                finally:
                    child.terminate()
                    child.wait(timeout=5)


class AuthenticationTests(unittest.TestCase):
    def test_queued_reauthentication_keeps_existing_clients_alive_without_using_auth_budget(self):
        federation = load_module("federation_queued_keepalive_test", ROOT / "federation-wsl.py")
        clock = [100.0]
        admitted = [False]
        pings = []

        class Client:
            last_activity = 100.0

            def send(client, text, opcode):
                self.assertFalse(admitted[0])
                self.assertLess(clock[0] - client.last_activity, 300)
                self.assertEqual((text, opcode), ("", 9))
                client.last_activity = clock[0]
                pings.append(clock[0])

        @contextmanager
        def lane(*, on_wait):
            for _ in range(12):
                clock[0] += 30
                on_wait()
            admitted[0] = True
            try:
                yield
            finally:
                admitted[0] = False

        def authenticate(*args, deadline):
            self.assertTrue(admitted[0])
            self.assertEqual(deadline, clock[0] + 10)
            return "connected"

        with patch.object(federation, "time", SimpleNamespace(monotonic=lambda: clock[0])), \
                patch.object(federation.stress_admission, "time", SimpleNamespace(monotonic=lambda: clock[0])), \
                patch.object(federation.stress_admission, "fixture_phase_auth_admission", lane), \
                patch.object(federation.fixture, "XmppWebSocket", authenticate):
            self.assertEqual(federation.connect("alice", "carbon", keepalive=(Client(), Client())), "connected")
        self.assertEqual(pings, [t for t in (160, 220, 280, 340, 400, 460) for _ in range(2)])
        self.assertFalse(admitted[0])

    def test_keepalive_failure_fails_admission_before_new_authentication(self):
        federation = load_module("federation_keepalive_failure_test", ROOT / "federation-wsl.py")
        clock = [100.0]

        @contextmanager
        def lane(*, on_wait):
            clock[0] += 60
            on_wait()
            yield

        def disconnected(*args, **kwargs):
            raise BrokenPipeError("existing fixture client closed")

        with patch.object(federation, "time", SimpleNamespace(monotonic=lambda: clock[0])), \
                patch.object(federation.stress_admission, "fixture_phase_auth_admission", lane), \
                patch.object(federation.fixture, "XmppWebSocket") as authenticate:
            with self.assertRaisesRegex(BrokenPipeError, "existing fixture client closed"):
                federation.connect("alice", "carbon", keepalive=(SimpleNamespace(send=disconnected),))
            authenticate.assert_not_called()

    def test_pong_frames_do_not_become_stanzas_or_reset_the_receive_deadline(self):
        federation = load_module("federation_pong_deadline_test", ROOT / "federation-wsl.py")
        clock = [100.0]
        timeouts = []
        wire = bytearray(b"\x8a\x00\x8a\x00\x81\x05ready")

        class Socket:
            def settimeout(self, seconds):
                timeouts.append(seconds)

            def recv(self, count):
                clock[0] += 0.05
                data = bytes(wire[:count])
                del wire[:count]
                return data

        client = object.__new__(federation.fixture.XmppWebSocket)
        client.sock = Socket()
        client._construction_deadline = None
        with patch.object(federation.fixture, "time", SimpleNamespace(monotonic=lambda: clock[0])):
            self.assertEqual(client.receive(timeout=2), "ready")
        self.assertEqual(timeouts, sorted(timeouts, reverse=True))
        self.assertLess(timeouts[-1], timeouts[0])
        self.assertEqual(timeouts[0], 2)

    def initialize_with_queue(self, fail_b=False):
        federation = load_module("federation_initial_pair_test", ROOT / "federation-wsl.py")
        clock = [100.0]
        active = [False]
        domain = [None]
        clients = []
        registrations = []
        barriers = []

        @contextmanager
        def lane():
            self.assertFalse(active[0], "a batch must not acquire its own lane again")
            clock[0] += 170
            active[0] = True
            try:
                yield
            finally:
                active[0] = False

        def exchange(username, password, *resource, deadline):
            self.assertTrue(active[0])
            self.assertEqual(deadline, clock[0] + 10)
            expected_domain = "localhost" if username == federation.ALICE else "remote.localhost"
            self.assertEqual(domain[0], expected_domain)
            clock[0] += 1
            if not resource:
                registrations.append(username)
                return 201, {}
            self.assertIn(username, registrations)
            if username == federation.BOB and fail_b:
                raise TimeoutError("Bob authentication failed")
            client = SimpleNamespace(born=clock[0], closed=False)
            client.close = lambda: setattr(client, "closed", True)
            clients.append(client)
            return client

        def limits():
            self.assertTrue(active[0])
            self.assertEqual(domain[0], "localhost")

        def accounts_barrier(phase):
            self.assertEqual(phase, "accounts")
            self.assertFalse(active[0], "a pair must not wait for the others while it holds a lane")
            self.assertEqual(registrations, [federation.ALICE, federation.BOB])
            self.assertEqual(clients, [], "no client may idle at the barrier")
            barriers.append(phase)

        with ExitStack() as stack:
            for target, name, value in (
                (federation, "endpoint", lambda http, tcp, host: domain.__setitem__(0, host)),
                (federation, "required_test_port", lambda name: 12345),
                (federation, "verify_c2s_authenticated_limits", limits),
                (federation.stress_phases, "wait_for_fixture_phase", accounts_barrier),
                (federation.fixture, "wait_ready", lambda: None),
                (federation.fixture, "register_account", exchange),
                (federation.fixture, "XmppWebSocket", exchange),
                (federation.stress_admission, "fixture_phase_auth_admission", lane),
                (federation.stress_admission, "time", SimpleNamespace(monotonic=lambda: clock[0])),
            ):
                stack.enter_context(patch.object(target, name, value))
            if fail_b:
                with self.assertRaisesRegex(TimeoutError, "Bob authentication failed"):
                    federation.initialize_clients()
            else:
                self.assertEqual(federation.initialize_clients(), tuple(clients))
        self.assertEqual(barriers, ["accounts"])
        self.assertFalse(active[0])
        return clock[0], clients

    def test_initial_pair_survives_admission_queue_without_extending_server_idle_limit(self):
        now, clients = self.initialize_with_queue()
        self.assertEqual(len(clients), 2)
        for client in clients:
            self.assertLess(now - client.born, 300, "an established client expired while its peer queued")
            self.assertFalse(client.closed)

    def test_failed_second_authentication_closes_the_first_client_and_releases_lane(self):
        _now, clients = self.initialize_with_queue(fail_b=True)
        self.assertEqual(len(clients), 1)
        self.assertTrue(clients[0].closed)

    def test_federation_reuses_lane_before_strict_credential_deadline(self):
        federation = load_module("federation_phase_test", ROOT / "federation-wsl.py")
        active = False
        calls = []

        @contextmanager
        def lane():
            nonlocal active
            self.assertFalse(active)
            active = True
            try:
                yield
            finally:
                active = False

        def exchange(username, password, *args, deadline):
            self.assertTrue(active)
            self.assertGreater(deadline, time.monotonic())
            self.assertLessEqual(deadline - time.monotonic(), 10)
            calls.append((username, args))
            return (201, {}) if not args else "connected"

        with patch.object(federation.stress_admission, "fixture_phase_auth_admission", lane), \
                patch.object(federation.fixture, "register_account", exchange), \
                patch.object(federation.fixture, "XmppWebSocket", exchange):
            federation.register("alice")
            self.assertEqual(federation.connect("alice", "test-resource"), "connected")
        self.assertFalse(active)
        self.assertEqual(len(calls), 2)


class HttpReadinessTests(unittest.TestCase):
    @contextmanager
    def fixture(self, responses, *, slow_body=False, content_type="text/plain"):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                status, body = responses[min(len(observed), len(responses) - 1)]
                observed.append(status)
                encoded = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                try:
                    if slow_body:
                        for byte in encoded:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(0.05)
                    else:
                        self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.005), daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="northstar-startup-http-test-") as directory:
                path = Path(directory) / "ready.json"
                nonce = "0123456789abcdef"
                address = f"127.0.0.1:{server.server_port}"
                path.write_text(json.dumps({
                    "version": 1, "instance_nonce": nonce, "pid": os.getpid(),
                    "listeners": {"http": address},
                }))
                yield path, nonce, f"http://{address}/readyz", observed
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def integration_failure(self, status, body, *, content_type="text/plain"):
        integration = load_module("integration_ready_failure_test", ROOT / "integration-wsl.py")
        with self.fixture([(status, body)], content_type=content_type) as (_path, _nonce, url, observed):
            clock = [100.0]
            sleeps = []

            def expire(seconds):
                sleeps.append(seconds)
                clock[0] += 30

            fake_time = SimpleNamespace(monotonic=lambda: clock[0], sleep=expire)
            with patch.object(integration, "HTTP_PORT", int(url.split(":")[2].split("/")[0])), \
                    patch.object(integration, "time", fake_time), self.assertRaises(RuntimeError) as error:
                integration.wait_ready()
            self.assertEqual(observed, [status])
            self.assertEqual(sleeps, [0.25])
            self.assertEqual(clock[0], 130.0)
            self.assertLess(len(str(error.exception)), 320)
            return str(error.exception)

    def test_integration_ready_failure_keeps_typed_http_reason_without_extra_fields(self):
        message = self.integration_failure(503, json.dumps({"error": {
            "code": "service_unavailable",
            "message": "background workers are not ready",
            "token": "private-extra-field-token",
        }}), content_type="application/json")
        self.assertIn("status=503 code=service_unavailable reason=background workers are not ready", message)
        self.assertIn("attempts=1", message)
        self.assertNotIn("private-extra-field-token", message)
        self.assertNotIn("None", message)

    def test_integration_ready_failure_never_echoes_unknown_json_or_text(self):
        secret = "private-diagnostic-token"
        for status, body, content_type in (
            (503, json.dumps({"error": {"code": secret, "message": secret * 1000}}), "application/json"),
            (200, secret * 1000, "text/plain"),
            (503, json.dumps([secret]), "application/json"),
        ):
            with self.subTest(status=status, content_type=content_type):
                message = self.integration_failure(status, body, content_type=content_type)
                self.assertIn(f"status={status}", message)
                self.assertNotIn(secret, message)

    def test_integration_ready_transient_http_rejection_can_still_recover(self):
        integration = load_module("integration_ready_recovery_test", ROOT / "integration-wsl.py")
        with self.fixture([(503, "pending"), (200, "ready")]) as (_path, _nonce, url, observed):
            clock = [100.0]
            def advance(seconds):
                clock[0] += seconds
            with patch.object(integration, "HTTP_PORT", int(url.split(":")[2].split("/")[0])), \
                    patch.object(integration, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=advance)):
                integration.wait_ready()
            self.assertEqual(observed, [503, 200])
            self.assertEqual(clock[0], 100.25)

    def test_integration_ready_failure_preserves_http_reason_and_transport_error_type(self):
        integration = load_module("integration_ready_transport_test", ROOT / "integration-wsl.py")
        clock = [100.0]
        def advance(seconds):
            self.assertEqual(seconds, 0.25)
            clock[0] += 15
        with patch.object(integration, "api", side_effect=[
                (503, {"error": {"code": "service_unavailable", "message": "readiness probe is busy"}}),
                ConnectionResetError("credential=must-not-be-printed"),
            ]) as request, patch.object(integration, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=advance)), \
                self.assertRaises(RuntimeError) as error:
            integration.wait_ready()
        self.assertEqual(request.call_count, 2)
        self.assertTrue(all(call.args == ("GET", "/readyz") and not call.kwargs for call in request.call_args_list))
        self.assertIn("reason=readiness probe is busy", str(error.exception))
        self.assertIn("last_transport_error=ConnectionResetError", str(error.exception))
        self.assertNotIn("must-not-be-printed", str(error.exception))

    def test_listener_then_transient_http_health_share_one_deadline(self):
        with self.fixture([(503, "workers are starting"), (503, "workers are starting"), (200, "ready")]) as (path, nonce, url, observed):
            deadline = time.monotonic() + 1
            readiness.wait_for_record(path, nonce, os.getpid(), 15, deadline)
            output = io.StringIO()
            with redirect_stderr(output):
                readiness.wait_for_http_readiness(path, nonce, os.getpid(), deadline, [url, url])
            self.assertEqual(observed, [503, 503, 200, 200])
            self.assertEqual(output.getvalue().count("startup HTTP readiness pending:"), 1)
            self.assertIn("workers are starting", output.getvalue())

    def test_persistent_unhealthy_response_expires_without_budget_reset(self):
        with self.fixture([(503, "unused")]) as (path, nonce, url, _observed):
            clock = [100.0]
            def advance(seconds):
                clock[0] += seconds
            with patch.object(readiness.time, "monotonic", lambda: clock[0]), \
                    patch.object(readiness.time, "sleep", advance), \
                    patch.object(readiness, "probe_http_readiness", return_value=(503, "persisted authority is not ready")) as probe, \
                    redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "shared 15 second deadline"):
                    readiness.wait_for_http_readiness(path, nonce, os.getpid(), 100.15, [url])
                self.assertGreaterEqual(probe.call_count, 2)
                self.assertTrue(all(call.args[1] == 100.15 for call in probe.call_args_list))

    def test_non_ready_200_and_unbound_backend_cannot_pass(self):
        with self.fixture([(200, "starting")]) as (path, nonce, url, observed):
            clock = [100.0]
            def advance(seconds):
                clock[0] += seconds
            with patch.object(readiness.time, "monotonic", lambda: clock[0]), \
                    patch.object(readiness.time, "sleep", advance), \
                    patch.object(readiness, "probe_http_readiness", return_value=(200, "starting")), \
                    redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "status=200.*starting"):
                    readiness.wait_for_http_readiness(path, nonce, os.getpid(), 100.1, [url])
            with self.assertRaisesRegex(ValueError, "backend does not match"):
                readiness.wait_for_http_readiness(path, nonce, os.getpid(), time.monotonic() + 1, ["http://127.0.0.1:1/readyz"])
            self.assertEqual(observed, [])

    def test_expired_record_budget_never_starts_an_http_probe(self):
        with patch.object(readiness, "probe_http_readiness") as probe:
            with self.assertRaisesRegex(ValueError, "shared 15 second deadline"):
                readiness.wait_for_http_readiness("unused", "0123456789abcdef", os.getpid(), time.monotonic() - 0.01, ["http://127.0.0.1:12345/readyz"])
            probe.assert_not_called()

    def test_dead_child_or_wrong_nonce_cannot_pass_a_healthy_endpoint(self):
        with self.fixture([(200, "ready")]) as (path, nonce, url, observed):
            child = subprocess.Popen([sys.executable, "-c", "pass"])
            child.wait(timeout=2)
            with self.assertRaisesRegex(ValueError, "child exited"):
                readiness.wait_for_http_readiness(path, nonce, child.pid, time.monotonic() + 1, [url])
            with self.assertRaisesRegex(ValueError, "nonce did not match"):
                readiness.wait_for_http_readiness(path, "f" * 16, os.getpid(), time.monotonic() + 1, [url])
            self.assertEqual(observed, [])

    def test_slow_dribbling_response_cannot_extend_the_deadline(self):
        with self.fixture([(200, "ready" + " " * 50)], slow_body=True) as (path, nonce, url, _observed):
            started = time.monotonic()
            with redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, "shared 15 second deadline"):
                readiness.wait_for_http_readiness(path, nonce, os.getpid(), started + 0.5, [url])
            self.assertLess(time.monotonic() - started, 2)

    def test_oversized_or_special_record_cannot_block_startup(self):
        with tempfile.TemporaryDirectory(prefix="northstar-readiness-record-bounds-") as directory:
            path = Path(directory) / "record"
            path.write_text("x" * 8193)
            with self.assertRaisesRegex(ValueError, "8192 byte bound"):
                readiness.read_record(path)
            path.write_text("[]")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                readiness.read_record(path)
            path.unlink()
            os.mkfifo(path)
            result = subprocess.run([
                sys.executable, str(ROOT / "wait-test-readiness.py"), "--http-ready", str(path),
                "0123456789abcdef", str(os.getpid()), str(time.monotonic() + 15),
                "http://127.0.0.1:12345/readyz",
            ], capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 1)
            self.assertIn("regular file", result.stderr)

    def test_record_read_cannot_return_success_after_its_deadline(self):
        record = {"version": 1, "instance_nonce": "0123456789abcdef", "pid": os.getpid(), "listeners": {"http": "127.0.0.1:12345"}}
        with patch.object(readiness, "read_record", return_value=record), \
                patch.object(readiness.time, "monotonic", side_effect=[100.0, 100.0, 101.0]):
            with self.assertRaisesRegex(ValueError, "after the startup deadline"):
                readiness.wait_for_record("unused", "0123456789abcdef", os.getpid(), 15, 100.5)


class FederationWarningExcerptTests(unittest.TestCase):
    def excerpt(self, contents, mode="warnings"):
        source = (ROOT / "federation-wsl.sh").read_text()
        program = source.split("<<'PY_WARNING_EXCERPT'\n", 1)[1].split("\nPY_WARNING_EXCERPT", 1)[0]
        with tempfile.TemporaryDirectory(prefix="northstar-warning-excerpt-test-") as temporary:
            log = Path(temporary) / "runtime.log"
            log.write_bytes(contents)
            result = subprocess.run([sys.executable, "-", str(ROOT.parent), str(log), mode],
                                    input=program, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_warning_excerpt_preserves_middle_failures_with_bounded_redaction(self):
        records = [json.dumps({"level": "DEBUG", "fields": {"message": "chatty"}})] * 200
        records += [json.dumps({"level": "ERROR", "fields": {
            "message": f"failure-{index:03d}", "authorization": "Bearer private-warning-token",
        }}) for index in range(100)]
        records += [json.dumps({"level": "DEBUG", "fields": {"message": "chatty"}})] * 200
        output = self.excerpt(("\n".join(records) + "\n").encode())
        self.assertIn("matched=100", output)
        self.assertIn("failure-000", output)
        self.assertIn("failure-099", output)
        self.assertNotIn("failure-050", output)
        self.assertNotIn("chatty", output)
        self.assertNotIn("private-warning-token", output)
        self.assertLessEqual(len(output.splitlines()) - 1, 64)
        self.assertLessEqual(len(output.split("\n", 1)[1].encode()), 65536)

    def test_head_and_tail_keep_original_rows_and_redact_before_byte_truncation(self):
        # The URI password straddles the per-line output boundary; truncating
        # before redaction would leave a partial password without its final @.
        credential = "x" * 2020 + " https://user:private-boundary-password@example.invalid/"
        records = [f"record-{index:03d}" for index in range(140)]
        records[0] = "head-first " + credential
        records[-1] = "tail-last " + credential
        contents = ("\n".join(records) + "\n").encode()
        for mode, first, last, rows, limit in (
            ("head", "head-first", "record-059", 60, 65536),
            ("tail", "record-020", "tail-last", 120, 131072),
        ):
            with self.subTest(mode=mode):
                output = self.excerpt(contents, mode)
                payload = output.split("\n", 1)[1]
                self.assertIn(first, payload)
                self.assertIn(last, payload)
                self.assertNotIn("private-boundary", payload)
                self.assertEqual(len(payload.splitlines()), rows)
                self.assertLessEqual(len(payload.encode()), limit)

    def test_tail_without_complete_redaction_context_is_explicitly_omitted(self):
        contents = b"-----BEGIN RSA PRIVATE KEY-----\n"
        contents += b"partial-secret\n" * 700000
        contents += b"-----END RSA PRIVATE KEY-----\nlast-complete-record\n"
        output = self.excerpt(contents, "tail")
        self.assertIn("scan_truncated=true", output)
        self.assertIn("omitted=redaction_context_exceeds_scan_limit", output)
        self.assertNotIn("partial-secret", output)
        self.assertEqual(output.split("\n", 1)[1], "")

    def test_multiline_private_keys_are_redacted_before_head_and_tail_row_selection(self):
        key = "-----BEGIN RSA PRIVATE KEY-----\nSENTINEL-PRIVATE-KEY-DATA\n-----END RSA PRIVATE KEY-----\n"
        contents = ("context\n" * 59 + key + "after\n" * 118).encode()
        for mode in ("head", "tail"):
            with self.subTest(mode=mode):
                output = self.excerpt(contents, mode)
                self.assertIn("[REDACTED PRIVATE KEY]", output)
                self.assertNotIn("SENTINEL", output)
                self.assertNotIn("BEGIN RSA", output)
                self.assertNotIn("END RSA", output)
        unfinished = ("context\n" + key.split("-----END", 1)[0]).encode()
        output = self.excerpt(unfinished, "head")
        self.assertIn("[REDACTED PRIVATE KEY]", output)
        self.assertNotIn("SENTINEL", output)

    def test_exit_excerpt_renders_final_records_as_redacted_plain_text(self):
        records = [json.dumps({"level": "WARN", "target": "northstar", "fields": {"message": f"early-{index}"}})
                   for index in range(40)]
        records += [json.dumps({"level": "DEBUG", "target": "northstar", "fields": {"message": "chatty"}})] * 30
        records.append(json.dumps({"level": "ERROR", "target": "northstar_server", "fields": {
            "message": "service task failed", "authorization": "Bearer private-exit-token",
        }}))
        records.append("thread 'tokio-runtime-worker' panicked at src/example.rs:1:1:")
        output = self.excerpt(("\n".join(records) + "\n").encode(), "exit")
        header, payload = output.split("\n", 1)
        self.assertIn("exit_excerpt", header)
        self.assertIn("ERROR northstar_server: service task failed", payload)
        self.assertIn("panicked at src/example.rs", payload)
        self.assertNotIn("private-exit-token", payload)
        self.assertNotIn("early-21", payload)
        self.assertIn("early-22", payload)
        self.assertNotIn('{"level"', payload)
        self.assertNotIn("chatty", payload)
        self.assertEqual(len(payload.splitlines()), 20)
        self.assertLessEqual(len(payload.encode()), 8192)

    def test_cleanup_reports_owned_processes_that_exited_during_the_workload(self):
        source = (ROOT / "federation-wsl.sh").read_text()
        function = source.split("fixture_process_exited() {", 1)[1].split("\n}\n", 1)[0]
        program = "fixture_process_exited() {" + function + "\n}\n" + """
set -euo pipefail
sleep 30 & live=$!
true & done=$!
sleep 0.3
fixture_process_exited "$live" && echo live-exited || echo live-running
fixture_process_exited "$done" && echo done-exited || echo done-running
fixture_process_exited 2147483646 && echo missing-exited || echo missing-running
kill "$live"
"""
        result = subprocess.run(["bash", "-c", program], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["live-running", "done-exited", "missing-exited"])
        cleanup = source.split("\ncleanup() {", 1)[1].split("\ntrap cleanup EXIT", 1)[0]
        # The parent cancels every worker once a pair fails, so the report
        # precedes the slower ledger, signals and database cleanup.
        detected = cleanup.index('fixture_process_exited "${owned_pids[$index]}"')
        reaped = cleanup.index('wait "${owned_pids[$index]}"')
        reported = cleanup.index("exited before cleanup with status")
        ledger = cleanup.index("fixture_record_listener_ledger")
        signalled = cleanup.index('kill "$pid"')
        self.assertLess(detected, reaped)
        self.assertLess(reaped, reported)
        self.assertLess(reported, ledger)
        self.assertLess(ledger, signalled)
        self.assertIn('fixture_print_log_excerpt "${owned_logs[$index]}" exit', cleanup)
        repeated = cleanup.index('echo "$report" >&2')
        self.assertLess(ledger, repeated)
        self.assertLess(repeated, signalled)

    def test_ci_summary_leads_with_the_exited_process_not_its_ledger_traceback(self):
        summary = load_module("github_ci_summary", ROOT / "github_ci_summary.py")
        exit_line = "federation fixture failure: server-b exited before cleanup with status 1"
        log = "\n".join([
            exit_line,
            "exit_excerpt scanned_bytes=1419 scan_truncated=false",
            "Error: critical worker runtime-control-refresh failed: worker heartbeat exceeded the 5000 ms silence limit",
            "Traceback (most recent call last):",
            '  File "scripts/mix-federation-runtime-wsl.py", line 497, in _process_start_time',
            "FileNotFoundError: [Errno 2] No such file or directory: '/proc/24926/stat'",
            "RuntimeError: MIX federation process identity is no longer inspectable",
            "federation cleanup could not capture owned listener identities",
            exit_line,
        ])
        message = summary.summarize_log(log)
        first_anchor = message.split("Failure context near log line", 2)[1].split("\n", 2)[1]
        self.assertEqual(first_anchor, exit_line)

    def test_fixture_servers_log_critical_worker_supervision_warnings(self):
        # A critical worker that stops ends the server. Its watchdog delay and
        # stalled phase are warnings from crates outside northstar_server.
        federation = (ROOT / "federation-wsl.sh").read_text()
        mix = (ROOT / "mix-federation-runtime-wsl.sh").read_text()
        filters = re.findall(r"RUST_LOG=(\S+) ", federation)
        filters.append(re.search(r'NORTHSTAR_MIX_FEDERATION_RUST_LOG:-([^}]+)\}', mix).group(1))
        self.assertEqual(len(filters), 3)
        for value in filters:
            directives = value.split(",")
            self.assertIn("northstar_runtime=warn", directives)
            self.assertIn("northstar_operations_application=warn", directives)

    def test_warning_excerpt_limits_scan_record_size_and_utf8_output_bytes(self):
        long_record = json.dumps({"level": "ERROR", "fields": {"message": "诊断" * 1000}}, ensure_ascii=False)
        huge_record = json.dumps({"level": "ERROR", "fields": {"message": "oversized-secret" * 1000}})
        content = huge_record.encode() + b"\n" + ((long_record + "\n").encode() * 1800)
        output = self.excerpt(content)
        self.assertIn("scan_truncated=true", output)
        self.assertIn("oversized_lines_omitted=1", output)
        self.assertNotIn("oversized-secret", output)
        self.assertLessEqual(len(output.splitlines()) - 1, 64)
        self.assertLessEqual(len(output.split("\n", 1)[1].encode()), 65536)


if __name__ == "__main__":
    unittest.main()
