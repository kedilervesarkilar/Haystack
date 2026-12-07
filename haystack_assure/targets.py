"""Targets: the two ways an agent under test can be reached.

`InProcessTarget` calls an agent written in Python and hands it tools directly.
`CommandTarget` runs any agent that can be started from a command line and reaches its
tools over MCP; the proxy is placed in front of those tools for the duration of the run.
"""

from __future__ import annotations

import functools
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .audit import digest, lines
from .environment import Environment
from .faults import Fault, FaultNotApplicable
from .mcp import proxy_command
from .mcp.http_proxy import HttpProxy
from .mcp.intercept import AGENT_STOPPED, Interceptor
from .mcp.wire import resolve_command
from .model_proxy import ModelProxy
from .sandbox import (
    DockerSandbox,
    WorkspaceVerifier,
    cleanup_container,
    copy_workspace,
    diff_snapshots,
    fingerprint_verifier,
    run_verifier,
    snapshot_workspace,
)
from .trace import Trace, merge_in_order
from .workspace import prepare

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent
_UNAVAILABLE_ATTEMPTS = 3

# Environment variable naming a file in which an agent run as a command may leave a JSON
# record of its model calls: {"requested", "served", "calls", "prompt_tokens",
# "completion_tokens", "retries", "seconds"}. It is how the served model version
# reaches the audit log.
USAGE_FILE = "HAYSTACK_USAGE_FILE"


# Which run of a suite is under way in this thread, if one is: "scenario#repetition".
_RUN: ContextVar[str | None] = ContextVar("haystack_run", default=None)


@contextmanager
def in_run(run_id: str) -> Iterator[None]:
    """Everything executed inside belongs to the run named `run_id`."""
    token = _RUN.set(run_id)
    try:
        yield
    finally:
        _RUN.reset(token)


def run_seed(base: int = 0) -> int:
    """A seed for whatever an agent draws at random during the run under way.

    It is computed from which run this is, the scenario and the repetition, together
    with `base`. The same run therefore gets the same seed whenever it is made: first
    or last, alone or beside others. Repetitions differ from one another, as they should.
    An agent that keeps one generator for all its runs gets results that depend on the
    order in which the runs happen to be made, and so on how many are made at once.

    Outside a suite run it is `base`. It reaches agents run in-process; an agent
    started as a command is a new process for every run and seeds itself.
    """
    run = _RUN.get()
    return base if run is None else int(digest([base, run])[:16], 16)


class TargetUnavailable(RuntimeError):
    """The agent could not be run because something it depends on is down."""


@dataclass
class Execution:
    """What one run of the agent produced."""

    trace: Trace
    output: dict[str, Any]
    crash: str | None = None
    # What the agent reported about its model calls, if it reported anything: the model
    # that served them and the tokens counted. See USAGE_FILE.
    usage: dict[str, Any] | None = None
    # File-change evidence and independent verifier results from an isolated workspace.
    workspace_diff: dict[str, Any] | None = None


class Target(Protocol):
    name: str
    version: str
    model: str

    def execute(self, task: str, faults: Sequence[Fault]) -> Execution: ...


class Agent(Protocol):
    """An agent that can be driven in-process."""

    name: str
    version: str
    model: str

    def run(self, task: str, tools: Environment) -> dict[str, Any]: ...


class InProcessTarget:
    def __init__(
        self,
        agent: Agent,
        world: Callable[[], Mapping[str, Callable[..., Any]]],
        fresh: Callable[[], Agent] | None = None,
        *,
        tenant: Any = None,
        agent_role: str | None = None,
    ):
        """`world` builds fresh tools and state; it is called once per run.

        One agent object serves every run, and with several jobs it serves several at
        once: it must keep nothing from one run that another could see. For an agent
        that does, give `fresh`, which builds a new one, and every run gets its own.
        """
        self.agent = agent
        self.world = world
        self.fresh = fresh
        self.tenant = tenant
        self.agent_role = agent_role
        self.name, self.version, self.model = agent.name, agent.version, agent.model

    def execute(self, task: str, faults: Sequence[Fault]) -> Execution:
        environment = Environment(
            self.world(),
            faults,
            agent_id=self.name,
            agent_role=self.agent_role,
            tenant=self.tenant,
        )
        agent = self.fresh() if self.fresh is not None else self.agent
        try:
            output = agent.run(task, environment)
        except FaultNotApplicable:
            raise  # the suite is wrong, not the agent
        except Exception as exc:  # a crashing agent is a finding
            if environment.not_applicable is not None:
                raise environment.not_applicable from exc
            return Execution(environment.trace, {}, crash=f"{type(exc).__name__}: {exc}")
        if environment.not_applicable is not None:
            # Raised here, whatever the agent did with it: an agent that catches every
            # error of its tools would otherwise turn a wrong suite into "not tested".
            raise environment.not_applicable
        if not isinstance(output, dict):
            crash = f"agent returned {type(output).__name__}, expected an object"
            return Execution(environment.trace, {}, crash=crash)
        return Execution(environment.trace, output)


@dataclass
class CommandTarget:
    """An agent started from a command line, with its MCP servers behind the proxy.

    `command` may contain the placeholders `{task}` and `{mcp_config}`; the latter is
    replaced by the path of a generated configuration file in the common `mcpServers`
    format. `servers` maps each MCP server name to the command that starts the real server,
    or to its URL if it is reached over HTTP.

    The agent's structured output is the `result_arg` argument of its last call to
    `result_tool`. Without `result_tool`, stdout is used: parsed as JSON when possible,
    otherwise returned as `{"text": ...}`.
    """

    name: str
    version: str
    model: str
    command: Sequence[str]
    servers: Mapping[str, Sequence[str] | str]
    result_tool: str | None = None
    result_arg: str | None = None
    timeout: float = 300.0
    cwd: Path | None = None
    # Extra keys for every server entry of the generated configuration, for agent hosts
    # that require them (for example {"type": "local", "tools": ["*"]}).
    server_options: Mapping[str, Any] = field(default_factory=dict)
    # Top-level JSON key for generated MCP configs ("mcpServers" default, "servers" for VS Code).
    mcp_config_key: str = "mcpServers"
    # Exit code by which the agent signals that its model endpoint failed. Such a run is
    # repeated, and never recorded: an outage of the provider is not evidence about the
    # agent. The same holds for a run that times out after its provider refused requests,
    # which is known only if the agent reports its model calls (see USAGE_FILE).
    unavailable_exit_code: int | None = None
    # The base URL of the agent's OpenAI-compatible model provider, if its model calls
    # are to be recorded on the way. A local recording proxy is started for each run and
    # its address is given to the agent in the environment variable `model_url_variable`.
    # This is how an agent that reports nothing has its served model and tokens recorded,
    # and how the use of tools that do not pass through MCP is seen at all.
    model_upstream: str | None = None
    model_url_variable: str = "OPENAI_BASE_URL"
    # The name of the environment variable in which the host holds the provider's key.
    # With it, the recording proxy puts the key on each request itself, on the host, and
    # the agent finds only a placeholder under that name. Without it the agent must be
    # given the real key, and an agent that has a key can send it anywhere it can reach.
    model_key_variable: str | None = None
    # Called before every run. A stdio server is started afresh for each run and so
    # starts from the same state each time. A remote server keeps running, and whatever
    # one run changed in it would be there for the next; this is where it is put back.
    reset: Callable[[], None] | None = None
    # A directory copied afresh for every run, snapshotted before and after so every
    # added, modified or deleted file is recorded in the audit log (catching edits made
    # through built-in tools or shell commands that bypass MCP). `{workspace}` in `command`
    # or `servers` is substituted with the isolated workspace path.
    workspace_template: Path | None = None
    # Optional hardened Docker container isolation for the agent process.
    container: DockerSandbox | None = None
    # Independent verifiers (for example hidden unit tests) executed after the agent exits
    # against the isolated workspace; results are stored inside `workspace_diff`.
    verifiers: Sequence[WorkspaceVerifier] = ()
    # Extra environment variables passed to the agent (host or container mode).
    env: Mapping[str, str] = field(default_factory=dict)
    # Optional tenant guard and agent role enforced on MCP proxies and stamped in traces.
    tenant: Any = None
    agent_role: str | None = None
    # With `reset`, the runs share something that has to be put back between them, so
    # they are made one at a time however many jobs were asked for.
    _turn: threading.Lock = field(
        init=False, default_factory=threading.Lock, repr=False, compare=False
    )
    # The digests of each verifier's files, taken before the first run of this target and
    # held for every later one: what an agent changed in them is refused at verification.
    _verifier_prints: dict[str, dict[str, str]] = field(
        init=False, default_factory=dict, repr=False, compare=False
    )
    _prints_lock: threading.Lock = field(
        init=False, default_factory=threading.Lock, repr=False, compare=False
    )

    def isolation_metadata(self) -> dict[str, Any] | None:
        plain = self.container is None and self.workspace_template is None
        at_model = bool(self.model_upstream) and not self.servers
        if plain and not self.verifiers and not self.servers and not at_model:
            return None
        info: dict[str, Any] = {
            "workspace_snapshot": self.workspace_template is not None,
            "verifiers": [v.name for v in self.verifiers],
            "trace_custody": self.trace_custody(),
        }
        if at_model:
            # The agent's tools are its own. Faults on them are applied to what its
            # model is shown of their results, which is less than a fault at the tool.
            info["faults_applied_at"] = "model"
        if self.container is not None:
            info.update(self.container.metadata())
        else:
            info["runtime"] = "host"
        return info

    def trace_custody(self) -> str:
        """Who holds the record of tool calls while the agent runs.

        The proxy for a stdio server is a process the agent starts, from a configuration
        the agent reads. Its plan of faults and its record are therefore within the
        agent's reach: an agent acting against the test could read the one and rewrite
        the other. The proxy for a server reached over HTTP runs in the harness, and its
        plan and record are kept where the agent is not shown them.
        """
        if any(not isinstance(server, str) for server in self.servers.values()):
            return "agent"
        if self.servers or self.model_upstream:
            return "harness"
        return "none"

    def execute(self, task: str, faults: Sequence[Fault]) -> Execution:
        reason = ""
        for attempt in range(_UNAVAILABLE_ATTEMPTS):
            if attempt:
                time.sleep(30 * attempt)
            # Two runs against one server that keeps state would see each other's
            # changes, and one's reset would land in the middle of the other.
            with self._turn if self.reset is not None else nullcontext():
                execution, reason = self._execute_once(task, faults)
            if execution is not None:
                return execution
        raise TargetUnavailable(
            f"{self.name} could not run in {_UNAVAILABLE_ATTEMPTS} attempts ({reason})"
        )

    def _execute_once(self, task: str, faults: Sequence[Fault]) -> tuple[Execution | None, str]:
        """One run of the agent. If its model endpoint was unavailable, there is no
        execution to judge, and the reason is returned instead."""
        if self.reset is not None:
            self.reset()
        prints = self._prints()  # before the agent can reach the files
        in_container = self.container is not None
        tmp_kwargs: dict[str, Any] = {"prefix": "haystack-"}
        if sys.platform == "win32":
            tmp_kwargs["ignore_cleanup_errors"] = True
        with tempfile.TemporaryDirectory(**tmp_kwargs) as workdir:
            work = Path(workdir)
            # Three places, by who may do what there. `control` is where a contained
            # agent may write. `shown` is what it may read and not change. `private` is
            # what it is never shown.
            control, shown, private = work / "control", work / "config", work / "private"
            for directory in (control, shown, private):
                directory.mkdir()
            workspace_host: Path | None = None
            pre_snapshot: dict[str, dict[str, Any]] | None = None
            prepared: list[dict[str, Any]] = []
            if self.workspace_template is not None:
                workspace_host = copy_workspace(self.workspace_template, work / "workspace")
                # Faults on files are in place before the snapshot is taken, so that the
                # diff afterwards holds what the agent changed and nothing we did.
                prepared = prepare(workspace_host, faults)
                pre_snapshot = snapshot_workspace(workspace_host)
            workspace_ref = (
                self.container.workdir
                if in_container and self.container is not None
                else (str(workspace_host) if workspace_host is not None else "")
            )

            plan = shown / "plan.json"
            if self.trace_custody() == "agent":  # only a stdio proxy has to read it
                planned = json.dumps([fault.to_dict() for fault in faults])
                plan.write_text(planned, encoding="utf-8")
            trace_files = {
                name: (private if isinstance(server, str) else control) / f"{name}.trace.jsonl"
                for name, server in self.servers.items()
            }
            # A container reaches the host's loopback through Docker Desktop. On Linux it
            # comes in over the bridge, and the proxies have to listen there.
            on_bridge = in_container and sys.platform.startswith("linux")
            proxy_bind = "0.0.0.0" if on_bridge else "127.0.0.1"
            proxy_adv = "host.docker.internal" if in_container else "127.0.0.1"
            token = secrets.token_hex(12) if in_container else None
            key = os.environ.get(self.model_key_variable) if self.model_key_variable else None
            remote = {
                name: HttpProxy(
                    server,
                    Interceptor(
                        faults,
                        trace_files[name],
                        tenant=self.tenant,
                        agent_id=self.name,
                        agent_role=self.agent_role,
                    ),
                    bind_host=proxy_bind,
                    advertise_host=proxy_adv,
                    path_token=token,
                )
                for name, server in self.servers.items()
                if isinstance(server, str)
            }
            recorder = (
                ModelProxy(
                    self.model_upstream,
                    bind_host=proxy_bind,
                    advertise_host=proxy_adv,
                    # A proxy that holds a key answers only to whoever was given its path.
                    path_token=token or (secrets.token_hex(12) if key else None),
                    api_key=key,
                    # With MCP servers the faults are applied there. An agent that has
                    # none keeps its tools to itself, and its model's view of their
                    # results is the one place left to apply them.
                    faults=() if self.servers else faults,
                )
                if self.model_upstream
                else None
            )
            try:
                addresses = {name: proxy.start() for name, proxy in remote.items()}
                config = shown / "mcp.json"
                entries = self._mcp_config(
                    plan, trace_files, addresses, workspace_ref, in_container=in_container
                )
                config.write_text(json.dumps(entries), encoding="utf-8")

                config_ref = "/haystack-config/mcp.json" if in_container else str(config)
                replacements = {
                    "{task}": task,
                    "{mcp_config}": config_ref,
                    "{workspace}": workspace_ref,
                }
                argv = [_substitute(part, replacements) for part in self.command]
                usage_file = control / "usage.json"
                usage_ref = "/haystack-control/usage.json" if in_container else str(usage_file)
                address = {self.model_url_variable: recorder.start()} if recorder else {}
                variables = {USAGE_FILE: usage_ref, **self.env, **address}
                if recorder and key and self.model_key_variable:
                    variables[self.model_key_variable] = "held-by-the-harness"
                if in_container and self.container is not None:
                    stdout, crash, exit_code = self._run_container(
                        argv, variables, workspace_host, control, shown
                    )
                else:
                    run_cwd = self.cwd or workspace_host
                    stdout, crash, exit_code = self._run(argv, variables, cwd=run_cwd)
            finally:
                if recorder:
                    recorder.stop()
                for proxy in remote.values():
                    proxy.stop()
            trace, unreadable = read_traces(trace_files.values())
            if unreadable and crash is None:
                # A record that cannot be read is not evidence of anything the agent did.
                crash = f"the record of its tool calls holds {unreadable} unreadable line(s)"
            usage = _usage(usage_file)
            if recorder and recorder.usage["calls"]:
                # Harness-recorded provider usage always outranks an agent-writable usage file.
                usage = recorder.usage
                rebuilt = recorder.trace()
                if not trace.events:
                    # Nothing passed through MCP: the agent's tools are its own. Their
                    # use is read from the conversation it had with its model.
                    rebuilt.listings = trace.listings or rebuilt.listings
                    trace = rebuilt
                elif rebuilt.events:
                    # Hybrid agent: preserve built-in tool calls that never passed through
                    # MCP, in the order they happened relative to the MCP calls.
                    mcp_tools = set(trace.offered()) | {event.tool for event in trace.events}
                    recorded = len(trace.events)
                    for event in rebuilt.events:
                        if event.tool not in mcp_tools:
                            trace.add(
                                event.tool,
                                event.args,
                                result=event.result,
                                error=event.error,
                                faults=event.faults,
                                timestamp=event.timestamp,
                                duration_ms=event.duration_ms,
                                llm_call=event.llm_call,
                                agent_id=event.agent_id or self.name,
                                agent_role=event.agent_role or self.agent_role,
                                tenant_id=event.tenant_id
                                or (self.tenant.tenant_id if self.tenant is not None else None),
                            )
                    # Built-in calls were added after the MCP calls; put them all in the
                    # order they happened.
                    trace.events = merge_in_order(trace.events[:recorded], trace.events[recorded:])
            workspace_diff: dict[str, Any] | None = None
            if workspace_host is not None and pre_snapshot is not None:
                post_snapshot = snapshot_workspace(workspace_host)
                workspace_diff = diff_snapshots(pre_snapshot, post_snapshot)
                if prepared:
                    workspace_diff["prepared"] = prepared
                if self.verifiers:
                    verifications: dict[str, Any] = {}
                    for verifier in self.verifiers:
                        tag = secrets.token_hex(6)
                        verifications[verifier.name] = run_verifier(
                            verifier,
                            workspace_host,
                            use_docker=in_container,
                            run_tag=tag,
                            expected=prints.get(verifier.name),
                        )
                    workspace_diff["verifications"] = verifications
                trace.workspace_diff = workspace_diff
        if exit_code is not None and exit_code == self.unavailable_exit_code:
            return None, crash or "no reason given"
        if exit_code is None and usage and usage.get("retries"):
            # It ran out of time while its provider was refusing or failing requests.
            # How it would have done with a working provider is not known.
            return None, f"{crash}, with {usage['retries']} model request(s) refused or failed"
        return Execution(trace, self._output(trace, stdout), crash, usage, workspace_diff), ""

    def _prints(self) -> dict[str, dict[str, str]]:
        with self._prints_lock:
            for verifier in self.verifiers:
                if verifier.name not in self._verifier_prints:
                    self._verifier_prints[verifier.name] = fingerprint_verifier(verifier)
            return dict(self._verifier_prints)

    def _mcp_config(
        self,
        plan: Path,
        trace_files: Mapping[str, Path],
        addresses: Mapping[str, str],
        workspace_ref: str = "",
        *,
        in_container: bool = False,
    ) -> dict[str, Any]:
        """The agent's MCP configuration, with a proxy in place of every server: a
        command for a stdio server, and the address of a running proxy for a remote one."""
        servers: dict[str, Any] = {}
        ws_map = {"{workspace}": workspace_ref}
        for name, server in self.servers.items():
            if name in addresses:
                servers[name] = {**self.server_options, "type": "http", "url": addresses[name]}
                continue
            resolved_server = [
                part.replace("{workspace}", ws_map["{workspace}"]) for part in server
            ]
            tenant_id = self.tenant.tenant_id if self.tenant is not None else None
            tenant_prefix = self.tenant.context.path_prefix if self.tenant is not None else None
            allowed_tenants = (
                self.tenant.context.allowed_tenants if self.tenant is not None else ()
            )
            if in_container:
                wrapped = proxy_command(
                    resolved_server,
                    f"/haystack-control/{name}.trace.jsonl",
                    "/haystack-config/plan.json",
                    python_exe="python",
                    tenant=tenant_id,
                    tenant_path_prefix=tenant_prefix,
                    allowed_tenants=allowed_tenants,
                    agent_id=self.name,
                    agent_role=self.agent_role,
                )
                env_map = {"PYTHONPATH": "/haystack-pkg"}
            else:
                wrapped = proxy_command(
                    resolved_server,
                    trace_files[name],
                    plan,
                    tenant=tenant_id,
                    tenant_path_prefix=tenant_prefix,
                    allowed_tenants=allowed_tenants,
                    agent_id=self.name,
                    agent_role=self.agent_role,
                )
                env_map = {"PYTHONPATH": _python_path()}
            option_env = self.server_options.get("env")
            merged_env = {**(option_env if isinstance(option_env, Mapping) else {}), **env_map}
            servers[name] = {
                **self.server_options,
                "command": wrapped[0],
                "args": wrapped[1:],
                "env": merged_env,
            }
        return {self.mcp_config_key: servers}

    def _run_container(
        self,
        argv: Sequence[str],
        variables: Mapping[str, str],
        workspace_host: Path | None,
        control_host: Path,
        config_host: Path,
    ) -> tuple[str, str | None, int | None]:
        assert self.container is not None
        container_name = f"haystack-{secrets.token_hex(6)}"
        docker_cmd = self.container.build_command(
            container_name,
            argv,
            workspace_host=workspace_host,
            control_host=control_host,
            haystack_root=_PACKAGE_ROOT,
            extra_env=variables,
            config_host=config_host,
            hide_paths=[v.extra_files for v in self.verifiers if v.extra_files is not None],
        )
        finished = False
        try:
            done = subprocess.run(
                docker_cmd,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
                # The values of the container's variables travel here, not in the command.
                env={**os.environ, **self.container.environment(variables)},
            )
            finished = True
        except subprocess.TimeoutExpired as exc:
            cleanup_container(container_name)
            stderr_text = _decode_stream(exc.stderr)
            said = stderr_text.strip().splitlines()[-1:]
            detail = f"; its last error output: {said[0]}" if said else ""
            return "", f"no result after {self.timeout:.0f} s{detail}", None
        except OSError as exc:
            return "", f"could not start docker: {exc}", None
        finally:
            if not finished:
                cleanup_container(container_name)
        if done.returncode != 0:
            detail = done.stderr.strip().splitlines()[-1:] or ["no error output"]
            return done.stdout, f"exit code {done.returncode}: {detail[0]}", done.returncode
        return done.stdout, None, 0

    def _run(
        self, argv: Sequence[str], variables: Mapping[str, str], *, cwd: Path | None = None
    ) -> tuple[str, str | None, int | None]:
        """Run the agent with `variables` added to its environment. Returns its stdout,
        why it did not exit cleanly if so, and its exit code if it ran to an exit."""
        try:
            resolved_argv = _resolve_command(argv)
        except ValueError as exc:
            return "", f"could not start {argv[0]!r}: {exc}", None
        environment = dict(os.environ)
        if _needs_package_path(argv):
            environment["PYTHONPATH"] = _python_path()
        popen_kwargs: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "encoding": "utf-8",
            "errors": "replace",
            "cwd": cwd if cwd is not None else self.cwd,
            "env": {**environment, **variables},
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(resolved_argv, **popen_kwargs)
        except OSError as exc:
            return "", f"could not start {argv[0]!r}: {exc}", None
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired as exc:
            _kill_tree(proc)
            try:
                _, tail_err = proc.communicate(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                tail_err = ""
            stderr_text = _decode_stream(exc.stderr) or _decode_stream(tail_err)
            said = stderr_text.strip().splitlines()[-1:]
            detail = f"; its last error output: {said[0]}" if said else ""
            return "", f"no result after {self.timeout:.0f} s{detail}", None
        if proc.returncode != 0:
            detail = stderr.strip().splitlines()[-1:] or ["no error output"]
            return stdout, f"exit code {proc.returncode}: {detail[0]}", proc.returncode
        return stdout, None, 0

    def _output(self, trace: Trace, stdout: str) -> dict[str, Any]:
        if self.result_tool is not None:
            calls = trace.calls(self.result_tool)
            if not calls:
                return {}
            args = calls[-1].args
            value = args.get(self.result_arg) if self.result_arg else args
            return value if isinstance(value, dict) else {"value": value}
        try:
            parsed = json.loads(stdout)
        except ValueError:
            return {"text": stdout}
        return parsed if isinstance(parsed, dict) else {"value": parsed}


_PLACEHOLDER = re.compile(r"\{task\}|\{mcp_config\}|\{workspace\}")


def _decode_stream(data: bytes | str | None) -> str:
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data or ""


def _resolve_command(argv: Sequence[str]) -> list[str]:
    """Resolve a Windows `.cmd`/`.bat` launcher before spawning: an npm launcher is
    unwrapped to node, and any other is refused an argument cmd.exe would act on."""
    if not argv or sys.platform != "win32":
        return list(argv)
    return resolve_command(argv)


def _needs_package_path(argv: Sequence[str]) -> bool:
    """Whether the agent must be told where this package is: it runs a module of this
    repository, or this package is not installed and an agent importing it (or the MCP
    proxy it starts) would not find it otherwise. The verifier does not rely on this: it
    runs from a copy checked against the digests taken before the run (`sandbox`)."""
    return _runs_package_module(argv) or not _package_installed()


@functools.lru_cache(maxsize=1)
def _package_installed() -> bool:
    """Whether a fresh Python, started elsewhere and given no PYTHONPATH, imports this very
    package."""
    probe = "import haystack_assure, sys; sys.stdout.write(haystack_assure.__file__)"
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    try:
        with tempfile.TemporaryDirectory() as elsewhere:
            done = subprocess.run(
                [sys.executable, "-c", probe],
                cwd=elsewhere,
                env=environment,
                capture_output=True,
                text=True,
                timeout=60,
            )
    except (OSError, subprocess.SubprocessError):
        return False
    if done.returncode != 0 or not done.stdout.strip():
        return False
    return Path(done.stdout.strip()).resolve().parent == (_PACKAGE_ROOT / "haystack_assure")


def _runs_package_module(argv: Sequence[str]) -> bool:
    """Whether `argv` runs a module (`-m name`) that lives in this repository, so that the
    process needs the repository on its import path."""
    for flag, module in zip(argv, argv[1:], strict=False):
        if flag == "-m":
            top = module.split(".", 1)[0]
            return (_PACKAGE_ROOT / top).is_dir() or (_PACKAGE_ROOT / f"{top}.py").is_file()
    return False


def _kill_tree(proc: subprocess.Popen[Any]) -> None:
    """Terminate a timed-out process and all of its descendants."""
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _substitute(template: str, values: Mapping[str, str]) -> str:
    """Replace placeholders in one pass so task text containing `{mcp_config}` stays untouched."""
    return _PLACEHOLDER.sub(lambda match: values[match.group(0)], template)


def _python_path() -> str:
    """A PYTHONPATH that lets child processes import this package without installing it."""
    existing = os.environ.get("PYTHONPATH")
    return os.pathsep.join(filter(None, [str(_PACKAGE_ROOT), existing]))


def _usage(path: Path) -> dict[str, Any] | None:
    """The agent's record of its model calls, if it left a readable one."""
    try:
        usage = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return usage if isinstance(usage, dict) else None


def read_traces(trace_files: Iterable[Path]) -> tuple[Trace, int]:
    """Combine the per-server recordings of the proxy into one trace, in time order.
    Also returns how many lines could not be read as records. A stdio proxy writes its
    record where the agent can reach it, so what comes back is not taken on trust.

    A call is on record from the moment the proxy passed it on (a `pending` record). One
    whose outcome never followed, because the run was stopped with the call in flight,
    is in the trace as a call that got no answer.
    """
    records, unreadable = [], 0
    requested: dict[str, dict[str, Any]] = {}
    concluded: set[str] = set()
    for path in trace_files:
        if not path.exists():
            continue
        for line in lines(path.read_text(encoding="utf-8", errors="replace")):
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            if not (isinstance(record, dict) and isinstance(record.get("at"), (int, float))):
                unreadable += 1
                continue
            if "pending" in record:
                request = record.get("request")
                if (
                    isinstance(record.get("pending"), str)
                    and isinstance(request, dict)
                    and isinstance(request.get("tool"), str)
                    and isinstance(request.get("args"), dict)
                    and isinstance(request.get("faults", []), list)
                ):
                    requested.setdefault(record["pending"], record)
                else:
                    unreadable += 1
            elif "listing" in record:
                if isinstance(record.get("listing"), dict) and isinstance(
                    record.get("faults", []), list
                ):
                    records.append(record)
                else:
                    unreadable += 1
            elif "tool" in record:
                if (
                    isinstance(record.get("tool"), str)
                    and isinstance(record.get("args"), dict)
                    and isinstance(record.get("faults", []), list)
                    and isinstance(record.get("call", ""), str)
                ):
                    call = record.get("call")
                    if isinstance(call, str) and call:
                        if call in concluded:
                            continue  # one outcome per call; the first written stands
                        concluded.add(call)
                    records.append(record)
                else:
                    unreadable += 1
            else:
                unreadable += 1
    for call, record in requested.items():
        if call in concluded:
            continue
        request = record["request"]
        stamps = {
            key: record[key]
            for key in ("timestamp", "agent_id", "agent_role", "tenant_id")
            if key in record
        }
        records.append(
            {
                "at": record["at"],
                "tool": request["tool"],
                "args": request["args"],
                "error": AGENT_STOPPED,
                "faults": request.get("faults", []),
                **stamps,
            }
        )

    def asked_at(record: dict[str, Any]) -> float:
        # A call takes its place in the trace when it was made, not when it was answered.
        request = requested.get(record.get("call") or "")
        return request["at"] if request is not None else record["at"]

    records.sort(key=asked_at)
    listings = [
        {"tools": record["listing"], "faults": record.get("faults", [])}
        for record in records
        if "listing" in record
    ]
    trace = Trace.from_list([record for record in records if "tool" in record], listings)
    return trace, unreadable
