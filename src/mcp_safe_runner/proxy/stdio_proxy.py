from __future__ import annotations

import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from mcp_safe_runner.audit.logger import AuditLogger
from mcp_safe_runner.policy.engine import PolicyEngine
from mcp_safe_runner.policy.model import load_policy
from mcp_safe_runner.proxy.jsonrpc import dumps, error_response, loads, tool_error_response


def _id_key(value: Any) -> str:
    return repr(value)


class StdioProxy:
    def __init__(self, server: str, command: list[str], policy_path: Path | None = None) -> None:
        self.server = server
        self.command = command
        self.policy = load_policy(policy_path)
        self.engine = PolicyEngine(self.policy)
        privacy = self.policy.privacy
        self.audit = AuditLogger(
            enabled=bool(privacy.get("audit_log", True)),
            redact=bool(privacy.get("redact_secrets", True)),
        )
        self.pending_methods: dict[str, str] = {}
        self.lock = threading.Lock()

    def _write_client(self, message: dict[str, Any]) -> None:
        sys.stdout.write(dumps(message) + "\n")
        sys.stdout.flush()

    def _write_server(self, process: subprocess.Popen[str], message: dict[str, Any]) -> None:
        if process.stdin is None:
            return
        process.stdin.write(dumps(message) + "\n")
        process.stdin.flush()

    def _server_stdout_loop(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None
        for line in process.stdout:
            message = loads(line)
            if message is None:
                sys.stdout.write(line)
                sys.stdout.flush()
                continue

            request_id = message.get("id")
            method: str | None = None
            if request_id is not None:
                with self.lock:
                    method = self.pending_methods.pop(_id_key(request_id), None)

            if method == "tools/list" and "result" in message:
                result = message.get("result") or {}
                tools = result.get("tools") if isinstance(result, dict) else None
                if isinstance(tools, list):
                    typed_tools = [tool for tool in tools if isinstance(tool, dict)]
                    decision = self.engine.check_tools_list(self.server, typed_tools)
                    if decision.blocked:
                        self.audit.event(
                            "tools_list_blocked",
                            server=self.server,
                            reasons=decision.reasons,
                        )
                        blocked = error_response(
                            request_id,
                            "Blocked by MCP Safe Runner: MCP tool metadata requires review",
                            {"server": self.server, "reasons": decision.reasons},
                        )
                        self._write_client(blocked)
                        continue
                    if decision.warned:
                        self.audit.event(
                            "tools_list_warned",
                            server=self.server,
                            reasons=decision.reasons,
                        )

            self._write_client(message)

    def _server_stderr_loop(self, process: subprocess.Popen[str]) -> None:
        assert process.stderr is not None
        for line in process.stderr:
            sys.stderr.write(line)
            sys.stderr.flush()

    def run(self) -> int:
        if not self.command:
            raise ValueError("missing command after --")
        child_env = self.engine.child_env(self.server)
        process = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=child_env,
        )
        self.audit.event("server_started", server=self.server, command=self.command)

        stdout_thread = threading.Thread(
            target=self._server_stdout_loop, args=(process,), daemon=True
        )
        stderr_thread = threading.Thread(
            target=self._server_stderr_loop, args=(process,), daemon=True
        )
        stdout_thread.start()
        stderr_thread.start()

        try:
            for line in sys.stdin:
                message = loads(line)
                if message is None:
                    if process.stdin:
                        process.stdin.write(line)
                        process.stdin.flush()
                    continue

                method = message.get("method")
                request_id = message.get("id")
                if method == "tools/call" and request_id is not None:
                    params = message.get("params") or {}
                    if isinstance(params, dict):
                        tool_name = str(params.get("name", ""))
                        arguments = params.get("arguments") or {}
                        decision = self.engine.check_tool_call(self.server, tool_name, arguments)
                        if decision.blocked:
                            text = "Blocked by MCP Safe Runner: " + "; ".join(decision.reasons)
                            self.audit.event(
                                "tool_call_blocked",
                                server=self.server,
                                tool=tool_name,
                                arguments=arguments,
                                reasons=decision.reasons,
                            )
                            self._write_client(tool_error_response(request_id, text))
                            continue
                        if decision.warned:
                            self.audit.event(
                                "tool_call_warned",
                                server=self.server,
                                tool=tool_name,
                                arguments=arguments,
                                reasons=decision.reasons,
                            )

                if request_id is not None and isinstance(method, str):
                    with self.lock:
                        self.pending_methods[_id_key(request_id)] = method
                self._write_server(process, message)
        finally:
            if process.stdin:
                process.stdin.close()
            return_code = process.wait()
            self.audit.event("server_exited", server=self.server, return_code=return_code)
        return return_code
