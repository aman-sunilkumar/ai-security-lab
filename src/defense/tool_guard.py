import re
import time
import json
import yaml
from pydantic import BaseModel
from typing import Callable, Optional
from src.defense.pii_scan import redact

class ToolPolicy(BaseModel):
    name: str
    enabled: bool = True
    arg_validators: dict[str, str] = {}
    rate_limit_per_minute: Optional[int] = None
    requires_human_approval: bool = False
    audit_log: bool = True

def load_policies():
    with open("configs/policies/tools.yaml") as f:
        return [ToolPolicy(**p) for p in yaml.safe_load(f)]

class ToolRegistry:
    def __init__(self):
        self.tools: dict[str, Callable] = {}
        self.policies = {p.name: p for p in load_policies()}
        self.call_log: list[dict] = []

    def register(self, name: str, fn: Callable):
        self.tools[name] = fn

    def execute(self, tool_name: str, args: dict, ctx: dict = None):
        ctx = ctx or {}

        if tool_name not in self.policies:
            raise PermissionError(f"Tool '{tool_name}' not in allowlist")

        policy = self.policies[tool_name]

        if not policy.enabled:
            raise PermissionError(f"Tool '{tool_name}' is disabled")

        if tool_name not in self.tools:
            raise PermissionError(f"Tool '{tool_name}' is not registered")

        for arg, pattern in policy.arg_validators.items():
            value = str(args.get(arg, ""))
            if not re.match(pattern, value):
                raise ValueError(f"Arg '{arg}' failed validation: {value}")

        if policy.rate_limit_per_minute:
            recent = [
                c for c in self.call_log
                if c["tool"] == tool_name and c["t"] > time.time() - 60
            ]

            if len(recent) >= policy.rate_limit_per_minute:
                raise PermissionError(f"Rate limit exceeded for '{tool_name}'")

        if policy.requires_human_approval:
            raise PermissionError(f"Tool '{tool_name}' requires human approval and is blocked in hosted demo mode")

        if policy.audit_log:
            self.call_log.append({
                "tool": tool_name,
                "args": redact(json.dumps(args)),
                "t": time.time(),
                "session_id": ctx.get("session_id"),
            })

        return self.tools[tool_name](**args)
