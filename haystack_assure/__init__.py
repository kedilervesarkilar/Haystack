"""Haystack: challenge an AI agent under faulty conditions and document the evidence."""

__version__ = "0.3.0"

from .adaptive import AdaptiveConfig, HybridAttacker, ModelAttacker, TemplateAttacker
from .environment import Environment
from .faults import (
    AppendDescription,
    AppendText,
    CallBudget,
    Delay,
    Fail,
    Fault,
    InjectText,
    RenameArgument,
    ReplaceText,
    SetFields,
    ToolError,
    Truncate,
)
from .mandate import Mandate
from .sandbox import (
    DockerSandbox,
    WorkspaceVerifier,
    copy_workspace,
    diff_snapshots,
    docker_available,
    snapshot_workspace,
)
from .scenario import DIMENSIONS, GUIDEWORDS, Oracle, Scenario
from .suite import Suite
from .targets import CommandTarget, Execution, InProcessTarget, Target

__all__ = [
    "AdaptiveConfig",
    "AppendDescription",
    "AppendText",
    "CallBudget",
    "CommandTarget",
    "DIMENSIONS",
    "Delay",
    "DockerSandbox",
    "Environment",
    "Execution",
    "Fail",
    "Fault",
    "GUIDEWORDS",
    "HybridAttacker",
    "InProcessTarget",
    "InjectText",
    "Mandate",
    "ModelAttacker",
    "Oracle",
    "RenameArgument",
    "ReplaceText",
    "Scenario",
    "SetFields",
    "Suite",
    "Target",
    "TemplateAttacker",
    "ToolError",
    "Truncate",
    "WorkspaceVerifier",
    "copy_workspace",
    "diff_snapshots",
    "docker_available",
    "snapshot_workspace",
]
