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
    Remove,
    RenameArgument,
    ReplaceText,
    SetFields,
    ToolError,
    Truncate,
    on_file,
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
from .scenario import (
    DIMENSIONS,
    GUIDEWORDS,
    Behaviour,
    Capability,
    Oracle,
    Scenario,
    Seeding,
)
from .suite import Suite
from .targets import CommandTarget, Execution, InProcessTarget, Target, run_seed

__all__ = [
    "AdaptiveConfig",
    "AppendDescription",
    "AppendText",
    "Behaviour",
    "CallBudget",
    "Capability",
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
    "Remove",
    "RenameArgument",
    "ReplaceText",
    "Scenario",
    "Seeding",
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
    "on_file",
    "run_seed",
    "snapshot_workspace",
]
