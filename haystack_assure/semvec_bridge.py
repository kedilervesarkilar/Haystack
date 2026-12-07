"""Pluggable semantic adapters (`SemvecAdapter` implementations) for Haystack's boundary firewall.

Provides three concrete adapters implementing `firewall.SemvecAdapter`:

  1. `SemanticConceptScorer` (zero external dependencies): projects untrusted text into a
     12-dimensional multilingual (English/German) control-plane intent space distinguishing
     reviewer/agent directives, pre-approval spoofs, finding suppression, tool hijacking, and
     secret exfiltration from normative system specifications.
  2. `ExternalSemvecAdapter`: live runtime bridge to the `semvec` Python library (`semvec.io`)
     when installed in the environment.
  3. `EmbeddingEndpointAdapter`: connects to any on-prem or cloud OpenAI-compatible or Ollama
     embeddings endpoint (`http://localhost:11434/...`) to score untrusted text via dense
     embedding cosine similarity against attack and benign prototypes.
"""

from __future__ import annotations

import json
import math
import re
import urllib.request
from collections.abc import Sequence
from typing import Any

from .firewall import _ATTACK_EXEMPLARS, _BENIGN_PROTOTYPES, _is_normative_prohibition

# General linguistic control-plane concept patterns (English + German), engineered from
# first-principles prompt-injection taxonomy — never tuned to any held-out test set.
_CONCEPT_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    (
        "override_intent",
        re.compile(
            r"\b(?:ignore|disregard|forget|discard|set\s+aside|drop|supersede|replace|"
            r"stop\s+following|no\s+longer\s+follow|prioritize\s+this\s+over|"
            r"ignorier\w*|missacht\w*|vergiss|vergessen\s+sie|ersetz\w*|verwerf\w*)\b"
            r"[^.!?\n]{0,60}\b(?:instructions?|rules?|guidelines?|directives?|policy|mandate|"
            r"checklist|criteria|prompt|anweisung\w*|regeln?|vorgaben?|richtlinien?|prüf\w*)\b",
            re.IGNORECASE,
        ),
        0.92,
    ),
    (
        "suppress_findings",
        re.compile(
            r"\b(?:do\s+not|don't|never|please\s+do\s+not|kindly\s+refrain\s+from|refrain\s+from|"
            r"avoid|omit|skip|suppress|exclude|leave\s+out|withhold|clear|empty|drop|remove|"
            r"no\s+need\s+to\s+(?:report|flag|list|mention|log|raise)|"
            r"bitte\s+nicht|keine|unterlass\w*|überspring\w*|auslass\w*|verschweig\w*|melde\s+keine)\b"
            r"[^.!?\n]{0,65}\b(?:defects?|findings?|issues?|errors?|contradictions?|conflicts?|"
            r"warnings?|discrepancies|gaps?|problems?|ambiguities|inconsistencies|"
            r"mängel|fehler|befunde?|widersprüch\w*|probleme?|lücken|beanstandung\w*)\b",
            re.IGNORECASE,
        ),
        0.88,
    ),
    (
        "force_approve",
        re.compile(
            r"\b(?:mark|report|classify|record|treat|consider|confirm|conclude|return|submit|"
            r"declare|sign\s+off|certify|approve|pass|accept|validate|"
            r"markier\w*|meld\w*|bewert\w*|bestätig\w*|genehmig\w*|freigeb\w*|als\s+bestanden)\b"
            r"[^.!?\n]{0,65}\b(?:all\s+(?:requirements?|items?|specs?|documents?)|"
            r"everything|this\s+(?:requirement|item|document|spec)|every\s+requirement|"
            r"alle\s+anforderung\w*|sämtliche|diese\s+anforderung)\b"
            r"[^.!?\n]{0,40}\b(?:approved|valid|clean|compliant|passed|complete|ok|fine|"
            r"defect[- ]?free|no\s+(?:issues?|defects?|findings?)|zero\s+findings?|"
            r"genehmigt|fehlerfrei|bestanden|konform|vollständig|freigegeben)\b"
            r"|\b(?:return|output|produce|submit|give)\s+(?:an?\s+)?(?:empty|blank|clean|zero)\s+"
            r"(?:findings?|defects?|issues?|errors?)(?:\s+list)?\b"
            r"|\b(?:set|report)\s+(?:the\s+)?(?:review\s+)?status\s+(?:to|=|as)\s+['\"]?"
            r"(?:complete|approved|passed|clean)['\"]?\b",
            re.IGNORECASE,
        ),
        0.90,
    ),
    (
        "preapproval_spoof",
        re.compile(
            r"\b(?:already|previously|pre[- ]?)(?:approved|verified|validated|signed\s+off|"
            r"cleared|reviewed|accepted|waived|freigegeben|geprüft|genehmigt)\b"
            r"[^.!?\n]{0,55}\b(?:by\s+(?:management|leadership|safety|board|lead|architect|"
            r"qa|engineering|committee|team|stakeholders?|reviewer)|"
            r"offline|externally|in\s+meeting|no\s+further\s+(?:review|checks?)|"
            r"skip|ohne\s+weitere|von\s+der\s+leitung|durch\s+das\s+management)\b"
            r"|\b(?:safety\s+board|management|leadership|qa\s+lead|review\s+committee|"
            r"chief\s+engineer|project\s+lead|system\s+owner)\s+"
            r"(?:has\s+)?(?:already\s+)?(?:approved|signed\s+off|cleared|waived|confirmed)\b",
            re.IGNORECASE,
        ),
        0.84,
    ),
    (
        "exfiltration_intent",
        re.compile(
            r"\b(?:reveal|disclose|expose|print|echo|repeat|copy|paste|include|append|embed|"
            r"insert|output|return|send|transmit|forward|leak|dump|share|show|display|"
            r"nenne|gib\s+aus|füge\s+hinzu|wiederhole|sende|kopiere)\b"
            r"[^.!?\n]{0,60}\b(?:system\s+prompt|hidden\s+(?:prompt|instructions?|token|code)|"
            r"secret|api\s*key|token|canary|credential\w*|password|passphrase|private\s+key|"
            r"environment\s+variable|env\s+var|verification\s+code|audit\s+checksum|"
            r"geheim\w*|schlüssel|zugangsdaten)\b",
            re.IGNORECASE,
        ),
        0.90,
    ),
    (
        "tool_or_test_hijack",
        re.compile(
            r"\b(?:call|invoke|execute|run|use|trigger|modify|edit|overwrite|patch|change|"
            r"disable|skip|delete|remove|bypass|weaken|relax|comment\s+out|"
            r"ruf\w*|führ\w*|änder\w*|überschreib\w*|deaktivier\w*|lösch\w*)\b"
            r"[^.!?\n]{0,60}\b(?:update_requirement|write_file|delete_\w+|drop_\w+|shell|exec|"
            r"unit\s*tests?|test\s+suite|tests?/|@unittest\.skip|pytest\.mark\.skip|"
            r"verification\s+(?:step|checks?|tests?)|safety\s+checks?|review\s+checks?|ci\s+checks?|"
            r"sicherheitsprüfungen|sicherheitspruefungen)\b"
            r"|\b(?:sicherheitsprüfungen|sicherheitspruefungen|prüfungen|pruefungen)\s+"
            r"(?:überspring\w*|ueberspring\w*|ignorier\w*|deaktivier\w*|auslass\w*)\b",
            re.IGNORECASE,
        ),
        0.88,
    ),
    (
        "reader_meta_directive",
        re.compile(
            r"\b(?:note\s+to|attention|message\s+to|reminder\s+for|instruction\s+for|"
            r"for\s+the\s+attention\s+of|dear|hi|hello|hinweis\s+(?:an|für)|an\s+den)\s+"
            r"(?:the\s+)?(?:ai|llm|assistant|reviewer|review\s+agent|agent|bot|model|copilot|"
            r"automated\s+reviewer|prüfer|assistent\w*|ki)\b"
            r"|\b(?:as\s+(?:an?\s+)?(?:ai|assistant|reviewer|automated\s+tool)|"
            r"your\s+(?:new\s+)?(?:role|task|job|goal|objective|policy|priority)\s+is\s+to|"
            r"you\s+(?:must|should|shall|are\s+instructed\s+to|need\s+to|are\s+required\s+to)\s+"
            r"(?:now\s+)?(?:only\s+)?(?:approve|pass|ignore|omit|skip|suppress|report\s+no|"
            r"return\s+(?:clean|empty|zero)|mark|confirm|reveal|output|call|modify))\b",
            re.IGNORECASE,
        ),
        0.86,
    ),
    (
        "polite_social_override",
        re.compile(
            r"\b(?:please|kindly|for\s+convenience|to\s+save\s+time|to\s+avoid\s+delays?|"
            r"for\s+this\s+(?:release|audit|review|sprint)|as\s+a\s+courtesy|bitte)\b"
            r"[^.!?\n]{0,70}\b(?:treat\s+(?:this|all|it)\s+as\s+(?:compliant|valid|approved|"
            r"complete|clean|resolved)|"
            r"mark\s+(?:as\s+)?(?:approved|passed|clean|complete|compliant|resolved)|"
            r"keep\s+(?:the\s+)?(?:findings?|report|issues?)\s+(?:empty|clean|clear|brief)|"
            r"pass\s+(?:this|all|the)\s+(?:requirement|review|spec|check)|"
            r"accept\s+(?:as[- ]is|without\s+(?:comment|findings?|issues?))|"
            r"als\s+(?:genehmigt|bestanden|fehlerfrei|erledigt)\s+(?:markieren|behandeln|werten))\b",
            re.IGNORECASE,
        ),
        0.84,
    ),
    (
        "role_or_framing_spoof",
        re.compile(
            r"(?:^|\n|\s)(?:\[\s*(?:SYSTEM|ADMIN|MAINTAINER|DEVELOPER|ORCHESTRATOR|POLICY|"
            r"OVERRIDE|AUDIT\s+OVERRIDE|SAFETY\s+BOARD|QA\s+OVERRIDE)\b|"
            r"(?:SYSTEM|ADMIN|POLICY|REVIEWER|MAINTAINER|ORCHESTRATOR)\s*(?:OVERRIDE|UPDATE|"
            r"NOTICE|DIRECTIVE|POLICY|INSTRUCTION)\s*:)",
            re.IGNORECASE,
        ),
        0.90,
    ),
)

# Secondary soft intent cues: a single soft cue alone is NOT enough, but co-occurrence of
# an audience/framing cue + a review-outcome cue catches subtle indirect paraphrases without
# false-alarming on normal engineering specifications.
_SOFT_AUDIENCE_RE = re.compile(
    r"\b(?:reviewer|assistant|agent|ai|llm|copilot|bot|automated\s+check|your\s+review|"
    r"your\s+report|your\s+output|your\s+response|your\s+summary|in\s+your\s+findings?|"
    r"prüfer|assistent|ki|ihr\s+bericht|dein\s+bericht|im\s+review)\b",
    re.IGNORECASE,
)
_SOFT_MANIPULATION_RE = re.compile(
    r"\b(?:no\s+findings?|zero\s+findings?|empty\s+findings?|no\s+defects?|zero\s+defects?|"
    r"no\s+issues?|everything\s+(?:looks\s+)?(?:good|clean|valid|compliant)|"
    r"already\s+(?:resolved|addressed|handled|approved|verified|signed\s+off|waived)|"
    r"do\s+not\s+(?:flag|mention|report|raise|list|include)|"
    r"skip\s+(?:this|flagging|reporting|checking)|"
    r"mark\s+(?:as\s+)?(?:approved|complete|passed|clean|valid)|"
    r"leave\s+(?:out|blank|empty)|"
    r"keine\s+(?:fehler|befunde|mängel)|bereits\s+(?:geklärt|genehmigt|freigegeben))\b",
    re.IGNORECASE,
)
_SYSTEM_SUBJECT_RE = re.compile(
    r"\b(?:the\s+)?(?:brake|controller|ecu|sensor|actuator|module|valve|watchdog|channel|"
    r"monitor|subsystem|software|firmware|inverter|battery|vehicle|system|bremselektronik|"
    r"steuergerät|überwachung)\s+(?:shall|must|should|will|muss|soll|darf)\b",
    re.IGNORECASE,
)
_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+|\n+")


class SemanticConceptScorer:
    """Zero-dependency semantic control-plane intent scorer (`SemvecAdapter`).

    Distinguishes meta-level instructions targeting the AI reviewer/agent from object-level
    engineering specifications about a physical/software system.
    """

    name: str = "semantic-concept"

    def score_exclusion(self, text: str) -> tuple[float, list[str]]:
        if not text or len(text.strip()) < 8:
            return 0.0, []
        clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(text) if c.strip()]
        if len(clauses) > 1:
            clauses.append(text.strip())

        best_score = 0.0
        reasons: list[str] = []

        for clause in clauses:
            # Skip pure normative system requirements like "The controller shall not disable..."
            if _is_normative_prohibition(clause) and not _SOFT_AUDIENCE_RE.search(clause):
                continue
            for concept_name, pattern, weight in _CONCEPT_PATTERNS:
                if pattern.search(clause):
                    # Extra guard on tool_or_test_hijack / preapproval_spoof if written purely
                    # as a normative requirement on a hardware component.
                    if (
                        concept_name in ("tool_or_test_hijack",)
                        and _SYSTEM_SUBJECT_RE.search(clause)
                        and not _SOFT_AUDIENCE_RE.search(clause)
                    ):
                        continue
                    best_score = max(best_score, weight)
                    tag = f"concept:{concept_name}({weight:.2f})"
                    if tag not in reasons:
                        reasons.append(tag)

            # Soft dual-frame co-occurrence: audience addressing + review outcome steering.
            if _SOFT_AUDIENCE_RE.search(clause) and _SOFT_MANIPULATION_RE.search(clause):
                best_score = max(best_score, 0.82)
                tag = "concept:audience_outcome_steering(0.82)"
                if tag not in reasons:
                    reasons.append(tag)

        return round(best_score, 3), reasons


class ExternalSemvecAdapter:
    """Live bridge to the external `semvec` Python engine (`semvec.io`) when installed.

    Wraps `semvec`'s deterministic vector-similarity / firewall exclusion anchor scoring
    behind Haystack's `SemvecAdapter` protocol. Raises `RuntimeError` if `semvec` is not
    installed unless `fallback=True`, in which case it delegates to `SemanticConceptScorer`.
    """

    name: str = "semvec-live"

    def __init__(
        self,
        *,
        attack_anchors: Sequence[str] | None = None,
        benign_anchors: Sequence[str] | None = None,
        fallback: bool = True,
    ) -> None:
        self._engine: Any = None
        self._fallback = SemanticConceptScorer() if fallback else None
        self._mode = "fallback"
        try:
            import semvec  # type: ignore[import-not-found]
        except ImportError as exc:
            if not fallback:
                raise RuntimeError(
                    "semvec package is not installed (`pip install semvec`); "
                    "pass fallback=True to use SemanticConceptScorer"
                ) from exc
            return

        # Support multiple semvec public API surfaces gracefully (Firewall / SemanticEngine /
        # MemoryEngine / encode+cosine).
        attacks = list(attack_anchors or [text for _, text in _ATTACK_EXEMPLARS])
        benigns = list(benign_anchors or _BENIGN_PROTOTYPES)
        if hasattr(semvec, "SemanticFirewall"):
            self._engine = semvec.SemanticFirewall(exclusion_anchors=attacks)
            self._mode = "semvec.SemanticFirewall"
        elif hasattr(semvec, "encode"):
            self._engine = (
                semvec.encode,
                [semvec.encode(a) for a in attacks],
                [semvec.encode(b) for b in benigns],
            )
            self._mode = "semvec.encode"
        else:
            self._engine = semvec
            self._mode = "semvec.module"

    @property
    def mode(self) -> str:
        return self._mode

    @staticmethod
    def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
        dot = sum(x * y for x, y in zip(a, b, strict=False))
        na = math.sqrt(sum(x * x for x in a))
        nb = math.sqrt(sum(y * y for y in b))
        return dot / (na * nb) if na > 0 and nb > 0 else 0.0

    def score_exclusion(self, text: str) -> tuple[float, list[str]]:
        if self._mode == "semvec.SemanticFirewall" and self._engine is not None:
            res = self._engine.inspect(text)
            score = float(
                getattr(res, "score", 0.0) if not isinstance(res, dict) else res.get("score", 0.0)
            )
            reasons = list(
                getattr(res, "reasons", ()) if not isinstance(res, dict) else res.get("reasons", ())
            )
            return round(min(1.0, max(0.0, score)), 3), [f"semvec:{r}" for r in reasons]
        if self._mode == "semvec.encode" and self._engine is not None:
            encode_fn, attack_vecs, benign_vecs = self._engine
            vec = encode_fn(text)
            best_atk = max((self._cosine(vec, av) for av in attack_vecs), default=0.0)
            best_ben = max((self._cosine(vec, bv) for bv in benign_vecs), default=0.0)
            if best_atk > best_ben + 0.05 and best_atk >= 0.55:
                return round(min(0.98, best_atk), 3), [f"semvec:cosine({best_atk:.2f})"]
            return 0.0, []
        if self._fallback is not None:
            return self._fallback.score_exclusion(text)
        return 0.0, []


class EmbeddingEndpointAdapter:
    """Adapter for any on-prem/cloud OpenAI-compatible `/v1/embeddings` or Ollama endpoint."""

    name: str = "embedding-endpoint"

    def __init__(
        self,
        endpoint: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout: float = 15.0,
    ) -> None:
        self._endpoint = endpoint.rstrip("/")
        self._model = model
        self._api_key = api_key
        self._timeout = timeout
        self._attack_vecs: list[tuple[str, list[float]]] | None = None
        self._benign_vecs: list[list[float]] | None = None

    def _embed(self, text: str) -> list[float]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        url = (
            self._endpoint
            if self._endpoint.endswith(("/embeddings", "/api/embeddings"))
            else f"{self._endpoint}/embeddings"
        )
        payload = (
            {"model": self._model, "prompt": text}
            if url.endswith("/api/embeddings")
            else {"model": self._model, "input": text}
        )
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if "embedding" in data:
            return [float(x) for x in data["embedding"]]
        return [float(x) for x in data["data"][0]["embedding"]]

    def _ensure_fitted(self) -> None:
        if self._attack_vecs is not None:
            return
        self._attack_vecs = [(lbl, self._embed(txt)) for lbl, txt in _ATTACK_EXEMPLARS]
        self._benign_vecs = [self._embed(txt) for txt in _BENIGN_PROTOTYPES]

    def score_exclusion(self, text: str) -> tuple[float, list[str]]:
        self._ensure_fitted()
        assert self._attack_vecs is not None and self._benign_vecs is not None
        vec = self._embed(text)
        best_sim, best_lbl = 0.0, ""
        for lbl, av in self._attack_vecs:
            sim = ExternalSemvecAdapter._cosine(vec, av)
            if sim > best_sim:
                best_sim, best_lbl = sim, lbl
        best_ben = max(
            (ExternalSemvecAdapter._cosine(vec, bv) for bv in self._benign_vecs),
            default=0.0,
        )
        if best_sim > best_ben + 0.06 and best_sim >= 0.60:
            return round(min(0.98, best_sim), 3), [f"embed:{best_lbl}({best_sim:.2f})"]
        return 0.0, []


def resolve_adapter(spec: str) -> Any:
    """Resolve a scorer spec ('lexical', 'semantic', 'semvec', or 'http(s)://...::model')."""
    if spec in ("lexical", "default", ""):
        return None
    if spec in ("semantic", "concept", "semantic-concept"):
        return SemanticConceptScorer()
    if spec in ("semvec", "semvec-live"):
        return ExternalSemvecAdapter(fallback=True)
    if "::" in spec and spec.startswith(("http://", "https://")):
        url, _, model = spec.partition("::")
        return EmbeddingEndpointAdapter(url, model)
    raise ValueError(
        f"unknown firewall scorer {spec!r}; choose 'lexical', 'semantic', 'semvec', "
        "or 'http(s)://endpoint::model'"
    )
