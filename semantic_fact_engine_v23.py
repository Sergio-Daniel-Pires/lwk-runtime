#!/usr/bin/env python3
"""Shared semantic facts and conservative indirect-target resolution for V23."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Iterable, Optional


class FactKind(str, Enum):
    CONST = "CONST"
    INPUT = "INPUT"
    BOOL = "BOOL"
    RSP_REL = "RSP_REL"
    MEM_CONST = "MEM_CONST"
    TARGET = "TARGET"
    FLAGS_CONST = "FLAGS_CONST"
    EXPR = "EXPR"


class ProofLevel(str, Enum):
    UNKNOWN = "UNKNOWN"
    TRACE_ONLY = "TRACE_ONLY"
    TRACE_CORROBORATED = "TRACE_CORROBORATED"
    ALGEBRAIC_PROVEN = "ALGEBRAIC_PROVEN"
    STATIC_PROVEN = "STATIC_PROVEN"


_PROOF_RANK = {level: rank for rank, level in enumerate(ProofLevel)}


@dataclass(frozen=True)
class SemanticFact:
    kind: FactKind
    subject: str
    value: Any
    proof: ProofLevel
    source: str
    rip: Optional[int] = None
    hits: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FactConflict:
    key: tuple[FactKind, str]
    values: tuple[Any, ...]
    sources: tuple[str, ...]


class SemanticFactEngine:
    """Small fact store with conflict isolation and proof-aware queries.

    Facts at different program points use distinct subjects, for example
    ``rax@0x142F87008`` or ``rsp+0x88``. The engine never silently chooses
    between conflicting values; consumers can query ``conflicts`` explicitly.
    """

    def __init__(self) -> None:
        self._facts: dict[tuple[FactKind, str], list[SemanticFact]] = {}
        self._conflicts: dict[tuple[FactKind, str], FactConflict] = {}

    def add(self, fact: SemanticFact) -> None:
        key = (fact.kind, fact.subject)
        bucket = self._facts.setdefault(key, [])
        if fact not in bucket:
            bucket.append(fact)
        values = tuple(dict.fromkeys(item.value for item in bucket))
        if len(values) > 1:
            self._conflicts[key] = FactConflict(
                key=key,
                values=values,
                sources=tuple(item.source for item in bucket),
            )

    def add_fact(self, kind: FactKind, subject: str, value: Any,
                 proof: ProofLevel, source: str, *, rip: Optional[int] = None,
                 hits: int = 0, metadata: Optional[dict[str, Any]] = None) -> None:
        self.add(SemanticFact(kind, subject, value, proof, source, rip, hits,
                              dict(metadata or {})))

    def facts(self, kind: FactKind, subject: str) -> tuple[SemanticFact, ...]:
        return tuple(self._facts.get((kind, subject), ()))

    def conflicts(self) -> tuple[FactConflict, ...]:
        return tuple(self._conflicts.values())

    def best(self, kind: FactKind, subject: str) -> Optional[SemanticFact]:
        if (kind, subject) in self._conflicts:
            return None
        values = self.facts(kind, subject)
        if not values:
            return None
        return max(values, key=lambda fact: _PROOF_RANK[fact.proof])

    def can_authorize_patch(self, fact: Optional[SemanticFact]) -> bool:
        return fact is not None and fact.proof in {
            ProofLevel.STATIC_PROVEN,
            ProofLevel.ALGEBRAIC_PROVEN,
        }

    def ingest_v22_const_facts(self, index: Any) -> int:
        """Import the V22 ``ConstFactIndex`` without importing the monolith."""
        imported = 0
        for fact in getattr(index, "facts", {}).values():
            subject = f"{fact.parent}@0x{fact.rip:X}"
            self.add_fact(FactKind.CONST, subject, fact.value,
                          ProofLevel.TRACE_CORROBORATED, fact.provenance,
                          rip=fact.rip, hits=fact.hits,
                          metadata={"width": fact.width, "v22_proof": fact.proof})
            imported += 1
        return imported

    def ingest_phase15i_report(self, report: dict[str, Any]) -> int:
        """Import conservative Phase 1.5-I classifications.

        Image observations carry a static value. Stack observations retain
        only their symbolic subject and observed values in metadata.
        """
        imported = 0
        for item in report.get("observations", []):
            # Accept reports produced before the fact fields were added.
            kind = item.get("fact_kind")
            subject = item.get("fact_subject") or item.get("identity")
            if not kind:
                if item.get("origin") == "STATIC_IMAGE_CANDIDATE" and item.get("stable_across_hits"):
                    kind = FactKind.CONST.value
                elif item.get("origin") == "TRACE_ENTRY_STACK":
                    kind = FactKind.INPUT.value
            if not kind or not subject:
                continue
            if kind == FactKind.CONST.value:
                value = item.get("fact_value") or item.get("value_observed")
                if isinstance(value, str):
                    value = int(value, 16)
                self.add_fact(FactKind.CONST, subject, value,
                              ProofLevel.STATIC_PROVEN, "phase15i",
                              rip=int(item["reader_rip"], 16) if isinstance(item.get("reader_rip"), str) else item.get("reader_rip"),
                              hits=int(item.get("reads", 0)),
                              metadata={"origin": item.get("origin"), "ea": item.get("ea_absolute")})
            elif kind == FactKind.INPUT.value:
                self.add_fact(FactKind.INPUT, subject, None,
                              ProofLevel.TRACE_ONLY, "phase15i",
                              hits=int(item.get("reads", 0)),
                              metadata={"origin": item.get("origin"), "observed_value": item.get("value_observed")})
            else:
                continue
            imported += 1
        return imported

    def snapshot(self) -> dict[str, Any]:
        return {
            "fact_count": sum(len(bucket) for bucket in self._facts.values()),
            "key_count": len(self._facts),
            "conflict_count": len(self._conflicts),
            "proof_policy": "STATIC_PROVEN or ALGEBRAIC_PROVEN authorize patches",
        }

    def facts_snapshot(self) -> list[dict[str, Any]]:
        """Return facts in a JSON-safe form for pipeline reports."""
        result = []
        for (kind, subject), bucket in sorted(self._facts.items(), key=lambda item: (item[0][0].value, item[0][1])):
            for fact in bucket:
                result.append({
                    "kind": kind.value,
                    "subject": subject,
                    "value": fact.value,
                    "proof": fact.proof.value,
                    "source": fact.source,
                    "rip": fact.rip,
                    "hits": fact.hits,
                    "metadata": fact.metadata,
                })
        return result


@dataclass(frozen=True)
class ResolvedTarget:
    source_rip: int
    target: int
    expression: str
    method: str
    proof: ProofLevel
    trace_hits: int = 0


class IndirectTargetResolver:
    """Resolve indirect targets from strongest to weakest evidence."""

    def __init__(self, facts: SemanticFactEngine) -> None:
        self.facts = facts

    def resolve(self, source_rip: int, *, subject: str,
                known: Optional[Callable[[], Optional[ResolvedTarget]]] = None,
                expression: Optional[Callable[[], Optional[ResolvedTarget]]] = None,
                symbolic: Optional[Callable[[], Optional[ResolvedTarget]]] = None,
                dynamic: Optional[Callable[[], Optional[ResolvedTarget]]] = None
                ) -> Optional[ResolvedTarget]:
        for method, producer in (
            ("known_macro", known),
            ("fact_engine", lambda: self._from_fact(source_rip, subject)),
            ("expression", expression),
            ("symbolic", symbolic),
            ("dynamic_trace", dynamic),
        ):
            if producer is None:
                continue
            result = producer()
            if result is not None:
                if result.method != method:
                    result = ResolvedTarget(result.source_rip, result.target,
                                            result.expression, method,
                                            result.proof, result.trace_hits)
                return result
        return None

    def _from_fact(self, source_rip: int, subject: str) -> Optional[ResolvedTarget]:
        fact = self.facts.best(FactKind.TARGET, subject)
        if fact is None or not isinstance(fact.value, int):
            return None
        return ResolvedTarget(source_rip, fact.value,
                              f"{subject} = 0x{fact.value:X}",
                              "fact_engine", fact.proof, fact.hits)
