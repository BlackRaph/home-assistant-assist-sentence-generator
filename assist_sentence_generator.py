"""Privacy-first helpers for reviewing and exporting Home Assistant Assist sentences.

The module deliberately does not call Home Assistant or an LLM. Callers must
provide a reviewed, sanitized inventory and proposals explicitly.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import hashlib
from importlib.metadata import version
import itertools
import math
import os
from pathlib import Path
import re
import shutil
import tempfile
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Protocol

import yaml


class WorkflowError(ValueError):
    """Raised when a workflow safety invariant is not satisfied."""


SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|credential|private[_-]?key)",
    re.IGNORECASE,
)
SENSITIVE_VALUE_RE = re.compile(
    r"(?:Bearer\s+|sk-|gh[pousr]_|eyJ[\w-]+\.)[\w./+=-]+",
    re.IGNORECASE,
)
ENTITY_ID_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
LANGUAGE_RE = re.compile(r"^[a-z]{2,3}(?:-[A-Z][a-z]{2})?$")
INTENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class PrivacyReport:
    destination: str
    categories: tuple[str, ...]
    risks: tuple[str, ...]
    blocked_fields: tuple[str, ...]
    payload_digest: str
    reviewed: bool = False
    anonymized: bool = False

    @property
    def safe_to_transmit(self) -> bool:
        return self.reviewed and not self.blocked_fields


@dataclass
class PrivacyGate:
    """Require an explicit review before data can be sent to a model."""

    destination: str
    categories: tuple[str, ...] = ("entity names", "areas", "domains", "capabilities")
    _report: PrivacyReport | None = field(default=None, init=False)

    def inspect(self, payload: Any) -> PrivacyReport:
        blocked: list[str] = []

        def walk(value: Any, path: str) -> None:
            if isinstance(value, Mapping):
                for key, child in value.items():
                    child_path = f"{path}.{key}" if path else str(key)
                    if SENSITIVE_KEY_RE.search(str(key)):
                        blocked.append(child_path)
                    walk(child, child_path)
            elif isinstance(value, (list, tuple)):
                for index, child in enumerate(value):
                    walk(child, f"{path}[{index}]")
            elif isinstance(value, str) and SENSITIVE_VALUE_RE.search(value):
                blocked.append(path or "<value>")

        walk(payload, "")
        risks = (
            "Entity names and area names may identify people or a home.",
            "MCP results arrive in the model context before this gate can review them.",
            "Anonymization is reversible locally, not a guarantee against every leak.",
        )
        self._report = PrivacyReport(
            destination=self.destination,
            categories=self.categories,
            risks=risks,
            blocked_fields=tuple(sorted(set(blocked))),
            payload_digest=_payload_digest(payload),
        )
        return self._report

    def approve(self, *, reviewed: bool, anonymized: bool = False) -> PrivacyReport:
        if self._report is None:
            raise WorkflowError("inspect() must run before approval")
        if not reviewed:
            raise WorkflowError("Explicit privacy review is required")
        if self._report.blocked_fields:
            raise WorkflowError(
                "Secrets or sensitive fields must be removed before transmission: "
                + ", ".join(self._report.blocked_fields)
            )
        self._report = PrivacyReport(
            destination=self._report.destination,
            categories=self._report.categories,
            risks=self._report.risks,
            blocked_fields=(),
            payload_digest=self._report.payload_digest,
            reviewed=True,
            anonymized=anonymized,
        )
        return self._report

    def require_approved(self, payload: Any | None = None) -> PrivacyReport:
        if self._report is None or not self._report.safe_to_transmit:
            raise WorkflowError("Payload has not passed the explicit privacy review")
        if payload is not None and _payload_digest(payload) != self._report.payload_digest:
            raise WorkflowError("The reviewed payload differs from the payload being transmitted")
        return self._report


def _payload_digest(payload: Any) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def privacy_notice(report: PrivacyReport) -> str:
    """Render the information that must be shown before model transmission."""

    categories = ", ".join(report.categories) or "none"
    risks = "\n".join(f"- {risk}" for risk in report.risks)
    blocked = ", ".join(report.blocked_fields) or "none"
    return (
        f"Destination: {report.destination}\n"
        f"Categories: {categories}\n"
        f"Blocked fields: {blocked}\n"
        f"Risks:\n{risks}\n"
        "Transmission requires explicit user review."
    )


@dataclass(frozen=True)
class AnonymizedPayload:
    payload: Any
    correspondence: Mapping[str, str]


def anonymize(payload: Any) -> AnonymizedPayload:
    """Replace names and entity IDs while keeping a local reversible mapping."""

    correspondence: dict[str, str] = {}
    counters = {"entity": 0, "name": 0}

    def replacement(value: str) -> str:
        if ENTITY_ID_RE.match(value):
            kind = "entity"
        elif len(value) >= 2 and any(char.isalpha() for char in value):
            kind = "name"
        else:
            return value
        if value not in correspondence:
            counters[kind] += 1
            correspondence[value] = f"<{kind}_{counters[kind]}>"
        return correspondence[value]

    def walk(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {key: walk(child) for key, child in value.items()}
        if isinstance(value, list):
            return [walk(child) for child in value]
        if isinstance(value, tuple):
            return tuple(walk(child) for child in value)
        if isinstance(value, str):
            return replacement(value)
        return value

    return AnonymizedPayload(walk(payload), correspondence)


def restore(payload: Any, correspondence: Mapping[str, str]) -> Any:
    reverse = {masked: original for original, masked in correspondence.items()}

    def walk(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {key: walk(child) for key, child in value.items()}
        if isinstance(value, list):
            return [walk(child) for child in value]
        if isinstance(value, tuple):
            return tuple(walk(child) for child in value)
        if isinstance(value, str):
            for masked in sorted(reverse, key=len, reverse=True):
                value = value.replace(masked, reverse[masked])
        return value

    return walk(payload)


def select_inventory(
    inventory: Iterable[Mapping[str, Any]],
    *,
    areas: set[str] | None = None,
    domains: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Select the requested scope before any generation work occurs."""

    selected: list[dict[str, Any]] = []
    for item in inventory:
        item_area = item.get("area")
        item_domain = item.get("domain")
        if areas is not None and item_area not in areas:
            continue
        if domains is not None and item_domain not in domains:
            continue
        selected.append(dict(item))
    return selected


@dataclass(frozen=True)
class SentenceList:
    """A reviewed Home Assistant sentence list used by a slot."""

    name: str
    values: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if not INTENT_RE.fullmatch(self.name):
            raise WorkflowError(f"Invalid sentence list name: {self.name}")
        if not self.values:
            raise WorkflowError(f"Sentence list is empty: {self.name}")
        inputs = [value_in for value_in, _ in self.values]
        if any(not value_in or not value_out for value_in, value_out in self.values):
            raise WorkflowError(f"Sentence list contains an empty value: {self.name}")
        if len(inputs) != len(set(inputs)):
            raise WorkflowError(f"Sentence list contains duplicate inputs: {self.name}")


@dataclass(frozen=True)
class SentenceProposal:
    intent: str
    sentences: tuple[str, ...]
    source: str = "generated"
    sensitive: bool = False
    lists: tuple[SentenceList, ...] = ()
    slots: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.slots, Mapping):
            raise WorkflowError("Sentence slots must be a mapping")
        slots = dict(self.slots)
        if any(
            not isinstance(name, str) or not INTENT_RE.fullmatch(name)
            for name in slots
        ):
            raise WorkflowError("Sentence slot names must be valid identifiers")
        if any(not isinstance(value, str) or not value for value in slots.values()):
            raise WorkflowError("Sentence slot values must be non-empty strings")
        object.__setattr__(self, "slots", MappingProxyType(dict(sorted(slots.items()))))


@dataclass(frozen=True)
class SentenceCandidate:
    entity_id: str
    proposal: SentenceProposal


@dataclass(frozen=True)
class CandidateBatch:
    candidates: tuple[SentenceCandidate, ...]
    excluded: tuple[tuple[str, str], ...]


def generate_french_candidates(
    inventory: Iterable[Mapping[str, Any]],
    *,
    inventory_complete: bool,
    verified_intents: Iterable[str],
    area_names: Iterable[str] | None = None,
    floor_names: Iterable[str] | None = None,
) -> CandidateBatch:
    """Create review-only candidates, not a deployment-ready sentence set.

    The complete inventory must include verified Assist names for all entities,
    including unexposed entities, to make conservative collision checks possible.
    """

    if inventory_complete is not True:
        raise WorkflowError("A complete inventory is required for candidate collision checks")
    if area_names is None or floor_names is None:
        raise WorkflowError("Complete area and floor names are required for collision checks")
    try:
        from hassil.util import fold_case, remove_punctuation
    except ImportError as error:
        raise WorkflowError("Install the audit extra to normalize Assist names") from error
    if version("hassil") != "3.13.1":
        raise WorkflowError("Candidate name normalization requires Hassil 3.13.1")
    items = tuple(inventory)
    intents = set(verified_intents)
    entities: dict[str, Mapping[str, Any]] = {}
    name_owners: dict[str, set[str]] = {}

    def normalized(name: str) -> str:
        return " ".join(fold_case(remove_punctuation(name)).split())

    for kind, names in (("area", area_names), ("floor", floor_names)):
        for name in names:
            if not isinstance(name, str) or not normalized(name):
                raise WorkflowError(f"Invalid {kind} name")
            name_owners.setdefault(normalized(name), set()).add(kind)
    for item in items:
        entity_id, domain = item.get("entity_id"), item.get("domain")
        if (
            not isinstance(entity_id, str)
            or not ENTITY_ID_RE.fullmatch(entity_id)
            or not isinstance(domain, str)
            or entity_id.partition(".")[0] != domain
        ):
            raise WorkflowError("Inventory entity_id and domain must agree")
        if entity_id in entities:
            raise WorkflowError(f"Duplicate entity in inventory: {entity_id}")
        names = item.get("assist_names")
        if (
            item.get("assist_names_verified") is not True
            or not isinstance(names, (list, tuple))
            or any(not isinstance(name, str) or not normalized(name) for name in names)
        ):
            raise WorkflowError(f"Assist names are incomplete or unverified: {entity_id}")
        entities[entity_id] = item
        for name in names:
            name_owners.setdefault(normalized(name), set()).add(entity_id)

    candidates: list[SentenceCandidate] = []
    excluded: list[tuple[str, str]] = []

    def verified_capabilities(item: Mapping[str, Any]) -> set[str] | None:
        capabilities = item.get("capabilities")
        if (
            item.get("capabilities_verified") is not True
            or not isinstance(capabilities, (list, tuple))
            or any(not isinstance(capability, str) for capability in capabilities)
        ):
            return None
        return set(capabilities)

    for entity_id, item in sorted(entities.items()):
        domain = item["domain"]
        if domain == "switch":
            excluded.append((entity_id, "Switch domain is always treated as unsafe"))
            continue
        if domain == "scene":
            excluded.append((
                entity_id,
                "Scene effects are unverified and may include unsafe switch actions",
            ))
            continue
        if domain == "todo":
            excluded.append((
                entity_id,
                "To-do item values require a separate reviewed list inventory",
            ))
            continue
        if domain not in {
            "light", "sensor", "binary_sensor", "climate", "fan",
            "media_player", "vacuum",
        }:
            excluded.append((entity_id, f"No verified candidate rules for domain: {domain}"))
            continue
        if item.get("exposed") is not True:
            excluded.append((entity_id, "Assist exposure is false or unknown"))
            continue
        if item.get("sensitive") is not False:
            excluded.append((entity_id, "Sensitive effect is true or unknown"))
            continue
        names = item["assist_names"]
        if not names:
            excluded.append((entity_id, "No verified Assist name"))
            continue
        name = names[0]
        if (
            normalized(name) == "all"
            or len(name_owners[normalized(name)]) != 1
            or re.search(r"[\\()\[\]{}<>]", name)
        ):
            excluded.append((entity_id, "Ambiguous or unsupported Assist name"))
            continue

        specs: list[tuple[str, str, dict[str, str]]] = []
        if domain == "light":
            slots = {"name": name, "domain": domain}
            specs = [
                ("HassTurnOn", f"allume-moi {name}", slots),
                ("HassTurnOff", f"éteins-moi {name}", slots),
            ]
            capabilities = verified_capabilities(item)
            if capabilities is not None:
                if "brightness" in capabilities:
                    specs.append((
                        "HassLightSet",
                        f"hausse l'intensité lumineuse de {name} à {{brightness}} pour cent",
                        slots,
                    ))
                if "color" in capabilities:
                    specs.append((
                        "HassLightSet",
                        f"attribue la couleur {{color}} à {name}",
                        slots,
                    ))
        elif domain in {"sensor", "binary_sensor"}:
            specs = [(
                "HassGetState",
                (
                    f"donne-moi la mesure de {name}"
                    if domain == "sensor"
                    else f"donne-moi l'état du capteur {name}"
                ),
                {"name": name, "domain": domain},
            )]
        elif domain == "fan":
            slots = {"name": name, "domain": domain}
            specs = [
                ("HassTurnOn", f"fais tourner {name}", slots),
                ("HassTurnOff", f"mets {name} à l'arrêt", slots),
            ]
            capabilities = verified_capabilities(item)
            if capabilities is not None and "percentage" in capabilities:
                specs.append((
                    "HassFanSetSpeed",
                    f"fixe la vitesse de {name} à {{fan_speed:percentage}} pour cent",
                    slots,
                ))
        elif domain in {"climate", "media_player", "vacuum"}:
            capabilities = verified_capabilities(item)
            if capabilities is None:
                excluded.append((entity_id, "Capabilities are incomplete or unverified"))
                continue
            if domain == "climate" and "target_temperature" in capabilities:
                specs.append((
                    "HassClimateSetTemperature",
                    f"fixe la consigne de {name} à {{temperature}} degrés",
                    {"name": name},
                ))
            if domain == "media_player":
                if "pause" in capabilities:
                    specs.append((
                        "HassMediaPause",
                        f"suspends la diffusion sur {name}",
                        {"name": name, "domain": domain},
                    ))
                if "unpause" in capabilities:
                    specs.append((
                        "HassMediaUnpause",
                        f"relance la diffusion de {name}",
                        {"name": name, "domain": domain},
                    ))
                if "volume_mute" in capabilities:
                    specs.append((
                        "HassMediaPlayerMute",
                        f"coupe le son sur {name}",
                        {"name": name, "domain": domain},
                    ))
                    specs.append((
                        "HassMediaPlayerUnmute",
                        f"remets le son sur {name}",
                        {"name": name, "domain": domain},
                    ))
                if "volume_step" in capabilities:
                    specs.append((
                        "HassSetVolumeRelative",
                        f"hausse le son de {name}",
                        {"name": name, "volume_step": "up"},
                    ))
                if "next" in capabilities:
                    specs.append((
                        "HassMediaNext",
                        f"saute au titre suivant sur {name}",
                        {"name": name, "domain": domain},
                    ))
                if "previous" in capabilities:
                    specs.append((
                        "HassMediaPrevious",
                        f"retourne au titre précédent sur {name}",
                        {"name": name, "domain": domain},
                    ))
                if "volume_level" in capabilities:
                    specs.append((
                        "HassSetVolume",
                        f"ajuste le niveau sonore de {name} à {{volume:volume_level}} pour cent",
                        {"name": name, "domain": domain},
                    ))
            if domain == "vacuum":
                if "start" in capabilities:
                    specs.append((
                        "HassVacuumStart",
                        f"lance le nettoyage avec {name}",
                        {"name": name, "domain": domain},
                    ))
                if "return_to_base" in capabilities:
                    specs.append((
                        "HassVacuumReturnToBase",
                        f"ramène {name} à sa base",
                        {"name": name, "domain": domain},
                    ))
            if not specs:
                excluded.append((entity_id, "No verified supported capability"))
                continue
        for intent, sentence, slots in specs:
            if intent not in intents:
                excluded.append((entity_id, f"Intent is not verified: {intent}"))
                continue
            candidates.append(SentenceCandidate(
                entity_id, SentenceProposal(intent, (sentence,), source="candidate", slots=slots)
            ))
    return CandidateBatch(tuple(candidates), tuple(excluded))


@dataclass(frozen=True)
class GenerationRequest:
    """Reviewed, bounded input for an external LLM adapter."""

    language: str
    variant: str
    inventory: tuple[Mapping[str, Any], ...]
    existing: tuple[SentenceProposal, ...]
    native_intents: tuple[str, ...]
    sensitive_actions_allowed: bool = False


class ProposalGenerator(Protocol):
    """Host-provided LLM boundary; this module never selects a provider."""

    def __call__(self, request: GenerationRequest) -> Iterable[SentenceProposal]:
        ...


def build_generation_request(
    *,
    gate: PrivacyGate,
    language: str,
    variant: str,
    inventory: Iterable[Mapping[str, Any]],
    existing: Iterable[SentenceProposal] = (),
    native_intents: Iterable[str] = (),
    sensitive_actions_allowed: bool = False,
) -> GenerationRequest:
    """Build the only payload shape that an LLM adapter should transmit."""

    if not LANGUAGE_RE.fullmatch(language):
        raise WorkflowError(f"Unsupported Home Assistant language code: {language}")
    if not variant or len(variant) > 32:
        raise WorkflowError("A short configured language variant is required")
    selected_inventory_raw = tuple(dict(item) for item in inventory)
    if any(item.get("sensitive") for item in selected_inventory_raw):
        raise WorkflowError("Sensitive inventory items must be excluded before generation")
    selected_existing = tuple(existing)
    selected_native_intents = tuple(native_intents)
    gate.require_approved(
        {
            "language": language,
            "variant": variant,
            "inventory": selected_inventory_raw,
            "existing": [_proposal_payload(item) for item in selected_existing],
            "native_intents": selected_native_intents,
            "sensitive_actions_allowed": sensitive_actions_allowed,
        }
    )
    return GenerationRequest(
        language=language,
        variant=variant,
        inventory=tuple(_freeze(item) for item in selected_inventory_raw),
        existing=selected_existing,
        native_intents=selected_native_intents,
        sensitive_actions_allowed=sensitive_actions_allowed,
    )


def generate_proposals(
    request: GenerationRequest,
    generator: ProposalGenerator,
) -> tuple[SentenceProposal, ...]:
    """Run a host-supplied generator and enforce output safety invariants."""

    proposals = tuple(generator(request))
    for proposal in proposals:
        if not INTENT_RE.fullmatch(proposal.intent):
            raise WorkflowError(f"Generator returned invalid intent: {proposal.intent}")
        if proposal.sensitive and not request.sensitive_actions_allowed:
            raise WorkflowError(
                f"Generator returned a sensitive action without opt-in: {proposal.intent}"
            )
        if not proposal.sentences:
            raise WorkflowError(f"Generator returned an empty proposal: {proposal.intent}")
    return proposals


@dataclass(frozen=True)
class Revision:
    added: tuple[SentenceProposal, ...]
    kept: tuple[SentenceProposal, ...]
    changed: tuple[tuple[SentenceProposal, SentenceProposal], ...]
    removal_candidates: tuple[SentenceProposal, ...]
    conflicts: tuple[str, ...] = ()
    inventory_complete: bool = False


def compare_proposals(
    existing: Iterable[SentenceProposal],
    proposed: Iterable[SentenceProposal],
    *,
    inventory_complete: bool = False,
) -> Revision:
    old_groups = _group_proposals(existing)
    new_groups = _group_proposals(proposed)
    added: list[SentenceProposal] = []
    kept: list[SentenceProposal] = []
    changed: list[tuple[SentenceProposal, SentenceProposal]] = []
    removals: list[SentenceProposal] = []
    conflicts: list[str] = []
    for intent in sorted(set(old_groups) | set(new_groups)):
        old_items = old_groups.get(intent, [])
        new_items = new_groups.get(intent, [])
        old_signatures = [_proposal_signature(item) for item in old_items]
        new_signatures = [_proposal_signature(item) for item in new_items]
        if old_signatures == new_signatures:
            kept.extend(new_items)
            continue
        if not old_items:
            added.extend(new_items)
            continue
        if not new_items:
            if inventory_complete:
                removals.extend(old_items)
            else:
                kept.extend(old_items)
            continue
        for index in range(max(len(old_items), len(new_items))):
            old_item = old_items[index] if index < len(old_items) else None
            new_item = new_items[index] if index < len(new_items) else None
            if old_item is None:
                added.append(new_item)
            elif new_item is None:
                if inventory_complete:
                    removals.append(old_item)
                else:
                    kept.append(old_item)
            elif _proposal_signature(old_item) == _proposal_signature(new_item):
                kept.append(new_item)
            else:
                changed.append((old_item, new_item))
                if old_item.source == "manual":
                    conflicts.append(intent)
    return Revision(
        added=tuple(added),
        kept=tuple(kept),
        changed=tuple(changed),
        removal_candidates=tuple(removals),
        conflicts=tuple(sorted(set(conflicts))),
        inventory_complete=inventory_complete,
    )


def _group_proposals(
    proposals: Iterable[SentenceProposal],
) -> dict[str, list[SentenceProposal]]:
    grouped: dict[str, list[SentenceProposal]] = {}
    for proposal in proposals:
        grouped.setdefault(proposal.intent, []).append(proposal)
    return grouped


def _proposal_signature(proposal: SentenceProposal) -> tuple[Any, ...]:
    return (
        proposal.sentences,
        proposal.sensitive,
        tuple(proposal.slots.items()),
        tuple(
            (sentence_list.name, sentence_list.values)
            for sentence_list in proposal.lists
        ),
    )


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(child) for child in value)
    if isinstance(value, tuple):
        return tuple(_freeze(child) for child in value)
    return value


def approve_destructive_changes(revision: Revision, *, confirmed: bool) -> None:
    if (revision.removal_candidates or revision.changed) and not confirmed:
        raise WorkflowError("Removal or replacement requires explicit confirmation")
    if revision.conflicts:
        raise WorkflowError("Manual conflicts must be resolved before export")
    if not revision.inventory_complete and revision.removal_candidates:
        raise WorkflowError("Incomplete inventories cannot produce removals")


def render_revision(revision: Revision) -> str:
    """Render a review report; it never approves or applies changes."""

    lines = [
        "Revision report",
        f"inventory_complete: {str(revision.inventory_complete).lower()}",
        "added:",
    ]
    lines.extend(f"- {_render_proposal(item)}" for item in revision.added)
    lines.append("kept:")
    lines.extend(f"- {_render_proposal(item)}" for item in revision.kept)
    lines.append("changed:")
    for old, new in revision.changed:
        old_slots = f" slots={dict(old.slots)}" if old.slots else ""
        new_slots = f" slots={dict(new.slots)}" if new.slots else ""
        lines.append(
            f"- {old.intent}: {old.sentences}{old_slots} -> "
            f"{new.sentences}{new_slots}"
        )
    lines.append("removal_candidates:")
    lines.extend(f"- {_render_proposal(item)}" for item in revision.removal_candidates)
    lines.append("conflicts:")
    lines.extend(f"- {intent}" for intent in revision.conflicts)
    if revision.removal_candidates or revision.changed:
        lines.append("confirmation_required: true")
    else:
        lines.append("confirmation_required: false")
    return "\n".join(lines) + "\n"


def _render_proposal(proposal: SentenceProposal) -> str:
    slots = f" slots={dict(proposal.slots)}" if proposal.slots else ""
    return f"{proposal.intent}: {', '.join(proposal.sentences)}{slots}"


def export_sentences(
    output_dir: Path,
    language: str,
    proposals: Iterable[SentenceProposal],
    *,
    filename: str = "assist_sentence_generator.yaml",
    overwrite: bool = False,
    supported_languages: Iterable[str] = ("fr",),
) -> Path:
    """Write native custom_sentences YAML without overwriting existing files."""

    supported = set(supported_languages)
    if language not in supported or not LANGUAGE_RE.fullmatch(language):
        raise WorkflowError(
            f"Unsupported or unverified Home Assistant language code: {language}"
        )
    if Path(filename).name != filename or not filename.endswith((".yaml", ".yml")):
        raise WorkflowError("filename must be a YAML file name without path components")
    destination = output_dir / "custom_sentences" / language / filename
    if destination.exists() and not overwrite:
        raise WorkflowError(f"Refusing to overwrite existing export: {destination}")
    grouped: dict[str, dict[tuple[tuple[str, str], ...], list[str]]] = {}
    lists: dict[str, SentenceList] = {}
    for proposal in proposals:
        if not INTENT_RE.fullmatch(proposal.intent):
            raise WorkflowError(f"Invalid Home Assistant intent name: {proposal.intent}")
        if proposal.source == "candidate":
            raise WorkflowError("Review-only candidates cannot be exported directly")
        if proposal.sensitive:
            raise WorkflowError(f"Sensitive action excluded by default: {proposal.intent}")
        if proposal.intent in {"HassTurnOn", "HassTurnOff"}:
            domain = proposal.slots.get("domain")
            if not domain:
                raise WorkflowError(
                    "Turn-on/off actions require a fixed domain to prevent unsafe targeting"
                )
            if domain in {"switch", "scene"}:
                raise WorkflowError(
                    f"Actions for domain {domain!r} are unsafe and cannot be exported"
                )
        elif proposal.intent in {"HassLightSet", "HassFanSetSpeed"}:
            required_domain = "light" if proposal.intent == "HassLightSet" else "fan"
            if proposal.slots.get("domain") != required_domain:
                raise WorkflowError(
                    f"{proposal.intent} actions must be restricted to domain {required_domain!r}"
                )
        if not proposal.sentences:
            raise WorkflowError(f"Proposal has no sentences: {proposal.intent}")
        slot_key = tuple(proposal.slots.items())
        grouped.setdefault(proposal.intent, {}).setdefault(slot_key, []).extend(
            proposal.sentences
        )
        for sentence_list in proposal.lists:
            if not INTENT_RE.fullmatch(sentence_list.name):
                raise WorkflowError(f"Invalid sentence list name: {sentence_list.name}")
            if sentence_list.name in lists and lists[sentence_list.name] != sentence_list:
                raise WorkflowError(f"Conflicting sentence list: {sentence_list.name}")
            lists[sentence_list.name] = sentence_list
    lines = [f"language: {language}", "intents:"]
    for intent in sorted(grouped):
        lines.extend([f"  {intent}:", "    data:"])
        for slot_key in sorted(grouped[intent]):
            lines.append("      - sentences:")
            for sentence in grouped[intent][slot_key]:
                lines.append(f"          - {_yaml_string(sentence)}")
            if slot_key:
                lines.append("        slots:")
                for name, value in slot_key:
                    lines.append(f"          {name}: {_yaml_string(value)}")
    if lists:
        lines.append("lists:")
        for name in sorted(lists):
            lines.extend([f"  {name}:", "    values:"])
            for value_in, value_out in lists[name].values:
                lines.extend(
                    [
                        f"      - in: {_yaml_string(value_in)}",
                        f"        out: {_yaml_string(value_out)}",
                    ]
                )
    if not grouped:
        raise WorkflowError("Refusing to export an empty set of proposals")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=destination.parent,
            prefix=f".{destination.name}.", suffix=".tmp", delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write("\n".join(lines) + "\n")
        validate_export(temporary_path, language=language)
        if destination.exists():
            if not overwrite:
                raise WorkflowError(f"Refusing to overwrite existing export: {destination}")
            backup = destination.with_name(destination.name + ".bak")
            with destination.open("rb") as source, backup.open("xb") as target:
                shutil.copyfileobj(source, target)
            os.replace(temporary_path, destination)
        else:
            with temporary_path.open("rb") as source, destination.open("xb") as target:
                shutil.copyfileobj(source, target)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    return destination


class _UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        mapping: dict = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in mapping
            except TypeError as error:
                raise WorkflowError("YAML mapping keys must be hashable") from error
            if duplicate:
                raise WorkflowError(f"Duplicate YAML key: {key}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def validate_export(path: Path, *, language: str) -> None:
    """Parse YAML and check the structure used by custom sentence exports."""

    if not path.is_file():
        raise WorkflowError(f"Export file does not exist: {path}")
    try:
        content = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    except yaml.YAMLError as error:
        raise WorkflowError(f"Invalid YAML: {error}") from error
    if not isinstance(content, dict) or content.get("language") != language:
        raise WorkflowError("Export language is missing or incorrect")

    def validate_rules(container: Mapping[str, Any], location: str) -> None:
        rules = container.get("expansion_rules", {})
        if not isinstance(rules, dict) or any(
            not isinstance(key, str) or not key.strip()
            or not isinstance(value, str) or not value.strip()
            for key, value in rules.items()
        ):
            raise WorkflowError(f"Invalid expansion rules: {location}")

    validate_rules(content, "root")
    intents = content.get("intents")
    if not isinstance(intents, dict) or not intents:
        raise WorkflowError("Export contains no intents")
    for name, intent_data in intents.items():
        if not isinstance(name, str) or not INTENT_RE.fullmatch(name):
            raise WorkflowError(f"Invalid intent name: {name}")
        if not isinstance(intent_data, dict) or not isinstance(intent_data.get("data"), list) or not intent_data["data"]:
            raise WorkflowError(f"Intent has no data blocks: {name}")
        for block in intent_data["data"]:
            if not isinstance(block, dict):
                raise WorkflowError(f"Invalid data block: {name}")
            validate_rules(block, name)
            sentences = block.get("sentences")
            if not isinstance(sentences, list) or not sentences or any(
                not isinstance(sentence, str) or not sentence.strip()
                for sentence in sentences
            ):
                raise WorkflowError(f"Invalid sentences: {name}")
            if "slots" in block and not isinstance(block["slots"], dict):
                raise WorkflowError(f"Invalid slots: {name}")
            if "slots" in block and any(
                not isinstance(slot, str) or not INTENT_RE.fullmatch(slot)
                for slot in block["slots"]
            ):
                raise WorkflowError(f"Invalid slot name: {name}")
    lists = content.get("lists", {})
    if not isinstance(lists, dict):
        raise WorkflowError("Sentence lists must be a mapping")
    for name, value in lists.items():
        if not isinstance(value, dict):
            raise WorkflowError(f"Invalid sentence list: {name}")
        if "values" in value:
            values = value["values"]
            if not isinstance(values, list) or not values:
                raise WorkflowError(f"Empty sentence list: {name}")
            for entry in values:
                if isinstance(entry, dict) and (
                    not isinstance(entry.get("in"), str) or not entry["in"].strip()
                ):
                    raise WorkflowError(f"List mapping requires a nonempty in value: {name}")
                if not isinstance(entry, (str, dict)):
                    raise WorkflowError(f"Invalid sentence list entry: {name}")
        elif "range" in value:
            range_value = value["range"]
            if not isinstance(range_value, dict) or "from" not in range_value or "to" not in range_value:
                raise WorkflowError(f"Sentence range requires from and to: {name}")
        elif "range" not in value and value.get("wildcard") is not True:
            raise WorkflowError(f"Sentence list has no values, range, or wildcard: {name}")


@dataclass(frozen=True)
class AuditFinding:
    code: str
    intent: str
    sentence: str
    detail: str


_TARGET_SLOTS = frozenset({"name", "area", "floor"})
_PREFERENCE_SLOTS = frozenset({"preferred_area_id", "preferred_floor_id"})
_SERVICE_SLOTS = _TARGET_SLOTS | _PREFERENCE_SLOTS | {"domain"}
_MEDIA_SLOTS = _SERVICE_SLOTS | {"device_class"}
_HANDLER_SLOTS_2026_12_1: dict[str, tuple[frozenset[str], frozenset[str], bool]] = {
    "HassTurnOn": (_SERVICE_SLOTS | {"device_class"}, frozenset(), True),
    "HassTurnOff": (_SERVICE_SLOTS | {"device_class"}, frozenset(), True),
    "HassLightSet": (_SERVICE_SLOTS | {"brightness", "color", "temperature"}, frozenset(), True),
    "HassGetState": (_SERVICE_SLOTS | {"device_class", "state"}, frozenset(), True),
    "HassClimateGetTemperature": (_TARGET_SLOTS | _PREFERENCE_SLOTS, frozenset(), False),
    "HassClimateSetTemperature": (_TARGET_SLOTS | _PREFERENCE_SLOTS | {"temperature"}, frozenset({"temperature"}), False),
    "HassFanSetSpeed": (_SERVICE_SLOTS | {"percentage"}, frozenset({"percentage"}), True),
    "HassMediaPause": (_MEDIA_SLOTS, frozenset(), True),
    "HassMediaUnpause": (_MEDIA_SLOTS, frozenset(), True),
    "HassMediaNext": (_MEDIA_SLOTS, frozenset(), True),
    "HassMediaPrevious": (_MEDIA_SLOTS, frozenset(), True),
    "HassMediaPlayerMute": (_MEDIA_SLOTS | {"is_volume_muted"}, frozenset(), True),
    "HassMediaPlayerUnmute": (_MEDIA_SLOTS | {"is_volume_muted"}, frozenset(), True),
    "HassSetVolume": (_MEDIA_SLOTS | {"volume_level"}, frozenset({"volume_level"}), True),
    "HassSetVolumeRelative": (_TARGET_SLOTS | _PREFERENCE_SLOTS | {"volume_step"}, frozenset({"volume_step"}), False),
    "HassVacuumStart": (_SERVICE_SLOTS, frozenset(), True),
    "HassVacuumReturnToBase": (_SERVICE_SLOTS, frozenset(), True),
    "HassListAddItem": (frozenset({"name", "item"}), frozenset({"name", "item"}), False),
    "HassListCompleteItem": (frozenset({"name", "item"}), frozenset({"name", "item"}), False),
    "HassListRemoveItem": (frozenset({"name", "item"}), frozenset({"name", "item"}), False),
}


def _fixed_slot_valid(intent: str, slot: str, value: Any) -> bool:
    if slot in {"name", "area", "floor", "item"}:
        return isinstance(value, str) and bool(value.strip())
    if slot == "domain":
        values = value if isinstance(value, list) else [value]
        if not values or not all(isinstance(item, str) and item for item in values):
            return False
        if intent == "HassLightSet":
            required_domain = "light"
        elif intent == "HassFanSetSpeed":
            required_domain = "fan"
        elif intent in {"HassVacuumStart", "HassVacuumReturnToBase"}:
            required_domain = "vacuum"
        elif intent in {
            "HassMediaPause", "HassMediaUnpause", "HassMediaNext",
            "HassMediaPrevious", "HassMediaPlayerMute", "HassMediaPlayerUnmute",
            "HassSetVolume",
        }:
            required_domain = "media_player"
        else:
            required_domain = None
        return required_domain is None or all(item == required_domain for item in values)
    if slot == "volume_step" and value in ("up", "down"):
        return True
    numeric_slots = {"temperature", "brightness", "percentage", "volume_level", "volume_step"}
    if slot not in numeric_slots:
        return True
    if slot == "temperature" and intent == "HassLightSet":
        minimum, maximum = 1, None
    elif slot in {"brightness", "percentage", "volume_level"}:
        minimum, maximum = 0, 100
    elif slot == "volume_step":
        minimum, maximum = -100, 100
    else:
        minimum, maximum = None, None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(number):
        return False
    is_integer = slot != "temperature" or intent == "HassLightSet"
    if is_integer and (
        not number.is_integer()
        or (isinstance(value, str) and not re.fullmatch(r"[+-]?\d+", value.strip()))
    ):
        return False
    return (minimum is None or number >= minimum) and (maximum is None or number <= maximum)


def audit_french_grammar(path: Path) -> tuple[AuditFinding, ...]:
    """Audit templates against the installed French catalog without running actions.

    Catalog membership and grammar parsing do not prove an intent is loaded or
    that Home Assistant will select the intended target.
    """

    try:
        from hassil.expression import Group, ListReference, RuleReference
        from hassil.intents import Intents
        from hassil.parse_expression import parse_sentence
        from hassil.parser import ParseError
        from home_assistant_intents import get_intents
    except ImportError as error:
        raise WorkflowError("Install the audit extra to inspect Hassil grammar") from error

    validate_export(path, language="fr")
    document = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    native = get_intents("fr")
    if native is None:
        raise WorkflowError("The installed catalog does not contain French intents")
    known_lists = set(native.get("lists", {})) | set(document.get("lists", {}))
    known_lists.update(("name", "area", "floor"))
    rule_sources = {
        **native.get("expansion_rules", {}),
        **document.get("expansion_rules", {}),
    }
    native_sentences = {
        " ".join(sentence.casefold().split())
        for intent in native["intents"].values()
        for block in intent["data"]
        for sentence in block["sentences"]
    }
    findings: list[AuditFinding] = [
        AuditFinding(
            "runtime_unverified", "", "",
            "Offline parsing does not verify loaded handlers, exposure, targets or execution.",
        ),
        AuditFinding(
            "overlap_unverified", "", "",
            "Only identical templates are compared; semantic overlaps are not ruled out.",
        ),
    ]
    try:
        Intents.from_dict(document)
    except (ValueError, TypeError, KeyError, ParseError) as error:
        findings.append(AuditFinding(
            "invalid_hassil_structure", "", "",
            f"Hassil cannot load the custom sentence data: {error}",
        ))
    rules = {}
    for name, body in rule_sources.items():
        try:
            rules[name] = parse_sentence(body)
        except ParseError as error:
            findings.append(AuditFinding("syntax", "", f"<{name}>", str(error)))
    schema_available = version("home-assistant-intents") == "2026.12.1"
    if not schema_available:
        findings.append(AuditFinding(
            "schema_version_unverified", "", "",
            "Slot schemas are documented only for Core 2026.12.1.",
        ))
    seen: dict[str, str] = {}
    for intent, intent_data in document["intents"].items():
        if intent not in native["intents"]:
            findings.append(AuditFinding(
                "intent_unverified", intent, "",
                "Absent from the French native catalog; handler availability is unknown.",
            ))
        schema = _HANDLER_SLOTS_2026_12_1.get(intent) if schema_available else None
        if schema is None:
            findings.append(AuditFinding(
                "slots_unverified", intent, "",
                "No verified slot schema is available for this intent and version.",
            ))
        for block in intent_data["data"]:
            fixed_slots = block.get("slots", {})
            local_rule_sources = block.get("expansion_rules", {})
            local_lists = block.get("lists", {})
            if not isinstance(local_rule_sources, dict) or not isinstance(local_lists, dict):
                raise WorkflowError(f"Invalid local rules or lists: {intent}")
            block_rules = dict(rules)
            for name, body in local_rule_sources.items():
                try:
                    block_rules[name] = parse_sentence(body)
                except ParseError as error:
                    findings.append(AuditFinding("syntax", intent, f"<{name}>", str(error)))
                    block_rules.pop(name, None)
            for sentence in block["sentences"]:
                if intent in {"HassTurnOn", "HassTurnOff"}:
                    domain = fixed_slots.get("domain")
                    if domain is None:
                        findings.append(AuditFinding(
                            "action_domain_unverified", intent, sentence,
                            "The action has no fixed domain restriction.",
                        ))
                    if domain == "switch" or (
                        isinstance(domain, list) and "switch" in domain
                    ):
                        findings.append(AuditFinding(
                            "unsafe_switch_action", intent, sentence,
                            "Switch actions are prohibited by the project policy.",
                        ))
                    if domain == "scene" or (
                        isinstance(domain, list) and "scene" in domain
                    ):
                        findings.append(AuditFinding(
                            "unsafe_scene_action", intent, sentence,
                            "Scene effects are unverified and may include unsafe devices.",
                        ))
                    if fixed_slots.get("name") == "all":
                        findings.append(AuditFinding(
                            "group_scope_unverified", intent, sentence,
                            "The all-target scope requires explicit review.",
                        ))
                elif intent in {"HassLightSet", "HassFanSetSpeed"}:
                    required_domain = "light" if intent == "HassLightSet" else "fan"
                    if fixed_slots.get("domain") != required_domain:
                        findings.append(AuditFinding(
                            "action_domain_unverified", intent, sentence,
                            f"The action must be restricted to domain {required_domain!r}.",
                        ))
                normalized = " ".join(sentence.casefold().split())
                if normalized in seen:
                    findings.append(AuditFinding(
                        "duplicate", intent, sentence,
                        f"Same template also occurs in {seen[normalized]}.",
                    ))
                else:
                    seen[normalized] = intent
                if normalized in native_sentences:
                    findings.append(AuditFinding(
                        "native_duplicate", intent, sentence,
                        "Identical template exists in the installed French catalog.",
                    ))
                try:
                    parsed = parse_sentence(sentence)
                except ParseError as error:
                    findings.append(AuditFinding("syntax", intent, sentence, str(error)))
                    continue
                references = []
                visits = 0
                incomplete = False

                def collect(expression: Any, stack: frozenset[str]) -> None:
                    nonlocal visits, incomplete
                    if incomplete:
                        return
                    visits += 1
                    if visits > 10000 or len(stack) > 100:
                        incomplete = True
                        findings.append(AuditFinding(
                            "incomplete_audit", intent, sentence,
                            "Expansion rule analysis exceeded its safety limit.",
                        ))
                        return
                    if isinstance(expression, ListReference):
                        references.append(expression)
                    elif isinstance(expression, Group):
                        for item in expression.items:
                            collect(item, stack)
                    elif isinstance(expression, RuleReference):
                        name = expression.rule_name
                        if name not in block_rules:
                            findings.append(AuditFinding(
                                "unknown_rule", intent, sentence,
                                f"Expansion rule {name!r} is not defined.",
                            ))
                        elif name in stack:
                            findings.append(AuditFinding(
                                "cyclic_rule", intent, sentence,
                                f"Expansion rule {name!r} is recursive.",
                            ))
                        else:
                            collect(block_rules[name].expression, stack | {name})

                collect(parsed.expression, frozenset())
                if incomplete:
                    continue
                if (
                    intent in {"HassTurnOn", "HassTurnOff"}
                    and fixed_slots.get("name") == "all"
                    and not {"area", "floor"}.intersection(fixed_slots)
                    and not {"area", "floor"}.intersection(
                        reference.slot_name for reference in references
                    )
                ):
                    findings.append(AuditFinding(
                        "global_scope_unverified", intent, sentence,
                        "No area or floor limits this all-target action.",
                    ))
                for reference in references:
                    if reference.list_name not in known_lists and reference.list_name not in local_lists and not reference.is_inline_range:
                        findings.append(AuditFinding(
                            "unknown_list", intent, sentence,
                            f"List {reference.list_name!r} is not defined.",
                        ))
                if schema is not None:
                    allowed, required, needs_target = schema
                    slots = set(fixed_slots) | {reference.slot_name for reference in references}
                    for missing in sorted(required - slots):
                        findings.append(AuditFinding(
                            "missing_slot", intent, sentence,
                            f"The native handler requires {missing}.",
                        ))
                    if needs_target and not slots.intersection(_TARGET_SLOTS):
                        findings.append(AuditFinding(
                            "missing_target_slot", intent, sentence,
                            "The native handler requires a name, area or floor.",
                        ))
                    for unknown in sorted(slots - allowed):
                        findings.append(AuditFinding(
                            "unrecognized_slot", intent, sentence,
                            f"The handler does not use slot {unknown!r}.",
                        ))
                    for slot, value in fixed_slots.items():
                        if slot in allowed and not _fixed_slot_valid(intent, slot, value):
                            findings.append(AuditFinding(
                                "invalid_fixed_slot", intent, sentence,
                                f"The fixed value for {slot!r} is invalid.",
                            ))
    return tuple(findings)


@dataclass(frozen=True)
class RecognitionCase:
    sentence: str
    expected_intent: str
    expected_slots: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RecognitionTestResult:
    sentence: str
    expected_intent: str
    obtained: tuple[str, ...]
    result: str
    correction: str


def run_offline_recognition_tests(
    cases: Iterable[RecognitionCase],
    *,
    export_path: Path | None = None,
    candidates: Iterable[SentenceCandidate] = (),
    names: Iterable[str] = (),
    name_contexts: Iterable[tuple[str, str]] = (),
    areas: Iterable[str] = (),
    floors: Iterable[str] = (),
) -> tuple[RecognitionTestResult, ...]:
    """Compare native and optional custom grammar without executing actions."""

    try:
        from hassil.expression import TextChunk
        from hassil.intents import Intents, TextSlotList, TextSlotValue
        from hassil.recognize import recognize_all
        from hassil.util import merge_dict
        from home_assistant_intents import get_intents
    except ImportError as error:
        raise WorkflowError("Install the audit extra to test Hassil recognition") from error

    native = get_intents("fr")
    if native is None:
        raise WorkflowError("The installed catalog does not contain French intents")
    if export_path is not None:
        validate_export(export_path, language="fr")
        custom = yaml.load(export_path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
        for intent in custom["intents"].values():
            for block in intent["data"]:
                metadata = block.get("metadata", {})
                if not isinstance(metadata, dict):
                    raise WorkflowError("Custom sentence metadata must be a mapping")
                block["metadata"] = {**metadata, "_asg_audit_source": "custom"}
        merge_dict(native, custom)
    candidate_intents: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for candidate in candidates:
        proposal = candidate.proposal
        if proposal.source != "candidate" or proposal.lists:
            raise WorkflowError("Offline candidates must be review-only and use native lists")
        candidate_intents.setdefault(proposal.intent, {"data": []})["data"].append({
            "sentences": list(proposal.sentences),
            "slots": dict(proposal.slots),
            "metadata": {"_asg_audit_source": "candidate"},
        })
    if candidate_intents:
        merge_dict(native, {"intents": candidate_intents})
    intents = Intents.from_dict(native)
    slot_lists = {
        key: TextSlotList.from_strings(values, allow_template=False, name=key)
        for key, values in (("name", names), ("area", areas), ("floor", floors))
    }
    for name, domain in name_contexts:
        if not name.strip() or not re.fullmatch(r"[a-z0-9_]+", domain):
            raise WorkflowError("Name contexts require a nonempty name and valid domain")
        slot_lists["name"].values.append(
            TextSlotValue(TextChunk(name), name, context={"domain": domain})
        )
    results: list[RecognitionTestResult] = []
    for case in cases:
        if not case.sentence.strip() or not INTENT_RE.fullmatch(case.expected_intent):
            raise WorkflowError("A recognition test requires a sentence and valid expected intent")
        matches = list(itertools.islice(
            recognize_all(case.sentence, intents, slot_lists=slot_lists, language="fr"),
            101,
        ))
        matched: dict[str, tuple[str, dict[str, Any], set[str]]] = {}
        for match in matches[:100]:
            slots = {key: value.value for key, value in match.entities.items()}
            description = f"{match.intent.name} {json.dumps(slots, ensure_ascii=False, sort_keys=True)}"
            source = (match.intent_metadata or {}).get("_asg_audit_source", "native")
            if description not in matched:
                matched[description] = (match.intent.name, slots, set())
            matched[description][2].add(source)
        obtained = tuple(sorted(
            f"{description} [{', '.join(sorted(values[2]))}]"
            for description, values in matched.items()
        ))
        if len(matches) > 100:
            result, correction = "incomplete", "Too many matches; narrow the grammar and retest."
        elif not matched:
            result, correction = "unmatched", "Inspect native and custom grammar and supplied names."
        elif len(matched) > 1:
            result, correction = "ambiguous", "Review competing intents and slots with Home Assistant debug."
        else:
            intent, slots, sources = next(iter(matched.values()))
            if intent != case.expected_intent:
                result, correction = "wrong_intent", "Review the intent and competing templates."
            elif any(slots.get(key) != value for key, value in case.expected_slots.items()):
                result, correction = "wrong_slots", "Review the captured and fixed slots."
            elif "native" in sources and ({"custom", "candidate"} & sources):
                result, correction = "duplicate_native", "Review the native match before adding this sentence."
            else:
                result, correction = "matched_offline", "Verify live recognition and target separately."
        results.append(RecognitionTestResult(
            case.sentence, case.expected_intent, obtained, result, correction
        ))
    return tuple(results)


def candidate_test_cases(candidates: Iterable[SentenceCandidate]) -> tuple[RecognitionCase, ...]:
    """Create illustrative tests for the supported review-only candidates."""

    cases: list[RecognitionCase] = []
    for candidate in candidates:
        proposal = candidate.proposal
        if proposal.source != "candidate" or proposal.lists:
            raise WorkflowError("Test generation requires review-only candidates")
        for template in proposal.sentences:
            expected_slots: dict[str, Any] = dict(proposal.slots)
            sentence = template
            if "{temperature}" in sentence:
                sentence = sentence.replace("{temperature}", "20")
                expected_slots["temperature"] = 20
            if "{brightness}" in sentence:
                sentence = sentence.replace("{brightness}", "50")
                expected_slots["brightness"] = 50
            if "{color}" in sentence:
                sentence = sentence.replace("{color}", "rouge")
                expected_slots["color"] = "red"
            for slot in ("fan_speed:percentage", "volume:volume_level"):
                placeholder = "{" + slot + "}"
                if placeholder in sentence:
                    sentence = sentence.replace(placeholder, "50")
                    expected_slots[slot.partition(":")[2]] = 50
            if re.search(r"[{}\[\]<>|()]", sentence):
                raise WorkflowError(f"No concrete test value for candidate template: {template}")
            cases.append(RecognitionCase(sentence, proposal.intent, expected_slots))
    return tuple(cases)


def render_recognition_report(results: Iterable[RecognitionTestResult]) -> str:
    """Render a review table; offline matches are not live Assist successes."""

    def cell(text: str) -> str:
        return text.replace("|", r"\|").replace("\n", " ")

    lines = [
        "| Phrase | Expected intent | Obtained | Result | Proposed correction |",
        "| --- | --- | --- | --- | --- |",
    ]
    for result in results:
        values = (
            result.sentence, result.expected_intent, "; ".join(result.obtained) or "-",
            result.result, result.correction,
        )
        lines.append("| " + " | ".join(cell(value) for value in values) + " |")
    return "\n".join(lines) + "\n"


def save_correspondence(path: Path, correspondence: Mapping[str, str]) -> None:
    """Save reversible mappings only to a caller-selected private location."""

    if path.suffix.lower() != ".json":
        raise WorkflowError("Correspondence tables must use a JSON file")
    if not correspondence:
        raise WorkflowError("Refusing to save an empty correspondence table")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(dict(correspondence), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _yaml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _proposal_payload(proposal: SentenceProposal) -> dict[str, Any]:
    return {
        "intent": proposal.intent,
        "sentences": proposal.sentences,
        "source": proposal.source,
        "sensitive": proposal.sensitive,
        "slots": dict(proposal.slots),
        "lists": [
            {"name": sentence_list.name, "values": sentence_list.values}
            for sentence_list in proposal.lists
        ],
    }


def installation_instructions(language: str, filename: str) -> str:
    return f"""# Installation

1. Make a targeted backup of `config/custom_sentences/{language}/{filename}` (or confirm it does not exist).
2. Copy the generated file to `config/custom_sentences/{language}/{filename}` using Samba or File editor.
3. Run `homeassistant.check_config`; do not reload if validation fails.
4. Reload Conversation (`conversation.reload`) and test text recognition in Assist.
5. Restore the targeted backup if validation or recognition fails.

This export does not install `intent_script` entries and never executes device actions.
"""


def diagnose_recognition(
    *,
    transcript: str | None,
    recognized_intent: str | None,
    spoken_text: str | None = None,
    expected_intent: str | None = None,
    target_matches: bool | None = None,
    action_succeeded: bool | None = None,
) -> str:
    if not transcript:
        return "transcription_failure: no transcript was provided; investigate the speech pipeline."
    if spoken_text is not None:
        def normalize(text: str) -> list[str]:
            return re.findall(r"\w+", text.casefold())

        if normalize(spoken_text) != normalize(transcript):
            return "transcription_failure: transcript differs from the reported speech; investigate STT."
    if not recognized_intent:
        return "recognition_failure: text exists but Assist did not match an intent; transcription fidelity may be unknown."
    if expected_intent is not None and recognized_intent != expected_intent:
        return "recognition_failure: Assist matched a different intent."
    if target_matches is False:
        return "targeting_failure: Assist selected an unexpected target."
    if action_succeeded is False:
        return "execution_failure: the recognized action failed."
    if action_succeeded is True:
        return "executed: action reported success; verify the target independently."
    return "recognized: Assist returned an intent; action execution was not tested."


def recognize_text(
    transcript: str,
    proposals: Iterable[SentenceProposal],
) -> str | None:
    """Match synthetic text without executing an intent or device action."""

    normalized = " ".join(transcript.casefold().split())
    if not normalized:
        return None
    matches = {
        proposal.intent
        for proposal in proposals
        if any(" ".join(sentence.casefold().split()) == normalized for sentence in proposal.sentences)
    }
    if len(matches) != 1:
        return None
    return next(iter(matches))


def coverage_report(
    verified_native: Iterable[str],
    proposed: Iterable[str],
    unverifiable: Iterable[str],
) -> dict[str, tuple[str, ...]]:
    return {
        "verified_native": tuple(verified_native),
        "newly_proposed": tuple(proposed),
        "not_verified": tuple(unverifiable),
    }


def validate_intent_script(targets: Iterable[Mapping[str, Any]]) -> None:
    """Reject custom actions whose target authorization/effect is unknown."""

    for target in targets:
        if target.get("authorized") is not True:
            raise WorkflowError(
                f"intent_script target is not explicitly authorized: {target.get('entity_id', '<unknown>')}"
            )
        if target.get("effect") in {"lock", "unlock", "arm", "disarm", "alarm"}:
            raise WorkflowError("Sensitive intent_script actions require a separate explicit opt-in")


def trace_record(
    proposal: SentenceProposal,
    *,
    inventory_reference: str,
    manually_modified: bool = False,
) -> dict[str, Any]:
    return {
        "intent": proposal.intent,
        "sentences": list(proposal.sentences),
        "source": proposal.source,
        "inventory_reference": inventory_reference,
        "manually_modified": manually_modified,
    }


def main(argv: list[str] | None = None) -> int:
    """Run offline grammar audits or recognition tests without device actions."""

    parser = argparse.ArgumentParser(description="Offline Home Assistant sentence review")
    commands = parser.add_subparsers(dest="command", required=True)
    audit_parser = commands.add_parser("audit", help="Audit a French custom sentence file")
    audit_parser.add_argument("file", type=Path)
    test_parser = commands.add_parser("test", help="Run offline recognition cases from JSON")
    test_parser.add_argument("cases", type=Path)
    test_parser.add_argument("--export", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            findings = audit_french_grammar(args.file)
            for finding in findings:
                context = " / ".join(part for part in (finding.intent, finding.sentence) if part)
                print(f"[{finding.code}] {context}: {finding.detail}")
            errors = {
                "syntax", "invalid_hassil_structure", "unknown_rule", "cyclic_rule",
                "unknown_list", "missing_slot", "missing_target_slot",
                "unrecognized_slot", "invalid_fixed_slot", "incomplete_audit",
                "action_domain_unverified", "unsafe_switch_action", "native_duplicate",
                "unsafe_scene_action",
            }
            if any(finding.code in errors for finding in findings):
                return 1
            return 3 if findings else 0

        payload = json.loads(args.cases.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("cases"), list):
            raise WorkflowError("Test JSON must contain a cases list")
        cases = []
        for item in payload["cases"]:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("sentence"), str)
                or not isinstance(item.get("expected_intent"), str)
                or not isinstance(item.get("expected_slots", {}), dict)
            ):
                raise WorkflowError("Each test needs a sentence, expected_intent and optional expected_slots mapping")
            cases.append(RecognitionCase(
                item["sentence"], item["expected_intent"], item.get("expected_slots", {})
            ))
        if not cases:
            raise WorkflowError("At least one recognition test is required")
        lists: dict[str, list[str]] = {}
        for key in ("names", "areas", "floors"):
            values = payload.get(key, [])
            if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                raise WorkflowError(f"{key} must be a list of strings")
            lists[key] = values
        contexts = payload.get("name_contexts", [])
        if not isinstance(contexts, list) or any(
            not isinstance(item, list) or len(item) != 2
            or any(not isinstance(value, str) for value in item)
            for item in contexts
        ):
            raise WorkflowError("name_contexts must contain [name, domain] pairs")
        results = run_offline_recognition_tests(
            cases, export_path=args.export, names=lists["names"],
            name_contexts=[(item[0], item[1]) for item in contexts],
            areas=lists["areas"], floors=lists["floors"],
        )
        print("Offline results only: live recognition, targets and execution are not verified.")
        print(render_recognition_report(results), end="")
        return int(any(result.result != "matched_offline" for result in results))
    except (WorkflowError, OSError, UnicodeError, json.JSONDecodeError) as error:
        parser.exit(2, f"Error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
