"""Method policy: one documented default of the stackArmor method, as a record a value can cite (`req-stackarmor-vdr-policy`)."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import NO_EVENT_TIME
from tap_grid.models import BaseModel

_NAME: dict[str, Any] = {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-z][a-z0-9]*(_[a-z0-9]+)*$"}


class MethodPolicy(BaseModel):
    """One default the method applies when an input is missing, stated as a record of its own.

    When the method writer (`stackarmor_eval`) writes a value that rests on a default (an unclassified program is High on
    C, I and A; a missing CVSS vector is High; an unstated agency flag is 1; an unobserved KEV or EPSS is likely
    exploitable), the evaluation cites this record through `CITES_METHOD_INPUT`, so the default is backed like any other
    input and never needs an invented one (`req-fedramp-20x-vdr-method-6`). The records are seeded once; the provider
    owns the wording.

    Spec: specs/spec-stackarmor-vdr-v0.md (req-stackarmor-vdr-policy).
    """

    ENTITY_TYPE: ClassVar[str] = "stackarmor_vdr__method_policy"
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("name",)
    # A statement of the method's rule; no source states when it happened or began.
    EVENT_TIME = NO_EVENT_TIME
    ENTITY_NAME: ClassVar[str] = "StackArmor Method Policy"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "A documented default of the stackArmor VDR method (for example, an unclassified asset is High on "
        "confidentiality, integrity and availability), which an evaluation cites when its value rests on that default."
    )
    ENTITY_ICON: ClassVar[str] = "method-policy"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"fedramp.rule": "vdr"}

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "fedramp_20x_vdr__vdr_evaluation"}],
            "edges": [{"type": "CITES_METHOD_INPUT__fedramp_20x_vdr"}],
        },
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "name": _NAME,
        "factor": {"type": "string", "enum": ["likely_exploitable", "internet_reachable", "pain"]},
        "statement": {"type": "string", "minLength": 1},
        "documented_in": {"type": "string", "minLength": 1},
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = ["name", "factor", "statement", "documented_in"]

    name = models.CharField(
        max_length=64, blank=True, default="", help_text="Lower-case with underscores. The identity."
    )
    factor = models.CharField(
        max_length=32,
        blank=True,
        default="",
        help_text="The VDR evaluation factor a value resting on this default backs: likely_exploitable or pain.",
    )
    statement = models.TextField(blank=True, default="", help_text="The default, as the method states it.")
    documented_in = models.TextField(
        blank=True, default="", help_text="Where the default is documented: the spec requirement and the memo section."
    )

    class Meta(BaseModel.Meta):
        db_table = "stackarmor_vdr__method_policy"

    def get_name(self) -> str:
        return self.name or ""

    def __str__(self) -> str:
        return self.get_name()
