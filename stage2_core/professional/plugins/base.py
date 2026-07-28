from __future__ import annotations
from typing import Protocol
from stage2_core.models import Endpoint, RequestSpec, ResponseRecord
from stage2_core.config import Stage2Config
from stage2_core.professional.models import ActorProfile, ObjectRef, ProfessionalCheck

class Plugin(Protocol):
    name: str
    def generate(self, config: Stage2Config, endpoint: Endpoint, baseline: RequestSpec, actors: list[ActorProfile], corpus: list[ObjectRef], baselines: dict[str, ResponseRecord]) -> list[ProfessionalCheck]: ...
