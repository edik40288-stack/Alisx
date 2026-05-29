from __future__ import annotations
from pathlib import Path
from alisx.core.pipeline import AlisXPipeline
from alisx.nexus.core import NexusEngine
from alisx.nexus.reporter import NexusReporter

class NexusPipeline:
    def __init__(self, input_dir="data/input", report_dir="data/reports"):
        self.input_dir = Path(input_dir)
        self.report_dir = Path(report_dir)
        self.base = AlisXPipeline(self.input_dir, self.report_dir)
        self.nexus: NexusEngine | None = None

    def run(self, min_priority: int = 60) -> NexusEngine:
        state = self.base.ingest()
        self.nexus = NexusEngine(state).build()
        NexusReporter(self.report_dir).write(self.nexus)
        # Also emit compatible mission plan for existing adapters.
        missions = self.nexus.missions(min_priority)
        self.base.reporter.write_plan(missions)
        self.base.reporter.write_findings([])
        return self.nexus
