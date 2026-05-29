from __future__ import annotations
from pathlib import Path
from alisx.core.loader import load_dir
from alisx.core.state import HunterState
from alisx.analyzers.extractors import extract_objects
from alisx.analyzers.capabilities import capability_from_request
from alisx.engines.planner import MissionPlanner
from alisx.reporting.reports import Reporter

class AlisXPipeline:
    def __init__(self, input_dir="data/input", report_dir="data/reports"):
        self.input_dir=Path(input_dir); self.reporter=Reporter(report_dir)
        self.state=HunterState()

    def ingest(self) -> HunterState:
        for env in load_dir(self.input_dir):
            self.state.add_request(env)
            for obj in extract_objects(env):
                self.state.add_object(obj)
            self.state.add_endpoint(capability_from_request(env))
        self.reporter.write_state(self.state)
        return self.state

    def plan(self, min_score: int = 60):
        missions=[m for m in MissionPlanner(self.state).build() if m.priority >= min_score]
        self.reporter.write_plan(missions)
        self.reporter.write_findings([])
        return missions
