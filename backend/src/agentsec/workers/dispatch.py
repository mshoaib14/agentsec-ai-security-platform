"""How the API hands work to workers. Tests swap in an in-process dispatcher."""

import uuid
from typing import Protocol


class Dispatcher(Protocol):
    def assessment(self, organization_id: uuid.UUID, assessment_id: uuid.UUID) -> None: ...

    def report(self, organization_id: uuid.UUID, report_id: uuid.UUID) -> None: ...


class CeleryDispatcher:
    def assessment(self, organization_id: uuid.UUID, assessment_id: uuid.UUID) -> None:
        from agentsec.workers.tasks import run_assessment

        run_assessment.delay(str(organization_id), str(assessment_id))

    def report(self, organization_id: uuid.UUID, report_id: uuid.UUID) -> None:
        from agentsec.workers.tasks import generate_report

        generate_report.delay(str(organization_id), str(report_id))
