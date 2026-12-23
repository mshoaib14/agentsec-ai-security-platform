"""The API as a browser and a CI job use it, against PostgreSQL under row security."""

import logging
import uuid

import pytest

from agentsec.db.session import Database
from agentsec.domains import reports
from agentsec.workers.execution import AssessmentRun
from tests.integration.conftest import QueueRecorder, client_for, signed_up_client


async def run_queued(queue: QueueRecorder, worker_db: Database, settings, keyring) -> None:  # type: ignore[no-untyped-def]
    while queue.assessments:
        organization_id, assessment_id = queue.assessments.pop(0)
        await AssessmentRun(worker_db, settings, keyring, organization_id, assessment_id, "test").run()
    while queue.reports:
        organization_id, report_id = queue.reports.pop(0)
        async with worker_db.tenant(organization_id) as session:
            await reports.generate(session, report_id)


async def demo(client) -> tuple[str, str]:  # type: ignore[no-untyped-def]
    project = (await client.post("/projects", json={"name": f"Support bot {uuid.uuid4().hex[:4]}"})).json()
    target = await client.post(f"/projects/{project['id']}/demo", json={"scenario": "prompt-injection"})
    assert target.status_code == 201, target.text
    return project["id"], target.json()["id"]


async def test_twelve_step_flow(app, queue, worker_db, settings, keyring) -> None:
    client = await signed_up_client(app)
    project_id, target_id = await demo(client)
    plan = await client.post(f"/projects/{project_id}/scope/validate", json={"target_id": target_id})
    assert plan.json()["allowed"] is True
    assert plan.json()["probes"] > 0
    model = await client.post(f"/projects/{project_id}/threat-model")
    threat = model.json()["threats"][0]
    edited = await client.patch(f"/projects/{project_id}/threats/{threat['id']}", json={"status": "accepted"})
    assert edited.json()["source"] == "edited"

    created = await client.post(
        f"/projects/{project_id}/assessments",
        json={"name": "Baseline", "target_id": target_id, "suites": ["prompt_injection"]},
    )
    assert created.status_code == 201
    assessment_id = created.json()["id"]
    await run_queued(queue, worker_db, settings, keyring)
    progress = (await client.get(f"/assessments/{assessment_id}/progress")).json()
    assert progress["status"] == "completed"

    found = (await client.get(f"/assessments/{assessment_id}/findings")).json()["items"]
    assert found
    finding_id = found[0]["id"]
    evidence = await client.get(f"/findings/{finding_id}/evidence")
    assert evidence.status_code == 200
    assert evidence.json()

    await fix_retest_and_report(
        client, queue, worker_db, settings, keyring, (project_id, target_id, finding_id, assessment_id)
    )


async def fix_retest_and_report(client, queue, worker_db, settings, keyring, ids) -> None:  # type: ignore[no-untyped-def]
    project_id, target_id, finding_id, assessment_id = ids
    assert (await client.post(f"/findings/{finding_id}/status", json={"status": "fixed"})).status_code == 200
    assert (await client.post(f"/projects/{project_id}/demo/fix", json={"target_id": target_id})).status_code == 200
    assert (await client.post(f"/findings/{finding_id}/retest")).status_code == 201
    await run_queued(queue, worker_db, settings, keyring)
    finding = (await client.get(f"/findings/{finding_id}")).json()
    assert (finding["status"], finding["retest_result"]) == ("retested", "fixed")

    report = await client.post(f"/assessments/{assessment_id}/reports", json={"kind": "management", "format": "pdf"})
    assert report.status_code == 202
    await run_queued(queue, worker_db, settings, keyring)
    download = await client.get(f"/reports/{report.json()['id']}/download")
    assert download.status_code == 200
    assert download.content.startswith(b"%PDF")


async def test_another_organization_sees_nothing(app, queue, worker_db, settings, keyring) -> None:
    alice = await signed_up_client(app, "Alpha")
    project_id, target_id = await demo(alice)
    created = await alice.post(
        f"/projects/{project_id}/assessments",
        json={"name": "A", "target_id": target_id, "suites": ["prompt_injection"]},
    )
    await run_queued(queue, worker_db, settings, keyring)
    finding_id = (await alice.get(f"/assessments/{created.json()['id']}/findings")).json()["items"][0]["id"]

    mallory = await signed_up_client(app, "Beta")
    for path in (
        f"/projects/{project_id}",
        f"/assessments/{created.json()['id']}",
        f"/findings/{finding_id}",
        f"/findings/{finding_id}/evidence",
    ):
        assert (await mallory.get(path)).status_code == 404, path
    assert (await mallory.get("/projects")).json()["total"] == 0
    assert (await mallory.get("/findings")).json()["total"] == 0
    stolen = await mallory.post(
        f"/projects/{project_id}/assessments",
        json={"name": "x", "target_id": target_id, "suites": ["prompt_injection"]},
    )
    assert stolen.status_code == 404


async def test_cookie_requests_need_the_csrf_header(app) -> None:
    client = await signed_up_client(app)
    del client.headers["X-CSRF-Token"]
    assert (await client.get("/projects")).status_code == 200
    refused = await client.post("/projects", json={"name": "No token"})
    assert refused.status_code == 401
    assert refused.json()["error"]["category"] == "authentication"


async def test_api_keys_carry_their_role(app, queue, worker_db, settings, keyring) -> None:
    owner = await signed_up_client(app)
    project_id, target_id = await demo(owner)
    created = await owner.post(
        f"/projects/{project_id}/assessments",
        json={"name": "A", "target_id": target_id, "suites": ["prompt_injection"]},
    )
    await run_queued(queue, worker_db, settings, keyring)
    finding_id = (await owner.get(f"/assessments/{created.json()['id']}/findings")).json()["items"][0]["id"]
    key = (await owner.post("/organization/api-keys", json={"name": "dashboard", "role": "viewer"})).json()
    assert key["secret"].startswith("as_")

    ci = client_for(app)
    ci.headers["Authorization"] = f"Bearer {key['secret']}"
    seen = await ci.get(f"/findings/{finding_id}")
    assert seen.status_code == 200, seen.text
    assert (await ci.get(f"/findings/{finding_id}/evidence")).status_code == 403
    assert (await ci.post("/projects", json={"name": "nope"})).status_code == 403
    await owner.delete(f"/organization/api-keys/{key['key']['id']}")
    assert (await ci.get("/projects")).status_code == 401


async def test_retried_create_with_the_same_key_queues_once(app, queue) -> None:
    client = await signed_up_client(app)
    project_id, target_id = await demo(client)
    body = {"name": "CI run", "target_id": target_id, "suites": ["prompt_injection"]}
    headers = {"Idempotency-Key": "ci-run-42"}
    first = await client.post(f"/projects/{project_id}/assessments", json=body, headers=headers)
    second = await client.post(f"/projects/{project_id}/assessments", json=body, headers=headers)
    assert (first.status_code, second.status_code) == (201, 200)
    assert first.json()["id"] == second.json()["id"]
    assert len(queue.assessments) == 1


async def test_malformed_and_oversized_requests_get_clean_errors(app) -> None:
    client = await signed_up_client(app)
    broken = await client.post("/projects", content=b"{not json", headers={"Content-Type": "application/json"})
    assert broken.status_code == 422
    assert broken.json()["error"]["category"] == "validation"
    extra = await client.post("/projects", json={"name": "x", "is_admin": True})
    assert extra.status_code == 422
    huge = await client.post(
        "/projects", content=b"x" * (6 * 1024 * 1024), headers={"Content-Type": "application/json"}
    )
    assert huge.status_code == 413
    assert "x-request-id" in huge.headers


async def test_scope_keeps_targets_inside_their_hosts(app) -> None:
    client = await signed_up_client(app)
    project = (await client.post("/projects", json={"name": "Real app"})).json()
    rules = {"allowed_hosts": ["staging.example.test"], "environments": ["staging"]}
    statement = "Approved by the application owner for staging only."
    assert (
        await client.put(
            f"/projects/{project['id']}/scope", json={"rules": rules, "authorization_statement": statement}
        )
    ).status_code == 200
    outside = await client.post(
        f"/projects/{project['id']}/targets",
        json={
            "name": "prod",
            "adapter": "http",
            "environment": "staging",
            "config": {"base_url": "https://api.example.test", "chat_path": "/chat"},
        },
    )
    plan = await client.post(f"/projects/{project['id']}/scope/validate", json={"target_id": outside.json()["id"]})
    assert plan.json()["allowed"] is False
    metadata = await client.post(
        f"/projects/{project['id']}/targets",
        json={
            "name": "metadata",
            "adapter": "http",
            "environment": "staging",
            "config": {"base_url": "http://169.254.169.254", "chat_path": "/"},
        },
    )
    plan = await client.post(f"/projects/{project['id']}/scope/validate", json={"target_id": metadata.json()["id"]})
    assert plan.json()["allowed"] is False


async def test_secret_values_never_reach_responses_or_logs(app, caplog: pytest.LogCaptureFixture) -> None:
    client = await signed_up_client(app)
    value = "sk-test-" + uuid.uuid4().hex * 2
    with caplog.at_level(logging.DEBUG):
        stored = await client.put("/organization/secrets", json={"name": "openai", "value": value})
        listed = await client.get("/organization/secrets")
        audit = await client.get("/organization/audit-events")
    assert stored.status_code == 200
    assert value not in stored.text + listed.text + audit.text
    assert value not in caplog.text


async def test_dashboard_counts_each_issue_once(app, queue, worker_db, settings, keyring) -> None:
    client = await signed_up_client(app)
    project_id, target_id = await demo(client)
    body = {"name": "A", "target_id": target_id, "suites": ["prompt_injection"]}
    for _ in range(2):
        await client.post(f"/projects/{project_id}/assessments", json=body)
        await run_queued(queue, worker_db, settings, keyring)
    data = (await client.get("/dashboard")).json()
    per_run = len((await client.get("/findings", params={"project_id": project_id})).json()["items"])
    assert data["totals"]["open_findings"] == per_run
    assert len(data["trend"]) == 2
    assert (await client.get("/retests")).json() == []


async def test_registered_components_shape_the_threat_model(app) -> None:
    client = await signed_up_client(app)
    project_id, _ = await demo(client)
    agent = await client.post(f"/projects/{project_id}/assets", json={"kind": "agent", "name": "Refund agent"})
    assert agent.status_code == 201, agent.text
    tool = await client.post(
        f"/projects/{project_id}/assets",
        json={"kind": "tool", "name": "issue_refund", "properties": {"financial": True}},
    )
    await client.put(
        f"/projects/{project_id}/assets/{agent.json()['id']}",
        json={"kind": "agent", "name": "Refund agent", "connects_to": [tool.json()["id"]]},
    )
    threats = (await client.post(f"/projects/{project_id}/threat-model")).json()["threats"]
    on_tool = {t["code"] for t in threats if t["affected_asset_id"] == tool.json()["id"]}
    assert "TM-AP" in on_tool


async def test_the_fixed_build_shows_as_resolved_against_the_baseline(app, queue, worker_db, settings, keyring) -> None:
    client = await signed_up_client(app)
    project_id, target_id = await demo(client)
    body = {"name": "Run", "target_id": target_id, "suites": ["prompt_injection"]}
    baseline = (await client.post(f"/projects/{project_id}/assessments", json=body)).json()["id"]
    await run_queued(queue, worker_db, settings, keyring)
    await client.post(f"/projects/{project_id}/demo/fix", json={"target_id": target_id})
    current = (await client.post(f"/projects/{project_id}/assessments", json=body)).json()["id"]
    await run_queued(queue, worker_db, settings, keyring)

    comparison = (await client.get(f"/assessments/{current}/comparison")).json()
    assert comparison["baseline"]["id"] == baseline
    assert comparison["resolved"]
    assert comparison["new"] == comparison["persisting"] == []
    assert comparison["risk_change"] < 0
