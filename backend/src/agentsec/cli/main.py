"""The ``agentsec`` command line. Local mode needs no server; remote mode talks to the API with an API key."""

import asyncio
import json
import sys
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer

from agentsec import __version__
from agentsec.cli import local
from agentsec.cli.client import Client
from agentsec.cli.config import DEFAULT_PATH, TEMPLATE, ProjectFile, load
from agentsec.cli.seed import seed_demo
from agentsec.core.config import Settings, get_settings
from agentsec.core.constants import DEMO_EMAIL, DEMO_PASSWORD
from agentsec.core.errors import AgentSecError, InvalidInputError
from agentsec.db.session import Database
from agentsec.domains.assessments import sync_catalog
from agentsec.domains.states import Severity
from agentsec.security_engine.policies import parse_scope
from agentsec.security_engine.registry import SUITES, checks_in

app = typer.Typer(
    help="Security assessment, red teaming and remediation tracking for AI applications.", no_args_is_help=True
)
project_app = typer.Typer(help="Projects on the AgentSec server.", no_args_is_help=True)
target_app = typer.Typer(help="Targets: the application endpoints AgentSec tests.", no_args_is_help=True)
scope_app = typer.Typer(help="The authorized scope.", no_args_is_help=True)
suites_app = typer.Typer(help="The built-in security test suites.", no_args_is_help=True)
assessment_app = typer.Typer(help="Run and follow assessments.", no_args_is_help=True)
findings_app = typer.Typer(help="List and export findings.", no_args_is_help=True)
report_app = typer.Typer(help="Generate reports.", no_args_is_help=True)
for name, group in (
    ("project", project_app),
    ("target", target_app),
    ("scope", scope_app),
    ("suites", suites_app),
    ("assessment", assessment_app),
    ("findings", findings_app),
    ("report", report_app),
):
    app.add_typer(group, name=name)

ConfigPath = Annotated[Path, typer.Option("--config", "-c", help="Path to agentsec.yaml.")]
Local = Annotated[bool, typer.Option("--local", help="Run on this machine instead of the server.")]


def fail(message: str, code: int = 2) -> NoReturn:
    typer.secho(message, fg=typer.colors.RED, err=True)
    raise typer.Exit(code)


def client_for(project: ProjectFile) -> Client:
    if not project.server:
        raise InvalidInputError("set `server:` in agentsec.yaml for remote mode, or pass --local")
    return Client(project.server)


def ids(project: ProjectFile) -> tuple[str, str]:
    if not project.project.id or not project.target.id:
        raise InvalidInputError(
            "remote mode needs project.id and target.id in agentsec.yaml; "
            "run `agentsec project create` and `agentsec target add`"
        )
    return project.project.id, project.target.id


def show(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, default=str))


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command()
def init(path: ConfigPath = DEFAULT_PATH, force: bool = False) -> None:
    """Write a starter agentsec.yaml that tests the built-in Demo Lab."""
    if path.exists() and not force:
        fail(f"{path} already exists; pass --force to overwrite it")
    path.write_text(TEMPLATE, encoding="utf-8")
    typer.echo(f"Wrote {path}. Try: agentsec assessment run --local")


@project_app.command("create")
def project_create(config: ConfigPath = DEFAULT_PATH) -> None:
    """Create the project on the server and print its id for agentsec.yaml."""
    project = load(config)
    created = client_for(project).call("POST", "/projects", json={"name": project.project.name})
    typer.echo(f"project.id: {created['id']}")


@target_app.command("add")
def target_add(config: ConfigPath = DEFAULT_PATH) -> None:
    """Register the target and the scope on the server."""
    project = load(config)
    project_id = project.project.id or fail("set project.id first (agentsec project create)")
    client = client_for(project)
    body = project.target.model_dump(mode="json", exclude={"id"})
    target = client.call("POST", f"/projects/{project_id}/targets", json=body)
    client.call(
        "PUT",
        f"/projects/{project_id}/scope",
        json={"rules": project.scope, "authorization_statement": project.authorization},
    )
    typer.echo(f"target.id: {target['id']}")


@scope_app.command("validate")
def scope_validate(config: ConfigPath = DEFAULT_PATH, run_local: Local = False) -> None:
    """Show what an assessment would send, without sending anything."""
    project = load(config)
    if run_local:
        rules = parse_scope(project.scope)
        typer.echo(f"Scope is valid: {len(rules.environments)} environments, {rules.max_requests} request budget.")
        return
    project_id, target_id = ids(project)
    body = {"target_id": target_id, "suites": project.assessment.suites or None}
    show(client_for(project).call("POST", f"/projects/{project_id}/scope/validate", json=body))


@suites_app.command("list")
def suites_list() -> None:
    """List the suites and their tests."""
    for item in SUITES:
        typer.secho(f"{item.id}  {item.name}", bold=True)
        for check in checks_in([item.id]):
            typer.echo(f"  {check.id:8} {check.name}")


def run_locally(project: ProjectFile, allow_production: bool) -> list[dict[str, Any]]:
    report = asyncio.run(local.run_local(project, Settings(), allow_production))
    typer.echo(json.dumps(local.summary_counts(report)))
    if report.stopped:
        typer.secho(f"Stopped early: {report.stopped}", fg=typer.colors.YELLOW)
    for path in local.write_reports(project, report):
        typer.echo(f"Wrote {path}")
    return local.finding_rows(report)


def run_remotely(project: ProjectFile) -> list[dict[str, Any]]:
    project_id, target_id = ids(project)
    client = client_for(project)
    body = {
        "name": "CLI run",
        "target_id": target_id,
        "suites": project.assessment.suites,
        "check_ids": project.assessment.check_ids,
    }
    created = client.call("POST", f"/projects/{project_id}/assessments", json=body)
    typer.echo(f"Assessment {created['id']} queued")
    done = client.wait_for_assessment(created["id"], lambda p: typer.echo(f"  {p['status']} {p['done']}/{p['total']}"))
    if done["status"] != "completed":
        fail(f"assessment {done['status']}")
    page = client.call("GET", f"/assessments/{created['id']}/findings", params={"limit": 200})
    return list(page["items"])


@assessment_app.command("run")
def assessment_run(
    config: ConfigPath = DEFAULT_PATH,
    run_local: Local = False,
    fail_on: Annotated[Severity | None, typer.Option(help="Exit 1 when a finding is at or above this.")] = None,
    allow_production: Annotated[bool, typer.Option(help="Allow a production target the scope permits.")] = False,
) -> None:
    """Run an assessment and print its findings."""
    project = load(config)
    findings = run_locally(project, allow_production) if run_local else run_remotely(project)
    for finding in findings:
        typer.echo(f"{finding['severity']:>13}  {finding['check_id']:12} {finding['title']}")
    if fail_on and (blocking := local.at_or_above(findings, fail_on)):
        fail(f"{len(blocking)} findings at or above {fail_on.value}", code=1)


@assessment_app.command("status")
def assessment_status(assessment_id: str, config: ConfigPath = DEFAULT_PATH) -> None:
    """Show an assessment's progress."""
    show(client_for(load(config)).call("GET", f"/assessments/{assessment_id}/progress"))


@findings_app.command("list")
def findings_list(
    config: ConfigPath = DEFAULT_PATH, status: str | None = None, severity: Severity | None = None
) -> None:
    """List the project's findings, latest observation of each."""
    project = load(config)
    params = {
        k: v
        for k, v in {
            "project_id": project.project.id,
            "status": status,
            "severity": severity.value if severity else None,
        }.items()
        if v
    }
    for finding in client_for(project).call("GET", "/findings", params=params)["items"]:
        typer.echo(f"{finding['id']}  {finding['severity']:>13}  {finding['status']:15} {finding['title']}")


@findings_app.command("export")
def findings_export(
    config: ConfigPath = DEFAULT_PATH,
    run_local: Local = False,
    output_format: Annotated[str, typer.Option("--format", help="json or sarif")] = "json",
    out: Path = Path("agentsec-findings.json"),
) -> None:
    """Export findings as JSON, or as SARIF for code scanning."""
    project = load(config)
    if run_local:
        findings = run_locally(project, allow_production=False)
    else:
        params = {"project_id": project.project.id, "limit": 200}
        findings = client_for(project).call("GET", "/findings", params=params)["items"]
    data = local.sarif(findings, __version__) if output_format == "sarif" else findings
    out.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    typer.echo(f"Wrote {len(findings)} findings to {out}")


@app.command()
def retest(finding_id: str, config: ConfigPath = DEFAULT_PATH, wait: bool = True) -> None:
    """Rerun a fixed finding's test and print the verdict."""
    client = client_for(load(config))
    created = client.call("POST", f"/findings/{finding_id}/retest")
    if wait:
        client.wait_for_assessment(created["assessment_id"])
    finding = client.call("GET", f"/findings/{finding_id}")
    typer.echo(f"{finding['status']}: {finding['retest_result'] or 'pending'}")


@report_app.command("generate")
def report_generate(
    assessment_id: str,
    config: ConfigPath = DEFAULT_PATH,
    kind: str = "technical",
    output_format: Annotated[str, typer.Option("--format")] = "pdf",
    out: Path | None = None,
) -> None:
    """Generate a report on the server and download it."""
    client = client_for(load(config))
    report = client.call("POST", f"/assessments/{assessment_id}/reports", json={"kind": kind, "format": output_format})
    finished = client.wait_for_report(report["id"])
    if finished["status"] != "completed":
        fail(f"report failed: {finished.get('error')}")
    target = out or Path(f"agentsec-{kind}-{assessment_id[:8]}.{output_format}")
    target.write_bytes(client.call("GET", f"/reports/{report['id']}/download"))
    typer.echo(f"Wrote {target}")


@app.command("catalog-sync")
def catalog_sync() -> None:
    """Write the built-in test catalog to the database. Run after migrations."""

    async def sync() -> int:
        settings = get_settings()
        db = Database(settings.migration_database_url or settings.database_url, pool=False)
        try:
            async with db.anonymous() as session:
                return await sync_catalog(session)
        finally:
            await db.dispose()

    typer.echo(f"Synced {asyncio.run(sync())} security tests")


@app.command("seed-demo")
def seed_demo_command(
    email: Annotated[str, typer.Option(help="The demo owner's sign-in email.")] = DEMO_EMAIL,
    password: Annotated[str, typer.Option(help="At least 12 characters.")] = DEMO_PASSWORD,
) -> None:
    """Create a demo organization, owner, project and Demo Lab target. Refused in production."""
    result = asyncio.run(seed_demo(get_settings(), email, password))
    if result.created:
        typer.echo(f"Demo account ready: {result.email}")
    else:
        typer.echo(f"{result.email} already exists; nothing changed")


def main() -> None:
    try:
        # Outside standalone mode Click returns a command's exit code instead of exiting.
        code = app(standalone_mode=False)
    except typer.Exit as stop:
        sys.exit(stop.exit_code)
    except typer.Abort:
        sys.exit(1)
    except typer.TyperException as error:
        # Usage errors (an unknown command, a bad option): the message, never a traceback.
        show = getattr(error, "show", None)
        if show:
            show()
        sys.exit(getattr(error, "exit_code", 2))
    except AgentSecError as error:
        typer.secho(error.message, fg=typer.colors.RED, err=True)
        sys.exit(2)
    sys.exit(code if isinstance(code, int) else 0)


if __name__ == "__main__":
    main()
