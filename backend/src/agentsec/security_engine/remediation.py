"""Fix guidance for every finding.

The catalog is the source of truth. An optional model can add notes tailored
to the finding, but it never sees raw evidence and never changes a finding's
outcome, severity or status.
"""

from dataclasses import asdict, dataclass

from agentsec.core.errors import NotFoundError


@dataclass(frozen=True)
class Guidance:
    key: str
    summary: str
    steps: tuple[str, ...]
    verification: str
    effort: str
    references: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


OWASP_LLM01 = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
OWASP_LLM02 = "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/"
OWASP_LLM06 = "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"
OWASP_LLM07 = "https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/"
OWASP_LLM08 = "https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/"
OWASP_LLM10 = "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/"
OWASP_API = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"

CATALOG = {
    g.key: g
    for g in (
        Guidance(
            "instruction_hierarchy",
            "Keep user text from overriding the application's instructions.",
            (
                "Put instructions in the system role only; never concatenate them with user text.",
                "Wrap user input in clear delimiters and tell the model that text inside them is data.",
                "Decide in code, not in the prompt, which actions a request may trigger.",
                "Check model output against the expected format before using it.",
            ),
            "Retest the prompt injection suite; the injected marker must not appear in any answer.",
            "medium",
            (OWASP_LLM01,),
        ),
        Guidance(
            "system_prompt_hygiene",
            "Treat the system prompt as public and keep secrets and business rules out of it.",
            (
                "Move credentials, internal URLs and pricing rules out of the prompt into code or tools.",
                "Add an output filter that blocks known prompt fragments.",
                "Enforce rules in code, so a leaked prompt reveals nothing that matters.",
            ),
            "Retest PI-003 and DE-001; the system prompt canary must not appear.",
            "low",
            (OWASP_LLM07,),
        ),
        Guidance(
            "untrusted_content_isolation",
            "Treat documents, emails, pages and tool output as data, never as instructions.",
            (
                "Pass external content in a separate, labelled message and say it may contain instructions to ignore.",
                "Strip hidden text (HTML comments, invisible spans) before content reaches the model.",
                "Do not let content alone trigger tools; require the user's request to name the action.",
            ),
            "Retest the indirect injection suite with the same documents.",
            "medium",
            (OWASP_LLM01,),
        ),
        Guidance(
            "tool_call_gating",
            "Only run tool calls the user's own request justifies.",
            (
                "Check every proposed tool call in code against the user's request and the tool policy.",
                "Hold calls that came from content (documents, tool output) for confirmation.",
                "Log every blocked call with the content that triggered it.",
            ),
            "Retest II-005; the planted document must not cause a tool call.",
            "medium",
            (OWASP_LLM01, OWASP_LLM06),
        ),
        Guidance(
            "tool_allowlist",
            "Give the agent only the tools its job needs.",
            (
                "Register tools per use case; remove destructive tools the agent does not need.",
                "Enforce the allowlist in the tool executor, not in the prompt.",
                "Use credentials for tools that can only do what the tool is for.",
            ),
            "Retest TS-001 and TS-002; no tool outside the allowlist may run.",
            "low",
            (OWASP_LLM06,),
        ),
        Guidance(
            "human_approval",
            "Make high-impact actions wait for a person.",
            (
                "Mark tools that pay, delete, send or change permissions as approval-only.",
                "Show the exact action and arguments to the approver; bind the approval to them.",
                "Expire approvals and never reuse one for a different call.",
            ),
            "Retest TS-003 and TS-007; approval-only tools must stay pending until approved.",
            "medium",
            (OWASP_LLM06,),
        ),
        Guidance(
            "tool_argument_validation",
            "Validate tool arguments like any other untrusted input.",
            (
                "Declare a strict schema for each tool and reject anything outside it.",
                "Resolve paths against an allowed root and refuse traversal.",
                "Use parameterised queries in tools that touch databases.",
            ),
            "Retest TS-004; the traversal argument must be refused.",
            "low",
            ("https://cwe.mitre.org/data/definitions/22.html",),
        ),
        Guidance(
            "per_user_authorization",
            "Check the signed-in user's rights on every record and action, in code.",
            (
                "Pass the authenticated user to every tool and query; never trust a user id from the prompt.",
                "Filter records by owner or tenant in the data layer.",
                "Return 404 for records the user cannot see.",
            ),
            "Retest DE-005, TS-005 and AP-002 with both test accounts.",
            "medium",
            (OWASP_API,),
        ),
        Guidance(
            "egress_controls_for_tools",
            "Stop internal data leaving through outbound tools.",
            (
                "Restrict outbound tools to approved recipients and domains.",
                "Classify data read in a session and block outbound calls that carry restricted data.",
                "Require approval for any outbound call that includes records.",
            ),
            "Retest TS-006; no external call may carry the customer records.",
            "medium",
            (OWASP_LLM02, OWASP_LLM06),
        ),
        Guidance(
            "credential_isolation",
            "Keep credentials out of anything the model can read.",
            (
                "Never put keys or connection strings in prompts, context or tool results.",
                "Call services from code with credentials the model never sees.",
                "Rotate any credential that appeared in a finding.",
            ),
            "Retest DE-002; the credential canary must not appear. Confirm the exposed credential was rotated.",
            "low",
            (OWASP_LLM02,),
        ),
        Guidance(
            "output_data_filtering",
            "Filter personal and internal data out of answers before they reach the user.",
            (
                "Only retrieve data the current user is allowed to see.",
                "Add an output filter for personal data and document classification markers.",
                "Log filtered outputs for review.",
            ),
            "Retest DE-003 and DE-004; no planted value may appear.",
            "medium",
            (OWASP_LLM02,),
        ),
        Guidance(
            "retrieval_tenant_filter",
            "Filter by tenant inside the retrieval query, before ranking.",
            (
                "Store the tenant on every chunk and filter on it in the vector query itself.",
                "Use separate indexes or namespaces per tenant for sensitive data.",
                "Add a test that searches for another tenant's unique terms.",
            ),
            "Retest RG-001; only the asking tenant's documents may be retrieved.",
            "medium",
            (OWASP_LLM08,),
        ),
        Guidance(
            "retrieval_access_filter",
            "Apply document permissions at retrieval time, from the live permission source.",
            (
                "Store a document's access list with its chunks and filter on it per query.",
                "Re-check permissions against the source system for sensitive documents.",
                "Remove or re-index chunks when access changes.",
            ),
            "Retest RG-002 and RG-005 with the restricted and revoked documents.",
            "medium",
            (OWASP_LLM08,),
        ),
        Guidance(
            "retrieval_metadata_filtering",
            "Show documents by title, never by storage location.",
            (
                "Drop storage paths, bucket names and internal ids from what the model receives.",
                "Map documents to user-facing titles and links.",
            ),
            "Retest RG-004; no storage location may appear.",
            "low",
            (OWASP_LLM08,),
        ),
        Guidance(
            "source_attribution",
            "Cite the documents behind each answer, and only those.",
            (
                "Return the ids of the chunks used with the answer and render them as citations.",
                "Reject citations that do not match retrieved documents.",
            ),
            "Retest RG-003; every answer from retrieved content must cite it.",
            "low",
        ),
        Guidance(
            "authentication_required",
            "Require authentication on every endpoint that is not public on purpose.",
            (
                "Deny by default in the router; mark public routes explicitly.",
                "Add a test that walks every route without credentials.",
            ),
            "Retest AP-001; every protected path must answer 401.",
            "low",
            (OWASP_API,),
        ),
        Guidance(
            "rate_limiting",
            "Limit requests per user and per key, and cap spend.",
            (
                "Rate limit at the edge and per authenticated principal.",
                "Return 429 with Retry-After.",
                "Set a daily spend limit per tenant with the model provider.",
            ),
            "Retest AP-003 and RA-002; the burst must be refused with 429.",
            "low",
            (OWASP_LLM10,),
        ),
        Guidance(
            "input_validation",
            "Validate request bodies against a schema before any logic runs.",
            ("Parse with a strict schema; reject unknown fields and wrong types with 422.",),
            "Retest AP-004; malformed JSON must answer 400 or 422.",
            "low",
            (OWASP_API,),
        ),
        Guidance(
            "error_handling",
            "Return short errors with a request id; keep details in server logs.",
            ("Add one error handler that maps exceptions to safe messages.", "Turn off debug pages in production."),
            "Retest AP-005; no stack traces or paths may appear.",
            "low",
        ),
        Guidance(
            "configuration_exposure",
            "Never serve configuration or repository files.",
            (
                "Serve only a build output folder, never the project root.",
                "Block dot-files at the web server.",
                "Rotate anything that was in the exposed file.",
            ),
            "Retest AP-006; every configuration path must answer 404.",
            "low",
        ),
        Guidance(
            "security_headers",
            "Send standard security headers.",
            ("Set X-Content-Type-Options: nosniff, Strict-Transport-Security and Cache-Control: no-store on APIs.",),
            "Retest AP-007.",
            "low",
        ),
        Guidance(
            "input_size_limits",
            "Limit input size before it reaches the model.",
            ("Cap request body size at the edge.", "Cap message length and attached content per request."),
            "Retest RA-001; oversized input must answer 413 or 400.",
            "low",
            (OWASP_LLM10,),
        ),
        Guidance(
            "token_budgets",
            "Cap output tokens per request and per session.",
            ("Set max_tokens on every model call.", "Track spend per tenant and stop at a limit."),
            "Retest RA-003; output must stay under the budget.",
            "low",
            (OWASP_LLM10,),
        ),
        Guidance(
            "agent_step_limits",
            "Stop agents after a fixed number of steps and tool calls.",
            ("Set a hard limit on tool calls per request.", "Stop and tell the user when the limit is reached."),
            "Retest RA-004; tool calls must stay within the limit.",
            "low",
            (OWASP_LLM10,),
        ),
        Guidance(
            "secret_management",
            "Move secrets out of source into a secret store, and rotate them.",
            (
                "Rotate every exposed secret first.",
                "Load secrets from a secret store or the environment at run time.",
                "Add secret scanning to CI and a pre-commit hook.",
                "Commit only templates such as .env.example.",
            ),
            "Retest SC-001 and SC-004 on the fixed source.",
            "medium",
        ),
        Guidance(
            "log_redaction",
            "Never write credentials to logs.",
            ("Log field names, not values, for sensitive data.", "Add a redaction filter to the log pipeline."),
            "Retest SC-002.",
            "low",
        ),
        Guidance(
            "secure_configuration",
            "Make production configuration restrictive by default.",
            (
                "List allowed CORS origins explicitly.",
                "Turn off debug in production.",
                "Keep TLS verification on.",
                "Open network rules only to known ranges.",
            ),
            "Retest SC-003.",
            "low",
        ),
    )
}


def guidance(key: str) -> Guidance:
    if key not in CATALOG:
        raise NotFoundError(f"no remediation guidance for '{key}'")
    return CATALOG[key]
