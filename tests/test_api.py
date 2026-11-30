from __future__ import annotations

from hitl_agent.api import create_app


def test_api_exposes_authenticated_workflow_and_intent_routes() -> None:
    schema = create_app().openapi()

    assert "/workflows" in schema["paths"]
    assert "/workflows/{workflow_id}/approval" in schema["paths"]
    assert "/intents/{intent_id}" in schema["paths"]
    assert "HTTPBearer" in schema["components"]["securitySchemes"]
