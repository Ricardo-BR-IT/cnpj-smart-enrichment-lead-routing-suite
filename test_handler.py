import pytest
import decimal
import datetime
from handler import execute_action, handle_webhook

DEFAULT_PAYLOAD = {
    "cnpj": "12345678000199",
    "lead_source": "Website Form",
    "deal_value": 45000,
    "sla_hours": 4,
    "assigned_rep_id": "hubspot_user_9876"
}
TENANT_CTX = {}

def test_enrich_cnpj_data_default_payload():
    result = execute_action("enrich_cnpj_data", DEFAULT_PAYLOAD, TENANT_CTX)
    assert result["status"] == "enriched"
    enrichment = result["enrichment"]
    assert enrichment["cnpj"] == "12345678000199"
    assert enrichment["company_name"] == "Empresa 12345678"
    assert enrichment["sector"] in ["Tech", "Finance", "Manufacturing", "Retail", "Healthcare"]
    assert enrichment["risk_score"] == (sum(int(d) for d in "12345678000199") % 100)
    assert enrichment["founded_year"] == 2000 + int("12345678000199"[-4:-2])
    assert enrichment["is_valid"] is True
    assert isinstance(result["pix_brcode"], str)
    assert result["deal_value"] == 45000.0
    # PIX BRCode must end with 4 hex digits (CRC)
    assert len(result["pix_brcode"]) > 10
    assert result["pix_brcode"][-4:].isalnum()

def test_route_lead_and_escalate_sla_edge_cases():
    # Edge case: high deal value, event source, invalid CNPJ (should raise)
    payload = {
        "cnpj": "00000000000000",  # invalid CNPJ (all zeros)
        "lead_source": "Event - Expo",
        "deal_value": 999999,
        "sla_hours": 2,
        "assigned_rep_id": None
    }
    # route_lead_by_score should fail on CNPJ validation
    with pytest.raises(ValueError):
        execute_action("route_lead_by_score", payload, TENANT_CTX)
    # escalate_sla_breach: created_at far in the past, should escalate
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=100)).isoformat()
    payload2 = {
        "created_at": old_time,
        "sla_hours": 1,
        "assigned_rep_id": "rep_123"
    }
    result = execute_action("escalate_sla_breach", payload2, TENANT_CTX)
    assert result["assigned_rep_id"] == "rep_123"
    assert result["sla_hours"] == 1
    assert result["escalation_status"] == "escalated"
    assert result["sla_breached"] is True
    assert result["hours_overdue"] > 90
    assert "deadline_utc" in result
    assert "now_utc" in result

def test_handle_webhook_invoice_payment_failed():
    # Simulate a webhook for payment failure
    payload = {
        "created_at": (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=10)).isoformat(),
        "sla_hours": 4,
        "assigned_rep_id": "rep_456"
    }
    event_type = "invoice.payment_failed"
    result = handle_webhook(event_type, payload, TENANT_CTX)
    assert result["handled"] is True
    assert result["event_type"] == event_type
    assert result["assigned_rep_id"] == "rep_456"
    assert result["sla_hours"] == 4
    assert result["escalation_status"] in ("escalated", "ok")
    assert "sla_breached" in result
    assert "hours_overdue" in result

def test_invalid_and_boundary_values():
    # Invalid payload type
    with pytest.raises(ValueError):
        execute_action("enrich_cnpj_data", "not_a_dict", TENANT_CTX)
    # Missing CNPJ
    with pytest.raises(ValueError):
        execute_action("enrich_cnpj_data", {}, TENANT_CTX)
    # CNPJ not a string
    with pytest.raises(ValueError):
        execute_action("enrich_cnpj_data", {"cnpj": 12345678901234}, TENANT_CTX)
    # Zero deal value, unknown action
    payload = {
        "cnpj": "12345678000199",
        "deal_value": 0,
        "lead_source": "",
        "assigned_rep_id": None
    }
    result = execute_action("route_lead_by_score", payload, TENANT_CTX)
    assert result["lead_score"] >= 0
    assert result["assigned_role"] in ("junior", "mid", "senior")
    assert result["routing_status"] == "unassigned"
    # Unknown action returns supported_actions
    result = execute_action("not_a_real_action", payload, TENANT_CTX)
    assert result["status"] == "unknown_action"
    assert "supported_actions" in result
    # handle_webhook with unhandled event
    result = handle_webhook("random.unknown_event", payload, TENANT_CTX)
    assert result["handled"] is False
    assert "info" in result
    # escalate_sla_breach with missing created_at (should escalate)
    payload2 = {"sla_hours": 1, "assigned_rep_id": "rep_999"}
    result = execute_action("escalate_sla_breach", payload2, TENANT_CTX)
    assert result["assigned_rep_id"] == "rep_999"
    assert result["escalation_status"] == "escalated"
    assert result["sla_breached"] is True

def test_handle_webhook_orders_paid_and_deal_created():
    # orders/paid triggers both enrich and route
    payload = {
        "cnpj": "12345678000199",
        "lead_source": "Website",
        "deal_value": 100000,
        "assigned_rep_id": "rep_abc"
    }
    result = handle_webhook("orders/paid", payload, TENANT_CTX)
    assert result["handled"] is True
    assert "enrichment" in result
    assert "routing" in result
    assert result["enrichment"]["status"] == "enriched"
    assert result["routing"]["status"] == "routed"
    # deal.created triggers only route_lead_by_score
    result2 = handle_webhook("deal.created", payload, TENANT_CTX)
    assert result2["handled"] is True
    assert "lead_score" in result2
    assert result2["assigned_role"] in ("junior", "mid", "senior")
    assert result2["routing_status"] in ("assigned", "unassigned")