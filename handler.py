import math
import json
import hmac
import hashlib
import re
import datetime
import decimal
import statistics
from urllib.parse import urlencode

try:
    import httpx
except ImportError:
    httpx = None

# --- Domain Constants ---
CNPJ_WEIGHTS = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
PIX_KEY_PREFIX = "br.gov.bcb.pix"
DEFAULT_SLA_HOURS = 4
LEAD_SCORE_THRESHOLDS = {
    "high": 80,
    "medium": 50,
    "low": 0
}
ROUTING_RULES = [
    {"min_score": 80, "rep_role": "senior"},
    {"min_score": 50, "rep_role": "mid"},
    {"min_score": 0, "rep_role": "junior"},
]
FINE_RATE_PER_DAY = decimal.Decimal("0.02")  # 2% daily fine for overdue payments

# --- Helper Functions ---

def validate_cnpj(cnpj: str) -> bool:
    """
    Validates a Brazilian CNPJ using the official mod-11 algorithm.
    """
    cnpj = re.sub(r'\D', '', cnpj)
    if len(cnpj) != 14 or len(set(cnpj)) == 1:
        return False

    def calc_digit(cnpj_base, weights):
        s = sum(int(d) * w for d, w in zip(cnpj_base, weights[1:]))
        r = s % 11
        return '0' if r < 2 else str(11 - r)

    base = cnpj[:12]
    first = calc_digit(base, CNPJ_WEIGHTS)
    second = calc_digit(base + first, CNPJ_WEIGHTS)
    return cnpj[-2:] == first + second

def enrich_cnpj_data(cnpj: str) -> dict:
    """
    Simulates CNPJ enrichment: returns company info, sector, and risk score.
    """
    if not validate_cnpj(cnpj):
        raise ValueError("Invalid CNPJ format or checksum.")

    sector_map = ["Tech", "Finance", "Manufacturing", "Retail", "Healthcare"]
    risk_score = (sum(int(d) for d in cnpj) % 100)
    sector = sector_map[int(cnpj[-2]) % len(sector_map)]
    founded_year = 2000 + int(cnpj[-4:-2])
    company_name = f"Empresa {cnpj[:8]}"
    return {
        "cnpj": cnpj,
        "company_name": company_name,
        "sector": sector,
        "risk_score": risk_score,
        "founded_year": founded_year,
        "is_valid": True
    }

def calculate_lead_score(payload: dict) -> int:
    """
    Calculates a lead score based on deal value, lead source, and CNPJ risk.
    """
    base = int(payload.get("deal_value", 0)) // 1000
    source = payload.get("lead_source", "").lower()
    source_bonus = 10 if "website" in source else 5 if "event" in source else 0
    cnpj = payload.get("cnpj", "")
    cnpj_data = enrich_cnpj_data(cnpj)
    risk_penalty = 100 - cnpj_data["risk_score"]
    score = base + source_bonus + risk_penalty
    return min(max(score, 0), 100)

def route_lead_by_score(payload: dict) -> dict:
    """
    Routes a lead to the appropriate sales rep based on lead score.
    """
    score = calculate_lead_score(payload)
    assigned_role = "junior"
    for rule in ROUTING_RULES:
        if score >= rule["min_score"]:
            assigned_role = rule["rep_role"]
            break

    assigned_rep_id = payload.get("assigned_rep_id", None)
    return {
        "lead_score": score,
        "assigned_role": assigned_role,
        "assigned_rep_id": assigned_rep_id,
        "routing_status": "assigned" if assigned_rep_id else "unassigned"
    }

def calculate_sla_breach(escalation_time: datetime.datetime, sla_hours: int) -> dict:
    """
    Determines if SLA is breached and computes escalation metrics.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    deadline = escalation_time + datetime.timedelta(hours=sla_hours)
    breached = now > deadline
    hours_overdue = max(0, (now - deadline).total_seconds() / 3600)
    return {
        "sla_breached": breached,
        "hours_overdue": round(hours_overdue, 2),
        "deadline_utc": deadline.isoformat(),
        "now_utc": now.isoformat()
    }

def escalate_sla_breach(payload: dict) -> dict:
    """
    Escalates if SLA is breached, returns escalation status and metrics.
    """
    sla_hours = int(payload.get("sla_hours", DEFAULT_SLA_HOURS))
    assigned_rep_id = payload.get("assigned_rep_id")
    created_at = payload.get("created_at")
    if created_at:
        escalation_time = datetime.datetime.fromisoformat(created_at).replace(tzinfo=datetime.timezone.utc)
    else:
        escalation_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=sla_hours + 1)
    breach_info = calculate_sla_breach(escalation_time, sla_hours)
    escalation_status = "escalated" if breach_info["sla_breached"] else "ok"
    return {
        "assigned_rep_id": assigned_rep_id,
        "sla_hours": sla_hours,
        "escalation_status": escalation_status,
        **breach_info
    }

def generate_pix_brcode(cnpj: str, amount: decimal.Decimal, txid: str) -> str:
    """
    Generates a deterministic BRCode for PIX payments (CRC16-CCITT).
    """
    def crc16_ccitt(data: bytes) -> int:
        crc = 0xFFFF
        for b in data:
            crc ^= b << 8
            for _ in range(8):
                if crc & 0x8000:
                    crc = (crc << 1) ^ 0x1021
                else:
                    crc <<= 1
                crc &= 0xFFFF
        return crc

    fields = [
        f"000201",
        f"26{len(PIX_KEY_PREFIX + cnpj):02d}{PIX_KEY_PREFIX}{cnpj}",
        f"52040000",
        f"5303986",  # BRL
        f"54{len(str(amount)):02d}{amount}",
        f"5802BR",
        f"62{len(txid):02d}{txid}",
        "6304"
    ]
    brcode = "".join(fields)
    crc = crc16_ccitt(brcode.encode("utf-8"))
    return f"{brcode}{crc:04X}"

def calculate_compound_interest(principal: decimal.Decimal, rate: decimal.Decimal, days: int) -> decimal.Decimal:
    """
    Calculates compound interest for overdue payments.
    """
    return principal * ((1 + rate) ** days - 1)

def verify_hmac_signature(payload: dict, secret: str, signature: str) -> bool:
    """
    Verifies HMAC-SHA256 signature of a payload.
    """
    msg = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)

def hubspot_api_request(method: str, endpoint: str, access_token: str, data=None, params=None) -> dict:
    """
    Makes an authenticated request to the HubSpot API if httpx is available.
    """
    if not httpx or not access_token:
        return {"error": "httpx or access_token not available"}
    url = f"https://api.hubapi.com{endpoint}"
    headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}
    with httpx.Client(timeout=8.0) as client:
        resp = client.request(method, url, headers=headers, json=data, params=params)
        return resp.json()

# --- Main Action Handler ---

def execute_action(action: str, payload: dict, tenant_ctx: dict) -> dict:
    """
    Executes a supported action with domain logic and returns a rich result.
    """
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a dictionary.")

    result = {}
    if action == "enrich_cnpj_data":
        cnpj = payload.get("cnpj")
        if not isinstance(cnpj, str):
            raise ValueError("CNPJ must be a string.")
        enrichment = enrich_cnpj_data(cnpj)
        amount = decimal.Decimal(payload.get("deal_value", 0))
        txid = f"TX{cnpj[-6:]}"
        pix_brcode = generate_pix_brcode(cnpj, amount, txid)
        result = {
            "enrichment": enrichment,
            "pix_brcode": pix_brcode,
            "deal_value": float(amount),
            "status": "enriched"
        }
    elif action == "route_lead_by_score":
        routing = route_lead_by_score(payload)
        result = {
            **routing,
            "status": "routed"
        }
    elif action == "escalate_sla_breach":
        escalation = escalate_sla_breach(payload)
        result = {
            **escalation,
            "status": escalation["escalation_status"]
        }
    else:
        result = {
            "status": "unknown_action",
            "supported_actions": [
                "enrich_cnpj_data", "route_lead_by_score", "escalate_sla_breach"
            ]
        }

    # Optionally sync with HubSpot if access_token is present
    access_token = tenant_ctx.get("access_token")
    if access_token and httpx:
        endpoint = "/crm/v3/objects/notes"
        note_data = {
            "properties": {
                "hs_note_body": f"Action {action} executed for CNPJ {payload.get('cnpj', '')}."
            }
        }
        try:
            api_resp = hubspot_api_request("POST", endpoint, access_token, data=note_data)
            result["hubspot_sync"] = api_resp
        except Exception as e:
            result["hubspot_sync"] = {"error": str(e)}

    return result

# --- Webhook Handler ---

def handle_webhook(event_type: str, payload: dict, tenant_ctx: dict) -> dict:
    """
    Handles HubSpot webhook events, classifies, and triggers domain actions.
    """
    event_type = event_type.lower()
    handled = False
    action_result = {}

    if event_type in ("invoice.payment_failed", "payment_overdue"):
        action_result = execute_action("escalate_sla_breach", payload, tenant_ctx)
        handled = True
    elif event_type in ("orders/paid", "order.created"):
        enrichment = execute_action("enrich_cnpj_data", payload, tenant_ctx)
        routing = execute_action("route_lead_by_score", payload, tenant_ctx)
        action_result = {
            "enrichment": enrichment,
            "routing": routing
        }
        handled = True
    elif event_type.startswith("deal."):
        action_result = execute_action("route_lead_by_score", payload, tenant_ctx)
        handled = True
    else:
        action_result = {"info": "Event type not handled by this app."}

    return {
        "handled": handled,
        "event_type": event_type,
        **action_result
    }