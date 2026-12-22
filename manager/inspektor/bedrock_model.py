from __future__ import annotations

from pathlib import Path
from typing import List, Optional

DEFAULT_MODEL = "anthropic.claude-sonnet-5-5"
RETIRED_FILE = Path(__file__).resolve().parent / "retired-models.txt"

_REGION_PROFILES = (
    ("us-gov-", "us-gov"),
    ("us-", "us"),
    ("ca-", "ca"),
    ("eu-", "eu"),
    ("ap-northeast-1", "jp"),
    ("ap-northeast-3", "jp"),
    ("ap-southeast-2", "au"),
    ("ap-southeast-4", "au"),
)

MODEL_ISSUES = {
    "retired": "The configured Bedrock model has been retired by AWS",
    "access": "This AWS account has no access to the configured Bedrock model",
    "region": "The configured Bedrock model cannot be called from this AWS region",
    "key": "Amazon Bedrock rejected the API key",
    "setting": "The configured Bedrock model rejects the temperature set in inspektor/config.yml",
}

_KEY_ERRORS = ("UnrecognizedClientException", "ExpiredTokenException", "InvalidSignatureException")


def default_model_id(region: str) -> str:
    for prefix, profile in _REGION_PROFILES:
        if region.startswith(prefix):
            return f"{profile}.{DEFAULT_MODEL}"
    return f"global.{DEFAULT_MODEL}"


def _retired_names() -> List[str]:
    try:
        lines = RETIRED_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return [line.strip() for line in lines if line.strip()]


def is_retired(model_id: str) -> bool:
    return any(name in model_id for name in _retired_names())


def model_issue(error: BaseException) -> Optional[str]:
    response = getattr(error, "response", None)
    details = response.get("Error") if isinstance(response, dict) else None
    if not isinstance(details, dict):
        return None
    code = str(details.get("Code") or "")
    message = str(details.get("Message") or "").lower()

    if "end of its life" in message or "marked by provider as legacy" in message:
        return "retired"
    if code in _KEY_ERRORS or "api key" in message or "bearer token" in message or "security token" in message:
        return "key"
    if code == "AccessDeniedException" or "use case details" in message:
        return "access"
    if code == "ResourceNotFoundException":
        return "region"
    if code == "ValidationException":
        if "on-demand throughput" in message or "model identifier is invalid" in message:
            return "region"
        if "temperature" in message:
            return "setting"
    return None
