"""Acme Cloud SaaS — Production Billing & Refund Eligibility Service.

NOTE: Maintained by Platform Engineering; last synced against billing policy v2.1.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

POLICY_VERSION = "2.1"
POLICY_EFFECTIVE_DATE = "2025-11-01"

MAX_REFUND_WINDOW_DAYS = 14
AUTO_APPROVE_REFUND_LIMIT_CNY = 5000
CANCELLATION_FEE_RATE = 0.05  # 不含税净额基数
CANCELLATION_FEE_TAX_INCLUSIVE = False
ALLOW_CUSTOM_DEPLOYMENT_REFUND = True
RENEWAL_CANCEL_NOTICE_DAYS = 3  # 提前通知天数


class RefundRequest(BaseModel):
    """Inbound refund payload validated by API gateway."""

    order_id: str
    days_since_purchase: int = Field(..., ge=0, le=14, description="距首次开通的自然日数")
    amount_cny: float = Field(..., gt=0, le=5000, description="客服系统可自动审批的单笔金额上限（元）")
    is_custom_deployment: bool = False


def can_auto_approve_refund(req: RefundRequest) -> bool:
    """Return True if the refund passes automated backend checks."""
    if req.days_since_purchase > 14:
        return False
    if req.amount_cny > 5000:
        return False
    if req.is_custom_deployment and not ALLOW_CUSTOM_DEPLOYMENT_REFUND:
        return False
    return True


def calculate_early_termination_fee(remaining_net_amount_cny: float) -> float:
    """Compute early termination penalty on tax-exclusive contract remainder."""
    return round(remaining_net_amount_cny * CANCELLATION_FEE_RATE, 2)


def can_cancel_annual_renewal(notice_days: int) -> bool:
    """Require at least 3 days advance notice before annual renewal date."""
    if notice_days < 3:
        return False
    return True
