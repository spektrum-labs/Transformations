"""Schema for roamingclientprotectedpercentage transformation input."""

from typing import Any, Dict, Optional
from pydantic import BaseModel


class RoamingclientprotectedpercentageInput(BaseModel):
    """
    Expected input schema for the roamingclientprotectedpercentage transformation.
    Criteria key: roamingClientProtectedPercentage

    GET /v1/user_agents/counts?organization_ids=... returns a flat counts object:
    {"protected", "unprotected", "bypassed", "pending_uninstall", "uninstalled", "all"}. The counts are
    typed loosely so a vendor error envelope still validates; the transform reports any body without
    whole-number counts as not measured.
    """

    protected: Optional[Any] = None
    unprotected: Optional[Any] = None
    bypassed: Optional[Any] = None
    pending_uninstall: Optional[Any] = None
    uninstalled: Optional[Any] = None
    all: Optional[Any] = None
    data: Optional[Dict[str, Any]] = None
    # Workflow output keys: the counts object under `counts`, plus the optional guidance-only client list under `agents`.
    counts: Optional[Dict[str, Any]] = None
    agents: Optional[Any] = None

    class Config:
        extra = "allow"
