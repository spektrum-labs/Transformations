"""Schema for isroamingclientautoupdateenabled transformation input."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel


class IsroamingclientautoupdateenabledInput(BaseModel):
    """
    Expected input schema for the isroamingclientautoupdateenabled transformation.
    Criteria key: isRoamingClientAutoUpdateEnabled

    GET /v1/organizations/settings?organization_id=... returns a bare list with one record for the
    organisation (list input is not schema-validated). A raw body may keep the list under `data`; a
    vendor error envelope still validates and the transform reports it as not measured.
    """

    data: Optional[List[Dict[str, Any]]] = None
    settings: Optional[List[Dict[str, Any]]] = None
    # Optional guidance-only client list (workflow step getRoamingClientList); never changes the value.
    agents: Optional[Any] = None

    class Config:
        extra = "allow"
