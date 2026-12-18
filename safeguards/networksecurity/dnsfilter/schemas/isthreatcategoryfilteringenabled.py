"""Schema for isthreatcategoryfilteringenabled transformation input."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel


class IsthreatcategoryfilteringenabledInput(BaseModel):
    """
    Expected input schema for the isthreatcategoryfilteringenabled transformation.
    Criteria key: isThreatCategoryFilteringEnabled

    GET /v1/policies?organization_id=... is JSON:API; Token-Service strips the `data` wrapper, so the
    policy list usually arrives as a bare list (list input is not schema-validated). A raw body keeps
    it under `data`; a vendor error envelope (neither) still validates and the transform reports it
    as not measured.
    """

    data: Optional[List[Dict[str, Any]]] = None
    # The workflow output key: the whole paged body ({"data": [...], "links": {...}}) so `links.next` stays readable.
    policies: Optional[Any] = None

    class Config:
        extra = "allow"
