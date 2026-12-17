"""Schema registry for this vendor's transformations."""

from .confirmedlicensepurchased import ConfirmedlicensepurchasedInput
from .iscsamfilteringenforced import IscsamfilteringenforcedInput
from .isdnsfilteringenabled import IsdnsfilteringenabledInput
from .isdnsloggingenabled import IsdnsloggingenabledInput
from .isdnspolicyconfigured import IsdnspolicyconfiguredInput
from .isroamingclientautoupdateenabled import IsroamingclientautoupdateenabledInput
from .isthreatcategoryfilteringenabled import IsthreatcategoryfilteringenabledInput
from .roamingclientprotectedpercentage import RoamingclientprotectedpercentageInput
from .unprotectedroamingclientscount import UnprotectedroamingclientscountInput

__all__ = [
    "ConfirmedlicensepurchasedInput",
    "IscsamfilteringenforcedInput",
    "IsdnsfilteringenabledInput",
    "IsdnsloggingenabledInput",
    "IsdnspolicyconfiguredInput",
    "IsroamingclientautoupdateenabledInput",
    "IsthreatcategoryfilteringenabledInput",
    "RoamingclientprotectedpercentageInput",
    "UnprotectedroamingclientscountInput",
]
