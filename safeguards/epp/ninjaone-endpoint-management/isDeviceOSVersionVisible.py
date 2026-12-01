import json
from datetime import datetime


def extract_input(input_data):
    if isinstance(input_data, dict) and "data" in input_data and "validation" in input_data:
        return input_data["data"], input_data["validation"]
    data = input_data
    if isinstance(data, dict):
        wrapper_keys = ["api_response", "response", "result", "apiResponse", "Output"]
        for _ in range(3):
            unwrapped = False
            for key in wrapper_keys:
                if key in data and isinstance(data.get(key), (dict, list)):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped or not isinstance(data, dict):
                break
    validation = {
        "status": "unknown",
        "errors": [],
        "warnings": ["Legacy input format - no schema validation performed"],
    }
    return data, validation


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, metadata=None,
                    transformation_errors=None, api_errors=None, additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    api_err_list = api_errors or []
    transform_err_list = transformation_errors or []
    data_collection_status = "error" if api_err_list else "success"
    transformation_status = "error" if transform_err_list else "success"
    response_metadata = {
        "evaluatedAt": datetime.utcnow().isoformat() + "Z",
        "schemaVersion": "2.0",
    }
    if metadata:
        response_metadata.update(metadata)
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": data_collection_status, "errors": api_err_list},
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", []),
            },
            "transformation": {
                "status": transformation_status,
                "errors": transform_err_list,
                "inputSummary": input_summary or {},
            },
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": additional_findings or [],
            },
            "metadata": response_metadata,
        },
    }


AGENT_CLASS_PREFIXES = ("WINDOWS_", "MAC", "LINUX_")
MDM_ONLY_CLASSES = ("APPLE_IOS", "APPLE_IPADOS", "ANDROID")


def is_device_record(rec):
    """A getDevicesDetailed record (id, nodeClass, os.name), not an operating-systems query row (name, deviceId)."""
    return "nodeClass" in rec or "os" in rec or "systemName" in rec


def transform(input):
    data, validation = extract_input(input)
    data = data if isinstance(data, (dict, list)) else {}

    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = data.get("results") or data.get("data") or data.get("devices") or []
        if not isinstance(records, list):
            records = []
    else:
        records = []

    visible_count = 0
    sample_names = []
    total_records = 0
    mdm_only_excluded = 0
    non_agent_excluded = 0
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if is_device_record(rec):
            # getDevicesDetailed shape: only agent-managed OS devices are judged, MDM-only nodes are not.
            node_class = rec.get("nodeClass")
            if node_class is None and "os" in rec:
                node_class = ""  # no nodeClass but an os object: judged as an agent device
            elif not isinstance(node_class, str) or not node_class.startswith(AGENT_CLASS_PREFIXES):
                non_agent_excluded = non_agent_excluded + 1
                if node_class in MDM_ONLY_CLASSES:
                    mdm_only_excluded = mdm_only_excluded + 1
                continue
            total_records = total_records + 1
            os_obj = rec.get("os")
            name = os_obj.get("name") if isinstance(os_obj, dict) else None
            label = rec.get("id")
        else:
            # /v2/queries/operating-systems shape.
            total_records = total_records + 1
            name = rec.get("name")
            label = rec.get("deviceId")
            if label is None:
                continue
        if name and isinstance(name, str) and name.strip() != "":
            visible_count = visible_count + 1
            if len(sample_names) < 3:
                sample_names.append(f"deviceId={label}: {name}")

    is_visible = total_records > 0 and visible_count == total_records
    if total_records == 0:
        is_visible = None  # nothing agent-managed was measured: not evaluated, not a fail

    pass_reasons = []
    fail_reasons = []
    recommendations = []

    if total_records == 0:
        fail_reasons.append(
            "The device list or getOperatingSystems returned zero agent-managed device records, so no OS name/version data could be retrieved through the API."
        )
        recommendations.append(
            "Verify devices are enrolled and reporting to NinjaOne, and that the /v2/queries/operating-systems endpoint is reachable."
        )
    elif visible_count == total_records:
        examples = "; ".join(sample_names)
        pass_reasons.append(
            f"All {total_records} device records include a populated 'name' field with OS and version (e.g. {examples})."
        )
    else:
        fail_reasons.append(
            f"Only {visible_count} of {total_records} device records include a populated OS name/version field."
        )
        recommendations.append(
            "Investigate devices missing OS name/version data in the operating-systems report; they may be offline or unable to report inventory."
        )

    result = {
        "isDeviceOSVersionVisible": is_visible,
        "totalDevicesReported": total_records,
        "devicesWithOSVersionVisible": visible_count,
    }

    input_summary = {
        "totalDevicesReported": total_records,
        "devicesWithOSVersionVisible": visible_count,
        "mdmOnlyDevicesExcluded": mdm_only_excluded,
        "nonAgentDevicesExcluded": non_agent_excluded,
    }

    validation_out = validation if isinstance(validation, dict) else {"status": "unknown", "errors": [], "warnings": []}

    return create_response(
        result=result,
        validation=validation_out,
        api_errors=[fail_reasons[0]] if total_records == 0 else None,
        pass_reasons=pass_reasons,
        fail_reasons=fail_reasons,
        recommendations=recommendations,
        input_summary=input_summary,
        metadata={
            "transformationId": "isDeviceOSVersionVisible",
            "vendor": "NinjaOne",
            "category": "epp",
        },
    )
