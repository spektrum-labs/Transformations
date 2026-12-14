"""
Transformation: isRBACImplemented
Vendor: Generic IDP
Category: Identity / Access Control

Evaluates if Role-Based Access Control (RBAC) is implemented.
"""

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
                if key in data and isinstance(data.get(key), dict):
                    data = data[key]
                    unwrapped = True
                    break
            if not unwrapped:
                break
    return data, {"status": "unknown", "errors": [], "warnings": ["Legacy input format"]}


def create_response(result, validation=None, pass_reasons=None, fail_reasons=None,
                    recommendations=None, input_summary=None, transformation_errors=None, api_errors=None, additional_findings=None):
    if validation is None:
        validation = {"status": "unknown", "errors": [], "warnings": []}
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {
                "status": "error" if (api_errors or []) else "success",
                "errors": api_errors or []
            },
            "validation": {
                "status": validation.get("status", "unknown"),
                "errors": validation.get("errors", []),
                "warnings": validation.get("warnings", [])
            },
            "transformation": {
                "status": "error" if (transformation_errors or []) else "success",
                "errors": transformation_errors or [],
                "inputSummary": input_summary or {}
            },
            "evaluation": {
                "passReasons": pass_reasons or [],
                "failReasons": fail_reasons or [],
                "recommendations": recommendations or [],
                "additionalFindings": additional_findings or []
            },
            "metadata": {
                "evaluatedAt": datetime.utcnow().isoformat() + "Z",
                "schemaVersion": "1.0",
                "transformationId": "isRBACImplemented",
                "vendor": "Generic",
                "category": "Identity"
            }
        }
    }


def transform(input):
    criteriaKey = "isRBACImplemented"

    try:
        if isinstance(input, str):
            input = json.loads(input)
        elif isinstance(input, bytes):
            input = json.loads(input.decode("utf-8"))

        data, validation = extract_input(input)

        if validation.get("status") == "failed":
            return create_response(
                result={criteriaKey: False},
                validation=validation,
                fail_reasons=["Input validation failed"]
            )

        # Wrong shape is not a finding. 'rbac' is the role assignment read: a bare list, null (no
        # assignments), or the Microsoft Graph envelope {"value": [...]} that
        # GET /v1.0/roleManagement/directory/roleAssignments returns. This script expects the workflow to
        # feed that Graph read under output key 'rbac'. Anything else -- no 'rbac' key, a
        # Graph error body, text, a number, an object without a 'value' list -- cannot answer the
        # check, so the verdict is None (Not evaluated) with a reason, never False.
        # dataCollection.status "error" (api_errors) makes Token-Service grade the None as Not
        # evaluated instead of Failed.
        partial = False
        envelope = False
        rbac = None
        shape = None
        if isinstance(data, dict) and 'rbac' in data:
            raw = data['rbac']
            if raw is None:
                rbac = []
            elif isinstance(raw, list):
                rbac = raw
            elif isinstance(raw, dict) and isinstance(raw.get('value'), list):
                rbac = raw['value']
                envelope = True
                partial = bool(raw.get('@odata.nextLink')) or raw.get('paginationTruncated') is True
            elif isinstance(raw, dict) and isinstance(raw.get('error'), dict):
                shape = "an object whose 'rbac' value is a Microsoft Graph error response, not a list"
            else:
                kind = ("text" if isinstance(raw, str) else "an object without a 'value' list" if isinstance(raw, dict)
                        else "a true/false value" if isinstance(raw, bool)
                        else "a number" if isinstance(raw, (int, float)) else "another type")
                shape = "an object whose 'rbac' value is " + kind + ", not a list"
        elif isinstance(data, list):
            shape = "a list of " + str(len(data)) + " items"
        elif isinstance(data, dict):
            shape = "an object without an 'rbac' key"
        else:
            shape = "not an object"

        if shape is None and isinstance(data, dict):
            # Pagination markers also sit at the top level of the input and under paginationStats.rbac.
            stats = data.get('paginationStats')
            stats = stats.get('rbac') if isinstance(stats, dict) else None
            if (data.get('paginationTruncated') is True
                    or (isinstance(stats, dict) and stats.get('paginationTruncated') is True)):
                partial = True

        if shape is None:
            qualifying = [a for a in rbac if isinstance(a, dict) and (a.get('roleDefinitionId') or a.get('principalId'))]
            if len(rbac) > 0 and len(qualifying) == 0:
                shape = "an object whose 'rbac' items are not role assignments"

        if shape is not None:
            reason = ("Not evaluated: the response is " + shape + ", not an object with an 'rbac' role "
                      "assignment list, so it cannot show whether RBAC is implemented")
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                fail_reasons=[reason],
                api_errors=[reason]
            )

        partial_note = ("The role assignment read is partial (more pages exist or paging was truncated)"
                        if partial else None)

        if len(rbac) == 0 and partial:
            reason = ("Not evaluated: the role assignment read is partial (more pages exist or paging was "
                      "truncated) and the part read holds no assignments, so it cannot show whether RBAC "
                      "is implemented")
            return create_response(
                result={criteriaKey: None},
                validation=validation,
                fail_reasons=[reason],
                api_errors=[reason],
                input_summary={"rbacAssignments": 0, "partialRead": True}
            )

        pass_reasons = []
        fail_reasons = []
        recommendations = []

        rbac = qualifying
        is_implemented = len(rbac) > 0

        if is_implemented:
            pass_reasons.append(f"RBAC is implemented with {len(rbac)} role assignments")
            if partial_note:
                pass_reasons.append(partial_note + "; any assignment shows RBAC exists")
        else:
            fail_reasons.append("No RBAC role assignments found")
            recommendations.append("Implement Role-Based Access Control")

        summary = {"rbacAssignments": len(rbac)}
        if envelope:
            summary["partialRead"] = partial
        if partial_note:
            validation = dict(validation)
            validation["warnings"] = list(validation.get("warnings", [])) + [partial_note]

        return create_response(
            result={criteriaKey: is_implemented},
            validation=validation,
            pass_reasons=pass_reasons,
            fail_reasons=fail_reasons,
            recommendations=recommendations,
            input_summary=summary
        )

    except Exception as e:
        return create_response(
            result={criteriaKey: None},
            validation={"status": "error", "errors": [], "warnings": []},
            transformation_errors=[str(e)],
            fail_reasons=[f"Transformation error: {str(e)}"],
            api_errors=[f"Transformation error: {str(e)}"]
        )
