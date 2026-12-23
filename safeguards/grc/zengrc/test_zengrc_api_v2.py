"""ZenGRC (GRC) v2 API: GET /api/v2/people/self, /control-health/summary, /control-health/details, /risks, /issues.

Bodies are SYNTHETIC, following the field names of the v2 API (Person.type/id; summary.total_controls/average_score;
details.controls[].last_assessed_at + total_count; Risk.status + custom_attributes[].title/value; Issue.status +
stop_date). Every key fails closed: a body that proves nothing, a partial read or an unreadable value comes back as
None with dataCollection.status "error". No customer data.
"""
import copy
import importlib.util
import pathlib
from datetime import datetime, timedelta

import pytest

HERE = pathlib.Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location("zengrc_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(name, body):
    return load(name).transform(copy.deepcopy(body))


def value(out, name):
    return out["transformedResponse"][KEYS[name]]


def not_measured(out, name):
    return value(out, name) is None and out["additionalInfo"]["dataCollection"]["status"] == "error"


def day(delta):
    return (datetime.utcnow() + timedelta(days=delta)).strftime("%Y-%m-%d")


def stamp(delta):
    return (datetime.utcnow() + timedelta(days=delta)).strftime("%Y-%m-%dT%H:%M:%S")


PERSON = {"links": {"self": {"href": "/api/v2/people/self"}}, "type": "Person", "id": 7, "name": "x", "zenace_context": "zengrc"}
SUMMARY = {"average_score": 78.5, "letter_grade": "C", "total_controls": 50, "improving_count": 3, "declining_count": 1}


def row(cid, assessed):
    return {"control_id": cid, "control_title": "c" + str(cid), "control_slug": "c" + str(cid), "score": None, "letter_grade": "I",
            "design_effectiveness": None, "operational_effectiveness": None, "maturity": None, "last_assessed_at": assessed, "assessment_id": None, "trend_direction": None}


DETAILS = {"controls": [row(1, stamp(-10)), row(2, stamp(-400)), row(3, None), row(4, stamp(-100))], "total_count": 4, "page": 1, "page_size": 100, "summary": SUMMARY, "scores_pending": 0}


def risk(rid, status, review, title="Last Review Date", extra=None):
    attrs = {} if title is None else {"1": {"id": 1, "title": title, "value": review}}
    if extra:
        attrs.update(extra)
    return {"type": "Risk", "id": rid, "title": "r" + str(rid), "code": "RISK-" + str(rid), "status": status, "custom_attributes": attrs, "updated_at": stamp(-1)}


def paged(output_key, body, truncated=False):
    """The shape a reportPagination workflow step hands Token-Service: body under output.key plus paginationStats."""
    return {output_key: body, "paginationStats": {output_key: {"paginationTruncated": truncated}}}


RISKS_BODY = {"links": {"self": {"href": "/api/v2/risks"}, "next": {"meta": {"cursor": None}}}, "data": [
    risk(1, "In remediation", day(-30)), risk(2, "Accepted", day(-700)), risk(3, "Closed", day(-5)), risk(4, "Identified", None), risk(5, "Unfounded", day(-5))]}
RISKS = paged("risks", RISKS_BODY)


def risks(records):
    return paged("risks", {"links": {"self": {"href": "/api/v2/risks"}, "next": None}, "data": records})


def issue(iid, status, stop):
    return {"type": "Issue", "id": iid, "title": "i" + str(iid), "code": "ISSUE-" + str(iid), "status": status, "stop_date": stop, "effective_date": None}


ISSUES_BODY = {"links": {"self": {"href": "/api/v2/issues"}, "next": None}, "data": [
    issue(1, "Resolved", day(-30)), issue(2, "Identified", day(-3)), issue(3, "In Progress", None), issue(4, "Closed", day(-9)), issue(5, "Identified", day(5))]}
ISSUES = paged("issues", ISSUES_BODY)


def issues(records):
    return paged("issues", {"links": {"self": {"href": "/api/v2/issues"}, "next": None}, "data": records})

NO_EVIDENCE = [{}, [], {"errors": [{"message": "unauthorized"}]}, {"data": None}, {"statusCode": 403, "message": "forbidden"}, "not json", [{"foo": 1}],
               {"data": [], "validation": {"status": "valid", "errors": [], "warnings": []}}, {"links": {}, "data": []}, {"controls": []},
               paged("risks", {"links": {}, "data": []}), paged("issues", {"links": {}, "data": []})]
KEYS = {"confirmedlicensepurchased": "confirmedLicensePurchased", "controlhealthscorepercentage": "controlHealthScorePercentage",
        "controlstestedwithin12monthspercentage": "controlsTestedWithin12MonthsPercentage",
        "risksreviewedwithin12monthspercentage": "risksReviewedWithin12MonthsPercentage", "overdueopenissuescount": "overdueOpenIssuesCount"}
FIXTURE = {"confirmedlicensepurchased": PERSON, "controlhealthscorepercentage": SUMMARY, "controlstestedwithin12monthspercentage": DETAILS,
           "risksreviewedwithin12monthspercentage": RISKS, "overdueopenissuescount": ISSUES}
ALL = list(KEYS)
LIST_KEYS = ["controlstestedwithin12monthspercentage", "risksreviewedwithin12monthspercentage", "overdueopenissuescount"]


@pytest.mark.parametrize("name", ALL)
@pytest.mark.parametrize("body", NO_EVIDENCE)
def test_no_evidence_is_not_measured(name, body):
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name", LIST_KEYS)
@pytest.mark.parametrize("flag", ["paginationTruncated", "truncated"])
def test_partial_read_is_not_measured(name, flag):
    assert not_measured(run(name, {flag: True, "apiResponse": FIXTURE[name]}), name)


@pytest.mark.parametrize("name,output_key", [("risksreviewedwithin12monthspercentage", "risks"), ("overdueopenissuescount", "issues")])
def test_pagination_stats_truncated_is_not_measured(name, output_key):
    body = copy.deepcopy(FIXTURE[name])
    body["paginationStats"][output_key]["paginationTruncated"] = True
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name,output_key", [("risksreviewedwithin12monthspercentage", "risks"), ("overdueopenissuescount", "issues")])
def test_merged_cursor_block_truncated_is_not_measured(name, output_key):
    body = copy.deepcopy(FIXTURE[name])
    body[output_key]["links"]["next"] = {"meta": {"cursor": None, "truncated": True, "scannedCount": 2000}}
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name,output_key", [("risksreviewedwithin12monthspercentage", "risks"), ("overdueopenissuescount", "issues")])
@pytest.mark.parametrize("nxt", [{"meta": {"cursor": "abc"}}, {"href": "/api/v2/x?cursor=abc"}, {"href": "/api/v2/x?cursor=abc", "meta": {"cursor": None}}])
def test_unread_next_page_is_not_measured(name, output_key, nxt):
    body = copy.deepcopy(FIXTURE[name])
    body[output_key]["links"]["next"] = nxt
    assert not_measured(run(name, body), name)


@pytest.mark.parametrize("name,output_key", [("risksreviewedwithin12monthspercentage", "risks"), ("overdueopenissuescount", "issues")])
@pytest.mark.parametrize("nxt", [None, {}, {"meta": {"cursor": None}}, {"href": "", "meta": {"cursor": ""}}])
def test_cleared_next_page_is_complete(name, output_key, nxt):
    body = copy.deepcopy(FIXTURE[name])
    body[output_key]["links"]["next"] = nxt
    assert value(run(name, body), name) is not None


@pytest.mark.parametrize("name,output_key", [("risksreviewedwithin12monthspercentage", "risks"), ("overdueopenissuescount", "issues")])
def test_unreported_completeness_is_not_measured(name, output_key):
    body = FIXTURE[name][output_key]
    assert not_measured(run(name, body), name)
    assert not_measured(run(name, {output_key: body}), name)
    assert not_measured(run(name, {output_key: body, "paginationStats": {}}), name)
    assert not_measured(run(name, body["data"]), name)


@pytest.mark.parametrize("name", ALL)
def test_validation_envelope_is_unwrapped(name):
    out = run(name, {"data": FIXTURE[name], "validation": {"status": "valid", "errors": [], "warnings": []}})
    assert value(out, name) is not None
    assert out["additionalInfo"]["validation"]["status"] == "valid"


@pytest.mark.parametrize("name", ALL)
def test_api_response_wrapper_is_unwrapped(name):
    assert value(run(name, {"apiResponse": FIXTURE[name]}), name) is not None


def test_control_rows_without_total_count_are_not_measured():
    assert not_measured(run("controlstestedwithin12monthspercentage", DETAILS["controls"]), "controlstestedwithin12monthspercentage")
    assert not_measured(run("controlstestedwithin12monthspercentage", {"controls": DETAILS["controls"]}), "controlstestedwithin12monthspercentage")
    assert not_measured(run("controlstestedwithin12monthspercentage", dict(DETAILS, total_count="4")), "controlstestedwithin12monthspercentage")


def test_control_rows_under_the_workflow_output_key_are_read():
    assert value(run("controlstestedwithin12monthspercentage", paged("controlHealth", DETAILS)), "controlstestedwithin12monthspercentage") == 50.0
    assert not_measured(run("controlstestedwithin12monthspercentage", paged("controlHealth", DETAILS, truncated=True)), "controlstestedwithin12monthspercentage")


def test_duplicate_control_rows_are_not_a_complete_read():
    body = {"controls": [row(1, stamp(-1))] * 4, "total_count": 4}
    assert not_measured(run("controlstestedwithin12monthspercentage", body), "controlstestedwithin12monthspercentage")


def test_control_row_without_id_is_not_measured():
    body = {"controls": [dict(row(1, stamp(-1)), control_id=None)], "total_count": 1}
    assert not_measured(run("controlstestedwithin12monthspercentage", body), "controlstestedwithin12monthspercentage")


def test_future_assessment_date_does_not_count_as_tested():
    body = {"controls": [row(1, stamp(200)), row(2, stamp(-2))], "total_count": 2}
    out = run("controlstestedwithin12monthspercentage", body)
    assert value(out, "controlstestedwithin12monthspercentage") == 50.0
    assert out["transformedResponse"]["controlsWithFutureAssessmentDate"] == 1


# --- confirmedLicensePurchased -------------------------------------------------------------------------------------

def test_person_record_confirms_the_credential():
    out = run("confirmedlicensepurchased", PERSON)
    assert value(out, "confirmedlicensepurchased") is True
    assert out["transformedResponse"]["personId"] == 7


@pytest.mark.parametrize("body", [{"type": "Control", "id": 7}, {"type": "Person", "id": 0}, {"type": "Person", "id": "7"}, {"type": "Person"}, {"detail": "Not found", "statusCode": 404}])
def test_non_person_body_is_not_measured(body):
    assert not_measured(run("confirmedlicensepurchased", body), "confirmedlicensepurchased")


# --- controlHealthScorePercentage ---------------------------------------------------------------------------------

def test_average_score_is_reported_with_grade():
    out = run("controlhealthscorepercentage", SUMMARY)
    assert value(out, "controlhealthscorepercentage") == 78.5
    assert out["transformedResponse"]["letterGrade"] == "C"
    assert out["transformedResponse"]["totalControls"] == 50


def test_zero_score_is_a_measurement():
    assert value(run("controlhealthscorepercentage", dict(SUMMARY, average_score=0)), "controlhealthscorepercentage") == 0.0


@pytest.mark.parametrize("patch", [{"total_controls": 0}, {"average_score": None}, {"average_score": "78"}, {"average_score": True}, {"average_score": 140}, {"average_score": -1}, {"total_controls": "50"}, {"total_controls": None}])
def test_unscored_or_unreadable_summary_is_not_measured(patch):
    assert not_measured(run("controlhealthscorepercentage", dict(SUMMARY, **patch)), "controlhealthscorepercentage")


def test_string_score_message_says_non_numeric():
    out = run("controlhealthscorepercentage", dict(SUMMARY, average_score="78.5"))
    assert "non-numeric" in out["additionalInfo"]["evaluation"]["failReasons"][0]
    out = run("controlhealthscorepercentage", dict(SUMMARY, average_score=None))
    assert "no average health score yet" in out["additionalInfo"]["evaluation"]["failReasons"][0]


# --- controlsTestedWithin12MonthsPercentage -------------------------------------------------------------------------

def test_controls_tested_within_window_are_counted():
    out = run("controlstestedwithin12monthspercentage", DETAILS)
    assert value(out, "controlstestedwithin12monthspercentage") == 50.0
    assert out["transformedResponse"]["controlsTestedWithinWindow"] == 2
    assert out["transformedResponse"]["controlsNeverAssessed"] == 1


def test_no_control_ever_assessed_is_zero_percent():
    body = {"controls": [row(1, None), row(2, None)], "total_count": 2}
    assert value(run("controlstestedwithin12monthspercentage", body), "controlstestedwithin12monthspercentage") == 0.0


def test_offset_timestamps_are_read():
    body = {"controls": [row(1, (datetime.utcnow() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+00:00"))], "total_count": 1}
    assert value(run("controlstestedwithin12monthspercentage", body), "controlstestedwithin12monthspercentage") == 100.0


def test_offsets_are_converted_to_utc_before_the_date_check():
    # An instant 3 hours inside the window, written at UTC-5: dropping the offset instead of converting would read it
    # as 2 hours outside the window.
    instant = datetime.utcnow() - timedelta(days=365) + timedelta(hours=3)
    body = {"controls": [row(1, (instant - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%S-05:00"))], "total_count": 1}
    assert value(run("controlstestedwithin12monthspercentage", body), "controlstestedwithin12monthspercentage") == 100.0


def test_short_read_against_total_count_is_not_measured():
    assert not_measured(run("controlstestedwithin12monthspercentage", dict(DETAILS, total_count=500)), "controlstestedwithin12monthspercentage")


@pytest.mark.parametrize("bad", ["yesterday", "2026-13-45", 12345, True])
def test_unreadable_assessment_date_is_not_measured(bad):
    body = {"controls": [row(1, bad), row(2, stamp(-1))], "total_count": 2}
    assert not_measured(run("controlstestedwithin12monthspercentage", body), "controlstestedwithin12monthspercentage")


def test_rows_without_control_fields_are_not_scored():
    assert not_measured(run("controlstestedwithin12monthspercentage", {"controls": [{"id": 1}]}), "controlstestedwithin12monthspercentage")


# --- risksReviewedWithin12MonthsPercentage ------------------------------------------------------------------------

def test_active_risks_reviewed_within_window_are_counted():
    out = run("risksreviewedwithin12monthspercentage", RISKS)
    assert value(out, "risksreviewedwithin12monthspercentage") == 33.3
    assert out["transformedResponse"]["activeRisks"] == 3
    assert out["transformedResponse"]["inactiveRisks"] == 2


def test_closed_and_unfounded_risks_are_left_out_of_the_population():
    body = risks([risk(1, "closed", day(-1)), risk(2, "UNFOUNDED", day(-1))])
    assert not_measured(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage")


@pytest.mark.parametrize("title", ["Last Review Date", "Risk Approval/Review Date", "Review Date", "Date of review", "Date Last Reviewed", "Reviewed On Date", "Most Recent Review Date", "Risk Review Completed Date"])
def test_review_attribute_is_matched_by_title(title):
    body = risks([risk(1, "Identified", day(-2), title=title), risk(2, "Identified", day(-2), title="Date of review")])
    assert value(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage") == 100.0


def test_register_without_review_attribute_is_not_measured():
    body = risks([risk(1, "Identified", None, title=None), risk(2, "Identified", None, title="Category")])
    assert not_measured(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage")


def test_active_risk_without_the_attribute_counts_as_not_reviewed():
    body = risks([risk(1, "Identified", day(-2)), risk(2, "Identified", None, title=None)])
    assert value(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage") == 50.0


@pytest.mark.parametrize("bad", ["last spring", "2026-02-30", 7, False])
def test_unreadable_review_date_is_not_measured(bad):
    body = risks([risk(1, "Identified", bad), risk(2, "Identified", day(-2))])
    assert not_measured(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage")


def test_future_review_date_does_not_count_as_reviewed():
    out = run("risksreviewedwithin12monthspercentage", risks([risk(1, "Identified", day(200)), risk(2, "Identified", day(-2))]))
    assert value(out, "risksreviewedwithin12monthspercentage") == 50.0
    assert out["transformedResponse"]["risksWithFutureReviewDate"] == 1


def test_next_review_date_attribute_is_not_a_last_review():
    only_next = risks([risk(1, "Identified", day(200), title="Next Review Date")])
    assert not_measured(run("risksreviewedwithin12monthspercentage", only_next), "risksreviewedwithin12monthspercentage")
    both = risks([risk(1, "Identified", day(-900), extra={"0": {"id": 0, "title": "Next Review Date", "value": day(100)}})])
    assert value(run("risksreviewedwithin12monthspercentage", both), "risksreviewedwithin12monthspercentage") == 0.0


@pytest.mark.parametrize("title", ["Target Review Date", "Review By Date", "Review Deadline Date", "Reviewer Assigned Date", "Review Expiry Date", "Due Date of Review",
                                   "Overdue Review Date", "Expected Review Date", "Proposed Review Date", "Future Review Date", "Pending Review Date", "Review Updated", "Review Validated", "Last Reviewed"])
def test_deadline_style_review_titles_are_not_a_last_review(title):
    assert not_measured(run("risksreviewedwithin12monthspercentage", risks([risk(1, "Identified", day(-2), title=title)])), "risksreviewedwithin12monthspercentage")


def test_conflicting_review_dates_are_not_measured():
    body = risks([risk(1, "Identified", day(-30), title="Review Date", extra={"0": {"id": 0, "title": "Risk Review Date", "value": day(-900)}})])
    assert not_measured(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage")
    agreeing = risks([risk(1, "Identified", day(-30), title="Review Date", extra={"0": {"id": 0, "title": "Risk Review Date", "value": day(-30)}})])
    assert value(run("risksreviewedwithin12monthspercentage", agreeing), "risksreviewedwithin12monthspercentage") == 100.0


def test_review_date_notes_attribute_is_skipped():
    body = risks([risk(1, "Identified", day(-2), extra={"0": {"id": 0, "title": "Review Date Notes", "value": "see ticket"}})])
    assert value(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage") == 100.0


def test_last_review_title_is_preferred_over_other_review_dates():
    body = risks([risk(1, "Identified", day(-900), title="Review Date", extra={"0": {"id": 0, "title": "Last Review Date", "value": day(-3)}})])
    assert value(run("risksreviewedwithin12monthspercentage", body), "risksreviewedwithin12monthspercentage") == 100.0


def test_records_that_are_not_risks_are_not_scored():
    assert not_measured(run("risksreviewedwithin12monthspercentage", risks([{"type": "Issue", "id": 1, "status": "Open"}])), "risksreviewedwithin12monthspercentage")


# --- overdueOpenIssuesCount ---------------------------------------------------------------------------------------

def test_open_issues_past_their_stop_date_are_counted():
    out = run("overdueopenissuescount", ISSUES)
    assert value(out, "overdueopenissuescount") == 1
    assert out["transformedResponse"]["openIssues"] == 3
    assert out["transformedResponse"]["overdueExamples"] == ["ISSUE-2"]
    assert out["additionalInfo"]["evaluation"]["failReasons"]


def test_no_overdue_issue_is_zero():
    body = issues([issue(1, "Resolved", day(-30)), issue(2, "Identified", day(3)), issue(3, "Identified", None)])
    out = run("overdueopenissuescount", body)
    assert value(out, "overdueopenissuescount") == 0
    assert out["additionalInfo"]["evaluation"]["passReasons"]


def test_open_issues_without_any_stop_date_are_not_measured():
    body = issues([issue(1, "Identified", None), issue(2, "In Progress", None), issue(3, "Resolved", day(-9))])
    assert not_measured(run("overdueopenissuescount", body), "overdueopenissuescount")


def test_all_issues_done_is_zero_even_without_stop_dates():
    out = run("overdueopenissuescount", issues([issue(1, "Resolved", None), issue(2, "Closed", None)]))
    assert value(out, "overdueopenissuescount") == 0
    assert out["transformedResponse"]["openIssuesWithoutStopDate"] == 0


def test_stop_date_today_is_not_overdue():
    assert value(run("overdueopenissuescount", issues([issue(1, "Identified", day(0))])), "overdueopenissuescount") == 0


def test_resolved_status_is_matched_case_insensitively():
    assert value(run("overdueopenissuescount", issues([issue(1, "RESOLVED", day(-2)), issue(2, "closed", day(-2)), issue(3, "Draft", day(-2))])), "overdueopenissuescount") == 1


@pytest.mark.parametrize("bad", ["soon", "2026-00-01", 20260101, True])
def test_unreadable_stop_date_is_not_measured(bad):
    assert not_measured(run("overdueopenissuescount", issues([issue(1, "Identified", bad)])), "overdueopenissuescount")


def test_examples_are_capped_with_a_remainder():
    body = issues([issue(i, "Identified", day(-1)) for i in range(1, 14)])
    out = run("overdueopenissuescount", body)
    assert value(out, "overdueopenissuescount") == 13
    assert len(out["transformedResponse"]["overdueExamples"]) == 10
    assert "and 3 more" in out["additionalInfo"]["evaluation"]["failReasons"][0]


def test_records_that_are_not_issues_are_not_scored():
    assert not_measured(run("overdueopenissuescount", issues([{"type": "Risk", "id": 1, "status": "Draft"}])), "overdueopenissuescount")
