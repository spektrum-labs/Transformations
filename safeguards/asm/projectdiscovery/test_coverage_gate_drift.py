"""The ProjectDiscovery coverage gate is copied into each transform (the sandbox fetches each file alone, so there is
no shared module). This pins every copy to the one in criticalvulnerabilitycount.py: each gate function or constant a
file defines or calls must be defined there, at top level, with source identical to the canonical copy. A future edit
to one copy fails here until every copy carries it.
"""
import ast
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
CANONICAL = "criticalvulnerabilitycount.py"
START, END = "# --- coverage gate", "# --- end coverage gate"
# The files that read a scan through the gate; a file dropping out of this list must be a deliberate edit.
GATED = ["criticalvulnerabilitycount.py", "knownexploitedvulncount.py", "knownexploitedhighvulncount.py",
         "epsshighriskcriticalvulncount.py", "epsshighriskhighvulncount.py", "nuclei_transform.py", "isasmenabled.py",
         "iscontinuousdiscoveryenabled_scan.py", "externalassetinventorycount.py", "vulnerabilityscanfrequency.py",
         "isexternalcriticalcvescancomplete.py", "isexternalhighcvescancomplete.py",
         "isexternaladvisoryexposurescancomplete.py"]


def top_level(text):
    """{name: source} of the top-level functions and single-name assignments in ``text``."""
    tree = ast.parse(text)
    out = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            out[node.name] = ast.get_source_segment(text, node)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            out[node.targets[0].id] = ast.get_source_segment(text, node)
    return out, tree


def gate_names(text):
    """The names the canonical file defines inside its coverage-gate block."""
    block = text[text.index(START):text.index(END)]
    return set(top_level(block)[0])


def drift(texts):
    """[(file, name, problem)] for every gate part a file defines or calls that is missing or differs."""
    canonical = texts[CANONICAL]
    names = gate_names(canonical)
    want = top_level(canonical)[0]
    problems = []
    for name, text in texts.items():
        defs, tree = top_level(text)
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} & names
        for part in sorted((set(defs) & names) | used):
            if part not in defs:
                problems.append((name, part, "used but not defined"))
            elif defs[part] != want[part]:
                problems.append((name, part, "differs from " + CANONICAL))
        if names & set(defs) and START not in text:
            problems.append((name, "-", "gate parts outside a coverage-gate block"))
    return problems


def sources():
    return {name: (HERE / name).read_text() for name in GATED}


def test_canonical_gate_carries_every_part():
    names = gate_names(sources()[CANONICAL])
    for part in ["scan_problem", "scan_reason", "capped_note", "discovery_problem", "unanswered_hosts",
                 "unanswered_problem", "unresponsive_hosts", "unresponsive_surface", "excluded_allowed",
                 "coverage_gap", "CHRONIC_AFTER_FAILURES", "MAX_EXCLUDED_PERCENT", "EXCLUDABLE_REASON",
                 "NO_ADDRESS_REASON", "DISCOVERY_INCOMPLETE"]:
        assert part in names, part


def test_every_copy_of_the_gate_is_identical():
    assert drift(sources()) == []


def test_every_gated_file_reads_the_scan_gate():
    for name, text in sources().items():
        assert "scan_problem(" in text or name == "nuclei_transform.py", name
        assert START in text, name


def test_drift_is_caught():
    # The check itself must see a one-character edit to one copy, and a copy deleted from a file that calls it.
    texts = sources()
    edited = dict(texts)
    edited["isasmenabled.py"] = texts["isasmenabled.py"].replace("MAX_EXCLUDED_PERCENT = 10", "MAX_EXCLUDED_PERCENT = 11")
    assert ("isasmenabled.py", "MAX_EXCLUDED_PERCENT", "differs from " + CANONICAL) in drift(edited)
    source = top_level(texts["knownexploitedvulncount.py"])[0]["discovery_problem"]
    removed = dict(texts)
    removed["knownexploitedvulncount.py"] = texts["knownexploitedvulncount.py"].replace(source, "")
    assert ("knownexploitedvulncount.py", "discovery_problem", "used but not defined") in drift(removed)
