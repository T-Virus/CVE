"""CVSS v4.0 base score calculation.

Ported from the FIRST CVSS v4.0 calculator reference implementation:
https://github.com/FIRSTdotorg/cvss-v4-calculator

Copyright FIRST, Red Hat, and contributors. SPDX-License-Identifier: BSD-2-Clause.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional

LOOKUP: Dict[str, float] = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5,
    "000021": 9.2, "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7,
    "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9, "000210": 8.9,
    "000211": 8, "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5,
    "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3,
    "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9,
    "001221": 4.8, "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9,
    "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2,
    "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3,
    "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3,
    "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2,
    "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9,
    "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5,
    "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1,
    "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1,
    "100021": 8.1, "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4,
    "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4,
    "100211": 6.3, "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9,
    "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7, "101100": 8.6,
    "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2,
    "101221": 2.5, "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5,
    "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6,
    "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2,
    "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8,
    "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4,
    "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4,
    "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8,
    "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5,
    "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1,
    "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2,
    "200211": 4, "200220": 4, "200221": 2.2, "201000": 8.5, "201001": 7.5,
    "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2,
    "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9,
    "201221": 0.8, "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7,
    "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6,
    "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4,
    "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5,
    "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1,
    "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8,
    "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4,
    "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

MAX_SEVERITY = {
    "eq1": {"0": 1, "1": 4, "2": 5},
    "eq2": {"0": 1, "1": 2},
    "eq3eq6": {"0": {"0": 7, "1": 6}, "1": {"0": 8, "1": 8}, "2": {"1": 10}},
    "eq4": {"0": 6, "1": 5, "2": 4},
    "eq5": {"0": 1, "1": 1, "2": 1},
}

MAX_COMPOSED = {
    "eq1": {
        "0": ["AV:N/PR:N/UI:N/"],
        "1": ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        "2": ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {"0": ["AC:L/AT:N/"], "1": ["AC:H/AT:N/", "AC:L/AT:P/"]},
    "eq3": {
        "0": {
            "0": ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            "1": ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
        },
        "1": {
            "0": ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
            "1": [
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
            ],
        },
        "2": {"1": ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]},
    },
    "eq4": {
        "0": ["SC:H/SI:S/SA:S/"],
        "1": ["SC:H/SI:H/SA:H/"],
        "2": ["SC:L/SI:L/SA:L/"],
    },
    "eq5": {"0": ["E:A/"], "1": ["E:P/"], "2": ["E:U/"]},
}

LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "E": {"U": 0.2, "P": 0.1, "A": 0.0},
}

BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
VALID_VALUES = {
    "AV": {"N", "A", "L", "P"}, "AC": {"L", "H"}, "AT": {"N", "P"},
    "PR": {"N", "L", "H"}, "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"}, "VI": {"H", "L", "N"}, "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"}, "SI": {"H", "L", "N"}, "SA": {"H", "L", "N"},
    "E": {"X", "A", "P", "U"}, "CR": {"X", "H", "M", "L"},
    "IR": {"X", "H", "M", "L"}, "AR": {"X", "H", "M", "L"},
}
for _modified, _base in (
    ("MAV", "AV"), ("MAC", "AC"), ("MAT", "AT"), ("MPR", "PR"), ("MUI", "UI"),
    ("MVC", "VC"), ("MVI", "VI"), ("MVA", "VA"), ("MSC", "SC"),
    ("MSI", "SI"), ("MSA", "SA"),
):
    VALID_VALUES[_modified] = {"X"} | VALID_VALUES[_base]
VALID_VALUES["MSI"].add("S")
VALID_VALUES["MSA"].add("S")

MODIFIED_PREFIXES = ("MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA")


def parse_vector(vector: str) -> Dict[str, str]:
    parts = str(vector or "").strip().split("/")
    if not parts or parts[0] != "CVSS:4.0":
        raise ValueError("not a CVSS:4.0 vector")
    selected = {key: "X" for key in VALID_VALUES}
    for key in MODIFIED_PREFIXES:
        selected[key] = "X"
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"invalid vector component: {part}")
        key, value = part.split(":", 1)
        if key not in selected or value not in VALID_VALUES[key]:
            raise ValueError(f"invalid vector component: {part}")
        selected[key] = value
    for key in BASE_METRICS:
        if selected[key] == "X":
            raise ValueError(f"missing mandatory metric: {key}")
    return selected


def m(selected: Dict[str, str], metric: str) -> str:
    value = selected.get(metric, "X")
    if metric == "E" and value == "X":
        return "A"
    if metric in {"CR", "IR", "AR"} and value == "X":
        return "H"
    modified = selected.get("M" + metric, "X")
    if modified != "X":
        return modified
    return value


def macro_vector(selected: Dict[str, str]) -> str:
    av, pr, ui = m(selected, "AV"), m(selected, "PR"), m(selected, "UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = "0"
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = "1"
    elif av == "P" or not (av == "N" or pr == "N" or ui == "N"):
        eq1 = "2"
    else:  # pragma: no cover - all remaining combinations are unreachable
        raise ValueError("invalid EQ1 combination")

    eq2 = "0" if m(selected, "AC") == "L" and m(selected, "AT") == "N" else "1"

    vc, vi, va = m(selected, "VC"), m(selected, "VI"), m(selected, "VA")
    if vc == "H" and vi == "H":
        eq3 = "0"
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = "1"
    else:
        eq3 = "2"

    sc, si, sa = m(selected, "SC"), m(selected, "SI"), m(selected, "SA")
    msi, msa = m(selected, "MSI"), m(selected, "MSA")
    if msi == "S" or msa == "S":
        eq4 = "0"
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = "1"
    else:
        eq4 = "2"

    eq5 = {"A": "0", "P": "1", "U": "2"}[m(selected, "E")]
    cr, ir, ar = m(selected, "CR"), m(selected, "IR"), m(selected, "AR")
    if (cr == "H" and vc == "H") or (ir == "H" and vi == "H") or (ar == "H" and va == "H"):
        eq6 = "0"
    else:
        eq6 = "1"
    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def _extract_value(metric: str, composed: str) -> str:
    start = composed.find(metric)
    if start < 0:  # pragma: no cover - generated tables are consistent
        raise ValueError(f"metric {metric} missing from {composed}")
    rest = composed[start + len(metric) + 1:]
    return rest.split("/", 1)[0]


def _next_lower(macro: str, eq3: int, eq6: int) -> Dict[str, Optional[str]]:
    eq1, eq2, eq4, eq5 = int(macro[0]), int(macro[1]), int(macro[3]), int(macro[4])
    result: Dict[str, Optional[str]] = {
        "eq1": f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}",
        "eq2": f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}",
        "eq4": f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}",
        "eq5": f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}",
    }
    if eq3 == 1 and eq6 == 1:
        result["eq3eq6"] = f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}"
    elif eq3 == 0 and eq6 == 1:
        result["eq3eq6"] = f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}"
    elif eq3 == 1 and eq6 == 0:
        result["eq3eq6"] = f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}"
    elif eq3 == 0 and eq6 == 0:
        result["eq3eq6_left"] = f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}"
        result["eq3eq6_right"] = f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}"
    else:
        result["eq3eq6"] = f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6 + 1}"
    return result


def _max_vectors(macro: str) -> List[str]:
    groups = [
        MAX_COMPOSED["eq1"][macro[0]],
        MAX_COMPOSED["eq2"][macro[1]],
        MAX_COMPOSED["eq3"][macro[2]][macro[5]],
        MAX_COMPOSED["eq4"][macro[3]],
        MAX_COMPOSED["eq5"][macro[4]],
    ]
    result = [""]
    for group in groups:
        result = [prefix + item for prefix in result for item in group]
    return result


def cvss4_base_score(selected: Dict[str, str]) -> float:
    if all(m(selected, key) == "N" for key in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    macro = macro_vector(selected)
    if macro not in LOOKUP:  # pragma: no cover - all valid cases exist
        raise ValueError(f"unsupported MacroVector: {macro}")
    value = LOOKUP[macro]
    eq3, eq6 = int(macro[2]), int(macro[5])
    lower = _next_lower(macro, eq3, eq6)
    scored = {key: LOOKUP.get(candidate) for key, candidate in lower.items() if candidate}
    if "eq3eq6_left" in scored or "eq3eq6_right" in scored:
        left, right = scored.get("eq3eq6_left"), scored.get("eq3eq6_right")
        scored["eq3eq6"] = max(x for x in (left, right) if x is not None) if any(
            x is not None for x in (left, right)
        ) else None
        scored.pop("eq3eq6_left", None)
        scored.pop("eq3eq6_right", None)
    distances = {key: value - score for key, score in scored.items() if score is not None}

    chosen: Optional[str] = None
    for candidate in _max_vectors(macro):
        vector = {part.split(":", 1)[0]: part.split(":", 1)[1] for part in candidate.split("/") if ":" in part}
        if all(LEVELS[key][m(selected, key)] - LEVELS[key][vector[key]] >= 0 for key in LEVELS if key in vector):
            chosen = candidate
            break
    if chosen is None:  # pragma: no cover - highest vector always matches vector itself
        raise ValueError("no matching highest severity vector")
    max_vector = {
        part.split(":", 1)[0]: part.split(":", 1)[1] for part in chosen.split("/") if ":" in part
    }

    def group_distance(keys: List[str]) -> float:
        return sum(LEVELS[key][m(selected, key)] - LEVELS[key][max_vector[key]] for key in keys)

    current = {
        "eq1": group_distance(["AV", "PR", "UI"]),
        "eq2": group_distance(["AC", "AT"]),
        "eq3eq6": group_distance(["VC", "VI", "VA", "CR", "IR", "AR"]),
        "eq4": group_distance(["SC", "SI", "SA"]),
        "eq5": 0.0,
    }
    max_severity = {
        "eq1": MAX_SEVERITY["eq1"][macro[0]] * 0.1,
        "eq2": MAX_SEVERITY["eq2"][macro[1]] * 0.1,
        "eq3eq6": MAX_SEVERITY["eq3eq6"][macro[2]][macro[5]] * 0.1,
        "eq4": MAX_SEVERITY["eq4"][macro[3]] * 0.1,
    }
    normalized = [
        distances[key] * current[key] / max_severity[key]
        for key in distances if key in max_severity and max_severity[key]
    ]
    mean_distance = sum(normalized) / len(distances) if distances else 0.0
    value = min(10.0, max(0.0, value - mean_distance))
    return math.floor(value * 10 + 0.5) / 10


def score_vector(vector: str) -> float:
    return cvss4_base_score(parse_vector(vector))
