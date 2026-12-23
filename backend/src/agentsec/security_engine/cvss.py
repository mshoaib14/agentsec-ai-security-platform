"""CVSS v3.1 base scores, from the FIRST specification (https://www.first.org/cvss/v3.1/specification-document)."""

import math
from dataclasses import dataclass

from agentsec.core.errors import InvalidInputError

PREFIX = "CVSS:3.1/"
WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
RATINGS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "none"))


@dataclass(frozen=True)
class CvssScore:
    vector: str
    base_score: float
    rating: str

    def as_dict(self) -> dict[str, object]:
        return {"version": "3.1", "vector": self.vector, "base_score": self.base_score, "rating": self.rating}


def round_up(value: float) -> float:
    """The specification's Roundup, written to avoid floating point surprises."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (math.floor(scaled / 10_000) + 1) / 10


def parse(vector: str) -> dict[str, str]:
    if not vector.startswith(PREFIX):
        raise InvalidInputError("CVSS vector must start with CVSS:3.1/")
    try:
        metrics = dict(part.split(":", 1) for part in vector[len(PREFIX) :].split("/"))
    except ValueError as error:
        raise InvalidInputError("CVSS vector is malformed") from error
    required = {*WEIGHTS, "PR", "S"}
    if set(metrics) != required:
        raise InvalidInputError("CVSS vector must have exactly the eight base metrics")
    valid = all(metrics[key] in WEIGHTS[key] for key in WEIGHTS) and metrics["S"] in PRIVILEGES
    if not valid or metrics["PR"] not in PRIVILEGES[metrics["S"]]:
        raise InvalidInputError("CVSS vector has an unknown metric value")
    return metrics


def score(vector: str) -> CvssScore:
    metrics = parse(vector)
    weight = {key: WEIGHTS[key][metrics[key]] for key in WEIGHTS}
    changed = metrics["S"] == "C"
    privileges = PRIVILEGES[metrics["S"]][metrics["PR"]]
    iss = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * weight["AV"] * weight["AC"] * privileges * weight["UI"]
    if impact <= 0:
        base = 0.0
    else:
        total = (impact + exploitability) * (1.08 if changed else 1.0)
        base = round_up(min(total, 10.0))
    rating = next(label for floor, label in RATINGS if base >= floor)
    return CvssScore(vector=vector, base_score=base, rating=rating)
