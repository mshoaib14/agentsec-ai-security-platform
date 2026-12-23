"""A transition table that refuses every move it does not list."""

from collections.abc import Mapping
from enum import StrEnum

from agentsec.core.errors import InvalidStateTransitionError


class TransitionTable[S: StrEnum]:
    def __init__(self, name: str, transitions: Mapping[S, frozenset[S]]) -> None:
        self._name = name
        self._transitions = transitions

    def allows(self, current: S, target: S) -> bool:
        return target in self._transitions.get(current, frozenset())

    def check(self, current: S, target: S) -> None:
        if not self.allows(current, target):
            raise InvalidStateTransitionError(f"{self._name} cannot move from {current} to {target}")

    def targets(self, current: S) -> frozenset[S]:
        return self._transitions.get(current, frozenset())

    def is_terminal(self, state: S) -> bool:
        return not self._transitions.get(state)
