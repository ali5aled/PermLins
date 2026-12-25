"""Repeatable synthetic calculation benchmark. Run after installing the package."""

from timeit import repeat

from permlens.models import Identity
from permlens.permissions import applicable, decode, special

actor = Identity(100, 100, 12, 12, supplementary=(7,))


def exercise() -> None:
    for mode in range(4096):
        decode(mode)[applicable(200, 7, actor)]
        special(mode)


if __name__ == "__main__":
    print("Seconds for 40960 synthetic mode evaluations, 5 trials")
    print(repeat(exercise, number=10, repeat=5))
