"""Owner: B. Canary files.

Place hidden decoys (config agent.canary_names) in each watched dir, recreate
them after a release, and flag any event that touches them.
"""


def place(watch_dirs: list[str], names: list[str]) -> list[str]:
    raise NotImplementedError


def is_canary(path: str, names: list[str]) -> bool:
    raise NotImplementedError
