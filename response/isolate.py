"""Owner: A. Host isolation with an nftables table named `ransomguard`.

Drops everything except loopback and the engine IP:port. Always reversible.
In tests, auto-release after config response.isolation_auto_release_seconds_in_tests.
"""


def isolate(engine_ip: str, engine_port: int) -> None:
    raise NotImplementedError


def release_isolation() -> None:
    raise NotImplementedError
