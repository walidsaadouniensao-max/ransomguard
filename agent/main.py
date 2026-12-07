"""Owner: B. Agent entry point (run as: python -m agent.main).

Loop: collect events and process samples -> build a 10 s window -> post it.
Canary fast path: on a canary hit, call response.executor.execute(Action(type="suspend", ...))
locally, without waiting for the engine. Poll actions every second, execute, post results.
"""


def main() -> None:
    raise NotImplementedError


if __name__ == "__main__":
    main()
