"""Owner: C. SQLite storage.

Tables: host_features, net_features, alerts, actions, timeline, allowlist.
"""


class Store:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def init(self) -> None:
        raise NotImplementedError
