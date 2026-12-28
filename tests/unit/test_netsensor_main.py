from common.schemas import NetFeatures
from netsensor import main as sensor


class FakeTailer:
    def __init__(self, batches):
        self.batches = list(batches)

    def read_new(self):
        return self.batches.pop(0) if self.batches else []


def smb(ts, ip="192.168.56.101", action="SMB::FILE_WRITE", name="f"):
    return {"_log": "smb_files", "ts": ts, "id.orig_h": ip, "action": action, "name": name, "size": 10}


def test_ready_windows_wait_for_the_grace_period():
    buf = {100.0: [], 110.0: [], 120.0: []}
    assert sensor.ready_windows(buf, now=114.9, grace=5) == []
    assert sensor.ready_windows(buf, now=115.0, grace=5) == [100.0]
    assert sensor.ready_windows(buf, now=130.0, grace=5) == [100.0, 110.0]


def test_monitored_ips(cfg):
    assert sensor.monitored_ips(cfg) == ["192.168.56.101"]


def test_post_uses_authenticated_engine_route_and_schema(cfg, monkeypatch):
    seen = {}

    class Response:
        status_code = 200

    def fake_post(url, **kwargs):
        seen.update(url=url, **kwargs)
        return Response()

    monkeypatch.setattr(sensor.requests, "post", fake_post)
    feature = NetFeatures(host_ip="192.168.56.101", window_start=1765000010,
                          window_end=1765000020, smb_rename_ops=3)
    assert sensor.post(cfg, feature) is True
    assert seen["url"] == "http://127.0.0.1:8000/v1/net-features"
    assert seen["headers"]["X-RG-Token"] == cfg["engine"]["token"]
    assert seen["headers"]["Content-Type"] == "application/json"
    assert NetFeatures.model_validate_json(seen["data"]).smb_rename_ops == 3
    assert seen["timeout"] == 3


def test_run_sends_one_feature_per_active_window_and_drops_late_events(cfg, monkeypatch):
    sent = []
    clock = [1765000019.0]
    monkeypatch.setattr(sensor, "now_utc", lambda: clock[0])
    monkeypatch.setattr(sensor, "post", lambda c, nf: sent.append(nf) or True)
    monkeypatch.setattr(sensor.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + 10))
    tailer = FakeTailer([
        [smb(1765000011), smb(1765000012, name="g")],     # loop 1: window 1765000010 not ready yet
        [],                                               # loop 2: ready, sent
        [smb(1765000013)],                                # loop 3: arrives after that window was sent: dropped
    ])
    cfg["netsensor"] = {"grace_seconds": 5}
    sensor.run(cfg, tailer=tailer, loops=3)
    assert len(sent) == 1 and isinstance(sent[0], NetFeatures)
    assert sent[0].window_start == 1765000010 and sent[0].smb_write_ops == 2


def test_failed_post_is_retried(cfg, monkeypatch):
    results = iter([False, True])
    sent = []
    clock = [1765000030.0]
    monkeypatch.setattr(sensor, "now_utc", lambda: clock[0])
    monkeypatch.setattr(sensor, "post", lambda c, nf: (lambda r: (sent.append(nf) if r else None, r)[1])(next(results)))
    monkeypatch.setattr(sensor.time, "sleep", lambda s: None)
    cfg["netsensor"] = {"grace_seconds": 0}
    sensor.run(cfg, tailer=FakeTailer([[smb(1765000011)]]), loops=3)
    assert len(sent) == 1


def run_one_window(cfg, monkeypatch, events):
    sent = []
    clock = [1765000019.0]
    monkeypatch.setattr(sensor, "now_utc", lambda: clock[0])
    monkeypatch.setattr(sensor, "post", lambda c, nf: sent.append(nf) or True)
    monkeypatch.setattr(sensor.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + 10))
    sensor.run(cfg, tailer=FakeTailer([events]), loops=3)
    return sent


def test_unknown_smb_client_is_reported_once_and_not_counted(cfg, monkeypatch, caplog):
    evs = [smb(1765000011, ip="10.9.9.9"), smb(1765000012, ip="10.9.9.9")]
    assert run_one_window(cfg, monkeypatch, evs) == []
    assert len([r for r in caplog.records if "10.9.9.9" in r.getMessage()]) == 1


def test_smb_clients_are_counts_any_client_as_the_host(cfg, monkeypatch):
    cfg["netsensor"] = {"smb_clients_are": next(iter(cfg["hosts"]))}
    sent = run_one_window(cfg, monkeypatch, [smb(1765000011, ip="10.9.9.9"), smb(1765000012, name="g")])
    assert [(nf.host_ip, nf.smb_write_ops) for nf in sent] == [("192.168.56.101", 2)]
