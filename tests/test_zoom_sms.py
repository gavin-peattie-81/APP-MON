import httpx

from monitor import alerts
from monitor.config import settings


def test_zoom_sms(monkeypatch):
    for k, v in dict(zoom_account_id="acc", zoom_client_id="cid", zoom_client_secret="sec",
                     zoom_sms_from="+61400000000", sms_to=["+61411111111", "+61422222222"], sms_provider="").items():
        monkeypatch.setattr(settings, k, v)
    alerts._zoom_token.update(value="", expires=0)
    calls = []

    def fake_post(url, **kw):
        calls.append((url, kw))
        if "oauth" in url:
            return httpx.Response(200, json={"access_token": "T", "expires_in": 3600}, request=httpx.Request("POST", url))
        return httpx.Response(201, json={"message_id": "m"})

    monkeypatch.setattr(alerts.httpx, "post", fake_post)
    alerts._send_sms("x" * 600)
    alerts._send_sms("again")

    oauth = [c for c in calls if "oauth" in c[0]]
    sms = [c for c in calls if c[0] == "https://api.zoom.us/v2/phone/sms/messages"]
    assert len(oauth) == 1  # token cached
    assert oauth[0][1]["data"] == {"grant_type": "account_credentials", "account_id": "acc"}
    assert oauth[0][1]["auth"] == ("cid", "sec")
    assert len(sms) == 4
    body = sms[0][1]["json"]
    assert body["sender"] == {"phone_number": "+61400000000"}
    assert body["to_members"] == [{"phone_number": "+61411111111"}]
    assert len(body["message"]) == 500
    assert sms[0][1]["headers"]["Authorization"] == "Bearer T"
