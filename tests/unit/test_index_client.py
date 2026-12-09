from unittest.mock import MagicMock, patch

from sheepdog.api import ServiceIndexClient

AUTH = ("sheepdog", "secret")


def ok(data):
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = data
    return resp


def test_reads_send_the_service_credentials():
    """IndexD may hide records from anonymous readers; Sheepdog must still see them."""
    client = ServiceIndexClient("http://indexd", auth=AUTH)
    record = {"did": "dg.TEST/1", "rev": "abc", "size": 1, "hashes": {}, "urls": []}
    with patch("indexclient.client.requests") as requests:
        requests.get.side_effect = [ok(record), ok({"records": [record]})]
        requests.post.return_value = ok([record])
        client.get("dg.TEST/1")
        client.get_with_params({"hashes": {"md5": "0" * 32}})
        client.bulk_request(["dg.TEST/1"])
    assert [c.kwargs["auth"] for c in requests.get.call_args_list] == [AUTH, AUTH]
    assert requests.post.call_args.kwargs["auth"] == AUTH


def test_explicit_auth_is_kept():
    client = ServiceIndexClient("http://indexd", auth=AUTH)
    with patch("indexclient.client.requests") as requests:
        requests.get.return_value = ok({})
        client._get("index", auth=None)
    assert requests.get.call_args.kwargs["auth"] is None
