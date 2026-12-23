import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from fastapi.testclient import TestClient
from surfacescope.app import create_app
from surfacescope.core import normalize_domain, in_scope, assess
from surfacescope.store import Store
from surfacescope.collectors import _ct, _dns, _check_subdomain, live
import time
import httpx

class TestCore(unittest.TestCase):
    def test_domain(self):
        self.assertEqual(normalize_domain(" EXAMPLE.COM. "), "example.com")
        for value in ["https://example.com","127.0.0.1","*.example.com","bad..com","domain","a.com/path"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_domain(value)
    def test_boundary(self):
        self.assertTrue(in_scope("www.example.com","example.com"))
        self.assertFalse(in_scope("badexample.com","example.com"))
        self.assertFalse(in_scope("example.com.other.net","example.com"))
    def test_dns_failure_not_missing(self):
        self.assertEqual(assess("example.com",{},set()),[])
    def test_policy_findings(self):
        results=assess("example.com",{"TXT":["v=spf1 +all"],"DMARC":["v=DMARC1; p=none"]},{"TXT","DMARC"})
        self.assertEqual({r["code"] for r in results},{"spf-open","dmarc-monitor"})
    def test_collectors(self):
        def handler(req):
            if req.url.host == "crt.sh":
                return httpx.Response(200,json=[{"name_value":"www.example.com\n*.example.com\nwww.other.net\nWWW.EXAMPLE.COM"}])
            return httpx.Response(200,json={"Status":0,"Answer":[{"type":16,"data":'"v=spf1 " "-all"'}]})
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            assets,truncated = _ct(client,"example.com")
            self.assertEqual([a["name"] for a in assets],["www.example.com"])
            self.assertFalse(truncated)
            self.assertEqual(_dns(client,"example.com","TXT"),["v=spf1 -all"])

    def test_automatic_subdomain_dns(self):
        requests = []
        def handler(req):
            requests.append(req)
            if req.url.host == "crt.sh":
                return httpx.Response(200,json=[{"name_value":"www.example.com\nold.example.com\napi.example.com\n*.example.com\nother.net\nWWW.EXAMPLE.COM"}])
            name = req.url.params["name"]
            kind = req.url.params["type"]
            if name == "old.example.com":
                return httpx.Response(200,json={"Status":3})
            if name == "api.example.com" and kind == "AAAA":
                return httpx.Response(503)
            values = {"A": {"type":1,"data":"192.0.2.15"}, "AAAA":{"type":28,"data":"2001:db8::15"},
                      "CNAME":{"type":5,"data":"host.example.net."}}
            return httpx.Response(200,json={"Status":0,"Answer":[values[kind]] if kind in values else []})
        client = httpx.Client(transport=httpx.MockTransport(handler))
        with patch("surfacescope.collectors.httpx.Client", return_value=client):
            result = live("example.com")
        hosts = {x["name"]:x for x in result["subdomains"]}
        self.assertEqual(set(hosts),{"www.example.com","old.example.com","api.example.com"})
        self.assertEqual(hosts["www.example.com"]["records"]["A"],["192.0.2.15"])
        self.assertEqual(hosts["www.example.com"]["records"]["AAAA"],["2001:db8::15"])
        self.assertEqual(hosts["www.example.com"]["records"]["CNAME"],["host.example.net."])
        self.assertEqual(hosts["old.example.com"]["status"],"NXDOMAIN observed")
        self.assertEqual(hosts["api.example.com"]["status"],"Partial")
        self.assertEqual(result["subdomain_coverage"]["checked"],2)
        self.assertFalse(result["complete"])
        dns_names = {r.url.params["name"] for r in requests if r.url.host=="dns.google"}
        self.assertNotIn("other.net",dns_names)
        self.assertNotIn("host.example.net.",dns_names)
        self.assertEqual(sum(1 for r in requests if r.url.host=="dns.google" and r.url.params["name"]=="www.example.com"),3)

    def test_expired_budget(self):
        with httpx.Client(transport=httpx.MockTransport(lambda req: self.fail("Unexpected lookup"))) as client:
            result = _check_subdomain(client,"www.example.com",time.monotonic()-1)
        self.assertEqual(result["status"],"Not checked")
        self.assertFalse(result["complete"])


def snapshot(*names):
    return {"assets":[{"name":n,"kind":"domain","source":"test fixture","evidence":"Mock provider response"} for n in names],
            "records":{}, "findings":[], "sources":{"ct":"ok"}, "warnings":[], "complete":True}

class TestAPI(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"test.db"
        self.client=TestClient(create_app(self.path))
    def tearDown(self):
        self.client.close()
        self.tmp.cleanup()
    def authorize(self):
        return self.client.post("/api/scopes",json={"domain":"example.com","authorized":True})
    def test_scope_gate(self):
        self.assertEqual(self.client.post("/api/assessments",json={"domain":"example.com"}).status_code,403)
        self.assertEqual(self.client.post("/api/scopes",json={"domain":"example.com"}).status_code,400)
        self.assertEqual(self.authorize().status_code,201)
    @patch("surfacescope.app.live")
    def test_live_default_and_history(self, collector):
        collector.side_effect = [snapshot("example.com"), snapshot("example.com","new.example.com")]
        self.authorize()
        r=self.client.post("/api/assessments",json={"domain":"example.com"})
        self.assertEqual(r.status_code,201)
        self.assertEqual(r.json()["mode"],"live")
        self.assertTrue(r.json()["changes"]["baseline"])
        second=self.client.post("/api/assessments",json={"domain":"example.com"}).json()
        self.assertIn("new.example.com",second["changes"]["added"])
        self.assertEqual(len(self.client.get("/api/assessments?domain=example.com").json()),2)
        self.assertEqual(collector.call_count,2)
    @patch("surfacescope.app.live")
    def test_legacy_demo_mode_rejected(self, collector):
        self.authorize()
        self.assertEqual(self.client.post("/api/assessments",json={"domain":"example.com","mode":"demo"}).status_code,422)
        self.assertEqual(self.client.get("/api/assessments?domain=example.com&mode=demo").status_code,422)
        collector.assert_not_called()
    def test_live_history_excludes_legacy_demo(self):
        self.authorize()
        Store(self.path).save("example.com","demo",snapshot("example.com"))
        self.assertEqual(self.client.get("/api/assessments?domain=example.com").json(),[])
    def test_ui_route(self):
        self.assertIn("SurfaceScope",self.client.get("/").text)
        self.assertEqual(self.client.get("/static/app.js").status_code,200)
    def test_subdomain_dns_change_tracking(self):
        store=Store(self.path)
        store.authorize("example.com")
        first=snapshot("www.example.com")
        first["subdomains"]=[{"name":"www.example.com","records":{"A":["192.0.2.1"]},"complete":True}]
        store.save("example.com","live",first)
        second=snapshot("www.example.com")
        second["subdomains"]=[{"name":"www.example.com","records":{"A":["192.0.2.2"]},"complete":True}]
        result=store.save("example.com","live",second)
        self.assertEqual(result["changes"]["dns_changed"],["www.example.com"])
    def test_partial_no_removal(self):
        store=Store(self.path)
        store.authorize("example.com")
        store.save("example.com","live",snapshot("example.com"))
        d=snapshot("example.com")
        d["assets"]=[];d["complete"]=False
        self.assertEqual(store.save("example.com","live",d)["changes"]["not_observed"],[])

if __name__ == "__main__":
    unittest.main()
