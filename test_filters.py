import unittest
import os
from unittest.mock import patch
import bridge
import filters
import inherit

class AddressTests(unittest.TestCase):
    def test_priority(self):
        text="# test\nDIRECT =ads.example.org\nBLOCK example.org\nPROXY 10.0.0.0/8"
        self.assertEqual(filters.preview(text,"https://ADS.example.org:443/a","BLOCK")[:2],(2,"DIRECT"))
        self.assertEqual(filters.preview(text,"a.ads.example.org","DIRECT")[:2],(3,"BLOCK"))
        self.assertEqual(filters.preview(text,"badexample.org","DIRECT")[:2],(None,"DIRECT"))
        self.assertEqual(filters.preview(text,"10.1.2.3","BLOCK")[1],"PROXY")
        self.assertEqual(filters.preview("BLOCK 2001:db8::/32","2001:db8::1","DIRECT")[1],"BLOCK")
        self.assertEqual(filters.normalize("https://例子.测试/a?q=1"),"xn--fsqu00a.xn--0zwm56d")
    def test_filter_config(self):
        cfg=bridge.config([],0,8088,"DIRECT","BLOCK 10.0.0.3/8\nDIRECT =example.org\nBLOCK *.ads.test\nBLOCK 2001:db8::1")
        self.assertEqual(cfg["rules"],["IP-CIDR,10.0.0.0/8,REJECT,no-resolve","DOMAIN,example.org,DIRECT","DOMAIN-SUFFIX,ads.test,REJECT","IP-CIDR6,2001:db8::1/128,REJECT,no-resolve","MATCH,DIRECT"])
        for value in ("http://u:p@example.org","site.test,REJECT","10.0.0.1/33","https://","bad address"):
            with self.assertRaises(ValueError): filters.parse_rules("BLOCK "+value)
    def test_selection(self):
        nodes=[dict(name="North",server="one.test",type="ss",port=443),dict(name="South",server="two.test",type="http",port=80)]
        self.assertEqual(filters.matching(nodes,"SOUTH 80","全部"),[1])
        self.assertEqual(filters.matching(nodes,"one.test","http"),[])
    def test_linux(self):
        with patch.object(bridge,"WINDOWS",False),patch.dict(os.environ,{"https_proxy":"http://127.0.0.1:7890","no_proxy":".test,localhost"},clear=True):
            cfg,_=inherit.follow(8765,inherit.read_system())
            self.assertIn("DST-PORT,443,N0",cfg["rules"])
            self.assertIn("DOMAIN-SUFFIX,test,DIRECT",cfg["rules"])
