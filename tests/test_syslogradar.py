import unittest
from syslogradar import parse

class ParserTests(unittest.TestCase):
    def test_udp(self):
        self.assertEqual(parse('IP 192.0.2.1.12345 > 192.0.2.2.514: UDP, length 20',514),('192.0.2.1','UDP'))

    def test_tcp_ipv6(self):
        self.assertEqual(parse('IP6 2001:db8::1.12345 > 2001:db8::2.514: Flags [S], length 0',514),('2001:db8::1','TCP'))

    def test_invalid(self):
        self.assertIsNone(parse('invalid',514))
        self.assertIsNone(parse('IP 192.0.2.1.12345 > 192.0.2.2.515: UDP, length 20',514))
