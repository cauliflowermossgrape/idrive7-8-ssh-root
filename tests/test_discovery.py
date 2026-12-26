"""Offline checks for ENET discovery address math and failure diagnostics.

No sockets are opened and no vehicle is contacted; the Windows adapter walk is
stubbed so the pure logic runs on any platform (issue #99)."""
import struct
import sys
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mgu7 import discovery


class AddressMathTests(unittest.TestCase):
    def test_ip_int_to_str_is_big_endian(self):
        # Octets are MSB..LSB; 192.168.0.43 must not come back reversed.
        ip = struct.unpack('>I', bytes([192, 168, 0, 43]))[0]
        self.assertEqual(discovery._ip_int_to_str(ip), '192.168.0.43')

    def test_broadcast_slash24(self):
        ip = struct.unpack('>I', bytes([192, 168, 0, 43]))[0]
        bcast = discovery._broadcast_int(ip, 24)
        self.assertEqual(discovery._ip_int_to_str(bcast), '192.168.0.255')

    def test_broadcast_linklocal_slash16(self):
        ip = struct.unpack('>I', bytes([169, 254, 180, 104]))[0]
        bcast = discovery._broadcast_int(ip, 16)
        self.assertEqual(discovery._ip_int_to_str(bcast), '169.254.255.255')

    def test_broadcast_prefix_zero(self):
        ip = struct.unpack('>I', bytes([10, 0, 0, 1]))[0]
        bcast = discovery._broadcast_int(ip, 0)
        self.assertEqual(discovery._ip_int_to_str(bcast), '255.255.255.255')

    def test_loopback_detection(self):
        self.assertTrue(discovery._is_loopback(struct.unpack('>I', bytes([127, 0, 0, 1]))[0]))
        self.assertFalse(discovery._is_loopback(struct.unpack('>I', bytes([192, 168, 0, 1]))[0]))


class WindowsWrapperTests(unittest.TestCase):
    def test_broadcast_addresses_dedup(self):
        pairs = [('192.168.0.43', '192.168.0.255'),
                 ('192.168.0.9', '192.168.0.255'),   # same broadcast, different host
                 ('169.254.180.104', '169.254.255.255')]
        with unittest.mock.patch.object(discovery, '_windows_ipv4_pairs', return_value=pairs):
            self.assertEqual(discovery.windows_broadcast_addresses(),
                             ['192.168.0.255', '169.254.255.255'])

    def test_interface_ipv4s_windows_sources(self):
        pairs = [('192.168.0.43', '192.168.0.255'),
                 ('169.254.180.104', '169.254.255.255')]
        with unittest.mock.patch.object(discovery.platform, 'system', return_value='Windows'), \
             unittest.mock.patch.object(discovery, '_windows_ipv4_pairs', return_value=pairs):
            self.assertEqual(discovery.interface_ipv4s(),
                             ['192.168.0.43', '169.254.180.104'])


class HintTests(unittest.TestCase):
    def test_hint_when_no_linklocal(self):
        with unittest.mock.patch.object(discovery, 'interface_ipv4s', return_value=['192.168.0.43']):
            h = discovery.no_gateway_hint()
        self.assertIn('169.254', h)
        self.assertIn('not linked', h)
        self.assertIn('192.168.0.43', h)

    def test_hint_when_no_adapters(self):
        with unittest.mock.patch.object(discovery, 'interface_ipv4s', return_value=[]):
            h = discovery.no_gateway_hint()
        self.assertIn('none', h)

    def test_hint_when_linklocal_present(self):
        with unittest.mock.patch.object(discovery, 'interface_ipv4s', return_value=['169.254.180.104']):
            h = discovery.no_gateway_hint()
        self.assertIn('169.254.180.104', h)
        self.assertIn('asleep', h)


if __name__ == '__main__':
    unittest.main()
