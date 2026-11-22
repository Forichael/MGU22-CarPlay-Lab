import unittest

from mgu_lab.bluetooth import BluetoothPeer, read_channel, search_request


class ServiceSelection(unittest.TestCase):
    def test_observed_request_and_result(self):
        # 204 的 HCI 6947/6948 只含协议与服务描述，未含设备标识。
        req = bytes.fromhex("060000002135171c00000000decafadedecadeafdecacafe1900031901000064350309000400")
        res = bytes.fromhex("070000001900163514360011090004350c35031901003505190003081900")
        self.assertEqual(req, search_request(0))
        peer = BluetoothPeer(channel=25)
        self.assertEqual(res, peer.answer(req))
        self.assertEqual(25, read_channel(res, 0))

    def test_query_and_discovery_have_distinct_outcomes(self):
        peer = BluetoothPeer(channel=None)
        self.assertIsNone(read_channel(peer.answer(search_request(37)), 37))
        peer = BluetoothPeer(channel=7)
        response = peer.answer(search_request(37))
        self.assertEqual(7, read_channel(response, 37))
        with self.assertRaises(ValueError):
            read_channel(response, 38)
        with self.assertRaises(ValueError):
            peer.answer(search_request(37)[:-1])
        with self.assertRaises(ValueError):
            BluetoothPeer(channel=31)
