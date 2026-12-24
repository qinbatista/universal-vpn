import ssl
import sys
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / 'runtime/meter'))
import node_tls


class Transport(unittest.TestCase):
    def test_origin(self):
        app = Mock(return_value=[b'api'])
        serve = node_tls.endpoint('vpn.example', app)
        for origin in ('vpn.example', 'vpn.example:7007'):
            self.assertEqual(serve(dict(HTTP_HOST=origin, PATH_INFO='/universal-vpn/v1/ports'), Mock()), [b'api'])
        for origin, path in [('web.example', '/universal-vpn/v1/ports'), ('vpn.example', '/collaborate/'), ('vpn.example:9000', '/')]:
            reply = Mock()
            self.assertEqual(serve(dict(HTTP_HOST=origin, PATH_INFO=path), reply), [b''])
            self.assertTrue(reply.call_args.args[0].startswith('404'))
        self.assertEqual(app.call_count, 2)
        with self.assertRaises(ValueError):
            node_tls.endpoint('../cert', app)

    def test_certificate(self):
        with patch.object(Path, 'stat') as stat, patch('node_tls.ssl.SSLContext') as factory:
            stat.return_value.st_mtime_ns = 9
            pair = node_tls.Certificate('vpn.example', '/test')
            self.assertEqual(pair.choose(Mock(), 'web.example', None), ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
            pair.choose(Mock(), 'vpn.example', None)
            self.assertEqual(factory.call_count, 1)
            stat.return_value.st_mtime_ns = 10
            factory.return_value.load_cert_chain.side_effect = ssl.SSLError()
            pair.choose(Mock(), 'vpn.example', None)
            self.assertEqual(pair.stamp[0][1], 9)
            factory.return_value.load_cert_chain.side_effect = None
            pair.choose(Mock(), 'vpn.example', None)
            self.assertEqual(pair.stamp[0][1], 10)
