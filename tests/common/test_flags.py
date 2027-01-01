# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""
import os
import sys
import tempfile
import subprocess
from typing import Any, Dict, List

import unittest
from unittest import mock

from proxy.plugin import CacheResponsesPlugin, FilterByUpstreamHostPlugin
from proxy.http.proxy import HttpProxyPlugin
from proxy.common.flag import FlagParser
from proxy.common.utils import bytes_
from proxy.common.version import __version__
from proxy.common.constants import PLUGIN_HTTP_PROXY, PY2_DEPRECATION_MESSAGE
from . import my_plugins


class TestFlags(unittest.TestCase):
    def assert_plugins(self, expected: Dict[str, List[type]]) -> None:
        for k in expected:
            self.assertIn(k.encode(), self.flags.plugins)
            for p in expected[k]:
                self.assertIn(p, self.flags.plugins[k.encode()])
                self.assertEqual(
                    len([o for o in self.flags.plugins[k.encode()] if o == p]), 1,
                )

    def test_load_plugin_from_bytes(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                b'proxy.plugin.CacheResponsesPlugin',
            ],
        )
        self.assert_plugins({'HttpProxyBasePlugin': [CacheResponsesPlugin]})

    def test_load_plugins_from_bytes(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                b'proxy.plugin.CacheResponsesPlugin',
                b'proxy.plugin.FilterByUpstreamHostPlugin',
            ],
        )
        self.assert_plugins({
            'HttpProxyBasePlugin': [
                CacheResponsesPlugin,
                FilterByUpstreamHostPlugin,
            ],
        })

    @staticmethod
    def run_logging_plugin(
            tmp: str, script: str, plugin_setup: str = '',
    ) -> 'subprocess.CompletedProcess[str]':
        # Import a real external plugin in a fresh interpreter. Keep it outside
        # the tracked tests so doctest collection does not register its flags.
        with open(os.path.join(tmp, 'logging_plugin.py'), 'w', encoding='utf-8') as plugin:
            plugin.write("""
import logging
from proxy.common.flag import flags
from proxy.http.proxy import HttpProxyPlugin
""" + plugin_setup + """

logging.info('Importing logging plugin fixture')
flags.add_argument('--logging-plugin-value', default='default')

class LoggingPlugin(HttpProxyPlugin):
    pass
""")
        return subprocess.run(
            [
                sys.executable, '-c',
                """
import logging
import os
import sys
from proxy.proxy import Proxy
sys.path.insert(0, sys.argv[1])
""" + script,
                tmp,
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, check=False, timeout=30,
        )

    def test_plugin_discovery_does_not_preempt_proxy_logging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = os.path.join(tmp, 'proxy.log')
            result = self.run_logging_plugin(tmp, """
proxy = Proxy(input_args=[
    '--plugins', 'logging_plugin.LoggingPlugin',
    '--logging-plugin-value', 'parsed',
    '--log-level', 'debug',
    '--log-file', os.path.join(sys.argv[1], 'proxy.log'),
], data_dir=sys.argv[1])
assert proxy.flags.logging_plugin_value == 'parsed'
logging.debug('proxy logging regression marker')
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.isfile(log_file), 'Requested log file was not created')
            with open(log_file, encoding='utf-8') as logfile:
                self.assertIn('proxy logging regression marker', logfile.read())

    def test_plugin_discovery_preserves_host_logging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_logging_plugin(tmp, """
import io
stream = io.StringIO()
logging.basicConfig(stream=stream, level=logging.INFO)
handlers = list(logging.getLogger().handlers)
Proxy(input_args=[
    '--plugins', 'logging_plugin.LoggingPlugin',
], data_dir=sys.argv[1])
logging.info('host logging regression marker')
assert logging.getLogger().handlers == handlers
assert 'host logging regression marker' in stream.getvalue()
""")
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_plugin_discovery_preserves_preexisting_default_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_logging_plugin(tmp, """
logging.basicConfig()
handlers = list(logging.getLogger().handlers)
Proxy(input_args=[
    '--plugins', 'logging_plugin.LoggingPlugin',
    '--log-file', os.path.join(sys.argv[1], 'proxy.log'),
], data_dir=sys.argv[1])
assert logging.getLogger().handlers == handlers
logging.warning('host default logging marker')
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('host default logging marker', result.stderr)
            self.assertFalse(os.path.isfile(os.path.join(tmp, 'proxy.log')))

    def test_plugin_discovery_preserves_explicit_plugin_file_logging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin_log = os.path.join(tmp, 'plugin.log')
            result = self.run_logging_plugin(tmp, """
Proxy(input_args=[
    '--plugins', 'logging_plugin.LoggingPlugin',
    '--log-file', os.path.join(sys.argv[1], 'proxy.log'),
], data_dir=sys.argv[1])
logging.error('plugin logging marker')
""", plugin_setup="""
import os
logging.basicConfig(
    filename=os.path.join(os.path.dirname(__file__), 'plugin.log'),
    level=logging.DEBUG, format='PLUGIN:%(message)s',
)
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.isfile(plugin_log))
            with open(plugin_log, encoding='utf-8') as logfile:
                self.assertIn('PLUGIN:plugin logging marker', logfile.read())
            self.assertFalse(os.path.isfile(os.path.join(tmp, 'proxy.log')))

    def test_plugin_discovery_preserves_custom_stream_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_logging_plugin(tmp, """
Proxy(input_args=[
    '--plugins', 'logging_plugin.LoggingPlugin',
    '--log-file', os.path.join(sys.argv[1], 'proxy.log'),
], data_dir=sys.argv[1])
logging.error('custom stream marker')
""", plugin_setup="""
logging.basicConfig(format='PLUGIN:%(message)s')
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('PLUGIN:custom stream marker', result.stderr)
            self.assertFalse(os.path.isfile(os.path.join(tmp, 'proxy.log')))

    def test_plugin_discovery_preserves_explicit_log_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_logging_plugin(tmp, """
Proxy(input_args=[
    '--plugins', 'logging_plugin.LoggingPlugin',
    '--log-file', os.path.join(sys.argv[1], 'proxy.log'),
], data_dir=sys.argv[1])
assert logging.getLogger().level == logging.ERROR
logging.error('explicit level marker')
""", plugin_setup="""
logging.basicConfig(level=logging.ERROR)
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('explicit level marker', result.stderr)
            self.assertFalse(os.path.isfile(os.path.join(tmp, 'proxy.log')))

    def test_plugin_discovery_cleans_up_handler_on_help(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_logging_plugin(tmp, """
assert not logging.getLogger().handlers
try:
    Proxy(input_args=[
        '--plugins', 'logging_plugin.LoggingPlugin',
        '--help',
    ], data_dir=sys.argv[1])
except SystemExit as exc:
    assert exc.code == 0
else:
    raise AssertionError('Expected --help to exit')
assert not logging.getLogger().handlers
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('--logging-plugin-value', result.stdout)

    def test_load_plugin_from_args(self) -> None:
        self.flags = FlagParser.initialize([
            '--plugins', 'proxy.plugin.CacheResponsesPlugin',
        ])
        self.assert_plugins({'HttpProxyBasePlugin': [CacheResponsesPlugin]})

    def test_load_plugins_from_args(self) -> None:
        self.flags = FlagParser.initialize([
            '--plugins', 'proxy.plugin.CacheResponsesPlugin,proxy.plugin.FilterByUpstreamHostPlugin',
        ])
        self.assert_plugins({
            'HttpProxyBasePlugin': [
                CacheResponsesPlugin,
                FilterByUpstreamHostPlugin,
            ],
        })

    def test_load_plugin_from_class(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                CacheResponsesPlugin,
            ],
        )
        self.assert_plugins({'HttpProxyBasePlugin': [CacheResponsesPlugin]})

    def test_load_plugins_from_class(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                CacheResponsesPlugin,
                FilterByUpstreamHostPlugin,
            ],
        )
        self.assert_plugins({
            'HttpProxyBasePlugin': [
                CacheResponsesPlugin,
                FilterByUpstreamHostPlugin,
            ],
        })

    def test_load_plugins_from_bytes_and_class(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                CacheResponsesPlugin,
                b'proxy.plugin.FilterByUpstreamHostPlugin',
            ],
        )
        self.assert_plugins({
            'HttpProxyBasePlugin': [
                CacheResponsesPlugin,
                FilterByUpstreamHostPlugin,
            ],
        })

    def test_unique_plugin_from_bytes(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                bytes_(PLUGIN_HTTP_PROXY),
            ],
        )
        self.assert_plugins({
            'HttpProtocolHandlerPlugin': [
                HttpProxyPlugin,
            ],
        })

    def test_unique_plugin_from_args(self) -> None:
        self.flags = FlagParser.initialize([
            '--plugins', PLUGIN_HTTP_PROXY,
        ])
        self.assert_plugins({
            'HttpProtocolHandlerPlugin': [
                HttpProxyPlugin,
            ],
        })

    def test_unique_plugin_from_class(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                HttpProxyPlugin,
            ],
        )
        self.assert_plugins({
            'HttpProtocolHandlerPlugin': [
                HttpProxyPlugin,
            ],
        })

    def test_plugin_from_inner_class_by_type(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                TestFlags.MyHttpProxyPlugin,
                my_plugins.MyHttpProxyPlugin,
                my_plugins.OuterClass.MyHttpProxyPlugin,
            ],
        )
        self.assert_plugins({
            'HttpProtocolHandlerPlugin': [
                TestFlags.MyHttpProxyPlugin,
                my_plugins.MyHttpProxyPlugin,
                my_plugins.OuterClass.MyHttpProxyPlugin,
            ],
        })

    def test_plugin_from_inner_class_by_name(self) -> None:
        self.flags = FlagParser.initialize(
            [], plugins=[
                b'tests.common.test_flags.TestFlags.MyHttpProxyPlugin',
                b'tests.common.my_plugins.MyHttpProxyPlugin',
                b'tests.common.my_plugins.OuterClass.MyHttpProxyPlugin',
            ],
        )
        self.assert_plugins({
            'HttpProtocolHandlerPlugin': [
                TestFlags.MyHttpProxyPlugin,
                my_plugins.MyHttpProxyPlugin,
                my_plugins.OuterClass.MyHttpProxyPlugin,
            ],
        })

    class MyHttpProxyPlugin(HttpProxyPlugin):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)

    def test_basic_auth_flag_is_base64_encoded(self) -> None:
        flags = FlagParser.initialize(['--basic-auth', 'user:pass'])
        self.assertEqual(flags.auth_code, b'dXNlcjpwYXNz')

    @mock.patch('builtins.print')
    def test_main_version(self, mock_print: mock.Mock) -> None:
        with self.assertRaises(SystemExit) as e:
            FlagParser.initialize(['--version'])
            mock_print.assert_called_with(__version__)
        self.assertEqual(e.exception.code, 0)

    @mock.patch('builtins.print')
    @mock.patch('proxy.common.flag.is_py2')
    def test_main_py2_exit(
            self,
            mock_is_py2: mock.Mock,
            mock_print: mock.Mock,
    ) -> None:
        mock_is_py2.return_value = True
        with self.assertRaises(SystemExit) as e:
            FlagParser.initialize()
        mock_print.assert_called_with(PY2_DEPRECATION_MESSAGE)
        self.assertEqual(e.exception.code, 1)
        mock_is_py2.assert_called()

    @mock.patch('builtins.print')
    @mock.patch('proxy.common.flag.is_py2')
    def test_main_py3_runs(
            self,
            mock_is_py2: mock.Mock,
            mock_print: mock.Mock,
    ) -> None:
        mock_is_py2.return_value = False
        FlagParser.initialize()
        mock_is_py2.assert_called()
        mock_print.assert_not_called()


if __name__ == '__main__':
    unittest.main()
