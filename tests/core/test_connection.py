# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""
import socket
import contextlib
from typing import Optional

import unittest
from unittest import mock

from proxy.common.types import TcpOrTlsSocket
from proxy.core.connection import (
    TcpConnection, TcpClientConnection, TcpServerConnection,
    TcpConnectionUninitializedException, tcpConnectionTypes,
)
from proxy.common.constants import (
    DEFAULT_PORT, DEFAULT_IPV4_HOSTNAME, DEFAULT_IPV6_HOSTNAME,
)


class TestTcpConnection(unittest.TestCase):
    class TcpConnectionToTest(TcpConnection):

        def __init__(
            self, conn: Optional[TcpOrTlsSocket] = None,
            tag: int = tcpConnectionTypes.CLIENT,
        ) -> None:
            super().__init__(tag)
            self._conn = conn

        @property
        def connection(self) -> TcpOrTlsSocket:
            if self._conn is None:
                raise TcpConnectionUninitializedException()
            return self._conn

    def testThrowsKeyErrorIfNoConn(self) -> None:
        self.conn = TestTcpConnection.TcpConnectionToTest()
        with self.assertRaises(TcpConnectionUninitializedException):
            self.conn.send(b'dummy')
        with self.assertRaises(TcpConnectionUninitializedException):
            self.conn.recv()
        with self.assertRaises(TcpConnectionUninitializedException):
            self.conn.close()

    def testClosesIfNotClosed(self) -> None:
        _conn = mock.MagicMock()
        self.conn = TestTcpConnection.TcpConnectionToTest(_conn)
        self.conn.close()
        _conn.close.assert_called()
        self.assertTrue(self.conn.closed)

    def testNoOpIfAlreadyClosed(self) -> None:
        _conn = mock.MagicMock()
        self.conn = TestTcpConnection.TcpConnectionToTest(_conn)
        self.conn.closed = True
        self.conn.close()
        _conn.close.assert_not_called()
        self.assertTrue(self.conn.closed)

    def testFlushReturnsIfNoBuffer(self) -> None:
        _conn = mock.MagicMock()
        self.conn = TestTcpConnection.TcpConnectionToTest(_conn)
        self.conn.flush()
        self.assertTrue(not _conn.send.called)

    @mock.patch('socket.socket')
    def testTcpServerEstablishesIPv6Connection(
            self, mock_socket: mock.Mock,
    ) -> None:
        conn = TcpServerConnection(
            str(DEFAULT_IPV6_HOSTNAME), DEFAULT_PORT,
        )
        conn.connect()
        mock_socket.assert_called()
        mock_socket.return_value.connect.assert_called_with(
            (str(DEFAULT_IPV6_HOSTNAME), DEFAULT_PORT, 0, 0),
        )

    @mock.patch('proxy.core.connection.server.new_socket_connection')
    def testTcpServerWillNotIgnoreDoubleConnectAttemptsSilently(
            self,
            mock_new_socket_connection: mock.Mock,
    ) -> None:
        conn = TcpServerConnection(
            str(DEFAULT_IPV6_HOSTNAME), DEFAULT_PORT,
        )
        conn.connect()
        with self.assertRaises(AssertionError):
            conn.connect()
        mock_new_socket_connection.assert_called_once()

    @mock.patch('socket.socket')
    def testTcpServerEstablishesIPv4Connection(
            self, mock_socket: mock.Mock,
    ) -> None:
        conn = TcpServerConnection(
            str(DEFAULT_IPV4_HOSTNAME), DEFAULT_PORT,
        )
        conn.connect()
        mock_socket.assert_called()
        mock_socket.return_value.connect.assert_called_with(
            (str(DEFAULT_IPV4_HOSTNAME), DEFAULT_PORT),
        )

    @mock.patch('proxy.core.connection.server.new_socket_connection')
    def testTcpServerConnectionProperty(
            self,
            mock_new_socket_connection: mock.Mock,
    ) -> None:
        conn = TcpServerConnection(
            str(DEFAULT_IPV6_HOSTNAME), DEFAULT_PORT,
        )
        conn.connect()
        self.assertEqual(
            conn.connection,
            mock_new_socket_connection.return_value,
        )

    def testTcpServerRaisesTcpConnectionUninitializedException(self) -> None:
        conn = TcpServerConnection(
            str(DEFAULT_IPV6_HOSTNAME), DEFAULT_PORT,
        )
        with self.assertRaises(TcpConnectionUninitializedException):
            _ = conn.connection

    def testTcpClientRaisesTcpConnectionUninitializedException(self) -> None:
        _conn = mock.MagicMock()
        _addr = mock.MagicMock()
        conn = TcpClientConnection(_conn, _addr)
        conn._conn = None
        with self.assertRaises(TcpConnectionUninitializedException):
            _ = conn.connection

    def testTcpClientLocalPortIPv4(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
            server_sock.bind(('127.0.0.1', 0))
            server_sock.listen(1)
            listening_port = server_sock.getsockname()[1]
            with socket.create_connection(('127.0.0.1', listening_port)):
                accepted_sock, client_addr = server_sock.accept()
                with accepted_sock:
                    conn = TcpClientConnection(accepted_sock, client_addr)
                    self.assertEqual(conn.local_port, listening_port)
                    self.assertNotEqual(conn.local_port, client_addr[1])

    def testTcpClientLocalPortMultiPort(self) -> None:
        with contextlib.ExitStack() as stack:
            server_a = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            server_b = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            server_a.bind(('127.0.0.1', 0))
            server_b.bind(('127.0.0.1', 0))
            server_a.listen(1)
            server_b.listen(1)
            port_a = server_a.getsockname()[1]
            port_b = server_b.getsockname()[1]
            stack.enter_context(socket.create_connection(('127.0.0.1', port_a)))
            stack.enter_context(socket.create_connection(('127.0.0.1', port_b)))
            sock_a = stack.enter_context(server_a.accept()[0])
            sock_b = stack.enter_context(server_b.accept()[0])
            addr_a = sock_a.getpeername()
            addr_b = sock_b.getpeername()
            self.assertEqual(TcpClientConnection(sock_a, addr_a).local_port, port_a)
            self.assertEqual(TcpClientConnection(sock_b, addr_b).local_port, port_b)

    def testTcpClientLocalPortIPv6(self) -> None:
        try:
            server_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        except OSError:
            self.skipTest('IPv6 not available')
        with server_sock:
            try:
                server_sock.bind(('::1', 0))
            except OSError:
                self.skipTest('IPv6 loopback not available')
            server_sock.listen(1)
            listening_port = server_sock.getsockname()[1]
            with socket.create_connection(('::1', listening_port)):
                accepted_sock, client_addr = server_sock.accept()
                with accepted_sock:
                    conn = TcpClientConnection(accepted_sock, client_addr[:2])
                    self.assertEqual(conn.local_port, listening_port)

    def testTcpClientLocalPortUnixSocketIsNone(self) -> None:
        _conn = mock.MagicMock()
        conn = TcpClientConnection(_conn, addr=None)
        self.assertIsNone(conn.local_port)
        _conn.getsockname.assert_not_called()

    def testTcpClientLocalPortNonTupleSocknameIsNone(self) -> None:
        _conn = mock.MagicMock()
        _conn.getsockname.return_value = 'unix-domain-socket.sock'
        conn = TcpClientConnection(_conn, ('127.0.0.1', 12345))
        self.assertIsNone(conn.local_port)

    def testTcpClientLocalPortRaisesIfUninitialized(self) -> None:
        _conn = mock.MagicMock()
        conn = TcpClientConnection(_conn, ('127.0.0.1', 12345))
        conn._conn = None
        with self.assertRaises(TcpConnectionUninitializedException):
            _ = conn.local_port
