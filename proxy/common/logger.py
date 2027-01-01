# -*- coding: utf-8 -*-
"""
    proxy.py
    ~~~~~~~~
    ⚡⚡⚡ Fast, Lightweight, Pluggable, TLS interception capable proxy server focused on
    Network monitoring, controls & Application development, testing, debugging.

    :copyright: (c) 2013-present by Abhinav Singh and contributors.
    :license: BSD, see LICENSE for more details.
"""
import sys
import logging
from typing import Any, Optional

from .constants import DEFAULT_LOG_FILE, DEFAULT_LOG_LEVEL, DEFAULT_LOG_FORMAT


SINGLE_CHAR_TO_LEVEL = {
    'D': 'DEBUG',
    'I': 'INFO',
    'W': 'WARNING',
    'E': 'ERROR',
    'C': 'CRITICAL',
}


def single_char_to_level(char: str) -> Any:
    return getattr(logging, SINGLE_CHAR_TO_LEVEL[char.upper()[0]])


class Logger:
    """Common logging utilities and setup."""

    @staticmethod
    def remove_implicit_default_handler(previous_level: int) -> None:
        """Remove only default logging installed while discovering plugins.

        A module-level logging.info() call invokes basicConfig() if the root
        has no handlers. That default would otherwise prevent setup() from
        honoring the parsed logging options. A plugin's non-default logging
        configuration must remain intact. An explicit basicConfig() call with
        exactly the stock defaults is indistinguishable from the implicit call.
        """
        root = logging.getLogger()
        if len(root.handlers) != 1 or root.level != previous_level:
            return
        handler = root.handlers[0]
        formatter = handler.formatter
        if (
                isinstance(handler, logging.StreamHandler) and
                type(handler) is logging.StreamHandler and
                handler.stream is sys.stderr and
                handler.level == logging.NOTSET and
                not handler.filters and handler.get_name() is None and
                formatter is not None and type(formatter) is logging.Formatter and
                formatter._fmt == logging.BASIC_FORMAT and formatter.datefmt is None
        ):
            root.removeHandler(handler)
            handler.close()

    @staticmethod
    def setup(
            log_file: Optional[str] = DEFAULT_LOG_FILE,
            log_level: str = DEFAULT_LOG_LEVEL,
            log_format: str = DEFAULT_LOG_FORMAT,
    ) -> None:
        if log_file:    # pragma: no cover
            logging.basicConfig(
                filename=log_file,
                filemode='a',
                level=single_char_to_level(log_level),
                format=log_format,
            )
        else:
            logging.basicConfig(
                level=single_char_to_level(log_level),
                format=log_format,
            )
