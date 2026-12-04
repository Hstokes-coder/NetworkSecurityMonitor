"""Start the MCP server on stdio (launched by an MCP client such as Claude Code)."""

import logging
import sys

from django.core.management.base import BaseCommand

from monitor.mcp_server import build_server


class Command(BaseCommand):
    help = 'Run the Network Security Monitor MCP server over stdio.'

    def handle(self, *args, **options):
        # stdout carries the MCP protocol; send all logging to stderr.
        for handler in logging.getLogger().handlers:
            if getattr(handler, 'stream', None) is sys.stdout:
                handler.setStream(sys.stderr)
        build_server().run(transport='stdio')
