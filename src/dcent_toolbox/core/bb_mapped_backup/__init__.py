# SPDX-License-Identifier: GPL-3.0-only
"""BBB compact backup integrity and Linux ordinary-file publication.

These APIs neither discover a device nor grant capture, install or restore
permission. Callers supply authenticated exact unit/source/map bindings.
Integrity of a record alone never proves its publication was durable.
"""
from .contract import BODY_BYTES, PAGES, SCHEMA
from .record import encode as encode_record
from .reader import inspect_bytes as inspect_record_bytes, read as read_record
from .producer import publish as publish_record

__all__ = ["BODY_BYTES", "PAGES", "SCHEMA", "encode_record",
           "inspect_record_bytes", "read_record", "publish_record"]
