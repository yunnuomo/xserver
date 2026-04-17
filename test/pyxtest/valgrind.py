# SPDX-License-Identifier: MIT
#
# Valgrind XML output parser for extracting memory errors.

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ValgrindError:
    """Represents a single valgrind error extracted from XML output."""

    kind: str  # e.g. "InvalidRead", "InvalidWrite"
    what: str  # human-readable description
    stack_frames: list[tuple[str, str | None, str | None]]  # (func, file, line)

    def __str__(self):
        lines = [f"{self.kind}: {self.what}"]
        for func, srcfile, line in self.stack_frames[:8]:
            loc = f" ({srcfile}:{line})" if srcfile else ""
            lines.append(f"    at {func}{loc}")
        return "\n".join(lines)

    @classmethod
    def from_xml(cls, xml_path: Path) -> list[ValgrindError]:
        """Parse valgrind XML output and return a list of ValgrindError."""
        if not xml_path.is_file():
            return []

        try:
            tree = ET.parse(xml_path)
        except ET.ParseError:
            return []

        errors = []
        root = tree.getroot()

        for error_elem in root.iter("error"):
            kind_elem = error_elem.find("kind")
            kind = kind_elem.text if kind_elem is not None else "Unknown"
            assert kind is not None

            what_elem = error_elem.find("what")
            if what_elem is None:
                what_elem = error_elem.find("xwhat/text")
            what = what_elem.text if what_elem is not None else "Unknown error"
            assert what is not None

            frames = []
            stack_elem = error_elem.find("stack")
            if stack_elem is not None:
                for frame in stack_elem.iter("frame"):
                    fn = frame.findtext("fn", "???")
                    srcfile = frame.findtext("file", "")
                    line = frame.findtext("line", "")
                    frames.append((fn, srcfile, line))

            errors.append(ValgrindError(kind, what, frames))

        return errors
