"""Shriek Stream 2 — Self-Contained Forensic Pipeline (forensics).

Code-only forensic acquisition, content-addressed SHA-256 indexing, boxed file-type
and polyglot identification, multi-encoding chain unwinding, Perfetto protobuf
dissection, Windows REGF/HvLE carving, read-only DuckDB query seams, and
provenance-enforced timeline fusion.

Evidence binaries, corpus media, SQLite/DuckDB databases, and *.seal directories
live strictly outside this repository.
"""

__all__ = ["dissectors", "pipeline"]
__version__ = "0.2.0"
