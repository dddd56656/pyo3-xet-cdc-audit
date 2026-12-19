from typing import TypedDict

class ChunkInfo(TypedDict):
    offset: int
    length: int
    hash: str

class FixedCompareStats(TypedDict):
    chunk_size: int
    old_bytes: int
    new_bytes: int
    old_chunks: int
    new_chunks: int
    unique_bytes_union: int
    shared_bytes: int
    delta_bytes: int
    dedup_ratio: float

class FastCdcCompareStats(TypedDict):
    min_size: int
    avg_size: int
    max_size: int
    old_bytes: int
    new_bytes: int
    old_chunks: int
    new_chunks: int
    unique_bytes_union: int
    shared_bytes: int
    delta_bytes: int
    dedup_ratio: float

class CompareReport(TypedDict):
    fixed: FixedCompareStats
    fastcdc: FastCdcCompareStats
    delta_reduction_bytes: int
    delta_reduction_ratio: float

class FileAuditMeta(TypedDict):
    path: str
    size_bytes: int
    fixed_chunks: int
    fastcdc_chunks: int

class AuditModeSummary(TypedDict):
    unique_bytes: int
    duplicate_bytes: int
    dedup_ratio: float
    unique_chunks: int
    shared_chunks: int

class AuditReport(TypedDict):
    file_count: int
    total_bytes: int
    fixed_chunk_size: int
    min_size: int
    avg_size: int
    max_size: int
    per_file: list[FileAuditMeta]
    fixed: AuditModeSummary
    fastcdc: AuditModeSummary
    cdc_extra_savings_bytes: int

def chunk_bytes(
    data: bytes,
    min_size: int = 16384,
    avg_size: int = 65536,
    max_size: int = 262144,
) -> list[ChunkInfo]: ...

def chunk_file(
    path: str,
    min_size: int = 16384,
    avg_size: int = 65536,
    max_size: int = 262144,
    max_file_bytes: int = 268435456,
) -> list[ChunkInfo]: ...

def fixed_chunk_bytes(
    data: bytes,
    chunk_size: int = 65536,
) -> list[ChunkInfo]: ...

def compare_dedup(
    old_data: bytes,
    new_data: bytes,
    min_size: int = 16384,
    avg_size: int = 65536,
    max_size: int = 262144,
) -> CompareReport: ...

def audit_files(
    paths: list[str],
    min_size: int = 16384,
    avg_size: int = 65536,
    max_size: int = 262144,
    max_file_bytes: int = 268435456,
) -> AuditReport: ...
