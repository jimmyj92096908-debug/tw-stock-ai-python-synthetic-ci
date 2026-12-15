"""R117 source-only candidate: preparation lifecycle, no native backend.

Python standard library only. An externally reviewed ctypes backend is a
future dependency. No process creation, resume, DLL load or executable CLI.
Do not import or execute in a research environment before qualification.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional, Protocol


class Stage(Enum):
    INVALID_STATE = "invalid_state"
    INVALID_LIMITS = "invalid_limits"
    CREATE_JOB = "create_job"
    HANDLE_FLAGS = "handle_flags"
    CONFIGURE_JOB = "configure_job"
    READBACK_JOB = "readback_job"
    READBACK_MISMATCH = "readback_mismatch"
    SIZE_ATTRIBUTES = "size_attributes"
    ALLOCATE_ATTRIBUTES = "allocate_attributes"
    INITIALIZE_ATTRIBUTES = "initialize_attributes"
    SET_JOB_ATTRIBUTE = "set_job_attribute"
    PREPARED = "prepared"
    BACKEND_EXCEPTION = "backend_exception"


class Release(Enum):
    NOT_ATTEMPTED = "not_attempted"
    NOT_NEEDED = "not_needed"
    RETURNED_SUCCESS = "returned_success"
    RETURNED_FAILURE = "returned_failure"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Reply:
    # Backend must capture native last-error immediately, before any other call.
    ok: bool
    value: Any = None
    error: Optional[int] = None


# Semantic flags, NOT numeric Win32 constants or an ABI declaration.
EXACT_FLAGS = frozenset(("KILL_ON_JOB_CLOSE", "JOB_MEMORY", "ACTIVE_PROCESS"))


@dataclass(frozen=True)
class Limits:
    commit_bytes: int
    active_processes: int
    flags: frozenset = EXACT_FLAGS


@dataclass(frozen=True)
class Readback:
    limits: Limits
    exact_native_size: bool  # must be independently checked by future adapter


class PreparationBackend(Protocol):
    """Unimplemented adapter contract, not a permission or trust boundary.

    All ownership transfers must be explicit. A successful allocation/init
    returns a non-None opaque owner; a failed return transfers no ownership.
    Exceptions may be ambiguous and require quarantine. No retries.
    update_job_attribute must retain stable native HANDLE-array storage until
    delete_attributes returns. The adapter must not expose borrowed pointers.
    """
    def create_unnamed_job(self) -> Reply: ...
    def handle_flags(self, job: Any) -> Reply: ...
    def configure(self, job: Any, limits: Limits) -> Reply: ...
    def readback(self, job: Any) -> Reply: ...
    def size_attributes(self) -> Reply: ...  # expected false, error 122, bytes
    def process_heap(self) -> Reply: ...
    def allocate(self, heap: Any, size: int) -> Reply: ...
    def initialize_attributes(self, storage: Any, size: int) -> Reply: ...
    def update_job_attribute(self, attributes: Any, job: Any) -> Reply: ...
    def delete_attributes(self, attributes: Any) -> None: ...  # void native API
    def free_storage(self, heap: Any, storage: Any) -> Reply: ...
    def close_job(self, job: Any) -> Reply: ...


@dataclass(frozen=True)
class Cleanup:
    attempted: bool = False
    attribute_delete_invoked: bool = False
    attribute_delete_returned: bool = False
    attribute_storage: Release = Release.NOT_ATTEMPTED
    job_handle: Release = Release.NOT_ATTEMPTED
    attribute_free_error: Optional[int] = None
    job_close_error: Optional[int] = None
    ownership_uncertain: bool = False

    def release_calls_ok(self) -> bool:
        acceptable = (Release.NOT_NEEDED, Release.RETURNED_SUCCESS)
        return (self.attempted and not self.ownership_uncertain
                and self.attribute_storage in acceptable
                and self.job_handle in acceptable)


@dataclass(frozen=True)
class Preparation:
    stage: Stage
    error: Optional[int] = None
    cleanup: Cleanup = Cleanup()
    failed_operation: Optional[Stage] = None

    def prepared(self) -> bool:
        return self.stage is Stage.PREPARED


class JobListPreparation:
    """Single-owner, externally serialized candidate. Not thread-safe.

    Explicit close required; no destructor calls into DLLs during interpreter
    shutdown. Abandonment is NOT qualified; a future native supervisor must
    prove recovery. Python privacy/copy guards are not a security boundary.
    """
    def __init__(self, backend: PreparationBackend):
        self._backend = backend
        self._state = "fresh"
        self._job = self._heap = self._storage = self._attributes = None
        self._uncertain = False
        self._close_result = Cleanup()

    def __copy__(self):
        raise TypeError("single-owner object")

    def __deepcopy__(self, memo):
        raise TypeError("single-owner object")

    def __reduce_ex__(self, protocol):
        raise TypeError("single-owner object")

    def is_prepared(self) -> bool:
        return self._state == "prepared"

    def _fail(self, stage, error=None, failed_operation=None):
        return Preparation(stage, error, self.close(), failed_operation)

    def prepare(self, commit_bytes: int, active_processes: int) -> Preparation:
        if self._state != "fresh":
            return self._fail(Stage.INVALID_STATE, 87)
        self._state = "building"
        # Candidate x64/DWORD representability checks, not resource approvals.
        if (type(commit_bytes) is not int or type(active_processes) is not int
                or not 0 < commit_bytes < 2**64
                or not 0 < active_processes < 2**32):
            return self._fail(Stage.INVALID_LIMITS, 87)
        limits = Limits(commit_bytes, active_processes)
        b = self._backend
        stage = Stage.CREATE_JOB
        try:
            r = b.create_unnamed_job()
            if r.ok is not True:
                return self._fail(stage, r.error)
            self._job = r.value
            if self._job is None:
                self._uncertain = True
                return self._fail(stage, 13)
            stage = Stage.HANDLE_FLAGS
            r = b.handle_flags(self._job)
            if r.ok is not True:
                return self._fail(stage, r.error)
            if type(r.value) is not int or r.value != 0:
                return self._fail(stage, 13)
            stage = Stage.CONFIGURE_JOB
            r = b.configure(self._job, limits)
            if r.ok is not True:
                return self._fail(stage, r.error)
            stage = Stage.READBACK_JOB
            r = b.readback(self._job)
            if r.ok is not True:
                return self._fail(stage, r.error)
            if (not isinstance(r.value, Readback)
                    or r.value.exact_native_size is not True
                    or not isinstance(r.value.limits, Limits)
                    or type(r.value.limits.commit_bytes) is not int
                    or type(r.value.limits.active_processes) is not int
                    or type(r.value.limits.flags) is not frozenset
                    or r.value.limits != limits):
                return self._fail(Stage.READBACK_MISMATCH, 13)
            stage = Stage.SIZE_ATTRIBUTES
            r = b.size_attributes()
            if r.ok is not False or r.error != 122:
                return self._fail(stage, r.error if r.error not in (None, 0) else 13)
            # Same 64 KiB LOCAL attribute-allocation bound as R113, not a
            # research memory limit or a replacement for native isolation.
            if type(r.value) is not int or not 0 < r.value <= 65536:
                return self._fail(stage, 13)
            size = r.value
            stage = Stage.ALLOCATE_ATTRIBUTES
            r = b.process_heap()
            if r.ok is not True or r.value is None:
                return self._fail(stage, 6)
            self._heap = r.value
            r = b.allocate(self._heap, size)
            if r.ok is not True:
                return self._fail(stage, 8)
            self._storage = r.value
            if self._storage is None:
                self._uncertain = True
                return self._fail(stage, 13)
            stage = Stage.INITIALIZE_ATTRIBUTES
            r = b.initialize_attributes(self._storage, size)
            if r.ok is not True:
                return self._fail(stage, r.error)
            self._attributes = r.value
            if self._attributes is None:
                self._uncertain = True
                return self._fail(stage, 13)
            stage = Stage.SET_JOB_ATTRIBUTE
            r = b.update_job_attribute(self._attributes, self._job)
            if r.ok is not True:
                return self._fail(stage, r.error)
            self._state = "prepared"
            return Preparation(Stage.PREPARED, 0)
        except Exception:
            # Do not invent a Win32 error or assume no acquisition occurred.
            self._uncertain = True
            return self._fail(Stage.BACKEND_EXCEPTION, failed_operation=stage)

    def close(self) -> Cleanup:
        if self._state == "closed":
            return self._close_result
        self._state = "closed"  # terminal, even on ambiguous failure
        deleted = returned = False
        free = job = Release.NOT_NEEDED
        free_error = job_error = None
        # If adapter raised during acquisition, ownership may be ambiguous;
        # quarantine retained owners instead of freeing potentially live data.
        if self._uncertain:
            self._close_result = Cleanup(
                attempted=True, attribute_storage=Release.UNKNOWN,
                job_handle=Release.UNKNOWN, ownership_uncertain=True)
            return self._close_result
        if self._attributes is not None:
            deleted = True
            try:
                self._backend.delete_attributes(self._attributes)
                returned = True  # invocation returned, NOT kernel proof
            except Exception:
                self._uncertain = True
                self._close_result = Cleanup(
                    True, deleted, False, Release.UNKNOWN, Release.UNKNOWN,
                    ownership_uncertain=True)
                return self._close_result
            self._attributes = None
        if self._storage is not None:
            try:
                r = self._backend.free_storage(self._heap, self._storage)
                free = (Release.RETURNED_SUCCESS if r.ok is True
                        else Release.RETURNED_FAILURE)
                if free is Release.RETURNED_FAILURE:
                    free_error = r.error
            except Exception:
                free = Release.UNKNOWN
                self._uncertain = True
            if free is Release.RETURNED_SUCCESS:
                self._storage = None
        if self._job is not None:
            try:
                r = self._backend.close_job(self._job)
                job = (Release.RETURNED_SUCCESS if r.ok is True
                       else Release.RETURNED_FAILURE)
                if job is Release.RETURNED_FAILURE:
                    job_error = r.error
            except Exception:
                job = Release.UNKNOWN
                self._uncertain = True
            if job is Release.RETURNED_SUCCESS:
                self._job = None
        self._close_result = Cleanup(True, deleted, returned, free, job,
                                     free_error, job_error, self._uncertain)
        return self._close_result
