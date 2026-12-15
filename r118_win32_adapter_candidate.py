"""SOURCE ONLY / NOT_RUN. Windows x64 preparation adapter for R117.
No process creation, resume, worker command, CLI or import-time DLL loading.
Native calls require separate approved isolation; this is not an authority gate.
"""
import ctypes as ct
import sys
import platform
from dataclasses import dataclass
from r117_job_list_lifecycle_candidate import Reply, Limits, Readback, EXACT_FLAGS

# Windows LLP64: DWORD and BOOL are 32 bits even on x64. No c_long.
DWORD = ct.c_uint32
BOOL = ct.c_int32
SIZE_T = ct.c_size_t
HANDLE = ct.c_void_p
PVOID = ct.c_void_p
LARGE_INTEGER = ct.c_int64  # QuadPart representation, candidate ABI


class BasicLimits(ct.Structure):
    _fields_ = [
        ('PerProcessUserTimeLimit', LARGE_INTEGER),
        ('PerJobUserTimeLimit', LARGE_INTEGER),
        ('LimitFlags', DWORD),
        ('MinimumWorkingSetSize', SIZE_T),
        ('MaximumWorkingSetSize', SIZE_T),
        ('ActiveProcessLimit', DWORD),
        ('Affinity', SIZE_T),
        ('PriorityClass', DWORD),
        ('SchedulingClass', DWORD),
    ]


class IoCounters(ct.Structure):
    _fields_ = [(name, ct.c_uint64) for name in (
        'ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
        'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]


class ExtendedLimits(ct.Structure):
    _fields_ = [('BasicLimitInformation', BasicLimits), ('IoInfo', IoCounters),
                ('ProcessMemoryLimit', SIZE_T), ('JobMemoryLimit', SIZE_T),
                ('PeakProcessMemoryUsed', SIZE_T), ('PeakJobMemoryUsed', SIZE_T)]


# Candidate header-derived constants; local installed SDK not verified.
FLAGS = {'ACTIVE_PROCESS': 0x8, 'JOB_MEMORY': 0x200, 'KILL_ON_JOB_CLOSE': 0x2000}
FLAG_MASK = 0x2208
EXTENDED_LIMIT_INFORMATION = 9
JOB_LIST = 0x0002000D
HEAP_ZERO_MEMORY = 8
ERROR_INVALID_DATA = 13
ERROR_NOT_ENOUGH_MEMORY = 8  # local classification, not native last-error
MAX_ATTRIBUTE_BYTES = 65536


def _check_candidate_layout():
    # These are derived x64 expectations, not measurements from a Windows SDK.
    if (ct.sizeof(DWORD), ct.sizeof(BOOL), ct.sizeof(SIZE_T), ct.sizeof(HANDLE)) != (4, 4, 8, 8):
        raise RuntimeError('unsupported scalar ABI')
    for typ, size, offsets in (
        (BasicLimits, 64, (0, 8, 16, 24, 32, 40, 48, 56, 60)),
        (IoCounters, 48, (0, 8, 16, 24, 32, 40)),
        (ExtendedLimits, 144, (0, 64, 112, 120, 128, 136)),
    ):
        if (ct.sizeof(typ) != size or ct.alignment(typ) != 8 or
                tuple(getattr(typ, name).offset for name, _ in typ._fields_) != offsets):
            raise RuntimeError('candidate structure ABI mismatch')


@dataclass(eq=False)
class _AttributeOwner:
    storage: int
    handles: object = None
    initialized: bool = False
    delete_attempted: bool = False
    update_attempted: bool = False


class Win32PreparationBackend:
    """Single-owner, serialized candidate; no security boundary or fallback.

    Ownership registry keeps the JOB_LIST array alive through deletion, including
    uncertain failures. Explicit close required; no destructor invokes Win32.
    Constructor loads only system32 kernel32, but is NOT approved to run yet.
    """
    def __init__(self):
        if (sys.platform != 'win32' or platform.machine().upper() not in ('AMD64', 'X86_64')
                or sys.getwindowsversion().major < 10):
            raise RuntimeError('Windows x64 / Windows 10+ required')
        _check_candidate_layout()
        self._dll = ct.WinDLL('kernel32.dll', use_last_error=True, winmode=0x800)
        self._job = None
        self._job_close_attempted = False
        self._heap = None
        self._storage = None
        self._size = None
        self._free_attempted = False
        self._owner = None
        self._bind()

    def _bind(self):
        pd = ct.POINTER(DWORD)
        ps = ct.POINTER(SIZE_T)
        # Enum represented by signed 32-bit C int. Opaque pointers never dereferenced.
        signatures = (
            ('CreateJobObjectW', HANDLE, (PVOID, ct.c_wchar_p)),
            ('GetHandleInformation', BOOL, (HANDLE, pd)),
            ('SetInformationJobObject', BOOL, (HANDLE, ct.c_int32, PVOID, DWORD)),
            ('QueryInformationJobObject', BOOL, (HANDLE, ct.c_int32, PVOID, DWORD, pd)),
            ('InitializeProcThreadAttributeList', BOOL, (PVOID, DWORD, DWORD, ps)),
            ('GetProcessHeap', HANDLE, ()),
            ('HeapAlloc', PVOID, (HANDLE, DWORD, SIZE_T)),
            ('UpdateProcThreadAttribute', BOOL, (PVOID, DWORD, SIZE_T, PVOID, SIZE_T, PVOID, ps)),
            ('DeleteProcThreadAttributeList', None, (PVOID,)),
            ('HeapFree', BOOL, (HANDLE, DWORD, PVOID)),
            ('CloseHandle', BOOL, (HANDLE,)),
        )
        for name, restype, argtypes in signatures:
            fn = getattr(self._dll, name)
            fn.restype, fn.argtypes = restype, argtypes

    def _call(self, name, *args):
        ct.set_last_error(0)
        result = getattr(self._dll, name)(*args)
        error = ct.get_last_error()  # immediately after call; private ctypes copy
        return result, error

    def _require_job(self, job):
        if type(job) is not int or not job or job != self._job or self._job_close_attempted:
            raise RuntimeError('invalid job ownership')

    def create_unnamed_job(self):
        if self._job is not None or self._job_close_attempted:
            raise RuntimeError('job already acquired or terminal')
        value, error = self._call('CreateJobObjectW', None, None)
        if not value:
            return Reply(False, error=error)
        self._job = value
        return Reply(True, value, 0)

    def handle_flags(self, job):
        self._require_job(job)
        flags = DWORD()
        ok, error = self._call('GetHandleInformation', job, ct.byref(flags))
        return Reply(bool(ok), flags.value if ok else None, 0 if ok else error)

    def configure(self, job, limits):
        self._require_job(job)
        if (not isinstance(limits, Limits) or limits.flags != EXACT_FLAGS or
                type(limits.commit_bytes) is not int or not 0 < limits.commit_bytes < 2**64 or
                type(limits.active_processes) is not int or not 0 < limits.active_processes < 2**32):
            raise ValueError('invalid representable limits')
        info = ExtendedLimits()
        info.BasicLimitInformation.LimitFlags = FLAG_MASK
        info.BasicLimitInformation.ActiveProcessLimit = limits.active_processes
        info.JobMemoryLimit = limits.commit_bytes
        ok, error = self._call('SetInformationJobObject', job, EXTENDED_LIMIT_INFORMATION,
                               ct.byref(info), ct.sizeof(info))
        return Reply(bool(ok), error=0 if ok else error)

    def readback(self, job):
        self._require_job(job)
        info, returned = ExtendedLimits(), DWORD()
        ok, error = self._call('QueryInformationJobObject', job, EXTENDED_LIMIT_INFORMATION,
                               ct.byref(info), ct.sizeof(info), ct.byref(returned))
        if not ok:
            return Reply(False, error=error)
        raw = info.BasicLimitInformation.LimitFlags
        names = {name for name, flag in FLAGS.items() if raw & flag}
        if raw & ~FLAG_MASK:
            names.add('UNKNOWN_NATIVE_FLAGS')  # exact R117 comparison must reject
        observed = Limits(info.JobMemoryLimit, info.BasicLimitInformation.ActiveProcessLimit, frozenset(names))
        return Reply(True, Readback(observed, returned.value == ct.sizeof(info)), 0)

    def size_attributes(self):
        size = SIZE_T()
        ok, error = self._call('InitializeProcThreadAttributeList', None, 1, 0, ct.byref(size))
        return Reply(bool(ok), size.value, 0 if ok else error)

    def process_heap(self):
        heap, error = self._call('GetProcessHeap')
        if not heap:
            return Reply(False, error=error)
        self._heap = heap  # borrowed; never CloseHandle/HeapDestroy
        return Reply(True, heap, 0)

    def allocate(self, heap, size):
        if (not heap or heap != self._heap or self._storage is not None or self._free_attempted or
                type(size) is not int or not 0 < size <= MAX_ATTRIBUTE_BYTES):
            raise RuntimeError('invalid allocation state')
        ptr, _ = self._call('HeapAlloc', heap, HEAP_ZERO_MEMORY, size)
        if not ptr:
            # HeapAlloc does not promise last-error; local classification only.
            return Reply(False, error=ERROR_NOT_ENOUGH_MEMORY)
        self._storage, self._size = ptr, size
        return Reply(True, ptr, 0)

    def initialize_attributes(self, storage, size):
        if not storage or storage != self._storage or size != self._size or self._owner is not None or self._free_attempted:
            raise RuntimeError('invalid attribute storage')
        owner = _AttributeOwner(storage)
        self._owner = owner  # retained even if native call raises ambiguously
        actual = SIZE_T(size)
        ok, error = self._call('InitializeProcThreadAttributeList', storage, 1, 0, ct.byref(actual))
        if not ok:
            self._owner = None
            return Reply(False, error=error)
        owner.initialized = True
        # No undocumented requirement that actual == size. Unexpected growth is ambiguous.
        if actual.value > size:
            raise RuntimeError('unexpected attribute size after init')
        return Reply(True, owner, 0)

    def update_job_attribute(self, attributes, job):
        self._require_job(job)
        if (attributes is None or attributes is not self._owner or not attributes.initialized or
                attributes.delete_attempted or attributes.update_attempted):
            raise RuntimeError('invalid attribute state')
        attributes.handles = (HANDLE * 1)(job)
        attributes.update_attempted = True
        ok, error = self._call('UpdateProcThreadAttribute', attributes.storage, 0, JOB_LIST,
                               ct.byref(attributes.handles), ct.sizeof(attributes.handles), None, None)
        return Reply(bool(ok), error=0 if ok else error)

    def delete_attributes(self, attributes):
        if attributes is None or attributes is not self._owner or not attributes.initialized or attributes.delete_attempted:
            raise RuntimeError('invalid delete state')
        attributes.delete_attempted = True
        self._call('DeleteProcThreadAttributeList', attributes.storage)  # void, no success status
        attributes.initialized = False
        attributes.handles = None  # only after call returned
        self._owner = None

    def free_storage(self, heap, storage):
        if (not storage or storage != self._storage or heap != self._heap or
                self._owner is not None or self._free_attempted):
            raise RuntimeError('invalid free state')
        self._free_attempted = True
        ok, error = self._call('HeapFree', heap, 0, storage)
        if ok:
            self._storage = self._size = None
        return Reply(bool(ok), error=0 if ok else error)

    def close_job(self, job):
        self._require_job(job)
        if self._owner is not None:
            raise RuntimeError('attribute ownership unresolved')
        self._job_close_attempted = True
        ok, error = self._call('CloseHandle', job)
        if ok:
            self._job = None
        return Reply(bool(ok), error=0 if ok else error)
