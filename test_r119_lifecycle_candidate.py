"""SOURCE ONLY / NOT_RUN. No native adapter, DLL, process or research calls.
Run only in a separately qualified isolated test environment. Expectations are
frozen from R114 and R117's explicit Python contract, not candidate outputs.
"""
from dataclasses import dataclass
import copy
import unittest
from r117_job_list_lifecycle_candidate import (
    JobListPreparation, Reply, Limits, Readback, Stage, Release, Cleanup,
)

BYTES, COUNT, ATTR_BYTES = 8192, 2, 128  # synthetic, never approved caps
FLAGS = frozenset(('KILL_ON_JOB_CLOSE', 'JOB_MEMORY', 'ACTIVE_PROCESS'))
JOB, HEAP, STORAGE, ATTR = object(), object(), object(), object()


@dataclass(frozen=True)
class Case:
    id: str
    fault: str
    stage: Stage
    error: int
    trace: str
    free_fail: bool = False
    close_fail: bool = False
    zero_bytes: bool = False
    zero_count: bool = False
    repeat: bool = False


# Exactly the 26 R114 row IDs. Independent expected call order and error.
CASES = (
    Case('JL02-a', '', Stage.INVALID_LIMITS, 87, '', zero_bytes=True),
    Case('JL02-b', '', Stage.INVALID_LIMITS, 87, '', zero_count=True),
    Case('JL03', '', Stage.INVALID_STATE, 87, 'CFSQZHAIUDRX', repeat=True),
    Case('JL04-a', 'create', Stage.CREATE_JOB, 101, 'C'),
    Case('JL04-b', 'flags', Stage.HANDLE_FLAGS, 102, 'CFX'),
    Case('JL04-c', 'inherit', Stage.HANDLE_FLAGS, 13, 'CFX'),
    Case('JL04-d', 'protect', Stage.HANDLE_FLAGS, 13, 'CFX', close_fail=True),
    Case('JL05', 'set', Stage.CONFIGURE_JOB, 103, 'CFSX'),
    Case('JL06-a', 'query', Stage.READBACK_JOB, 104, 'CFSQX'),
    Case('JL06-b', 'short_read', Stage.READBACK_MISMATCH, 13, 'CFSQX'),
    Case('JL06-c', 'extra_flags', Stage.READBACK_MISMATCH, 13, 'CFSQX'),
    Case('JL06-d', 'wrong_count', Stage.READBACK_MISMATCH, 13, 'CFSQX'),
    Case('JL06-e', 'wrong_commit', Stage.READBACK_MISMATCH, 13, 'CFSQX'),
    Case('JL07-a', 'size_success', Stage.SIZE_ATTRIBUTES, 13, 'CFSQZX'),
    Case('JL07-b', 'size_error', Stage.SIZE_ATTRIBUTES, 105, 'CFSQZX'),
    Case('JL07-c', 'size_zero', Stage.SIZE_ATTRIBUTES, 13, 'CFSQZX'),
    Case('JL07-d', 'size_large', Stage.SIZE_ATTRIBUTES, 13, 'CFSQZX'),
    Case('JL08-a', 'heap', Stage.ALLOCATE_ATTRIBUTES, 6, 'CFSQZHX'),
    Case('JL08-b', 'alloc', Stage.ALLOCATE_ATTRIBUTES, 8, 'CFSQZHAX'),
    Case('JL08-c', 'init', Stage.INITIALIZE_ATTRIBUTES, 106, 'CFSQZHAIRX'),
    Case('JL09', 'update', Stage.SET_JOB_ATTRIBUTE, 107, 'CFSQZHAIUDRX'),
    Case('JL10/14', '', Stage.PREPARED, 0, 'CFSQZHAIUDRX'),
    Case('JL11/16-a', '', Stage.PREPARED, 0, 'CFSQZHAIUDRX', free_fail=True),
    Case('JL11/16-b', '', Stage.PREPARED, 0, 'CFSQZHAIUDRX', close_fail=True),
    Case('JL11/16-c', '', Stage.PREPARED, 0, 'CFSQZHAIUDRX', True, True),
    Case('JL15', '', Stage.INVALID_LIMITS, 87, '', zero_bytes=True, zero_count=True),
)


class FakeBackend:
    def __init__(self, fault='', free_fail=False, close_fail=False, raise_at=''):
        self.fault, self.free_fail, self.close_fail = fault, free_fail, close_fail
        self.raise_at = raise_at
        self.trace, self.violations = [], []
        self.job_live = self.storage_live = self.attr_live = False
        self.update_seen = False

    def record(self, code, valid=True):
        self.trace.append(code)
        # Keep errors outside candidate exception handling; never swallow a
        # failed fake invariant as a legitimate backend exception.
        if not valid:
            self.violations.append(code)
        if self.raise_at == code:
            raise RuntimeError('synthetic ambiguous exception')

    def create_unnamed_job(self):
        self.record('C', not self.job_live)
        if self.fault == 'create':
            return Reply(False, error=101)
        self.job_live = True
        return Reply(True, None if self.fault == 'null_job' else JOB, 0)

    def handle_flags(self, job):
        self.record('F', job is JOB and self.job_live)
        if self.fault == 'flags':
            return Reply(False, error=102)
        return Reply(True, {'inherit': 1, 'protect': 2, 'bool_flags': False}.get(self.fault, 0), 0)

    def configure(self, job, limits):
        self.record('S', job is JOB and self.job_live and limits == Limits(BYTES, COUNT, FLAGS))
        return Reply(False, error=103) if self.fault == 'set' else Reply(True, error=0)

    def readback(self, job):
        self.record('Q', job is JOB and self.job_live)
        if self.fault == 'query':
            return Reply(False, error=104)
        # Scripted independent values, not an echo of configure().
        flags = FLAGS | {'BREAKAWAY_OK'} if self.fault == 'extra_flags' else FLAGS
        if self.fault == 'mutable_flags':
            flags = set(FLAGS)
        limits = Limits(BYTES + (self.fault == 'wrong_commit'),
                        COUNT + (self.fault == 'wrong_count'), flags)
        exact = 1 if self.fault == 'nonbool_exact' else self.fault != 'short_read'
        return Reply(True, Readback(limits, exact), 0)

    def size_attributes(self):
        self.record('Z', self.job_live and not self.storage_live)
        if self.fault == 'size_success':
            return Reply(True, ATTR_BYTES, 0)
        if self.fault == 'size_error':
            return Reply(False, ATTR_BYTES, 105)
        size = {'size_zero': 0, 'size_large': 65537, 'bool_size': True}.get(self.fault, ATTR_BYTES)
        return Reply(False, size, 122)

    def process_heap(self):
        self.record('H', self.job_live)
        return Reply(False, error=6) if self.fault == 'heap' else Reply(True, HEAP, 0)

    def allocate(self, heap, size):
        self.record('A', heap is HEAP and size == ATTR_BYTES and not self.storage_live)
        if self.fault == 'alloc':
            return Reply(False, error=8)
        self.storage_live = True
        return Reply(True, None if self.fault == 'null_storage' else STORAGE, 0)

    def initialize_attributes(self, storage, size):
        self.record('I', storage is STORAGE and size == ATTR_BYTES and self.storage_live and not self.attr_live)
        if self.fault == 'init':
            return Reply(False, error=106)
        self.attr_live = True
        return Reply(True, None if self.fault == 'null_attr' else ATTR, 0)

    def update_job_attribute(self, attributes, job):
        self.record('U', attributes is ATTR and job is JOB and self.attr_live and self.job_live and not self.update_seen)
        self.update_seen = True
        return Reply(False, error=107) if self.fault == 'update' else Reply(True, error=0)

    def delete_attributes(self, attributes):
        self.record('D', attributes is ATTR and self.attr_live and self.storage_live and self.job_live)
        self.attr_live = False

    def free_storage(self, heap, storage):
        self.record('R', heap is HEAP and storage is STORAGE and self.storage_live and not self.attr_live)
        if self.free_fail:
            return Reply(False, error=108)
        self.storage_live = False
        return Reply(True, error=0)

    def close_job(self, job):
        self.record('X', job is JOB and self.job_live and not self.attr_live)
        if self.close_fail:
            return Reply(False, error=109)
        self.job_live = False
        return Reply(True, error=0)


class LifecycleCases(unittest.TestCase):
    def check_unattempted(self, c):
        self.assertEqual(c, Cleanup())
        self.assertFalse(c.release_calls_ok())

    def test_r114_26_rows(self):
        for c in CASES:
            with self.subTest(id=c.id):
                b = FakeBackend(c.fault, c.free_fail, c.close_fail)
                p = JobListPreparation(b)
                r = p.prepare(0 if c.zero_bytes else BYTES, 0 if c.zero_count else COUNT)
                if c.repeat:
                    self.assertTrue(r.prepared())
                    self.assertTrue(p.is_prepared())
                    self.check_unattempted(r.cleanup)
                    r = p.prepare(BYTES, COUNT)
                self.assertEqual((r.stage, r.error), (c.stage, c.error))
                self.assertEqual(p.is_prepared(), c.stage is Stage.PREPARED)
                self.assertEqual(r.prepared(), c.stage is Stage.PREPARED)
                if r.prepared():
                    self.check_unattempted(r.cleanup)
                cleanup = p.close()
                if not r.prepared():
                    self.assertEqual(cleanup, r.cleanup)
                self.assertTrue(cleanup.attempted)
                self.assertEqual(cleanup.attribute_delete_invoked, 'D' in c.trace)
                self.assertEqual(cleanup.attribute_delete_returned, 'D' in c.trace)
                self.assertIs(cleanup.attribute_storage, Release.RETURNED_FAILURE if c.free_fail else
                              Release.RETURNED_SUCCESS if 'R' in c.trace else Release.NOT_NEEDED)
                self.assertIs(cleanup.job_handle, Release.RETURNED_FAILURE if c.close_fail else
                              Release.RETURNED_SUCCESS if 'X' in c.trace else Release.NOT_NEEDED)
                self.assertEqual(cleanup.attribute_free_error, 108 if c.free_fail else None)
                self.assertEqual(cleanup.job_close_error, 109 if c.close_fail else None)
                self.assertFalse(cleanup.ownership_uncertain)
                self.assertEqual(cleanup.release_calls_ok(), not (c.free_fail or c.close_fail))
                self.assertIs(p.close(), cleanup)
                self.assertFalse(p.is_prepared())
                self.assertEqual(''.join(b.trace), c.trace)
                self.assertEqual(b.violations, [])
                self.assertFalse(b.attr_live)
                self.assertEqual((b.storage_live, b.job_live), (c.free_fail, c.close_fail))

    def test_py01_invalid_types_and_width(self):
        for args in ((True, COUNT), (BYTES, True), (BYTES, 2**32), (2**64, COUNT),
                     (-1, COUNT), (BYTES, -1), (1.0, COUNT), (BYTES, '2')):
            with self.subTest(args=args):
                b = FakeBackend()
                r = JobListPreparation(b).prepare(*args)
                self.assertIs(r.stage, Stage.INVALID_LIMITS)
                self.assertEqual(b.trace, [])

    def test_py02_malformed_readback(self):
        for fault, stage, trace in (
            ('bool_flags', Stage.HANDLE_FLAGS, 'CFX'),
            ('mutable_flags', Stage.READBACK_MISMATCH, 'CFSQX'),
            ('nonbool_exact', Stage.READBACK_MISMATCH, 'CFSQX'),
            ('bool_size', Stage.SIZE_ATTRIBUTES, 'CFSQZX'),
        ):
            with self.subTest(fault=fault):
                b = FakeBackend(fault)
                r = JobListPreparation(b).prepare(BYTES, COUNT)
                self.assertIs(r.stage, stage)
                self.assertEqual(r.error, 13)
                self.assertEqual(''.join(b.trace), trace)
                self.assertEqual(b.violations, [])

    def check_quarantine(self, p, cleanup, b, trace):
        self.assertTrue(cleanup.ownership_uncertain)
        self.assertFalse(cleanup.release_calls_ok())
        self.assertIs(cleanup.attribute_storage, Release.UNKNOWN)
        self.assertIs(cleanup.job_handle, Release.UNKNOWN)
        self.assertIs(p.close(), cleanup)
        self.assertFalse(p.is_prepared())
        self.assertEqual(''.join(b.trace), trace)
        self.assertEqual(b.violations, [])

    def test_py03_missing_owner_on_success(self):
        for fault, stage, trace in (
            ('null_job', Stage.CREATE_JOB, 'C'),
            ('null_storage', Stage.ALLOCATE_ATTRIBUTES, 'CFSQZHA'),
            ('null_attr', Stage.INITIALIZE_ATTRIBUTES, 'CFSQZHAI'),
        ):
            with self.subTest(fault=fault):
                b = FakeBackend(fault)
                p = JobListPreparation(b)
                r = p.prepare(BYTES, COUNT)
                self.assertIs(r.stage, stage)
                self.assertEqual(r.error, 13)
                self.check_quarantine(p, r.cleanup, b, trace)

    def test_py04_exception_during_prepare(self):
        for code, stage, trace in (
            ('C', Stage.CREATE_JOB, 'C'), ('F', Stage.HANDLE_FLAGS, 'CF'),
            ('S', Stage.CONFIGURE_JOB, 'CFS'), ('Q', Stage.READBACK_JOB, 'CFSQ'),
            ('Z', Stage.SIZE_ATTRIBUTES, 'CFSQZ'), ('H', Stage.ALLOCATE_ATTRIBUTES, 'CFSQZH'),
            ('A', Stage.ALLOCATE_ATTRIBUTES, 'CFSQZHA'),
            ('I', Stage.INITIALIZE_ATTRIBUTES, 'CFSQZHAI'),
            ('U', Stage.SET_JOB_ATTRIBUTE, 'CFSQZHAIU'),
        ):
            with self.subTest(code=code):
                b = FakeBackend(raise_at=code)
                p = JobListPreparation(b)
                r = p.prepare(BYTES, COUNT)
                self.assertIs(r.stage, Stage.BACKEND_EXCEPTION)
                self.assertIs(r.failed_operation, stage)
                self.assertIsNone(r.error)
                self.check_quarantine(p, r.cleanup, b, trace)

    def test_py05_delete_exception(self):
        b = FakeBackend(raise_at='D')
        p = JobListPreparation(b)
        self.assertTrue(p.prepare(BYTES, COUNT).prepared())
        c = p.close()
        self.assertTrue(c.attribute_delete_invoked)
        self.assertFalse(c.attribute_delete_returned)
        self.check_quarantine(p, c, b, 'CFSQZHAIUD')

    def test_py06_release_exception(self):
        for code, expected in (('R', (Release.UNKNOWN, Release.RETURNED_SUCCESS)),
                               ('X', (Release.RETURNED_SUCCESS, Release.UNKNOWN))):
            with self.subTest(code=code):
                b = FakeBackend(raise_at=code)
                p = JobListPreparation(b)
                self.assertTrue(p.prepare(BYTES, COUNT).prepared())
                c = p.close()
                self.assertTrue(c.ownership_uncertain)
                self.assertFalse(c.release_calls_ok())
                self.assertEqual((c.attribute_storage, c.job_handle), expected)
                self.assertIs(p.close(), c)
                self.assertEqual(''.join(b.trace), 'CFSQZHAIUDRX')
                self.assertEqual(b.violations, [])

    def test_py07_close_before_prepare(self):
        b = FakeBackend()
        p = JobListPreparation(b)
        c = p.close()
        self.assertTrue(c.release_calls_ok())
        self.assertEqual((c.attribute_storage, c.job_handle), (Release.NOT_NEEDED, Release.NOT_NEEDED))
        r = p.prepare(BYTES, COUNT)
        self.assertIs(r.stage, Stage.INVALID_STATE)
        self.assertIs(r.cleanup, c)
        self.assertEqual(b.trace, [])

    def test_py08_copy_and_serialization_hooks(self):
        p = JobListPreparation(FakeBackend())
        for fn in (copy.copy, copy.deepcopy, lambda x: x.__reduce_ex__(4)):
            with self.subTest(fn=fn):
                with self.assertRaises(TypeError):
                    fn(p)
        # No public borrowed-view API is expected; Python privacy is NOT security.
        self.assertFalse(hasattr(p, 'startup_view'))
        self.assertFalse(p.is_prepared())

# No main entry. Explicit unittest discovery only after test scope qualification.
