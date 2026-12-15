"""SOURCE ONLY / NOT_RUN. Adapter logic with scripted Python substitutes.
Never construct the native backend or call an actual WinDLL function here.
Local ctypes objects are synthetic; this cannot validate Windows SDK ABI.
"""
import ctypes as ct
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace
import r118_win32_adapter_candidate as a
from r117_job_list_lifecycle_candidate import Limits, Readback

JOB, HEAP, STORAGE = 0x100, 0x200, 0x300  # opaque fake tokens, never dereference
FLAGS = frozenset(('KILL_ON_JOB_CLOSE', 'JOB_MEMORY', 'ACTIVE_PROCESS'))


def fake_adapter():
    # Bypass the real constructor deliberately. This tests individual adapter
    # methods, not OS detection, DLL resolution or constructor correctness.
    b = object.__new__(a.Win32PreparationBackend)
    b._job = b._heap = b._storage = b._size = b._owner = None
    b._job_close_attempted = b._free_attempted = False
    b._call = Mock(side_effect=AssertionError('unexpected fake call'))
    return b


class AdapterCases(unittest.TestCase):
    def test_ad01_candidate_layout(self):
        # Frozen literal expectations, not an independent installed SDK oracle.
        for typ, size, offsets in ((a.BasicLimits, 64, (0,8,16,24,32,40,48,56,60)),
                                   (a.IoCounters, 48, (0,8,16,24,32,40)),
                                   (a.ExtendedLimits, 144, (0,64,112,120,128,136))):
            with self.subTest(typ=typ.__name__):
                self.assertEqual(ct.sizeof(typ), size)
                self.assertEqual(ct.alignment(typ), 8)
                self.assertEqual(tuple(getattr(typ, name).offset for name, _ in typ._fields_), offsets)
        a._check_candidate_layout()
        with patch.object(a, 'DWORD', ct.c_uint64):
            with self.assertRaises(RuntimeError):
                a._check_candidate_layout()

    def test_ad02_signature_binding(self):
        # Plain objects with writable metadata, no actual function pointer.
        b = fake_adapter()
        sig = {
            'CreateJobObjectW': (ct.c_void_p, (ct.c_void_p, ct.c_wchar_p)),
            'GetHandleInformation': (ct.c_int32, (ct.c_void_p, ct.POINTER(ct.c_uint32))),
            'SetInformationJobObject': (ct.c_int32, (ct.c_void_p, ct.c_int32, ct.c_void_p, ct.c_uint32)),
            'QueryInformationJobObject': (ct.c_int32, (ct.c_void_p, ct.c_int32, ct.c_void_p, ct.c_uint32, ct.POINTER(ct.c_uint32))),
            'InitializeProcThreadAttributeList': (ct.c_int32, (ct.c_void_p, ct.c_uint32, ct.c_uint32, ct.POINTER(ct.c_size_t))),
            'GetProcessHeap': (ct.c_void_p, ()),
            'HeapAlloc': (ct.c_void_p, (ct.c_void_p, ct.c_uint32, ct.c_size_t)),
            'UpdateProcThreadAttribute': (ct.c_int32, (ct.c_void_p, ct.c_uint32, ct.c_size_t, ct.c_void_p, ct.c_size_t, ct.c_void_p, ct.POINTER(ct.c_size_t))),
            'DeleteProcThreadAttributeList': (None, (ct.c_void_p,)),
            'HeapFree': (ct.c_int32, (ct.c_void_p, ct.c_uint32, ct.c_void_p)),
            'CloseHandle': (ct.c_int32, (ct.c_void_p,)),
        }
        b._dll = SimpleNamespace(**{name: SimpleNamespace() for name in sig})
        b._bind()
        for name, expected in sig.items():
            with self.subTest(name=name):
                fn = getattr(b._dll, name)
                self.assertEqual((fn.restype, fn.argtypes), expected)

    def test_ad03_private_last_error_order(self):
        b = fake_adapter()
        del b._call  # restore class implementation with fake DLL & fake error functions
        trace = []
        b._dll = SimpleNamespace(Fake=lambda *args: trace.append(('call', args)) or 0)
        with patch.object(ct, 'set_last_error', create=True, side_effect=lambda e: trace.append(('set', e))), \
             patch.object(ct, 'get_last_error', create=True, side_effect=lambda: trace.append(('get',)) or 123):
            self.assertEqual(b._call('Fake', 7), (0, 123))
        self.assertEqual(trace, [('set', 0), ('call', (7,)), ('get',)])

    def test_ad04_configure_and_readback(self):
        b = fake_adapter()
        b._job = JOB
        def configure(name, job, cls, ref, size):
            self.assertEqual((name, job, cls, size), ('SetInformationJobObject', JOB, 9, 144))
            obj = ref._obj  # only a real local ctypes structure, no address dereference
            self.assertEqual(obj.BasicLimitInformation.LimitFlags, 0x2208)
            self.assertEqual(obj.BasicLimitInformation.ActiveProcessLimit, 2)
            self.assertEqual(obj.JobMemoryLimit, 8192)
            self.assertEqual(obj.ProcessMemoryLimit, 0)
            return 1, 999
        b._call.side_effect = configure
        r = b.configure(JOB, Limits(8192, 2, FLAGS))
        self.assertTrue(r.ok)
        self.assertEqual(r.error, 0)
        for native_flags, returned, exact, unknown in ((0x2208, 144, True, False),
                                                       (0x2a08, 144, True, True),
                                                       (0x2208, 143, False, False)):
            with self.subTest(native_flags=native_flags, returned=returned):
                def query(name, job, cls, ref, size, got):
                    self.assertEqual((name, job, cls, size), ('QueryInformationJobObject', JOB, 9, 144))
                    ref._obj.BasicLimitInformation.LimitFlags = native_flags
                    ref._obj.BasicLimitInformation.ActiveProcessLimit = 2
                    ref._obj.JobMemoryLimit = 8192
                    got._obj.value = returned
                    return 1, 777
                b._call.side_effect = query
                r = b.readback(JOB)
                self.assertTrue(r.ok)
                self.assertEqual(r.value, Readback(Limits(8192, 2, FLAGS | ({'UNKNOWN_NATIVE_FLAGS'} if unknown else set())), exact))
                self.assertEqual(r.error, 0)
        b._call.reset_mock(side_effect=True)
        b._call.return_value = (0, 333)
        self.assertEqual(b.readback(JOB).error, 333)

    def test_ad05_attribute_array_lifetime(self):
        b = fake_adapter()
        b._job, b._heap, b._storage, b._size = JOB, HEAP, STORAGE, 128
        def init(name, storage, n, flags, size):
            self.assertEqual((name, storage, n, flags, size._obj.value),
                             ('InitializeProcThreadAttributeList', STORAGE, 1, 0, 128))
            return 1, 0
        b._call.side_effect = init
        r = b.initialize_attributes(STORAGE, 128)
        self.assertTrue(r.ok)
        owner = r.value
        def update(name, storage, flags, attribute, ref, size, prev, ret):
            self.assertEqual((name, storage, flags, attribute, size, prev, ret),
                             ('UpdateProcThreadAttribute', STORAGE, 0, 0x2000D, 8, None, None))
            self.assertIs(ref._obj, owner.handles)
            self.assertEqual(owner.handles[0], JOB)
            return 1, 0
        b._call.side_effect = update
        self.assertTrue(b.update_job_attribute(owner, JOB).ok)
        b._call.reset_mock()
        with self.assertRaises(RuntimeError):
            b.update_job_attribute(owner, JOB)
        b._call.assert_not_called()
        with self.assertRaises(RuntimeError):
            b.free_storage(HEAP, STORAGE)
        with self.assertRaises(RuntimeError):
            b.close_job(JOB)
        b._call.assert_not_called()
        def delete(name, storage):
            self.assertEqual((name, storage), ('DeleteProcThreadAttributeList', STORAGE))
            self.assertEqual(owner.handles[0], JOB)
            return None, 0
        b._call.side_effect = delete
        b.delete_attributes(owner)
        self.assertIsNone(owner.handles)
        self.assertIsNone(b._owner)
        self.assertFalse(owner.initialized)
        self.assertTrue(owner.delete_attempted)

    def test_ad06_cleanup_failure_and_no_retry(self):
        b = fake_adapter()
        b._job, b._heap, b._storage, b._size = JOB, HEAP, STORAGE, 128
        b._call.side_effect = [(0, 108), (0, 109)]
        self.assertEqual(b.free_storage(HEAP, STORAGE).error, 108)
        self.assertEqual(b.close_job(JOB).error, 109)
        self.assertEqual((b._storage, b._job), (STORAGE, JOB))
        with self.assertRaises(RuntimeError):
            b.free_storage(HEAP, STORAGE)
        with self.assertRaises(RuntimeError):
            b.close_job(JOB)
        self.assertEqual(b._call.call_count, 2)

    def test_ad07_ambiguous_delete_retains_owner(self):
        b = fake_adapter()
        b._job, b._heap, b._storage, b._size = JOB, HEAP, STORAGE, 128
        b._call.side_effect = [(1, 0), (1, 0), RuntimeError('synthetic delete exception')]
        owner = b.initialize_attributes(STORAGE, 128).value
        self.assertTrue(b.update_job_attribute(owner, JOB).ok)
        with self.assertRaises(RuntimeError):
            b.delete_attributes(owner)
        self.assertIs(b._owner, owner)
        self.assertTrue(owner.delete_attempted)
        self.assertEqual(owner.handles[0], JOB)
        for fn, args in ((b.delete_attributes, (owner,)), (b.free_storage, (HEAP, STORAGE)), (b.close_job, (JOB,))):
            with self.assertRaises(RuntimeError):
                fn(*args)
        self.assertEqual(b._call.call_count, 3)

    def test_ad08_allocate_error_and_unknown_growth(self):
        b = fake_adapter()
        b._heap = HEAP
        b._call.side_effect = [(None, 999)]
        self.assertEqual(b.allocate(HEAP, 128).error, 8)  # local classification
        self.assertEqual(b._call.call_count, 1)
        # Separate fixture, never retry a failed allocation in the same owner.
        b = fake_adapter()
        b._heap = HEAP
        b._call.side_effect = [(STORAGE, 0)]
        self.assertTrue(b.allocate(HEAP, 128).ok)
        def grow(name, storage, n, flags, size):
            size._obj.value = 129
            return 1, 0
        b._call.side_effect = grow
        with self.assertRaises(RuntimeError):
            b.initialize_attributes(STORAGE, 128)
        self.assertTrue(b._owner.initialized)
        with self.assertRaises(RuntimeError):
            b.free_storage(HEAP, STORAGE)
        self.assertEqual(b._call.call_count, 2)

# No main entry. Source only, actual DLL load and native test are not authorized.
