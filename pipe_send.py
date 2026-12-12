import ctypes, ctypes.wintypes as wt, binascii, sys, struct, time

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
ERROR_IO_PENDING = 997
INVALID = wt.HANDLE(-1).value
PIPE = r'\\.\pipe\xfz_installhelper'

class OVERLAPPED(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", wt.DWORD), ("OffsetHigh", wt.DWORD), ("hEvent", wt.HANDLE)]

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.CreateEventW.restype = wt.HANDLE
k32.CreateEventW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
k32.WriteFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
k32.ReadFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(OVERLAPPED)]
k32.GetOverlappedResult.argtypes = [wt.HANDLE, ctypes.POINTER(OVERLAPPED), ctypes.POINTER(wt.DWORD), wt.BOOL]
k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
k32.CancelIo.argtypes = [wt.HANDLE]
k32.CloseHandle.argtypes = [wt.HANDLE]

def do_io(h, payload, timeout):
    ov = OVERLAPPED(); ov.hEvent = k32.CreateEventW(None, True, False, None)
    n = wt.DWORD()
    if payload is None:
        buf = ctypes.create_string_buffer(65536)
        ok = k32.ReadFile(h, buf, 65536, ctypes.byref(n), ctypes.byref(ov))
    else:
        buf = ctypes.create_string_buffer(payload, len(payload))
        ok = k32.WriteFile(h, buf, len(payload), ctypes.byref(n), ctypes.byref(ov))
    err = ctypes.get_last_error()
    pending = (not ok and err == ERROR_IO_PENDING)
    if pending:
        r = k32.WaitForSingleObject(ov.hEvent, timeout)
        if r != 0:
            k32.CancelIo(h); k32.CloseHandle(ov.hEvent)
            return None, 'timeout wait=%d' % r, n.value
        ok = k32.GetOverlappedResult(h, ctypes.byref(ov), ctypes.byref(n), False)
        err = ctypes.get_last_error()
    data = buf.raw[:n.value] if ok else None
    k32.CloseHandle(ov.hEvent)
    return data, (None if ok else '%d %s' % (err, ctypes.FormatError(err).strip())), n.value

def frame(body, magic=b'NXNC', flags=0, version=1, ident=0):
    if magic == b'NXNC':
        return magic + struct.pack('<BBHQ', flags, 0, version, len(body)) + body
    return magic + struct.pack('<BBHQQ', flags, 0, version, ident, len(body)) + body

def send(body, magic=b'NXNC', flags=0, version=1, ident=0, wait_reply=True, timeout=4000):
    h = k32.CreateFileW(PIPE, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None)
    if h in (None, INVALID):
        print('open fail', ctypes.get_last_error()); return
    msg = frame(body, magic, flags, version, ident)
    d, e, n = do_io(h, msg, 5000)
    print('write:', 'ok' if e is None else e, 'n=', n, 'total=', len(msg))
    if wait_reply:
        d, e, n = do_io(h, None, timeout)
        print('reply:', 'ok' if e is None else e, 'n=', n)
        if d:
            print('  hex:', binascii.hexlify(d[:160]).decode())
            print('  txt:', d[:600])
    k32.CloseHandle(h)

if __name__ == '__main__':
    body = sys.argv[1].encode() if len(sys.argv) > 1 else b'{}'
    magic = sys.argv[2].encode() if len(sys.argv) > 2 else b'NXNC'
    flags = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    version = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    print('body:', body, 'magic:', magic, 'flags:', flags, 'version:', version)
    send(body, magic=magic, flags=flags, version=version)
