"""io_uring_enter with IORING_ENTER_EXT_ARG and a relative timeout: does the
kernel end the wait at the timeout? Prints rc, errno and elapsed ms."""
import ctypes, struct, time, os
libc = ctypes.CDLL(None, use_errno=True)
NR_SETUP, NR_ENTER = 425, 426
params = ctypes.create_string_buffer(120)
fd = libc.syscall(NR_SETUP, 8, params)
print('setup fd', fd, 'errno', ctypes.get_errno())
features = struct.unpack_from('=I', params.raw, 20)[0]
print('features 0x%x ext_arg=%s' % (features, bool(features & (1 << 8))))
for ms in (300, 0):
    ts = ctypes.create_string_buffer(struct.pack('=qq', ms // 1000, (ms % 1000) * 1_000_000))
    arg = ctypes.create_string_buffer(struct.pack('=QIIQ', 0, 0, 0, ctypes.addressof(ts)))
    t = time.monotonic()
    rc = libc.syscall(NR_ENTER, fd, 0, 1, 1 | 8, arg, 24)
    print('ts', ms, 'rc', rc, 'errno', os.strerror(ctypes.get_errno()) if rc < 0 else '-', 'elapsed_ms', round((time.monotonic() - t) * 1000, 1))
