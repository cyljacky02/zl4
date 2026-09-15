"""Version-1 lossless Record payload; no framing or lifecycle verdicts."""

KINDS = (
    "ring_setup_attempt", "worker_ready", "send_selected", "send_completed",
    "notification_completed", "notification_released", "pause_requested",
    "receive_cancel_submitted", "receive_after_pause", "worker_stopped",
    "worker_init_failed", "completion", "cancel_requested", "cancel_submit_failed",
    "cancel_submitted", "cancel_completed", "connection_free", "buffer_owned",
    "buffer_released", "buffer_release_deferred", "buffer_pinned", "buffer_unpinned",
    "chain_released", "intake_copied", "reference_acquired", "reference_released",
    "send_state_settled",
)
FIELDS = "snapshot_id limit_read opcode payload_bytes whole_chain_bytes refs zc_pending zc_failed connection generation direction slot user_data target_user_data cause_sequence result cqe_flags buffer_id ownership partial_prefix_bytes pin_count zc_pin intake".split()


def decode(payload: bytes) -> dict:
    """Decode one exact payload. Malformed wire raises ValueError; non-bytes TypeError."""
    if type(payload) is not bytes:
        raise TypeError("payload must be bytes")
    pos = 0

    def integer(size, signed=False):
        nonlocal pos
        if len(payload) - pos < size:
            raise ValueError("truncated payload")
        value = int.from_bytes(payload[pos:pos + size], "little", signed=signed)
        pos += size
        return value

    def enum(names):
        code = integer(1)
        if code >= len(names):
            raise ValueError("unknown enum")
        return names[code]

    if integer(1) != 1:
        raise ValueError("unknown version")
    kind = enum(KINDS)
    mask = integer(4)
    if mask & 0x7f800000:
        raise ValueError("reserved presence bits")
    worker, sequence = integer(4), integer(8)
    monotonic_ns = integer(8) if mask & 0x80000000 else None
    event = dict.fromkeys(FIELDS) | {"kind": kind}
    widths = (1, 0, 1, 4, 4, 2, 1, 1, 4, 2, 1, 1, 8, 8, 8, 4, 4, 2, 1, 4, 1, 1, 0)
    for bit, (name, width) in enumerate(zip(FIELDS, widths, strict=True)):
        if not mask & (1 << bit):
            continue
        if name == "limit_read":
            tag = integer(1)
            limits = dict(soft=None, hard=None, errno=None)
            if tag == 1:
                limits["errno"] = integer(2)
            elif tag == 2:
                for key in ("soft", "hard"):
                    number = integer(8)
                    limits[key] = (dict(state="infinity", bytes=None) if number == (1 << 64) - 1
                                   else dict(state="finite", bytes=number))
            elif tag != 0:
                raise ValueError("unknown LimitRead tag")
            event[name] = limits
        elif name == "intake":
            census = dict(copied=integer(2), held=integer(4), unpublished=integer(2), cq_ready=integer(4))
            bundles = integer(1)
            if bundles > 1:
                raise ValueError("invalid boolean")
            event[name] = census | {"bundles": bool(bundles)}
        elif name == "opcode":
            event[name] = enum(("send", "sendmsg", "send_zc", "sendmsg_zc"))
        elif name == "ownership":
            event[name] = enum(("ring", "queued", "zc_held", "partial_prefix"))
        else:
            number = integer(width, signed=name == "result")
            if name == "direction" and number > 1:
                raise ValueError("invalid direction")
            event[name] = number
    if pos != len(payload):
        raise ValueError("trailing bytes")
    return dict(worker=worker, sequence=sequence, monotonic_ns=monotonic_ns, event=event)
