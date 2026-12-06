#!/usr/bin/env python3
"""Show the flash partition table from the device tree blobs inside a firmware file.

usage: fdt_ubi.py [--expect SIZE] FILE [FILE ...]

Scans every FILE for flattened device tree blobs (magic 0xd00dfeed).  The
sysupgrade image is such a blob itself and U-Boot carries one appended to its
code, so this works on the finished files without unpacking anything.  For each
blob every node called partition@* is printed with its label and reg cells.

With --expect SIZE the exit code is 0 only if every file holds at least one
partition starting at 0x580000 and all of those have SIZE.
"""

import struct
import sys

FDT_MAGIC = b"\xd0\x0d\xfe\xed"
FDT_BEGIN_NODE, FDT_END_NODE, FDT_PROP, FDT_NOP, FDT_END = 1, 2, 3, 4, 9
UBI_OFFSET = 0x580000


def parse_blob(data, off):
    """Return the tree at off as (name, props, children), or None if it is not an FDT."""
    if off + 40 > len(data) or data[off:off + 4] != FDT_MAGIC:
        return None
    (magic, total, off_struct, off_strings, _off_rsv, version, _last, _cpu,
     size_strings, size_struct) = struct.unpack_from(">10I", data, off)
    if version not in (16, 17) or total < 40 or off + total > len(data):
        return None
    if min(off_struct, off_strings, off_struct + size_struct, off_strings + size_strings) < 40:
        return None
    if off_struct + size_struct > total or off_strings + size_strings > total:
        return None
    if off_struct % 4 or size_struct % 4:
        return None

    def u32(pos):
        return struct.unpack_from(">I", data, pos)[0]

    def name_of(pos):
        end = data.index(b"\0", pos)
        return data[pos:end].decode("ascii", "replace")

    def node(pos):
        if u32(pos) != FDT_BEGIN_NODE:
            raise ValueError("expected FDT_BEGIN_NODE")
        end = data.index(b"\0", pos + 4)
        name = data[pos + 4:end].decode("ascii", "replace")
        pos = (end + 4) & ~3
        props, children = {}, []
        while True:
            token = u32(pos)
            pos += 4
            if token == FDT_NOP:
                continue
            if token == FDT_END_NODE:
                return name, props, children, pos
            if token == FDT_PROP:
                length, nameoff = struct.unpack_from(">II", data, pos)
                pos += 8
                props[name_of(off + off_strings + nameoff)] = data[pos:pos + length]
                pos = (pos + length + 3) & ~3
            elif token == FDT_BEGIN_NODE:
                child_name, child_props, child_children, pos = node(pos - 4)
                children.append((child_name, child_props, child_children))
            else:
                raise ValueError("unexpected token %d" % token)

    try:
        start = off + off_struct
        name, props, children, pos = node(start)
        while u32(pos) == FDT_NOP:
            pos += 4
        if u32(pos) != FDT_END or pos + 4 != start + size_struct:
            raise ValueError("structure block does not end cleanly")
    except (ValueError, struct.error):
        return None
    return name, props, children


def blobs(data):
    """Yield (offset, tree) for every valid device tree blob in data."""
    pos = 0
    while True:
        off = data.find(FDT_MAGIC, pos)
        if off < 0:
            return
        pos = off + 1
        tree = parse_blob(data, off)
        if tree is not None:
            yield off, tree


def cells(prop):
    return struct.unpack(">%dI" % (len(prop) // 4), prop[:len(prop) // 4 * 4])


def partitions(tree, path="", parent=None):
    name, props, children = tree
    here = (path.rstrip("/") + "/" + name) if name else (path or "/")
    if name.startswith("partition@") and "reg" in props:
        yield here, props, parent
    for child in children:
        yield from partitions(child, here, props)


def report(path, expect):
    with open(path, "rb") as f:
        data = f.read()
    found = list(blobs(data))
    print("%s: %d device tree blob(s) in %d bytes" % (path, len(found), len(data)))
    ubi_sizes = []
    ok = True
    for off, tree in found:
        parts = list(partitions(tree))
        if not parts:
            print("  blob @0x%x: no partition nodes" % off)
            continue
        print("  blob @0x%x:" % off)
        for here, props, parent in parts:
            ac = cells(parent.get("#address-cells", b"\0\0\0\1"))[0]
            sc = cells(parent.get("#size-cells", b"\0\0\0\1"))[0]
            reg = cells(props["reg"])
            addr = 0
            for c in reg[:ac]:
                addr = (addr << 32) | c
            size = 0
            for c in reg[ac:ac + sc]:
                size = (size << 32) | c
            label = props.get("label", b"").split(b"\0")[0].decode("ascii", "replace")
            print("    %-18s label=%-12s reg = <0x%08x 0x%08x>" % (here.rsplit("/", 1)[-1], '"%s"' % label, addr, size))
            if addr == UBI_OFFSET:
                ubi_sizes.append((here, size))
    if expect is None:
        return True
    if not ubi_sizes:
        print("  FAILED: no partition starting at 0x%08x found" % UBI_OFFSET)
        return False
    for here, size in ubi_sizes:
        if size != expect:
            print("  FAILED: %s is 0x%08x, expected 0x%08x" % (here, size, expect))
            ok = False
    if ok:
        print("  OK: ubi is 0x%08x (%.1f MiB) in every blob" % (expect, expect / 1048576.0))
    return ok


def main(argv):
    expect = None
    files = []
    it = iter(argv)
    for arg in it:
        if arg == "--expect":
            expect = int(next(it), 0)
        else:
            files.append(arg)
    if not files:
        sys.stderr.write(__doc__)
        return 2
    results = [report(f, expect) for f in files]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
