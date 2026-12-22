#@category Analysis
#@runtime Jython

# Post-script (#4631), run before export_json.py: names the functions of a Go
# program that Ghidra's own Go analyzer gave up on. That analyzer refuses
# every release newer than it knows, and a stripped program then keeps nothing
# but FUN_ names, although Go writes all of them into its line table (pclntab).
# Layout: runtime/symtab.go, unchanged in the fields used here since Go 1.18.
#
# Only default names are replaced; everything read is checked against the
# table's own bounds, because the file is attacker-supplied.

import jarray
from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.program.model.symbol import SourceType

MAGICS = {0xFFFFFFF0: "1.18", 0xFFFFFFF1: "1.20"}
MAX_FUNCTIONS = 200000
MAX_NAME = 400

# Go's own packages: code the author did not write. Marked like the functions
# Function ID recognises, so that the program's own code can be told apart.
STANDARD = frozenset(
    "archive arena bufio builtin bytes cmp compress container context crypto database debug embed encoding errors "
    "expvar flag fmt go hash html image index internal io iter log maps math mime net os path plugin reflect regexp "
    "runtime simd slices sort strconv strings structs sync syscall testing text time type unicode unique unsafe uuid "
    "vendor weak _cgo".split()
)

memory = currentProgram.getMemory()
space = currentProgram.getAddressFactory().getDefaultAddressSpace()


def at(offset):
    return space.getAddress(offset)


def u32(offset):
    return memory.getInt(at(offset)) & 0xFFFFFFFF


def pointer(offset, size):
    return u32(offset) if size == 4 else memory.getLong(at(offset))


def c_string(offset):
    out = []
    while len(out) < MAX_NAME:
        value = memory.getByte(at(offset + len(out))) & 0xFF
        if value == 0:
            return "".join(out)
        if value < 0x20 or value == 0x7F:
            return None
        out.append(chr(value))
    return None


def tables():
    """Addresses that look like a pclntab header: magic, two zero bytes, the
    instruction size unit and the pointer size."""
    big = currentProgram.getLanguage().isBigEndian()
    for magic in MAGICS:
        raw = [(magic >> shift) & 0xFF for shift in (0, 8, 16, 24)]
        if big:
            raw.reverse()
        pattern = jarray.array([b - 256 if b > 127 else b for b in raw + [0, 0]], "b")
        start = memory.getMinAddress()
        while start is not None:
            hit = memory.findBytes(start, pattern, None, True, monitor)
            if hit is None:
                break
            base = hit.getOffset()
            quantum, size = memory.getByte(at(base + 6)), memory.getByte(at(base + 7))
            if quantum in (1, 2, 4) and size in (4, 8):
                yield base, size
            start = hit.next()


def standard(name):
    """Whether a full Go name (net/http.(*Client).Do) belongs to Go itself.
    Names without a package are the assembly and linker's own."""
    path = name.split("(")[0].split("[")[0]
    first = path.split("/")[0] if "/" in path else path.split(".")[0]
    # "type:" and "go:" are what the compiler generates, comparing two values
    # of a type for example.
    return first in STANDARD or first.startswith(("type:", "go:")) or "." not in name


def text_start(base, size):
    # Zero since the linker stopped writing it (Go 1.26): offsets then count
    # from the start of the code.
    written = pointer(base + 8 + 2 * size, size)
    if written:
        return written
    block = (
        memory.getBlock(".text")
        or memory.getExecuteSet().getMinAddress()
        and memory.getBlock(memory.getExecuteSet().getMinAddress())
    )
    return block.getStart().getOffset()


def name_functions(base, size):
    count = pointer(base + 8, size)
    if not 0 < count <= MAX_FUNCTIONS:
        return None
    text = text_start(base, size)
    names = base + pointer(base + 8 + 3 * size, size)
    lines = base + pointer(base + 8 + 7 * size, size)
    found = []
    for i in range(int(count)):
        monitor.checkCancelled()
        entry, info = u32(lines + 8 * i), u32(lines + 8 * i + 4)
        # The function's own record repeats its entry: a wrong layout fails here.
        if u32(lines + info) != entry:
            return None
        name = c_string(names + u32(lines + info + 4))
        if name:
            found.append((text + entry, name))
    named = created = 0
    functions = currentProgram.getFunctionManager()
    bookmarks = currentProgram.getBookmarkManager()
    for address, name in found:
        where = at(address)
        function = functions.getFunctionAt(where)
        if function is None:
            if not memory.contains(where) or not memory.getBlock(where).isExecute():
                continue
            if CreateFunctionCmd(where).applyTo(currentProgram, monitor):
                function = functions.getFunctionAt(where)
                created += 1
        if function is not None and function.getSymbol().getSource() == SourceType.DEFAULT:
            function.setName(name.replace(" ", "_"), SourceType.ANALYSIS)
            named += 1
        if function is not None and standard(name):
            bookmarks.setBookmark(where, "Analysis", "Go line table", "Go standard library, " + name)
    return int(count), named, created


def main():
    for base, size in tables():
        try:
            done = name_functions(base, size)
        except Exception as error:
            print("[go_symbols] table at 0x%x not read: %s" % (base, error))
            continue
        if done:
            print("[go_symbols] table at 0x%x: %d functions, %d named, %d created" % ((base,) + done))
            return


# The export that follows matters more than these names.
try:
    main()
except Exception as error:
    print("[go_symbols] gave up: %s" % error)
