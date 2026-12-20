#!/usr/bin/env python3
r"""Install the opt-in network agent into an XTOS Licorice image copy.

    netpatch.py IMAGE                 patch IMAGE in place, recompute checksum + SHA-256, verify
    netpatch.py IMAGE -o OUT.bin      write the patched image to OUT.bin, leave IMAGE alone
    netpatch.py IMAGE --check         report only: patched / unpatched / refused, change nothing

IMAGE is a bare Licorice app image or the 16 MB flash image whose app0 starts at 0x10000. The
emulator's opt-in `x4emu run --net` attaches an x4pro-net NIC to QEMU's user-mode network; the
firmware has no driver for it, so this tool appends a small freestanding lwIP Ethernet agent
(`tools/netagent/netagent.c`) to the app's IROM segment and redirects `ctx.net:request` to it. The
agent creates an lwIP netif when an app first asks for the network (`10.0.2.15/24`, gateway
`10.0.2.2`, DNS `10.0.2.3` -- QEMU's slirp defaults), polls the x4pro-net RX FIFO from the lwIP
thread and sends pbufs back through the NIC's TX FIFO. The hook is 14 bytes at the app's
`ctx.net:request` entry (app VA 0x421a1228 in this build) and resumes the original function after
initialising the agent, so unpatched images and non-network calls behave as before.

Supported build (checked by `esp_app_desc` and the identity string, not just the version number)
    XTOS Licorice 26121904 (`dragon_example` `0fd85deee-dirty`, ELF sha256
    6de3d63cc3875da4b5077f4e387c6636e2fef5f11968ddd52433e033f69eae0a).
    Every offset below was found in that build (docs/hardware.md, "Opt-in Ethernet NIC"). An
    image that calls itself something else -- or the same version with another ELF hash -- is
    refused (exit 2); netpatch never writes at a guessed offset.

BUILDING THE AGENT
    The agent and its 14-byte jump are compiled from `tools/netagent/` at patch time with the
    Xtensa GNU toolchain (PlatformIO's `toolchain-xtensa-esp-elf` package, `xtensa-esp32s3-elf-gcc`,
    or set `X4EMU_XTENSA_GCC`). The hook's literal target is filled from the linked
    `agent_hook_entry` symbol, so changing the agent source does not require editing an address by
    hand. Nothing prebuilt is stored in the repository. The build flags are fixed and the output
    is reproducible for a given toolchain.

WHAT ELSE HAS TO BE FIXED UP (ESP-IDF image format)
    Extending the IROM segment shifts every following segment in the app image, so the header's
    segment length changes, all later payload offsets move with it, and the ESP checksum byte and
    appended SHA-256 are recomputed by `stockdev.refresh_image` and re-parsed afterwards. The
    agent is padded to 16 bytes; the patched app must still fit in the 0x7e0000-byte app0 slot.

SAFETY
    A patched image made from the device dump still holds its NVS contents (including WiFi
    credentials on a real dump). Keep it in a scratch directory, never replace a device dump under
    images/device/, and never copy it into the repository.

    .venv/bin/python tools/netpatch.py SCRATCH/flash.bin -o SCRATCH/flash-net.bin
    .venv/bin/python tools/x4emu --name net run --flash SCRATCH/flash-net.bin \
        --sd SCRATCH/sd.img --net --boot-hold-power

The image state is idempotent: once the hook and the agent marker are present, a second run (or
`--check`) reports "already patched" and leaves the bytes unchanged. Exit status: 0 patched or
already patched, 1 `--check` on an unpatched image, 2 refused.
"""
import argparse
import glob
import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stockdev                                                              # noqa: E402
import stockver                                                              # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(ROOT, 'tools', 'netagent')
AGENT_MARKER = b'X4PRO-NET-AGENT-1'
AGENT_BASE = 0x423e4c30              # end VA of the stock IROM segment in build 26121904
IROM_VA = 0x42000020
IROM_LEN = 0x3e4c10
HOOK_VA = 0x421a1228                 # ctx.net:request entry in build 26121904
HOOK_BYTES = 15                      # 14-byte jump + the untouched byte before the resume PC
ORIGINAL_HOOK = bytes.fromhex('36 c1 01 81 c6 7c c2 a0 05 c0 20 00 92 28 00')
PATCHED_HOOK_HEAD = b'\x06\x01\x00\x00'
APP0_OFF = 0x10000
APP_SLOT_END = 0x7f0000
FLASH_SIZE = 0x1000000
CREDENTIALS_NOTE = ('  note: a flash image made from a device dump still holds its NVS (and any '
                    'WiFi credentials) -- keep it in scratch')


class NetpatchError(ValueError):
    """The image is not the supported Licorice build, the hook site is not what we expect, or the
    agent/toolchain failed."""


# ------------------------------------------------------------------------- agent build
def find_gcc():
    """The Xtensa ESP32-S3 GCC: $X4EMU_XTENSA_GCC, PlatformIO's package, or PATH."""
    env = os.environ.get('X4EMU_XTENSA_GCC')
    candidates = [env] if env else []
    candidates += sorted(glob.glob(os.path.expanduser(
        '~/.platformio/packages/toolchain-xtensa-esp*/bin/xtensa-esp32s3-elf-gcc')))
    on_path = shutil.which('xtensa-esp32s3-elf-gcc')
    if on_path:
        candidates.append(on_path)
    for gcc in candidates:
        if gcc and os.path.isfile(gcc) and os.access(gcc, os.X_OK):
            return gcc
    raise NetpatchError(
        'xtensa-esp32s3-elf-gcc not found (install PlatformIO\'s toolchain-xtensa-esp-elf package, '
        'as `make firmware` does, or set X4EMU_XTENSA_GCC=/path/to/xtensa-esp32s3-elf-gcc)')


def _companion(gcc, suffix):
    if not gcc.endswith('gcc'):
        raise NetpatchError(f'cannot derive the Xtensa {suffix} beside {gcc}')
    tool = gcc[:-3] + suffix
    if not (os.path.isfile(tool) and os.access(tool, os.X_OK)):
        raise NetpatchError(f'Xtensa tool {suffix} not found beside {gcc} ({tool})')
    return tool


def _run(argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode:
        raise NetpatchError(f'{" ".join(argv)} failed ({r.returncode}):\n{r.stdout}\n{r.stderr}')
    return r.stdout


def build_agent(gcc=None):
    """Compile tools/netagent into (agent_image_bytes, hook_bytes, info).

    The hook's literal is resolved from the linked agent's `agent_hook_entry` symbol, so it always
    jumps to the start of the appended agent whatever the compiled size is."""
    gcc = gcc or find_gcc()
    ld, objcopy, nm = (_companion(gcc, s) for s in ('ld', 'objcopy', 'nm'))
    src = os.path.join(AGENT_DIR, 'netagent.c')
    entry_s = os.path.join(AGENT_DIR, 'entry.S')
    hook_s = os.path.join(AGENT_DIR, 'hook_site.S')
    agent_ld = os.path.join(AGENT_DIR, 'agent.ld')
    hook_ld = os.path.join(AGENT_DIR, 'hook.ld')
    for p in (src, entry_s, hook_s, agent_ld, hook_ld):
        if not os.path.isfile(p):
            raise NetpatchError(f'missing network agent source {p}')
    with tempfile.TemporaryDirectory(prefix='x4net-') as d:
        def out(name):
            return os.path.join(d, name)

        _run([gcc, '-Os', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
              '-c', src, '-o', out('netagent.o')])
        _run([gcc, '-c', entry_s, '-o', out('entry.o')])
        _run([ld, '-T', agent_ld, '-o', out('agent.elf'), out('entry.o'), out('netagent.o')])
        _run([objcopy, '-O', 'binary', out('agent.elf'), out('agent.bin')])
        agent = open(out('agent.bin'), 'rb').read()
        symbols = {}
        for line in _run([nm, out('agent.elf')]).splitlines():
            parts = line.split()
            if len(parts) >= 3:
                symbols[parts[2]] = int(parts[0], 16)
        if 'agent_hook_entry' not in symbols:
            raise NetpatchError('the linked agent has no agent_hook_entry symbol')
        entry = symbols['agent_hook_entry']
        if not (AGENT_BASE <= entry < AGENT_BASE + len(agent)):
            raise NetpatchError(f'agent_hook_entry {entry:#x} is not inside the linked agent at '
                                f'{AGENT_BASE:#x}..{AGENT_BASE + len(agent):#x}')
        _run([gcc, f'-DAGENT_HOOK_ENTRY=0x{entry:x}', '-c', hook_s, '-o', out('hook_site.o')])
        _run([ld, '-T', hook_ld, '-o', out('hook.elf'), out('hook_site.o')])
        _run([objcopy, '-O', 'binary', out('hook.elf'), out('hook.bin')])
        hook = open(out('hook.bin'), 'rb').read()
    if len(hook) != 14:
        raise NetpatchError(f'the generated hook is {len(hook)} bytes, expected 14')
    if struct.unpack_from('<I', hook, 4)[0] != entry:
        raise NetpatchError(f'the hook target {struct.unpack_from("<I", hook, 4)[0]:#x} is not the '
                            f'linked agent entry {entry:#x}')
    if AGENT_MARKER not in agent:
        raise NetpatchError('the generated agent lacks its X4PRO-NET-AGENT-1 marker')
    return agent, hook, {'gcc': gcc, 'entry': entry, 'agent_size': len(agent)}


# ------------------------------------------------------------------------- image handling
def _build_check(data, base):
    desc = stockver.app_desc(data, base)
    if desc is None:
        raise NetpatchError(f'no esp_app_desc at {base + stockver.DESC_OFF:#x}: not an ESP-IDF '
                            'application image')
    expected = ('dragon_example', '0fd85deee-dirty',
                '6de3d63cc3875da4b5077f4e387c6636e2fef5f11968ddd52433e033f69eae0a')
    got = (desc['project'], desc['version'], desc['elf_sha256'])
    if got != expected:
        raise NetpatchError(
            f'the image at {base:#x} is {desc["project"]} {desc["version"]} '
            f'(ELF sha256 {desc["elf_sha256"]}), not the supported XTOS Licorice 26121904 '
            f'({expected[0]} {expected[1]}, ELF sha256 {expected[2]}); every hook address in '
            'tools/netpatch.py was found in that build -- refusing to patch another one')
    head = bytes(data[base:base + 0x10000])
    tag = stockver.release_tag(head, desc)
    if tag != 'v26121904':
        raise NetpatchError(f'the app at {base:#x} identifies itself as {tag!r}, expected '
                            'XTOS Licorice 26121904')
    return desc


def _segments(app):
    return stockdev.segments(app, 0)


def _find_segment(app, va):
    for la, fo, ln in _segments(app):
        if la <= va < la + ln:
            return la, fo, ln, fo + (va - la)
    raise NetpatchError(f'app VA {va:#x} is not inside any segment')


def _segment_header_offset(app, load_va):
    off = 24
    for _ in range(app[1]):
        load, length = struct.unpack_from('<II', app, off)
        if load == load_va:
            return off, load, length
        off += 8 + length
    raise NetpatchError(f'no segment loaded at {load_va:#x} in the app image')


def _image_kind(data, base):
    n = len(data)
    if n == FLASH_SIZE and base == APP0_OFF:
        return f'16 MB flash image, app0 at 0x{APP0_OFF:x}'
    return f'bare app image, {n} bytes'


def _inspect_app(app, base):
    """(state, hook_offset, info) for the app image slice (base 0 inside `app`)."""
    la, fo, ln, hook_off = _find_segment(app, HOOK_VA)
    if la != IROM_VA:
        raise NetpatchError(f'ctx.net:request VA {HOOK_VA:#x} is in segment {la:#x}, not IROM')
    if hook_off + HOOK_BYTES > fo + ln:
        raise NetpatchError('the hook site runs past the IROM segment')
    site = bytes(app[hook_off:hook_off + HOOK_BYTES])
    if site == ORIGINAL_HOOK:
        state = 'unpatched'
    elif site[:4] == PATCHED_HOOK_HEAD and AGENT_MARKER in app:
        state = 'patched'
    else:
        raise NetpatchError(
            f'the ctx.net:request prologue at app offset {hook_off:#x} is not stock 26121904 '
            f'({site.hex(" ")}); expected {ORIGINAL_HOOK.hex(" ")} or the network hook -- '
            'refusing to overwrite an unknown instruction')
    return state, hook_off, {'irom_va': la, 'irom_offset': fo, 'irom_len': ln,
                             'irom_end_va': la + ln}


def state_of(data):
    """{'state', 'base', 'kind', 'hook_offset', ...} without changing anything or needing a
    toolchain."""
    raw = bytes(data)
    base = stockdev.app_base(raw)
    desc = _build_check(raw, base)
    lay = stockdev.image_layout(raw, base)
    app = bytearray(raw[base:lay['end']])
    state, hook_off, info = _inspect_app(app, base)
    return {'state': state, 'base': base, 'kind': _image_kind(raw, base),
            'build': 'XTOS Licorice 26121904', 'desc': desc,
            'hook_file_offset': base + hook_off, 'hook_va': HOOK_VA,
            'agent_found': AGENT_MARKER in app, **info}


def patch(data):
    """Install the agent into an unpatched image (or return it unchanged if already patched).

    Returns (new_bytes, report). Raises NetpatchError for a foreign build, a modified hook site or
    a patched image that still does not verify."""
    raw = bytearray(data)
    base = stockdev.app_base(raw)
    _build_check(raw, base)
    lay = stockdev.image_layout(raw, base)
    app = bytearray(raw[base:lay['end']])
    state, hook_off, info = _inspect_app(app, base)
    if state == 'patched':
        lay2 = stockdev.image_layout(app, 0)
        ok_c, ok_h = stockdev.verify_image(app, 0)
        if not (ok_c and ok_h):
            raise NetpatchError('the image already carries the network agent but its ESP footer '
                                'does not verify')
        return bytes(raw), {
            'base': base, 'was': 'patched', 'now': 'patched', 'build': 'XTOS Licorice 26121904',
            'hook_offset': base + hook_off, 'hook_va': HOOK_VA,
            'agent_offset': None, 'agent_size': None, 'entry': None,
            'checksum_offset': base + lay2['checksum_off'],
            'checksum': app[lay2['checksum_off']],
            'hash_offset': (base + lay2['hash_off']) if lay2['hash_off'] is not None else None,
            'sha256': (bytes(app[lay2['hash_off']:lay2['hash_off'] + stockdev.HASH_BYTES]).hex()
                       if lay2['hash_off'] is not None else None),
            'checksum_ok': ok_c, 'hash_ok': ok_h,
        }

    if info['irom_va'] != IROM_VA or info['irom_len'] != IROM_LEN:
        raise NetpatchError(
            f'the IROM segment is {info["irom_len"]:#x} bytes at {info["irom_va"]:#x}, expected '
            f'{IROM_LEN:#x} at {IROM_VA:#x} for XTOS Licorice 26121904')
    if info['irom_end_va'] != AGENT_BASE:
        raise NetpatchError(f'IROM ends at {info["irom_end_va"]:#x}, expected the agent base '
                            f'{AGENT_BASE:#x}')

    agent, hook, binfo = build_agent()
    padded = agent + b'\x00' * ((-len(agent)) % 16)
    assert app[hook_off + len(hook)] == ORIGINAL_HOOK[len(hook)] == 0
    app[hook_off:hook_off + len(hook)] = hook
    insert = info['irom_offset'] + info['irom_len']
    app[insert:insert] = padded
    hoff, load, length = _segment_header_offset(app, IROM_VA)
    if length != IROM_LEN:
        raise NetpatchError('IROM segment header changed unexpectedly while patching')
    struct.pack_into('<I', app, hoff + 4, IROM_LEN + len(padded))
    lay2 = stockdev.refresh_image(app, 0)
    ok_c, ok_h = stockdev.verify_image(app, 0)
    if not (ok_c and ok_h):
        raise NetpatchError('the re-checksummed patched app does not verify; refusing to write it')
    if base + len(app) >= APP_SLOT_END:
        raise NetpatchError(f'the patched app ends at {base + len(app):#x}, past the app0 slot '
                            f'end {APP_SLOT_END:#x}')

    if len(raw) == FLASH_SIZE and base == APP0_OFF:
        out = bytearray(raw)
        out[base:base + len(app)] = app
        if len(out) != len(raw):
            raise NetpatchError('internal error: the patched flash changed length')
    else:
        out = bytearray(raw[:base]) + app + raw[base + lay['end']:]
    ok_c2, ok_h2 = stockdev.verify_image(out, base)
    if not (ok_c2 and ok_h2):
        raise NetpatchError('the patched output image fails the ESP footer check')
    report = {
        'base': base, 'was': state, 'now': 'patched', 'build': 'XTOS Licorice 26121904',
        'hook_offset': base + hook_off, 'hook_va': HOOK_VA,
        'agent_offset': base + insert, 'agent_size': len(padded), 'entry': binfo['entry'],
        'gcc': binfo['gcc'],
        'checksum_offset': base + lay2['checksum_off'],
        'checksum': app[lay2['checksum_off']],
        'hash_offset': (base + lay2['hash_off']) if lay2['hash_off'] is not None else None,
        'sha256': (bytes(app[lay2['hash_off']:lay2['hash_off'] + stockdev.HASH_BYTES]).hex()
                   if lay2['hash_off'] is not None else None),
        'checksum_ok': ok_c2, 'hash_ok': ok_h2,
    }
    return bytes(out), report


# ------------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('image', help='a bare XTOS Licorice 26121904 app image or a 16 MB flash '
                                  'image (app0 at 0x10000)')
    ap.add_argument('-o', '--out', help='write here instead of editing IMAGE in place')
    ap.add_argument('--check', action='store_true',
                    help='report patched (exit 0) / unpatched (exit 1) / refused (exit 2), '
                         'write nothing')
    a = ap.parse_args(argv)

    try:
        data = bytearray(open(a.image, 'rb').read())
        if a.check:
            st = state_of(data)
            footer = stockdev.footer_status(data, st['base'])
            print(f'{a.image}: {st["kind"]}, {st["build"]} (ELF sha256 {st["desc"]["elf_sha256"]})\n'
                  f'  network agent: {st["state"]}  (hook at file {st["hook_file_offset"]:#x}, '
                  f'app VA {st["hook_va"]:#x})\n  {footer}')
            return 0 if st['state'] == 'patched' else 1
        out, rep = patch(data)
    except (NetpatchError, stockdev.StockDevError) as e:
        print(f'{a.image}: {e}', file=sys.stderr)
        return 2

    dst = a.out or a.image
    with open(dst, 'wb') as f:
        f.write(out)
    if rep['was'] == 'patched':
        print(f'{a.image}: already patched ({rep["build"]}); network agent present\n'
              f'  wrote {dst} ({len(out)} bytes): network agent is patched')
    else:
        print('\n'.join([
            f'{a.image}: {rep["build"]}',
            f'  hook at {rep["hook_offset"]:#x} (app VA {rep["hook_va"]:#x}): '
            f'ctx.net:request -> agent entry {rep["entry"]:#x}',
            f'  agent {rep["agent_size"]} bytes at {rep["agent_offset"]:#x}',
            f'  checksum {rep["checksum"]:#04x} at {rep["checksum_offset"]:#x} (valid)',
            f'  sha-256 {rep["sha256"]} at {rep["hash_offset"]:#x} (valid)',
            f'  wrote {dst} ({len(out)} bytes): network agent is patched',
        ]))
    if rep['base'] == APP0_OFF or len(out) == FLASH_SIZE:
        print(CREDENTIALS_NOTE)
    return 0


if __name__ == '__main__':
    sys.exit(main())
