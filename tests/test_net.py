"""Opt-in networking: the x4pro-net NIC, tools/netpatch.py and a live HTTP request from the firmware.

`x4emu run --net` only attaches QEMU user-mode networking to an emulator-only NIC at 0x600CE000.
XTOS Licorice has no driver for it; `tools/netpatch.py` appends a small lwIP agent to the app's
IROM segment and hooks `ctx.net:request` (app VA 0x421a1228 in build 26121904). The end-to-end test
patches a scratch copy of that dump, boots it with --net, launches a tiny signed InkApp and has it
fetch from a local HTTP server through the slirp gateway (10.0.2.2), proving the full path from a
Lua app through the firmware's job worker to slirp and back without needing the internet.

The tests that need the device dump or the Xtensa toolchain skip without them (CI has neither);
the refusal and dry-run checks run anywhere.
"""
import hashlib
import http.server
import json
import os
import shutil
import struct
import subprocess
import sys
import threading

import pytest

from conftest import (PY, QEMU, ROOT, TOOLS, copy_image, emu_log, instance_dir,  # noqa: E402
                      instance_name, x4emu)
import netpatch                                                                          # noqa: E402

TOOL = os.path.join(TOOLS, 'netpatch.py')
DUMP = os.path.join(ROOT, 'images', 'device', 'flash.bin')
FAT_OFFSET = 1 << 20
SKIP_IDLE = 'shift=2,sleep=off'

HAMBURGER = (94, 33)          # Licorice Desktop's drawer button
INKAPP_ROW = (315, 149)       # the drawer's InkApp row
FIRST_CARD = (185, 385)       # the only card on the test card

# The fixed Licorice app-key public key (the same P-256 key all known builds share; docs/licorice-apps.md).
LICORICE_PUBKEY = bytes.fromhex(
    '04085a8cf979b14b0792abdb3fd97c6a347ff6cd968e33475b73d6daa4fceee7ef'
    '245b28a54ba0e310f04f227d380be89a38f54bf5516bcb518614291a569799ff')

LUA = r"""
local function log(s)
  pcall(function() ctx.files:append('net.log', tostring(s) .. '\n') end)
end
function on_load(ctx)
  log('start')
  local req = { url = '%s', method = 'GET', timeout_ms = 15000, headers = { ['Accept'] = '*/*' } }
  local ok, err = pcall(function()
    ctx.net:request(req, function(_, resp)
      if not resp then log('resp=nil') return end
      log('status=' .. tostring(resp.status) .. ' body=' .. tostring(resp.body or ''))
    end)
  end)
  log('pcall=' .. tostring(ok) .. ' err=' .. tostring(err))
end
function on_draw(c, gg)
  gg:clear(0)
  gg:text(20, 60, 'Net Probe')
end
function on_input(c, ev) return false end
"""


def _run(*args, expect=0):
    r = subprocess.run([PY, *map(str, args)], capture_output=True, text=True)
    assert r.returncode == expect, \
        f'{args} exited {r.returncode}, wanted {expect}:\n{r.stdout}\n{r.stderr}'
    return r.stdout + r.stderr


def _skip_unless_toolchain():
    try:
        netpatch.find_gcc()
    except netpatch.NetpatchError as e:
        pytest.skip(str(e))


def _skip_unless_qemu():
    if not os.path.exists(QEMU):
        pytest.skip('qemu not built')


def _net_lua(url):
    return LUA % url


def _app_container(url):
    pytest.importorskip('cryptography')
    import xtapp
    manifest = {
        'app_id': 'netprobe',
        'display_name': 'Net Probe',
        'version': '2026.12.200739',
        'author': 'x4emu',
        'description': 'network test',
        'entry': 'index.lua',
        'api': '2.41',
        'permissions': ['net', 'folders'],
        'requires': ['pointer'],
    }
    data, _ = xtapp.build_licorice_container(manifest, LICORICE_PUBKEY,
                                             code_files=[('index.lua', _net_lua(url).encode())])
    return data


class _Handler(http.server.BaseHTTPRequestHandler):
    body = b'host-ok'

    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


def test_run_net_is_opt_in_and_only_adds_the_nic_config(tmp_path, request):
    """`run --net` adds -nic user,model=x4pro-net; without it the QEMU command is unchanged."""
    flash = tmp_path / 'flash.bin'
    with open(flash, 'wb') as f:
        f.truncate(16 * 1024 * 1024)
    name = instance_name('netdry', request.node.nodeid)
    on = x4emu(name, '--json', 'run', '--flash', str(flash), '--rtc-offset', '0', '--dry-run', '--net')
    cmd = json.loads(on.stdout)['cmd']
    assert '-nic' in cmd and 'user,model=x4pro-net' in cmd
    assert cmd[cmd.index('-nic') + 1] == 'user,model=x4pro-net'
    with open(os.path.join(instance_dir(name), 'run.json')) as f:
        assert json.load(f)['net'] is True

    name2 = instance_name('netdry-off', request.node.nodeid)
    off = x4emu(name2, '--json', 'run', '--flash', str(flash), '--rtc-offset', '0', '--dry-run')
    cmd2 = json.loads(off.stdout)['cmd']
    assert 'x4pro-net' not in cmd2 and '-nic' not in cmd2


def test_netpatch_refuses_foreign_or_junk_images(tmp_path):
    junk = tmp_path / 'junk.bin'
    junk.write_bytes(b'not an esp image' * 64)
    r = _run(TOOL, junk, '--check', expect=2)
    assert 'no ESP image magic' in r

    fake = bytearray(16 * 1024 * 1024)
    fake[0x10000] = 0xE9
    struct.pack_into('<I', fake, 0x10000 + 0x20, 0xABCD5432)
    fake[0x10000 + 0x30:0x10000 + 0x30 + 13] = b'dragon_example'
    fake[0x10000 + 0x10:0x10000 + 0x10 + 8] = b'otherver'
    fake[0x10000 + 0x90:0x10000 + 0xB0] = bytes(range(32))
    blob = tmp_path / 'fake.bin'
    blob.write_bytes(fake)
    r = _run(TOOL, blob, '--check', expect=2)
    assert 'not the supported XTOS Licorice 26121904' in r
    assert blob.read_bytes() == bytes(fake), 'a refused image must not be written'


def test_build_agent_resolves_the_hook_dynamically():
    _skip_unless_toolchain()
    agent, hook, info = netpatch.build_agent()
    assert netpatch.AGENT_MARKER in agent
    assert len(hook) == 14
    assert struct.unpack_from('<I', hook, 4)[0] == info['entry']
    assert netpatch.AGENT_BASE <= info['entry'] < netpatch.AGENT_BASE + len(agent)


def test_netpatch_check_refuses_a_modified_hook_site(tmp_path):
    if not os.path.exists(DUMP):
        pytest.skip('images/device/flash.bin not available')
    flash = tmp_path / 'flash.bin'
    copy_image(DUMP, str(flash))
    data = bytearray(flash.read_bytes())
    off = 0x10000 + 0x481228
    data[off] ^= 0xFF
    flash.write_bytes(data)
    r = _run(TOOL, flash, '--check', expect=2)
    assert 'ctx.net:request prologue' in r and 'refusing' in r
    assert flash.read_bytes() == bytes(data)


def test_netpatch_and_live_http_from_firmware(tmp_path, request):
    """Patch a scratch copy of the dump, boot it with --net and make a Lua InkApp fetch HTTP."""
    if not os.path.exists(DUMP):
        pytest.skip('images/device/flash.bin not available')
    _skip_unless_qemu()
    _skip_unless_toolchain()
    if not shutil.which('mtype'):
        pytest.skip('mtools not available')
    pytest.importorskip('cryptography')
    src_hash = hashlib.sha256(open(DUMP, 'rb').read()).hexdigest()

    flash = tmp_path / 'flash.bin'
    copy_image(DUMP, str(flash))
    assert 'unpatched' in _run(TOOL, flash, '--check', expect=1)
    out = _run(TOOL, flash)
    assert 'network agent is patched' in out and 'checksum' in out
    assert 'patched' in _run(TOOL, flash, '--check', expect=0)
    once = flash.read_bytes()
    assert 'already patched' in _run(TOOL, flash, '-o', str(tmp_path / 'again.bin'))
    assert flash.read_bytes() == once, 'patching twice must not change the image'
    assert hashlib.sha256(open(DUMP, 'rb').read()).hexdigest() == src_hash, 'the dump was modified'

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        card = tmp_path / 'card'
        appdir = card / 'XTApps' / 'netprobe'
        filesdir = card / 'AppFiles' / 'netprobe'
        appdir.mkdir(parents=True)
        filesdir.mkdir(parents=True)
        (appdir / 'app.xtapp').write_bytes(_app_container(f'http://10.0.2.2:{port}/hello'))
        sd = tmp_path / 'sd.img'
        _run(os.path.join(TOOLS, 'mksd.py'), sd, '--size', '64M', '--src', card)

        name = instance_name(request.node.name, request.node.nodeid)
        x4emu(name, 'stop', check=False)
        try:
            x4emu(name, 'run', '--flash', flash, '--sd', sd, '--net', '--boot-hold-power',
                  '--icount', SKIP_IDLE, '--fast-epd', timeout=120)
            x4emu(name, 'wait-refresh', '--total', 1, '--timeout', 120)
            x4emu(name, 'tap', *HAMBURGER, '--quiet', 1, '--wait', 20)
            x4emu(name, 'tap', *INKAPP_ROW, '--quiet', 1, '--wait', 20)
            x4emu(name, 'wait-quiet', '--seconds', 1, '--timeout', 20)
            x4emu(name, 'tap', *FIRST_CARD, timeout=60)
            x4emu(name, 'wait-guest-ms', 8000, '--timeout', 60)
            console = emu_log(name, 'console.log')
            assert 'assert failed' not in console and 'Guru Meditation' not in console, console
        finally:
            x4emu(name, 'stop', check=False)
        r = subprocess.run(['mtype', '-i', f'{sd}@@{FAT_OFFSET}', '::/AppFiles/netprobe/net.log'],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        log = r.stdout
        assert 'start' in log, log
        assert 'status=200' in log and 'host-ok' in log, log
        assert 'resp=nil' not in log, log
    finally:
        server.shutdown()
        server.server_close()
