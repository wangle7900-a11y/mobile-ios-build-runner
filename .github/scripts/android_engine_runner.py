"""Generic upstream-only Android engine and Linux semantics QA; ciphertext outputs only."""
from __future__ import annotations
import argparse
import ast
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import signal
import struct
import subprocess
import sys
import traceback
import urllib.request
import zipfile

from build_crypto import decrypt_file, encrypt_file, key_from_environment
from encrypted_ios_runner import BuildFailure, child_environment, encrypted_result, private_command, sha, safe_extract

COMMIT = '14d19694e0c88a3f9e82d899a0400f27a24c176e'
DEFINE = 'GODOT_GDSCRIPT_EARLY_AST_RELEASE=1'
KINDS = ('android-arm64', 'linux-semantics')


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BuildFailure(message)


def relative_file(root: Path, value: str) -> Path:
    name = PurePosixPath(value)
    require(bool(value) and '\\' not in value and not name.is_absolute() and
            '..' not in name.parts and ':' not in value, 'Unsafe review input path')
    target = root.joinpath(*name.parts)
    require(target.is_file() and not target.is_symlink() and target.resolve().is_relative_to(root.resolve()),
            'Review input is missing or linked')
    return target


def validate_spec(root: Path) -> dict:
    spec = json.loads((root / 'spec.json').read_text(encoding='utf-8'))
    require(spec.get('schema') == 1 and spec.get('ready_for_dispatch') is True, 'Review is incomplete')
    require(spec['source_commit'] == COMMIT and spec['source_repository'] == 'https://github.com/godotengine/godot.git', 'Unexpected upstream source')
    require(spec['cpp_define'] == DEFINE and spec['setting'] == 'memory/gdscript/release_reload_temporaries', 'Unexpected opt-in contract')
    require((spec['ndk_version'], spec['minimum_android_api'], spec['compile_sdk'], spec['build_tools'], spec['java_major'], spec['scons_version']) ==
            ('28.1.13356709', 24, 35, '35.0.1', 17, '4.10.1'), 'Unexpected toolchain')
    patch = relative_file(root, spec['patch_path'])
    require(sha(patch) == spec['patch_sha256'], 'Patch digest mismatch')
    require(spec['patched_files'] and len(spec['patched_files']) == 3 and len(set(spec['patched_files'])) == 3, 'Expected three upstream patch files')
    require(set(spec['patched_file_sha256']) == set(spec['patched_files']), 'Patched source hash scope mismatch')
    require(all(name.startswith('modules/gdscript/') and name.endswith(('.cpp', '.h')) for name in spec['patched_files']), 'Patch scope changed')
    diff = patch.read_text(encoding='utf-8')
    changed = re.findall(r'^diff --git a/(\S+) b/(\S+)$', diff, re.M)
    require(len(changed) == 3 and all(a == b for a, b in changed) and {a for a, b in changed} == set(spec['patched_files']), 'Patch paths mismatch')
    require('GIT binary patch' not in diff and '\nnew file mode ' not in diff and '\ndeleted file mode ' not in diff, 'Patch must modify text only')
    files = spec['fixture_files']
    archive = relative_file(root, spec['fixture_archive'])
    require(sha(archive) == spec['fixture_archive_sha256'], 'Synthetic archive digest mismatch')
    require(files and spec['fixture_entry'] == 'run_suite.gd' and spec['fixture_formats'] == ['source', 'gdc'], 'Synthetic fixture contract changed')
    with zipfile.ZipFile(archive) as bundle:
        members = [item for item in bundle.infolist() if not item.is_dir()]
        require(len(members) <= 4096 and sum(item.file_size for item in members) <= 32 * 1024 * 1024 and
                len(members) == len(files) and {item.filename for item in members} == set(files), 'Synthetic archive scope mismatch')
        for item in members:
            name = PurePosixPath(item.filename)
            require(not name.is_absolute() and '..' not in name.parts and '\\' not in item.filename and
                    name.parts[0] in spec['fixture_formats'], 'Unsafe synthetic member')
            require(hashlib.sha256(bundle.read(item)).hexdigest() == files[item.filename], 'Fixture member digest mismatch')
        require(all(format_ + '/project.godot' in files for format_ in spec['fixture_formats']), 'Synthetic projects missing')
    require(set(spec['fixture_required_cases']) == {'chain', 'cycle', 'inheritance', 'containers_lambda', 'static_init', 'threaded', 'dependency_error'}, 'Fixture coverage contract changed')
    return spec


def build_arguments(kind: str, jobs: int) -> list[str]:
    common = ['scons', '-j' + str(jobs), 'target=template_release', 'production=yes',
              'dev_build=no', 'debug_symbols=no', 'lto=none', 'cppdefines=' + DEFINE]
    if kind == 'android-arm64':
        return common + ['platform=android', 'arch=arm64', 'ndk_platform=android-24',
                         'generate_android_binaries=no', 'swappy=yes', 'vulkan=yes', 'opengl3=yes',
                         'modules_enabled_by_default=yes', 'module_text_server_fb_enabled=yes',
                         'disable_3d=no', 'disable_xr=no',
                         'linkflags=-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384']
    require(kind == 'linux-semantics', 'Unknown build kind')
    return common + ['platform=linuxbsd', 'arch=x86_64', 'disable_3d=yes', 'disable_path_overrides=no',
                     'x11=no', 'wayland=no', 'vulkan=no', 'opengl3=no', 'accesskit=no',
                     'alsa=no', 'pulseaudio=no', 'dbus=no', 'speechd=no', 'fontconfig=no', 'udev=no',
                     'modules_enabled_by_default=no', 'module_gdscript_enabled=yes',
                     'module_text_server_fb_enabled=yes']


def build_jobs() -> int:
    try:
        text = Path('/proc/meminfo').read_text(encoding='utf-8')
        value = re.search(r'^MemAvailable:\s*(\d+) kB', text, re.M) or re.search(r'^MemTotal:\s*(\d+) kB', text, re.M)
        memory = int(value.group(1)) * 1024
    except (OSError, ValueError, AttributeError):
        memory = 0
    return min(4 if memory >= 10 * 1024 ** 3 else 2, os.cpu_count() or 1)


def inspect_elf(binary: Path, *, android: bool, engine: bool = True) -> dict:
    data = binary.read_bytes()
    require(data[:7] == b'\x7fELF\x02\x01\x01', 'Expected little-endian ELF64')
    fields = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
    kind, machine, _, _, phoff, shoff, _, _, phsize, phcount, shsize, shcount, _ = fields
    require((kind == 3 if android else kind in (2, 3)) and machine == (183 if android else 62), 'Unexpected native ELF architecture')
    require(phsize == 56 and phcount > 0 and phoff + phcount * phsize <= len(data), 'Invalid ELF program table')
    segments = [struct.unpack_from('<IIQQQQQQ', data, phoff + i * phsize) for i in range(phcount)]
    loads = []
    for segment in segments:
        type_, flags, offset, address, _, filesz, memsz, align = segment
        if type_ == 1:
            require(offset + filesz <= len(data) and memsz >= filesz and align > 0, 'Invalid ELF load extent')
            if android:
                require(align >= 0x4000 and align & (align - 1) == 0 and offset % align == address % align, 'ELF is not 16KiB-load compatible')
            loads.append({'offset': offset, 'virtual_address': address, 'align': align, 'flags': flags})
    require(bool(loads), 'No ELF load segments')
    dynamic = {}
    for type_, _, offset, _, _, filesz, _, _ in segments:
        if type_ == 2:
            require(offset + filesz <= len(data) and filesz % 16 == 0, 'Invalid ELF dynamic table')
            for position in range(offset, offset + filesz, 16):
                tag, value = struct.unpack_from('<QQ', data, position)
                if tag == 0:
                    break
                dynamic.setdefault(tag, []).append(value)
    soname = None
    if 5 in dynamic and 14 in dynamic:
        pointer = dynamic[5][0]
        candidates = [offset + pointer - address for type_, _, offset, address, _, filesz, _, _ in segments
                      if type_ == 1 and address <= pointer < address + filesz]
        require(len(candidates) == 1, 'Unmapped ELF dynamic strings')
        position = candidates[0] + dynamic[14][0]
        soname = data[position:data.index(b'\0', position)].decode('utf-8')
    if android and engine:
        require(soname == 'libgodot_android.so', 'Unexpected Android library SONAME')
    symbols = set()
    require(shsize == 64 and shoff + shcount * shsize <= len(data), 'Invalid ELF section table')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shsize) for i in range(shcount)]
    for section in sections:
        if section[1] != 11:
            continue
        _, _, _, _, offset, size, link, _, _, entrysize = section
        require(entrysize == 24 and link < len(sections), 'Invalid ELF dynamic symbols')
        strings = sections[link]
        table = data[strings[4]:strings[4] + strings[5]]
        for cursor in range(offset, offset + size, entrysize):
            name, info, _, index, _, _ = struct.unpack_from('<IBBHQQ', data, cursor)
            if name < len(table) and index != 0 and info >> 4 in (1, 2):
                symbols.add(table[name:].split(b'\0', 1)[0].decode('utf-8'))
    if android and engine:
        require('Java_org_godotengine_godot_GodotLib_initialize' in symbols, 'Missing Android JNI ABI')
    return {'file': binary.name, 'sha256': sha(binary), 'bytes': len(data), 'machine': machine,
            'elf_type': kind, 'soname': soname, 'load_segments': loads, 'jni_initialize_export':
            'Java_org_godotengine_godot_GodotLib_initialize' in symbols}


def validate_upstream(source: Path, spec: dict) -> None:
    tree = ast.parse((source / 'platform/android/detect.py').read_text(encoding='utf-8'))
    constants = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ('get_ndk_version', 'get_min_target_api'):
            constants[node.name] = ast.literal_eval(node.body[0].value)
    require(constants == {'get_ndk_version': spec['ndk_version'], 'get_min_target_api': spec['minimum_android_api']}, 'Upstream native toolchain changed')
    gradle = (source / 'platform/android/java/app/config.gradle').read_text(encoding='utf-8')
    for expression in (r"ndkVersion\s*:\s*'28\.1\.13356709'", r'compileSdk\s*:\s*35', r"buildTools\s*:\s*'35\.0\.1'", r'JavaVersion.VERSION_17'):
        require(re.search(expression, gradle) is not None, 'Upstream Java toolchain changed')
    construct = (source / 'SConstruct').read_text(encoding='utf-8')
    require('env.Append(CPPDEFINES=env.get("cppdefines", "").split())' in construct and
            'env.Append(LINKFLAGS=env.get("linkflags", "").split())' in construct, 'SCons flag interface changed')


def stage_source(work: Path, root: Path, spec: dict, logs: Path, env: dict) -> Path:
    print('ENGINE_QA_PHASE UPSTREAM_SOURCE', flush=True)
    source = work / 'upstream'
    source.mkdir()
    for command in (['git', 'init', '-q'], ['git', '-c', 'credential.helper=', 'fetch', '--no-tags', '--depth=1', spec['source_repository'], COMMIT],
                    ['git', 'checkout', '--detach', '--quiet', 'FETCH_HEAD'], ['git', 'rev-parse', 'HEAD']):
        private_command(command, logs / 'source.log', cwd=source, env=env, timeout=600)
    require((logs / 'source.log').read_text(encoding='utf-8').splitlines()[-1] == COMMIT, 'Source revision mismatch')
    validate_upstream(source, spec)
    for name, hashes in spec['patched_file_sha256'].items():
        require(sha(relative_file(source, name)) == hashes['original_sha256'], 'Upstream patch input digest mismatch')
    patch = relative_file(root, spec['patch_path'])
    private_command(['git', 'apply', '--check', str(patch)], logs / 'patch.log', cwd=source, env=env)
    private_command(['git', 'apply', str(patch)], logs / 'patch.log', cwd=source, env=env)
    changed = subprocess.run(['git', 'diff', '--name-only'], cwd=source, env=env, capture_output=True, text=True, check=True).stdout.splitlines()
    require(set(changed) == set(spec['patched_files']), 'Applied patch escaped approved files')
    for name, hashes in spec['patched_file_sha256'].items():
        require(sha(relative_file(source, name)) == hashes['patched_sha256'], 'Patched source digest mismatch')
    return source


def android_setup(work: Path, spec: dict, logs: Path, env: dict) -> tuple[dict, Path]:
    print('ENGINE_QA_PHASE ANDROID_TOOLCHAIN', flush=True)
    sdk = Path(os.environ.get('ANDROID_HOME', os.environ.get('ANDROID_SDK_ROOT', '')))
    require(sdk.is_absolute() and sdk.is_dir(), 'Official runner Android SDK is missing')
    manager = sdk / 'cmdline-tools/latest/bin/sdkmanager'
    require(manager.is_file(), 'Android command-line tools missing')
    private_command(['java', '-version'], logs / 'java.log', env=env)
    require(re.search(r'version "17[.\"]', (logs / 'java.log').read_text()), 'JDK17 is required')
    private_command([str(manager), '--sdk_root=' + str(sdk), 'ndk;' + spec['ndk_version'],
                     'platforms;android-35', 'build-tools;35.0.1'], logs / 'sdkmanager.log', env=env, timeout=1200)
    ndk = sdk / 'ndk' / spec['ndk_version']
    require(re.search(r'Pkg.Revision\s*=\s*28\.1\.13356709', (ndk / 'source.properties').read_text()), 'Installed NDK revision mismatch')
    require((sdk / 'platforms/android-35/android.jar').is_file() and (sdk / 'build-tools/35.0.1/source.properties').is_file(), 'Requested SDK packages missing')
    env = dict(env, ANDROID_HOME=str(sdk), ANDROID_SDK_ROOT=str(sdk))
    private_command([str(ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang'), '--version'], logs / 'clang.log', env=env)
    return env, ndk


def install_swappy(source: Path, work: Path, spec: dict) -> None:
    require(spec['swappy_url'] == 'https://github.com/godotengine/godot-swappy/releases/download/from-source-2025-01-31/godot-swappy.zip', 'Unexpected Swappy source')
    archive = work / 'swappy.zip'
    with urllib.request.urlopen(spec['swappy_url'], timeout=120) as response, archive.open('wb') as output:
        shutil.copyfileobj(response, output)
    require(sha(archive) == spec['swappy_sha256'], 'Swappy archive digest mismatch')
    with zipfile.ZipFile(archive) as bundle:
        for arch in ('arm64-v8a', 'armeabi-v7a', 'x86', 'x86_64'):
            name = arch + '/libswappy_static.a'
            target = source / 'thirdparty/swappy-frame-pacing' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(bundle.read(name))


def compare_semantics(reports: list[dict], required: list[str]) -> None:
    require(len(reports) == 4 and all(item.get('ok') is True for item in reports), 'Synthetic fixture failed')
    for item in reports:
        require(set(required).issubset(item.get('semantic_results', {})), 'Fixture coverage incomplete')
    require(all(item['semantic_results'] == reports[0]['semantic_results'] for item in reports), 'Source/GDC or on/off semantics differ')


def check_fixture_log(path: Path) -> None:
    """Only explicitly bracketed expected compile errors are permitted."""
    text = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', path.read_text(encoding='utf-8', errors='replace'))
    inside = False
    blocks = 0
    errors = 0
    for line in text.splitlines():
        if line.strip() == 'ENGINE_QA_EXPECTED_ERROR_BEGIN':
            require(not inside, 'Nested expected error marker')
            inside = True
            errors = 0
        elif line.strip() == 'ENGINE_QA_EXPECTED_ERROR_END':
            require(inside and errors > 0, 'Empty or unmatched expected error marker')
            inside = False
            blocks += 1
        elif re.match(r'\s*(SCRIPT ERROR:|ERROR:|USER ERROR:|Parse Error:)', line):
            require(inside, 'Unexpected fixture engine error')
            errors += 1
    require(not inside and blocks > 0, 'Expected dependency-error fixture was not exercised')


def run_linux_fixtures(binary: Path, work: Path, root: Path, spec: dict, logs: Path,
                       artifacts: Path, env: dict) -> None:
    fixtures = work / 'fixtures'
    safe_extract(relative_file(root, spec['fixture_archive']), fixtures)
    transformations = []
    for format_ in spec['fixture_formats']:
        project = fixtures / format_ / 'project.godot'
        before = sha(project)
        text = project.read_bytes()
        require(b'[application]' in text and b'run/flush_stdout_on_print' not in text,
                'Unexpected fixture logging setting')
        newline = b'\r\n' if b'\r\n' in text else b'\n'
        project.write_bytes(text.replace(b'[application]', b'[application]' + newline + b'run/flush_stdout_on_print=true', 1))
        transformations.append({'project': format_ + '/project.godot', 'before_sha256': before,
                                'after_sha256': sha(project), 'setting': 'application/run/flush_stdout_on_print',
                                'value': True, 'purpose': 'Keep expected stdout markers ordered with unbuffered stderr'})
    # All semantic scripts and the frozen input ZIP stay byte-for-byte unchanged.
    for name, digest in spec['fixture_files'].items():
        if name not in ('source/project.godot', 'gdc/project.godot'):
            require(sha(relative_file(fixtures, name)) == digest, 'Semantic fixture changed')
    (artifacts / 'fixture-log-settings.json').write_text(json.dumps(transformations, indent=2), encoding='utf-8')
    reports = []
    print('ENGINE_QA_PHASE SEMANTIC_AB', flush=True)
    for format_ in spec['fixture_formats']:
        for mode in (False, True):
            name = 'semantics-' + format_ + '-' + str(mode).lower()
            report = artifacts / (name + '.json')
            private_command([str(binary), '--headless', '--path', str(fixtures / format_), '--script',
                             'res://' + spec['fixture_entry'], '--', '--early-ast-release=' + str(mode).lower(),
                             '--report=' + str(report)], logs / (name + '.log'), env=env, timeout=240)
            result = json.loads(report.read_text(encoding='utf-8'))
            require(result.get('early_ast_release') is mode, 'Fixture ignored requested setting')
            check_fixture_log(logs / (name + '.log'))
            reports.append(result)
    compare_semantics(reports, spec['fixture_required_cases'])


def linux_recheck(work: Path, root: Path, spec: dict, logs: Path, args, key: bytes, token: str) -> None:
    require(args.kind == 'linux-semantics' and re.fullmatch(r'[0-9]{1,20}', args.source_run_id) is not None and
            re.fullmatch(r'result-[A-Za-z0-9_-]+-linux-semantics\.cbuild', args.source_asset) is not None and
            all(re.fullmatch(r'[a-f0-9]{64}', value) for value in (args.source_cipher_sha256, args.source_binary_sha256)),
            'Invalid restricted replay input')
    env = child_environment()
    env.update(XDG_DATA_HOME=str(work / 'user-data'), XDG_CONFIG_HOME=str(work / 'user-config'),
               XDG_CACHE_HOME=str(work / 'user-cache'))
    transport = child_environment({'GH_TOKEN': token})
    print('ENGINE_QA_PHASE AUTHENTICATE_REUSED_BINARY', flush=True)
    private_command(['gh', 'api', 'repos/' + args.repo + '/actions/runs/' + args.source_run_id],
                    logs / 'source-run.json', env=transport)
    run = json.loads((logs / 'source-run.json').read_text(encoding='utf-8'))
    require(run['path'] == '.github/workflows/android-engine-qa.yml' and
            run['display_title'].startswith('Engine QA '), 'Unexpected source workflow')
    require(args.source_asset == 'result-' + run['display_title'][len('Engine QA '):] + '-linux-semantics.cbuild',
            'Encrypted asset does not belong to source run')
    private_command(['gh', 'api', 'repos/' + args.repo + '/contents/.github/engineqa/spec.json?ref=' + run['head_sha']],
                    logs / 'source-spec-response.json', env=transport)
    prior = json.loads(base64.b64decode(json.loads((logs / 'source-spec-response.json').read_text())['content']))
    for field in ('source_commit', 'patch_sha256', 'fixture_archive_sha256', 'cpp_define'):
        require(prior[field] == spec[field], 'Reused binary source/patch/fixture association mismatch')
    incoming = work / 'reused.cbuild'
    private_command(['gh', 'release', 'download', 'encrypted-results', '--repo', args.repo,
                     '-p', args.source_asset, '-O', str(incoming)], logs / 'reuse-download.log', env=transport)
    require(sha(incoming) == args.source_cipher_sha256, 'Reused ciphertext digest mismatch')
    plain = work / 'reused.zip'
    decrypt_file(incoming, plain, key)
    safe_extract(plain, work / 'reused')
    binary = work / 'reused/private-artifacts/godot.linuxbsd.template_release.x86_64'
    require(sha(binary) == args.source_binary_sha256, 'Reused native binary digest mismatch')
    require((work / 'reused/logs/source.log').read_text().splitlines()[-1] == COMMIT,
            'Reused build upstream revision mismatch')
    native = inspect_elf(binary, android=False)
    artifacts = work / 'private-artifacts'
    artifacts.mkdir()
    for name in (binary.name, 'LICENSE.txt', 'COPYRIGHT.txt'):
        shutil.copy2(work / 'reused/private-artifacts' / name, artifacts / name)
    shutil.copytree(work / 'reused/logs', logs / 'reused-build')
    run_linux_fixtures(binary, work, root, spec, logs, artifacts, env)
    require(sha(binary) == args.source_binary_sha256, 'Reused binary changed during QA')
    manifest = {'source_commit': COMMIT, 'patch_sha256': spec['patch_sha256'], 'cpp_define': DEFINE,
                'build_kind': args.kind, 'mode': 'linux-recheck', 'native_compilation': False,
                'source_run_id': args.source_run_id, 'source_run_commit': run['head_sha'],
                'source_cipher_sha256': args.source_cipher_sha256, 'artifacts': [native],
                'fixture_sha256': spec['fixture_files'], 'runtime_phone_tested': False}
    (artifacts / 'engine-manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')


def build(work: Path, root: Path, spec: dict, kind: str, logs: Path) -> None:
    env = child_environment()
    env.update(XDG_DATA_HOME=str(work / 'user-data'), XDG_CONFIG_HOME=str(work / 'user-config'),
               XDG_CACHE_HOME=str(work / 'user-cache'))
    require(shutil.disk_usage(work).free >= 8 * 1024 ** 3, 'Insufficient standard runner free disk')
    source = stage_source(work, root, spec, logs, env)
    ndk = None
    if kind == 'android-arm64':
        env, ndk = android_setup(work, spec, logs, env)
        install_swappy(source, work, spec)
    else:
        private_command(['g++', '--version'], logs / 'compiler.log', env=env)
        private_command(['pkg-config', '--version'], logs / 'pkg-config.log', env=env)
    private_command(['scons', '--version'], logs / 'scons.log', env=env)
    require('v4.10.1' in (logs / 'scons.log').read_text(), 'SCons version mismatch')
    command = build_arguments(kind, build_jobs())
    print('ENGINE_QA_PHASE COMPILE', flush=True)
    private_command(command, logs / 'compile.log', cwd=source, env=env, timeout=5400)
    artifacts = work / 'private-artifacts'
    artifacts.mkdir()
    for license_name in ('LICENSE.txt', 'COPYRIGHT.txt'):
        shutil.copy2(source / license_name, artifacts / license_name)
    records = []
    if kind == 'android-arm64':
        library = source / 'platform/android/java/lib/libs/release/arm64-v8a/libgodot_android.so'
        require(library.is_file(), 'Expected Android release native library missing')
        for binary in (library, library.with_name('libc++_shared.so')):
            require(binary.is_file(), 'Expected paired native runtime missing')
            records.append(inspect_elf(binary, android=True, engine=binary == library))
            shutil.copy2(binary, artifacts / binary.name)
        private_command([str(ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf'), '-h', '-l', '-d', '-Ws', str(library)], logs / 'readelf.log', env=env)
    else:
        binary = source / 'bin/godot.linuxbsd.template_release.x86_64'
        require(binary.is_file(), 'Expected Linux release executable missing')
        records.append(inspect_elf(binary, android=False))
        shutil.copy2(binary, artifacts / binary.name)
        run_linux_fixtures(binary, work, root, spec, logs, artifacts, env)
    manifest = {'source_commit': COMMIT, 'patch_sha256': spec['patch_sha256'], 'cpp_define': DEFINE,
                'build_kind': kind, 'command': command, 'artifacts': records,
                'android_features': 'default modules/3D/XR/Vulkan/OpenGL/GDExtension retained' if kind == 'android-arm64' else 'NOT A GAME ENGINE DELIVERY: reduced headless semantic fixture runner',
                'ndk_version': spec['ndk_version'] if ndk else None,
                'fixture_sha256': spec['fixture_files'], 'runtime_phone_tested': False}
    (artifacts / 'engine-manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--request', required=True)
    parser.add_argument('--kind', choices=KINDS, required=True)
    parser.add_argument('--mode', choices=('build', 'linux-recheck'), default='build')
    parser.add_argument('--source-run-id', default='')
    parser.add_argument('--source-asset', default='')
    parser.add_argument('--source-cipher-sha256', default='')
    parser.add_argument('--source-binary-sha256', default='')
    parser.add_argument('--spec-root', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repo) is not None and
            re.fullmatch(r'[A-Za-z0-9_-]{6,50}', args.request) is not None, 'Invalid public identifier')
    require(platform.system() == 'Linux' and platform.machine() in ('x86_64', 'AMD64'), 'Standard Ubuntu AMD64 runner required')
    runner_temp = Path(os.environ['RUNNER_TEMP']).resolve()
    work = args.work_dir.resolve()
    outputs = args.output_dir.resolve()
    require(work.is_relative_to(runner_temp) and work.name.startswith('private-engine-') and not work.exists() and
            outputs.is_relative_to(runner_temp), 'Unsafe temporary directory')
    token = os.environ.pop('GH_TOKEN', '')
    key = key_from_environment()
    require(bool(token), 'Repository token missing')
    work.mkdir(mode=0o700)
    logs = work / 'logs'
    logs.mkdir()
    result = {'ok': False, 'phase': 'review', 'kind': args.kind}
    request = args.request + '-' + args.kind
    def interrupted(_number, _frame):
        raise BuildFailure('Build interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        spec = validate_spec(args.spec_root.resolve())
        result['phase'] = 'build'
        if args.mode == 'linux-recheck':
            linux_recheck(work, args.spec_root.resolve(), spec, logs, args, key, token)
        else:
            build(work, args.spec_root.resolve(), spec, args.kind, logs)
        result.update(ok=True, phase='complete')
    except BaseException:
        (logs / 'private-failure.txt').write_text(traceback.format_exc(), encoding='utf-8')
    finally:
        try:
            print('ENGINE_QA_PHASE ENCRYPT_RESULT', flush=True)
            encrypted = encrypted_result(work, outputs, request, key, result)
            env = child_environment({'GH_TOKEN': token})
            print('ENGINE_QA_PHASE PUBLISH_CIPHERTEXT', flush=True)
            # The existing repository release is intentionally reused; no source or plaintext assets.
            private_command(['gh', 'release', 'upload', 'encrypted-results', '--repo', args.repo,
                             str(encrypted), str(encrypted.with_suffix('.cbuild.sha256'))], logs / 'publish.log', env=env, timeout=600)
        except BaseException:
            result.update(ok=False, phase='encrypted_publish')
        finally:
            if (logs / 'publish.log').exists():
                with contextlib.suppress(Exception):
                    small = outputs / ('publish-' + request + '.cbuild')
                    encrypt_file(logs / 'publish.log', small, key)
                    subprocess.run(['gh', 'release', 'upload', 'encrypted-results', '--repo', args.repo, str(small)],
                                   env=child_environment({'GH_TOKEN': token}), stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=45)
            shutil.rmtree(work)
    print('ENGINE_QA_' + ('OK' if result['ok'] else 'FAILED') + ' phase=' + result['phase'])
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        print('ENGINE_QA_FAILED runner_setup')
        raise SystemExit(1)
