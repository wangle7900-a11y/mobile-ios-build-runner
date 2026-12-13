"""Generic CI runner: only ciphertext and generic phase names reach public logs."""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import traceback
import zipfile

from build_crypto import decrypt_file, encrypt_file, key_from_environment

GODOT_VERSION = '4.6.1-stable'
EDITOR_SHA256 = 'f43613ad72ab1cc9ef14383545f4de344844451a5c9c5f4ea4a923f1f34f91e4'
TEMPLATES_SHA256 = 'e6d372afd4fdfaae9571eb5e3568afcd96ce6db9a569244034154faf0ac69875'


class BuildFailure(Exception):
    pass


def sha(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def child_environment(extra: dict | None = None) -> dict:
    result = {name: value for name, value in os.environ.items()
              if not any(word in name.upper() for word in ('TOKEN', 'SECRET', 'PASSWORD', 'CBUILD_KEY'))}
    result.pop('GH_DEBUG', None)
    if extra:
        result.update(extra)
    return result


def private_command(args: list[str], log: Path, *, cwd: Path | None = None,
                    env: dict | None = None, timeout: int = 1200, check: bool = True) -> int:
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open('ab') as output:
        process = subprocess.Popen(args, cwd=cwd, env=env or child_environment(),
                                   stdout=output, stderr=subprocess.STDOUT,
                                   start_new_session=os.name != 'nt')
        try:
            code = process.wait(timeout=timeout)
        except BaseException:
            if process.poll() is None:
                if os.name != 'nt':
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if os.name != 'nt':
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                    process.wait()
            raise
    if code and check:
        raise BuildFailure('A private build command failed')
    return code


def safe_extract(archive: Path, destination: Path, *, project_only: bool = False) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as source:
        members = source.infolist()
        if len(members) > 100000 or sum(item.file_size for item in members) > 8 * 1024**3:
            raise BuildFailure('Archive limits exceeded')
        seen = set()
        for item in members:
            name = item.filename
            path = PurePosixPath(name)
            if not path.parts or path.is_absolute() or '..' in path.parts or '\\' in name or ':' in name or '\0' in name:
                raise BuildFailure('Unsafe archive path')
            if project_only and path.parts[0] != 'Project':
                raise BuildFailure('Unexpected project archive root')
            if stat.S_ISLNK(item.external_attr >> 16) or name.casefold() in seen:
                raise BuildFailure('Unsupported archive link or duplicate')
            seen.add(name.casefold())
            target = destination.joinpath(*path.parts)
            if not target.resolve().is_relative_to(destination.resolve()):
                raise BuildFailure('Archive escaped extraction directory')
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(item) as reader, target.open('xb') as writer:
                shutil.copyfileobj(reader, writer, 1024 * 1024)
            os.chmod(target, 0o755 if item.external_attr >> 16 & 0o111 else 0o600)


def check_log(path: Path) -> None:
    if re.search(r'SCRIPT ERROR:|Parse Error:|Failed loading resource:|Error loading extension:',
                 path.read_text(encoding='utf-8', errors='replace')):
        raise BuildFailure('Private engine validation reported an error')


def normalize_framework_linkage(app: Path, logs: Path, env: dict) -> None:
    """Canonicalize vendor install names using Apple's native tool before packaging."""
    def commands(binary: Path) -> list[tuple[int, str]]:
        data = binary.read_bytes()
        magic, cpu, _, _, count, total, _, _ = struct.unpack_from('<IiiIIIII', data)
        if magic != 0xfeedfacf or cpu != 0x0100000c:
            raise BuildFailure('Unexpected native architecture')
        cursor = 32
        result = []
        for _ in range(count):
            command, size = struct.unpack_from('<II', data, cursor)
            if size < 8 or cursor + size > 32 + total:
                raise BuildFailure('Malformed native commands')
            if command in (0xc, 0xd, 0x80000018, 0x8000001f, 0x20, 0x80000023):
                start, = struct.unpack_from('<I', data, cursor + 8)
                if not 24 <= start < size:
                    raise BuildFailure('Malformed native string')
                result.append((command, data[cursor + start:cursor + size].split(b'\0', 1)[0].decode('utf-8')))
            cursor += size
        if cursor != 32 + total:
            raise BuildFailure('Malformed native command size')
        return result

    info = plistlib.loads((app / 'Info.plist').read_bytes())
    libraries = {}
    for plist in (app / 'Frameworks').glob('*.framework/Info.plist'):
        metadata = plistlib.loads(plist.read_bytes())
        binary = plist.parent / metadata['CFBundleExecutable']
        libraries[binary] = '@rpath/' + binary.relative_to(app / 'Frameworks').as_posix()
    for binary in (app / 'Frameworks').glob('*.dylib'):
        libraries[binary] = '@rpath/' + binary.name
    aliases = {}
    for binary, canonical in libraries.items():
        for command, name in commands(binary):
            if command == 0xd:
                if name in aliases and aliases[name] != canonical:
                    raise BuildFailure('Ambiguous native install name')
                aliases[name] = canonical
    for binary in [app / info['CFBundleExecutable'], *libraries]:
        flags = []
        for command, name in commands(binary):
            if command == 0xd and binary in libraries and name != libraries[binary]:
                flags.extend(['-id', libraries[binary]])
            elif command != 0xd and name in aliases and name != aliases[name]:
                flags.extend(['-change', name, aliases[name]])
        if flags:
            private_command(['xcrun', 'install_name_tool', *flags, str(binary)], logs / 'native-linkage.log', env=env)


def perform_build(work: Path, plan: dict, logs: Path) -> Path:
    print('ENCRYPTED_BUILD_PHASE ENGINE_SETUP', flush=True)
    if plan.get('godot_version') != GODOT_VERSION:
        raise BuildFailure('Unexpected engine version')
    app = str(plan.get('xcode_name', ''))
    if re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{1,63}', app) is None:
        raise BuildFailure('Invalid private build plan')
    project = work / 'source/Project'
    home = work / 'private-home'
    home.mkdir()
    env = child_environment({'HOME': str(home), 'CFFIXED_USER_HOME': str(home)})
    # The source archive contains only the dedicated Project, not user credentials.
    candidates = [Path('/Applications/Xcode_26.3.app')]
    candidates += sorted(Path('/Applications').glob('Xcode*.app'),
                         key=lambda path: tuple(map(int, re.findall(r'\d+', path.name))), reverse=True)
    for candidate in candidates:
        developer = candidate / 'Contents/Developer'
        if not developer.is_dir():
            continue
        trial = {**env, 'DEVELOPER_DIR': str(developer)}
        if private_command(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], logs / 'xcode-selection.log', env=trial, check=False) == 0:
            env = trial
            break
    else:
        raise BuildFailure('No usable Xcode installation')
    private_command(['xcodebuild', '-version'], logs / 'xcode-version.log', env=env)
    private_command(['xcrun', '--sdk', 'iphoneos', '--show-sdk-version'], logs / 'iphoneos-sdk.log', env=env)
    (logs / 'toolchain.json').write_text(json.dumps({
        'developer_dir': env['DEVELOPER_DIR'],
        'xcode_version': (logs / 'xcode-version.log').read_text(encoding='utf-8').strip(),
        'iphoneos_sdk_version': (logs / 'iphoneos-sdk.log').read_text(encoding='utf-8').strip(),
        'engine_version': GODOT_VERSION,
    }, indent=2), encoding='utf-8')
    base = 'https://github.com/godotengine/godot-builds/releases/download/' + GODOT_VERSION
    editor = work / 'editor.zip'
    templates = work / 'templates.tpz'
    private_command(['curl', '-fsSL', '--retry', '3', base + '/Godot_v' + GODOT_VERSION + '_macos.universal.zip', '-o', str(editor)], logs / 'engine-download.log', env=env)
    private_command(['curl', '-fsSL', '--retry', '3', base + '/Godot_v' + GODOT_VERSION + '_export_templates.tpz', '-o', str(templates)], logs / 'templates-download.log', env=env)
    if sha(editor) != EDITOR_SHA256 or sha(templates) != TEMPLATES_SHA256:
        raise BuildFailure('Official engine checksum mismatch')
    private_command(['unzip', '-q', str(editor), '-d', str(work / 'engine')], logs / 'engine-unpack.log', env=env)
    godot = work / 'engine/Godot.app/Contents/MacOS/Godot'
    godot.chmod(0o755)
    target = home / 'Library/Application Support/Godot/export_templates/4.6.1.stable'
    target.mkdir(parents=True)
    with zipfile.ZipFile(templates) as template_archive:
        for name in ('templates/ios.zip', 'templates/version.txt'):
            (target / PurePosixPath(name).name).write_bytes(template_archive.read(name))
    print('ENCRYPTED_BUILD_PHASE IMPORT', flush=True)
    for label in ('bootstrap', 'import'):
        log = logs / ('godot-' + label + '.log')
        private_command([str(godot), '--headless', '--path', str(project), '--editor', '--import', '--quit'], log, env=env)
        if label == 'import':
            check_log(log)
    xcode = work / 'Xcode'
    xcode.mkdir()
    export_log = logs / 'godot-export.log'
    print('ENCRYPTED_BUILD_PHASE EXPORT', flush=True)
    private_command([str(godot), '--headless', '--path', str(project), '--export-release', 'iOS', str(xcode / (app + '.ipa'))], export_log, env=env)
    check_log(export_log)
    print('ENCRYPTED_BUILD_PHASE XCODE', flush=True)
    private_command(['xcodebuild', '-project', str(xcode / (app + '.xcodeproj')), '-scheme', app,
                     '-configuration', 'Release', '-sdk', 'iphoneos', '-arch', 'arm64',
                     '-derivedDataPath', str(work / 'out'), 'CODE_SIGNING_ALLOWED=NO',
                     'CODE_SIGNING_REQUIRED=NO', 'CODE_SIGN_IDENTITY='], logs / 'xcodebuild.log', env=env, timeout=1800)
    apps = list((work / 'out/Build/Products/Release-iphoneos').glob('*.app'))
    if len(apps) != 1:
        raise BuildFailure('Unexpected app products')
    payload = work / 'Payload'
    payload.mkdir()
    shutil.copytree(apps[0], payload / apps[0].name, symlinks=True)
    print('ENCRYPTED_BUILD_PHASE NATIVE_LINKAGE', flush=True)
    normalize_framework_linkage(payload / apps[0].name, logs, env)
    artifacts = work / 'private-artifacts'
    artifacts.mkdir()
    ipa = artifacts / str(plan['ipa_name'])
    if ipa.name != str(plan['ipa_name']) or ipa.suffix != '.ipa':
        raise BuildFailure('Invalid output filename')
    private_command(['zip', '-qry', str(ipa), 'Payload'], logs / 'ipa-package.log', cwd=work, env=env)
    ipa.with_suffix('.ipa.sha256').write_text(sha(ipa) + '  ' + ipa.name + '\n', encoding='utf-8')
    print('ENCRYPTED_BUILD_PHASE VERIFY', flush=True)
    private_command([sys.executable, str(work / 'envelope/private/verify_ipa.py'), '--ipa', str(ipa),
                     '--build', str(plan.get('bundle_build', '1')),
                     '--report', str(artifacts / 'ipa-validation.json')], logs / 'ipa-validation.log', env=env)
    return artifacts


def encrypted_result(work: Path, outputs: Path, request: str, key: bytes, result: dict) -> Path:
    logs = work / 'logs'
    logs.mkdir(exist_ok=True)
    (logs / 'result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    plain = work / 'private-result.zip'
    with zipfile.ZipFile(plain, 'w', zipfile.ZIP_DEFLATED, compresslevel=1) as bundle:
        for root in (logs, work / 'private-artifacts'):
            if root.is_dir():
                for path in sorted(root.rglob('*')):
                    if path.is_file() and not path.is_symlink():
                        bundle.write(path, path.relative_to(work).as_posix(),
                                     compress_type=zipfile.ZIP_STORED if path.suffix == '.ipa' else zipfile.ZIP_DEFLATED)
        # Engine-created user logs are private too, even when outside the explicit subprocess logs.
        private_home = work / 'private-home'
        if private_home.is_dir():
            for path in private_home.rglob('*'):
                if path.is_file() and not path.is_symlink() and path.suffix in ('.log', '.jsonl'):
                    bundle.write(path, path.relative_to(work).as_posix())
    outputs.mkdir(parents=True, exist_ok=True)
    encrypted = outputs / ('result-' + request + '.cbuild')
    encrypt_file(plain, encrypted, key)
    encrypted.with_suffix('.cbuild.sha256').write_text(sha(encrypted) + '  ' + encrypted.name + '\n')
    return encrypted


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--asset', required=True)
    parser.add_argument('--cipher-sha256', required=True)
    parser.add_argument('--request', required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    # These are generic public identifiers, never plaintext project metadata.
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repo) or not re.fullmatch(r'input-[a-f0-9]{12}\.cbuild', args.asset) or not re.fullmatch(r'[a-f0-9]{64}', args.cipher_sha256) or not re.fullmatch(r'[A-Za-z0-9_-]{6,80}', args.request):
        print('ENCRYPTED_BUILD_FAILED invalid_public_identifier')
        return 1
    work = args.work_dir.resolve()
    runner_temp = Path(os.environ.get('RUNNER_TEMP', '')).resolve()
    if not work.is_relative_to(runner_temp) or not work.name.startswith('private-build-') or work.exists():
        print('ENCRYPTED_BUILD_FAILED invalid_work_directory')
        return 1
    key = None
    token = os.environ.pop('GH_TOKEN', '')
    result = {'ok': False, 'phase': 'key'}
    encrypted = None
    work.mkdir(mode=0o700)
    logs = work / 'logs'
    logs.mkdir()
    def interrupted(_number, _frame):
        raise BuildFailure('Build was interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        key = key_from_environment()
        result['phase'] = 'download'
        print('ENCRYPTED_BUILD_PHASE DOWNLOAD', flush=True)
        incoming = work / 'input.cbuild'
        private_command(['gh', 'release', 'download', 'encrypted-inputs', '--repo', args.repo,
                         '-p', args.asset, '-O', str(incoming)], logs / 'input-download.log', env=child_environment({'GH_TOKEN': token}))
        if sha(incoming) != args.cipher_sha256:
            raise BuildFailure('Encrypted input checksum mismatch')
        result['phase'] = 'decrypt'
        print('ENCRYPTED_BUILD_PHASE AUTHENTICATE_INPUT', flush=True)
        envelope = work / 'input.zip'
        decrypt_file(incoming, envelope, key)
        safe_extract(envelope, work / 'envelope')
        plan = json.loads((work / 'envelope/private/build-plan.json').read_text(encoding='utf-8'))
        source = work / 'envelope/source.zip'
        if sha(source) != plan['source_zip_sha256']:
            raise BuildFailure('Private source checksum mismatch')
        safe_extract(source, work / 'source', project_only=True)
        result['phase'] = 'build'
        perform_build(work, plan, logs)
        result.update(ok=True, phase='complete')
    except BaseException:
        (logs / 'private-failure.txt').write_text(traceback.format_exc(), encoding='utf-8')
    finally:
        try:
            if key is not None:
                print('ENCRYPTED_BUILD_PHASE ENCRYPT_RESULT', flush=True)
                encrypted = encrypted_result(work, args.output_dir, args.request, key, result)
                publish_env = child_environment({'GH_TOKEN': token})
                print('ENCRYPTED_BUILD_PHASE PUBLISH_CIPHERTEXT', flush=True)
                exists = private_command(['gh', 'release', 'view', 'encrypted-results', '--repo', args.repo], logs / 'publish.log', env=publish_env, check=False)
                if exists:
                    private_command(['gh', 'release', 'create', 'encrypted-results', '--repo', args.repo,
                                     '--title', 'Encrypted build results', '--notes', 'Authenticated encrypted artifacts only.'], logs / 'publish.log', env=publish_env)
                private_command(['gh', 'release', 'upload', 'encrypted-results', '--repo', args.repo,
                                 str(encrypted), str(encrypted.with_suffix('.cbuild.sha256'))], logs / 'publish.log', env=publish_env)
        except BaseException:
            result.update(ok=False, phase='encrypted_result_publish')
        finally:
            if key is not None and (logs / 'publish.log').exists():
                # Publishing diagnostics are also withheld from the public log stream.
                with contextlib.suppress(Exception):
                    publish_cipher = args.output_dir / ('publish-' + args.request + '.cbuild')
                    encrypt_file(logs / 'publish.log', publish_cipher, key)
                    # One small encrypted diagnostic upload, including when the main upload failed.
                    # Its transport output is discarded; never fall back to plaintext logs/artifacts.
                    subprocess.run(['gh', 'release', 'upload', 'encrypted-results', '--repo', args.repo,
                                    str(publish_cipher)], env=child_environment({'GH_TOKEN': token}),
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
            # Decrypted sources, IPA, key-free detailed logs and caches never remain as workflow artifacts.
            if work.is_relative_to(runner_temp) and work.name.startswith('private-build-'):
                shutil.rmtree(work)
    print('ENCRYPTED_BUILD_' + ('OK' if result['ok'] else 'FAILED') + ' phase=' + str(result['phase']))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        print('ENCRYPTED_BUILD_FAILED runner_setup')
        raise SystemExit(1)
