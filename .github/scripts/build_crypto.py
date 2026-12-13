"""Streaming authenticated file encryption for an encrypted build pipeline.

Public format: magic(8), version(1), random nonce(12), plaintext length(u64 BE),
ciphertext(length), GCM authentication tag(16). The entire header is AAD.
Only an authenticated completed plaintext file is committed to its destination.
"""
from __future__ import annotations
import argparse
import base64
import contextlib
import os
from pathlib import Path
import secrets
import struct
import sys
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b'CDBLDGCM'
VERSION = 1
HEADER = struct.Struct('>8sB12sQ')
TAG_BYTES = 16
CHUNK_BYTES = 1024 * 1024


class CryptoError(Exception):
    pass


def validate_key(key: bytes) -> bytes:
    if len(key) != 32:
        raise CryptoError('A 32-byte AES-256 key is required')
    return key


def key_from_file(path: Path) -> bytes:
    return validate_key(path.read_bytes())


def key_from_environment(name: str = 'CBUILD_KEY_B64') -> bytes:
    # Remove the value before starting any build subprocesses.
    value = os.environ.pop(name, '')
    try:
        return validate_key(base64.b64decode(value, validate=True))
    except Exception as error:
        raise CryptoError('Build encryption secret is absent or invalid') from error


def generate_key_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(secrets.token_bytes(32))
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        raise


@contextlib.contextmanager
def _atomic_destination(destination: Path):
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('Destination already exists')
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix='.' + destination.name + '.', suffix='.part', dir=destination.parent)
    temporary = Path(name)
    try:
        os.chmod(temporary, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        # Atomic no-overwrite commit, supported on the NTFS/APFS target hosts.
        os.link(temporary, destination)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def encrypt_file(source: Path, destination: Path, key: bytes, *, chunk_bytes: int = CHUNK_BYTES) -> None:
    validate_key(key)
    if source.resolve() == destination.resolve():
        raise CryptoError('Source and destination must differ')
    if chunk_bytes < 1:
        raise CryptoError('Invalid chunk size')
    length = source.stat().st_size
    nonce = secrets.token_bytes(12)
    header = HEADER.pack(MAGIC, VERSION, nonce, length)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    observed = 0
    with source.open('rb') as reader, _atomic_destination(destination) as writer:
        writer.write(header)
        while chunk := reader.read(chunk_bytes):
            observed += len(chunk)
            writer.write(encryptor.update(chunk))
        if observed != length:
            raise CryptoError('Input changed while encrypting')
        writer.write(encryptor.finalize())
        writer.write(encryptor.tag)


def decrypt_file(source: Path, destination: Path, key: bytes, *, chunk_bytes: int = CHUNK_BYTES) -> None:
    validate_key(key)
    if source.resolve() == destination.resolve():
        raise CryptoError('Source and destination must differ')
    if chunk_bytes < 1:
        raise CryptoError('Invalid chunk size')
    with source.open('rb') as reader:
        header = reader.read(HEADER.size)
        if len(header) != HEADER.size:
            raise CryptoError('Encrypted input is incomplete')
        magic, version, nonce, length = HEADER.unpack(header)
        if magic != MAGIC or version != VERSION:
            raise CryptoError('Unsupported encrypted file format')
        if source.stat().st_size != HEADER.size + length + TAG_BYTES:
            raise CryptoError('Encrypted file length is inconsistent')
        reader.seek(-TAG_BYTES, os.SEEK_END)
        tag = reader.read(TAG_BYTES)
        reader.seek(HEADER.size)
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(header)
        remaining = length
        with _atomic_destination(destination) as writer:
            while remaining:
                chunk = reader.read(min(chunk_bytes, remaining))
                if not chunk:
                    raise CryptoError('Encrypted input ended early')
                remaining -= len(chunk)
                writer.write(decryptor.update(chunk))
            # Authentication happens here; the .part file is never committed earlier.
            writer.write(decryptor.finalize())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('encrypt', 'decrypt', 'keygen'))
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    keys = parser.add_mutually_exclusive_group()
    keys.add_argument('--key-file', type=Path)
    keys.add_argument('--key-env', default=None)
    args = parser.parse_args()
    try:
        if args.operation == 'keygen':
            generate_key_file(args.output)
        else:
            if args.source is None:
                raise CryptoError('A source file is required')
            key = key_from_file(args.key_file) if args.key_file else key_from_environment(args.key_env or 'CBUILD_KEY_B64')
            (encrypt_file if args.operation == 'encrypt' else decrypt_file)(args.source, args.output, key)
        print('CRYPTO_OPERATION_OK')
        return 0
    except Exception:
        # Do not print exceptions, filenames, key material, or plaintext on a public runner.
        print('CRYPTO_OPERATION_FAILED', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
