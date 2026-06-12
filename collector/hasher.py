import hashlib, os, json

def hash_file(path: str) -> str:
    sha256 = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def hash_all(directory: str) -> dict:
    hashes = {}
    for root, _, files in os.walk(directory):
        for fname in files:
            fpath = os.path.join(root, fname)
            hashes[fpath] = hash_file(fpath)
    manifest = os.path.join(directory, 'MANIFEST.json')
    with open(manifest, 'w') as f:
        json.dump(hashes, f, indent=2)
    print(f'[TraceBack] Hashed {len(hashes)} files → MANIFEST.json')
    return hashes
