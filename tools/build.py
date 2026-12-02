#!/usr/bin/env python3
"""Lucid b.stage archive builder.

Encrypts posts + media into OUT/vault so the public GitHub Pages site shows
nothing without the password.

  master key MK (random 32 bytes, reused across builds)
  password --PBKDF2-SHA256--> KEK --AES-GCM--> wraps MK   (vault/meta.json)
  posts JSON --AES-GCM(MK)--> vault/data.bin
  each media file --AES-GCM(MK)--> vault/m/<opaque>.bin

IVs are derived deterministically from MK + content hash, so rebuilding the
same content yields identical files (no git churn).

usage: build.py POSTS_JSON MEDIA_DIR AVATAR OUT_DIR [--limit N]
password comes from env ARCHIVE_PASSWORD.
"""
import base64, hashlib, hmac, json, os, shutil, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 600_000
HERE = os.path.dirname(os.path.abspath(__file__))


def b64(b): return base64.b64encode(b).decode()


def kek_from(password, salt, it=ITER):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, it).derive(password.encode())


def det_iv(mk, tag, data):
    return hmac.new(mk, tag.encode() + hashlib.sha256(data).digest(), hashlib.sha256).digest()[:12]


def enc(mk, tag, data):
    iv = det_iv(mk, tag, data)
    return iv + AESGCM(mk).encrypt(iv, data, None)


def opaque(mk, name):
    return hmac.new(mk, b"name:" + name.encode(), hashlib.sha256).hexdigest()[:24]


def main():
    args = sys.argv[1:]
    limit = None
    if "--limit" in args:
        i = args.index("--limit"); limit = int(args[i + 1]); del args[i:i + 2]
    posts_json, media_dir, avatar, out = args
    pw = os.environ.get("ARCHIVE_PASSWORD")
    if not pw:
        sys.exit("ARCHIVE_PASSWORD not set")

    vault = os.path.join(out, "vault")
    meta_path = os.path.join(vault, "meta.json")
    mk = None
    if os.path.exists(meta_path):  # reuse existing master key
        meta = json.load(open(meta_path))
        kek = kek_from(pw, base64.b64decode(meta["salt"]), meta["iter"])
        w = base64.b64decode(meta["wrapped"])
        try:
            mk = AESGCM(kek).decrypt(w[:12], w[12:], b"lucid-archive")
        except Exception:
            sys.exit("existing vault uses a different password")
    if mk is None:
        mk = os.urandom(32)
        salt = os.urandom(16)
        kek = kek_from(pw, salt)
        iv = os.urandom(12)
        meta = {"v": 1, "iter": ITER, "salt": b64(salt),
                "wrapped": b64(iv + AESGCM(kek).encrypt(iv, mk, b"lucid-archive"))}

    posts = json.load(open(posts_json))
    posts.sort(key=lambda p: p["publishedAt"], reverse=True)
    if limit:
        posts = posts[:limit]

    mdir = os.path.join(vault, "m")
    if os.path.exists(mdir):
        shutil.rmtree(mdir)
    os.makedirs(mdir)
    files = {f.rsplit(".", 1)[0]: f for f in os.listdir(media_dir)}

    def put(fname, mime):
        data = open(os.path.join(media_dir, fname), "rb").read()
        name = opaque(mk, fname)
        open(os.path.join(mdir, name + ".bin"), "wb").write(enc(mk, fname, data))
        return {"f": name, "t": mime}

    out_posts = []
    nfiles = 0
    for p in posts:
        imgs = []
        for i in range(len(p["images"])):
            key = f"{p['id']}_{i + 1:02d}"
            imgs.append(put(files[key], "image/jpeg")); nfiles += 1
        vid = None
        if p.get("video"):
            vid = put(f"{p['id']}_video.mp4", "video/mp4")
            vid["poster"] = put(f"{p['id']}_video_thumb.jpg", "image/jpeg")
            nfiles += 2
        out_posts.append({"id": p["id"], "at": p["publishedAt"], "body": (p.get("body") or "").rstrip(),
                          "images": imgs, "video": vid})

    avatar_bytes = open(avatar, "rb").read()
    payload = json.dumps({"name": "Lucid", "avatar": b64(avatar_bytes), "posts": out_posts},
                         ensure_ascii=False).encode()
    open(os.path.join(vault, "data.bin"), "wb").write(enc(mk, "data", payload))
    json.dump(meta, open(meta_path, "w"), indent=1)
    shutil.copy(os.path.join(HERE, "index.html"), os.path.join(out, "index.html"))
    open(os.path.join(out, ".nojekyll"), "w").close()
    print(f"posts={len(out_posts)} media_files={nfiles}")


if __name__ == "__main__":
    main()
