"""Create a signing key and sign a model bundle (Ed25519). The PRIVATE key never belongs in the repository.

  python models/sign.py keygen --out ~/keys/guihguih-model        # writes .key (private) and .pub (public)
  python models/sign.py sign --bundle build/bundle --key ~/keys/guihguih-model.key
  python models/sign.py verify --bundle build/bundle --pub ~/keys/guihguih-model.pub

Whoever holds the private key decides what the application will accept from users who trust the public key.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from guihguih_cyber.model_bundle import ModelError, fingerprint, generate_keypair, load_bundle, load_public_key, sign_bundle  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--out", required=True, type=Path, help="path prefix: writes PREFIX.key and PREFIX.pub")
    sign = sub.add_parser("sign")
    sign.add_argument("--bundle", required=True, type=Path)
    sign.add_argument("--key", required=True, type=Path)
    verify = sub.add_parser("verify")
    verify.add_argument("--bundle", required=True, type=Path)
    verify.add_argument("--pub", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "keygen":
            private, public = generate_keypair()
            key_path, pub_path = args.out.with_suffix(".key"), args.out.with_suffix(".pub")
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_bytes(private)
            key_path.chmod(0o600)
            pub_path.write_bytes(public)
            print(f"private key: {key_path}  (keep it secret and backed up)\npublic key:  {pub_path}\nfingerprint: {fingerprint(load_public_key(public))}")
        elif args.command == "sign":
            print("signed; key fingerprint", sign_bundle(args.bundle, args.key.read_bytes()))
        else:
            bundle = load_bundle(args.bundle, [load_public_key(args.pub.read_bytes())])
            print("signature OK:", bundle.describe())
    except ModelError as exc:
        print("ERROR:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
